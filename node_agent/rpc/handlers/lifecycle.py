"""节点生命周期控制 RPC 处理器（NodeLifecycleControlService）。"""
from __future__ import annotations

import asyncio
import json
import os
import re
import stat
import subprocess
import uuid
from pathlib import Path
from typing import Any

from node_agent.gen.tenon_proto.tenon.common.v1.common_pb2 import Ack
from node_agent.gen.tenon_proto.tenon.gateway.v1 import async_events_pb2
from node_agent.gen.tenon_proto.tenon.node.v1 import node_control_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.node_control_grpc import (
    NodeLifecycleControlServiceStub,
)
from node_agent.rpc.context import RpcNodeContext, get_rpc_context
from node_agent.rpc.proto_helpers import ack_ok
from node_agent.rpc.registry import RpcModuleRegistry
from node_agent.security.network_policy import validate_trusted_download_url
from utils.logger import logger
from utils.node import update_node_info
from utils.security import SecurityError, coerce_int, validate_sha256

REGISTRY = RpcModuleRegistry("lifecycle")

SERVICE_NAME_RE_PATTERN = r"^[A-Za-z0-9_.@-]{1,128}$"
UPGRADE_STATE_MAX_BYTES = 4096
_upgrade_progress_tasks: set[asyncio.Task] = set()


def _upgrade_state_file() -> Path:
    return Path(__file__).resolve().parents[3] / "data" / "upgrade.state"


def _command_policy_dict(init_config: Any) -> dict[str, Any]:
    if init_config is None:
        return {}
    policy = init_config.command_policy
    return {
        "disable_command_list": str(policy.disable_command_list or ""),
        "warn_command_list": str(policy.warn_command_list or ""),
        "strict": bool(policy.strict),
    }


def _task_spec_to_dict(task_spec: Any) -> dict[str, Any]:
    return {
        "uuid": str(task_spec.uuid or ""),
        "name": str(task_spec.name or ""),
        "type": str(task_spec.type or ""),
        "exec_path": str(task_spec.exec_path or ""),
        "shell": str(task_spec.shell or ""),
        "time": int(task_spec.time or 0),
        "week": list(task_spec.week),
        "exec_count": int(task_spec.exec_count or 0),
        "count": int(task_spec.count or 0),
    }


async def apply_init_config(ctx: RpcNodeContext, init_config: Any) -> None:
    """应用握手或 PushInitConfig 下发的初始化配置。"""
    command_policy = _command_policy_dict(init_config)
    services = ctx.services
    if services is not None:
        services.set_command_policy(command_policy)
        if ctx.safe_config().get("execute_command", False) and services.shell_task is not None:
            tasks = [_task_spec_to_dict(t) for t in init_config.tasks]
            services.shell_task.init_task_list(tasks)

    if ctx.on_init_config is not None:
        await ctx.on_init_config(
            {
                "heartbeat_time": coerce_int(getattr_safe_int(init_config.heartbeat_time), 3000, minimum=1000, maximum=30_000),
                "upload_data_interval": coerce_int(getattr_safe_int(init_config.upload_data_interval), 5, minimum=5, maximum=3600),
                "command_policy": command_policy,
                "tasks": [_task_spec_to_dict(t) for t in init_config.tasks],
            }
        )
    else:
        try:
            await update_node_info(ctx.outbound)
        except Exception as exc:
            logger.debug(f"update_node_info skipped: {exc}")


def getattr_safe_int(val: Any) -> int:
    try:
        return int(val or 0)
    except (ValueError, TypeError):
        return 0


async def _monitor_upgrade_progress(ctx: RpcNodeContext, process: object, request_id: str) -> None:
    """Forward fixed phase messages from the updater's own atomic state file."""
    last_progress: tuple[str, int] | None = None
    state_file = _upgrade_state_file()
    # The process is detached and may restart its caller. The terminal receipt
    # remains the responsibility of the existing post-reconnect path.
    while True:
        try:
            file_stat = state_file.lstat()
            if stat.S_ISREG(file_stat.st_mode) and 0 < file_stat.st_size <= UPGRADE_STATE_MAX_BYTES:
                state = json.loads(state_file.read_text(encoding="utf-8"))
                if isinstance(state, dict) and state.get("request_id") == request_id:
                    if state.get("status") == "running":
                        message = state.get("message")
                        percent = state.get("percent", 0)
                        if isinstance(message, str) and type(percent) is int and 0 <= percent < 100:
                            progress = (message[:512], percent)
                            if progress != last_progress:
                                await ctx.outbound.emit_event(async_events_pb2.AsyncNodeEvent(
                                    upgrade_status=async_events_pb2.UpgradeStatusEvent(
                                        request_id=request_id,
                                        phase="progress",
                                        version=str(state.get("version") or "")[:64],
                                        message=progress[0],
                                        percent=percent,
                                    )
                                ))
                                last_progress = progress
                    elif state.get("status") == "failed":
                        # Failure may occur before restarting the Agent. Send the
                        # same terminal receipt now rather than waiting for a
                        # reconnect that will never happen.
                        await report_upgrade_outcome(ctx)
                        return
                    elif state.get("status") == "completed":
                        return
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            pass
        exit_code = process.poll()
        if exit_code is not None:
            if exit_code != 0:
                # Bash can terminate before writing a state receipt (e.g. a
                # failed command under set -e). Report the real exit code,
                # without forwarding potentially secret-bearing stderr.
                await ctx.outbound.emit_event(async_events_pb2.AsyncNodeEvent(
                    upgrade_status=async_events_pb2.UpgradeStatusEvent(
                        request_id=request_id, phase="failed",
                        error=f"升级脚本异常退出（退出码 {exit_code}）",
                        message=f"升级脚本异常退出（退出码 {exit_code}）",
                    )
                ))
            return
        await asyncio.sleep(0.5)


async def report_upgrade_outcome(ctx: RpcNodeContext) -> None:
    """在升级重启后的首次握手补发终态。"""
    state_file = _upgrade_state_file()
    try:
        file_stat = state_file.lstat()
    except FileNotFoundError:
        return
    try:
        if (
            not stat.S_ISREG(file_stat.st_mode)
            or file_stat.st_size <= 0
            or file_stat.st_size > UPGRADE_STATE_MAX_BYTES
        ):
            return
        state = json.loads(state_file.read_text(encoding="utf-8"))
        if not isinstance(state, dict):
            return
        request_id = str(state.get("request_id") or "")
        uuid.UUID(request_id)
        status = str(state.get("status") or "")
        if status not in {"completed", "failed"}:
            return
        version = str(state.get("version") or "")[:64]
        message = str(state.get("message") or "")[:512]
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        logger.warning("忽略格式非法的 Agent 升级状态文件")
        return

    phase = "completed" if status == "completed" else "failed"
    ev = async_events_pb2.AsyncNodeEvent(
        upgrade_status=async_events_pb2.UpgradeStatusEvent(
            request_id=request_id,
            phase=phase,
            version=version,
            percent=100 if status == "completed" else 0,
            message=message,
            error="" if status == "completed" else (message or "节点升级失败"),
        )
    )
    await ctx.outbound.emit_event(ev)
    try:
        state_file.unlink()
    except OSError:
        logger.warning("Agent 升级终态已发送，但无法清理状态文件")


@REGISTRY.rpc_method(
    NodeLifecycleControlServiceStub,
    "PushInitConfig",
    critical=True,
    safe_flag=None,
    timeout_seconds=15.0,
)
async def push_init_config(stream: Any) -> None:
    req: node_control_pb2.PushInitConfigRequest = await stream.recv_message()
    ctx = get_rpc_context()
    await apply_init_config(ctx, req.init_config)
    await stream.send_message(ack_ok("init_config applied"))


@REGISTRY.rpc_method(
    NodeLifecycleControlServiceStub,
    "DisconnectNode",
    critical=True,
    safe_flag=None,
    timeout_seconds=10.0,
)
async def disconnect_node(stream: Any) -> None:
    req: node_control_pb2.DisconnectNodeControlRequest = await stream.recv_message()
    ctx = get_rpc_context()
    reason = str(req.reason or "panel requested disconnect")
    logger.info(f"收到管理端断连指令: {reason}")
    if ctx.on_disconnect is not None:
        await ctx.on_disconnect(reason)
    await stream.send_message(ack_ok("disconnecting"))


def _validate_upgrade_request(
    req: node_control_pb2.TriggerAgentUpgradeRequest,
    *,
    config_getter: Any,
) -> dict[str, str]:
    import re

    request_id = str(req.request_id or "")
    version = str(req.version or "")
    install_dir = str(req.install_dir or "/opt/node-client")
    venv_dir = str(req.venv_dir or f"{install_dir}/venv")
    service_name = str(req.service_name or "node-client")
    if not re.fullmatch(SERVICE_NAME_RE_PATTERN, service_name):
        raise ValueError("service_name 只能包含字母、数字、下划线、点、@ 和短横线")

    source_url = validate_trusted_download_url(
        str(req.source_url or "").strip(),
        config_getter=config_getter,
        field="upgrade_url",
    )
    source_sha256 = validate_sha256(req.source_sha256 or "", "source_sha256")
    requirements_url = validate_trusted_download_url(
        str(req.requirements_url or "").strip(),
        config_getter=config_getter,
        field="upgrade_url",
    )
    requirements_sha256 = validate_sha256(req.requirements_sha256 or "", "requirements_sha256")

    wheelhouse_url = ""
    wheelhouse_sha256 = ""
    if req.wheelhouse_url:
        wheelhouse_url = validate_trusted_download_url(
            str(req.wheelhouse_url).strip(),
            config_getter=config_getter,
            field="upgrade_url",
        )
        wheelhouse_sha256 = validate_sha256(req.wheelhouse_sha256 or "", "wheelhouse_sha256")

    return {
        "request_id": request_id,
        "version": version,
        "install_dir": install_dir,
        "venv_dir": venv_dir,
        "service_name": service_name,
        "source_url": source_url,
        "source_sha256": source_sha256,
        "requirements_url": requirements_url,
        "requirements_sha256": requirements_sha256,
        "wheelhouse_url": wheelhouse_url,
        "wheelhouse_sha256": wheelhouse_sha256,
    }


@REGISTRY.rpc_method(
    NodeLifecycleControlServiceStub,
    "TriggerAgentUpgrade",
    critical=True,
    safe_flag="node_upgrade",
    timeout_seconds=30.0,
)
async def trigger_agent_upgrade(stream: Any) -> None:
    req: node_control_pb2.TriggerAgentUpgradeRequest = await stream.recv_message()
    ctx = get_rpc_context()
    request_id = str(req.request_id or "")
    try:
        parsed = _validate_upgrade_request(req, config_getter=ctx.config_getter)
    except (ValueError, SecurityError) as exc:
        logger.warning(f"拒绝非法升级请求: {exc}")
        await stream.send_message(
            node_control_pb2.TriggerAgentUpgradeResponse(
                request_id=request_id,
                status="failed",
                version=str(req.version or ""),
                error=f"参数非法: {exc}",
            )
        )
        return

    script_dir = Path(__file__).resolve().parents[3] / "scripts"
    upgrade_script = script_dir / "upgrade.sh"
    if not upgrade_script.exists():
        await stream.send_message(
            node_control_pb2.TriggerAgentUpgradeResponse(
                request_id=request_id,
                status="failed",
                version=parsed["version"],
                error="upgrade.sh 不存在",
            )
        )
        return

    cmd = [
        "bash",
        str(upgrade_script),
        "--request-id",
        request_id,
        "--version",
        parsed["version"],
        "--install-dir",
        parsed["install_dir"],
        "--venv-dir",
        parsed["venv_dir"],
        "--service-name",
        parsed["service_name"],
        "--source-url",
        parsed["source_url"],
        "--source-sha256",
        parsed["source_sha256"],
        "--requirements-url",
        parsed["requirements_url"],
        "--requirements-sha256",
        parsed["requirements_sha256"],
    ]
    if parsed["wheelhouse_url"]:
        cmd.extend([
            "--wheelhouse-url",
            parsed["wheelhouse_url"],
            "--wheelhouse-sha256",
            parsed["wheelhouse_sha256"],
        ])

    try:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("PIP_", "TENON_PIP_")) and k != "NETRC"}
        env.update(PIP_CONFIG_FILE=os.devnull, PIP_NO_INPUT="1", PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_TIMEOUT="300")
        credentials = b""
        server = ctx.config_getter()["server"]
        if server.get("panel_tls_ca_file"):
            env["PIP_CERT"] = server["panel_tls_ca_file"]
            env["TENON_PANEL_CA"] = server["panel_tls_ca_file"]
        if not parsed["wheelhouse_url"]:
            host = server["server_host"]
            if not server.get("enable_SSL") or not re.fullmatch(r"[a-zA-Z0-9.:-]+", host):
                raise ValueError("节点在线升级需要 HTTPS 面板地址")
            if not re.fullmatch(r"[A-Za-z0-9_-]{43}", req.pip_session_token):
                raise ValueError("节点在线升级缺少有效的 pip 会话")
            authority = f"[{host}]" if ":" in host else host
            cmd.extend(["--pip-index-url", f"https://{authority}:{int(server['server_port'])}/pip/simple/"])
            env["TENON_PIP_STDIN"] = "1"
            credentials = f"machine {host}\nlogin pip\npassword {req.pip_session_token}\n".encode()
        logger.info("启动节点升级脚本")
        process = subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.PIPE if credentials else subprocess.DEVNULL,
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if credentials:
            with process.stdin as pipe:
                pipe.write(credentials)
    except Exception as exc:
        logger.error(f"启动升级脚本失败: {type(exc).__name__}")
        await stream.send_message(
            node_control_pb2.TriggerAgentUpgradeResponse(
                request_id=request_id,
                status="failed",
                version=parsed["version"],
                error=f"启动升级脚本失败: {exc}",
            )
        )
        return

    await ctx.outbound.emit_event(
        async_events_pb2.AsyncNodeEvent(
            upgrade_status=async_events_pb2.UpgradeStatusEvent(
                request_id=request_id,
                phase="started",
                version=parsed["version"],
                percent=0,
                message="upgrade script started",
            )
        )
    )
    monitor = asyncio.create_task(_monitor_upgrade_progress(ctx, process, request_id))
    _upgrade_progress_tasks.add(monitor)
    monitor.add_done_callback(_upgrade_progress_tasks.discard)
    await stream.send_message(
        node_control_pb2.TriggerAgentUpgradeResponse(
            request_id=request_id,
            status="started",
            version=parsed["version"],
            error="",
        )
    )
