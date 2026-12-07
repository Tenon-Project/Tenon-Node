"""命令执行与计划任务管理 RPC 处理器（CommandExecutionService）。"""
from __future__ import annotations

import asyncio
import base64
from pathlib import Path
import time
from typing import Any

from node_agent.gen.tenon_proto.tenon.node.v1 import command_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.command_grpc import (
    CommandExecutionServiceStub,
)
from node_agent.rpc.context import RpcNodeContext, get_rpc_context
from node_agent.rpc.proto_helpers import ack_ok
from node_agent.rpc.registry import RpcModuleRegistry
from utils.executeUtils import executeUtils
from utils.security import SecurityError, ensure_dir, safe_data_dir, safe_join

REGISTRY = RpcModuleRegistry("command")


def resolve_exec_path(ctx: RpcNodeContext, raw_path: str | None) -> str:
    safe_cfg = ctx.safe_config()
    if safe_cfg.get("allow_custom_exec_root", False):
        if raw_path:
            return str(ensure_dir(Path(str(raw_path)).expanduser().resolve()))
        configured = safe_cfg.get("exec_root")
        if configured:
            return str(ensure_dir(Path(str(configured)).expanduser().resolve()))
    base_root = safe_data_dir("exec", create=True)
    if not raw_path:
        return str(base_root)
    candidate = str(raw_path).strip().lstrip("/")
    if not candidate:
        return str(base_root)
    resolved = safe_join(base_root, candidate)
    ensure_dir(resolved)
    return str(resolved)


def _get_shell_execute(ctx: RpcNodeContext) -> executeUtils:
    if ctx.services is not None and ctx.services.shell_execute is not None:
        return ctx.services.shell_execute
    return executeUtils(ctx.outbound, {})


@REGISTRY.rpc_method(
    CommandExecutionServiceStub,
    "RunShell",
    critical=True,
    safe_flag="execute_command",
    timeout_seconds=0.0,
)
async def run_shell(stream: Any) -> None:
    req: command_pb2.RunShellRequest = await stream.recv_message()
    ctx = get_rpc_context()
    task_uuid = str(req.task_uuid or "")
    request_id = str(req.request_id or "")
    if not task_uuid:
        await stream.send_message(
            command_pb2.RunShellOutputFrame(
                event_kind="error",
                task_uuid="",
                request_id=request_id,
                error="task_uuid is required",
                timestamp=time.time(),
            )
        )
        return

    exec_path = resolve_exec_path(ctx, req.base_path)
    executor = _get_shell_execute(ctx)
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=1024)
    ctx.outbound.register_stream_listener(task_uuid, queue)
    try:
        executor.executeShellCommand(task_uuid, exec_path, req.shell, request_id)
        while True:
            msg = await queue.get()
            action = str(msg.get("action") or "")
            data = msg.get("data") if isinstance(msg.get("data"), dict) else {}
            if action == "execute:stdout_chunk":
                line = str(data.get("line") or "")
                await stream.send_message(
                    command_pb2.RunShellOutputFrame(
                        event_kind="output",
                        task_uuid=task_uuid,
                        request_id=str(data.get("request_id") or request_id),
                        stream=str(data.get("stream") or "stdout"),
                        seq=int(data.get("seq") or 0),
                        chunk=line.encode("utf-8", errors="replace"),
                        line=line,
                        timestamp=float(data.get("timestamp") or time.time()),
                    )
                )
            elif action == "execute:output":
                line = str(data.get("line") or "")
                await stream.send_message(
                    command_pb2.RunShellOutputFrame(
                        event_kind="output",
                        task_uuid=task_uuid,
                        request_id=request_id,
                        stream="stdout",
                        line=line,
                        timestamp=float(data.get("timestamp") or time.time()),
                    )
                )
            elif action in {"execute:stop", "execute:error"}:
                code_val = data.get("code")
                await stream.send_message(
                    command_pb2.RunShellOutputFrame(
                        event_kind="stop" if action == "execute:stop" else "error",
                        task_uuid=task_uuid,
                        request_id=str(data.get("request_id") or request_id),
                        code=int(code_val) if code_val is not None else 0,
                        has_code=code_val is not None,
                        error=str(data.get("error") or ""),
                        timestamp=float(data.get("timestamp") or time.time()),
                    )
                )
                break
    finally:
        ctx.outbound.unregister_stream_listener(task_uuid)


@REGISTRY.rpc_method(
    CommandExecutionServiceStub,
    "AbortShell",
    critical=True,
    safe_flag="execute_command",
    timeout_seconds=10.0,
)
async def abort_shell(stream: Any) -> None:
    req: command_pb2.AbortShellRequest = await stream.recv_message()
    ctx = get_rpc_context()
    executor = _get_shell_execute(ctx)
    if req.task_uuid:
        executor.abort_command(req.task_uuid)
    if req.request_id and ctx.services is not None and ctx.services.exec_shell_single is not None:
        await ctx.services.exec_shell_single.abort(req.request_id)
    await stream.send_message(ack_ok("shell abort requested"))


@REGISTRY.rpc_method(
    CommandExecutionServiceStub,
    "ExecShellSingle",
    critical=True,
    safe_flag="execute_command",
    timeout_seconds=300.0,
)
async def exec_shell_single(stream: Any) -> None:
    req: command_pb2.ExecShellSingleRequest = await stream.recv_message()
    ctx = get_rpc_context()
    service = ctx.services.exec_shell_single if ctx.services is not None else None
    if service is None:
        from node_agent.services.exec_shell_single import ExecShellSingleService

        service = ExecShellSingleService(ctx.outbound, {})

    request_id = str(req.request_id or "")
    exec_path = resolve_exec_path(ctx, req.base_path)
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=1024)
    ctx.outbound.register_stream_listener(request_id, queue)
    run_task = asyncio.create_task(
        service.execute(
            request_id=request_id,
            shell=req.shell,
            base_path=exec_path,
            timeout_seconds=int(req.timeout_seconds or 30),
            capture_stdout=bool(req.capture_stdout),
            max_output_lines=int(req.max_output_lines or 2000),
        )
    )
    try:
        while True:
            msg = await queue.get()
            action = str(msg.get("action") or "")
            data = msg.get("data") if isinstance(msg.get("data"), dict) else {}
            if action == "panel:exec_shell_single_output":
                b64 = str(data.get("bytes_b64") or "")
                raw = base64.b64decode(b64) if b64 else b""
                await stream.send_message(
                    command_pb2.ExecShellSingleFrame(
                        event_kind="output",
                        request_id=request_id,
                        stream=str(data.get("stream") or "stdout"),
                        seq=int(data.get("seq") or 0),
                        payload=raw,
                    )
                )
            elif action == "panel:exec_shell_single_completed":
                exit_code = data.get("exit_code")
                await stream.send_message(
                    command_pb2.ExecShellSingleFrame(
                        event_kind="completed",
                        request_id=request_id,
                        exit_code=int(exit_code) if exit_code is not None else 0,
                        has_exit_code=exit_code is not None,
                        finished_at=int(float(data.get("finished_at") or 0)),
                        truncated=bool(data.get("truncated", False)),
                        error=str(data.get("error") or ""),
                    )
                )
                break
        await run_task
    finally:
        ctx.outbound.unregister_stream_listener(request_id)
        if not run_task.done():
            run_task.cancel()


@REGISTRY.rpc_method(
    CommandExecutionServiceStub,
    "ManageScheduledTask",
    critical=True,
    safe_flag="execute_command",
    timeout_seconds=15.0,
)
async def manage_scheduled_task(stream: Any) -> None:
    req: command_pb2.ManageScheduledTaskRequest = await stream.recv_message()
    ctx = get_rpc_context()
    if ctx.services is None or ctx.services.shell_task is None:
        raise ValueError("Scheduled task service unavailable")
    shell_task = ctx.services.shell_task
    spec = {
        "uuid": req.task.uuid,
        "name": req.task.name,
        "type": req.task.type,
        "exec_path": req.task.exec_path,
        "shell": req.task.shell,
        "time": int(req.task.time),
        "week": list(req.task.week),
        "exec_count": int(req.task.exec_count),
        "count": int(req.task.count),
    }
    if req.action == command_pb2.SCHEDULED_TASK_ACTION_ADD:
        shell_task.add_task(spec)
    elif req.action == command_pb2.SCHEDULED_TASK_ACTION_REMOVE:
        shell_task.remove_task({"uuid": req.task_uuid or req.task.uuid})
    elif req.action == command_pb2.SCHEDULED_TASK_ACTION_RELOAD:
        shell_task.reload_task(spec)
    else:
        raise ValueError(f"Unsupported scheduled task action: {req.action}")
    await stream.send_message(ack_ok("scheduled task updated"))
