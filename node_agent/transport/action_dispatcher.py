from __future__ import annotations

import asyncio
import functools
import json
import subprocess
import re
import stat
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from collections import OrderedDict
from pathlib import Path
import threading
from types import MappingProxyType

from cryptography.fernet import Fernet, InvalidToken

from node_agent.protocol.actions import PONG, needs_signature
from node_agent.protocol.envelopes import InboundEnvelope
from node_agent.protocol.parsers import (
    PluginSyncPayload,
    parse_artifact_upload,
    parse_collect_drift_probe,
    parse_deploy_bundle,
    parse_download_files,
    parse_exec_shell_single,
    parse_execute_shell,
    parse_file_operation,
    parse_per_proc_gpu_configure,
    parse_per_proc_gpu_disable,
    parse_per_proc_gpu_enable,
    parse_plugin_sync,
    parse_plugin_uninstall,
    parse_process_kill,
    parse_run_shell_abort,
    parse_system_maintenance,
    parse_system_maintenance_cancel,
    parse_system_operation,
    parse_network_diagnose,
    parse_diagnostic_collect,
    parse_system_log_query,
    parse_system_log_follow,
    parse_system_log_follow_stop,
    parse_inventory_collect,
    parse_package_inventory_collect,
    parse_gpu_health_collect,
    parse_maintenance_preview_execute,
    parse_package_cache_preview,
    parse_package_cache_execute,
    parse_terminal_close,
    parse_terminal_create_session,
    parse_terminal_input,
    parse_terminal_resize,
)
from node_agent.protocol.signing import verify_signature
from utils.logger import logger
from utils.node import update_node_info, update_node_usage, start_get_process_list, stop_get_process_list, kill_process
from utils.plugin_manager import node_plugin_manager
from utils.security import SecurityError, coerce_int, safe_data_dir, safe_join, validate_sha256, validate_uuid
from node_agent.security.network_policy import validate_trusted_download_url
from node_agent.services.system_operation import SystemOperationExecutionError, SystemOperationExecutor
from node_agent.services.system_maintenance import MaintenanceExecutionError, SystemMaintenanceExecutor, detect_system_profile
from node_agent.services.system_management import ManagementError, ManagementOperation, SystemManagementService
from node_agent.services.system_storage.actions import StorageActions, required_safe_flags
from node_agent.services.system_storage.contracts import StorageError, StorageOperation
from node_agent.services.network_diagnostics import DiagnosticRequest, execute as execute_network_diagnostic
from node_agent.services.diagnostics import DiagnosticCollectionRequest, collect as collect_diagnostic
from node_agent.services.system_logs import SystemLogQuery, follow_logs, query_logs
from node_agent.services.inventory import collect_inventory
from node_agent.services.package_inventory import collect_package_inventory
from node_agent.services.gpu_health import collect_gpu_health
from node_agent.services.maintenance_preview import execute_preview_targets
from node_agent.services.package_cache_preview import collect_package_cache_preview, package_cache_snapshot_sha256


SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,128}$")
UPGRADE_STATE_MAX_BYTES = 4096
MAINTENANCE_CANCEL_TOMBSTONE_LIMIT = 1024
MAINTENANCE_CANCEL_TOMBSTONE_TTL_SECONDS = 4 * 3600
SYSTEM_MAINTENANCE_PREFLIGHT_TIMEOUT_SECONDS = 5
PACKAGE_CACHE_SNAPSHOT_TIMEOUT_SECONDS = 10
_SYSTEM_MAINTENANCE_PREFLIGHT_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="system-maintenance-preflight")
_SYSTEM_MAINTENANCE_PREFLIGHT_SLOTS = threading.BoundedSemaphore(2)
_PACKAGE_CACHE_SNAPSHOT_EXECUTOR = ThreadPoolExecutor(max_workers=1, thread_name_prefix="package-cache-snapshot")
_PACKAGE_CACHE_SNAPSHOT_SLOTS = threading.BoundedSemaphore(1)


async def _run_bounded_blocking(*, executor: ThreadPoolExecutor, slots: threading.BoundedSemaphore, timeout: float, work, exhausted_message: str, timeout_message: str):
    """隔离可能阻塞的系统扫描，避免占用默认 asyncio 线程池或无限排队。"""
    if not slots.acquire(blocking=False):
        raise RuntimeError(exhausted_message)
    loop = asyncio.get_running_loop()
    future = loop.run_in_executor(executor, work)
    future.add_done_callback(lambda _completed: slots.release())
    try:
        return await asyncio.wait_for(asyncio.shield(future), timeout=timeout)
    except asyncio.TimeoutError as exc:
        raise TimeoutError(timeout_message) from exc


async def _run_maintenance_preflight(executor: SystemMaintenanceExecutor, profile, operation: str) -> dict[str, object]:
    try:
        return await _run_bounded_blocking(
            executor=_SYSTEM_MAINTENANCE_PREFLIGHT_EXECUTOR,
            slots=_SYSTEM_MAINTENANCE_PREFLIGHT_SLOTS,
            timeout=SYSTEM_MAINTENANCE_PREFLIGHT_TIMEOUT_SECONDS,
            work=functools.partial(executor.preflight, profile, operation),
            exhausted_message="系统维护预检资源繁忙，请稍后重试",
            timeout_message="系统维护预检超时，请确认网络和 DNS 后重试",
        )
    except TimeoutError:
        return {"ok": False, "blockers": [{"code": "PRECHECK_TIMEOUT", "message": "软件源预检超时，请确认网络和 DNS 后重试"}], "disk_free_bytes": 0, "requires_privilege": False}
    except RuntimeError:
        return {"ok": False, "blockers": [{"code": "PRECHECK_CAPACITY_EXHAUSTED", "message": "系统维护预检资源繁忙，请稍后重试"}], "disk_free_bytes": 0, "requires_privilege": False}


async def _collect_package_cache_preview_bounded(package_manager: str) -> dict[str, object]:
    try:
        return await _run_bounded_blocking(
            executor=_PACKAGE_CACHE_SNAPSHOT_EXECUTOR,
            slots=_PACKAGE_CACHE_SNAPSHOT_SLOTS,
            timeout=PACKAGE_CACHE_SNAPSHOT_TIMEOUT_SECONDS,
            work=functools.partial(collect_package_cache_preview, package_manager=package_manager),
            exhausted_message="包缓存扫描正在进行，请稍后重试",
            timeout_message="包缓存扫描超时，请稍后重试",
        )
    except (TimeoutError, RuntimeError) as exc:
        raise ValueError(str(exc)) from exc


def _upgrade_state_file() -> Path:
    """升级脚本与新 Agent 共享的、位于安装目录下的受限状态文件。"""
    return Path(__file__).resolve().parents[2] / "data" / "upgrade.state"


def _maintenance_cancel_tombstone_file() -> Path:
    return Path(__file__).resolve().parents[2] / "data" / "system-maintenance-cancellations.json"


def _load_maintenance_cancel_tombstones() -> OrderedDict[str, float]:
    try:
        raw = json.loads(_maintenance_cancel_tombstone_file().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return OrderedDict()
    if not isinstance(raw, list):
        return OrderedDict()
    now = time.time()
    entries: OrderedDict[str, float] = OrderedDict()
    for item in raw[-MAINTENANCE_CANCEL_TOMBSTONE_LIMIT:]:
        if not isinstance(item, dict):
            continue
        request_id, expires_at = item.get("request_id"), item.get("expires_at")
        try:
            uuid.UUID(str(request_id))
        except (ValueError, TypeError, AttributeError):
            continue
        if isinstance(expires_at, (int, float)) and expires_at > now:
            entries[str(request_id)] = float(expires_at)
    return entries


def _save_maintenance_cancel_tombstones(entries: OrderedDict[str, float]) -> None:
    path = _maintenance_cancel_tombstone_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps([{"request_id": request_id, "expires_at": expires_at} for request_id, expires_at in entries.items()], separators=(",", ":")), encoding="utf-8")
        temporary.replace(path)
    except OSError as exc:
        logger.warning("无法持久化系统维护取消标记: %s", exc)


def _resource_from_path(root: Path, raw_path: str) -> str:
    """从任意路径推出它所属的 resource ID。

    结构：``<root>/<owner>/<scope>/<resource>[/...]``，也兼容
    ``<root>/<scope>/<resource>``。scope 后必须还有一段且该段不能是 scope 名，
    否则会把 owner 名误当 resource。
    """
    try:
        relative = Path(raw_path).relative_to(root)
    except (ValueError, OSError):
        return ""
    parts = relative.parts
    for index in range(len(parts) - 1):
        if parts[index] in {"workload", "cache", "retained"}:
            candidate = parts[index + 1]
            if candidate and candidate not in {"workload", "cache", "retained"}:
                return candidate
    return ""


class NodeActionDispatcher:
    def __init__(self, client):
        self.client = client
        self._plugin_sync_tasks: set[asyncio.Task[None]] = set()
        self._system_operation_tasks: set[asyncio.Task[None]] = set()
        self._system_maintenance = SystemMaintenanceExecutor()
        self._system_maintenance_tasks: set[asyncio.Task[None]] = set()
        self._cancelled_maintenance_requests: OrderedDict[str, float] = _load_maintenance_cancel_tombstones()
        self._system_management = SystemManagementService()
        self._system_management_tasks: set[asyncio.Task[None]] = set()
        self._storage_actions = StorageActions(
            config_getter=self._storage_config,
            persist_config=self._persist_node_config,
            active_resources=self._active_workload_ids,
        )
        self._system_log_follow_tasks: dict[str, asyncio.Task[None]] = {}
        self._inventory_collection_tasks: dict[tuple[str, str], asyncio.Task] = {}
        self._inventory_collection_results: OrderedDict[tuple[str, str], tuple[float, dict[str, object]]] = OrderedDict()
        self.actions = MappingProxyType({
            PONG: self.heartbeat_ack,
            "node:close": self.close,
            "node:init_config": self.init_node_config,
            "node:system_operation": self.system_operation,
            "node:system_maintenance": self.system_maintenance,
            "node:system_maintenance_cancel": self.system_maintenance_cancel,
            "node:system_management_probe": self.system_management_probe,
            "node:system_management": self.system_management,
            "node:storage_inventory_collect": self.storage_inventory_collect,
            "node:storage_operation": self.storage_operation,
            "node:storage_config_set": self.storage_config_set,
            "node:storage_config_receipt_query": self.storage_config_receipt_query,
            "node:storage_credential_put": self.storage_credential_put,
            "node:system_user_query": self.system_user_query,
            "node:system_user_manage": self.system_user_manage,
            "node:docker_builder_prune": self.docker_builder_prune,
            "node:network_diagnose": self.network_diagnose,
            "node:diagnostic_collect": self.diagnostic_collect,
            "node:system_log_query": self.system_log_query,
            "node:system_log_follow": self.system_log_follow,
            "node:system_log_follow_stop": self.system_log_follow_stop,
            "node:inventory_collect": self.inventory_collect,
            "node:package_inventory_collect": self.package_inventory_collect,
            "node:gpu_health_collect": self.gpu_health_collect,
            "node:maintenance_preview_execute": self.maintenance_preview_execute,
            "node:package_cache_preview": self.package_cache_preview,
            "node:package_cache_execute": self.package_cache_execute,
            "terminal:create_session": self.terminal_create_session,
            "terminal:close_session": self.terminal_close_session,
            "terminal:input": self.terminal_input,
            "terminal:resize": self.terminal_resize,
            "process_list:start": self.process_list_start,
            "process_list:stop": self.process_list_stop,
            "process_list:kill": self.process_list_kill,
            "task:add": self.add_task,
            "task:remove": self.remove_task,
            "task:reload": self.reload_task,
            "execute:run_shell": self.execute_shell,
            "execute:stop": self.run_shell_abort,
            "execute:run_shell_abort": self.run_shell_abort,
            "node:exec_shell_single": self.exec_shell_single,
            "node:artifact_upload": self.artifact_upload,
            "node:per_proc_gpu_enable": self.per_proc_gpu_enable,
            "node:per_proc_gpu_disable": self.per_proc_gpu_disable,
            "node:per_proc_gpu_configure": self.per_proc_gpu_configure,
            "download_file:add_tasks": self.download_files,
            "file_manager:list": self.file_manager_list,
            "file_manager:read": self.file_manager_read,
            "file_manager:write": self.file_manager_write,
            "file_manager:mkdir": self.file_manager_mkdir,
            "file_manager:delete": self.file_manager_delete,
            "file_manager:rename": self.file_manager_rename,
            "file_manager:chmod": self.file_manager_chmod,
            "file_manager:upload": self.file_manager_upload,
            "remote_desktop:prepare": self.remote_desktop_prepare,
            "remote_desktop:close": self.remote_desktop_close,
            "file:deploy_bundle": self.deploy_bundle,
            "drift:collect_probe": self.collect_drift_probe,
            "node:upgrade": self.node_upgrade,
        })

    async def heartbeat_ack(self, _payload) -> None:
        self.client.acknowledge_heartbeat()

    async def dispatch(self, action: str, payload, raw_message: dict) -> bool:
        logger.debug(f"action:{action}")
        if action.startswith("plugin:"):
            return await self.dispatch_plugin(action, payload, raw_message)
        if action.startswith("docker:"):
            return await self.dispatch_docker(action, payload, raw_message)
        handler = self.actions.get(action)
        if handler is None:
            logger.error(f"Undefined action: {action}")
            return True
        if not await self.verify_if_required(action, payload, raw_message):
            return False
        try:
            await handler(payload)
        except Exception as e:
            logger.error(f"Action {action} Execute Error: {e}")
            await self._send_action_failed(action, payload, str(e))
            return True
        return True

    async def dispatch_plugin(self, action: str, payload, raw_message: dict) -> bool:
        if not self.client.safe_enabled("load_plugins", False):
            logger.warning(f"节点插件功能未启用，拒绝动作: {action}")
            return True
        if not await self.verify_if_required(action, payload, raw_message, label="插件动作"):
            return False
        if action == "plugin:sync":
            await self.plugin_sync(payload)
            return True
        if action == "plugin:uninstall":
            try:
                await self.plugin_uninstall(payload)
            except Exception as e:
                logger.error(f"Plugin action {action} Error: {e}")
                await self._send_action_failed(action, payload, str(e))
            return True
        try:
            handled = await node_plugin_manager.handle_action(action, payload)
            if not handled:
                await self._send_action_failed(action, payload, "节点插件动作被拒绝或执行失败")
        except Exception as e:
            logger.error(f"Plugin action {action} Error: {e}")
            await self._send_action_failed(action, payload, str(e))
        return True

    async def plugin_sync(self, data: object) -> None:
        """校验同步 payload，并在后台执行 bundle 安装。"""
        try:
            parsed = parse_plugin_sync(data)
        except (ValueError, SecurityError) as exc:
            logger.warning(f"节点插件同步参数非法: {exc}")
            plugin_id = str(data.get("plugin_id") or "") if isinstance(data, dict) else ""
            request_id = str(data.get("sync_request_id") or "") if isinstance(data, dict) else ""
            await self.client.websocket_send_json({
                "action": "plugin:sync:result",
                "data": {
                    "plugin_id": plugin_id,
                    "version": "",
                    "ok": False,
                    "changed": False,
                    "error": str(exc)[:1024],
                    "sync_request_id": request_id,
                },
            })
            return
        task = asyncio.create_task(self._run_plugin_sync(parsed))
        self._plugin_sync_tasks.add(task)
        task.add_done_callback(self._plugin_sync_tasks.discard)

    async def _run_plugin_sync(self, payload: PluginSyncPayload) -> None:
        """执行节点插件安装并回传结果。"""
        try:
            result = await node_plugin_manager.sync_plugin_bundle(
                payload,
                self.client,
                self.client.current_config,
            )
            response = {
                "plugin_id": result.plugin_id,
                "version": result.version,
                "sha256": result.sha256,
                "ok": True,
                "changed": result.changed,
                "sync_request_id": payload.sync_request_id,
            }
        except Exception as exc:
            logger.error(f"节点插件 {payload.plugin_id} 同步失败: {exc}")
            response = {
                "plugin_id": payload.plugin_id,
                "version": payload.version,
                "sha256": payload.sha256,
                "ok": False,
                "changed": False,
                "error": str(exc)[:1024],
                "sync_request_id": payload.sync_request_id,
            }
        await self.client.websocket_send_json({
            "action": "plugin:sync:result",
            "data": response,
        })

    async def shutdown_background_tasks(self) -> None:
        """连接关闭时取消尚未完成的插件同步任务。"""
        tasks = tuple(self._plugin_sync_tasks)
        self._plugin_sync_tasks.clear()
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        system_tasks = tuple(self._system_operation_tasks)
        self._system_operation_tasks.clear()
        for task in system_tasks:
            if not task.done():
                task.cancel()
        if system_tasks:
            await asyncio.gather(*system_tasks, return_exceptions=True)
        maintenance_tasks = tuple(self._system_maintenance_tasks)
        self._system_maintenance_tasks.clear()
        for task in maintenance_tasks:
            if not task.done():
                task.cancel()
        if maintenance_tasks:
            await asyncio.gather(*maintenance_tasks, return_exceptions=True)
        management_tasks = tuple(self._system_management_tasks)
        self._system_management_tasks.clear()
        for task in management_tasks:
            if not task.done():
                task.cancel()
        if management_tasks:
            await asyncio.gather(*management_tasks, return_exceptions=True)
        follow_tasks = tuple(self._system_log_follow_tasks.values())
        self._system_log_follow_tasks.clear()
        for task in follow_tasks:
            if not task.done():
                task.cancel()
        if follow_tasks:
            await asyncio.gather(*follow_tasks, return_exceptions=True)

    async def dispatch_docker(self, action: str, payload, raw_message: dict) -> bool:
        if not await self.verify_if_required(action, payload, raw_message, label="Docker动作"):
            return False
        try:
            await self.docker_manager_action(action, payload)
        except Exception as e:
            logger.error(f"Docker action {action} Error: {e}")
            await self._send_action_failed(action, payload, str(e))
        return True

    async def verify_if_required(self, action: str, payload, raw_message: dict, label: str = "关键动作") -> bool:
        if not needs_signature(action):
            return True
        sign_data = raw_message.get("_sign")
        if not sign_data:
            logger.warning(f"{label}缺少签名: {action}")
            await self.client.close_current_ws(code=3001)
            return False
        if not verify_signature(self.client.node_token(), action, payload or {}, sign_data):
            logger.warning(f"{label}签名验证失败: {action}")
            await self.client.close_current_ws(code=3001)
            return False
        return True

    async def _send_action_failed(self, action: str, payload, error: str) -> None:
        """handler 异常时回送错误给 Panel，避免 Panel 端 pending request 等到 TTL 超时。

        透传 payload 中的 request_id（若存在），Panel 端可据此 resolve pending result。
        错误消息做长度截断，避免异常堆栈刷爆 WebSocket 带宽。
        """
        try:
            request_id = ""
            if isinstance(payload, dict):
                request_id = str(payload.get("request_id") or "")
            await self.client.websocket_send_json({
                "action": "error:action_failed",
                "data": {
                    "request_id": request_id,
                    "action": action,
                    "ok": False,
                    "error": error[:1024],
                },
            })
        except Exception as exc:
            logger.error(f"回送 action_failed 失败({action}): {exc}")

    async def close(self, payload=None):
        logger.info("Close......")
        if self.client.services and self.client.services.scheduler.state != 0:
            self.client.services.scheduler.shutdown(wait=False)
        await stop_get_process_list()
        await self.client.close_current_ws()

    async def init_node_config(self, payload=None):
        logger.debug("Init node config....")
        await update_node_info(self.client)
        node_config = payload if isinstance(payload, dict) else {}
        self.client.node_config = node_config
        command_policy = self.client.command_policy(node_config)
        if self.client.services:
            self.client.services.set_command_policy(command_policy)
        await self.start_node_usage_upload_task()
        if self.client.safe_enabled("execute_command", False) and self.client.services:
            self.client.services.shell_task.init_task_list(node_config.get("task"))
        logger.info("node ready!")

    async def system_operation(self, payload=None):
        try:
            parsed = parse_system_operation(payload)
        except (ValueError, SecurityError) as exc:
            logger.warning(f"拒绝非法系统操作: {exc}")
            return
        if not self.client.safe_enabled("system_operation", False):
            await self._send_system_operation_result(parsed.request_id, "failed", "SYSTEM_OPERATION_DISABLED", "节点未启用系统操作")
            return
        # 先 ACK 再执行：重启/关机可能立即中断控制连接，Panel 依赖此回执开始跟踪。
        await self._send_system_operation_result(parsed.request_id, "accepted")
        task = asyncio.create_task(self._execute_system_operation(parsed.request_id, parsed.operation))
        self._system_operation_tasks.add(task)
        task.add_done_callback(self._system_operation_tasks.discard)

    async def _execute_system_operation(self, request_id: str, operation: str) -> None:
        try:
            # 此回执紧邻固定执行器调用；仅 ACK 不足以证明节点已开始执行电源操作。
            await self._send_system_operation_result(request_id, "executing")
            await SystemOperationExecutor().execute(operation)
        except SystemOperationExecutionError as exc:
            await self._send_system_operation_result(request_id, "failed", "SYSTEM_OPERATION_FAILED", str(exc))

    async def _send_system_operation_result(self, request_id: str, status: str, error_code: str = "", error_message: str = "") -> None:
        data = {"request_id": request_id, "status": status}
        if error_code:
            data["error_code"] = error_code
            data["error_message"] = error_message[:512]
        await self.client.websocket_send_json({"action": "panel:system_operation_result", "data": data})

    async def system_maintenance(self, payload=None):
        """启动受控系统维护；只接受白名单 operation 与包标识。"""
        try:
            parsed = parse_system_maintenance(payload)
        except (ValueError, SecurityError) as exc:
            logger.warning(f"拒绝非法系统维护操作: {exc}")
            return
        if parsed.request_id in self._cancelled_maintenance_requests:
            await self._send_system_maintenance_result(parsed.request_id, "cancelled", "CANCELLED", "维护任务已在启动前取消")
            return
        if not self.client.safe_enabled("system_maintenance", False):
            await self._send_system_maintenance_result(parsed.request_id, "failed", "SYSTEM_MAINTENANCE_DISABLED", "节点未启用系统维护")
            return
        profile = detect_system_profile()
        preflight = await _run_maintenance_preflight(self._system_maintenance, profile, parsed.operation)
        if not bool(preflight["ok"]):
            await self._send_system_maintenance_result(
                parsed.request_id, "failed", "PRECHECK_FAILED", "系统维护预检未通过", preflight=preflight,
            )
            return
        await self._send_system_maintenance_progress(parsed.request_id, {"phase": "accepted", "profile": profile.to_data(), "preflight": preflight})
        task = asyncio.create_task(self._execute_system_maintenance(parsed, profile))
        self._system_maintenance_tasks.add(task)
        task.add_done_callback(self._system_maintenance_tasks.discard)

    async def system_maintenance_cancel(self, payload=None):
        try:
            parsed = parse_system_maintenance_cancel(payload)
        except (ValueError, SecurityError) as exc:
            logger.warning(f"拒绝非法系统维护取消请求: {exc}")
            return
        self._cancelled_maintenance_requests[parsed.request_id] = time.time() + MAINTENANCE_CANCEL_TOMBSTONE_TTL_SECONDS
        self._cancelled_maintenance_requests.move_to_end(parsed.request_id)
        while len(self._cancelled_maintenance_requests) > MAINTENANCE_CANCEL_TOMBSTONE_LIMIT:
            self._cancelled_maintenance_requests.popitem(last=False)
        _save_maintenance_cancel_tombstones(self._cancelled_maintenance_requests)
        await self._system_maintenance.cancel(parsed.request_id)
        await self._send_system_maintenance_progress(parsed.request_id, {"phase": "cancelling"})

    async def system_management_probe(self, payload=None):
        if payload is not None and (not isinstance(payload, dict) or set(payload) - {"refresh"} or not isinstance(payload.get("refresh", False), bool)):
            logger.warning("拒绝非法系统管理能力探测请求")
            return
        if not (self.client.safe_enabled("system_service_management", False) or self.client.safe_enabled("system_firewall_management", False)):
            return
        report = self._system_management.probe.detect(refresh=bool(isinstance(payload, dict) and payload.get("refresh")))
        await self.client.websocket_send_json({"action": "panel:system_management_capabilities", "data": report.to_data()})

    async def recover_system_management_rollbacks(self) -> None:
        try:
            outcomes = await self._system_management.recover_expired_rollbacks()
        except Exception as exc:
            logger.error(f"系统管理防火墙回滚恢复失败: {exc}")
            return
        for request_id, outcome in outcomes:
            if outcome == "rollback_failed":
                logger.error(f"防火墙回滚恢复失败 request_id={request_id}")
                await self._send_system_management_result(request_id, {
                    "request_id": request_id, "ok": False, "operation": "rollback",
                    "error_code": "rollback_failed", "message": "Agent 重启后的防火墙快照恢复失败",
                })
            else:
                logger.warning(f"已恢复过期防火墙快照 request_id={request_id}")

    async def storage_inventory_collect(self, payload=None):
        try:
            result = await self._storage_actions.collect_inventory(payload)
        except (StorageError, ValueError, OSError) as exc:
            request_id = payload.get("request_id") if isinstance(payload, dict) else ""
            await self.client.websocket_send_json({"action": "panel:storage_inventory_result", "data": {
                "request_id": str(request_id or ""), "ok": False,
                "error_code": getattr(exc, "code", "storage_inventory_failed"),
                "message": str(exc)[:512],
            }})
            return
        await self.client.websocket_send_json({"action": "panel:storage_inventory_result", "data": {"ok": True, "data": result}})

    async def storage_operation(self, payload=None):
        result = await self._storage_actions.execute_operation(payload)
        await self.client.websocket_send_json({"action": "panel:storage_operation_result", "data": result})

    async def storage_config_set(self, payload=None):
        result = await self._storage_actions.set_data_root(payload)
        await self.client.websocket_send_json({"action": "panel:storage_config_result", "data": result})

    async def storage_config_receipt_query(self, payload=None):
        """返回切根回执，供面板重连后按 request_id 对账。

        只读查询：给定 ``request_id`` 返回该条回执；未给定则返回全部
        （有界，最多 ``_RECEIPT_LIMIT`` 条）。不触发任何切换。

        payload 必须做闭集校验：这是 panel→node 的 critical action，
        未校验的自由字典会被任意字段注入。
        """
        from node_agent.services.system_storage.gate import list_receipts, read_receipt

        # 与其它存储 action 一致地受 safe_flag 门控：关闭 storage_config 的
        # 节点不应暴露历史切根信息。
        if not self._storage_config().get("storage_config", False):
            await self.client.websocket_send_json({
                "action": "panel:storage_config_receipt_result",
                "data": {
                    "request_id": "",
                    "ok": False,
                    "error_code": "permission_denied",
                    "message": "节点未启用存储配置能力",
                    "receipts": [],
                },
            })
            return

        request_id = ""
        if payload is not None:
            if not isinstance(payload, dict):
                await self.client.websocket_send_json({
                    "action": "panel:storage_config_receipt_result",
                    "data": {
                        "request_id": "",
                        "ok": False,
                        "error_code": "invalid_parameter",
                        "message": "payload 必须是对象",
                        "receipts": [],
                    },
                })
                return
            unknown = set(payload) - {"request_id"}
            if unknown:
                await self.client.websocket_send_json({
                    "action": "panel:storage_config_receipt_result",
                    "data": {
                        "request_id": "",
                        "ok": False,
                        "error_code": "invalid_parameter",
                        "message": f"未知字段: {sorted(unknown)}",
                        "receipts": [],
                    },
                })
                return
            # 不能用 `or ""`：False/0/[] 会被吞成空串，进而被当成"查全部"。
            # 缺省（键不存在）才允许为空。
            raw_id = payload.get("request_id", "")
            if not isinstance(raw_id, str):
                await self.client.websocket_send_json({
                    "action": "panel:storage_config_receipt_result",
                    "data": {
                        "request_id": "",
                        "ok": False,
                        "error_code": "invalid_parameter",
                        "message": "request_id 必须是字符串",
                        "receipts": [],
                    },
                })
                return
            request_id = raw_id.strip()[:64]
        if request_id:
            receipt = read_receipt(request_id)
            receipts = [receipt] if receipt else []
        else:
            receipts = list_receipts()
        # 报文上限：回执条目可能带 detail，无上限会把一条 WS 消息撑爆。
        # 按 `_RECEIPT_LIMIT` 截断，保证单条消息大小可预期。
        from node_agent.services.system_storage.gate import _RECEIPT_LIMIT

        if len(receipts) > _RECEIPT_LIMIT:
            receipts = receipts[-_RECEIPT_LIMIT:]
        await self.client.websocket_send_json({
            "action": "panel:storage_config_receipt_result",
            "data": {
                "request_id": request_id,
                "ok": True,
                "receipts": receipts,
            },
        })

    async def storage_credential_put(self, payload=None):
        result = await self._storage_actions.put_credential(payload)
        await self.client.websocket_send_json({"action": "panel:storage_credential_result", "data": result})

    async def system_user_query(self, payload=None):
        """只读枚举节点系统用户（与受管用户合并）。"""
        if not self.client.safe_enabled("system_user_manage", False):
            await self.client.websocket_send_json({"action": "panel:system_user_query_result", "data": {
                "request_id": str((payload or {}).get("request_id") or "") if isinstance(payload, dict) else "",
                "ok": False,
                "error_code": "permission_denied",
                "message": "节点未启用系统用户管理能力",
                "users": [],
                "total": 0,
            }})
            return
        from node_agent.services.system_users.actions import handle_query

        result = await asyncio.to_thread(
            handle_query, payload, config_getter=self.client.current_config,
        )
        await self.client.websocket_send_json({
            "action": "panel:system_user_query_result",
            "data": result.to_data(),
        })

    async def system_user_manage(self, payload=None):
        """执行受管用户的创建 / 修改 / 删除 / 批量清理。"""
        request_id = str(payload.get("request_id") or "") if isinstance(payload, dict) else ""
        operation = str(payload.get("operation") or "") if isinstance(payload, dict) else ""
        if not self.client.safe_enabled("system_user_manage", False):
            await self.client.websocket_send_json({"action": "panel:system_user_manage_result", "data": {
                "request_id": request_id, "ok": False, "operation": operation,
                "error_code": "permission_denied", "message": "节点未启用系统用户管理能力",
            }})
            return
        from node_agent.services.system_users.actions import handle_manage

        result = await asyncio.to_thread(
            handle_manage, payload, config_getter=self.client.current_config,
        )
        await self.client.websocket_send_json({
            "action": "panel:system_user_manage_result",
            "data": result.to_data(),
        })

    async def system_user_reconcile(self) -> None:
        """节点启动后对齐注册表与系统账户（幂等）。"""
        from node_agent.services.system_users import UserGarbageCollector
        from node_agent.services.system_users.actions import _service_from_config

        collector = UserGarbageCollector(
            _service_from_config(self.client.current_config),
            active_workloads=self._active_workload_ids,
        )
        report = await asyncio.to_thread(collector.reconcile_on_start)
        if report.get("orphaned_records") or report.get("adopted_accounts"):
            logger.warning(
                "受管用户启动恢复: 孤儿记录 "
                f"{len(report.get('orphaned_records') or ())} 项, "
                f"收编账户 {len(report.get('adopted_accounts') or ())} 项"
            )

    async def system_user_gc(self) -> None:
        """按 tag 策略回收空闲/孤儿临时用户。"""
        from node_agent.services.system_users import UserGarbageCollector
        from node_agent.services.system_users.actions import _service_from_config

        collector = UserGarbageCollector(
            _service_from_config(self.client.current_config),
            active_workloads=self._active_workload_ids,
        )
        report = await asyncio.to_thread(collector.run_once)
        if report.error:
            logger.warning(f"受管用户 GC 未完成: {report.error}")

    async def storage_reclaim(self, payload=None):
        """按设置执行一次工作区回收；由节点内部周期任务调用。"""
        try:
            report = await self._storage_actions.reclaim(payload or {})
        except Exception as exc:  # noqa: BLE001 - 回收失败不能拖垮节点
            logger.warning(f"工作区回收失败: {type(exc).__name__}: {exc}")
            return
        if int(report.get("removed") or 0) > 0:
            logger.info(
                f"工作区回收完成: 删除 {report['removed']} 项, "
                f"释放 {report['freed_bytes']} 字节, 跳过活动 {report['skipped_active']} 项"
            )

    async def docker_builder_prune(self, payload=None):
        """清理 buildx 构建缓存；只按保留体积裁剪，不触碰镜像。"""
        request_id = str(payload.get("request_id") or "") if isinstance(payload, dict) else ""
        if not self.client.safe_enabled("docker_manager", False):
            await self.client.websocket_send_json({"action": "panel:docker_builder_prune_result", "data": {
                "request_id": request_id, "ok": False,
                "error_code": "permission_denied", "message": "节点未启用 Docker 管理能力",
            }})
            return
        try:
            from node_agent.services.docker import DockerService

            service = DockerService(self.client, safe_config_getter=self.client.current_config)
            build_result = await asyncio.to_thread(
                service._execute, "system", "build_prune", payload if isinstance(payload, dict) else {},
            )
            image_result = await asyncio.to_thread(
                service._execute, "system", "prune_ephemeral_images",
                payload if isinstance(payload, dict) else {},
            )
            await self.client.websocket_send_json({"action": "panel:docker_builder_prune_result", "data": {
                "request_id": request_id, "ok": True,
                "result": {"build_cache": build_result, "images": image_result},
            }})
        except Exception as exc:  # noqa: BLE001 - 统一转成结构化错误回传
            await self.client.websocket_send_json({"action": "panel:docker_builder_prune_result", "data": {
                "request_id": request_id, "ok": False,
                "error_code": "docker_builder_prune_failed", "message": str(exc)[:512],
            }})

    def _active_workload_ids(self) -> tuple[str, ...]:
        """收集数据根下仍在被使用（不可回收）的 resource ID。

        用三层判据叠加，任一命中即视为活动：

        1. **运行时登记**：宿主内已构造的运行时实例显式报告的在跑工作负载；
        2. **进程表**：进程 cwd 或打开的句柄落在 ``<root>/<owner>/<scope>/<resource>``；
        3. **写入活跃度**：目录 mtime 在近期内变化（兜底 cwd 不可见的情形）。

        单靠进程表会漏报——权限受限时 ``open_files`` 常为空，且进程可能用绝对
        路径访问而不把 cwd 设在该目录。回收要在扫描时求值，不能缓存。
        """
        try:
            from node_agent.plugins.runtime_port import _resolve_data_root
        except ImportError:
            return ()
        root = _resolve_data_root(self.client.current_config)
        if not root.is_dir():
            return ()
        found: list[str] = []
        found.extend(self._registered_active_workloads())
        found.extend(self._process_active_workloads(root))
        found.extend(self._recently_written_resources(root))
        return tuple(dict.fromkeys(found))

    def _registered_active_workloads(self) -> tuple[str, ...]:
        """读取已登记运行时实例报告的在跑工作负载。

        运行时由 ``plugin_manager`` 在加载插件时登记到 ``StorageActions``；
        这里从同一张注册表读，而不是自持一张表——自持的表没有任何填充点，
        会让"活动排空"永远看到空集，从而在仍有任务写入时开始迁移。
        """
        active: list[str] = []
        for runtime in self._storage_actions.registered_runtimes():
            try:
                active.extend(str(item) for item in runtime.active_workload_ids())
            except Exception as exc:  # noqa: BLE001 - 单实例异常不影响整体
                logger.warning(f"读取运行时活动负载失败: {type(exc).__name__}: {exc}")
        return tuple(active)

    def _process_active_workloads(self, root: Path) -> tuple[str, ...]:
        """按进程 cwd / 打开句柄识别活动 resource。"""
        active: list[str] = []
        try:
            import psutil
        except ImportError:
            return ()
        for process in psutil.process_iter(["cwd"]):
            paths: list[str] = []
            try:
                cwd = process.info.get("cwd")
                if cwd:
                    paths.append(str(cwd))
                # open_files 在权限受限时常为空，拿不到就跳过，不阻断其它判据。
                for handle in process.open_files():
                    candidate = str(getattr(handle, "path", "") or "")
                    if candidate:
                        paths.append(candidate)
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
            for raw in paths:
                resource = _resource_from_path(root, raw)
                if resource:
                    active.append(resource)
        return tuple(active)

    def _recently_written_resources(self, root: Path, *, window_seconds: int = 300) -> tuple[str, ...]:
        """按最近写入时间兜底识别活动 resource。

        进程 cwd/句柄都拿不到时（容器、受限权限），近期仍在变化的目录
        也有很大可能正被使用。窗口取 5 分钟，宁可多保护也不误删。
        """
        import time

        cutoff = time.time() - window_seconds
        active: list[str] = []
        for scope in ("workload", "cache", "retained"):
            try:
                from node_agent.services.system_storage.data_root import _iter_scope_dirs
            except ImportError:
                return ()
            for scope_dir in _iter_scope_dirs(root, scope):
                try:
                    children = list(scope_dir.iterdir())
                except OSError:
                    continue
                for child in children:
                    try:
                        if child.is_dir() and child.stat().st_mtime >= cutoff:
                            active.append(child.name)
                    except OSError:
                        continue
        return tuple(active)

    def _persist_node_config(self, section: str, key: str, value: object) -> None:
        """把节点配置写回 config.toml；由节点配置单例提供持久化。"""
        from utils.config import config as node_config

        instance = node_config()
        instance.set_section_value(section, key, value)

    def _storage_config(self) -> dict[str, object]:
        config = self.client.current_config() or {}
        safe = config.get("safe") or {}
        runtime = config.get("plugin_runtime") or {}
        merged: dict[str, object] = {
            "node_token": str((config.get("server") or {}).get("client_token") or ""),
            "storage_credential_path": str(runtime.get("storage_credential_path") or ""),
            "data_root": str(runtime.get("data_root") or ""),
        }
        for key in ("storage_inventory", "storage_manage", "storage_destructive", "storage_config"):
            merged[key] = bool(safe.get(key, key == "storage_inventory"))
        for key in (
            "node_quota_gb", "workload_ttl_hours", "cache_ttl_hours",
            "retained_ttl_days", "gc_interval_minutes", "min_free_percent",
            "docker_prune_enabled", "docker_prune_threshold_percent", "docker_builder_cache_gb",
            # 排空等待时长：漏进白名单会让 StorageActions 永远读到 None
            # 而退回硬编码 30 秒，配置项等于不存在。
            "storage_drain_timeout_seconds",
        ):
            if key in runtime:
                merged[key] = runtime[key]
        return merged

    async def system_management(self, payload=None):
        try:
            operation = ManagementOperation.from_data(payload)
        except ManagementError as exc:
            logger.warning(f"拒绝非法系统管理请求: {exc.message}")
            return
        safe_flag = "system_service_management" if operation.domain == "service" else "system_firewall_management"
        if not self.client.safe_enabled(safe_flag, False):
            await self._send_system_management_result(operation.request_id, {"request_id": operation.request_id, "ok": False, "error_code": "permission_denied", "message": "节点未启用该受控系统管理能力"})
            return
        task = asyncio.create_task(self._execute_system_management(operation))
        self._system_management_tasks.add(task)
        task.add_done_callback(self._system_management_tasks.discard)

    async def network_diagnose(self, payload=None):
        try:
            parsed = parse_network_diagnose(payload)
            if not self.client.safe_enabled("network_diagnose", False):
                await self.client.websocket_send_json({"action": "panel:network_diagnose_result", "data": {"request_id": parsed.request_id, "ok": False, "error_code": "PERMISSION_DENIED", "error": "节点未启用网络诊断能力"}})
                return
            result = await asyncio.to_thread(execute_network_diagnostic, DiagnosticRequest(
                kind=parsed.kind, target=parsed.target, port=parsed.port, timeout_seconds=parsed.timeout_seconds,
                panel_time_unix_ms=parsed.panel_time_unix_ms,
            ), config=self.client.current_config())
            await self.client.websocket_send_json({"action": "panel:network_diagnose_result", "data": {"request_id": parsed.request_id, "ok": True, "result": result}})
        except Exception as exc:
            request_id = payload.get("request_id") if isinstance(payload, dict) else ""
            await self.client.websocket_send_json({"action": "panel:network_diagnose_result", "data": {"request_id": str(request_id or ""), "ok": False, "error_code": "NETWORK_DIAGNOSE_FAILED", "error": str(exc)[:512]}})

    async def diagnostic_collect(self, payload=None):
        try:
            parsed = parse_diagnostic_collect(payload)
            if not self.client.safe_enabled("diagnostic_collect", False):
                await self.client.websocket_send_json({"action": "panel:diagnostic_collect_result", "data": {"request_id": parsed.request_id, "ok": False, "error_code": "PERMISSION_DENIED", "error": "节点未启用诊断采集能力"}})
                return
            local_path, size_bytes = await asyncio.to_thread(collect_diagnostic, DiagnosticCollectionRequest(parsed.request_id, parsed.template))
            await self.client.websocket_send_json({"action": "panel:diagnostic_collect_result", "data": {"request_id": parsed.request_id, "ok": True, "local_path": local_path, "size_bytes": size_bytes}})
        except (ValueError, OSError) as exc:
            request_id = payload.get("request_id") if isinstance(payload, dict) else ""
            await self.client.websocket_send_json({"action": "panel:diagnostic_collect_result", "data": {"request_id": str(request_id or ""), "ok": False, "error_code": "DIAGNOSTIC_COLLECT_FAILED", "error": str(exc)[:512]}})

    async def system_log_query(self, payload=None):
        try:
            parsed = parse_system_log_query(payload)
            if not self.client.safe_enabled("system_log_query", False):
                await self.client.websocket_send_json({"action": "panel:system_log_query_result", "data": {"request_id": parsed.request_id, "ok": False, "error_code": "PERMISSION_DENIED", "error": "节点未启用系统日志查询能力"}})
                return
            result = await asyncio.to_thread(query_logs, SystemLogQuery(parsed.source, parsed.since_minutes, parsed.limit, parsed.service_id, parsed.contains, parsed.severity))
            await self.client.websocket_send_json({"action": "panel:system_log_query_result", "data": {"request_id": parsed.request_id, "ok": True, "result": result}})
        except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
            request_id = payload.get("request_id") if isinstance(payload, dict) else ""
            await self.client.websocket_send_json({"action": "panel:system_log_query_result", "data": {"request_id": str(request_id or ""), "ok": False, "error_code": "SYSTEM_LOG_QUERY_FAILED", "error": str(exc)[:512]}})

    async def system_log_follow(self, payload=None):
        try:
            parsed = parse_system_log_follow(payload)
        except (ValueError, SecurityError) as exc:
            logger.warning(f"拒绝非法日志跟随请求: {exc}")
            return
        if not self.client.safe_enabled("system_log_follow", False):
            await self.client.websocket_send_json({"action": "panel:system_log_follow_result", "data": {"request_id": parsed.request_id, "status": "failed", "error_code": "PERMISSION_DENIED", "error": "节点未启用系统日志跟随能力"}})
            return
        if parsed.request_id in self._system_log_follow_tasks:
            return
        task = asyncio.create_task(self._execute_system_log_follow(parsed))
        self._system_log_follow_tasks[parsed.request_id] = task
        task.add_done_callback(lambda _: self._system_log_follow_tasks.pop(parsed.request_id, None))

    async def system_log_follow_stop(self, payload=None):
        try:
            request_id = parse_system_log_follow_stop(payload)
        except (ValueError, SecurityError) as exc:
            logger.warning(f"拒绝非法停止日志跟随请求: {exc}")
            return
        task = self._system_log_follow_tasks.get(request_id)
        if task is not None and not task.done():
            task.cancel()

    async def _execute_system_log_follow(self, parsed):
        status, error_code, error = "completed", "", ""
        try:
            await self.client.websocket_send_json({"action": "panel:system_log_follow_started", "data": {"request_id": parsed.request_id}})
            request = SystemLogQuery(parsed.source, 1, 1000, parsed.service_id, parsed.contains)
            async for sequence, entry in follow_logs(request, max_seconds=parsed.max_seconds):
                await self.client.websocket_send_json({"action": "panel:system_log_follow_entry", "data": {"request_id": parsed.request_id, "sequence": sequence, "entry": entry}})
        except asyncio.CancelledError:
            status = "stopped"
        except Exception as exc:
            status, error_code, error = "failed", "SYSTEM_LOG_FOLLOW_FAILED", str(exc)[:512]
        finally:
            await self.client.websocket_send_json({"action": "panel:system_log_follow_result", "data": {"request_id": parsed.request_id, "status": status, "error_code": error_code, "error": error}})

    async def _collect_inventory_once(self, *, collection_kind: str, request_id: str, collector, args: tuple[object, ...]) -> dict[str, object]:
        """在短期重放窗口内复用同一只读清单结果，避免重复事件重复探测节点。"""
        now = time.monotonic()
        key = (collection_kind, request_id)
        for expired_key, (expires_at, _result) in tuple(self._inventory_collection_results.items()):
            if expires_at <= now:
                self._inventory_collection_results.pop(expired_key)
        cached = self._inventory_collection_results.get(key)
        if cached is not None:
            self._inventory_collection_results.move_to_end(key)
            return cached[1]
        task = self._inventory_collection_tasks.get(key)
        if task is None:
            task = asyncio.create_task(asyncio.to_thread(collector, *args))
            self._inventory_collection_tasks[key] = task
        try:
            result = await asyncio.shield(task)
        finally:
            if task.done():
                self._inventory_collection_tasks.pop(key, None)
        if not isinstance(result, dict):
            raise ValueError("节点清单结果格式非法")
        self._inventory_collection_results[key] = (time.monotonic() + 300.0, result)
        self._inventory_collection_results.move_to_end(key)
        while len(self._inventory_collection_results) > 32:
            self._inventory_collection_results.popitem(last=False)
        return result

    async def inventory_collect(self, payload=None):
        try:
            parsed = parse_inventory_collect(payload)
            if not self.client.safe_enabled("inventory_collect", False):
                await self.client.websocket_send_json({"action": "panel:inventory_collect_result", "data": {"request_id": parsed.request_id, "ok": False, "error_code": "PERMISSION_DENIED", "error": "节点未启用清单采集能力"}})
                return
            result = await self._collect_inventory_once(
                collection_kind="hardware", request_id=parsed.request_id,
                collector=collect_inventory, args=(self.client.current_config(),),
            )
            await self.client.websocket_send_json({"action": "panel:inventory_collect_result", "data": {"request_id": parsed.request_id, "ok": True, "result": result}})
        except (ValueError, OSError) as exc:
            request_id = payload.get("request_id") if isinstance(payload, dict) else ""
            await self.client.websocket_send_json({"action": "panel:inventory_collect_result", "data": {"request_id": str(request_id or ""), "ok": False, "error_code": "INVENTORY_COLLECT_FAILED", "error": str(exc)[:512]}})

    async def package_inventory_collect(self, payload=None):
        try:
            parsed = parse_package_inventory_collect(payload)
            if not self.client.safe_enabled("package_inventory_collect", False):
                await self.client.websocket_send_json({"action": "panel:package_inventory_collect_result", "data": {"request_id": parsed.request_id, "ok": False, "error_code": "PERMISSION_DENIED", "error": "节点未启用软件包清单采集能力"}})
                return
            result = await self._collect_inventory_once(
                collection_kind="packages", request_id=parsed.request_id,
                collector=collect_package_inventory, args=(),
            )
            await self.client.websocket_send_json({"action": "panel:package_inventory_collect_result", "data": {"request_id": parsed.request_id, "ok": True, "result": result}})
        except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
            request_id = payload.get("request_id") if isinstance(payload, dict) else ""
            await self.client.websocket_send_json({"action": "panel:package_inventory_collect_result", "data": {"request_id": str(request_id or ""), "ok": False, "error_code": "PACKAGE_INVENTORY_COLLECT_FAILED", "error": str(exc)[:512]}})

    async def gpu_health_collect(self, payload=None):
        try:
            parsed = parse_gpu_health_collect(payload)
            if not self.client.safe_enabled("gpu_health_collect", True):
                await self.client.websocket_send_json({"action": "panel:gpu_health_collect_result", "data": {"request_id": parsed.request_id, "ok": False, "error_code": "PERMISSION_DENIED", "error": "节点未启用 GPU 健康采集能力"}})
                return
            result = await self._collect_inventory_once(
                collection_kind="gpu_health", request_id=parsed.request_id,
                collector=collect_gpu_health, args=(),
            )
            await self.client.websocket_send_json({"action": "panel:gpu_health_collect_result", "data": {"request_id": parsed.request_id, "ok": True, "result": result}})
        except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
            request_id = payload.get("request_id") if isinstance(payload, dict) else ""
            await self.client.websocket_send_json({"action": "panel:gpu_health_collect_result", "data": {"request_id": str(request_id or ""), "ok": False, "error_code": "GPU_HEALTH_COLLECT_FAILED", "error": str(exc)[:512]}})

    async def maintenance_preview_execute(self, payload=None):
        try:
            parsed = parse_maintenance_preview_execute(payload)
            if not self.client.safe_enabled("maintenance_preview_execute", False):
                await self._send_maintenance_preview_result(parsed, ok=False, error_code="PERMISSION_DENIED", error="节点未启用维护预览执行能力")
                return
            result = await asyncio.to_thread(execute_preview_targets, parsed.targets)
            await self._send_maintenance_preview_result(parsed, ok=True, result=result.to_data())
        except (ValueError, SecurityError, OSError) as exc:
            request_id = payload.get("request_id") if isinstance(payload, dict) else ""
            preview_id = payload.get("preview_id") if isinstance(payload, dict) else ""
            snapshot_sha256 = payload.get("snapshot_sha256") if isinstance(payload, dict) else ""
            await self.client.websocket_send_json({"action": "panel:maintenance_preview_execute_result", "data": {
                "request_id": str(request_id or ""), "preview_id": str(preview_id or ""),
                "snapshot_sha256": str(snapshot_sha256 or ""), "ok": False,
                "error_code": "MAINTENANCE_PREVIEW_EXECUTE_FAILED", "error": str(exc)[:512],
            }})

    async def _send_maintenance_preview_result(self, parsed, *, ok: bool, result: dict[str, object] | None = None, error_code: str = "", error: str = "") -> None:
        data: dict[str, object] = {
            "request_id": parsed.request_id,
            "preview_id": parsed.preview_id,
            "snapshot_sha256": parsed.snapshot_sha256,
            "ok": ok,
        }
        if result is not None:
            data["result"] = result
        if error_code:
            data["error_code"] = error_code
        if error:
            data["error"] = error[:512]
        await self.client.websocket_send_json({"action": "panel:maintenance_preview_execute_result", "data": data})

    async def package_cache_preview(self, payload=None):
        try:
            parsed = parse_package_cache_preview(payload)
            if not self.client.safe_enabled("package_cache_preview", False):
                await self.client.websocket_send_json({"action": "panel:package_cache_preview_result", "data": {
                    "request_id": parsed.request_id, "ok": False, "error_code": "PERMISSION_DENIED", "error": "节点未启用包缓存预览能力",
                }})
                return
            profile = detect_system_profile()
            if not profile.package_manager:
                raise ValueError("当前节点未发现受支持的软件包管理器")
            result = await _collect_package_cache_preview_bounded(profile.package_manager)
            await self.client.websocket_send_json({"action": "panel:package_cache_preview_result", "data": {
                "request_id": parsed.request_id, "ok": True, "result": result,
            }})
        except Exception as exc:
            request_id = payload.get("request_id") if isinstance(payload, dict) else ""
            await self.client.websocket_send_json({"action": "panel:package_cache_preview_result", "data": {
                "request_id": str(request_id or ""), "ok": False,
                "error_code": "PACKAGE_CACHE_PREVIEW_FAILED", "error": str(exc)[:512],
            }})

    async def package_cache_execute(self, payload=None):
        try:
            parsed = parse_package_cache_execute(payload)
            if not self.client.safe_enabled("package_cache_execute", False):
                raise PermissionError("节点未启用包缓存执行能力")
            profile = detect_system_profile()
            if profile.package_manager != parsed.package_manager:
                raise ValueError("包管理器与冻结预览不一致")
            preflight = await _run_maintenance_preflight(self._system_maintenance, profile, "clean_package_cache")
            if not preflight.get("ok"):
                raise ValueError("包缓存清理预检未通过")
            before = await _collect_package_cache_preview_bounded(parsed.package_manager)
            if package_cache_snapshot_sha256(before) != parsed.snapshot_sha256:
                raise ValueError("包缓存资源已变化，冻结预览不再有效")
            await self._system_maintenance.execute(parsed.request_id, profile, "clean_package_cache")
            after = await _collect_package_cache_preview_bounded(parsed.package_manager)
            freed = max(0, int(before["estimated_reclaimable_bytes"]) - int(after["estimated_reclaimable_bytes"]))
            await self.client.websocket_send_json({"action": "panel:package_cache_execute_result", "data": {"request_id": parsed.request_id, "preview_id": parsed.preview_id, "snapshot_sha256": parsed.snapshot_sha256, "ok": True, "result": {"actual_freed_bytes": freed, "before_reclaimable_bytes": int(before["estimated_reclaimable_bytes"]), "after_reclaimable_bytes": int(after["estimated_reclaimable_bytes"]), "package_manager": parsed.package_manager}}})
        except Exception as exc:
            raw = payload if isinstance(payload, dict) else {}
            await self.client.websocket_send_json({"action": "panel:package_cache_execute_result", "data": {"request_id": str(raw.get("request_id") or ""), "preview_id": str(raw.get("preview_id") or ""), "snapshot_sha256": str(raw.get("snapshot_sha256") or ""), "ok": False, "error_code": "PACKAGE_CACHE_EXECUTE_FAILED", "error": str(exc)[:512]}})

    async def _execute_system_management(self, operation: ManagementOperation) -> None:
        result = await self._system_management.execute(operation, risk_confirmed=operation.risk_approved)
        await self._send_system_management_result(operation.request_id, result.to_data())

    async def _send_system_management_result(self, request_id: str, data: dict[str, object]) -> None:
        safe_data = dict(data)
        safe_data["request_id"] = request_id
        await self.client.websocket_send_json({"action": "panel:system_management_result", "data": safe_data})

    async def _execute_system_maintenance(self, parsed, profile) -> None:
        # The cancel action can land after acceptance but before this task gets
        # CPU time. Check again before any package-manager process is created.
        if parsed.request_id in self._cancelled_maintenance_requests:
            await self._send_system_maintenance_result(parsed.request_id, "cancelled", "CANCELLED", "维护任务已在执行前取消")
            return

        async def report(event: dict[str, object]) -> None:
            await self._send_system_maintenance_progress(parsed.request_id, event)

        try:
            exit_code = await self._system_maintenance.execute(
                parsed.request_id, profile, parsed.operation, packages=parsed.packages,
                query=parsed.query, package_kind=parsed.package_kind, update_ids=parsed.update_ids,
                timeout_seconds=parsed.timeout_seconds, progress=report,
            )
        except MaintenanceExecutionError as exc:
            if parsed.request_id in self._cancelled_maintenance_requests:
                await self._send_system_maintenance_result(parsed.request_id, "cancelled", "CANCELLED", "维护任务已取消")
                return
            await self._send_system_maintenance_result(parsed.request_id, "failed", exc.code, exc.message)
            return
        if parsed.request_id in self._cancelled_maintenance_requests:
            await self._send_system_maintenance_result(parsed.request_id, "cancelled", "CANCELLED", "维护任务已取消")
            return
        structured_result = self._system_maintenance.take_structured_result(parsed.request_id)
        structured_reboot = bool(structured_result.get("reboot_required", False)) if structured_result else False
        await self._send_system_maintenance_result(
            parsed.request_id, "succeeded", exit_code=exit_code,
            reboot_required=structured_reboot or self._system_maintenance.reboot_required(profile),
            result=structured_result,
        )

    async def _send_system_maintenance_progress(self, request_id: str, event: dict[str, object]) -> None:
        data = {"request_id": request_id, **event}
        await self.client.websocket_send_json({"action": "panel:system_maintenance_progress", "data": data})

    async def _send_system_maintenance_result(self, request_id: str, status: str, error_code: str = "", error_message: str = "", *, exit_code: int | None = None, preflight: dict[str, object] | None = None, reboot_required: bool = False, result: dict[str, object] | None = None) -> None:
        data: dict[str, object] = {"request_id": request_id, "status": status}
        if error_code:
            data["error_code"] = error_code
            data["error_message"] = error_message[:512]
        if exit_code is not None:
            data["exit_code"] = exit_code
        if preflight is not None:
            data["preflight"] = preflight
        if result is not None:
            data["result"] = result
        if reboot_required:
            data["reboot_required"] = True
        await self.client.websocket_send_json({"action": "panel:system_maintenance_result", "data": data})

    async def terminal_create_session(self, payload=None):
        try:
            parsed = parse_terminal_create_session(payload)
        except (ValueError, SecurityError) as e:
            logger.warning(f"终端创建会话参数非法: {e}")
            return
        password = self.decrypt_terminal_password(payload if isinstance(payload, dict) else {})
        if not self.client.safe_enabled("connect_terminal", False):
            await self.client.websocket_send_json({
                "action": "safe:Terminal_not_enabled",
                "msg": "终端连接未启用",
                "data": {"index": parsed.index},
            })
            return
        session_uuid, login_status = self.client.services.tty.create_session(
            parsed.host,
            parsed.port,
            parsed.username,
            password,
            self.client.safe_enabled("allow_unknown_ssh_host", False),
        )
        if login_status:
            logger.debug(f"inti tty succeed; session uuid: {session_uuid}")
            await self.client.websocket_send_json({
                "action": "terminal:return_session",
                "data": {"uuid": session_uuid, "index": parsed.index},
            })
            # 多通道模式：按需打开终端通道
            if hasattr(self.client, "open_terminal_channel"):
                await self.client.open_terminal_channel(str(session_uuid))
            self.client.services.tty.terminal_output(session_uuid, self.client)
            return
        await self.client.websocket_send_json({
            "action": "terminal:login_failed",
            "data": {"index": parsed.index},
        })

    async def terminal_close_session(self, payload=None):
        try:
            parsed = parse_terminal_close(payload)
        except (ValueError, SecurityError) as e:
            logger.warning(f"终端关闭会话参数非法: {e}")
            return
        self.client.services.tty.close_session(parsed.uuid)

    async def terminal_input(self, payload=None):
        try:
            parsed = parse_terminal_input(payload)
        except (ValueError, SecurityError) as e:
            logger.warning(f"终端输入参数非法: {e}")
            return
        self.client.services.tty.send_command(parsed.uuid, parsed.command)

    async def terminal_resize(self, payload=None):
        try:
            parsed = parse_terminal_resize(payload)
        except (ValueError, SecurityError) as e:
            logger.warning(f"终端resize参数非法: {e}")
            return
        self.client.services.tty.resize(parsed.uuid, parsed.cols, parsed.rows)

    async def process_list_start(self, payload=None):
        if self.client.safe_enabled("process_list", False):
            await start_get_process_list(self.client)

    async def process_list_stop(self, payload=None):
        await stop_get_process_list()

    async def process_list_kill(self, payload=None):
        if not self.client.safe_enabled("process_kill", False):
            return
        try:
            parsed = parse_process_kill(payload)
        except (ValueError, SecurityError) as e:
            logger.warning(f"拒绝非法进程终止请求: {e}")
            return
        if parsed.pid:
            await kill_process(parsed.pid, parsed.tree_mode)

    async def start_node_usage_upload_task(self):
        scheduler = self.client.services.scheduler
        # 如果 scheduler 已在运行（上一轮循环未清理），先移除旧 job 再重新添加
        if scheduler.state != 0:
            try:
                scheduler.remove_all_jobs()
            except Exception:
                pass
        scheduler.add_job(
            update_node_usage,
            "interval",
            seconds=coerce_int(self.client.node_config.get("upload_data_interval"), 5, minimum=5, maximum=3600),
            args=[self.client],
        )
        if scheduler.state == 0:
            scheduler.start()

    async def add_task(self, data):
        if self.client.safe_enabled("execute_command", False):
            self.client.services.shell_task.add_task(data)

    async def remove_task(self, data):
        if self.client.safe_enabled("execute_command", False):
            self.client.services.shell_task.remove_task(data)

    async def reload_task(self, data):
        if self.client.safe_enabled("execute_command", False):
            self.client.services.shell_task.reload_task(data)

    async def execute_shell(self, data):
        if not self.client.safe_enabled("execute_command", False):
            return
        try:
            parsed = parse_execute_shell(data)
        except (ValueError, SecurityError) as e:
            logger.warning(f"拒绝非法命令执行任务: {e}")
            return
        # 多通道模式：按需打开命令通道
        if hasattr(self.client, "open_command_channel"):
            await self.client.open_command_channel(str(parsed.task_uuid))
        self.client.services.shell_execute.executeShellCommand(
            parsed.task_uuid,
            self.client.resolve_exec_path(parsed.base_path),
            parsed.shell,
            parsed.request_id,
        )

    async def run_shell_abort(self, data):
        if not self.client.safe_enabled("execute_command", False):
            return
        try:
            parsed = parse_run_shell_abort(data)
        except (ValueError, SecurityError) as e:
            logger.warning(f"拒绝非法命令中止请求: {e}")
            return
        self.client.services.shell_execute.abort_command(parsed.task_uuid)

    async def exec_shell_single(self, data):
        if not self.client.safe_enabled("execute_command", False):
            logger.warning("节点命令执行未启用，拒绝 node:exec_shell_single")
            return
        try:
            parsed = parse_exec_shell_single(data)
        except (ValueError, SecurityError) as e:
            logger.warning(f"拒绝非法单节点命令: {e}")
            return
        await self.client.services.exec_shell_single.execute(
            request_id=parsed.request_id,
            shell=parsed.shell,
            base_path=parsed.base_path,
            timeout_seconds=parsed.timeout_seconds,
            capture_stdout=parsed.capture_stdout,
            max_output_lines=parsed.max_output_lines,
        )

    async def artifact_upload(self, data):
        if not self.client.safe_enabled("artifact_upload", False):
            logger.warning("节点 artifact_upload 未启用，拒绝 node:artifact_upload")
            return
        try:
            parsed = parse_artifact_upload(data)
        except (ValueError, SecurityError) as e:
            logger.warning(f"拒绝非法 artifact 上传请求: {e}")
            return
        await self.client.services.artifact_upload.upload(
            request_id=parsed.request_id,
            local_path=parsed.local_path,
            presigned_url=parsed.presigned_url,
            presigned_headers=parsed.presigned_headers,
            max_size_bytes=parsed.max_size_bytes,
            checksum_algo=parsed.checksum_algo,
        )

    async def per_proc_gpu_enable(self, data):
        if not self.client.safe_enabled("per_proc_gpu", False):
            logger.info("节点 per_proc_gpu 未启用，拒绝 node:per_proc_gpu_enable")
            return
        try:
            parsed = parse_per_proc_gpu_enable(data)
        except (ValueError, SecurityError) as e:
            logger.warning(f"拒绝非法 per_proc_gpu enable 请求: {e}")
            return
        await self.client.services.per_proc_gpu.enable(
            sample_interval_seconds=parsed.sample_interval_seconds,
            batch_seconds=parsed.batch_seconds,
            max_samples_per_batch=parsed.max_samples_per_batch,
        )

    async def per_proc_gpu_disable(self, data):
        try:
            parse_per_proc_gpu_disable(data)
        except (ValueError, SecurityError) as e:
            logger.warning(f"拒绝非法 per_proc_gpu disable 请求: {e}")
            return
        if not self.client.services:
            return
        await self.client.services.per_proc_gpu.disable()

    async def per_proc_gpu_configure(self, data):
        if not self.client.safe_enabled("per_proc_gpu", False):
            logger.info("节点 per_proc_gpu 未启用，拒绝 node:per_proc_gpu_configure")
            return
        try:
            parsed = parse_per_proc_gpu_configure(data)
        except (ValueError, SecurityError) as e:
            logger.warning(f"拒绝非法 per_proc_gpu configure 请求: {e}")
            return
        await self.client.services.per_proc_gpu.configure(
            enabled=parsed.enabled,
            sample_interval_seconds=parsed.sample_interval_seconds,
            batch_seconds=parsed.batch_seconds,
            max_samples_per_batch=parsed.max_samples_per_batch,
        )

    async def deploy_bundle(self, data):
        if not self.client.safe_enabled("download_file", True):
            return
        try:
            parsed = parse_deploy_bundle(data)
        except (ValueError, SecurityError) as e:
            logger.warning(f"拒绝非法部署任务: {e}")
            return
        await self.client.services.deploy_bundle.deploy(
            task_uuid=parsed.task_uuid,
            bundle_type=parsed.bundle_type,
            manifest_url=parsed.manifest_url,
            manifest_hash=parsed.manifest_hash,
            target_dir=parsed.target_dir,
            backup=parsed.backup,
            rollback_on_fail=parsed.rollback_on_fail,
        )

    async def collect_drift_probe(self, data):
        if not self.client.safe_enabled("drift_probe", False):
            return
        try:
            parsed = parse_collect_drift_probe(data)
        except (ValueError, SecurityError) as e:
            logger.warning(f"拒绝非法漂移探针请求: {e}")
            return
        await self.client.services.drift_probe.collect(
            run_uuid=parsed.run_uuid,
            probes=list(parsed.probes),
            request_id=parsed.request_id,
        )

    async def node_upgrade(self, data):
        """接收 Panel 下发的升级指令，后台执行 upgrade.sh 后重启服务。

        流程：
        1. 校验 node_upgrade safe_flag
        2. 严格解析 payload（source_url/sha256、requirements_url/sha256、wheelhouse 可选）
        3. 回执 panel:upgrade_started
        4. 后台 detached 运行 upgrade.sh（脚本末尾 systemctl restart node-client 会杀掉本进程）
        5. 脚本写入受限状态文件；新 Agent 首次握手后回执 panel:upgrade_completed/failed

        注意：restart 会断开 WS，终态由新 Agent 重连后签名补发。
        """
        if not self.client.safe_enabled("node_upgrade", False):
            logger.warning("节点升级功能未启用（safe.node_upgrade=false），拒绝动作: node:upgrade")
            await self.client.websocket_send_json({
                "action": "panel:upgrade_failed",
                "data": {"request_id": _extract_request_id(data), "error": "节点升级功能未启用"},
            })
            return

        try:
            parsed = _parse_node_upgrade(data, config_getter=self.client.current_config)
        except (ValueError, SecurityError) as e:
            logger.warning(f"拒绝非法升级请求: {e}")
            await self.client.websocket_send_json({
                "action": "panel:upgrade_failed",
                "data": {"request_id": _extract_request_id(data), "error": f"参数非法: {e}"},
            })
            return

        request_id = parsed["request_id"]
        await self.client.websocket_send_json({
            "action": "panel:upgrade_started",
            "data": {"request_id": request_id, "version": parsed.get("version", "")},
        })

        # 组装 upgrade.sh 参数（shlex 防注入）
        import shlex
        import subprocess
        from pathlib import Path
        script_dir = Path(__file__).resolve().parents[2] / "scripts"
        upgrade_script = script_dir / "upgrade.sh"
        if not upgrade_script.exists():
            await self.client.websocket_send_json({
                "action": "panel:upgrade_failed",
                "data": {"request_id": request_id, "error": "upgrade.sh 不存在"},
            })
            return

        cmd = [
            "bash", str(upgrade_script),
            "--request-id", request_id,
            "--version", parsed["version"],
            "--install-dir", parsed["install_dir"],
            "--venv-dir", parsed["venv_dir"],
            "--service-name", parsed["service_name"],
            "--source-url", parsed["source_url"],
            "--source-sha256", parsed["source_sha256"],
            "--requirements-url", parsed["requirements_url"],
            "--requirements-sha256", parsed["requirements_sha256"],
        ]
        if parsed.get("wheelhouse_url"):
            cmd += ["--wheelhouse-url", parsed["wheelhouse_url"],
                    "--wheelhouse-sha256", parsed["wheelhouse_sha256"]]

        # upgrade.sh 在重启前写入终态；新 Agent 首次握手时会读取并签名回传。
        logger.info(f"启动升级脚本: {' '.join(shlex.quote(c) for c in cmd)}")
        try:
            # start_new_session=True 使子进程脱离当前进程组，避免 WS 断开时被 kill
            subprocess.Popen(cmd, start_new_session=True,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as e:
            logger.error(f"启动升级脚本失败: {e}")
            await self.client.websocket_send_json({
                "action": "panel:upgrade_failed",
                "data": {"request_id": request_id, "error": f"启动升级脚本失败: {e}"},
            })
            return

        # 主动延迟断连，给 started 回执一点投递时间；终态由重启后新 Agent 回传。
        import asyncio
        await asyncio.sleep(1)

    async def report_upgrade_outcome(self) -> None:
        """在升级重启后的首次握手补发终态，且只接受固定的小型 JSON 格式。"""
        state_file = _upgrade_state_file()
        try:
            file_stat = state_file.lstat()
            if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_size <= 0 or file_stat.st_size > UPGRADE_STATE_MAX_BYTES:
                return
            raw = state_file.read_text(encoding="utf-8")
            state = json.loads(raw)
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

        action = "panel:upgrade_completed" if status == "completed" else "panel:upgrade_failed"
        data = {"request_id": request_id, "version": version}
        if status == "failed":
            data["error"] = message or "节点升级失败"
        await self.client.websocket_send_json({"action": action, "data": data})
        try:
            state_file.unlink()
        except OSError:
            logger.warning("Agent 升级终态已发送，但无法清理状态文件")

    async def download_files(self, data):
        if not self.client.safe_enabled("download_file", True):
            return
        try:
            parsed = parse_download_files(data)
            save_path = self.client.resolve_download_path(parsed.save_path)
        except (ValueError, SecurityError) as e:
            logger.warning(f"拒绝非法下载任务: {e}")
            return
        for file_item in parsed.files:
            file_hash = file_item.get("hash") if isinstance(file_item, dict) else file_item
            file_name = file_item.get("file_name") if isinstance(file_item, dict) else None
            try:
                file_hash = validate_sha256(file_hash, "file_hash")
            except SecurityError as e:
                logger.warning(f"拒绝非法下载文件: {e}")
                continue
            await self.client.services.download_file.download_file(parsed.task, file_hash, save_path, True, file_hash, file_name)

    async def file_manager_list(self, data):
        if self.client.safe_enabled("file_manager", True):
            await self.client.services.file_manager.list_dir(data or {})

    async def file_manager_read(self, data):
        if self.client.safe_enabled("file_manager", True):
            await self.client.services.file_manager.read_file(data or {})

    async def file_manager_write(self, data):
        if self.client.safe_enabled("file_manager", True):
            await self.client.services.file_manager.write_file(data or {})

    async def file_manager_mkdir(self, data):
        if self.client.safe_enabled("file_manager", True):
            await self.client.services.file_manager.mkdir(data or {})

    async def file_manager_delete(self, data):
        if self.client.safe_enabled("file_manager", True):
            await self.client.services.file_manager.delete(data or {})

    async def file_manager_rename(self, data):
        if self.client.safe_enabled("file_manager", True):
            await self.client.services.file_manager.rename(data or {})

    async def file_manager_chmod(self, data):
        if self.client.safe_enabled("file_manager", True):
            await self.client.services.file_manager.chmod(data or {})

    async def file_manager_upload(self, data):
        if self.client.safe_enabled("file_manager", True):
            await self.client.services.file_manager.upload(data or {})

    async def docker_manager_action(self, action: str, data):
        parts = action.split(":")
        if len(parts) != 3 or parts[0] != "docker":
            logger.warning(f"非法Docker动作: {action}")
            return
        if not self.client.services.docker_manager:
            logger.warning("Docker管理器未初始化")
            return
        # docker:registry:sync 是特殊动作，不走标准 resource/operation 分派
        if action == "docker:registry:sync":
            response = {
                "request_id": (data or {}).get("request_id"),
                "resource": "registry",
                "operation": "sync",
            }
            try:
                response["result"] = await asyncio.to_thread(
                    self.client.services.docker_manager.registry_sync,
                    data or {},
                )
                response["ok"] = True
            except Exception as exc:
                response["ok"] = False
                response["error"] = str(exc)[:1024]
            await self.client.websocket_send_json({
                "action": "docker:result",
                "data": response,
            })
            return
        await self.client.services.docker_manager.handle(parts[1], parts[2], data or {})

    async def remote_desktop_prepare(self, data):
        if not self.client.safe_enabled("remote_desktop", False):
            await self.client.websocket_send_json({
                "action": "remote_desktop:error",
                "data": {
                    "session_id": (data or {}).get("session_id") if isinstance(data, dict) else None,
                    "msg": "节点安全设置:远程桌面未启用",
                },
            })
            return
        await self.client.services.remote_desktop.prepare(data or {})

    async def remote_desktop_close(self, data):
        await self.client.services.remote_desktop.close(data or {})

    async def plugin_uninstall(self, data):
        if not self.client.safe_enabled("load_plugins", False):
            logger.warning("节点插件功能未启用，拒绝卸载动作")
            return
        try:
            parsed = parse_plugin_uninstall(data)
        except (ValueError, SecurityError) as e:
            logger.warning(f"插件卸载参数非法: {e}")
            return
        if not parsed.plugin_id:
            logger.warning("插件卸载动作缺少 plugin_id")
            return
        try:
            node_plugin_manager.uninstall_plugin(
                parsed.plugin_id,
                remove_files=parsed.remove_files,
                remove_venv=parsed.remove_venv,
            )
            await self.client.websocket_send_json({
                "action": "plugin:uninstall:result",
                "data": {
                    "plugin_id": parsed.plugin_id,
                    "ok": True,
                    "uninstall_request_id": parsed.uninstall_request_id,
                },
            })
        except Exception as e:
            logger.error(f"节点插件 {parsed.plugin_id} 卸载失败: {e}")
            await self.client.websocket_send_json({
                "action": "plugin:uninstall:result",
                "data": {
                    "plugin_id": parsed.plugin_id,
                    "ok": False,
                    "error": str(e),
                    "uninstall_request_id": parsed.uninstall_request_id,
                },
            })

    def decrypt_terminal_password(self, payload: dict | None) -> str:
        payload = payload if isinstance(payload, dict) else {}
        encrypted = payload.get("password_encrypted")
        if not encrypted:
            return ""
        try:
            import base64
            import hashlib

            token = self.client.node_token().encode("utf-8")
            key = base64.urlsafe_b64encode(hashlib.sha256(token).digest())
            raw = Fernet(key).decrypt(str(encrypted).encode("utf-8"), ttl=45)
            data = self.client.decode_json(raw.decode("utf-8"))
            if data.get("expires_at", 0) and float(data["expires_at"]) < self.client.now():
                raise ValueError("终端密码票据已过期")
            return str(data.get("password") or "")
        except (InvalidToken, ValueError, TypeError) as e:
            logger.warning(f"终端密码票据解密失败: {e}")
            return ""


def _extract_request_id(data) -> str:
    """从 payload 提取 request_id。"""
    if isinstance(data, dict):
        return str(data.get("request_id") or "")
    return ""


def _parse_node_upgrade(data, *, config_getter=None) -> dict:
    """严格解析 node:upgrade payload，拒绝非法字段与无效 URL/hash。"""
    if not isinstance(data, dict):
        raise ValueError("payload 必须是对象")
    allowed = {
        "request_id", "version", "install_dir", "venv_dir", "service_name",
        "source_url", "source_sha256", "requirements_url", "requirements_sha256",
        "wheelhouse_url", "wheelhouse_sha256",
    }
    unknown = set(data.keys()) - allowed
    if unknown:
        raise ValueError(f"未知字段: {sorted(unknown)}")

    request_id = str(data.get("request_id") or "")
    version = str(data.get("version") or "")
    install_dir = str(data.get("install_dir") or "/opt/node-client")
    venv_dir = str(data.get("venv_dir") or f"{install_dir}/venv")
    service_name = str(data.get("service_name") or "node-client")
    if not SERVICE_NAME_RE.fullmatch(service_name):
        raise ValueError("service_name 只能包含字母、数字、下划线、点、@ 和短横线")

    source_url = _validate_url(data.get("source_url", ""), config_getter=config_getter)
    source_sha256 = validate_sha256(data.get("source_sha256", ""), "source_sha256")
    requirements_url = _validate_url(data.get("requirements_url", ""), config_getter=config_getter)
    requirements_sha256 = validate_sha256(data.get("requirements_sha256", ""), "requirements_sha256")

    wheelhouse_url = ""
    wheelhouse_sha256 = ""
    if data.get("wheelhouse_url"):
        wheelhouse_url = _validate_url(data["wheelhouse_url"], config_getter=config_getter)
        wheelhouse_sha256 = validate_sha256(data.get("wheelhouse_sha256", ""), "wheelhouse_sha256")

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


def _validate_url(url, *, config_getter=None) -> str:
    """升级制品沿用统一信任策略，私网来源需命中节点 allowlist。"""
    raw = str(url or "").strip()
    if not raw:
        raise ValueError("URL 不能为空")
    return validate_trusted_download_url(raw, config_getter=config_getter, field="upgrade_url")
