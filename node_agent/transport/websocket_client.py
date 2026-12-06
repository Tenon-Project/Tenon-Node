from __future__ import annotations

from node_agent.cli.shared import PROTOCOL_VERSION

import asyncio
import json
import os.path
import random
import time
from pathlib import Path

import aiohttp
from aiohttp import web

from node_agent.protocol.actions import get_plugin_action_capabilities, needs_signature
from node_agent.transport.action_dispatcher import NodeActionDispatcher
from node_agent.transport.connection_config import NodeConnectionConfig
from node_agent.transport.runtime_services import NodeRuntimeServices
from utils.auth import authenticate
from utils.logger import logger
from utils.plugin_manager import node_plugin_manager
from utils.security import coerce_int, data_root, ensure_dir, safe_data_dir, safe_join
from node_agent.protocol.signing import generate_signature


MAX_INBOUND_MESSAGES_PER_MINUTE = 600


class NodeWebSocketClient:
    """Transport entrypoint for the node agent WebSocket connection."""

    def __init__(self, session: aiohttp.ClientSession):
        self._session = session
        self._ws: aiohttp.ClientWebSocketResponse | None = None
        self._config_getter = None
        self._connection: NodeConnectionConfig | None = None
        self._access_token: str | None = None
        self._refresh_token: str | None = None
        self.data_path = str(ensure_dir(data_root()))
        self.node_config: dict = {}
        self.services: NodeRuntimeServices | None = None
        self.dispatcher = NodeActionDispatcher(self)
        self._message_window_start = time.monotonic()
        self._message_window_count = 0
        self._current_reconnect_delay: int | None = None
        self._heartbeat_task: asyncio.Task | None = None
        self._storage_reclaim_task: asyncio.Task | None = None
        self._system_user_gc_task: asyncio.Task | None = None
        self._heartbeat_ack = asyncio.Event()

    async def run_forever(self) -> None:
        from utils.config import config

        self._config_getter = config().get_config
        self._connection = NodeConnectionConfig.from_runtime_config(self.current_config())
        while True:
            try:
                self._session, auth_status, self._access_token, self._refresh_token = await authenticate(
                    self._session,
                    self._connection.auth_path,
                    self._connection.auth_data,
                )
                if not auth_status:
                    await self._sleep_before_reconnect()
                    continue

                self.services = NodeRuntimeServices.create(
                    self,
                    self._session,
                    self._connection,
                    self._access_token,
                    self._config_getter,
                    self.command_policy({}),
                )
                if self.safe_enabled("load_plugins", False):
                    node_plugin_manager.load_all_plugins(self, self._config_getter)

                async with self._session.ws_connect(
                    self._connection.ws_url(),
                    autoping=True,
                    headers=self._connection.ws_headers(self._access_token),
                ) as ws:
                    logger.success("WebSocket已连接")
                    self._reset_reconnect_backoff()
                    self._ws = ws
                    self._heartbeat_ack.clear()
                    await self.dispatcher.recover_system_management_rollbacks()
                    await self._send_handshake()
                    await self.dispatcher.report_upgrade_outcome()
                    self._start_heartbeat_task()
                    self._start_storage_reclaim_task()
                    await self.dispatcher.system_user_reconcile()
                    self._start_system_user_gc_task()
                    await self.message_handler()
            except aiohttp.ClientError as err:
                logger.error(f"WebSocket connection failed. Retrying...({err})")
            finally:
                self._stop_heartbeat_task()
                self._stop_system_user_gc_task()
                await self.close_services()
                self._ws = None
            await self._sleep_before_reconnect()

    async def message_handler(self) -> None:
        while self._ws and not self._ws.closed:
            msg: aiohttp.http_websocket.WSMessage = await self._ws.receive()
            match msg.type:
                case web.WSMsgType.TEXT:
                    if not self._consume_message_quota():
                        logger.warning("WebSocket消息速率超过限制，关闭当前连接")
                        await self.close_current_ws(code=3008)
                        return
                    try:
                        data = json.loads(msg.data)
                    except json.JSONDecodeError:
                        logger.warning("收到非法WebSocket JSON")
                        continue
                    if not isinstance(data, dict):
                        logger.warning("收到非法WebSocket消息")
                        continue
                    action = data.get("action")
                    payload = data.get("data")
                    if not isinstance(action, str) or not action:
                        logger.warning("收到缺少action的WebSocket消息")
                        continue
                    should_continue = await self.dispatcher.dispatch(action, payload, data)
                    if not should_continue:
                        return
                case web.WSMsgType.BINARY:
                    pass
                case web.WSMsgType.CLOSE:
                    logger.info(
                        f"连接已断开(code={msg.data}, extra={msg.extra}, "
                        f"ws_close_code={getattr(self._ws, 'close_code', None)}, "
                        f"exception={self._ws.exception() if self._ws else None})"
                    )
                    return
                case web.WSMsgType.CLOSED:
                    logger.info(
                        f"连接已关闭(ws_close_code={getattr(self._ws, 'close_code', None)}, "
                        f"exception={self._ws.exception() if self._ws else None})"
                    )
                    return
                case web.WSMsgType.ERROR:
                    logger.error(
                        f"WebSocket接收错误(ws_close_code={getattr(self._ws, 'close_code', None)}, "
                        f"exception={self._ws.exception() if self._ws else None})"
                    )
                    return

    async def _send_handshake(self) -> None:
        """连接建立后发送握手消息，上报节点能力和安全设置"""
        capabilities = []
        if self.safe_enabled("execute_command", False):
            capabilities.append("execute:run_shell")
            capabilities.append("execute:run_shell_abort")
            capabilities.append("execute:stdout_chunk")
            capabilities.append("node:exec_shell_single")
        if self.safe_enabled("artifact_upload", False):
            capabilities.append("node:artifact_upload")
        if self.safe_enabled("download_file", True):
            capabilities.append("file:deploy_bundle")
            capabilities.append("download_file:add_tasks")
        if self.safe_enabled("connect_terminal", True):
            capabilities.append("terminal:create_session")
        if self.safe_enabled("process_list", True):
            capabilities.append("process_list:start")
        if self.safe_enabled("process_kill", False):
            capabilities.append("process_list:kill")
        if self.safe_enabled("file_manager", True):
            capabilities.append("file_manager:list")
        if self.safe_enabled("remote_desktop", False):
            capabilities.append("remote_desktop:prepare")
        if self.safe_enabled("docker_manager", False):
            capabilities.append("docker:container:start")
        if self.safe_enabled("drift_probe", False):
            capabilities.append("drift:collect_probe")
        if self.safe_enabled("per_proc_gpu", False):
            capabilities.append("node:per_proc_gpu_enable")
            capabilities.append("node:per_proc_gpu_disable")
            capabilities.append("node:per_proc_gpu_configure")
        if self.safe_enabled("load_plugins", False):
            capabilities.extend(get_plugin_action_capabilities())
        if self.safe_enabled("node_upgrade", False):
            capabilities.append("node:upgrade")
        if self.safe_enabled("system_operation", False):
            capabilities.append("node:system_operation")
        if self.safe_enabled("system_maintenance", False):
            capabilities.extend(("node:system_maintenance", "node:system_maintenance_cancel"))
        if self.safe_enabled("network_diagnose", False):
            capabilities.append("node:network_diagnose")
        if self.safe_enabled("diagnostic_collect", False):
            capabilities.append("node:diagnostic_collect")
        if self.safe_enabled("system_log_query", False):
            capabilities.append("node:system_log_query")
        if self.safe_enabled("system_log_follow", False):
            capabilities.append("node:system_log_follow")
        if self.safe_enabled("inventory_collect", False):
            capabilities.append("node:inventory_collect")
        if self.safe_enabled("package_inventory_collect", False):
            capabilities.append("node:package_inventory_collect")
        if self.safe_enabled("maintenance_preview_execute", False):
            capabilities.append("node:maintenance_preview_execute")
        if self.safe_enabled("package_cache_preview", False):
            capabilities.append("node:package_cache_preview")
        if self.safe_enabled("package_cache_execute", False):
            capabilities.append("node:package_cache_execute")
        if self.safe_enabled("gpu_health_collect", False):
            capabilities.append("node:gpu_health_collect")
        if self.safe_enabled("system_service_management", False) or self.safe_enabled("system_firewall_management", False):
            capabilities.extend(("node:system_management_probe", "node:system_management"))
        if self.safe_enabled("storage_inventory", True):
            capabilities.append("node:storage_inventory_collect")
        if self.safe_enabled("storage_manage", False) or self.safe_enabled("storage_destructive", False):
            capabilities.append("node:storage_operation")
        if self.safe_enabled("storage_config", False):
            capabilities.append("node:storage_config_set")
            capabilities.append("node:storage_config_receipt_query")
        if self.safe_enabled("system_user_manage", False):
            capabilities.append("node:system_user_query")
            capabilities.append("node:system_user_manage")
        if self.safe_enabled("docker_manager", False):
            capabilities.append("node:docker_builder_prune")
        # 始终可用
        capabilities.append("node:heartbeat")

        safe_flags = {
            "execute_command": self.safe_enabled("execute_command", False),
            "download_file": self.safe_enabled("download_file", True),
            "connect_terminal": self.safe_enabled("connect_terminal", True),
            "process_list": self.safe_enabled("process_list", True),
            "process_kill": self.safe_enabled("process_kill", False),
            "load_plugins": self.safe_enabled("load_plugins", False),
            "file_manager": self.safe_enabled("file_manager", True),
            "remote_desktop": self.safe_enabled("remote_desktop", False),
            "docker_manager": self.safe_enabled("docker_manager", False),
            "drift_probe": self.safe_enabled("drift_probe", False),
            "artifact_upload": self.safe_enabled("artifact_upload", False),
            "per_proc_gpu": self.safe_enabled("per_proc_gpu", False),
            "node_upgrade": self.safe_enabled("node_upgrade", False),
            "system_operation": self.safe_enabled("system_operation", False),
            "system_maintenance": self.safe_enabled("system_maintenance", False),
            "network_diagnose": self.safe_enabled("network_diagnose", False),
            "diagnostic_collect": self.safe_enabled("diagnostic_collect", False),
            "system_log_query": self.safe_enabled("system_log_query", False),
            "system_log_follow": self.safe_enabled("system_log_follow", False),
            "inventory_collect": self.safe_enabled("inventory_collect", False),
            "package_inventory_collect": self.safe_enabled("package_inventory_collect", False),
            "maintenance_preview_execute": self.safe_enabled("maintenance_preview_execute", False),
            "package_cache_preview": self.safe_enabled("package_cache_preview", False),
            "package_cache_execute": self.safe_enabled("package_cache_execute", False),
            "gpu_health_collect": self.safe_enabled("gpu_health_collect", False),
            "system_service_management": self.safe_enabled("system_service_management", False),
            "system_firewall_management": self.safe_enabled("system_firewall_management", False),
            "storage_inventory": self.safe_enabled("storage_inventory", True),
            "storage_manage": self.safe_enabled("storage_manage", False),
            "storage_destructive": self.safe_enabled("storage_destructive", False),
            "storage_config": self.safe_enabled("storage_config", False),
            "system_user_manage": self.safe_enabled("system_user_manage", False),
        }

        await self.websocket_send_json({
            "action": "node:handshake",
            "data": {
                # 必须引用常量而不是字面量：升版时漏改这里会让面板按旧协议
                # 协商，导致新 action 被判定为"节点不支持"。
                "protocol_version": PROTOCOL_VERSION,
                "timestamp": time.time(),
                "capabilities": capabilities,
                "safe_flags": safe_flags,
                "node_version": self._get_node_version(),
            },
        })

    def _start_heartbeat_task(self) -> None:
        """启动 legacy 单连接心跳，避免 Panel 在线锁在低流量时过期。"""
        self._stop_heartbeat_task()
        self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())

    def _stop_heartbeat_task(self) -> None:
        """停止 legacy 单连接心跳任务。"""
        if self._heartbeat_task and not self._heartbeat_task.done():
            self._heartbeat_task.cancel()
        self._heartbeat_task = None

    def _start_storage_reclaim_task(self) -> None:
        """启动工作区回收周期任务。

        节点侧自行按 TTL 回收，不依赖 Panel 触发：Panel 不可达时磁盘仍会
        写满，而磁盘写满会连带节点自身失联。
        """
        if self._storage_reclaim_task and not self._storage_reclaim_task.done():
            return
        self._storage_reclaim_task = asyncio.create_task(self._storage_reclaim_loop())

    async def _storage_reclaim_loop(self) -> None:
        """按配置间隔执行回收。

        只有 ``storage_manage`` 打开时才回收：``storage_inventory`` 是只读采集
        开关，用它当回收开关会让"只看不写"的节点也在删目录。间隔与 TTL 都来自
        节点配置，活动负载由 dispatcher 在扫描时现取。
        """
        while True:
            try:
                config = self.current_config() or {}
                runtime = config.get("plugin_runtime") or {}
                safe = config.get("safe") or {}
                interval_minutes = int(runtime.get("gc_interval_minutes") or 30)
                writable = bool(safe.get("storage_manage", False))
            except (TypeError, ValueError):
                interval_minutes, writable = 30, False
            interval_seconds = max(300, interval_minutes * 60)
            if writable:
                await self.dispatcher.storage_reclaim({})
            await asyncio.sleep(interval_seconds)

    def _start_system_user_gc_task(self) -> None:
        """启动受管用户回收周期任务。

        与工作区回收同样由节点自行驱动：临时用户的 home 可能很大，等 Panel
        触发会把磁盘耗尽的风险留在节点侧。
        """
        if self._system_user_gc_task and not self._system_user_gc_task.done():
            return
        self._system_user_gc_task = asyncio.create_task(self._system_user_gc_loop())

    async def _system_user_gc_loop(self) -> None:
        """按配置间隔执行受管用户回收。"""
        while True:
            try:
                config = self.current_config() or {}
                section = config.get("user_management") or {}
                interval_minutes = int(section.get("usage_scan_interval_minutes") or 30)
            except (TypeError, ValueError):
                interval_minutes = 30
            await self.dispatcher.system_user_gc()
            await asyncio.sleep(max(300, interval_minutes * 60))

    def _stop_system_user_gc_task(self) -> None:
        """停止受管用户回收任务。"""
        if self._system_user_gc_task and not self._system_user_gc_task.done():
            self._system_user_gc_task.cancel()
        self._system_user_gc_task = None

    async def _heartbeat_loop(self) -> None:
        while True:
            interval = self._heartbeat_interval_seconds()
            await asyncio.sleep(interval)
            if not self._ws or self._ws.closed:
                return
            self._heartbeat_ack.clear()
            await self._send_heartbeat()
            try:
                await asyncio.wait_for(self._heartbeat_ack.wait(), timeout=max(10.0, interval * 2))
            except asyncio.TimeoutError:
                logger.warning("控制通道心跳确认超时，主动重连")
                await self._ws.close(code=3501, message=b"heartbeat timeout")
                return

    def acknowledge_heartbeat(self) -> None:
        self._heartbeat_ack.set()

    def _heartbeat_interval_seconds(self) -> float:
        heartbeat_ms = coerce_int(
            self.node_config.get("heartbeat_time", 3000),
            3000,
            minimum=1000,
            maximum=300000,
        )
        return heartbeat_ms / 1000

    async def _send_heartbeat(self) -> None:
        await self.websocket_send_json({
            "action": "node:heartbeat",
            "data": {"timestamp": time.time()},
        })

    def _get_node_version(self) -> str:
        """获取节点版本号"""
        try:
            from node_agent import __version__
            return __version__
        except ImportError:
            pass
        try:
            import tomllib
            with open("pyproject.toml", "rb") as f:
                data = tomllib.load(f)
                return data.get("project", {}).get("version", "unknown")
        except Exception:
            pass
        return "unknown"

    async def websocket_connect(self) -> None:
        await self.run_forever()

    async def websocket_send_json(self, data: dict) -> None:
        try:
            action = data.get("action", "")
            payload = data.get("data", {})
            if needs_signature(action):
                data["_sign"] = generate_signature(self.node_token(), action, payload or {})
            encoded = json.dumps(data)
            if action in {"node:upload_running_data", "node:upload_mig_inventory", "node:heartbeat"}:
                logger.debug(
                    f"准备发送WebSocket消息: action={action}, bytes={len(encoded)}, "
                    f"closed={getattr(self._ws, 'closed', None)}, "
                    f"close_code={getattr(self._ws, 'close_code', None)}"
                )
            await self._ws.send_str(encoded)
            if action in {"node:upload_running_data", "node:upload_mig_inventory", "node:heartbeat"}:
                logger.debug(f"WebSocket消息发送完成: action={action}, bytes={len(encoded)}")
        except ConnectionResetError as e:
            logger.error(e)
            await self.close_services()
            await self.close_current_ws()
            logger.info("Stop WebSocket...")
        except Exception as e:
            action = data.get("action", "") if isinstance(data, dict) else ""
            logger.opt(exception=True).error(f"WebSocket消息发送失败: action={action}, error={e}")
            await self.close_services()
            await self.close_current_ws()
            logger.info("Stop WebSocket...")

    async def close_current_ws(self, code: int | None = None) -> None:
        if self._ws and not self._ws.closed:
            if code is None:
                await self._ws.close()
            else:
                await self._ws.close(code=code)

    async def close_services(self) -> None:
        await self.dispatcher.shutdown_background_tasks()
        if not self.services:
            return
        services = self.services
        self.services = None
        await services.close()

    def current_config(self) -> dict:
        if self._config_getter is None:
            return {}
        return self._config_getter()

    def safe_enabled(self, key: str, default: bool = False) -> bool:
        return bool((self.current_config().get("safe") or {}).get(key, default))

    def node_token(self) -> str:
        return self.current_config().get("server", {}).get("client_token", "")

    def command_policy(self, node_config: dict) -> dict:
        safe = self.current_config().get("safe") or {}
        server_policy = (node_config or {}).get("command_policy") if isinstance(node_config, dict) else {}
        server_policy = server_policy if isinstance(server_policy, dict) else {}
        return {
            "disable_command_list": server_policy.get("disable_command_list", ""),
            "strict": bool(safe.get("strict_command_policy", True)),
        }

    def resolve_download_path(self, requested_path: str | None) -> str:
        base = safe_data_dir("download", create=True)
        if self.safe_enabled("allow_custom_download_path", False) and requested_path:
            return str(Path(requested_path).expanduser().resolve())
        if not requested_path or os.path.isabs(str(requested_path)):
            return str(base)
        return str(safe_join(base, requested_path, create_dir=True))

    def resolve_exec_path(self, requested_path: str | None) -> str | None:
        if self.safe_enabled("allow_custom_exec_path", False) and requested_path:
            return str(Path(requested_path).expanduser().resolve())
        return None

    def decode_json(self, value: str) -> dict:
        return json.loads(value)

    def now(self) -> float:
        return time.time()

    def get_base_data_save_path(self) -> str:
        return self.data_path

    def _consume_message_quota(self) -> bool:
        now = time.monotonic()
        if now - self._message_window_start >= 60:
            self._message_window_start = now
            self._message_window_count = 0
        self._message_window_count += 1
        return self._message_window_count <= MAX_INBOUND_MESSAGES_PER_MINUTE

    def _initial_reconnect_delay(self) -> int:
        server = self.current_config().get("server") or {}
        return coerce_int(server.get("reconnect_delay"), 5, minimum=1, maximum=self._max_reconnect_delay())

    def _max_reconnect_delay(self) -> int:
        server = self.current_config().get("server") or {}
        return coerce_int(server.get("max_reconnect_delay"), 60, minimum=5, maximum=3600)

    def _consume_reconnect_delay(self) -> float:
        delay = self._current_reconnect_delay
        if delay is None:
            delay = self._initial_reconnect_delay()
        self._current_reconnect_delay = min(delay * 2, self._max_reconnect_delay())
        return delay * random.uniform(0.75, 1.25)

    def _reset_reconnect_backoff(self) -> None:
        self._current_reconnect_delay = self._initial_reconnect_delay()

    async def _sleep_before_reconnect(self) -> None:
        delay = self._consume_reconnect_delay()
        logger.info(f"等待 {delay:.2f} 秒后重连WebSocket")
        await asyncio.sleep(delay)
