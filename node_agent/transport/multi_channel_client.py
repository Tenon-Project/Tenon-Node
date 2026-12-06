"""NodeMultiChannelClient — 多通道 WebSocket 客户端

按流量特性物理拆分为 4 条独立 WS 连接：
- control: 文件/Docker/远程桌面/心跳/信令/握手（低频可靠）
- telemetry: CPU/内存/进程列表/GPU（高频可丢）
- terminal: 终端输出流（per-session，可丢低延迟）
- command: 命令执行输出（per-task，流式可靠）

每条通道独立事件循环、独立重连退避。
共享认证（一次 authenticate 获取 access_token + node_token）。
出站消息通过 ChannelRouter 按 action 路由到对应通道。

向后兼容：如果 Panel 不支持多通道路由（连接被拒绝），自动回退到旧单连接模式。
"""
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

from node_agent.protocol.actions import get_channel, get_plugin_action_capabilities, needs_signature
from node_agent.protocol.signing import generate_signature
from node_agent.transport.action_dispatcher import NodeActionDispatcher
from node_agent.transport.connection_config import NodeConnectionConfig
from node_agent.transport.runtime_services import NodeRuntimeServices
from utils.auth import access_token_expires_soon, authenticate
from utils.logger import logger
from utils.plugin_manager import node_plugin_manager
from utils.security import coerce_int, data_root, ensure_dir, safe_data_dir, safe_join


MAX_INBOUND_MESSAGES_PER_MINUTE = 600
CHANNEL_HEARTBEAT_SECONDS = 30.0


class NodeMultiChannelClient:
    """多通道 WebSocket 客户端 — 管理 4 条独立 WS 连接。

    替代 NodeWebSocketClient 的单连接模式。
    通过 conn_type 查询参数区分通道用途。
    """

    # 4 条通道名称
    CHANNELS = ("control", "telemetry", "terminal", "command")

    #: 周期任务句柄的类级默认值。测试会绕过 ``__init__`` 直接构造实例，
    #: 类属性保证 ``_stop_*`` 在这种情况下也不会抛 AttributeError。
    _heartbeat_task: asyncio.Task | None = None
    _system_user_gc_task: asyncio.Task | None = None

    def __init__(self, session: aiohttp.ClientSession):
        self._session = session
        self._config_getter = None
        self._connection: NodeConnectionConfig | None = None
        self._access_token: str | None = None
        self._refresh_token: str | None = None
        self.data_path = str(ensure_dir(data_root()))
        self.node_config: dict = {}
        self.services: NodeRuntimeServices | None = None
        self.dispatcher = NodeActionDispatcher(self)

        # 每通道独立的 WS 连接和状态
        self._ws: dict[str, aiohttp.ClientWebSocketResponse | None] = {
            ch: None for ch in self.CHANNELS
        }
        self._ws_ready: dict[str, asyncio.Event] = {
            ch: asyncio.Event() for ch in self.CHANNELS
        }
        self._reconnect_delay: dict[str, int | None] = {
            ch: None for ch in self.CHANNELS
        }
        self._message_window_start: dict[str, float] = {
            ch: time.monotonic() for ch in self.CHANNELS
        }
        self._message_window_count: dict[str, int] = {
            ch: 0 for ch in self.CHANNELS
        }

        # 终端/命令通道的动态参数
        self._terminal_session_id: str = ""
        self._command_task_uuid: str = ""
        # 按需通道 task 跟踪，避免 orphan task 泄漏
        self._channel_tasks: dict[str, asyncio.Task] = {}
        self._heartbeat_task: asyncio.Task | None = None
        self._heartbeat_ack = asyncio.Event()
        self._reauth_required = asyncio.Event()

        # 控制标志
        self._closing = False
        self._channels_started = False

    async def run_forever(self) -> None:
        """主循环：认证 → 启动 4 条通道 → 等待全部断开 → 重连"""
        from utils.config import config

        self._config_getter = config().get_config
        self._connection = NodeConnectionConfig.from_runtime_config(self.current_config())

        while not self._closing:
            try:
                self._session, auth_status, self._access_token, self._refresh_token = await authenticate(
                    self._session,
                    self._connection.auth_path,
                    self._connection.auth_data,
                )
                if not auth_status:
                    await self._sleep_before_reconnect("auth")
                    continue
                self._reauth_required.clear()

                # 创建运行时服务（所有通道共享）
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

                # 启动 4 条通道（control 必须先就绪）
                await self._start_all_channels()

            except aiohttp.ClientError as err:
                logger.error(f"多通道连接失败，重试中...({err})")
            except Exception as err:
                logger.error(f"多通道运行异常: {err}")
            finally:
                self._cancel_all_channel_tasks()
                await self.close_services()
                for ch in self.CHANNELS:
                    self._ws[ch] = None
                    self._ws_ready[ch].clear()
            await self._sleep_before_outer_reconnect()

    async def _start_all_channels(self) -> None:
        """启动通道。

        control 和 telemetry 通道在启动时建立（每节点 1 条）。
        terminal 和 command 通道是按需连接（per-session/per-task），
        不在启动时建立，等 Panel 发起终端/命令请求时再动态打开。

        control 通道必须先就绪（它负责 online lock 和 init_config）。
        如果 control 通道因 "has been online" 被拒绝（旧 lock 未释放），
        会自动退避重连，这里持续等待直到成功或永久失败。
        """
        control_task = asyncio.create_task(self._run_channel("control"))
        control_ready_task = asyncio.create_task(self._ws_ready["control"].wait())
        reauth_task = asyncio.create_task(self._reauth_required.wait())
        startup_tasks = {control_task, control_ready_task, reauth_task}
        done, _pending = await asyncio.wait(
            startup_tasks,
            return_when=asyncio.FIRST_COMPLETED,
        )
        if control_ready_task not in done or self._reauth_required.is_set():
            await self._cancel_and_wait(startup_tasks)
            return

        telemetry_task = asyncio.create_task(self._run_channel("telemetry"))
        active_tasks = {control_task, telemetry_task, reauth_task}
        await asyncio.wait(
            active_tasks,
            return_when=asyncio.FIRST_COMPLETED,
        )
        await self._cancel_and_wait(active_tasks)

    @staticmethod
    async def _cancel_and_wait(tasks: set[asyncio.Task]) -> None:
        """取消一组通道协程，并等待其清理 WebSocket 上下文。"""
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _run_channel(self, channel: str) -> None:
        """运行单条通道的连接-消息-重连循环。"""
        while not self._closing:
            if channel != "control" and not self._ws_ready["control"].is_set():
                await self._ws_ready["control"].wait()
                if self._closing:
                    return
            if access_token_expires_soon(self._access_token):
                logger.info(f"{channel} 通道连接前 access token 即将过期，重新执行节点认证")
                self._reauth_required.set()
                return
            try:
                url = self._connection.ws_url_for_channel(
                    channel,
                    session_id=self._terminal_session_id,
                    task_uuid=self._command_task_uuid,
                )
                headers = self._connection.ws_headers_for_channel(self._access_token, channel)

                async with self._session.ws_connect(url, autoping=True, headers=headers,
                        heartbeat=None if channel == 'control' else CHANNEL_HEARTBEAT_SECONDS) as ws:
                    logger.success(f"{channel} 通道已连接")
                    self._reset_reconnect_backoff(channel)
                    if channel == "control":
                        self._reset_reconnect_backoff("auth")
                    self._ws[channel] = ws
                    self._ws_ready[channel].set()
                    if channel == "control":
                        self._heartbeat_ack.clear()

                    # control 通道发送握手
                    if channel == "control":
                        await self.dispatcher.recover_system_management_rollbacks()
                        await self._send_handshake()
                        await self.dispatcher.report_upgrade_outcome()
                        self._start_heartbeat_task()
                        await self.dispatcher.system_user_reconcile()
                        self._start_system_user_gc_task()

                    # terminal/command 通道是按需连接，无需握手
                    await self._message_handler(channel)

            except aiohttp.WSServerHandshakeError as err:
                status = int(err.status or 0)
                if status in {401, 403}:
                    logger.warning(f"{channel} 通道认证失效，返回外层重新认证")
                    self._reauth_required.set()
                    return
                if status in {502, 503, 504}:
                    self._reset_reconnect_backoff(channel)
                logger.error(f"{channel} 通道连接失败: {err}")
            except aiohttp.ClientError as err:
                logger.error(f"{channel} 通道连接失败: {err}")
            except Exception as err:
                logger.error(f"{channel} 通道异常: {err}")
            finally:
                if channel == "control":
                    self._stop_heartbeat_task()
                    self._stop_system_user_gc_task()
                self._ws[channel] = None
                self._ws_ready[channel].clear()

            if self._closing:
                break
            if self._reauth_required.is_set():
                return
            await self._sleep_before_reconnect(channel)

    async def _message_handler(self, channel: str) -> None:
        """单通道消息接收循环。"""
        ws = self._ws[channel]
        if not ws:
            return
        while ws and not ws.closed and not self._closing:
            msg: aiohttp.http_websocket.WSMessage = await ws.receive()
            match msg.type:
                case web.WSMsgType.TEXT:
                    if not self._consume_message_quota(channel):
                        logger.warning(f"{channel} 通道消息速率超限，关闭连接")
                        await self._close_channel_ws(channel, code=3008)
                        return
                    try:
                        data = json.loads(msg.data)
                    except json.JSONDecodeError:
                        logger.warning(f"{channel} 通道收到非法 JSON")
                        continue
                    if not isinstance(data, dict):
                        logger.warning(f"{channel} 通道收到非法消息")
                        continue
                    action = data.get("action")
                    payload = data.get("data")
                    if not isinstance(action, str) or not action:
                        logger.warning(f"{channel} 通道收到缺少 action 的消息")
                        continue

                    # 处理 resume 请求（断线重传，由 Panel 发起）
                    if action == "resume":
                        logger.debug(f"{channel} 通道收到 resume 请求: {payload}")
                        continue

                    should_continue = await self.dispatcher.dispatch(action, payload, data)
                    if not should_continue:
                        return
                case web.WSMsgType.BINARY:
                    pass
                case web.WSMsgType.CLOSE:
                    logger.info(f"{channel} 通道连接已断开(code={msg.data}, extra={msg.extra})")
                    return

    async def _send_handshake(self) -> None:
        """连接建立后发送握手消息（通过 control 通道）。"""
        capabilities = []
        if self.safe_enabled("execute_command", False):
            capabilities.extend([
                "execute:run_shell", "execute:run_shell_abort",
                "execute:stdout_chunk", "node:exec_shell_single",
            ])
        if self.safe_enabled("artifact_upload", False):
            capabilities.append("node:artifact_upload")
        if self.safe_enabled("download_file", True):
            capabilities.extend(["file:deploy_bundle", "download_file:add_tasks"])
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
            capabilities.extend([
                "node:per_proc_gpu_enable", "node:per_proc_gpu_disable",
                "node:per_proc_gpu_configure",
            ])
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
                "multi_channel": True,
            },
        })

    def _start_heartbeat_task(self) -> None:
        """启动控制通道心跳任务，保持 Panel 在线锁不过期。"""
        self._stop_heartbeat_task()
        self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())

    def _stop_heartbeat_task(self) -> None:
        """停止控制通道心跳任务。"""
        if self._heartbeat_task and not self._heartbeat_task.done():
            self._heartbeat_task.cancel()
        self._heartbeat_task = None

    def _start_system_user_gc_task(self) -> None:
        """启动受管用户回收周期任务。"""
        if self._system_user_gc_task and not self._system_user_gc_task.done():
            return
        self._system_user_gc_task = asyncio.create_task(self._system_user_gc_loop())

    def _stop_system_user_gc_task(self) -> None:
        """停止受管用户回收任务。"""
        if self._system_user_gc_task and not self._system_user_gc_task.done():
            self._system_user_gc_task.cancel()
        self._system_user_gc_task = None

    async def _system_user_gc_loop(self) -> None:
        """按配置间隔执行受管用户回收。"""
        while not self._closing:
            try:
                config = self.current_config() or {}
                section = config.get("user_management") or {}
                interval_minutes = int(section.get("usage_scan_interval_minutes") or 30)
            except (TypeError, ValueError):
                interval_minutes = 30
            await self.dispatcher.system_user_gc()
            await asyncio.sleep(max(300, interval_minutes * 60))

    async def _heartbeat_loop(self) -> None:
        while not self._closing:
            interval = self._heartbeat_interval_seconds()
            await asyncio.sleep(interval)
            ws = self._ws.get("control")
            if not ws or ws.closed:
                return
            self._heartbeat_ack.clear()
            await self._send_control_heartbeat()
            try:
                await asyncio.wait_for(self._heartbeat_ack.wait(), timeout=max(10.0, interval * 2))
            except asyncio.TimeoutError:
                logger.warning("control 通道心跳确认超时，主动重连")
                await ws.close(code=3501, message=b"heartbeat timeout")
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

    async def _send_control_heartbeat(self) -> None:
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

    # ---- 出站消息路由 ----

    async def websocket_send_json(self, data: dict) -> None:
        """发送 JSON 消息到正确的通道。

        根据 action 查询 ChannelRouter，路由到对应的 WS 连接。
        关键动作自动附加 HMAC 签名。
        """
        try:
            action = data.get("action", "")
            payload = data.get("data", {})
            if needs_signature(action):
                data["_sign"] = generate_signature(self.node_token(), action, payload or {})

            channel = get_channel(action)
            ws = self._ws.get(channel)
            if ws and not ws.closed:
                await ws.send_str(json.dumps(data))
            else:
                # 回退到 control 通道（或在 control 不可用时丢弃）
                ws = self._ws.get("control")
                if ws and not ws.closed:
                    await ws.send_str(json.dumps(data))
                else:
                    logger.warning(f"无可用通道发送 action={action}（channel={channel}）")
        except ConnectionResetError:
            logger.error("WebSocket 发送失败（连接已重置）")
        except Exception as e:
            logger.error(f"WebSocket 发送异常: {e}")

    # ---- 通道管理 ----

    async def open_terminal_channel(self, session_id: str) -> None:
        """打开终端通道（per-session，按需连接）。

        当节点创建终端会话后，调用此方法建立专用终端 WS 连接。
        如果连接失败，终端输出会通过 websocket_send_json 的 control 回退路径发送。
        """
        self._terminal_session_id = session_id
        if not self._ws.get("terminal") or self._ws["terminal"].closed:
            # 取消旧的 terminal task（如果有），避免累积
            old_task = self._channel_tasks.get("terminal")
            if old_task and not old_task.done():
                old_task.cancel()
            # 在后台启动终端通道连接
            self._channel_tasks["terminal"] = asyncio.create_task(self._run_channel("terminal"))

    async def open_command_channel(self, task_uuid: str) -> None:
        """打开命令通道（per-task，按需连接）。

        当节点开始执行命令后，调用此方法建立专用命令 WS 连接。
        如果连接失败，命令输出会通过 websocket_send_json 的 control 回退路径发送。
        """
        self._command_task_uuid = task_uuid
        if not self._ws.get("command") or self._ws["command"].closed:
            old_task = self._channel_tasks.get("command")
            if old_task and not old_task.done():
                old_task.cancel()
            self._channel_tasks["command"] = asyncio.create_task(self._run_channel("command"))

    async def close_terminal_channel(self) -> None:
        """关闭终端通道。"""
        await self._close_channel_ws("terminal")
        self._terminal_session_id = ""
        old_task = self._channel_tasks.pop("terminal", None)
        if old_task and not old_task.done():
            old_task.cancel()

    async def close_command_channel(self) -> None:
        """关闭命令通道。"""
        await self._close_channel_ws("command")
        self._command_task_uuid = ""
        old_task = self._channel_tasks.pop("command", None)
        if old_task and not old_task.done():
            old_task.cancel()

    def _cancel_all_channel_tasks(self) -> None:
        """取消所有按需通道 task，在 run_forever 循环重启时调用。"""
        for ch, task in list(self._channel_tasks.items()):
            if task and not task.done():
                task.cancel()
        self._channel_tasks.clear()

    async def _close_channel_ws(self, channel: str, code: int | None = None) -> None:
        """关闭指定通道的 WS 连接。"""
        ws = self._ws.get(channel)
        if ws and not ws.closed:
            if code is None:
                await ws.close()
            else:
                await ws.close(code=code)

    async def close_current_ws(self, code: int | None = None) -> None:
        """关闭当前活跃通道（兼容旧接口，关闭 control 通道）。"""
        await self._close_channel_ws("control", code)

    async def close_services(self) -> None:
        """关闭所有运行时服务。"""
        await self.dispatcher.shutdown_background_tasks()
        if not self.services:
            return
        services = self.services
        self.services = None
        await services.close()

    # ---- 配置访问（与 NodeWebSocketClient 接口兼容） ----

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

    # ---- 限流 ----

    def _consume_message_quota(self, channel: str) -> bool:
        """每通道独立的消息速率限制。"""
        now = time.monotonic()
        if now - self._message_window_start[channel] >= 60:
            self._message_window_start[channel] = now
            self._message_window_count[channel] = 0
        self._message_window_count[channel] += 1
        return self._message_window_count[channel] <= MAX_INBOUND_MESSAGES_PER_MINUTE

    # ---- 重连退避 ----

    def _initial_reconnect_delay(self) -> int:
        server = self.current_config().get("server") or {}
        return coerce_int(server.get("reconnect_delay"), 5, minimum=1, maximum=self._max_reconnect_delay())

    def _max_reconnect_delay(self) -> int:
        server = self.current_config().get("server") or {}
        return coerce_int(server.get("max_reconnect_delay"), 60, minimum=5, maximum=3600)

    def _consume_reconnect_delay(self, channel: str) -> float:
        delay = self._reconnect_delay.get(channel)
        if delay is None:
            delay = self._initial_reconnect_delay()
        self._reconnect_delay[channel] = min(delay * 2, self._max_reconnect_delay())
        return delay * random.uniform(0.75, 1.25)

    def _reset_reconnect_backoff(self, channel: str) -> None:
        self._reconnect_delay[channel] = self._initial_reconnect_delay()

    async def _sleep_before_reconnect(self, channel: str) -> None:
        delay = self._consume_reconnect_delay(channel)
        logger.info(f"等待 {delay:.2f} 秒后重连 ({channel})")
        await asyncio.sleep(delay)

    async def _sleep_before_outer_reconnect(self) -> None:
        """所有外层重连均退避，避免认证/握手拒绝形成请求风暴。"""
        if self._reauth_required.is_set():
            await self._sleep_before_reconnect("auth")
            return
        await self._sleep_before_reconnect("all")
