"""RemoteDesktopService — self-contained remote desktop relay.

Bridges external gateway WebSocket traffic to local RDP/VNC TCP ports.
Verifies node tickets, probes target ports, and manages relay connections.
"""
from __future__ import annotations

import asyncio
import json
from urllib.parse import urlencode, urlparse

import aiohttp

from utils.logger import logger
from utils.security import SecurityError, validate_http_url, validate_loopback_tcp_target, validate_ws_url


MAX_REMOTE_DESKTOP_CONNECTIONS_PER_SESSION = 8


class RemoteDesktopService:
    def __init__(self, ws, session: aiohttp.ClientSession):
        self._ws = ws
        self._session = session
        self._relays: dict[str, dict] = {}

    async def prepare(self, payload: dict) -> None:
        payload = payload if isinstance(payload, dict) else {}
        session_id = payload.get("session_id")
        token = payload.get("token")
        relay_url = payload.get("node_relay_url") or payload.get("relay_url")
        verify_url = payload.get("verify_url")
        if not session_id or not token or not relay_url:
            return await self._send_error(session_id, "远程桌面节点中继参数不完整")
        if not verify_url:
            return await self._send_error(session_id, "verify_url is required")
        try:
            payload["node_relay_url"] = self._validate_trusted_relay_url(relay_url)
            payload["verify_url"] = self._validate_trusted_verify_url(verify_url)
            target_host, target_port = validate_loopback_tcp_target(
                payload.get("target_host") or "127.0.0.1",
                payload.get("target_port"),
            )
            payload["target_host"] = target_host
            payload["target_port"] = target_port
        except SecurityError as e:
            return await self._send_error(session_id, str(e))

        if session_id in self._relays:
            await self.close({"session_id": session_id})

        if not await self._verify_node_ticket(payload):
            return await self._send_error(session_id, "远程桌面节点票据校验失败")

        if not await self._probe_target(payload):
            return await self._send_error(
                session_id,
                f"本机{payload.get('protocol', '').upper()}服务不可达: {payload.get('target_host')}:{payload.get('target_port')}",
            )

        url = self._build_ws_url(payload["node_relay_url"], {
            "session_id": session_id,
            "token": token,
        })
        try:
            gateway_ws = await self._session.ws_connect(url, autoping=True, heartbeat=20)
        except Exception as e:
            logger.error(f"远程桌面节点中继连接失败: {e}")
            return await self._send_error(session_id, "远程桌面外部网关连接失败")

        relay = {
            "session": payload,
            "ws": gateway_ws,
            "connections": {},
            "ready": asyncio.Event(),
            "task": asyncio.create_task(self._relay_loop(session_id, gateway_ws)),
        }
        self._relays[session_id] = relay
        try:
            await asyncio.wait_for(relay["ready"].wait(), timeout=10)
        except asyncio.TimeoutError:
            await self.close({"session_id": session_id})
            return await self._send_error(session_id, "远程桌面外部网关中继未就绪")

        await self._ws.websocket_send_json({
            "action": "remote_desktop:ready",
            "data": {
                "session_id": session_id,
                "protocol": payload.get("protocol"),
                "target_host": payload.get("target_host"),
                "target_port": payload.get("target_port"),
            },
        })
        logger.info(f"远程桌面节点中继已建立: {session_id}")

    async def close(self, payload: dict | None = None) -> None:
        payload = payload if isinstance(payload, dict) else {}
        session_id = payload.get("session_id")
        if session_id:
            relay = self._relays.pop(session_id, None)
            if relay:
                await self._close_relay(session_id, relay)
            return
        for sid, relay in list(self._relays.items()):
            self._relays.pop(sid, None)
            await self._close_relay(sid, relay)

    async def _verify_node_ticket(self, payload: dict) -> bool:
        verify_url = payload.get("verify_url")
        if not verify_url:
            return False
        try:
            async with self._session.post(
                verify_url,
                json={"token": payload.get("token"), "role": "node"},
                timeout=aiohttp.ClientTimeout(total=10),
            ) as response:
                data = await response.json()
                return response.status < 400 and data.get("status") == 1
        except Exception as e:
            logger.error(f"远程桌面节点票据校验失败: {e}")
            return False

    async def _probe_target(self, payload: dict) -> bool:
        host = payload.get("target_host") or "127.0.0.1"
        try:
            host, port = validate_loopback_tcp_target(host, payload.get("target_port"))
        except SecurityError:
            return False
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=5)
            writer.close()
            await writer.wait_closed()
            return True
        except Exception as e:
            logger.warning(f"远程桌面目标端口探测失败: {host}:{port} {e}")
            return False

    def _validate_trusted_verify_url(self, url: str) -> str:
        validated = validate_http_url(url, "verify_url", allow_private_network=True)
        if not self._matches_configured_origin(validated, "http"):
            raise SecurityError("verify_url 必须指向本地配置的 Panel 主机")
        return validated

    def _validate_trusted_relay_url(self, url: str) -> str:
        validated = validate_ws_url(url, "node_relay_url", allow_private_network=True)
        safe_enabled = getattr(self._ws, "safe_enabled", lambda _key, default=False: default)
        if safe_enabled("allow_remote_desktop_external_relay", False):
            return validated
        if not self._matches_configured_origin(validated, "ws"):
            raise SecurityError("node_relay_url 必须指向本地配置的 Panel 主机")
        return validated

    def _matches_configured_origin(self, candidate_url: str, kind: str) -> bool:
        connection = getattr(self._ws, "_connection", None)
        trusted_url = ""
        if connection is not None:
            trusted_url = getattr(connection, "http_base_url", "") if kind == "http" else getattr(connection, "ws_base_url", "")
        if not trusted_url:
            server = (self._ws.current_config().get("server") or {}) if hasattr(self._ws, "current_config") else {}
            host = str(server.get("server_host") or "").strip()
            port = str(server.get("server_port") or "").strip()
            if not host or not port:
                return False
            scheme = "https" if kind == "http" and server.get("enable_SSL") else "http"
            if kind == "ws":
                scheme = "wss" if server.get("enable_SSL") else "ws"
            trusted_url = f"{scheme}://{host}:{port}"
        candidate = urlparse(candidate_url)
        trusted = urlparse(trusted_url)
        return (
            (candidate.hostname or "").lower() == (trusted.hostname or "").lower()
            and self._url_port(candidate) == self._url_port(trusted)
        )

    @staticmethod
    def _url_port(parsed) -> int | None:
        if parsed.port is not None:
            return parsed.port
        if parsed.scheme in {"http", "ws"}:
            return 80
        if parsed.scheme in {"https", "wss"}:
            return 443
        return None

    async def _relay_loop(self, session_id: str, gateway_ws: aiohttp.ClientWebSocketResponse):
        relay = self._relays.get(session_id)
        if not relay:
            return
        try:
            async for msg in gateway_ws:
                if msg.type == aiohttp.WSMsgType.TEXT:
                    await self._handle_gateway_text(session_id, msg.data)
                elif msg.type == aiohttp.WSMsgType.BINARY:
                    await self._handle_gateway_binary(session_id, msg.data)
                elif msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                    break
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.error(f"远程桌面节点中继异常: {e}")
            await self._send_error(session_id, "远程桌面节点中继异常")
        finally:
            relay = self._relays.pop(session_id, None)
            if relay:
                await self._close_relay(session_id, relay)

    async def _handle_gateway_text(self, session_id: str, text: str):
        relay = self._relays.get(session_id)
        if not relay:
            return
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return
        msg_type = payload.get("type")
        connection_id = payload.get("connection_id")
        if msg_type == "relay_ready":
            ready = relay.get("ready")
            if ready:
                ready.set()
            return
        if msg_type == "tcp_connect":
            await self._connect_target(session_id, connection_id, payload)
        elif msg_type == "tcp_close":
            await self._close_connection(relay, connection_id)
        elif msg_type == "ping":
            await self._send_gateway_json(relay, {"type": "pong"})

    async def _handle_gateway_binary(self, session_id: str, data: bytes):
        relay = self._relays.get(session_id)
        if not relay or len(data) <= 16:
            return
        connection_id = data[:16].hex()
        conn = relay["connections"].get(connection_id)
        if not conn:
            return
        writer = conn.get("writer")
        if writer and not writer.is_closing():
            writer.write(data[16:])
            await writer.drain()

    async def _connect_target(self, session_id: str, connection_id: str, payload: dict):
        relay = self._relays.get(session_id)
        if not relay or not connection_id:
            return
        if len(relay["connections"]) >= MAX_REMOTE_DESKTOP_CONNECTIONS_PER_SESSION:
            await self._send_gateway_json(relay, {
                "type": "tcp_error",
                "connection_id": connection_id,
                "msg": "too many remote desktop connections",
            })
            return
        host = relay["session"].get("target_host") or "127.0.0.1"
        port = int(relay["session"].get("target_port"))
        try:
            reader, writer = await asyncio.open_connection(host, port)
        except Exception as e:
            await self._send_gateway_json(relay, {
                "type": "tcp_error",
                "connection_id": connection_id,
                "msg": str(e),
            })
            return
        relay["connections"][connection_id] = {
            "reader": reader,
            "writer": writer,
            "task": asyncio.create_task(self._pipe_target_to_gateway(session_id, connection_id, reader)),
        }
        await self._send_gateway_json(relay, {
            "type": "tcp_connected",
            "connection_id": connection_id,
        })

    async def _pipe_target_to_gateway(self, session_id: str, connection_id: str, reader: asyncio.StreamReader):
        relay = self._relays.get(session_id)
        if not relay:
            return
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                frame = bytes.fromhex(connection_id) + chunk
                await relay["ws"].send_bytes(frame)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.warning(f"远程桌面目标连接读取失败: {e}")
        finally:
            await self._close_connection(relay, connection_id, notify_gateway=True)

    async def _close_connection(self, relay: dict, connection_id: str, notify_gateway: bool = False):
        conn = relay["connections"].pop(connection_id, None)
        if not conn:
            return
        task = conn.get("task")
        current_task = asyncio.current_task()
        if task and task is not current_task:
            task.cancel()
        writer = conn.get("writer")
        if writer and not writer.is_closing():
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        if notify_gateway:
            await self._send_gateway_json(relay, {
                "type": "tcp_close",
                "connection_id": connection_id,
            })

    async def _close_relay(self, session_id: str, relay: dict):
        for connection_id in list(relay["connections"].keys()):
            await self._close_connection(relay, connection_id)
        task = relay.get("task")
        current_task = asyncio.current_task()
        if task and task is not current_task:
            task.cancel()
        ws = relay.get("ws")
        if ws and not ws.closed:
            await ws.close()
        logger.info(f"远程桌面节点中继已关闭: {session_id}")

    async def _send_gateway_json(self, relay: dict, payload: dict):
        ws = relay.get("ws")
        if ws and not ws.closed:
            await ws.send_str(json.dumps(payload))

    async def _send_error(self, session_id: str | None, msg: str):
        await self._ws.websocket_send_json({
            "action": "remote_desktop:error",
            "data": {
                "session_id": session_id,
                "msg": msg,
            },
        })

    @staticmethod
    def _build_ws_url(base_url: str, params: dict) -> str:
        separator = "&" if "?" in base_url else "?"
        return f"{base_url}{separator}{urlencode(params)}"
