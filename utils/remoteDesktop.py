import asyncio
import json
from urllib.parse import urlencode

import aiohttp

from utils.logger import logger
from utils.security import SecurityError, validate_http_url, validate_loopback_tcp_target, validate_ws_url


MAX_REMOTE_DESKTOP_CONNECTIONS_PER_SESSION = 8


class RemoteDesktopRelay:
    """节点远程桌面中继，仅把外部网关流量转发到本机RDP/VNC端口。"""

    def __init__(self, websocket, session: aiohttp.ClientSession):
        self.__websocket = websocket
        self.__session = session
        self.__relays: dict[str, dict] = {}

    async def prepare(self, payload: dict):
        payload = payload if isinstance(payload, dict) else {}
        session_id = payload.get("session_id")
        token = payload.get("token")
        relay_url = payload.get("node_relay_url") or payload.get("relay_url")
        if not session_id or not token or not relay_url:
            return await self.__send_error(session_id, "远程桌面节点中继参数不完整")
        try:
            payload["node_relay_url"] = validate_ws_url(relay_url, "node_relay_url", allow_private_network=True)
            payload["verify_url"] = validate_http_url(payload.get("verify_url"), "verify_url", allow_private_network=True)
            target_host, target_port = validate_loopback_tcp_target(
                payload.get("target_host") or "127.0.0.1",
                payload.get("target_port"),
            )
            payload["target_host"] = target_host
            payload["target_port"] = target_port
        except SecurityError as e:
            return await self.__send_error(session_id, str(e))

        if session_id in self.__relays:
            await self.close({"session_id": session_id})

        if not await self.__verify_node_ticket(payload):
            return await self.__send_error(session_id, "远程桌面节点票据校验失败")

        if not await self.__probe_target(payload):
            return await self.__send_error(
                session_id,
                f"本机{payload.get('protocol', '').upper()}服务不可达: {payload.get('target_host')}:{payload.get('target_port')}"
            )

        url = self.__build_ws_url(payload["node_relay_url"], {
            "session_id": session_id,
            "token": token,
        })
        try:
            gateway_ws = await self.__session.ws_connect(url, autoping=True, heartbeat=20)
        except Exception as e:
            logger.error(f"远程桌面节点中继连接失败: {e}")
            return await self.__send_error(session_id, "远程桌面外部网关连接失败")

        relay = {
            "session": payload,
            "ws": gateway_ws,
            "connections": {},
            "ready": asyncio.Event(),
            "task": asyncio.create_task(self.__relay_loop(session_id, gateway_ws)),
        }
        self.__relays[session_id] = relay
        try:
            await asyncio.wait_for(relay["ready"].wait(), timeout=10)
        except asyncio.TimeoutError:
            await self.close({"session_id": session_id})
            return await self.__send_error(session_id, "远程桌面外部网关中继未就绪")

        await self.__websocket.websocket_send_json({
            "action": "remote_desktop:ready",
            "data": {
                "session_id": session_id,
                "protocol": payload.get("protocol"),
                "target_host": payload.get("target_host"),
                "target_port": payload.get("target_port"),
            }
        })
        logger.info(f"远程桌面节点中继已建立: {session_id}")

    async def close(self, payload: dict | None = None):
        payload = payload if isinstance(payload, dict) else {}
        session_id = payload.get("session_id")
        if session_id:
            relay = self.__relays.pop(session_id, None)
            if relay:
                await self.__close_relay(session_id, relay)
            return
        for sid, relay in list(self.__relays.items()):
            self.__relays.pop(sid, None)
            await self.__close_relay(sid, relay)

    async def __verify_node_ticket(self, payload: dict) -> bool:
        verify_url = payload.get("verify_url")
        if not verify_url:
            return False
        try:
            async with self.__session.post(
                    verify_url,
                    json={"token": payload.get("token"), "role": "node"},
                    timeout=aiohttp.ClientTimeout(total=10)
            ) as response:
                data = await response.json()
                return response.status < 400 and data.get("status") == 1
        except Exception as e:
            logger.error(f"远程桌面节点票据校验失败: {e}")
            return False

    async def __probe_target(self, payload: dict) -> bool:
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

    async def __relay_loop(self, session_id: str, gateway_ws: aiohttp.ClientWebSocketResponse):
        relay = self.__relays.get(session_id)
        if not relay:
            return
        try:
            async for msg in gateway_ws:
                if msg.type == aiohttp.WSMsgType.TEXT:
                    await self.__handle_gateway_text(session_id, msg.data)
                elif msg.type == aiohttp.WSMsgType.BINARY:
                    await self.__handle_gateway_binary(session_id, msg.data)
                elif msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                    break
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.error(f"远程桌面节点中继异常: {e}")
            await self.__send_error(session_id, "远程桌面节点中继异常")
        finally:
            relay = self.__relays.pop(session_id, None)
            if relay:
                await self.__close_relay(session_id, relay)

    async def __handle_gateway_text(self, session_id: str, text: str):
        relay = self.__relays.get(session_id)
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
            await self.__connect_target(session_id, connection_id, payload)
        elif msg_type == "tcp_close":
            await self.__close_connection(relay, connection_id)
        elif msg_type == "ping":
            await self.__send_gateway_json(relay, {"type": "pong"})

    async def __handle_gateway_binary(self, session_id: str, data: bytes):
        relay = self.__relays.get(session_id)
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

    async def __connect_target(self, session_id: str, connection_id: str, payload: dict):
        relay = self.__relays.get(session_id)
        if not relay or not connection_id:
            return
        if len(relay["connections"]) >= MAX_REMOTE_DESKTOP_CONNECTIONS_PER_SESSION:
            await self.__send_gateway_json(relay, {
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
            await self.__send_gateway_json(relay, {
                "type": "tcp_error",
                "connection_id": connection_id,
                "msg": str(e),
            })
            return
        relay["connections"][connection_id] = {
            "reader": reader,
            "writer": writer,
            "task": asyncio.create_task(self.__pipe_target_to_gateway(session_id, connection_id, reader)),
        }
        await self.__send_gateway_json(relay, {
            "type": "tcp_connected",
            "connection_id": connection_id,
        })

    async def __pipe_target_to_gateway(self, session_id: str, connection_id: str, reader: asyncio.StreamReader):
        relay = self.__relays.get(session_id)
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
            await self.__close_connection(relay, connection_id, notify_gateway=True)

    async def __close_connection(self, relay: dict, connection_id: str, notify_gateway: bool = False):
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
            await self.__send_gateway_json(relay, {
                "type": "tcp_close",
                "connection_id": connection_id,
            })

    async def __close_relay(self, session_id: str, relay: dict):
        for connection_id in list(relay["connections"].keys()):
            await self.__close_connection(relay, connection_id)
        task = relay.get("task")
        current_task = asyncio.current_task()
        if task and task is not current_task:
            task.cancel()
        ws = relay.get("ws")
        if ws and not ws.closed:
            await ws.close()
        logger.info(f"远程桌面节点中继已关闭: {session_id}")

    async def __send_gateway_json(self, relay: dict, payload: dict):
        ws = relay.get("ws")
        if ws and not ws.closed:
            await ws.send_str(json.dumps(payload))

    async def __send_error(self, session_id: str | None, msg: str):
        await self.__websocket.websocket_send_json({
            "action": "remote_desktop:error",
            "data": {
                "session_id": session_id,
                "msg": msg,
            }
        })

    @staticmethod
    def __build_ws_url(base_url: str, params: dict) -> str:
        separator = "&" if "?" in base_url else "?"
        return f"{base_url}{separator}{urlencode(params)}"
