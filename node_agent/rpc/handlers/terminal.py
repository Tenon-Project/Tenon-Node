"""交互式终端双向流 RPC 处理器（TerminalService）。"""
from __future__ import annotations

import asyncio
from typing import Any

from node_agent.gen.tenon_proto.tenon.node.v1 import terminal_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.terminal_grpc import TerminalServiceStub
from node_agent.rpc.context import get_rpc_context
from node_agent.rpc.registry import RpcModuleRegistry
from node_agent.services.terminal import TerminalService
from utils.crypto import NodeCryptoError, decrypt_ephemeral_token
from utils.logger import logger
from utils.security import coerce_int

REGISTRY = RpcModuleRegistry("terminal")


class _TerminalSessionBridge:
    """把 ``TerminalService.terminal_output`` 的输出帧通过线程安全队列送往 gRPC 双向流。"""

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        out_queue: asyncio.Queue[terminal_pb2.TerminalServerFrame | None],
    ) -> None:
        self._loop = loop
        self._out_queue = out_queue

    async def websocket_send_json(self, payload: dict[str, Any]) -> None:
        if not isinstance(payload, dict):
            return
        action = str(payload.get("action") or "")
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        if action == "terminal:output":
            text = str(data.get("output") or "")
            frame = terminal_pb2.TerminalServerFrame(
                output=terminal_pb2.TerminalOutput(
                    uuid=str(data.get("uuid") or ""),
                    data=text.encode("utf-8", errors="replace"),
                    output=text,
                )
            )
            if asyncio.get_running_loop() is self._loop:
                await self._out_queue.put(frame)
            else:
                self._loop.call_soon_threadsafe(self._out_queue.put_nowait, frame)


def _decrypt_terminal_password(token: str, encrypted: str) -> str:
    if not encrypted:
        return ""
    try:
        data = decrypt_ephemeral_token(
            token.encode("utf-8"),
            str(encrypted),
            domain="node_terminal_credential",
            max_age_seconds=45,
        )
        return str(data.get("password") or "")
    except (NodeCryptoError, ValueError, TypeError) as exc:
        logger.warning(f"终端密码票据解密失败: {exc}")
        return ""


@REGISTRY.rpc_method(
    TerminalServiceStub,
    "OpenSession",
    critical=True,
    safe_flag="connect_terminal",
    timeout_seconds=0.0,
)
async def open_session(stream: Any) -> None:
    ctx = get_rpc_context()
    tty: TerminalService = (
        ctx.services.tty if ctx.services is not None and ctx.services.tty is not None else TerminalService()
    )
    loop = asyncio.get_running_loop()
    out_queue: asyncio.Queue[terminal_pb2.TerminalServerFrame | None] = asyncio.Queue(maxsize=2048)
    bridge = _TerminalSessionBridge(loop, out_queue)
    owned_sessions: set[str] = set()

    async def _pump_outbound() -> None:
        while True:
            frame = await out_queue.get()
            if frame is None:
                break
            await stream.send_message(frame)

    writer_task = asyncio.create_task(_pump_outbound())
    try:
        async for client_frame in stream:
            kind = client_frame.WhichOneof("frame")
            if kind == "create_session":
                req = client_frame.create_session
                password = _decrypt_terminal_password(ctx.token_getter(), req.password_encrypted)
                allow_unknown = bool(ctx.safe_config().get("allow_unknown_ssh_host", False))
                port = coerce_int(req.port, 22, minimum=1, maximum=65535)
                session_uuid, ok = await asyncio.to_thread(
                    tty.create_session,
                    req.host,
                    port,
                    req.username,
                    password,
                    allow_unknown,
                    bool(req.allow_pivot),
                )
                if ok and session_uuid:
                    sid = str(session_uuid)
                    owned_sessions.add(sid)
                    await out_queue.put(
                        terminal_pb2.TerminalServerFrame(
                            session_created=terminal_pb2.TerminalSessionCreated(
                                index=str(req.index or ""),
                                uuid=sid,
                            )
                        )
                    )
                    if req.cols and req.rows:
                        tty.resize(sid, req.cols, req.rows)
                    tty.terminal_output(sid, bridge)
                else:
                    await out_queue.put(
                        terminal_pb2.TerminalServerFrame(
                            login_failed=terminal_pb2.TerminalLoginFailed(
                                index=str(req.index or ""),
                                reason="SSH login failed",
                            )
                        )
                    )
            elif kind == "input":
                inp = client_frame.input
                payload_str = inp.command if inp.command else inp.data.decode("utf-8", errors="replace")
                tty.send_command(str(inp.uuid or ""), payload_str)
            elif kind == "resize":
                rsz = client_frame.resize
                tty.resize(str(rsz.uuid or ""), rsz.cols, rsz.rows)
            elif kind == "close_session":
                sid = str(client_frame.close_session.uuid or "")
                tty.close_session(sid)
                owned_sessions.discard(sid)
                await out_queue.put(
                    terminal_pb2.TerminalServerFrame(
                        session_closed=terminal_pb2.TerminalSessionClosed(
                            uuid=sid,
                            reason="closed",
                        )
                    )
                )
    finally:
        for sid in list(owned_sessions):
            tty.close_session(sid)
        await out_queue.put(None)
        await writer_task
