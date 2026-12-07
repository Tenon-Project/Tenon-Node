"""反向 HTTP/2 下行连接断连检测与重连活性验证。"""
from __future__ import annotations

import asyncio
import socket

import pytest

from node_agent.rpc.bootstrap import build_grpc_server
from node_agent.rpc.client_tunnel import REVERSE_TUNNEL_PREFACE_PREFIX, attach_reverse_downlink
from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext


@pytest.mark.asyncio
async def test_reverse_downlink_tracks_eof_and_connection_loss() -> None:
    ctx = RpcNodeContext(
        config_getter=lambda: {},
        token_getter=lambda: "tok",
        outbound=GrpcOutboundBridge(lambda: "node-1"),
    )
    server = build_grpc_server(lambda: ctx)
    sock_srv, sock_cli = socket.socketpair()
    sock_srv.setblocking(False)
    sock_cli.setblocking(False)

    srv_reader, srv_writer = await asyncio.open_connection(sock=sock_srv)
    cli_reader, cli_writer = await asyncio.open_connection(sock=sock_cli)

    transport, closed_event = await attach_reverse_downlink(
        cli_reader, cli_writer, "epoch-liveness-1", server
    )
    try:
        preface_line1 = await asyncio.wait_for(srv_reader.readline(), timeout=2.0)
        preface_line2 = await asyncio.wait_for(srv_reader.readline(), timeout=2.0)
        assert preface_line1 == f"{REVERSE_TUNNEL_PREFACE_PREFIX}\n".encode("ascii")
        assert preface_line2 == b"epoch-liveness-1\n"
        assert not closed_event.is_set()

        srv_writer.close()
        await srv_writer.wait_closed()
        await asyncio.wait_for(closed_event.wait(), timeout=2.0)
        assert closed_event.is_set()
    finally:
        transport.close()
        if server._server is not None:
            server.close()
