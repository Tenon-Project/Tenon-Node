"""节点 ServiceProxy 真实 grpclib + 本地 HTTP / SSE / WebSocket 端到端集成测试（Task 11 / Group D）。"""
from __future__ import annotations

import asyncio
import hashlib
import uuid

from aiohttp import web
import grpclib.client
import pytest

from node_agent.gen.tenon_proto.tenon.node.v1 import service_proxy_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.service_proxy_grpc import ServiceProxyStub
from node_agent.protocol.signing import generate_grpc_signature
from node_agent.rpc.bootstrap import build_grpc_server
from node_agent.rpc.context import (
    BoundedExecutorManager,
    GrpcOutboundBridge,
    RpcNodeContext,
)
from node_agent.rpc.handlers.service_endpoints import (
    DEFAULT_ENDPOINT_REGISTRY,
    LocalEndpointAttestation,
    bind_endpoint,
    invalidate,
)
from node_agent.rpc.handlers.service_proxy import (
    MAX_DATA_FRAME_BYTES,
    mint_service_proxy_grant,
)


NODE_UUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
NODE_TOKEN = "integration-test-node-signing-secret"


async def _start_local_upstream() -> tuple[web.AppRunner, int, dict[str, object]]:
    """启动包含 HTTP 大包回显、SSE 逐帧推送与原始 HTTP/1.1 WebSocket 升级的本地上游服务。"""
    observed: dict[str, object] = {
        "headers": {},
        "first_byte_at": 0.0,
    }

    async def handle_echo(request: web.Request) -> web.Response:
        observed["headers"] = dict(request.headers)
        observed["first_byte_at"] = asyncio.get_running_loop().time()
        body = await request.read()
        digest = hashlib.sha256(body).hexdigest()
        return web.json_response(
            {
                "method": request.method,
                "path_qs": request.rel_url.path_qs,
                "size": len(body),
                "sha256": digest,
                "cookie": request.headers.get("Cookie", ""),
            }
        )

    async def handle_sse(request: web.Request) -> web.StreamResponse:
        resp = web.StreamResponse(
            status=200,
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-cache",
            },
        )
        await resp.prepare(request)
        for idx in range(3):
            await resp.write(f"id: {idx}\ndata: tick-{idx}\n\n".encode("utf-8"))
            await asyncio.sleep(0.04)
        if request.query.get("hold") == "1":
            try:
                await asyncio.sleep(10.0)
            except asyncio.CancelledError:
                pass
        await resp.write_eof()
        return resp

    app = web.Application()
    app.router.add_route("*", "/echo", handle_echo)
    app.router.add_get("/events", handle_sse)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    return runner, int(port), observed


async def _start_raw_upgrade_upstream() -> tuple[asyncio.AbstractServer, int]:
    """启动原生 HTTP/1.1 101 Switching Protocols 全双工字节回显服务。"""

    async def _handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            assert b"Upgrade: websocket" in head or b"upgrade: websocket" in head
            writer.write(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Connection: Upgrade\r\n"
                b"Upgrade: websocket\r\n\r\n"
            )
            await writer.drain()
            while True:
                chunk = await reader.read(8192)
                if not chunk:
                    break
                writer.write(b"ECHO:" + chunk)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(_handle_client, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    return srv, int(port)


def _open_signed_frame(
    *,
    request_id: str,
    endpoint_ref: str,
    generation: int = 1,
    method: str = "GET",
    relative_uri: str = "/echo",
    headers: list[tuple[str, bytes]] | None = None,
    upgrade: bool = False,
) -> tuple[service_proxy_pb2.Frame, list[tuple[str, str]]]:
    """构建带短期 grant 及关键 RPC 签名 metadata 的首帧 Open。"""
    grant = mint_service_proxy_grant(
        NODE_TOKEN,
        node_uuid=NODE_UUID,
        request_id=request_id,
        route_id="rt-live-1",
        route_version=1,
        policy_version=1,
        endpoint_ref=endpoint_ref,
        endpoint_generation=generation,
        node_epoch="epoch-live-1",
    )
    pb_headers = [
        service_proxy_pb2.Header(name=k, value=v)
        for k, v in (headers or [])
    ]
    frame = service_proxy_pb2.Frame(
        open=service_proxy_pb2.Open(
            request_id=request_id,
            route_id="rt-live-1",
            route_version=1,
            policy_version=1,
            endpoint_ref=endpoint_ref,
            endpoint_generation=generation,
            node_epoch="epoch-live-1",
            grant=grant,
            method=method,
            relative_uri=relative_uri,
            headers=pb_headers,
            upgrade=upgrade,
        )
    )
    raw = frame.SerializeToString(deterministic=True)
    sig_map = generate_grpc_signature(
        NODE_TOKEN,
        "/tenon.node.v1.ServiceProxy/Open",
        raw,
    )
    return frame, list(sig_map.items())


@pytest.mark.asyncio
async def test_full_grpclib_http_large_upload_sse_websocket_and_revocation() -> None:
    """通过真实 grpclib 5 层拦截器链路验证大包流式上传、Cookie 隔离、SSE 及时刷新、101 全双工升级与失效断流。"""
    DEFAULT_ENDPOINT_REGISTRY.clear_for_testing()
    safe_flags: dict[str, object] = {"service_proxy": True}
    ctx = RpcNodeContext(
        config_getter=lambda: {"base": {"uuid": NODE_UUID}, "safe": safe_flags},
        token_getter=lambda: NODE_TOKEN,
        outbound=GrpcOutboundBridge(lambda: NODE_UUID),
        executor_manager=BoundedExecutorManager(),
    )

    grpc_server = build_grpc_server(lambda: ctx)
    await grpc_server.start("127.0.0.1", 0)
    grpc_port = grpc_server._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]

    runner, http_port, observed = await _start_local_upstream()
    ws_srv, ws_port = await _start_raw_upgrade_upstream()
    channel = grpclib.client.Channel("127.0.0.1", grpc_port)
    stub = ServiceProxyStub(channel)

    try:
        ep_http = str(uuid.uuid4())
        bind_endpoint(
            LocalEndpointAttestation(
                endpoint_ref=ep_http,
                owner_plugin_id="test_plugin",
                service="preview",
                instance_id="inst-http-1",
                generation=1,
                source="node_supervisor",
                target_host="127.0.0.1",
                target_port=http_port,
                prebound_fd=3,
            )
        )

        # 1. 多分片流式上传 (100 KiB) + 内部头/网关 Cookie 剥离 + Ready 早于上游收到首字节
        payload = (b"TenonGatewayStreamPayload-" * 4200)[: 100 * 1024]
        expected_sha = hashlib.sha256(payload).hexdigest()
        open_f, md = _open_signed_frame(
            request_id="req-http-upload",
            endpoint_ref=ep_http,
            method="POST",
            relative_uri="/echo?mode=stream",
            headers=[
                ("Cookie", b"_tenon_gw_sess_abc=secret123; app_theme=dark"),
                ("X-Tenon-Internal-Token", b"must-not-leak"),
                ("X-SM-Trusted-Ingress-Token", b"must-not-leak"),
                ("X-Custom-App", b"allowed-value"),
            ],
        )

        async with stub.Open.open(metadata=md) as stream:
            await stream.send_message(open_f)
            ready = await asyncio.wait_for(stream.recv_message(), timeout=3.0)
            assert ready is not None and ready.WhichOneof("kind") == "ready"
            ready_received_at = asyncio.get_running_loop().time()
            assert ready.ready.endpoint_generation == 1

            for offset in range(0, len(payload), MAX_DATA_FRAME_BYTES):
                piece = payload[offset : offset + MAX_DATA_FRAME_BYTES]
                await stream.send_message(
                    service_proxy_pb2.Frame(data=service_proxy_pb2.Data(payload=piece))
                )
            await stream.send_message(
                service_proxy_pb2.Frame(half_close=service_proxy_pb2.HalfClose())
            )

            resp_head = await asyncio.wait_for(stream.recv_message(), timeout=3.0)
            assert resp_head is not None and resp_head.WhichOneof("kind") == "response_head"
            assert resp_head.response_head.status == 200

            resp_body = bytearray()
            while True:
                msg = await asyncio.wait_for(stream.recv_message(), timeout=3.0)
                assert msg is not None
                if msg.WhichOneof("kind") == "data":
                    resp_body.extend(msg.data.payload)
                elif msg.WhichOneof("kind") == "half_close":
                    break
            await stream.end()

        assert float(observed["first_byte_at"]) >= ready_received_at - 0.05  # type: ignore[arg-type]
        up_headers = {k.lower(): v for k, v in dict(observed["headers"]).items()}  # type: ignore[arg-type]
        assert "x-tenon-internal-token" not in up_headers
        assert "x-sm-trusted-ingress-token" not in up_headers
        assert up_headers.get("x-custom-app") == "allowed-value"
        assert "_tenon_gw_" not in up_headers.get("cookie", "")
        assert "app_theme=dark" in up_headers.get("cookie", "")
        assert expected_sha.encode("ascii") in bytes(resp_body)

        # 2. SSE 逐条流式到达（不能等待整包结束才一次吐出）
        sse_open, sse_md = _open_signed_frame(
            request_id="req-sse-1",
            endpoint_ref=ep_http,
            method="GET",
            relative_uri="/events",
        )
        sse_chunks: list[bytes] = []
        async with stub.Open.open(metadata=sse_md) as stream:
            await stream.send_message(sse_open)
            r_frame = await asyncio.wait_for(stream.recv_message(), timeout=3.0)
            assert r_frame is not None and r_frame.WhichOneof("kind") == "ready"
            await stream.send_message(service_proxy_pb2.Frame(half_close=service_proxy_pb2.HalfClose()))
            h_frame = await asyncio.wait_for(stream.recv_message(), timeout=3.0)
            assert h_frame is not None and h_frame.response_head.status == 200
            while True:
                f = await asyncio.wait_for(stream.recv_message(), timeout=3.0)
                assert f is not None
                if f.WhichOneof("kind") == "data":
                    sse_chunks.append(bytes(f.data.payload))
                elif f.WhichOneof("kind") == "half_close":
                    break
            await stream.end()
        assert len(sse_chunks) >= 2
        assert b"tick-0" in b"".join(sse_chunks) and b"tick-2" in b"".join(sse_chunks)

        # 3. WebSocket 101 升级全双工字节转发
        ep_ws = str(uuid.uuid4())
        bind_endpoint(
            LocalEndpointAttestation(
                endpoint_ref=ep_ws,
                owner_plugin_id="test_plugin",
                service="preview",
                instance_id="inst-ws-1",
                generation=1,
                source="node_supervisor",
                target_host="127.0.0.1",
                target_port=ws_port,
                prebound_fd=4,
            )
        )
        ws_open, ws_md = _open_signed_frame(
            request_id="req-ws-1",
            endpoint_ref=ep_ws,
            method="GET",
            relative_uri="/ws",
            headers=[("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ==")],
            upgrade=True,
        )
        async with stub.Open.open(metadata=ws_md) as stream:
            await stream.send_message(ws_open)
            assert (await asyncio.wait_for(stream.recv_message(), timeout=3.0)).WhichOneof("kind") == "ready"
            up_head = await asyncio.wait_for(stream.recv_message(), timeout=3.0)
            assert up_head.response_head.status == 101

            for msg_idx in range(3):
                raw_msg = f"ping-{msg_idx}".encode("utf-8")
                await stream.send_message(
                    service_proxy_pb2.Frame(data=service_proxy_pb2.Data(payload=raw_msg))
                )
                echo_f = await asyncio.wait_for(stream.recv_message(), timeout=3.0)
                assert echo_f.WhichOneof("kind") == "data"
                assert echo_f.data.payload == b"ECHO:" + raw_msg

            await stream.send_message(
                service_proxy_pb2.Frame(
                    cancel=service_proxy_pb2.Cancel(
                        reason=service_proxy_pb2.CANCEL_REASON_CLIENT_DISCONNECTED
                    )
                ),
                end=True,
            )

        # 4. 活动流运行期间调用 invalidate(instance_id, generation) 立即推送 Cancel 并释放配额
        hold_open, hold_md = _open_signed_frame(
            request_id="req-sse-hold",
            endpoint_ref=ep_http,
            method="GET",
            relative_uri="/events?hold=1",
        )
        async with stub.Open.open(metadata=hold_md) as stream:
            await stream.send_message(hold_open)
            assert (await asyncio.wait_for(stream.recv_message(), timeout=3.0)).WhichOneof("kind") == "ready"
            await stream.send_message(service_proxy_pb2.Frame(half_close=service_proxy_pb2.HalfClose()))
            assert (await asyncio.wait_for(stream.recv_message(), timeout=3.0)).response_head.status == 200
            first_tick = await asyncio.wait_for(stream.recv_message(), timeout=3.0)
            assert first_tick.WhichOneof("kind") == "data"
            assert DEFAULT_ENDPOINT_REGISTRY.active_node_streams == 1

            invalidate("inst-http-1", 1)
            seen_cancel = False
            while True:
                nxt = await asyncio.wait_for(stream.recv_message(), timeout=3.0)
                if nxt is None:
                    break
                if nxt.WhichOneof("kind") == "cancel":
                    assert nxt.cancel.reason == service_proxy_pb2.CANCEL_REASON_ROUTE_REVOKED
                    seen_cancel = True
                    break
            assert seen_cancel is True
            await stream.end()

        await asyncio.sleep(0.05)
        assert DEFAULT_ENDPOINT_REGISTRY.active_node_streams == 0

        # 5. 旧节点/禁用能力配置返回 UNSUPPORTED_CAPABILITY
        safe_flags["service_proxy"] = False
        dis_open, dis_md = _open_signed_frame(
            request_id="req-disabled",
            endpoint_ref=ep_ws,
            method="GET",
            relative_uri="/ws",
        )
        async with stub.Open.open(metadata=dis_md) as stream:
            await stream.send_message(dis_open, end=True)
            err_f = await asyncio.wait_for(stream.recv_message(), timeout=3.0)
            assert err_f.WhichOneof("kind") == "error"
            assert err_f.error.code == service_proxy_pb2.PROXY_ERROR_CODE_UNSUPPORTED_CAPABILITY
    finally:
        channel.close()
        grpc_server.close()
        await grpc_server.wait_closed()
        ws_srv.close()
        await ws_srv.wait_closed()
        await runner.cleanup()
        DEFAULT_ENDPOINT_REGISTRY.clear_for_testing()
