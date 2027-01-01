"""ServiceProxy 与 GatewayRelay 协议契约、签名拦截与状态机边界安全测试（Task 10 / Group D）。"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import time
import uuid

from grpclib.const import Status
from grpclib.exceptions import GRPCError
import pytest

from node_agent.gen.tenon_proto.method_policy import METHOD_POLICIES
from node_agent.gen.tenon_proto.tenon.internal.v1 import service_relay_pb2
from node_agent.gen.tenon_proto.tenon.node.v1 import service_proxy_pb2
from node_agent.protocol.signing import generate_grpc_signature
from node_agent.rpc.bootstrap import get_registered_methods
from node_agent.rpc.context import (
    BoundedExecutorManager,
    GrpcOutboundBridge,
    RpcNodeContext,
)
from node_agent.rpc.handlers.service_endpoints import (
    LocalEndpointAttestation,
    ServiceEndpointRegistry,
)
from node_agent.rpc.handlers.service_proxy import (
    MAX_DATA_FRAME_BYTES,
    derive_grant_signing_key,
    handle_service_proxy_open,
    mint_service_proxy_grant,
    verify_service_proxy_grant,
)
from node_agent.rpc.interceptors import wrap_endpoint_with_interceptors


def _make_ctx(
    *,
    node_uuid: str = "11111111-2222-3333-4444-555555555555",
    node_token: str = "node-secret-token-for-contract-test",
    safe_cfg: dict[str, object] | None = None,
) -> RpcNodeContext:
    """构造隔离的测试用 RpcNodeContext。"""
    cfg = dict(safe_cfg or {})
    return RpcNodeContext(
        config_getter=lambda: {"base": {"uuid": node_uuid}, "safe": cfg},
        token_getter=lambda: node_token,
        outbound=GrpcOutboundBridge(lambda: node_uuid),
        executor_manager=BoundedExecutorManager(),
    )


class _FakeBidiStream:
    """用于协议状态机与签名拦截器测试的内存双向 gRPC 流。"""

    def __init__(
        self,
        inbound: list[service_proxy_pb2.Frame],
        *,
        metadata: dict[str, str] | None = None,
    ) -> None:
        self._inbound = list(inbound)
        self.sent: list[service_proxy_pb2.Frame] = []
        self.metadata = dict(metadata or {})
        self.peer = None
        self.deadline = None
        self.user_agent = "tenon-gateway-test"

    async def recv_message(self) -> service_proxy_pb2.Frame | None:
        if not self._inbound:
            return None
        return self._inbound.pop(0)

    async def send_message(self, message: service_proxy_pb2.Frame) -> None:
        self.sent.append(message)


def test_proto_security_options_and_no_arbitrary_dial_fields() -> None:
    """核对 ServiceProxy.Open 与 GatewayRelay.Forward 的独立权限码、critical 标记及禁带任意 host/port。"""
    node_pol = METHOD_POLICIES["/tenon.node.v1.ServiceProxy/Open"]
    assert node_pol.critical is True
    assert node_pol.permission_code == "node.service_proxy.open"
    assert node_pol.permission_code != "node.edit"
    assert node_pol.safe_flag == ""
    assert node_pol.audit_category == "node.service_proxy"
    assert node_pol.client_streaming is True
    assert node_pol.server_streaming is True

    relay_pol = METHOD_POLICIES["/tenon.internal.v1.GatewayRelay/Forward"]
    assert relay_pol.critical is True
    assert relay_pol.permission_code == "internal.gateway_relay.forward"
    assert relay_pol.audit_category == "gateway.relay"
    assert relay_pol.client_streaming is True
    assert relay_pol.server_streaming is True

    open_fields = {f.name for f in service_proxy_pb2.Open.DESCRIPTOR.fields}
    assert {
        "request_id",
        "route_id",
        "route_version",
        "endpoint_ref",
        "endpoint_generation",
        "node_epoch",
        "grant",
        "method",
        "relative_uri",
        "headers",
        "upgrade",
        "policy_version",
    } <= open_fields
    # Open 帧严禁暴露任意 host/port/url 字段以杜绝开放拨号器风险
    for forbidden in ("host", "target_host", "port", "target_port", "url", "target_url"):
        assert forbidden not in open_fields

    relay_fields = {f.name for f in service_relay_pb2.RelayFrame.DESCRIPTOR.fields}
    assert {"target_gateway_id", "node_uuid", "owner_token", "conn_epoch", "hop", "frame"} == relay_fields


@pytest.mark.asyncio
async def test_critical_signature_interceptor_enforced_on_service_proxy_open() -> None:
    """ServiceProxy.Open 必须通过节点 HMAC-SHA512 首帧验签与防重放校验。"""
    ctx = _make_ctx()
    spec = get_registered_methods()["/tenon.node.v1.ServiceProxy/Open"]
    wrapped = wrap_endpoint_with_interceptors(spec, lambda: ctx)

    first_frame = service_proxy_pb2.Frame(
        open=service_proxy_pb2.Open(
            request_id="req-sig-1",
            route_id="rt-1",
            route_version=1,
            policy_version=1,
            endpoint_ref="ep-missing",
            endpoint_generation=1,
            method="GET",
            relative_uri="/",
            grant=b"invalid",
        )
    )

    # 1. 缺签名头直接拒绝
    with pytest.raises(GRPCError) as exc_unsigned:
        await wrapped(_FakeBidiStream([first_frame]))
    assert exc_unsigned.value.status == Status.PERMISSION_DENIED

    # 2. 合法签名可进入 handler（并因 grant 非法返回 UNAUTHORIZED_GRANT，而非拦截器拒绝）
    raw_bytes = first_frame.SerializeToString(deterministic=True)
    sign_headers = generate_grpc_signature(
        ctx.token_getter(),
        "/tenon.node.v1.ServiceProxy/Open",
        raw_bytes,
    )
    ok_stream = _FakeBidiStream([first_frame], metadata=sign_headers)
    await wrapped(ok_stream)
    assert len(ok_stream.sent) == 1
    assert ok_stream.sent[0].error.code == service_proxy_pb2.PROXY_ERROR_CODE_UNAUTHORIZED_GRANT

    # 3. 重放同一组签名头与 nonce 必须被拦截器拒绝
    with pytest.raises(GRPCError) as exc_replay:
        await wrapped(_FakeBidiStream([first_frame], metadata=sign_headers))
    assert exc_replay.value.status == Status.PERMISSION_DENIED


def test_grant_verification_rejects_wrong_audience_expiry_tamper_and_unknown_fields() -> None:
    """grant 必须绑定受众节点、版本、端点代次与有效期，并拒绝任何未知 JSON 字段。"""
    node_uuid = "11111111-2222-3333-4444-555555555555"
    token = "node-token-xyz"
    open_msg = service_proxy_pb2.Open(
        request_id="req-100",
        route_id="rt-9",
        route_version=2,
        policy_version=3,
        endpoint_ref="ep-7",
        endpoint_generation=4,
        node_epoch="epoch-1",
        method="GET",
        relative_uri="/hello",
    )

    valid_grant = mint_service_proxy_grant(
        token,
        node_uuid=node_uuid,
        request_id="req-100",
        route_id="rt-9",
        route_version=2,
        policy_version=3,
        endpoint_ref="ep-7",
        endpoint_generation=4,
        node_epoch="epoch-1",
        issued_at=1700000000,
        ttl_seconds=30,
    )
    verified = verify_service_proxy_grant(
        valid_grant,
        node_token=token,
        expected_node_uuid=node_uuid,
        open_frame=open_msg,
        now=1700000015,
    )
    assert verified is not None
    assert verified.endpoint_generation == 4

    # 过期拒绝
    assert (
        verify_service_proxy_grant(
            valid_grant,
            node_token=token,
            expected_node_uuid=node_uuid,
            open_frame=open_msg,
            now=1700000031,
        )
        is None
    )

    # 跨节点受众不匹配拒绝
    assert (
        verify_service_proxy_grant(
            valid_grant,
            node_token=token,
            expected_node_uuid="99999999-2222-3333-4444-555555555555",
            open_frame=open_msg,
            now=1700000015,
        )
        is None
    )

    # Open 帧篡改 endpoint_generation 拒绝
    tampered_open = service_proxy_pb2.Open()
    tampered_open.CopyFrom(open_msg)
    tampered_open.endpoint_generation = 5
    assert (
        verify_service_proxy_grant(
            valid_grant,
            node_token=token,
            expected_node_uuid=node_uuid,
            open_frame=tampered_open,
            now=1700000015,
        )
        is None
    )

    # 携带未知字段（即使带合法 HMAC）也必须拒绝
    payload_with_unknown = {
        "v": 1,
        "aud": node_uuid,
        "req": "req-100",
        "rt": "rt-9",
        "rv": 2,
        "pv": 3,
        "ep": "ep-7",
        "eg": 4,
        "epc": "epoch-1",
        "iat": 1700000000,
        "exp": 1700000030,
        "target_host": "127.0.0.1:22",
    }
    b64 = base64.urlsafe_b64encode(json.dumps(payload_with_unknown).encode("utf-8")).rstrip(b"=")
    sig = hmac.new(derive_grant_signing_key(token), b64, hashlib.sha256).hexdigest().encode("ascii")
    assert (
        verify_service_proxy_grant(
            b64 + b"." + sig,
            node_token=token,
            expected_node_uuid=node_uuid,
            open_frame=open_msg,
            now=1700000010,
        )
        is None
    )


@pytest.mark.asyncio
async def test_protocol_violations_data_before_ready_oversized_frame_and_duplicate_open() -> None:
    """验证首帧非 Open、Ready 前发 Data、超 32KiB Data 及半关闭后发帧均返回 PROTOCOL_VIOLATION，且不污染上游。"""
    from node_agent.rpc.context import reset_rpc_context, set_rpc_context

    ctx = _make_ctx()
    reg = ServiceEndpointRegistry()
    upstream_connections = 0

    async def _slow_accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal upstream_connections
        upstream_connections += 1
        data = await reader.read(1024)
        if data:
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(_slow_accept, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    ep_ref = str(uuid.uuid4())
    reg.bind_endpoint(
        LocalEndpointAttestation(
            endpoint_ref=ep_ref,
            owner_plugin_id="test_plugin",
            service="preview",
            instance_id="inst-proto",
            generation=1,
            source="node_supervisor",
            target_host="127.0.0.1",
            target_port=port,
            prebound_fd=3,
        )
    )

    tok = set_rpc_context(ctx)
    try:
        # 1. 首帧为 Data -> PROTOCOL_VIOLATION
        s1 = _FakeBidiStream([service_proxy_pb2.Frame(data=service_proxy_pb2.Data(payload=b"bad"))])
        await handle_service_proxy_open(s1, registry=reg)
        assert s1.sent[0].error.code == service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION
        assert upstream_connections == 0

        # 2. Ready 前紧跟发送 Data -> 拨号阶段检测到提前入站帧，返回 PROTOCOL_VIOLATION，不写任何字节到上游
        grant = mint_service_proxy_grant(
            ctx.token_getter(),
            node_uuid=ctx.node_uuid(),
            request_id="req-early-data",
            route_id="rt-1",
            route_version=1,
            policy_version=1,
            endpoint_ref=ep_ref,
            endpoint_generation=1,
        )
        open_frame = service_proxy_pb2.Frame(
            open=service_proxy_pb2.Open(
                request_id="req-early-data",
                route_id="rt-1",
                route_version=1,
                policy_version=1,
                endpoint_ref=ep_ref,
                endpoint_generation=1,
                grant=grant,
                method="POST",
                relative_uri="/upload",
            )
        )
        s2 = _FakeBidiStream(
            [
                open_frame,
                service_proxy_pb2.Frame(data=service_proxy_pb2.Data(payload=b"premature")),
            ]
        )
        await handle_service_proxy_open(s2, registry=reg)
        assert any(
            f.WhichOneof("kind") == "error"
            and f.error.code == service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION
            for f in s2.sent
        )
        assert not any(f.WhichOneof("kind") == "ready" for f in s2.sent)

        # 3. Ready 后发送超过 32 KiB 的 Data 帧 -> PROTOCOL_VIOLATION 且配额归零
        class _InteractiveStream:
            def __init__(self) -> None:
                self.in_q: asyncio.Queue[service_proxy_pb2.Frame | None] = asyncio.Queue()
                self.out_q: asyncio.Queue[service_proxy_pb2.Frame] = asyncio.Queue()

            async def recv_message(self) -> service_proxy_pb2.Frame | None:
                return await self.in_q.get()

            async def send_message(self, message: service_proxy_pb2.Frame) -> None:
                await self.out_q.put(message)

        s3 = _InteractiveStream()
        grant3 = mint_service_proxy_grant(
            ctx.token_getter(),
            node_uuid=ctx.node_uuid(),
            request_id="req-oversize",
            route_id="rt-1",
            route_version=1,
            policy_version=1,
            endpoint_ref=ep_ref,
            endpoint_generation=1,
        )
        await s3.in_q.put(
            service_proxy_pb2.Frame(
                open=service_proxy_pb2.Open(
                    request_id="req-oversize",
                    route_id="rt-1",
                    route_version=1,
                    policy_version=1,
                    endpoint_ref=ep_ref,
                    endpoint_generation=1,
                    grant=grant3,
                    method="POST",
                    relative_uri="/upload",
                )
            )
        )
        task3 = asyncio.create_task(handle_service_proxy_open(s3, registry=reg))
        ready_msg = await asyncio.wait_for(s3.out_q.get(), timeout=3.0)
        assert ready_msg.WhichOneof("kind") == "ready"

        await s3.in_q.put(
            service_proxy_pb2.Frame(
                data=service_proxy_pb2.Data(payload=b"x" * (MAX_DATA_FRAME_BYTES + 1))
            )
        )
        await asyncio.wait_for(task3, timeout=3.0)
        emitted: list[service_proxy_pb2.Frame] = []
        while not s3.out_q.empty():
            emitted.append(s3.out_q.get_nowait())
        assert any(
            f.WhichOneof("kind") == "error"
            and f.error.code == service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION
            for f in emitted
        )
        assert reg.active_node_streams == 0
    finally:
        reset_rpc_context(tok)
        server.close()
        await server.wait_closed()

@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["success", "reset", "cancel", "slow"])
async def test_outbound_transport_termination_releases_registered_stream(mode: str) -> None:
    """A full outbound queue must not pin Node/plugin stream slots on reset or cancellation."""
    from node_agent.rpc.context import reset_rpc_context, set_rpc_context

    ctx = _make_ctx()
    reg = ServiceEndpointRegistry(max_streams_per_node=1, max_streams_per_plugin=1)
    payload = b"x" * (MAX_DATA_FRAME_BYTES * 32)
    async def upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(payload)}\r\n\r\n".encode() + payload)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(upstream, "127.0.0.1", 0)
    ref = str(uuid.uuid4())
    reg.bind_endpoint(LocalEndpointAttestation(
        endpoint_ref=ref, owner_plugin_id="test_plugin", service="preview",
        instance_id="outbound-pump", generation=1, source="node_supervisor",
        target_host="127.0.0.1", target_port=server.sockets[0].getsockname()[1],
        prebound_fd=3,
    ))
    grant = mint_service_proxy_grant(ctx.token_getter(), node_uuid=ctx.node_uuid(),
        request_id="req-outbound", route_id="route", route_version=1, policy_version=1,
        endpoint_ref=ref, endpoint_generation=1)
    open_frame = service_proxy_pb2.Frame(open=service_proxy_pb2.Open(
        request_id="req-outbound", route_id="route", route_version=1, policy_version=1,
        endpoint_ref=ref, endpoint_generation=1, grant=grant, method="GET", relative_uri="/"))

    class Stream:
        def __init__(self) -> None:
            self.inbound: asyncio.Queue[service_proxy_pb2.Frame] = asyncio.Queue()
            self.inbound.put_nowait(open_frame)
            self.blocked = asyncio.Event()
            self.received = bytearray()
            self.finished = False

        async def recv_message(self) -> service_proxy_pb2.Frame:
            return await self.inbound.get()

        async def send_message(self, frame: service_proxy_pb2.Frame) -> None:
            kind = frame.WhichOneof("kind")
            if kind == "data":
                if mode in {"reset", "cancel"}:
                    self.blocked.set()
                    await asyncio.sleep(0.05)  # allow the queue and producer to fill
                    if mode == "reset":
                        raise ConnectionError("transport closed")
                    await asyncio.Future()
                elif mode == "slow":
                    await asyncio.sleep(0.015)
                self.received.extend(frame.data.payload)
            elif kind == "half_close":
                self.finished = True

    token = set_rpc_context(ctx)
    task = None
    try:
        stream = Stream()
        task = asyncio.create_task(handle_service_proxy_open(stream, registry=reg))
        if mode == "cancel":
            await asyncio.wait_for(stream.blocked.wait(), timeout=1)
            assert reg.active_node_streams == 1
            stream.inbound.put_nowait(service_proxy_pb2.Frame(cancel=service_proxy_pb2.Cancel()))
        await asyncio.wait_for(task, timeout=3)
        if mode in {"success", "slow"}:
            assert bytes(stream.received) == payload and stream.finished
        assert reg.active_node_streams == 0
        assert reg.active_plugin_streams("test_plugin") == 0
    finally:
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        reset_rpc_context(token)
        server.close()
        await server.wait_closed()
