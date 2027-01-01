"""声明式 @rpc_method / @plugin_action 注册表、5 层拦截器与 PKI 引导单元测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import time
from types import MappingProxyType
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from grpclib.const import Cardinality, Status
from grpclib.exceptions import GRPCError
import pytest

from node_agent.gen.tenon_proto.method_policy import METHOD_POLICIES
from node_agent.gen.tenon_proto.tenon.common.v1.common_pb2 import Ack
from node_agent.gen.tenon_proto.tenon.gateway.v1 import lifecycle_pb2
from node_agent.gen.tenon_proto.tenon.node.v1 import command_pb2, files_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.command_grpc import CommandExecutionServiceStub
from node_agent.protocol.signing import generate_grpc_signature
from node_agent.rpc.bootstrap import build_grpclib_mapping, get_registered_methods
from node_agent.rpc.client_tunnel import (
    CertificatePaths,
    NodeCertificateManager,
    cert_needs_renewal,
)
from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext
from node_agent.rpc.interceptors import (
    BoundedExecutorInterceptor,
    RateLimitInterceptor,
    SafeFlagGateInterceptor,
    SanitizedAuditLogInterceptor,
    SignatureVerifyInterceptor,
    sanitize_metadata,
    sanitize_text,
    wrap_endpoint_with_interceptors,
)
from node_agent.rpc.registry import (
    PluginActionRegistry,
    RpcEndpointSpec,
    RpcModuleRegistry,
    plugin_action,
)
from node_agent.services.system_storage.switch_gate import StorageSwitchBusy


class _FakeStream:
    def __init__(self, msg=None, metadata=None) -> None:
        self._msg = msg
        self.metadata = metadata or {}
        self.peer = None
        self.deadline = None
        self.user_agent = None
        self.responses = []

    async def recv_message(self):
        return self._msg

    async def send_message(self, message, *, end=False):
        self.responses.append(message)


def _new_ctx(
    *,
    safe: dict | None = None,
    token: str = "secret-node-token",
    data_root: Path | None = None,
) -> RpcNodeContext:
    return RpcNodeContext(
        config_getter=lambda: {"safe": safe or {}},
        token_getter=lambda: token,
        outbound=GrpcOutboundBridge(lambda: "node-unit-1"),
        data_root_getter=(lambda: data_root) if data_root is not None else None,
    )


def test_rpc_module_registry_rejects_duplicate_and_exports_frozen_mapping() -> None:
    reg = RpcModuleRegistry("test_domain")

    @reg.rpc_method(CommandExecutionServiceStub, "AbortShell", critical=True, safe_flag="execute_command")
    async def _first(_stream):
        return None

    with pytest.raises(ValueError, match="Duplicate RPC registration"):
        @reg.rpc_method(CommandExecutionServiceStub, "AbortShell", critical=True)
        async def _dup(_stream):
            return None

    exported = reg.export()
    assert isinstance(exported, MappingProxyType)
    with pytest.raises(TypeError):
        exported["/fake"] = exported["/tenon.node.v1.CommandExecutionService/AbortShell"]  # type: ignore[index]


def test_plugin_action_registry_isolation_and_freeze() -> None:
    reg = PluginActionRegistry()

    class _PluginHandler:
        @plugin_action("run_job", critical=True, timeout_seconds=12.0)
        async def run_job(self, payload: dict) -> dict:
            return {"ran": payload}

    specs = reg.register_decorated("alpha", _PluginHandler())
    assert len(specs) == 1
    assert specs[0].qualified_name == "plugin:alpha:run_job"
    assert specs[0].critical is True
    assert specs[0].timeout_seconds == 12.0

    # 禁止同 plugin 或跨插件覆写
    with pytest.raises(ValueError, match="already registered"):
        reg.register_action("alpha", "run_job", lambda p: p)

    reg.register_action("beta", "run_job", lambda p: {"beta": p})
    exported = reg.export()
    assert isinstance(exported, MappingProxyType)
    assert "plugin:alpha:run_job" in exported
    assert "plugin:beta:run_job" in exported

    reg.unregister_plugin("alpha")
    assert reg.resolve("plugin:alpha:run_job") is None
    assert reg.resolve("plugin:beta:run_job") is not None


def test_bootstrap_matches_all_proto_policies_exactly() -> None:
    registered = get_registered_methods()
    expected = {
        fm: pol
        for fm, pol in METHOD_POLICIES.items()
        if pol.service.startswith("tenon.node.v1.")
    }
    assert set(registered.keys()) == set(expected.keys())
    assert len(registered) == 119
    for fm, spec in registered.items():
        pol = expected[fm]
        assert spec.critical == pol.critical
        assert (spec.safe_flag or "") == pol.safe_flag


@pytest.mark.asyncio
async def test_rate_limit_interceptor_blocks_excess_requests() -> None:
    ctx = _new_ctx()
    limiter = RateLimitInterceptor(limit_per_minute=3, window_seconds=60.0)

    async def _ok(stream):
        await stream.send_message(Ack(ok=True))

    spec = RpcEndpointSpec(
        full_method="/tenon.node.v1.CommandExecutionService/AbortShell",
        cardinality=Cardinality.UNARY_UNARY,
        request_type=command_pb2.AbortShellRequest,
        response_type=Ack,
        handler=_ok,
        critical=False,
    )
    wrapped = wrap_endpoint_with_interceptors(spec, lambda: ctx, rate_limiter=limiter)
    for _ in range(3):
        await wrapped(_FakeStream(command_pb2.AbortShellRequest(task_uuid="t1")))

    with pytest.raises(GRPCError) as exc_info:
        await wrapped(_FakeStream(command_pb2.AbortShellRequest(task_uuid="t1")))
    assert exc_info.value.status == Status.RESOURCE_EXHAUSTED


@pytest.mark.asyncio
async def test_signature_verify_interceptor_blocks_tamper_expired_and_replay() -> None:
    token = "node-sign-secret"
    method = "/tenon.node.v1.CommandExecutionService/AbortShell"
    ctx = _new_ctx(safe={"execute_command": True}, token=token)
    called = 0

    async def _ok(stream):
        nonlocal called
        called += 1
        req = await stream.recv_message()
        await stream.send_message(Ack(ok=True, message=req.task_uuid))

    spec = RpcEndpointSpec(
        full_method=method,
        cardinality=Cardinality.UNARY_UNARY,
        request_type=command_pb2.AbortShellRequest,
        response_type=Ack,
        handler=_ok,
        critical=True,
        safe_flag="execute_command",
    )
    wrapped = wrap_endpoint_with_interceptors(spec, lambda: ctx)
    req = command_pb2.AbortShellRequest(task_uuid="task-123")
    raw_bytes = req.SerializeToString(deterministic=True)

    # 1. Missing headers -> PERMISSION_DENIED
    with pytest.raises(GRPCError) as exc_missing:
        await wrapped(_FakeStream(req, {}))
    assert exc_missing.value.status == Status.PERMISSION_DENIED

    # 2. Tampered body -> PERMISSION_DENIED
    good_meta = generate_grpc_signature(token, method, raw_bytes)
    tampered_req = command_pb2.AbortShellRequest(task_uuid="task-evil")
    with pytest.raises(GRPCError) as exc_tampered:
        await wrapped(_FakeStream(tampered_req, good_meta))
    assert exc_tampered.value.status == Status.PERMISSION_DENIED

    # 3. Expired timestamp -> PERMISSION_DENIED
    expired_meta = generate_grpc_signature(
        token, method, raw_bytes, timestamp=str(time.time() - 400.0)
    )
    with pytest.raises(GRPCError) as exc_expired:
        await wrapped(_FakeStream(req, expired_meta))
    assert exc_expired.value.status == Status.PERMISSION_DENIED

    # 4. Valid call passes, second call with same nonce+sig is blocked as replay
    stream_ok = _FakeStream(req, good_meta)
    await wrapped(stream_ok)
    assert called == 1
    assert stream_ok.responses[0].ok is True

    with pytest.raises(GRPCError) as exc_replay:
        await wrapped(_FakeStream(req, good_meta))
    assert exc_replay.value.status == Status.PERMISSION_DENIED
    assert called == 1


@pytest.mark.asyncio
async def test_critical_plugin_invoke_requires_valid_signature_and_rejects_replay() -> None:
    """关键插件 RPC 先验签，再进入插件执行；禁止无签名、篡改和回放。"""
    from node_agent.gen.tenon_proto.tenon.node.v1 import plugin_pb2
    from node_agent.rpc.handlers import plugins

    method = "/tenon.node.v1.PluginService/Invoke"
    token = "plugin-signature-test-token"
    spec = plugins.REGISTRY.export()[method]
    assert spec.critical is True
    assert spec.safe_flag == "load_plugins"
    ctx = _new_ctx(safe={"load_plugins": True}, token=token)
    wrapped = wrap_endpoint_with_interceptors(spec, lambda: ctx)
    req = plugin_pb2.PluginInvokeRequest(
        plugin_id="test_plugin", action="discover", request_id="req-sig-1", payload_json=b"{}",
    )
    meta = generate_grpc_signature(token, method, req.SerializeToString(deterministic=True))
    forged = plugin_pb2.PluginInvokeRequest(
        plugin_id="test_plugin", action="mutating_action", request_id="req-sig-1", payload_json=b"{}",
    )
    with patch.object(plugins, "_invoke_plugin_core", return_value=(True, {"ok": True}, "")) as invoke:
        for message, metadata in ((req, {}), (forged, meta)):
            with pytest.raises(GRPCError) as exc_info:
                await wrapped(_FakeStream(message, metadata))
            assert exc_info.value.status == Status.PERMISSION_DENIED
        invoke.assert_not_awaited()
        stream = _FakeStream(req, meta)
        await wrapped(stream)
        assert stream.responses[0].ok is True
        invoke.assert_awaited_once()
        with pytest.raises(GRPCError) as exc_replay:
            await wrapped(_FakeStream(req, meta))
        assert exc_replay.value.status == Status.PERMISSION_DENIED
        invoke.assert_awaited_once()


@pytest.mark.asyncio
async def test_safe_flag_and_storage_switch_gate_interceptor(tmp_path: Path) -> None:
    token = "gate-secret"
    method = "/tenon.node.v1.FileService/Write"
    req = files_pb2.FileWriteRequest(request_id="r1", path="a.txt", content="hi")
    meta = generate_grpc_signature(token, method, req.SerializeToString(deterministic=True))

    # safe_flag disabled -> PERMISSION_DENIED
    ctx_disabled = _new_ctx(safe={"file_manager": False}, token=token, data_root=tmp_path)
    wrapped_disabled = build_grpclib_mapping(lambda: ctx_disabled)[method].func
    with pytest.raises(GRPCError) as exc_flag:
        await wrapped_disabled(_FakeStream(req, meta))
    assert exc_flag.value.status == Status.PERMISSION_DENIED

    # StorageSwitchBusy -> FAILED_PRECONDITION
    ctx_switching = _new_ctx(safe={"file_manager": True}, token=token, data_root=tmp_path)
    meta2 = generate_grpc_signature(token, method, req.SerializeToString(deterministic=True))
    wrapped_switching = build_grpclib_mapping(lambda: ctx_switching)[method].func
    with patch(
        "node_agent.rpc.interceptors.refuse_when_switching",
        side_effect=StorageSwitchBusy("数据目录正在切换"),
    ):
        with pytest.raises(GRPCError) as exc_switch:
            await wrapped_switching(_FakeStream(req, meta2))
    assert exc_switch.value.status == Status.FAILED_PRECONDITION


@pytest.mark.asyncio
async def test_bounded_executor_timeout_and_sanitized_audit_mapping() -> None:
    ctx = _new_ctx()

    async def _slow(_stream):
        await asyncio.sleep(0.2)

    spec_slow = RpcEndpointSpec(
        full_method="/tenon.node.v1.Test/Slow",
        cardinality=Cardinality.UNARY_UNARY,
        request_type=Ack,
        response_type=Ack,
        handler=_slow,
        critical=False,
        timeout_seconds=0.02,
        executor_pool="package_cache",
    )
    wrapped_slow = wrap_endpoint_with_interceptors(spec_slow, lambda: ctx)
    with pytest.raises(GRPCError) as exc_to:
        await wrapped_slow(_FakeStream(Ack()))
    assert exc_to.value.status == Status.DEADLINE_EXCEEDED

    # Error mapping
    async def _bad_arg(_stream):
        raise ValueError("bad field")

    spec_bad = RpcEndpointSpec(
        full_method="/tenon.node.v1.Test/Bad",
        cardinality=Cardinality.UNARY_UNARY,
        request_type=Ack,
        response_type=Ack,
        handler=_bad_arg,
        critical=False,
    )
    with pytest.raises(GRPCError) as exc_arg:
        await wrap_endpoint_with_interceptors(spec_bad, lambda: ctx)(_FakeStream(Ack()))
    assert exc_arg.value.status == Status.INVALID_ARGUMENT

    redacted = sanitize_metadata({
        "authorization": "Bearer topsecret",
        "x-tenon-sign-hmac": "abcd",
        "x-node": "password=mysecret",
    })
    assert redacted["authorization"] == "[REDACTED]"
    assert redacted["x-tenon-sign-hmac"] == "[REDACTED]"
    assert "mysecret" not in redacted["x-node"]
    assert "topsecret" not in sanitize_text("token=topsecret ok")


@pytest.mark.asyncio
async def test_pki_enrollment_uses_exact_paths_and_0600_key_and_renews_under_one_third(tmp_path: Path) -> None:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Tenon Test CA")])
    now = datetime.now(timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    def _sign_csr(csr_pem: str, *, days_left: int, total_days: int = 30) -> str:
        csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
        nb = now - timedelta(days=total_days - days_left)
        na = now + timedelta(days=days_left)
        leaf = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(ca_name)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(nb)
            .not_valid_after(na)
            .sign(ca_key, hashes.SHA256())
        )
        return leaf.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    requested_urls: list[tuple[str, str]] = []

    class _Resp:
        def __init__(self, status: int, data: dict) -> None:
            self.status = status
            self._data = data

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def json(self):
            return {"data": self._data}

        async def text(self):
            return str(self._data)

    class _FakeSession:
        def get(self, url: str, **_kwargs):
            requested_urls.append(("GET", url))
            return _Resp(200, {"ca_pem": ca_pem})

        def post(self, url: str, json: dict, **_kwargs):
            requested_urls.append(("POST", url))
            cert_pem = _sign_csr(json["csr_pem"], days_left=5, total_days=30)
            return _Resp(
                200,
                {
                    "client_cert_pem": cert_pem,
                    "ca_chain_pem": ca_pem,
                    "serial_number": "abc1",
                    "expires_at": (now + timedelta(days=5)).isoformat(),
                    "gateway_grpc_endpoint": "127.0.0.1:9443",
                },
            )

    paths = CertificatePaths(
        ca_file=tmp_path / "ca.pem",
        cert_file=tmp_path / "node.crt",
        key_file=tmp_path / "node.key",
    )
    mgr = NodeCertificateManager(paths)
    res = await mgr.enroll(
        _FakeSession(),  # type: ignore[arg-type]
        "https://panel.example.test",
        node_uuid="11111111-1111-4111-8111-111111111111",
        node_name="node-a",
        bootstrap_token="boot-secret",
    )
    assert requested_urls == [
        ("GET", "https://panel.example.test/api/auth/node/ca"),
        ("POST", "https://panel.example.test/api/auth/node/enroll"),
    ]
    assert res.gateway_grpc_endpoint == "127.0.0.1:9443"
    if os.name != "nt":
        assert (os.stat(paths.key_file).st_mode & 0o777) == 0o600
    assert cert_needs_renewal(paths.cert_file.read_bytes(), now=now)

    # Renew via gRPC stub when < 1/3 lifetime remaining
    class _FakeLifecycleStub:
        async def RenewCertificate(self, req: lifecycle_pb2.RenewCertificateRequest, *, metadata=None):
            assert "x-tenon-sign-hmac" in (metadata or {})
            new_cert = _sign_csr(req.csr_pem.decode("utf-8"), days_left=30, total_days=30)
            return lifecycle_pb2.RenewCertificateResponse(
                ok=True,
                code="OK",
                certificate_pem=new_cert.encode("utf-8"),
                ca_chain_pem=ca_pem.encode("utf-8"),
                serial="newserial",
            )

    renewed = await mgr.renew_via_grpc(
        _FakeLifecycleStub(),  # type: ignore[arg-type]
        node_uuid="11111111-1111-4111-8111-111111111111",
        node_token="tok",
    )
    assert renewed is True
    assert not cert_needs_renewal(paths.cert_file.read_bytes(), now=now)
    if os.name != "nt":
        assert (os.stat(paths.key_file).st_mode & 0o777) == 0o600


@pytest.mark.asyncio
async def test_probe_capabilities_not_blocked_by_system_service_management_safe_flag() -> None:
    from node_agent.gen.tenon_proto.tenon.node.v1 import system_management_pb2

    token = "probe-secret"
    method = "/tenon.node.v1.SystemManagementService/ProbeCapabilities"
    registered = get_registered_methods()
    assert not registered[method].safe_flag
    assert METHOD_POLICIES[method].safe_flag == ""

    ctx = _new_ctx(
        safe={"system_service_management": False, "system_firewall_management": False},
        token=token,
    )
    req = system_management_pb2.ProbeCapabilitiesRequest(refresh=False)
    meta = generate_grpc_signature(token, method, req.SerializeToString(deterministic=True))
    wrapped = build_grpclib_mapping(lambda: ctx)[method].func
    stream = _FakeStream(req, meta)
    await wrapped(stream)
    assert len(stream.responses) == 1
    assert isinstance(stream.responses[0], system_management_pb2.ProbeCapabilitiesResponse)
