"""gRPC 反向隧道恢复、PKI 引导与证书 < 1/3 自动续期单元测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import time
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from node_agent.rpc.client_tunnel import (
    CertificatePaths,
    NodeCertificateManager,
    NodeGrpcTunnelClient,
    cert_needs_renewal,
    generate_ecdsa_p256_csr,
)
from utils import auth


def _make_signed_cert(
    *,
    not_before: datetime,
    not_after: datetime,
    common_name: str = "node-1",
) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )
    return (
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        cert.public_bytes(serialization.Encoding.PEM),
    )


def test_access_token_expiry_hint_uses_refresh_window() -> None:
    import base64, json

    def _unsigned_access_token(exp: float) -> str:
        def encode(value: dict) -> str:
            raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        return f"{encode({'alg': 'none'})}.{encode({'exp': exp})}.signature"

    now = time.time()
    assert auth.access_token_expires_soon(_unsigned_access_token(now + 299), now=now)
    assert not auth.access_token_expires_soon(_unsigned_access_token(now + 301), now=now)


def test_cert_needs_renewal_when_remaining_lifetime_below_one_third() -> None:
    now = datetime.now(timezone.utc)
    # 30-day cert with 15 days left -> no renewal
    _, fresh_pem = _make_signed_cert(not_before=now - timedelta(days=15), not_after=now + timedelta(days=15))
    assert not cert_needs_renewal(fresh_pem, now=now)

    # 30-day cert with 9 days left (< 10 days = 1/3) -> needs renewal
    _, aging_pem = _make_signed_cert(not_before=now - timedelta(days=21), not_after=now + timedelta(days=9))
    assert cert_needs_renewal(aging_pem, now=now)


def test_tunnel_run_forever_retries_with_exponential_backoff_on_error() -> None:
    client = NodeGrpcTunnelClient(session=None, config_getter=lambda: {"server": {"client_name": "n1"}})
    attempts = 0
    sleeps: list[float] = []

    async def fake_run_once() -> None:
        nonlocal attempts
        attempts += 1
        if attempts >= 4:
            client._closing = True
            return
        raise RuntimeError("transient connection error")

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    client.run_once = fake_run_once  # type: ignore[method-assign]
    with patch("node_agent.rpc.client_tunnel.asyncio.sleep", side_effect=fake_sleep):
        asyncio.run(client.run_forever())

    assert attempts == 4
    assert sleeps == [2, 4, 8]


def test_gateway_endpoint_is_persisted_and_reloaded(tmp_path: Path) -> None:
    """入网发现的网关端点必须落盘，重启后无需重新入网才能重连。"""
    client = NodeGrpcTunnelClient(session=None, config_getter=lambda: {"server": {}})
    endpoint_file = tmp_path / "pki" / "gateway_grpc_endpoint"
    endpoint_file.parent.mkdir()
    client._discovered_endpoint_path = lambda: endpoint_file

    assert client._load_discovered_endpoint() == ""

    client._persist_gateway_endpoint(" gw.example.com:9443\n")
    assert endpoint_file.read_text(encoding="utf-8") == "gw.example.com:9443"
    assert client._load_discovered_endpoint() == "gw.example.com:9443"


def test_gateway_endpoint_file_symlink_is_rejected(tmp_path: Path) -> None:
    """端点文件被替换为符号链接时不读取，避免跟随到任意宿主文件。"""
    client = NodeGrpcTunnelClient(session=None, config_getter=lambda: {"server": {}})
    endpoint_file = tmp_path / "gateway_grpc_endpoint"
    target = tmp_path / "target.txt"
    target.write_text("evil.example.com:9443", encoding="utf-8")
    endpoint_file.symlink_to(target)
    client._discovered_endpoint_path = lambda: endpoint_file

    assert client._load_discovered_endpoint() == ""


def test_open_reverse_downlink_returns_writer_keepalive(monkeypatch) -> None:
    """反向连接必须把 StreamWriter 引用交还调用方，避免 __del__ 立刻断开连接。"""
    from unittest.mock import MagicMock

    from node_agent.rpc import client_tunnel

    reader = MagicMock()
    writer = MagicMock()

    async def fake_open_connection(*args, **kwargs):
        return reader, writer

    async def fake_attach(actual_reader, actual_writer, epoch, server):
        assert actual_reader is reader
        assert actual_writer is writer
        return MagicMock(), MagicMock()

    monkeypatch.setattr(client_tunnel.asyncio, "open_connection", fake_open_connection)
    monkeypatch.setattr(client_tunnel, "attach_reverse_downlink", fake_attach)

    _transport, _closed, keepalive = asyncio.run(
        client_tunnel.open_reverse_downlink(
            "gateway", 9443, None, "epoch-1", MagicMock()
        )
    )

    assert keepalive == (reader, writer)


def test_certificate_manager_detects_missing_or_valid_identity(tmp_path: Path) -> None:
    paths = CertificatePaths(
        ca_file=tmp_path / "ca.pem",
        cert_file=tmp_path / "node.crt",
        key_file=tmp_path / "node.key",
    )
    mgr = NodeCertificateManager(paths)
    assert not mgr.has_valid_identity()

    now = datetime.now(timezone.utc)
    key_pem, cert_pem = _make_signed_cert(not_before=now - timedelta(days=1), not_after=now + timedelta(days=29))
    paths.ca_file.write_bytes(cert_pem)
    paths.cert_file.write_bytes(cert_pem)
    paths.key_file.write_bytes(key_pem)
    assert mgr.has_valid_identity()
    assert not mgr.needs_renewal(now=now)
    _k, csr = generate_ecdsa_p256_csr("node-1", "node-name")
    assert "BEGIN CERTIFICATE REQUEST" in csr


def test_csr_keeps_unicode_display_name_out_of_dns_identity() -> None:
    node_uuid = "06b41aa1-2fe8-4f0e-8103-ebda022d8896"
    for display_name in ("边缘网关", "GPU server 组一", "edge-gateway", ""):
        key_pem, csr_pem = generate_ecdsa_p256_csr(node_uuid, display_name)
        csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
        key = serialization.load_pem_private_key(key_pem, password=None)
        assert csr.is_signature_valid
        assert csr.public_key().public_numbers() == key.public_key().public_numbers()
        assert csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == node_uuid
        ous = csr.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
        assert [ou.value for ou in ous] == ([display_name] if display_name else [])
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert san.get_values_for_type(x509.DNSName) == [node_uuid]


def test_init_config_converts_heartbeat_ms_to_seconds() -> None:
    """面板心跳间隔以毫秒下发，Runner 必须换算为秒并保持秒级下限。"""
    client = NodeGrpcTunnelClient(
        object(),
        config_getter=lambda: {"server": {"node_uuid": "node-1", "client_token": "token"}},
    )

    asyncio.run(client._on_init_config({"heartbeat_time": 15_000, "upload_data_interval": 5}))
    assert client._heartbeat_interval == 15

    asyncio.run(client._on_init_config({"heartbeat_time": 3_000, "upload_data_interval": 5}))
    assert client._heartbeat_interval == 5

    asyncio.run(client._on_init_config({"heartbeat_time": 12_345, "upload_data_interval": 5}))
    assert client._heartbeat_interval == 12, "毫秒换算必须向下取整到整秒"

    asyncio.run(client._on_init_config({"heartbeat_time": 4_999, "upload_data_interval": 5}))
    assert client._heartbeat_interval == 5, "不足一秒部分不得被当作额外心跳周期"
