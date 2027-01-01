"""纯 Python grpclib 反向 mTLS HTTP/2 双连接隧道与 PKI 证书生命周期管理。

协议流程：
1. PKI 引导与续期：
   - 发现 CA：``GET /api/auth/node/ca``
   - 注册签发：``POST /api/auth/node/enroll``（ECDSA P-256 + PKCS#10 CSR，私钥 0600 落盘）
   - 生命周期续期：剩余有效期 < 1/3 时通过 ``NodeLifecycleService.RenewCertificate`` 自动续期
2. 双 mTLS HTTP/2 连接：
   - Uplink：``grpclib.client.Channel`` 发起 ``Handshake`` 获取 ``x-tenon-conn-epoch`` 与初始化配置，
     持续运行心跳、清单哈希差分上报、``PushTelemetry`` 流与 ``ReportEvent`` 异步事件上报；
   - Reverse Downlink：同一 ``mtls_ctx`` 建连后写入 ``TENON-REV-H2\\n{conn_epoch}\\n``，
     随后将底层 transport 直接切换给 ``grpclib.server.Server`` 反转服务 Panel/Gateway 下行 RPC。
"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import platform
import secrets
import socket
import ssl
import time
from typing import Any, Callable
from urllib.parse import urlparse

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import grpclib.client
import grpclib.server
from grpclib.const import Status
from grpclib.exceptions import GRPCError
import psutil

from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2
from node_agent.transport.connection_config import NodeConnectionConfig
from node_agent.gen.tenon_proto.tenon.gateway.v1 import (
    async_events_pb2,
    lifecycle_pb2,
    telemetry_pb2,
)
from node_agent.gen.tenon_proto.tenon.gateway.v1.async_events_grpc import (
    NodeAsyncEventServiceStub,
)
from node_agent.gen.tenon_proto.tenon.gateway.v1.lifecycle_grpc import (
    NodeLifecycleServiceStub,
)
from node_agent.gen.tenon_proto.tenon.gateway.v1.telemetry_grpc import (
    NodeTelemetryServiceStub,
)
from node_agent.protocol.signing import generate_grpc_signature
from node_agent.rpc.bootstrap import build_grpc_server
from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext
from node_agent.rpc.handlers.diagnostics import build_mig_inventory_pb
from node_agent.rpc.handlers.lifecycle import apply_init_config, report_upgrade_outcome
from node_agent.rpc.handlers.storage import run_storage_reclaim
from node_agent.rpc.handlers.system_management import (
    recover_system_management_rollbacks,
    system_user_gc,
    system_user_reconcile,
)
from node_agent.services.system_maintenance import detect_system_profile
from utils.logger import logger
from utils.node import (
    collect_static_mig_inventory,
    get_accelerator_usage,
    get_disk_io_counters,
    get_disk_list,
    get_network_io_counters,
)
from utils.security import coerce_int, data_root, safe_data_dir

PROTOCOL_VERSION = 32
REVERSE_TUNNEL_PREFACE_PREFIX = "TENON-REV-H2"

_DEFAULT_CAPABILITIES: tuple[str, ...] = (
    "reliable_output_batch_v1",
    "reliable_output_gap_v1",
    "pip_proxy_v1",
    "system_operation",
    "system_maintenance",
    "system_service_management",
    "system_firewall_management",
    "system_user_manage",
    "network_diagnose",
    "diagnostic_collect",
    "system_log_query",
    "system_log_follow",
    "inventory_collect",
    "package_inventory_collect",
    "gpu_health_collect",
    "maintenance_preview_execute",
    "package_cache_preview",
    "package_cache_execute",
    "exec_shell_single",
    "artifact_upload",
    "per_proc_gpu",
    "deploy_bundle",
    "drift_probe",
    "node_upgrade",
    "storage_inventory",
    "storage_manage",
    "storage_destructive",
    "storage_config",
    "docker_builder_prune",
    "grpc_reverse_tunnel",
    "service_proxy_v1",
)

_SAFE_FLAG_KEYS: tuple[tuple[str, bool], ...] = (
    ("connect_terminal", False),
    ("execute_command", False),
    ("file_manager", True),
    ("download_file", True),
    ("docker_manager", False),
    ("load_plugins", False),
    ("process_list", False),
    ("process_kill", False),
    ("remote_desktop", False),
    ("system_operation", False),
    ("system_maintenance", False),
    ("network_diagnose", False),
    ("diagnostic_collect", False),
    ("system_log_query", False),
    ("system_log_follow", False),
    ("inventory_collect", True),
    ("package_inventory_collect", True),
    ("artifact_upload", False),
    ("per_proc_gpu", False),
    ("deploy_bundle", False),
    ("drift_probe", False),
    ("node_upgrade", False),
    ("maintenance_preview_execute", False),
    ("package_cache_preview", True),
    ("package_cache_execute", False),
    ("gpu_health_collect", False),
    ("system_service_management", False),
    ("system_firewall_management", False),
    ("storage_inventory", True),
    ("storage_manage", False),
    ("storage_destructive", False),
    ("storage_config", False),
    ("system_user_manage", False),
)


def generate_ecdsa_p256_csr(node_uuid: str, node_name: str = "") -> tuple[bytes, str]:
    """生成 ECDSA P-256 私钥与 PKCS#10 CSR PEM。"""
    private_key = ec.generate_private_key(ec.SECP256R1())
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, str(node_uuid))]
    if node_name:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, str(node_name)[:64]))
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(attrs))
    # 节点名称是可包含 Unicode 和空格的显示标签，不是 DNS 身份。
    # UUID 是唯一稳定的节点标识；面板按授权的 UUID 签发 SPIFFE URI。
    san_names: list[x509.GeneralName] = [x509.DNSName(str(node_uuid))]
    builder = builder.add_extension(x509.SubjectAlternativeName(san_names), critical=False)
    csr = builder.sign(private_key, hashes.SHA256())

    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    return key_pem, csr_pem


def cert_needs_renewal(cert_pem: bytes, *, now: datetime | None = None) -> bool:
    """当证书剩余有效期不足总有效期 1/3（或已过期/不可解析）时返回 True。"""
    if not cert_pem:
        return True
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
    except Exception:
        return True
    current = now or datetime.now(timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    total_seconds = (not_after - not_before).total_seconds()
    remaining_seconds = (not_after - current).total_seconds()
    if total_seconds <= 0 or remaining_seconds <= 0:
        return True
    return remaining_seconds < (total_seconds / 3.0)


def certificate_serial_hex(cert_pem: bytes) -> str:
    cert = x509.load_pem_x509_certificate(cert_pem)
    return format(cert.serial_number, "x")


def write_secret_file_atomic(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """原子落盘密钥/证书文件并严格强制权限（私钥默认 0600）。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp-{secrets.token_hex(6)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(tmp_path, flags, mode)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    if os.name != "nt":
        os.chmod(tmp_path, mode)
    os.replace(tmp_path, path)
    if os.name != "nt":
        os.chmod(path, mode)


def build_enroll_hmac_proof(
    node_token: str,
    node_uuid: str,
    csr_pem: str,
    *,
    timestamp: str | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """按 Panel 2A PKI 规范生成存量 node_token 注册证明。"""
    ts = str(int(time.time())) if timestamp is None else str(timestamp)
    nonce_val = secrets.token_hex(16) if nonce is None else str(nonce)
    csr_sha512 = hashlib.sha512(csr_pem.encode("utf-8")).hexdigest()
    message = f"{node_uuid}:{ts}:{nonce_val}:{csr_sha512}".encode("utf-8")
    signature = hmac.new(node_token.encode("utf-8"), message, hashlib.sha512).hexdigest()
    return {
        "timestamp": ts,
        "nonce": nonce_val,
        "signature": signature,
    }


@dataclass(frozen=True)
class CertificatePaths:
    ca_file: Path
    cert_file: Path
    key_file: Path


@dataclass(frozen=True)
class EnrollmentResult:
    ca_pem: str
    client_cert_pem: str
    serial_number: str
    expires_at: str
    gateway_grpc_endpoint: str


class NodeCertificateManager:
    """管理节点 PKI CA 发现、CSR 注册签发、0600 落盘与自动续期。"""

    def __init__(self, paths: CertificatePaths) -> None:
        self.paths = paths

    @classmethod
    def from_runtime_config(cls, runtime_config: dict[str, Any]) -> "NodeCertificateManager":
        server = runtime_config.get("server") if isinstance(runtime_config, dict) else {}
        server = server if isinstance(server, dict) else {}
        pki_dir = safe_data_dir("pki", create=True)
        ca_raw = str(server.get("tls_ca_file") or "").strip()
        cert_raw = str(server.get("tls_client_cert_file") or "").strip()
        key_raw = str(server.get("tls_client_key_file") or "").strip()
        return cls(
            CertificatePaths(
                ca_file=Path(ca_raw).expanduser() if ca_raw else pki_dir / "ca.pem",
                cert_file=Path(cert_raw).expanduser() if cert_raw else pki_dir / "node.crt",
                key_file=Path(key_raw).expanduser() if key_raw else pki_dir / "node.key",
            )
        )

    def has_valid_identity(self) -> bool:
        for p in (self.paths.ca_file, self.paths.cert_file, self.paths.key_file):
            if p.is_symlink() or not p.is_file():
                return False
        try:
            cert_bytes = self.paths.cert_file.read_bytes()
            x509.load_pem_x509_certificate(cert_bytes)
            key_bytes = self.paths.key_file.read_bytes()
            serialization.load_pem_private_key(key_bytes, password=None)
        except Exception:
            return False
        return True

    def needs_renewal(self, *, now: datetime | None = None) -> bool:
        if not self.has_valid_identity():
            return True
        return cert_needs_renewal(self.paths.cert_file.read_bytes(), now=now)

    def is_expired_or_missing(self, *, now: datetime | None = None) -> bool:
        if not self.has_valid_identity():
            return True
        try:
            cert = x509.load_pem_x509_certificate(self.paths.cert_file.read_bytes())
        except Exception:
            return True
        current = now or datetime.now(timezone.utc)
        return cert.not_valid_after_utc <= current

    async def fetch_ca(self, session: aiohttp.ClientSession, http_base_url: str) -> str:
        url = f"{http_base_url.rstrip('/')}/api/auth/node/ca"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
            if resp.status != 200:
                body = await resp.text()
                raise RuntimeError(f"GET /api/auth/node/ca failed ({resp.status}): {body[:256]}")
            payload = await resp.json()
        data = payload.get("data") if isinstance(payload, dict) and isinstance(payload.get("data"), dict) else payload
        ca_pem = str((data or {}).get("ca_pem") or "")
        if not ca_pem:
            raise RuntimeError("Panel /api/auth/node/ca response missing ca_pem")
        write_secret_file_atomic(self.paths.ca_file, ca_pem.encode("utf-8"), mode=0o644)
        return ca_pem

    async def enroll(
        self,
        session: aiohttp.ClientSession,
        http_base_url: str,
        *,
        node_uuid: str,
        node_name: str = "",
        bootstrap_token: str = "",
        node_token: str = "",
    ) -> EnrollmentResult:
        if self.paths.ca_file.is_symlink() or not self.paths.ca_file.is_file():
            await self.fetch_ca(session, http_base_url)

        key_pem, csr_pem = generate_ecdsa_p256_csr(node_uuid, node_name=node_name)
        body: dict[str, Any] = {
            "node_uuid": node_uuid,
            "csr_pem": csr_pem,
        }
        if bootstrap_token:
            body["bootstrap_token"] = bootstrap_token
        elif node_token:
            body.update(build_enroll_hmac_proof(node_token, node_uuid, csr_pem))
        else:
            raise PermissionError("Missing both bootstrap_token and node_token for enrollment")

        url = f"{http_base_url.rstrip('/')}/api/auth/node/enroll"
        async with session.post(url, json=body, timeout=aiohttp.ClientTimeout(total=20)) as resp:
            if resp.status < 200 or resp.status >= 300:
                err_text = await resp.text()
                raise RuntimeError(f"POST /api/auth/node/enroll failed ({resp.status}): {err_text[:256]}")
            payload = await resp.json()

        data = payload.get("data") if isinstance(payload, dict) and isinstance(payload.get("data"), dict) else payload
        if not isinstance(data, dict):
            raise RuntimeError("Invalid /api/auth/node/enroll response payload")

        client_cert_pem = str(data.get("client_cert_pem") or "")
        ca_chain_pem = str(data.get("ca_chain_pem") or "")
        if not client_cert_pem:
            raise RuntimeError("Enrollment response missing client_cert_pem")

        write_secret_file_atomic(self.paths.key_file, key_pem, mode=0o600)
        write_secret_file_atomic(self.paths.cert_file, client_cert_pem.encode("utf-8"), mode=0o644)
        if ca_chain_pem:
            write_secret_file_atomic(self.paths.ca_file, ca_chain_pem.encode("utf-8"), mode=0o644)

        return EnrollmentResult(
            ca_pem=ca_chain_pem or self.paths.ca_file.read_text(encoding="utf-8"),
            client_cert_pem=client_cert_pem,
            serial_number=str(data.get("serial_number") or certificate_serial_hex(client_cert_pem.encode("utf-8"))),
            expires_at=str(data.get("expires_at") or ""),
            gateway_grpc_endpoint=str(data.get("gateway_grpc_endpoint") or ""),
        )

    async def renew_via_grpc(
        self,
        stub: NodeLifecycleServiceStub,
        *,
        node_uuid: str,
        node_name: str = "",
        node_token: str = "",
    ) -> bool:
        if not self.has_valid_identity():
            return False
        current_serial = certificate_serial_hex(self.paths.cert_file.read_bytes())
        key_pem, csr_pem = generate_ecdsa_p256_csr(node_uuid, node_name=node_name)
        req = lifecycle_pb2.RenewCertificateRequest(
            node_uuid=node_uuid,
            csr_pem=csr_pem.encode("utf-8"),
            current_serial=current_serial,
            timestamp_ms=int(time.time() * 1000),
        )
        metadata: dict[str, str] = {}
        if node_token:
            metadata = generate_grpc_signature(
                node_token,
                "/tenon.gateway.v1.NodeLifecycleService/RenewCertificate",
                req.SerializeToString(deterministic=True),
            )
        resp = await stub.RenewCertificate(req, metadata=metadata)
        if not resp.ok or not resp.certificate_pem:
            logger.warning(f"gRPC 证书续期被拒绝: code={resp.code} msg={resp.message}")
            return False

        write_secret_file_atomic(self.paths.key_file, key_pem, mode=0o600)
        write_secret_file_atomic(self.paths.cert_file, bytes(resp.certificate_pem), mode=0o644)
        if resp.ca_chain_pem:
            write_secret_file_atomic(self.paths.ca_file, bytes(resp.ca_chain_pem), mode=0o644)
        logger.info(f"节点 mTLS 证书已续期: serial={resp.serial}")
        return True

    def build_mtls_ssl_context(self, *, check_hostname: bool = True) -> ssl.SSLContext:
        for label, path in (
            ("ca_file", self.paths.ca_file),
            ("cert_file", self.paths.cert_file),
            ("key_file", self.paths.key_file),
        ):
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"{label} missing or symlink: {path}")
        if os.name != "nt":
            mode = os.stat(self.paths.key_file).st_mode & 0o777
            if mode & 0o077:
                raise PermissionError(f"key_file permissions too permissive ({oct(mode)}): {self.paths.key_file}")

        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(self.paths.ca_file))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = bool(check_hostname)
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.set_alpn_protocols(["h2"])
        ctx.load_cert_chain(
            certfile=str(self.paths.cert_file),
            keyfile=str(self.paths.key_file),
        )
        return ctx


class _TrackedH2Protocol(asyncio.Protocol):
    """委托全部 HTTP/2 IO 给 ``grpclib`` 协议对象，同时跟踪断连事件。"""

    def __init__(self, inner: asyncio.Protocol, closed_event: asyncio.Event) -> None:
        self._inner = inner
        self._closed_event = closed_event

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._inner.connection_made(transport)

    def data_received(self, data: bytes) -> None:
        self._inner.data_received(data)

    def eof_received(self) -> bool | None:
        res = self._inner.eof_received()
        self._closed_event.set()
        return res

    def pause_writing(self) -> None:
        self._inner.pause_writing()

    def resume_writing(self) -> None:
        self._inner.resume_writing()

    def connection_lost(self, exc: Exception | None) -> None:
        try:
            self._inner.connection_lost(exc)
        finally:
            self._closed_event.set()


async def attach_reverse_downlink(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    conn_epoch: str,
    server: grpclib.server.Server,
) -> tuple[asyncio.BaseTransport, asyncio.Event]:
    """在已建立的 mTLS 流上发送 ``TENON-REV-H2`` preface 并反转为 ``grpclib`` 服务端。"""
    if not conn_epoch:
        raise ValueError("conn_epoch is required for reverse HTTP/2 downlink")
    preface = f"{REVERSE_TUNNEL_PREFACE_PREFIX}\n{conn_epoch}\n".encode("ascii")
    writer.write(preface)
    await writer.drain()

    closed_event = asyncio.Event()
    h2_proto = server._protocol_factory()
    tracked = _TrackedH2Protocol(h2_proto, closed_event)
    transport = writer.transport
    leftover = bytes(reader._buffer)
    if leftover:
        reader._buffer.clear()
    transport.set_protocol(tracked)
    tracked.connection_made(transport)
    if leftover:
        tracked.data_received(leftover)
    return transport, closed_event


async def open_reverse_downlink(
    host: str,
    port: int,
    ssl_ctx: ssl.SSLContext | None,
    conn_epoch: str,
    server: grpclib.server.Server,
    *,
    server_hostname: str | None = None,
) -> tuple[
    asyncio.BaseTransport,
    asyncio.Event,
    tuple[asyncio.StreamReader, asyncio.StreamWriter],
]:
    """建立反向 mTLS HTTP/2 TCP 连接并反转交由 ``grpclib.server.Server`` 处理请求。

    Returns:
        ``(transport, closed_event, keepalive)``。``keepalive`` 必须由调用方持有到
        连接结束：``StreamWriter.__del__`` 会关闭底层传输，提前丢失引用会立刻
        断开已交给 grpclib 服务端的反向连接。
    """
    conn_kwargs: dict[str, Any] = {"ssl": ssl_ctx}
    if ssl_ctx is not None and server_hostname:
        conn_kwargs["server_hostname"] = server_hostname
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, **conn_kwargs), timeout=30)
    try:
        transport, closed_event = await attach_reverse_downlink(
            reader, writer, conn_epoch, server
        )
    except BaseException:
        writer.close()
        raise
    return transport, closed_event, (reader, writer)


_INVENTORY_MIG_TTL_SECONDS = 300.0
_inventory_mig_cache: tuple[str, float, dict[str, Any]] | None = None
_INVENTORY_PROFILE_TTL_SECONDS = 300.0
_inventory_profile_cache: tuple[float, dict[str, Any]] | None = None


def _cached_system_profile_data() -> dict[str, Any]:
    """系统画像 5 分钟内复用：检测过程会拉起 sw_vers/包管理器探测子进程。"""
    global _inventory_profile_cache
    now = time.monotonic()
    cached = _inventory_profile_cache
    if cached is not None and now - cached[0] <= _INVENTORY_PROFILE_TTL_SECONDS:
        return cached[1]
    profile_data = detect_system_profile().to_data()
    _inventory_profile_cache = (now, profile_data)
    return profile_data


def _cached_static_mig_inventory(node_uuid: str) -> dict[str, Any]:
    """静态 GPU/MIG 拓扑 5 分钟内复用。

    NVML 初始化与 nvidia-smi 子进程成本较高，而拓扑只在 GPU 插拔、MIG 重配
    或驱动重启后变化；清单循环仍每 60 秒比对主机与磁盘信息，不受影响。
    """
    global _inventory_mig_cache
    now = time.monotonic()
    cached = _inventory_mig_cache
    if cached is not None and cached[0] == node_uuid and now - cached[1] <= _INVENTORY_MIG_TTL_SECONDS:
        return cached[2]
    payload = collect_static_mig_inventory(node_uuid)
    normalized: dict[str, Any] = payload if isinstance(payload, dict) else {"node_uuid": node_uuid}
    # 空结果可能是驱动/工具暂不可用；不缓存，下一轮清单采集继续重试。
    if normalized.get("gpus"):
        _inventory_mig_cache = (node_uuid, now, normalized)
    return normalized


_VIRTUAL_FS_TYPES = frozenset("tmpfs devtmpfs overlay squashfs proc sysfs cgroup cgroup2 ramfs autofs mqueue tracefs debugfs securityfs pstore hugetlbfs fuse.lxcfs nsfs efivarfs nfs nfs4 cifs".split())


def aggregate_physical_storage(disks, preferred_path="") -> tuple[int, int]:
    if preferred_path:
        try:
            usage = psutil.disk_usage(preferred_path)
            return usage.total, usage.free
        except OSError:
            pass
    seen = set()
    total = free = 0
    for disk in disks:
        if not disk.device or disk.device in seen or disk.device.startswith("/dev/loop") or disk.fs_type.lower() in _VIRTUAL_FS_TYPES:
            continue
        seen.add(disk.device)
        total += disk.total
        free += disk.free
    return total, free


def _inventory_storage():
    disks = _collect_disk_partitions_sync()
    path = data_root()
    return disks, aggregate_physical_storage(disks, str(path) if path.is_dir() else "")


def _collect_node_inventory_proto(node_uuid: str) -> lifecycle_pb2.ReportInventoryRequest:
    from node_agent.services.inventory import _cpu_model

    info = platform.uname()
    future = _TELEMETRY_DISK_EXECUTOR.submit(_inventory_storage)
    try:
        disks_pb, (total, free) = future.result(timeout=_TELEMETRY_DISK_TIMEOUT_SECONDS)
    except TimeoutError:
        future.cancel()
        disks_pb = list(_TELEMETRY_LAST_DISK_PARTITIONS)
        total, free = aggregate_physical_storage(disks_pb)
    profile_data = _cached_system_profile_data()
    sys_profile = common_pb2.SystemProfile(
        os_family=str(profile_data.get("os_family") or ""),
        product_name=str(profile_data.get("product_name") or ""),
        version=str(profile_data.get("version") or ""),
        build_version=str(profile_data.get("build_version") or ""),
        architecture=str(profile_data.get("architecture") or ""),
        system_role=str(profile_data.get("system_role") or ""),
        linux_id=str(profile_data.get("linux_id") or ""),
        openwrt_target=str(profile_data.get("openwrt_target") or ""),openwrt_arch=str(profile_data.get("openwrt_arch") or ""),kernel_vermagic=str(profile_data.get("kernel_vermagic") or ""),
        id_like=str(profile_data.get("id_like") or ""),
        version_id=str(profile_data.get("version_id") or ""),
        version_codename=str(profile_data.get("version_codename") or ""),
        pretty_name=str(profile_data.get("pretty_name") or ""),
        init_system=str(profile_data.get("init_system") or ""),
        package_manager=str(profile_data.get("package_manager") or ""),
        execution_identity=str(profile_data.get("execution_identity") or ""),
        elevated=bool(profile_data.get("elevated", False)),
        supports_sudo=bool(profile_data.get("supports_sudo", False)),
        capabilities=[str(c) for c in (profile_data.get("capabilities") or ())],
        support_state=str(profile_data.get("support_state") or ""),
        reboot_required=bool(profile_data.get("reboot_required", False)),
    )
    refresh_info = lifecycle_pb2.NodeRefreshInfo(
        system=str(info.system or ""),
        system_release=str(info.release or ""),
        system_build_version=str(info.version or ""),
        hostname=socket.gethostname(),
        boot_time=datetime.fromtimestamp(psutil.boot_time()).strftime("%Y-%m-%d %H:%M:%S"),
        cpu=lifecycle_pb2.CpuInventoryInfo(
            architecture=str(info.machine or ""),
            processor=int(psutil.cpu_count(logical=True) or 1),
            core=int(psutil.cpu_count(logical=False) or 1),
            model=_cpu_model()[:160],
        ),
        memory_total=int(psutil.virtual_memory().total),
        disks=disks_pb,
        storage_total_bytes=total,
        storage_free_bytes=free,
        system_profile=sys_profile,
    )
    mig_raw = _cached_static_mig_inventory(node_uuid)
    mig_pb = build_mig_inventory_pb(mig_raw)
    return lifecycle_pb2.ReportInventoryRequest(
        node_uuid=node_uuid,
        refresh_info=refresh_info,
        mig_inventory=mig_pb,
    )


_TELEMETRY_IO_SAMPLE_SECONDS = 0.2
_TELEMETRY_DISK_TIMEOUT_SECONDS = 0.5
# 挂载点容量采集可能被网络文件系统阻塞：固定单线程执行，超时复用上一份结果，
# 且未完成的采集复用一个 future，既不阻塞事件循环也不堆积阻塞线程。
_TELEMETRY_DISK_EXECUTOR = ThreadPoolExecutor(max_workers=1, thread_name_prefix="telemetry-disk")
_TELEMETRY_DISK_FUTURE: tuple[asyncio.AbstractEventLoop, asyncio.Future[list[common_pb2.DiskPartition]]] | None = None
_TELEMETRY_LAST_DISK_PARTITIONS: tuple[common_pb2.DiskPartition, ...] = ()


def _collect_disk_partitions_sync() -> list[common_pb2.DiskPartition]:
    """采集本机挂载点与容量（阻塞 IO，在专用线程执行）。"""
    disks_pb: list[common_pb2.DiskPartition] = []
    try:
        partitions = psutil.disk_partitions()
    except (OSError, psutil.Error):
        return disks_pb
    for partition in partitions:
        if str(partition.fstype).lower() in {"nfs", "nfs4", "cifs", "autofs"}:
            continue
        try:
            usage = psutil.disk_usage(partition.mountpoint)
            disks_pb.append(
                common_pb2.DiskPartition(
                    device=str(partition.device),
                    mount_point=str(partition.mountpoint),
                    fs_type=str(partition.fstype),
                    total=int(usage.total),
                    used=int(usage.used),
                    free=int(usage.free),
                )
            )
        except (OSError, psutil.Error):
            continue
    return disks_pb


def _log_disk_snapshot_failure(future: asyncio.Future[list[common_pb2.DiskPartition]]) -> None:
    """消费后台线程异常，避免未获取异常日志污染事件循环。"""
    if future.cancelled():
        return
    exc = future.exception()
    if exc is not None:
        logger.debug(f"采集挂载点容量失败: {exc}")


def _get_disk_snapshot_future(
    loop: asyncio.AbstractEventLoop,
) -> asyncio.Future[list[common_pb2.DiskPartition]]:
    global _TELEMETRY_DISK_FUTURE
    current = _TELEMETRY_DISK_FUTURE
    if current is not None and current[0] is loop:
        return current[1]
    future = loop.run_in_executor(_TELEMETRY_DISK_EXECUTOR, _collect_disk_partitions_sync)
    future.add_done_callback(_log_disk_snapshot_failure)
    _TELEMETRY_DISK_FUTURE = (loop, future)
    return future


async def _collect_disk_partitions_proto() -> list[common_pb2.DiskPartition]:
    """异步采集挂载点容量；阻塞超过阈值或失败时返回最近一次成功结果。"""
    global _TELEMETRY_DISK_FUTURE, _TELEMETRY_LAST_DISK_PARTITIONS
    loop = asyncio.get_running_loop()
    future = _get_disk_snapshot_future(loop)
    try:
        disks_pb = await asyncio.wait_for(
            asyncio.shield(future),
            timeout=_TELEMETRY_DISK_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError:
        logger.debug("采集挂载点容量超时，复用上次结果")
        return list(_TELEMETRY_LAST_DISK_PARTITIONS)
    except Exception as exc:
        logger.debug(f"采集挂载点容量失败，复用上次结果: {exc}")
        _TELEMETRY_DISK_FUTURE = None
        return list(_TELEMETRY_LAST_DISK_PARTITIONS)
    _TELEMETRY_DISK_FUTURE = None
    _TELEMETRY_LAST_DISK_PARTITIONS = tuple(disks_pb)
    return disks_pb


async def _collect_telemetry_batch_proto(
    node_uuid: str,
    batch_seq: int,
    accelerator_processes: list[dict[str, Any]] | None = None,
) -> telemetry_pb2.TelemetryBatch:
    now_ms = int(time.time() * 1000)
    loadavg = psutil.getloadavg()
    cpu_pct = float(psutil.cpu_percent(interval=None))
    per_core = [float(v) for v in (psutil.cpu_percent(interval=None, percpu=True) or ())]
    mem = psutil.virtual_memory()
    swap = psutil.swap_memory()
    disk_io, net_io, accelerators_raw, disks_pb = await asyncio.gather(
        get_disk_io_counters(_TELEMETRY_IO_SAMPLE_SECONDS),
        get_network_io_counters(_TELEMETRY_IO_SAMPLE_SECONDS),
        get_accelerator_usage(),
        _collect_disk_partitions_proto(),
    )

    usage_sample = telemetry_pb2.NodeUsageSample(
        ts_ms=now_ms,
        cpu_usage=cpu_pct,
        memory_total=int(mem.total),
        memory_used=int(mem.used),
        swap_total=int(swap.total),
        swap_used=int(swap.used),
        disk_io_read=int((disk_io or {}).get("read_bytes") or 0),
        disk_io_write=int((disk_io or {}).get("write_bytes") or 0),
        loadavg_1m=float(loadavg[0]),
        loadavg_5m=float(loadavg[1]),
        loadavg_15m=float(loadavg[2]),
        disk_partitions=disks_pb,
    )
    core_samples = [
        telemetry_pb2.CpuCoreSample(ts_ms=now_ms, core_index=idx, usage=val)
        for idx, val in enumerate(per_core)
    ]
    net_samples = [
        telemetry_pb2.NetworkSample(
            ts_ms=now_ms,
            port_name=str(port),
            bytes_sent=int(stats.get("bytes_sent") or 0),
            bytes_recv=int(stats.get("bytes_recv") or 0),
        )
        for port, stats in (net_io or {}).items()
        if isinstance(stats, dict)
    ]
    acc_samples: list[telemetry_pb2.AcceleratorSample] = []
    for acc in accelerators_raw or ():
        if not isinstance(acc, dict):
            continue
        memory = acc.get("memory")
        if not isinstance(memory, dict):
            memory = {}
        memory_total = memory.get("total", acc.get("memory_total"))
        memory_used = memory.get("used", acc.get("memory_used"))
        memory_usage = memory.get("usage", acc.get("memory_usage"))
        acc_samples.append(
            telemetry_pb2.AcceleratorSample(
                ts_ms=now_ms,
                accelerator_id=str(acc.get("accelerator_id") or acc.get("uuid") or ""),
                accelerator_type=str(acc.get("type") or acc.get("kind") or ""),
                vendor=str(acc.get("vendor") or ""),
                name=str(acc.get("name") or ""),
                device_index=int(acc.get("index") or 0),
                usage=float(acc.get("usage") or 0.0),
                memory_total=int(memory_total or 0),
                memory_used=int(memory_used or 0),
                memory_usage=float(memory_usage or 0.0),
                temperature=float(acc.get("temperature") or 0.0),
                power=float(acc.get("power") or 0.0),
                source=str(acc.get("source") or ""),
                has_usage=acc.get("usage") is not None,
                has_memory_total=memory_total is not None,
                has_memory_used=memory_used is not None,
                has_memory_usage=memory_usage is not None,
                has_temperature=acc.get("temperature") is not None,
                has_power=acc.get("power") is not None,
            )
        )

    accelerator_process_samples: list[telemetry_pb2.AcceleratorProcessSample] = []
    for item in accelerator_processes or ():
        if not isinstance(item, dict):
            continue
        try:
            ts_ns = int(item.get("ts") or 0)
            accelerator_process_samples.append(
                telemetry_pb2.AcceleratorProcessSample(
                    ts_ms=ts_ns // 1_000_000 if ts_ns > 0 else now_ms,
                    accelerator_id=str(item.get("accelerator_id") or ""),
                    pid=int(item.get("pid") or 0),
                    container_id=str(item.get("container_id") or "host"),
                    process_start_time_ns=int(item.get("process_start_time_ns") or 0),
                    gpu_mem_used_bytes=int(item.get("gpu_mem_used_bytes") or 0),
                    sm_util_pct=float(item.get("sm_util_pct") or 0.0),
                    enc_util_pct=float(item.get("enc_util_pct") or 0.0),
                    dec_util_pct=float(item.get("dec_util_pct") or 0.0),
                    job_id_hint=str(item.get("job_id_hint") or ""),
                    has_gpu_mem_used_bytes=True,
                    has_sm_util_pct=True,
                    has_enc_util_pct=True,
                    has_dec_util_pct=True,
                )
            )
        except (TypeError, ValueError):
            continue

    return telemetry_pb2.TelemetryBatch(
        node_uuid=node_uuid,
        batch_seq=batch_seq,
        sent_at_ms=now_ms,
        node_usages=[usage_sample],
        cpu_cores=core_samples,
        networks=net_samples,
        accelerators=acc_samples,
        accelerator_processes=accelerator_process_samples,
    )


def _parse_grpc_endpoint(endpoint: str, runtime_config: dict[str, Any]) -> tuple[str, int]:
    if endpoint:
        candidate = endpoint.strip()
        if "://" in candidate:
            parsed = urlparse(candidate)
            if parsed.hostname and parsed.port:
                return parsed.hostname, int(parsed.port)
        if ":" in candidate:
            host_part, port_part = candidate.rsplit(":", 1)
            return host_part.strip("[]"), int(port_part)
    server = runtime_config.get("server") if isinstance(runtime_config, dict) else {}
    server = server if isinstance(server, dict) else {}
    grpc_host = str(server.get("grpc_host") or server.get("server_host") or "127.0.0.1").strip()
    grpc_port = int(server.get("grpc_port") or server.get("server_port") or 9443)
    return grpc_host, grpc_port


class NodeGrpcTunnelClient:
    """运行纯 Python grpclib 双连接隧道（Uplink + Reverse Downlink）的节点客户端。"""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        *,
        config_getter: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self._session = session
        if config_getter is None:
            from utils.config import config as global_config

            self._config_getter = lambda: global_config().get_config()
        else:
            self._config_getter = config_getter

        self._closing = False
        self._reconnect_requested = asyncio.Event()
        self._outbound = GrpcOutboundBridge(self._node_uuid)
        self._services: NodeRuntimeServices | None = None
        self._ctx: RpcNodeContext | None = None
        self._heartbeat_interval = 30
        self._telemetry_interval = 5
        self._last_inventory_hash = ""
        self._discovered_gateway_endpoint = ""

    def _runtime_config(self) -> dict[str, Any]:
        return self._config_getter() or {}

    def _server_config(self) -> dict[str, Any]:
        srv = self._runtime_config().get("server")
        return srv if isinstance(srv, dict) else {}

    @staticmethod
    def _discovered_endpoint_path() -> Path:
        return safe_data_dir("pki", create=True) / "gateway_grpc_endpoint"

    def _load_discovered_endpoint(self) -> str:
        path = self._discovered_endpoint_path()
        try:
            if path.is_symlink() or not path.is_file():
                return ""
            return path.read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    def _persist_gateway_endpoint(self, endpoint: str) -> None:
        normalized = str(endpoint or "").strip()
        if not normalized:
            return
        write_secret_file_atomic(
            self._discovered_endpoint_path(),
            normalized.encode("utf-8"),
            mode=0o644,
        )

    def _node_uuid(self) -> str:
        srv = self._server_config()
        return str(srv.get("node_uuid") or srv.get("client_name") or "").strip()

    def _node_token(self) -> str:
        srv = self._server_config()
        return str(srv.get("client_token") or "").strip()

    def _build_context(self) -> RpcNodeContext:
        from node_agent.transport.runtime_services import NodeRuntimeServices

        runtime_cfg = self._runtime_config()
        conn_cfg = NodeConnectionConfig.from_runtime_config(runtime_cfg)
        if self._services is None:
            self._services = NodeRuntimeServices.create(
                self._outbound,
                self._session,
                conn_cfg,
                self._node_token(),
                self._runtime_config,
                {},
            )
        if self._ctx is None:
            self._ctx = RpcNodeContext(
                config_getter=self._runtime_config,
                token_getter=self._node_token,
                outbound=self._outbound,
                services=self._services,
                on_init_config=self._on_init_config,
                on_disconnect=self._on_disconnect,
            )
        return self._ctx

    async def _on_init_config(self, cfg: dict[str, Any]) -> None:
        # 面板配置的心跳间隔单位是毫秒（1000-30000），Runner 内部 sleep 使用秒。
        heartbeat_ms = coerce_int(
            cfg.get("heartbeat_time"), 3000, minimum=1000, maximum=30_000,
        )
        self._heartbeat_interval = max(5, heartbeat_ms // 1000)
        self._telemetry_interval = coerce_int(cfg.get("upload_data_interval"), 5, minimum=5, maximum=3600)

    async def _on_disconnect(self, reason: str) -> None:
        logger.warning(f"收到断连指令，准备重建隧道: {reason}")
        self._reconnect_requested.set()

    async def run_forever(self) -> None:
        backoff = 2
        while not self._closing:
            self._reconnect_requested.clear()
            try:
                await self.run_once()
                backoff = 2
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.error(f"gRPC 隧道异常断开: {exc}")
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 60)
        await self.close()

    async def run_once(self) -> None:
        runtime_cfg = self._runtime_config()
        conn_cfg = NodeConnectionConfig.from_runtime_config(runtime_cfg)
        cert_mgr = NodeCertificateManager.from_runtime_config(runtime_cfg)
        node_uuid = self._node_uuid()
        srv = self._server_config()
        node_name = str(srv.get("client_name") or node_uuid)
        bootstrap_token = str(srv.get("bootstrap_token") or "").strip()
        node_token = self._node_token()

        if cert_mgr.is_expired_or_missing():
            enroll_res = await cert_mgr.enroll(
                self._session,
                conn_cfg.http_base_url,
                node_uuid=node_uuid,
                node_name=node_name,
                bootstrap_token=bootstrap_token,
                node_token=node_token,
            )
            if enroll_res.gateway_grpc_endpoint:
                self._discovered_gateway_endpoint = enroll_res.gateway_grpc_endpoint
                self._persist_gateway_endpoint(enroll_res.gateway_grpc_endpoint)

        endpoint = (
            str(srv.get("gateway_grpc_endpoint") or "").strip()
            or self._discovered_gateway_endpoint
            or self._load_discovered_endpoint()
        )
        host, port = _parse_grpc_endpoint(endpoint, runtime_cfg)

        check_hostname = bool(srv.get("tls_check_hostname", True))
        try:
            ipaddress.ip_address(host)
            if "tls_check_hostname" not in srv:
                check_hostname = False
        except ValueError:
            pass

        mtls_ctx = cert_mgr.build_mtls_ssl_context(check_hostname=check_hostname)
        ctx = self._build_context()
        grpc_server = build_grpc_server(lambda: ctx)

        uplink = grpclib.client.Channel(host, port, ssl=mtls_ctx)
        downlink_transport: asyncio.BaseTransport | None = None
        tasks: set[asyncio.Task[Any]] = set()
        try:
            lifecycle_stub = NodeLifecycleServiceStub(uplink)
            telemetry_stub = NodeTelemetryServiceStub(uplink)
            event_stub = NodeAsyncEventServiceStub(uplink)

            safe_flags = {
                k: bool((runtime_cfg.get("safe") or {}).get(k, default))
                for k, default in _SAFE_FLAG_KEYS
            }
            hs_req = lifecycle_pb2.HandshakeRequest(
                node_uuid=node_uuid,
                node_name=node_name,
                protocol_version=PROTOCOL_VERSION,
                agent_version=self._get_node_version(),
                capabilities=list(_DEFAULT_CAPABILITIES),
                safe_flags=safe_flags,
                timestamp_ms=int(time.time() * 1000),
            )
            async with lifecycle_stub.Handshake.open(timeout=30) as hs_stream:
                await hs_stream.send_message(hs_req, end=True)
                await hs_stream.recv_initial_metadata()
                meta = hs_stream.initial_metadata or {}
                conn_epoch = str(meta.get("x-tenon-conn-epoch") or "")
                hs_resp = await hs_stream.recv_message()

            if hs_resp is None or not hs_resp.ok:
                code_str = hs_resp.code if hs_resp is not None else ""
                msg_str = hs_resp.message if hs_resp is not None else "empty response"
                raise RuntimeError(
                    f"Gateway Handshake failed: code={code_str} msg={msg_str}"
                )
            if not conn_epoch:
                conn_epoch = str(hs_resp.code or f"epoch-{int(time.time() * 1000)}")

            self._outbound.set_output_batch_session(secrets.token_hex(16),conn_epoch=conn_epoch)
            await apply_init_config(ctx, hs_resp.init_config)
            await report_upgrade_outcome(ctx)
            await recover_system_management_rollbacks(ctx)
            await system_user_reconcile(ctx)
            if bool((runtime_cfg.get("safe") or {}).get("load_plugins", False)):
                from utils.plugin_manager import node_plugin_manager

                # 插件加载含 worker 子进程启动与同步握手（每插件可达 ~15s），
                # 在隧道握手期占满宿主事件循环会延迟心跳/遥测任务建立，
                # 重连密集时表现为心跳停滞。在线程内执行。
                await asyncio.to_thread(
                    node_plugin_manager.load_all_plugins,
                    ctx.outbound,
                    self._runtime_config,
                )

            # keepalive（reader/writer）必须活到连接结束，否则 StreamWriter.__del__
            # 会在函数返回时立即关闭已交给 grpclib 服务端的反向连接。
            downlink_transport, downlink_closed, _downlink_keepalive = await asyncio.wait_for(
                open_reverse_downlink(host, port, mtls_ctx, conn_epoch, grpc_server,
                                      server_hostname=host if check_hostname else None),
                timeout=45,
            )

            tasks = {
                asyncio.create_task(self._heartbeat_loop(lifecycle_stub, node_uuid)),
                asyncio.create_task(self._inventory_loop(lifecycle_stub, node_uuid)),
                asyncio.create_task(self._telemetry_loop(telemetry_stub, node_uuid)),
                asyncio.create_task(self._event_loop(event_stub)),
                asyncio.create_task(
                    self._cert_renewal_loop(cert_mgr, lifecycle_stub, node_uuid, node_name)
                ),
                asyncio.create_task(self._storage_reclaim_loop(ctx)),
                asyncio.create_task(self._system_user_gc_loop(ctx)),
                asyncio.create_task(downlink_closed.wait()),
                asyncio.create_task(self._reconnect_requested.wait()),
            }
            done, _pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for finished in done:
                if finished.cancelled():
                    raise ConnectionError("隧道子任务已取消")
                exc = finished.exception()
                if exc is not None:
                    raise exc
        finally:
            self._outbound.set_output_batch_session(None)
            for t in tasks:
                if not t.done():
                    t.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            if downlink_transport is not None:
                downlink_transport.close()
            if grpc_server._server is not None:
                grpc_server.close()
            uplink.close()

    async def _heartbeat_loop(
        self, stub: NodeLifecycleServiceStub, node_uuid: str
    ) -> None:
        seq = 0
        while not self._closing:
            seq += 1
            active_terminals = (
                len(self._services.tty.get_session_list())
                if self._services is not None and self._services.tty is not None
                else 0
            )
            request = lifecycle_pb2.HeartbeatRequest(
                node_uuid=node_uuid,
                timestamp_ms=int(time.time() * 1000),
                sequence=seq,
                active_terminals=active_terminals,
            )
            resp = await asyncio.wait_for(stub.Heartbeat(request), timeout=30)
            if resp.config_stale:
                self._last_inventory_hash = ""
            await asyncio.sleep(self._heartbeat_interval)

    async def _inventory_loop(
        self, stub: NodeLifecycleServiceStub, node_uuid: str
    ) -> None:
        # A newly established uplink must report inventory for its own generation,
        # even when the physical inventory is unchanged since the previous session.
        self._last_inventory_hash = ""
        while not self._closing:
            req = await asyncio.to_thread(_collect_node_inventory_proto, node_uuid)
            digest = hashlib.sha256(req.SerializeToString(deterministic=True)).hexdigest()
            if digest != self._last_inventory_hash:
                await stub.ReportInventory(req)
                self._last_inventory_hash = digest
            await asyncio.sleep(max(60, self._heartbeat_interval * 2))

    async def _telemetry_loop(
        self, stub: NodeTelemetryServiceStub, node_uuid: str
    ) -> None:
        seq = 0
        while not self._closing:
            try:
                async with stub.PushTelemetry.open() as stream:
                    while not self._closing:
                        started = time.monotonic()
                        seq += 1
                        per_proc_samples = (
                            await self._services.per_proc_gpu.drain_samples()
                            if self._services is not None and self._services.per_proc_gpu is not None
                            else []
                        )
                        batch = await _collect_telemetry_batch_proto(node_uuid, seq, per_proc_samples)
                        await stream.send_message(batch)
                        elapsed = time.monotonic() - started
                        await asyncio.sleep(self._telemetry_interval - elapsed % self._telemetry_interval)
                    await stream.end()
                    await stream.recv_message()
            except GRPCError as exc:
                if exc.status != Status.RESOURCE_EXHAUSTED or exc.message != "telemetry buffer full":
                    raise
                # Keep heartbeats and reverse tunnel alive. No per-batch ACK is
                # available on a failed stream, so do not replay ambiguous history.
                if not self._closing:
                    await asyncio.sleep(max(1, min(self._telemetry_interval, 5)))

    async def _event_loop(self, stub: NodeAsyncEventServiceStub) -> None:
        while not self._closing:
            ev = await self._outbound.queue.get()
            if not self._outbound.accept_output_batch_event(ev):
                continue
            token = self._node_token()
            metadata = {}
            if token:
                metadata = generate_grpc_signature(
                    token,
                    "/tenon.gateway.v1.NodeAsyncEventService/ReportEvent",
                    ev.SerializeToString(deterministic=True),
                )
            await stub.ReportEvent(ev, metadata=metadata)

    async def _cert_renewal_loop(
        self,
        cert_mgr: NodeCertificateManager,
        stub: NodeLifecycleServiceStub,
        node_uuid: str,
        node_name: str,
    ) -> None:
        while not self._closing:
            await asyncio.sleep(300)
            if cert_mgr.needs_renewal():
                renewed = await cert_mgr.renew_via_grpc(
                    stub,
                    node_uuid=node_uuid,
                    node_name=node_name,
                    node_token=self._node_token(),
                )
                if renewed:
                    self._reconnect_requested.set()
                    return

    async def _storage_reclaim_loop(self, ctx: RpcNodeContext) -> None:
        while not self._closing:
            cfg = self._runtime_config()
            runtime = cfg.get("plugin_runtime") or {}
            safe = cfg.get("safe") or {}
            interval_minutes = coerce_int(runtime.get("gc_interval_minutes"), 30, minimum=1, maximum=1440)
            if bool(safe.get("storage_manage", False)):
                await run_storage_reclaim(ctx, {})
            await asyncio.sleep(max(300, interval_minutes * 60))

    async def _system_user_gc_loop(self, ctx: RpcNodeContext) -> None:
        while not self._closing:
            cfg = self._runtime_config()
            safe = cfg.get("safe") or {}
            if bool(safe.get("system_user_manage", False)):
                await system_user_gc(ctx)
            await asyncio.sleep(600)

    @staticmethod
    def _get_node_version() -> str:
        try:
            ver = (Path(__file__).resolve().parents[2] / "VERSION").read_text(encoding="utf-8").strip()
            if ver:
                return ver
        except OSError:
            pass
        try:
            from node_agent import __version__

            ver = str(__version__ or "").strip()
            if ver:
                return ver
        except Exception:
            pass
        return "unknown"

    async def close(self) -> None:
        self._closing = True
        self._reconnect_requested.set()
        if self._services is not None:
            await self._services.close()
        if self._ctx is not None:
            self._ctx.executor_manager.shutdown(wait=False)


__all__ = [
    "CertificatePaths",
    "EnrollmentResult",
    "NodeCertificateManager",
    "NodeGrpcTunnelClient",
    "PROTOCOL_VERSION",
    "REVERSE_TUNNEL_PREFACE_PREFIX",
    "attach_reverse_downlink",
    "build_enroll_hmac_proof",
    "cert_needs_renewal",
    "certificate_serial_hex",
    "generate_ecdsa_p256_csr",
    "open_reverse_downlink",
    "write_secret_file_atomic",
]
