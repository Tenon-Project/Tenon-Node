"""节点到 Panel 的 TLS/mTLS 客户端配置与密钥文件安全校验。"""
from __future__ import annotations

import os
import ssl
import stat
from dataclasses import dataclass
from pathlib import Path


_PQ_TLS_GROUPS = "SecP384r1MLKEM1024:X25519MLKEM768:X25519:secp384r1"


def _configure_pq_tls_groups(context: ssl.SSLContext) -> None:
    """在底层 OpenSSL 支持的 Python 构建上优先协商后量子混合密钥交换组。"""
    set_groups = getattr(context, "set_groups", None)
    if callable(set_groups):
        try:
            set_groups(_PQ_TLS_GROUPS)
        except ssl.SSLError:
            pass


@dataclass(frozen=True)
class NodeTlsClientConfig:
    """节点 TLS 客户端身份和信任锚配置。"""

    enabled: bool
    require_mtls: bool
    ca_file: str
    client_cert_file: str
    client_key_file: str
    panel_ca_file: str = ""

    @classmethod
    def from_runtime_config(cls, config: dict[str, object]) -> "NodeTlsClientConfig":
        """从 ``server`` section 严格读取 TLS 配置。"""
        server_value = config.get("server") if isinstance(config, dict) else None
        server = server_value if isinstance(server_value, dict) else {}
        return cls(
            enabled=bool(server.get("enable_SSL", False)),
            require_mtls=bool(server.get("require_mtls", False)),
            panel_ca_file=str(server.get("panel_tls_ca_file") or "").strip(),
            ca_file=str(server.get("tls_ca_file") or "").strip(),
            client_cert_file=str(server.get("tls_client_cert_file") or "").strip(),
            client_key_file=str(server.get("tls_client_key_file") or "").strip(),
        )


def _regular_file(path_value: str, label: str, *, private: bool = False) -> str:
    """拒绝缺失、符号链接和权限过宽的 TLS 文件。"""
    path = Path(path_value).expanduser()
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{label} 必须是普通文件且不得为符号链接")
    resolved = path.resolve()
    if private and os.name != "nt":
        mode = stat.S_IMODE(resolved.stat().st_mode)
        if mode & 0o077:
            raise PermissionError(f"{label} 权限必须不宽于 0600")
    return str(resolved)


def _https_context(tls: NodeTlsClientConfig) -> ssl.SSLContext:
    if tls.panel_ca_file:
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        context.load_verify_locations(cafile=_regular_file(tls.panel_ca_file, "panel_tls_ca_file"))
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    else:
        ca_file = _regular_file(tls.ca_file, "tls_ca_file") if tls.ca_file else None
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    _configure_pq_tls_groups(context)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def build_panel_ssl_context(config: dict[str, object]) -> ssl.SSLContext | None:
    """构建验证 Panel 服务证书并可携带节点客户端证书的上下文。"""
    tls = NodeTlsClientConfig.from_runtime_config(config)
    if not tls.enabled:
        if tls.require_mtls:
            raise ValueError("require_mtls=true 时必须启用 SSL")
        return None
    context = _https_context(tls)
    has_cert = bool(tls.client_cert_file)
    has_key = bool(tls.client_key_file)
    if has_cert != has_key:
        raise ValueError("tls_client_cert_file 与 tls_client_key_file 必须同时配置")
    if tls.require_mtls and not has_cert:
        raise PermissionError("节点要求 mTLS，但未配置客户端证书")
    if has_cert:
        cert_file = _regular_file(tls.client_cert_file, "tls_client_cert_file")
        key_file = _regular_file(tls.client_key_file, "tls_client_key_file", private=True)
        context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    return context


def build_artifact_ssl_context(config: dict[str, object]) -> ssl.SSLContext | None:
    """构建制品下载 TLS 上下文；复用 CA，但不向第三方对象存储发送节点证书。"""
    tls = NodeTlsClientConfig.from_runtime_config(config)
    if not tls.enabled:
        return None
    context = _https_context(tls)
    return context


__all__ = [
    "NodeTlsClientConfig",
    "build_artifact_ssl_context",
    "build_panel_ssl_context",
]
