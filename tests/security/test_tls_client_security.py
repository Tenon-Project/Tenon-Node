"""节点 TLS/mTLS 配置的 fail-closed 安全测试。"""
from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import certifi
import pytest

from node_agent.security.tls import build_artifact_ssl_context, build_panel_ssl_context
from node_agent.cli.commands.doctor import _check_config


def _write_node_config(path: Path, plugin_runtime: str, *, load_plugins: bool = True) -> None:
    """写入最小节点安全配置。"""
    path.write_text(
        "[server]\n"
        'server_host = "panel.example.com"\n'
        "server_port = 443\n"
        'client_name = "node-a"\n'
        'client_token = "secret"\n'
        "enable_SSL = false\n"
        "require_mtls = false\n"
        "[safe]\n"
        f"load_plugins = {'true' if load_plugins else 'false'}\n"
        "[plugin_runtime]\n"
        f"{plugin_runtime}\n",
        encoding="utf-8",
    )
    path.chmod(0o600)


def test_mtls_requires_client_certificate_pair() -> None:
    """要求 mTLS 时不得缺少节点客户端证书。"""
    with patch("node_agent.security.tls.ssl.create_default_context", return_value=MagicMock()):
        with pytest.raises(PermissionError, match="未配置客户端证书"):
            build_panel_ssl_context({
                "server": {"enable_SSL": True, "require_mtls": True},
            })


def test_client_certificate_and_key_must_be_configured_together(tmp_path: Path) -> None:
    """单独配置证书或私钥必须拒绝。"""
    certificate = tmp_path / "node.crt"
    certificate.write_text("certificate", encoding="utf-8")
    with patch("node_agent.security.tls.ssl.create_default_context", return_value=MagicMock()):
        with pytest.raises(ValueError, match="必须同时配置"):
            build_panel_ssl_context({
                "server": {
                    "enable_SSL": True,
                    "tls_client_cert_file": str(certificate),
                },
            })


@pytest.mark.skipif(os.name == "nt", reason="Windows 无 POSIX 权限位，产品按平台跳过 0600 校验")
def test_private_key_permissions_must_not_expose_group_or_world(tmp_path: Path) -> None:
    """节点客户端私钥权限宽于 0600 时必须拒绝。"""
    certificate = tmp_path / "node.crt"
    private_key = tmp_path / "node.key"
    certificate.write_text("certificate", encoding="utf-8")
    private_key.write_text("private-key", encoding="utf-8")
    private_key.chmod(0o644)
    context = MagicMock()
    with patch("node_agent.security.tls.ssl.create_default_context", return_value=context):
        with pytest.raises(PermissionError, match="0600"):
            build_panel_ssl_context({
                "server": {
                    "enable_SSL": True,
                    "tls_client_cert_file": str(certificate),
                    "tls_client_key_file": str(private_key),
                },
            })
    context.load_cert_chain.assert_not_called()


def test_tls_files_must_not_be_symlinks(tmp_path: Path) -> None:
    """TLS 信任锚不得通过符号链接被运行时替换。"""
    real_ca = tmp_path / "ca-real.crt"
    linked_ca = tmp_path / "ca.crt"
    real_ca.write_text("ca", encoding="utf-8")
    linked_ca.symlink_to(real_ca)
    with pytest.raises(ValueError, match="符号链接"):
        build_panel_ssl_context({
            "server": {"enable_SSL": True, "tls_ca_file": str(linked_ca)},
        })


def test_artifact_context_does_not_load_node_client_identity(tmp_path: Path) -> None:
    """对象存储下载只复用 CA，不向第三方发送节点客户端证书。"""
    ca_file = tmp_path / "ca.crt"
    cert_file = tmp_path / "node.crt"
    key_file = tmp_path / "node.key"
    for path in (ca_file, cert_file, key_file):
        path.write_text(path.name, encoding="utf-8")
    key_file.chmod(0o600)
    context = MagicMock()
    with patch("node_agent.security.tls.ssl.create_default_context", return_value=context) as create_context:
        result = build_artifact_ssl_context({
            "server": {
                "enable_SSL": True,
                "tls_ca_file": str(ca_file),
                "tls_client_cert_file": str(cert_file),
                "tls_client_key_file": str(key_file),
            },
        })
    assert result is context
    create_context.assert_called_once()
    context.load_cert_chain.assert_not_called()


def test_doctor_rejects_plugins_without_trusted_signing_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """启用节点插件时自检必须要求至少一个 ML-DSA-87 信任锚。"""
    monkeypatch.setattr("node_agent.cli.commands.doctor.sys.platform", "linux")
    config_path = tmp_path / "config.toml"
    _write_node_config(
        config_path,
        "trusted_signing_keys = []\nworker_require_os_sandbox = true",
    )
    ok, detail = _check_config(str(config_path))
    assert ok is False
    assert "trusted_signing_keys" in detail


def test_doctor_rejects_disabled_os_sandbox_for_plugins(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """启用插件时不得通过配置静默降级为仅进程隔离。"""
    monkeypatch.setattr("node_agent.cli.commands.doctor.sys.platform", "linux")
    config_path = tmp_path / "config.toml"
    _write_node_config(
        config_path,
        'trusted_signing_keys = ["publisher:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]\n'
        "worker_require_os_sandbox = false",
    )
    ok, detail = _check_config(str(config_path))
    assert ok is False
    assert "worker_require_os_sandbox" in detail


def test_doctor_rejects_plugins_on_windows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Windows 无 OS 沙箱实现，启用插件必须由自检明确拒绝。"""
    monkeypatch.setattr("node_agent.cli.commands.doctor.sys.platform", "win32")
    config_path = tmp_path / "config.toml"
    _write_node_config(
        config_path,
        'trusted_signing_keys = ["publisher:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]\n'
        "worker_require_os_sandbox = true",
    )
    ok, detail = _check_config(str(config_path))
    assert ok is False
    assert "Windows" in detail and "load_plugins=false" in detail


def test_doctor_rejects_symlinked_config(tmp_path: Path) -> None:
    """节点配置不得通过符号链接被运行时替换。"""
    real_config = tmp_path / "real.toml"
    linked_config = tmp_path / "config.toml"
    _write_node_config(real_config, "trusted_signing_keys = []", load_plugins=False)
    linked_config.symlink_to(real_config)
    ok, detail = _check_config(str(linked_config))
    assert ok is False
    assert "符号链接" in detail


def test_panel_trust_is_independent_of_enrollment_ca(tmp_path):
    import ssl

    ca = tmp_path / "panel.pem"
    config = {"server": {"enable_SSL": True, "panel_tls_ca_file": str(ca),
                         "tls_ca_file": str(tmp_path / "gateway.pem")}}
    with pytest.raises(ValueError, match="panel_tls_ca_file"):
        build_artifact_ssl_context(config)
    ca.write_text(ssl.DER_cert_to_PEM_cert(ssl.create_default_context(cafile=certifi.where()).get_ca_certs(binary_form=True)[0]))
    for builder in (build_artifact_ssl_context, build_panel_ssl_context):
        ctx = builder(config)
        assert ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_3
