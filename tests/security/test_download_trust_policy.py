"""节点通用下载来源信任策略测试。"""
from __future__ import annotations

import pytest

from node_agent.security.network_policy import validate_trusted_download_url
from utils.security import SecurityError


def test_private_download_allowed_without_host_allowlist() -> None:
    """私网 HTTPS 制品地址不做 IP 归属拦截。"""
    assert validate_trusted_download_url(
        "https://10.20.30.40/artifact.tar.gz",
        config_getter=lambda: {"trusted_download_hosts": ""},
    ) == "https://10.20.30.40/artifact.tar.gz"


def test_plain_http_requires_explicit_trusted_lab_opt_in() -> None:
    """预签名 URL 默认必须 HTTPS，私网明文仅允许显式受信实验配置。"""
    with pytest.raises(SecurityError, match="HTTPS"):
        validate_trusted_download_url(
            "http://10.20.30.40/artifact.tar.gz",
            config_getter=lambda: {"trusted_download_hosts": "10.20.30.40"},
        )
    assert validate_trusted_download_url(
        "http://10.20.30.40/artifact.tar.gz",
        config_getter=lambda: {
            "safe": {
                "trusted_download_hosts": "10.20.30.40",
                "allow_insecure_trusted_download_http": True,
            },
        },
    ) == "http://10.20.30.40/artifact.tar.gz"


def test_panel_host_is_implicitly_trusted_for_signed_artifacts() -> None:
    """完整节点配置中的 Panel host 可作为通用制品来源。"""
    assert validate_trusted_download_url(
        "https://10.20.30.40/artifact.tar.gz",
        config_getter=lambda: {
            "server": {"server_host": "10.20.30.40"},
            "safe": {"trusted_download_hosts": ""},
        },
    ) == "https://10.20.30.40/artifact.tar.gz"


def test_link_local_address_not_blocked_by_ip_filter() -> None:
    """不做链路本地/元数据 IP 归属拦截，仅按协议策略校验。"""
    assert validate_trusted_download_url(
        "https://169.254.169.254/artifact.tar.gz",
        config_getter=lambda: {"trusted_download_hosts": ""},
    ) == "https://169.254.169.254/artifact.tar.gz"
