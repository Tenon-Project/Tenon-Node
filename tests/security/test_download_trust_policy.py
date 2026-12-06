"""节点通用下载来源信任策略测试。"""
from __future__ import annotations

import pytest

from node_agent.security.network_policy import validate_trusted_download_url
from utils.security import SecurityError


def test_private_download_requires_exact_trusted_host() -> None:
    """私网制品地址必须命中统一 host allowlist。"""
    with pytest.raises(SecurityError, match="内网"):
        validate_trusted_download_url(
            "https://10.20.30.40/artifact.tar.gz",
            config_getter=lambda: {"trusted_download_hosts": ""},
        )

    assert validate_trusted_download_url(
        "https://10.20.30.40/artifact.tar.gz",
        config_getter=lambda: {"trusted_download_hosts": "10.20.30.40"},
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


def test_metadata_address_is_rejected_even_when_listed() -> None:
    """云元数据地址不得通过 allowlist 放行。"""
    with pytest.raises(SecurityError, match="元数据"):
        validate_trusted_download_url(
            "http://169.254.169.254/latest/meta-data",
            config_getter=lambda: {
                "trusted_download_hosts": "169.254.169.254",
                "allow_insecure_trusted_download_http": True,
            },
        )
