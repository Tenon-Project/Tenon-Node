"""节点插件宿主 HTTP 便利方法只允许 http/https。"""
from __future__ import annotations

import pytest

from utils.plugin_manager import NodePluginBase


class _NetworkPlugin(NodePluginBase):
    plugin_id = "scheme-test"
    permissions = ["network.access"]


def test_http_helpers_reject_file_scheme() -> None:
    plugin = _NetworkPlugin()

    with pytest.raises(PermissionError):
        plugin.http_get("file:///etc/passwd")
    with pytest.raises(PermissionError):
        plugin.http_post("file:///etc/passwd", data={"a": "b"})


def test_http_helpers_reject_missing_host() -> None:
    plugin = _NetworkPlugin()

    with pytest.raises(PermissionError):
        plugin.http_get("http:///etc/passwd")
