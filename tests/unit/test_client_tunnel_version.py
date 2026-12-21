"""Regression test for NodeGrpcTunnelClient._get_node_version() fallback."""
from __future__ import annotations

from pathlib import Path

import node_agent
from node_agent.rpc.client_tunnel import NodeGrpcTunnelClient


def test_get_node_version_falls_back_to_package_version(tmp_path: Path, monkeypatch) -> None:
    """When no VERSION file exists, _get_node_version() must report node_agent.__version__."""
    monkeypatch.chdir(tmp_path)
    # Point client_tunnel.__file__ parent chain to tmp_path so no repo VERSION file is found
    fake_file = tmp_path / "a" / "b" / "client_tunnel.py"
    fake_file.parent.mkdir(parents=True, exist_ok=True)
    fake_file.write_text("", encoding="utf-8")
    monkeypatch.setattr("node_agent.rpc.client_tunnel.__file__", str(fake_file))

    version = NodeGrpcTunnelClient._get_node_version()
    assert version == node_agent.__version__
    assert version != "unknown"
