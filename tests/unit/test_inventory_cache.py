"""清单采集静态 GPU/MIG 拓扑缓存测试。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from node_agent.rpc import client_tunnel


def test_static_mig_inventory_reused_within_ttl_and_refreshed_after(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [100.0]
    calls: list[str] = []

    def _collect(node_uuid: str) -> dict:
        calls.append(node_uuid)
        return {"node_uuid": node_uuid, "gpus": [{"gpu_uuid": "GPU-1"}]}

    monkeypatch.setattr(client_tunnel, "collect_static_mig_inventory", _collect)
    monkeypatch.setattr(client_tunnel, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(client_tunnel, "_inventory_mig_cache", None)

    first = client_tunnel._cached_static_mig_inventory("node-1")
    clock[0] = 300.0
    second = client_tunnel._cached_static_mig_inventory("node-1")

    assert calls == ["node-1"]
    assert first is second

    clock[0] = 401.0
    third = client_tunnel._cached_static_mig_inventory("node-1")
    assert calls == ["node-1", "node-1"]
    assert third == first

    other = client_tunnel._cached_static_mig_inventory("node-2")
    assert calls == ["node-1", "node-1", "node-2"]
    assert other["node_uuid"] == "node-2"


def test_empty_mig_inventory_is_not_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def _collect(node_uuid: str) -> dict:
        calls.append(node_uuid)
        return {"node_uuid": node_uuid, "gpus": []}

    monkeypatch.setattr(client_tunnel, "collect_static_mig_inventory", _collect)
    monkeypatch.setattr(client_tunnel, "time", SimpleNamespace(monotonic=lambda: 100.0))
    monkeypatch.setattr(client_tunnel, "_inventory_mig_cache", None)

    client_tunnel._cached_static_mig_inventory("node-1")
    client_tunnel._cached_static_mig_inventory("node-1")

    assert calls == ["node-1", "node-1"]


def test_system_profile_reused_within_ttl_and_refreshed_after(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [100.0]
    calls: list[int] = []

    class _FakeProfile:
        def to_data(self) -> dict:
            calls.append(1)
            return {"os_family": "linux", "version": str(len(calls))}

    monkeypatch.setattr(client_tunnel, "detect_system_profile", lambda: _FakeProfile())
    monkeypatch.setattr(client_tunnel, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(client_tunnel, "_inventory_profile_cache", None)

    first = client_tunnel._cached_system_profile_data()
    clock[0] = 250.0
    second = client_tunnel._cached_system_profile_data()

    assert calls == [1]
    assert first is second

    clock[0] = 401.0
    third = client_tunnel._cached_system_profile_data()
    assert calls == [1, 1]
    assert third["version"] == "2"
