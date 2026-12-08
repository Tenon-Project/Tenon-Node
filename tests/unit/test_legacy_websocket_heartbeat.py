"""gRPC 隧道心跳、握手能力与安全开关上报单元测试（替代原单连接 WS 心跳测试）。"""
from __future__ import annotations

import asyncio
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from node_agent.gen.tenon_proto.tenon.gateway.v1 import lifecycle_pb2
from node_agent.rpc.client_tunnel import (
    NodeGrpcTunnelClient,
    PROTOCOL_VERSION,
    _DEFAULT_CAPABILITIES,
)
from node_agent.rpc.registry import PLUGIN_ACTION_REGISTRY


def test_grpc_protocol_version_and_capabilities() -> None:
    assert PROTOCOL_VERSION >= 30
    assert "grpc_reverse_tunnel" in _DEFAULT_CAPABILITIES
    assert "node_upgrade" in _DEFAULT_CAPABILITIES


def test_grpc_tunnel_init_config_updates_intervals() -> None:
    client = NodeGrpcTunnelClient(session=None, config_getter=lambda: {"server": {"client_name": "n1"}})
    asyncio.run(client._on_init_config({"heartbeat_time": 12_000, "upload_data_interval": 7}))
    assert client._heartbeat_interval == 12
    assert client._telemetry_interval == 7


def test_grpc_tunnel_heartbeat_loop_sends_heartbeat_request() -> None:
    client = NodeGrpcTunnelClient(session=None, config_getter=lambda: {"server": {"client_name": "n1"}})
    client._heartbeat_interval = 1
    sent: list[lifecycle_pb2.HeartbeatRequest] = []

    class _Stub:
        async def Heartbeat(self, req: lifecycle_pb2.HeartbeatRequest) -> lifecycle_pb2.HeartbeatResponse:
            sent.append(req)
            client._closing = True
            return lifecycle_pb2.HeartbeatResponse(ok=True, server_time_ms=1234, config_stale=True)

    asyncio.run(client._heartbeat_loop(_Stub(), "n1"))
    assert len(sent) == 1
    assert sent[0].node_uuid == "n1"
    assert sent[0].sequence == 1


def test_plugin_action_registry_namespaces_actions() -> None:
    async def _noop(payload: dict) -> dict:
        return payload

    spec = PLUGIN_ACTION_REGISTRY.register_action("sample-hb", "prepare", _noop, critical=True)
    try:
        assert spec.qualified_name == "plugin:sample-hb:prepare"
        assert PLUGIN_ACTION_REGISTRY.resolve("plugin:sample-hb:prepare") is spec
    finally:
        PLUGIN_ACTION_REGISTRY.unregister_plugin("sample-hb")
