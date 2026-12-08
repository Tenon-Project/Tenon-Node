"""gRPC 双连接隧道上行控制流（Handshake / InitConfig / Stale Refresh）单元测试。"""
from __future__ import annotations

import asyncio
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2
from node_agent.gen.tenon_proto.tenon.gateway.v1 import lifecycle_pb2
from node_agent.rpc.client_tunnel import NodeGrpcTunnelClient
from node_agent.rpc.handlers.lifecycle import apply_init_config
from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext


def test_apply_init_config_forwards_command_policy_and_intervals() -> None:
    received: list[dict] = []

    async def on_init(cfg: dict) -> None:
        received.append(cfg)

    ctx = RpcNodeContext(
        config_getter=lambda: {"safe": {"execute_command": False}},
        token_getter=lambda: "tok",
        outbound=GrpcOutboundBridge(lambda: "node-1"),
        on_init_config=on_init,
    )
    init_cfg = lifecycle_pb2.NodeInitConfig(
        heartbeat_time=15_000,
        upload_data_interval=10,
        command_policy=common_pb2.CommandPolicy(disable_command_list="rm -rf", strict=True),
    )
    asyncio.run(apply_init_config(ctx, init_cfg))
    assert received == [
        {
            "heartbeat_time": 15_000,
            "upload_data_interval": 10,
            "command_policy": {
                "disable_command_list": "rm -rf",
                "warn_command_list": "",
                "strict": True,
            },
            "tasks": [],
        }
    ]


def test_disconnect_callback_sets_reconnect_event() -> None:
    client = NodeGrpcTunnelClient(session=None, config_getter=lambda: {"server": {"client_name": "n1"}})
    assert not client._reconnect_requested.is_set()
    asyncio.run(client._on_disconnect("server requested reset"))
    assert client._reconnect_requested.is_set()
