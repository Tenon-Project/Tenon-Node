"""远程桌面控制 RPC 处理器（NodeLifecycleControlService: Prepare/CloseRemoteDesktop）。"""
from __future__ import annotations

from typing import Any

from node_agent.gen.tenon_proto.tenon.node.v1 import node_control_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.node_control_grpc import (
    NodeLifecycleControlServiceStub,
)
from node_agent.rpc.context import RequestCaptureBridge, get_rpc_context
from node_agent.rpc.proto_helpers import ack_ok
from node_agent.rpc.registry import RpcModuleRegistry
from node_agent.services.remote_desktop import RemoteDesktopService

REGISTRY = RpcModuleRegistry("remote_desktop")


def _get_remote_desktop_service() -> RemoteDesktopService:
    ctx = get_rpc_context()
    if ctx.services is not None and ctx.services.remote_desktop is not None:
        return ctx.services.remote_desktop
    return RemoteDesktopService(ctx.outbound, None)


@REGISTRY.rpc_method(
    NodeLifecycleControlServiceStub,
    "PrepareRemoteDesktop",
    critical=True,
    safe_flag="remote_desktop",
    timeout_seconds=30.0,
)
async def prepare_remote_desktop(stream: Any) -> None:
    req: node_control_pb2.PrepareRemoteDesktopRequest = await stream.recv_message()
    ctx = get_rpc_context()
    service = _get_remote_desktop_service()

    payload = {
        "session_id": req.session_id,
        "token": req.token,
        "protocol": req.protocol,
        "target_host": req.target_host,
        "target_port": req.target_port,
        "node_relay_url": req.node_relay_url,
        "verify_url": req.verify_url,
        "ttl": req.ttl,
    }
    bridge = RequestCaptureBridge()
    original_ws = vars(service).get("_ws")
    if "_ws" in vars(service):
        service._ws = bridge
    try:
        await service.prepare(payload)
    finally:
        if "_ws" in vars(service):
            service._ws = original_ws

    data = bridge.last_data()
    last_action = str(bridge.messages[-1].get("action") or "") if bridge.messages else ""
    ready = last_action == "remote_desktop:ready" or bool(data.get("ready", False))
    await stream.send_message(
        node_control_pb2.PrepareRemoteDesktopResponse(
            session_id=str(data.get("session_id") or req.session_id),
            ready=ready,
            protocol=str(data.get("protocol") or req.protocol),
            target_host=str(data.get("target_host") or req.target_host),
            target_port=int(data.get("target_port") or req.target_port or 0),
            msg=str(data.get("msg") or ("ok" if ready else "remote desktop prepare failed")),
        )
    )
    if bridge.messages:
        await ctx.outbound.send_json(bridge.messages[-1])


@REGISTRY.rpc_method(
    NodeLifecycleControlServiceStub,
    "CloseRemoteDesktop",
    critical=True,
    safe_flag="remote_desktop",
    timeout_seconds=10.0,
)
async def close_remote_desktop(stream: Any) -> None:
    req: node_control_pb2.CloseRemoteDesktopRequest = await stream.recv_message()
    service = _get_remote_desktop_service()
    await service.close({"session_id": req.session_id})
    await stream.send_message(ack_ok("remote desktop session closed"))
