"""Docker RegistrySync gRPC 处理器回归测试。"""
from __future__ import annotations

from unittest.mock import patch

import pytest

from node_agent.gen.tenon_proto.tenon.common.v1.common_pb2 import RegistryAuth
from node_agent.gen.tenon_proto.tenon.node.v1 import docker_pb2
from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext
from node_agent.rpc.handlers import docker as docker_handlers
from node_agent.rpc.proto_helpers import json_fallback_to_obj


class _UnaryStream:
    def __init__(self, msg):
        self._msg = msg
        self.responses = []

    async def recv_message(self):
        return self._msg

    async def send_message(self, message, *, end=False):
        self.responses.append(message)


@pytest.mark.asyncio
async def test_registry_sync_returns_standard_docker_result_with_request_id():
    ctx = RpcNodeContext(
        config_getter=lambda: {"safe": {"docker_manager": True}},
        token_getter=lambda: "tok",
        outbound=GrpcOutboundBridge(lambda: "node-1"),
    )
    req = docker_pb2.DockerRegistrySyncRequest(
        request_id="sync-1",
        accounts=[RegistryAuth(registry_url="registry.example.com")],
    )
    stream = _UnaryStream(req)

    class _FakeDocker:
        def registry_sync(self, payload):
            return {"updated": len(payload["accounts"])}

    from node_agent.rpc.context import reset_rpc_context, set_rpc_context

    tok = set_rpc_context(ctx)
    try:
        with patch.object(docker_handlers, "_new_docker_service", return_value=_FakeDocker()):
            await docker_handlers.registry_sync(stream)
    finally:
        reset_rpc_context(tok)

    resp = stream.responses[0]
    assert resp.request_id == "sync-1"
    assert resp.resource == "registry"
    assert resp.operation == "sync"
    assert resp.ok is True
    assert json_fallback_to_obj(resp.data) == {"updated": 1}


@pytest.mark.asyncio
async def test_registry_sync_failure_returns_standard_docker_result():
    ctx = RpcNodeContext(
        config_getter=lambda: {"safe": {"docker_manager": True}},
        token_getter=lambda: "tok",
        outbound=GrpcOutboundBridge(lambda: "node-1"),
    )
    req = docker_pb2.DockerRegistrySyncRequest(request_id="sync-2", accounts=[])
    stream = _UnaryStream(req)

    class _FailDocker:
        def registry_sync(self, _payload):
            raise RuntimeError("registry sync failed")

    from node_agent.rpc.context import reset_rpc_context, set_rpc_context

    tok = set_rpc_context(ctx)
    try:
        with patch.object(docker_handlers, "_new_docker_service", return_value=_FailDocker()):
            await docker_handlers.registry_sync(stream)
    finally:
        reset_rpc_context(tok)

    resp = stream.responses[0]
    assert resp.request_id == "sync-2"
    assert resp.resource == "registry"
    assert resp.operation == "sync"
    assert resp.ok is False
    assert resp.error == "registry sync failed"
