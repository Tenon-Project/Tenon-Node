"""Docker WorkspaceCollect gRPC 字段映射回归。"""
from __future__ import annotations

import asyncio

from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2
from node_agent.gen.tenon_proto.tenon.node.v1 import docker_pb2
from node_agent.rpc.handlers import docker as docker_handler


class _Stream:
    def __init__(self, request):
        self._request = request
        self.sent = []

    async def recv_message(self):
        return self._request

    async def send_message(self, message):
        self.sent.append(message)


def test_workspace_collect_maps_grpc_headers_and_index(monkeypatch):
    """gRPC 的 presigned_headers 必须映射为服务层要求的 headers，并补 index。"""
    request = docker_pb2.DockerWorkspaceCollectRequest(
        request_id="req-1",
        workspace_id="job-1",
        directory="outputs",
        files=[
            docker_pb2.DockerWorkspaceCollectFileSpec(
                path="best.pt",
                presigned_url="http://panel/api/s3/storage/object/ticket",
                presigned_headers=[common_pb2.KeyValue(key="X-Test", value="yes")],
                max_size_bytes=1024,
                checksum_algo="sha256",
            )
        ],
    )
    stream = _Stream(request)
    captured = {}

    async def fake_run(_ctx, resource, operation, payload):
        captured.update(resource=resource, operation=operation, payload=payload)
        return {
            "request_id": "req-1",
            "resource": resource,
            "operation": operation,
            "ok": True,
            "data": {"receipts": []},
        }

    monkeypatch.setattr(docker_handler, "get_rpc_context", lambda: object())
    monkeypatch.setattr(docker_handler, "_run_docker_op", fake_run)

    asyncio.run(docker_handler.workspace_collect(stream))

    assert captured["resource"] == "workspace"
    assert captured["operation"] == "collect"
    assert captured["payload"]["files"] == [
        {
            "index": 0,
            "path": "best.pt",
            "presigned_url": "http://panel/api/s3/storage/object/ticket",
            "headers": {"X-Test": "yes"},
            "max_size_bytes": 1024,
        }
    ]
    assert stream.sent and stream.sent[0].ok is True
