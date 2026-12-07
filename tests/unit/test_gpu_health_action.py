"""GPU 健康采集 RPC 处理器的节点侧分发测试。

覆盖 gRPC 下发 → SafeFlagGateInterceptor → 采集 → 回传整条链路，并锁定重复请求号只
执行一次采集的幂等前提。
"""
from __future__ import annotations

import asyncio
from unittest.mock import patch

from grpclib.const import Status
from grpclib.exceptions import GRPCError

from node_agent.gen.tenon_proto.tenon.node.v1 import diagnostics_pb2
from node_agent.protocol.signing import generate_grpc_signature
from node_agent.rpc.bootstrap import build_grpclib_mapping
from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext
from node_agent.rpc.handlers import diagnostics as diag_handlers

_REQUEST_ID = "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0"
_TOKEN = "test-gpu-health-token"
_METHOD = "/tenon.node.v1.DiagnosticsService/CollectGpuHealth"

_REPORT = {
    "supported": True,
    "source": "nvidia-smi",
    "driver_version": "550.54.15",
    "devices": [{
        "gpu_index": 0,
        "gpu_uuid": "GPU-aaa",
        "name": "NVIDIA H100 80GB HBM3",
        "ecc_mode": "enabled",
        "ecc": {"corrected_volatile": 0, "uncorrected_volatile": 0, "corrected_aggregate": 0, "uncorrected_aggregate": 0},
        "nvlink": {"supported": True, "links": []},
    }],
    "topology": None,
}


class _UnaryStream:
    def __init__(self, msg, metadata):
        self._msg = msg
        self.metadata = metadata
        self.peer = None
        self.deadline = None
        self.user_agent = None
        self.responses = []

    async def recv_message(self):
        return self._msg

    async def send_message(self, message, *, end=False):
        self.responses.append(message)

    async def send_initial_metadata(self, *, metadata=None):
        pass

    async def send_trailing_metadata(self, *, status=Status.OK, status_message=None, metadata=None):
        pass

    async def cancel(self):
        pass


def _call_collect(req_id: str, *, allowed: bool) -> diagnostics_pb2.CollectGpuHealthResponse:
    diag_handlers._INVENTORY_CACHE.clear()
    ctx = RpcNodeContext(
        config_getter=lambda: {"safe": {"gpu_health_collect": allowed}},
        token_getter=lambda: _TOKEN,
        outbound=GrpcOutboundBridge(lambda: "node-1"),
    )
    mapping = build_grpclib_mapping(lambda: ctx)
    req = diagnostics_pb2.CollectGpuHealthRequest(request_id=req_id)
    meta = generate_grpc_signature(_TOKEN, _METHOD, req.SerializeToString(deterministic=True))
    stream = _UnaryStream(req, meta)
    asyncio.run(mapping[_METHOD].func(stream))
    return stream.responses[-1]


def test_collect_action_returns_the_report_for_the_request_id() -> None:
    """成功采集必须原样回传报告并带上请求号。"""
    with patch("node_agent.rpc.handlers.diagnostics.collect_gpu_health", return_value=_REPORT):
        resp = _call_collect(_REQUEST_ID, allowed=True)

    assert resp.ok is True
    assert resp.request_id == _REQUEST_ID
    from node_agent.rpc.proto_helpers import json_fallback_to_obj

    assert json_fallback_to_obj(resp.result) == _REPORT


def test_collect_action_reuses_one_collection_for_duplicate_request_id() -> None:
    """同一请求号重复下发只允许触发一次采集。"""
    diag_handlers._INVENTORY_CACHE.clear()
    ctx = RpcNodeContext(
        config_getter=lambda: {"safe": {"gpu_health_collect": True}},
        token_getter=lambda: _TOKEN,
        outbound=GrpcOutboundBridge(lambda: "node-1"),
    )
    mapping = build_grpclib_mapping(lambda: ctx)
    handler = mapping[_METHOD].func

    with patch("node_agent.rpc.handlers.diagnostics.collect_gpu_health", return_value=_REPORT) as collect:
        for _ in range(2):
            req = diagnostics_pb2.CollectGpuHealthRequest(request_id=_REQUEST_ID)
            meta = generate_grpc_signature(_TOKEN, _METHOD, req.SerializeToString(deterministic=True))
            stream = _UnaryStream(req, meta)
            asyncio.run(handler(stream))
            assert stream.responses[-1].ok is True

    collect.assert_called_once()


def test_collect_action_refuses_when_safe_flag_is_disabled() -> None:
    """安全开关关闭时必须拒绝采集且不执行任何命令。"""
    with patch("node_agent.rpc.handlers.diagnostics.collect_gpu_health") as collect:
        try:
            _call_collect(_REQUEST_ID, allowed=False)
            raise AssertionError("Expected PERMISSION_DENIED")
        except GRPCError as exc:
            assert exc.status == Status.PERMISSION_DENIED

    collect.assert_not_called()


def test_collect_action_rejects_unknown_payload_fields() -> None:
    """非 UUID request_id（或带非法输入）必须被 parser 拒绝，避免注入面。"""
    with patch("node_agent.rpc.handlers.diagnostics.collect_gpu_health") as collect:
        resp = _call_collect("not-a-uuid;rm -rf /", allowed=True)

    collect.assert_not_called()
    assert resp.ok is False
    assert resp.error_code == "GPU_HEALTH_COLLECT_FAILED"
