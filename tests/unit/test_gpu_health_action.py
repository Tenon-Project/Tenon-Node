"""GPU 健康采集动作的节点侧分发测试。

覆盖面板下发 → 安全开关 → 采集 → 回传整条链路，并锁定重复请求号只
执行一次采集的幂等前提。
"""
from __future__ import annotations

import asyncio
from unittest.mock import patch

from node_agent.transport.action_dispatcher import NodeActionDispatcher

_REQUEST_ID = "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0"


class _Client:
    """最小客户端替身，记录回传并在需要时拒绝安全开关。"""

    def __init__(self, *, allowed: bool = True):
        self._allowed = allowed
        self.sent: list[dict] = []

    def safe_enabled(self, key, default=False):
        return self._allowed if key == "gpu_health_collect" else default

    def current_config(self):
        return {"safe": {"gpu_health_collect": self._allowed}}

    async def websocket_send_json(self, value):
        self.sent.append(value)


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


def test_collect_action_returns_the_report_for_the_request_id() -> None:
    """成功采集必须原样回传报告并带上请求号。"""
    client = _Client()
    dispatcher = NodeActionDispatcher(client)
    with patch("node_agent.transport.action_dispatcher.collect_gpu_health", return_value=_REPORT):
        asyncio.run(dispatcher.gpu_health_collect({"request_id": _REQUEST_ID}))

    assert client.sent == [{
        "action": "panel:gpu_health_collect_result",
        "data": {"request_id": _REQUEST_ID, "ok": True, "result": _REPORT},
    }]


def test_collect_action_reuses_one_collection_for_duplicate_request_id() -> None:
    """同一请求号重复下发只允许触发一次采集。"""
    client = _Client()
    dispatcher = NodeActionDispatcher(client)
    with patch("node_agent.transport.action_dispatcher.collect_gpu_health", return_value=_REPORT) as collect:
        asyncio.run(dispatcher.gpu_health_collect({"request_id": _REQUEST_ID}))
        asyncio.run(dispatcher.gpu_health_collect({"request_id": _REQUEST_ID}))

    collect.assert_called_once()
    assert len(client.sent) == 2
    assert all(item["data"]["ok"] for item in client.sent)


def test_collect_action_refuses_when_safe_flag_is_disabled() -> None:
    """安全开关关闭时必须拒绝采集且不执行任何命令。"""
    client = _Client(allowed=False)
    dispatcher = NodeActionDispatcher(client)
    with patch("node_agent.transport.action_dispatcher.collect_gpu_health") as collect:
        asyncio.run(dispatcher.gpu_health_collect({"request_id": _REQUEST_ID}))

    collect.assert_not_called()
    assert client.sent[0]["data"]["ok"] is False
    assert client.sent[0]["data"]["error_code"] == "PERMISSION_DENIED"


def test_collect_action_rejects_unknown_payload_fields() -> None:
    """带上采集参数必须被拒绝，避免任何注入面。"""
    client = _Client()
    dispatcher = NodeActionDispatcher(client)
    with patch("node_agent.transport.action_dispatcher.collect_gpu_health") as collect:
        asyncio.run(dispatcher.gpu_health_collect({"request_id": _REQUEST_ID, "device_index": 0}))

    collect.assert_not_called()
    assert client.sent[0]["data"]["ok"] is False
    assert client.sent[0]["data"]["error_code"] == "GPU_HEALTH_COLLECT_FAILED"