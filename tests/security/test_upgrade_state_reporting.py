"""升级重启后状态回执的安全和恢复回归。"""
from __future__ import annotations

import json
import uuid
from unittest.mock import patch

import pytest

from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext
from node_agent.rpc.handlers import lifecycle as lifecycle_handlers


@pytest.mark.asyncio
async def test_completed_upgrade_state_is_reported_once_and_removed(tmp_path) -> None:
    state_file = tmp_path / "upgrade.state"
    request_id = str(uuid.uuid4())
    state_file.write_text(
        json.dumps(
            {
                "request_id": request_id,
                "version": "2.4.0",
                "status": "completed",
                "message": "升级完成",
            }
        ),
        encoding="utf-8",
    )
    outbound = GrpcOutboundBridge(lambda: "node-1")
    ctx = RpcNodeContext(
        config_getter=lambda: {},
        token_getter=lambda: "tok",
        outbound=outbound,
    )

    with patch.object(lifecycle_handlers, "_upgrade_state_file", return_value=state_file):
        await lifecycle_handlers.report_upgrade_outcome(ctx)

    ev = outbound.queue.get_nowait()
    assert ev.WhichOneof("event") == "upgrade_status"
    assert ev.upgrade_status.request_id == request_id
    assert ev.upgrade_status.version == "2.4.0"
    assert ev.upgrade_status.phase == "completed"
    assert not state_file.exists()


@pytest.mark.asyncio
async def test_missing_upgrade_state_is_silently_ignored(tmp_path) -> None:
    state_file = tmp_path / "upgrade.state"
    outbound = GrpcOutboundBridge(lambda: "node-1")
    ctx = RpcNodeContext(
        config_getter=lambda: {},
        token_getter=lambda: "tok",
        outbound=outbound,
    )

    with patch.object(lifecycle_handlers, "_upgrade_state_file", return_value=state_file), \
            patch.object(lifecycle_handlers.logger, "warning") as warning:
        await lifecycle_handlers.report_upgrade_outcome(ctx)

    assert outbound.queue.empty()
    warning.assert_not_called()


@pytest.mark.asyncio
async def test_malformed_upgrade_state_is_not_reported_or_deleted(tmp_path) -> None:
    state_file = tmp_path / "upgrade.state"
    state_file.write_text('{"request_id":"not-a-uuid","status":"completed"}', encoding="utf-8")
    outbound = GrpcOutboundBridge(lambda: "node-1")
    ctx = RpcNodeContext(
        config_getter=lambda: {},
        token_getter=lambda: "tok",
        outbound=outbound,
    )

    with patch.object(lifecycle_handlers, "_upgrade_state_file", return_value=state_file):
        await lifecycle_handlers.report_upgrade_outcome(ctx)

    assert outbound.queue.empty()
    assert state_file.exists()
