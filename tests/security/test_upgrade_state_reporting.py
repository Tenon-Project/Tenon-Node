"""升级重启后状态回执的安全和恢复回归。"""
from __future__ import annotations

import json
import uuid
from unittest.mock import AsyncMock, patch

import pytest

from node_agent.transport.action_dispatcher import NodeActionDispatcher


class _Client:
    def __init__(self) -> None:
        self.websocket_send_json = AsyncMock()


@pytest.mark.asyncio
async def test_completed_upgrade_state_is_reported_once_and_removed(tmp_path) -> None:
    state_file = tmp_path / "upgrade.state"
    request_id = str(uuid.uuid4())
    state_file.write_text(json.dumps({
        "request_id": request_id, "version": "2.4.0", "status": "completed", "message": "升级完成",
    }), encoding="utf-8")
    client = _Client()
    dispatcher = NodeActionDispatcher(client)

    with patch("node_agent.transport.action_dispatcher._upgrade_state_file", return_value=state_file):
        await dispatcher.report_upgrade_outcome()

    client.websocket_send_json.assert_awaited_once_with({
        "action": "panel:upgrade_completed", "data": {"request_id": request_id, "version": "2.4.0"},
    })
    assert not state_file.exists()


@pytest.mark.asyncio
async def test_malformed_upgrade_state_is_not_reported_or_deleted(tmp_path) -> None:
    state_file = tmp_path / "upgrade.state"
    state_file.write_text('{"request_id":"not-a-uuid","status":"completed"}', encoding="utf-8")
    client = _Client()
    dispatcher = NodeActionDispatcher(client)

    with patch("node_agent.transport.action_dispatcher._upgrade_state_file", return_value=state_file):
        await dispatcher.report_upgrade_outcome()

    client.websocket_send_json.assert_not_awaited()
    assert state_file.exists()
