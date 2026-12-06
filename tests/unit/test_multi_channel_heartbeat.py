import asyncio
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from node_agent.transport.multi_channel_client import NodeMultiChannelClient
from node_agent.protocol.actions import register_plugin_actions, unregister_plugin_actions


class FakeControlWs:
    closed = False

    def __init__(self):
        self.sent = []

    async def send_str(self, data):
        self.sent.append(json.loads(data))


def _new_client_with_control_ws(ws):
    client = NodeMultiChannelClient.__new__(NodeMultiChannelClient)
    client._ws = {"control": ws}
    client.node_config = {}
    client._config_getter = lambda: {}
    return client


def test_heartbeat_interval_uses_panel_milliseconds():
    client = _new_client_with_control_ws(FakeControlWs())
    client.node_config = {"heartbeat_time": 3000}

    assert client._heartbeat_interval_seconds() == 3


def test_heartbeat_interval_has_safe_minimum():
    client = _new_client_with_control_ws(FakeControlWs())
    client.node_config = {"heartbeat_time": 20}

    assert client._heartbeat_interval_seconds() == 1


def test_send_control_heartbeat_uses_control_channel():
    ws = FakeControlWs()
    client = _new_client_with_control_ws(ws)

    asyncio.run(client._send_control_heartbeat())

    assert ws.sent[0]["action"] == "node:heartbeat"
    assert "timestamp" in ws.sent[0]["data"]


def test_multi_channel_handshake_exports_registered_plugin_capabilities():
    ws = FakeControlWs()
    client = _new_client_with_control_ws(ws)
    client._config_getter = lambda: {"safe": {"load_plugins": True}}
    register_plugin_actions("sample-runtime", (
        {"name": "prepare", "handler": "handle_prepare"},
        {"name": "cleanup", "handler": "handle_cleanup"},
    ))

    try:
        asyncio.run(client._send_handshake())
    finally:
        unregister_plugin_actions("sample-runtime")

    data = ws.sent[0]["data"]
    assert "plugin:sample-runtime:prepare" in data["capabilities"]
    assert "plugin:sample-runtime:cleanup" in data["capabilities"]
    assert data["safe_flags"]["load_plugins"] is True
    assert "sample_runtime" not in data["safe_flags"]
    assert data["multi_channel"] is True


def test_multi_channel_handshake_exports_node_upgrade_capability():
    ws = FakeControlWs()
    client = _new_client_with_control_ws(ws)
    client._config_getter = lambda: {"safe": {"node_upgrade": True}}

    asyncio.run(client._send_handshake())

    data = ws.sent[0]["data"]
    assert "node:upgrade" in data["capabilities"]
    assert data["safe_flags"]["node_upgrade"] is True
    assert data["multi_channel"] is True
