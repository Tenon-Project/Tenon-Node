from __future__ import annotations

import asyncio

from node_agent.protocol.parsers import parse_collect_drift_probe
from node_agent.services.drift_probe import DriftProbeService


class FakeClient:
    def __init__(self):
        self.sent = []

    async def websocket_send_json(self, data):
        self.sent.append(data)


def test_parse_collect_drift_probe_uses_request_id_as_run_uuid_fallback():
    parsed = parse_collect_drift_probe({
        "request_id": "run-1",
        "probes": [{"uuid": "probe-1", "type": "kernel_version"}],
    })

    assert parsed.run_uuid == "run-1"
    assert parsed.request_id == "run-1"


def test_drift_probe_collect_awaits_and_sends_result(monkeypatch):
    client = FakeClient()
    service = DriftProbeService(client)

    async def fake_collect_single(probe_type, config):
        return "value-1"

    monkeypatch.setattr(service, "_collect_single", fake_collect_single)

    asyncio.run(service.collect(
        run_uuid="run-1",
        request_id="run-1",
        probes=[{"uuid": "probe-1", "type": "kernel_version", "config": {}}],
    ))

    assert len(client.sent) == 1
    message = client.sent[0]
    assert message["action"] == "drift:probe_result"
    assert message["data"]["run_uuid"] == "run-1"
    assert message["data"]["request_id"] == "run-1"
    assert message["data"]["results"][0]["probe_uuid"] == "probe-1"
    assert message["data"]["results"][0]["actual_value"] == "value-1"
