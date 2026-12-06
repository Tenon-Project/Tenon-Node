from __future__ import annotations

from dataclasses import fields
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from node_agent.protocol.parsers import DeployBundlePayload, parse_deploy_bundle
from node_agent.services.deploy_bundle import DeployBundleService
from node_agent.transport import runtime_services


VALID_PAYLOAD = {
    "task_uuid": "11111111-1111-4111-8111-111111111111",
    "bundle_type": "file",
    "manifest_url": "https://artifacts.example.test/manifests/task.json",
    "manifest_hash": "a" * 64,
    "target_dir": "/tmp/deploy/app",
    "backup": True,
    "rollback_on_fail": False,
}


def test_deploy_bundle_parser_accepts_the_exact_v2_contract() -> None:
    parsed = parse_deploy_bundle(dict(VALID_PAYLOAD))

    assert parsed == DeployBundlePayload(**VALID_PAYLOAD)
    assert {field.name for field in fields(parsed)} == set(VALID_PAYLOAD)


@pytest.mark.parametrize("field", tuple(VALID_PAYLOAD))
def test_deploy_bundle_parser_rejects_every_missing_required_field(field: str) -> None:
    payload = dict(VALID_PAYLOAD)
    payload.pop(field)

    with pytest.raises(ValueError, match="缺少必填字段"):
        parse_deploy_bundle(payload)


def test_deploy_bundle_parser_rejects_unknown_fields() -> None:
    with pytest.raises(ValueError, match="未知字段"):
        parse_deploy_bundle({**VALID_PAYLOAD, "compatibility_payload": {}})


@pytest.mark.parametrize("value", ("not-a-uuid", "11111111", 123, None))
def test_deploy_bundle_parser_rejects_invalid_uuid(value: object) -> None:
    with pytest.raises(ValueError, match="task_uuid"):
        parse_deploy_bundle({**VALID_PAYLOAD, "task_uuid": value})


@pytest.mark.parametrize("value", ("", "A" * 64, "a" * 63, 123, None))
def test_deploy_bundle_parser_rejects_invalid_sha256(value: object) -> None:
    with pytest.raises(ValueError, match="manifest_hash"):
        parse_deploy_bundle({**VALID_PAYLOAD, "manifest_hash": value})


@pytest.mark.parametrize("value", ("", "legacy", 1, None))
def test_deploy_bundle_parser_rejects_invalid_bundle_type(value: object) -> None:
    with pytest.raises(ValueError, match="bundle_type"):
        parse_deploy_bundle({**VALID_PAYLOAD, "bundle_type": value})


@pytest.mark.parametrize(
    "value",
    ("", "not-a-url", "ftp://artifacts.example.test/task.json", "https://user:pass@example.test/task.json", 123, None),
)
def test_deploy_bundle_parser_rejects_invalid_manifest_url(value: object) -> None:
    with pytest.raises(ValueError, match="manifest_url"):
        parse_deploy_bundle({**VALID_PAYLOAD, "manifest_url": value})


@pytest.mark.parametrize("value", ("", "   ", 123, None))
def test_deploy_bundle_parser_rejects_invalid_target_dir(value: object) -> None:
    with pytest.raises(ValueError, match="target_dir"):
        parse_deploy_bundle({**VALID_PAYLOAD, "target_dir": value})


@pytest.mark.parametrize("field", ("backup", "rollback_on_fail"))
@pytest.mark.parametrize("value", (0, 1, "false", "true", None))
def test_deploy_bundle_parser_requires_real_booleans(field: str, value: object) -> None:
    with pytest.raises(ValueError, match=field):
        parse_deploy_bundle({**VALID_PAYLOAD, field: value})


def test_deploy_bundle_parser_allows_http_for_the_explicit_runtime_trust_policy() -> None:
    parsed = parse_deploy_bundle(
        {**VALID_PAYLOAD, "manifest_url": "http://10.20.30.40/task.json"}
    )

    assert parsed.manifest_url == "http://10.20.30.40/task.json"


def test_runtime_services_passes_safe_config_to_deploy_bundle(monkeypatch) -> None:
    sentinel = object()
    captured = {}

    for constructor_name in (
        "AsyncIOScheduler",
        "TerminalService",
        "shellTaskUtils",
        "executeUtils",
        "ExecShellSingleService",
        "ArtifactUploadService",
        "DownloadService",
        "FileManager",
        "DockerService",
        "DriftProbeService",
        "RemoteDesktopService",
        "PerProcessGpuService",
    ):
        monkeypatch.setattr(runtime_services, constructor_name, lambda *args, **kwargs: object())

    def deploy_bundle_factory(websocket, safe_config_getter):
        captured["websocket"] = websocket
        captured["safe_config_getter"] = safe_config_getter
        return sentinel

    monkeypatch.setattr(runtime_services, "DeployBundleService", deploy_bundle_factory)
    websocket = object()
    safe_config = {
        "trusted_download_hosts": "10.20.30.40",
        "allow_insecure_trusted_download_http": True,
    }

    services = runtime_services.NodeRuntimeServices.create(
        websocket=websocket,
        session=object(),
        connection=SimpleNamespace(download_file_url="https://panel/files", http_base_url="https://panel"),
        access_token="test-token",
        config_getter=lambda: {"safe": safe_config},
        command_policy={},
    )

    assert services.deploy_bundle is sentinel
    assert captured["websocket"] is websocket
    assert captured["safe_config_getter"]() == safe_config


@pytest.mark.asyncio
async def test_deploy_bundle_progress_uses_the_exact_panel_contract() -> None:
    client = SimpleNamespace(websocket_send_json=AsyncMock())
    service = DeployBundleService(client)

    await service._send_progress(
        "11111111-1111-4111-8111-111111111111",
        "file_done",
        "nested/file.bin",
        3,
    )

    message = client.websocket_send_json.await_args.args[0]
    assert message["action"] == "file:deploy_bundle_progress"
    assert set(message) == {"action", "data"}
    assert set(message["data"]) == {
        "task_uuid",
        "event",
        "file",
        "downloaded",
        "timestamp",
    }
    assert isinstance(message["data"]["task_uuid"], str)
    assert isinstance(message["data"]["event"], str)
    assert isinstance(message["data"]["file"], str)
    assert type(message["data"]["downloaded"]) is int
    assert type(message["data"]["timestamp"]) is float


@pytest.mark.asyncio
async def test_deploy_bundle_complete_uses_the_exact_panel_contract() -> None:
    client = SimpleNamespace(websocket_send_json=AsyncMock())
    service = DeployBundleService(client)

    await service._send_complete(
        "11111111-1111-4111-8111-111111111111",
        "failure",
        "download rejected",
        downloaded=2,
        skipped=1,
    )

    message = client.websocket_send_json.await_args.args[0]
    assert message["action"] == "file:deploy_bundle_complete"
    assert set(message) == {"action", "data"}
    assert set(message["data"]) == {
        "task_uuid",
        "status",
        "error",
        "downloaded",
        "skipped",
        "timestamp",
    }
    assert isinstance(message["data"]["task_uuid"], str)
    assert isinstance(message["data"]["status"], str)
    assert isinstance(message["data"]["error"], str)
    assert type(message["data"]["downloaded"]) is int
    assert type(message["data"]["skipped"]) is int
    assert type(message["data"]["timestamp"]) is float
