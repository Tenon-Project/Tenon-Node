from __future__ import annotations

import asyncio
import hashlib
import json
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from node_agent.services.deploy_bundle import DeployBundleService, DeployManifestEntry
from utils.security import SecurityError


VALID_MANIFEST_ENTRY = {
    "rel_path": "nested/file.bin",
    "file_hash": "a" * 64,
    "download_url": "https://10.20.30.40/file.bin",
    "mode": "0644",
}


class _FakeClient:
    def __init__(self):
        self.messages = []

    async def websocket_send_json(self, data):
        self.messages.append(data)


class _FakeContent:
    def __init__(self, payload: bytes):
        self._payload = payload
        self._read = False

    async def read(self, _size: int) -> bytes:
        if self._read:
            return b""
        self._read = True
        return self._payload


class _FakeResponse:
    status = 200

    def __init__(self, payload: bytes):
        self.headers = {"Content-Length": str(len(payload))}
        self.content = _FakeContent(payload)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _FakeSession:
    def __init__(self, payload: bytes):
        self._payload = payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    def get(self, _url, *, timeout):
        return _FakeResponse(self._payload)


class DeployBundleSecurityTests(unittest.TestCase):
    def test_create_backup_skips_traversal_manifest_entry(self):
        service = DeployBundleService(_FakeClient())

        async def run():
            with (
                patch("node_agent.services.deploy_bundle.os.makedirs"),
                patch("node_agent.services.deploy_bundle.os.path.exists", return_value=True),
                patch("node_agent.services.deploy_bundle.shutil.copy2") as copy2,
            ):
                await service._create_backup(
                    "11111111-1111-1111-1111-111111111111",
                    "/tmp/deploy/app",
                    (DeployManifestEntry(
                        rel_path="../escape",
                        file_hash="a" * 64,
                        download_url="https://10.20.30.40/file.bin",
                        mode="0644",
                    ),),
                )
                copy2.assert_not_called()

        asyncio.run(run())


@pytest.mark.asyncio
async def test_empty_manifest_fails_without_backup_or_download() -> None:
    client = _FakeClient()
    service = DeployBundleService(client)
    service._download_manifest = AsyncMock(return_value=[])
    service._create_backup = AsyncMock()
    service._download_file = AsyncMock()

    await service.deploy(
        task_uuid="11111111-1111-4111-8111-111111111111",
        bundle_type="file",
        manifest_url="https://10.20.30.40/manifest.json",
        manifest_hash="a" * 64,
        target_dir="/tmp/deploy/app",
        backup=True,
        rollback_on_fail=False,
    )

    service._create_backup.assert_not_awaited()
    service._download_file.assert_not_awaited()
    assert len(client.messages) == 1
    assert client.messages[0]["action"] == "file:deploy_bundle_complete"
    assert client.messages[0]["data"]["status"] == "failure"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "invalid_entry",
    (
        {**VALID_MANIFEST_ENTRY, "unknown": True},
        {key: value for key, value in VALID_MANIFEST_ENTRY.items() if key != "mode"},
        {**VALID_MANIFEST_ENTRY, "rel_path": 123},
        {**VALID_MANIFEST_ENTRY, "rel_path": ""},
        {**VALID_MANIFEST_ENTRY, "rel_path": "../escape"},
        {**VALID_MANIFEST_ENTRY, "rel_path": "/absolute"},
        {**VALID_MANIFEST_ENTRY, "rel_path": "nested\\escape"},
        {**VALID_MANIFEST_ENTRY, "rel_path": "."},
        {**VALID_MANIFEST_ENTRY, "rel_path": "nested//file.bin"},
        {**VALID_MANIFEST_ENTRY, "rel_path": "nested/./file.bin"},
        {**VALID_MANIFEST_ENTRY, "rel_path": "nested/file.bin/"},
        {**VALID_MANIFEST_ENTRY, "rel_path": "C:/escape.bin"},
        {**VALID_MANIFEST_ENTRY, "rel_path": "nested/line\nbreak.bin"},
        {**VALID_MANIFEST_ENTRY, "rel_path": "a" * 1025},
        {**VALID_MANIFEST_ENTRY, "file_hash": 123},
        {**VALID_MANIFEST_ENTRY, "file_hash": "A" * 64},
        {**VALID_MANIFEST_ENTRY, "file_hash": "a" * 63},
        {**VALID_MANIFEST_ENTRY, "download_url": 123},
        {**VALID_MANIFEST_ENTRY, "download_url": ""},
        {**VALID_MANIFEST_ENTRY, "download_url": "ftp://10.20.30.40/file.bin"},
        {**VALID_MANIFEST_ENTRY, "download_url": "https://user:pass@10.20.30.40/file.bin"},
        {**VALID_MANIFEST_ENTRY, "download_url": "https://10.20.30.40:not-a-port/file.bin"},
        {**VALID_MANIFEST_ENTRY, "download_url": "https://10.20.30.40/line\nbreak"},
        {**VALID_MANIFEST_ENTRY, "download_url": "https://10.20.30.40/" + "a" * 4096},
        {**VALID_MANIFEST_ENTRY, "mode": 0o644},
        {**VALID_MANIFEST_ENTRY, "mode": "0777"},
        "not-an-object",
    ),
)
async def test_any_invalid_manifest_entry_fails_before_side_effects(invalid_entry: object) -> None:
    client = _FakeClient()
    service = DeployBundleService(client)
    service._download_manifest = AsyncMock(return_value=[dict(VALID_MANIFEST_ENTRY), invalid_entry])
    service._create_backup = AsyncMock()
    service._download_file = AsyncMock()

    await service.deploy(
        task_uuid="11111111-1111-4111-8111-111111111111",
        bundle_type="file",
        manifest_url="https://10.20.30.40/manifest.json",
        manifest_hash="a" * 64,
        target_dir="/tmp/deploy/app",
        backup=True,
        rollback_on_fail=False,
    )

    service._create_backup.assert_not_awaited()
    service._download_file.assert_not_awaited()
    assert len(client.messages) == 1
    assert client.messages[0]["action"] == "file:deploy_bundle_complete"
    assert client.messages[0]["data"]["status"] == "failure"


@pytest.mark.asyncio
async def test_valid_manifest_is_typed_before_backup_and_download() -> None:
    client = _FakeClient()
    service = DeployBundleService(client)
    service._download_manifest = AsyncMock(return_value=[dict(VALID_MANIFEST_ENTRY)])
    service._create_backup = AsyncMock()
    service._download_file = AsyncMock()

    await service.deploy(
        task_uuid="11111111-1111-4111-8111-111111111111",
        bundle_type="file",
        manifest_url="https://10.20.30.40/manifest.json",
        manifest_hash="a" * 64,
        target_dir="/tmp/deploy/app",
        backup=True,
        rollback_on_fail=False,
    )

    manifest_entries = service._create_backup.await_args.args[2]
    assert manifest_entries == (DeployManifestEntry(**VALID_MANIFEST_ENTRY),)
    service._download_file.assert_awaited_once_with(
        VALID_MANIFEST_ENTRY["download_url"],
        str(Path("/tmp/deploy/app/nested/file.bin").resolve()),
        VALID_MANIFEST_ENTRY["file_hash"],
        VALID_MANIFEST_ENTRY["mode"],
    )
    assert client.messages[-1]["action"] == "file:deploy_bundle_complete"
    assert client.messages[-1]["data"]["status"] == "success"


def test_manifest_parser_does_not_run_network_policy_or_dns() -> None:
    service = DeployBundleService(_FakeClient())

    with patch("node_agent.services.deploy_bundle.validate_trusted_download_url") as validate_url:
        entries = service._parse_manifest_entries(
            [dict(VALID_MANIFEST_ENTRY)],
            "/tmp/deploy/app",
        )

    validate_url.assert_not_called()
    assert entries == (DeployManifestEntry(**VALID_MANIFEST_ENTRY),)


@pytest.mark.parametrize("manifest", (None, {}, "invalid", (dict(VALID_MANIFEST_ENTRY),)))
def test_manifest_parser_requires_a_json_array(manifest: object) -> None:
    service = DeployBundleService(_FakeClient())

    with pytest.raises(ValueError, match="必须是数组"):
        service._parse_manifest_entries(manifest, "/tmp/deploy/app")


def test_manifest_parser_rejects_more_than_the_contract_limit() -> None:
    service = DeployBundleService(_FakeClient())

    with pytest.raises(ValueError, match="文件数"):
        service._parse_manifest_entries(
            [dict(VALID_MANIFEST_ENTRY)] * 5001,
            "/tmp/deploy/app",
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ("manifest", "file"))
async def test_deploy_downloads_reject_plain_http_by_default(method: str, tmp_path: Path) -> None:
    service = DeployBundleService(
        _FakeClient(),
        safe_config_getter=lambda: {"trusted_download_hosts": "10.20.30.40"},
    )

    with patch("node_agent.services.deploy_bundle.aiohttp.ClientSession") as session:
        with pytest.raises(SecurityError, match="HTTPS"):
            if method == "manifest":
                await service._download_manifest("http://10.20.30.40/manifest.json", "a" * 64)
            else:
                await service._download_file(
                    "http://10.20.30.40/file.bin",
                    str(tmp_path / "file.bin"),
                    "a" * 64,
                    "0644",
                )
        session.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("scheme", "allow_insecure"),
    (("https", False), ("http", True)),
)
async def test_manifest_download_accepts_https_and_explicit_trusted_lab_http(
    scheme: str,
    allow_insecure: bool,
) -> None:
    payload = json.dumps([]).encode()
    service = DeployBundleService(
        _FakeClient(),
        safe_config_getter=lambda: {
            "trusted_download_hosts": "10.20.30.40",
            "allow_insecure_trusted_download_http": allow_insecure,
        },
    )

    with patch(
        "node_agent.services.deploy_bundle.aiohttp.ClientSession",
        return_value=_FakeSession(payload),
    ):
        manifest = await service._download_manifest(
            f"{scheme}://10.20.30.40/manifest.json",
            hashlib.sha256(payload).hexdigest(),
        )

    assert manifest == []


@pytest.mark.asyncio
async def test_file_download_accepts_trusted_https(tmp_path: Path) -> None:
    payload = b"deployed"
    destination = tmp_path / "nested" / "file.bin"
    service = DeployBundleService(
        _FakeClient(),
        safe_config_getter=lambda: {"trusted_download_hosts": "10.20.30.40"},
    )

    with patch(
        "node_agent.services.deploy_bundle.aiohttp.ClientSession",
        return_value=_FakeSession(payload),
    ):
        await service._download_file(
            "https://10.20.30.40/file.bin",
            str(destination),
            hashlib.sha256(payload).hexdigest(),
            "0644",
        )

    assert destination.read_bytes() == payload


@pytest.mark.asyncio
async def test_manifest_http_policy_rejection_reports_task_failure() -> None:
    client = _FakeClient()
    service = DeployBundleService(
        client,
        safe_config_getter=lambda: {"trusted_download_hosts": "10.20.30.40"},
    )

    await service.deploy(
        task_uuid="11111111-1111-4111-8111-111111111111",
        bundle_type="file",
        manifest_url="http://10.20.30.40/manifest.json",
        manifest_hash="a" * 64,
        target_dir="/tmp/deploy/app",
        backup=False,
        rollback_on_fail=False,
    )

    assert client.messages[-1]["action"] == "file:deploy_bundle_complete"
    assert client.messages[-1]["data"]["status"] == "failure"

@pytest.mark.asyncio
async def test_entry_http_policy_rejection_cannot_report_success() -> None:
    client = _FakeClient()
    service = DeployBundleService(
        client,
        safe_config_getter=lambda: {"trusted_download_hosts": "10.20.30.40"},
    )
    service._download_manifest = AsyncMock(return_value=[{
        "rel_path": "file.bin",
        "file_hash": "a" * 64,
        "download_url": "http://10.20.30.40/file.bin",
        "mode": "0644",
    }])

    await service.deploy(
        task_uuid="11111111-1111-4111-8111-111111111111",
        bundle_type="file",
        manifest_url="https://10.20.30.40/manifest.json",
        manifest_hash="a" * 64,
        target_dir="/tmp/deploy/app",
        backup=False,
        rollback_on_fail=False,
    )

    assert client.messages[-1]["action"] == "file:deploy_bundle_complete"
    assert client.messages[-1]["data"]["status"] == "failure"


if __name__ == "__main__":
    unittest.main()
