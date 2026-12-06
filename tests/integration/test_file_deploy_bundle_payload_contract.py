"""Panel ↔ Node 文件包部署 V2 payload/manifest 契约一致性。"""
from __future__ import annotations

import json
from dataclasses import fields
from pathlib import Path

import pytest

from node_agent.protocol.parsers import DeployBundlePayload, parse_deploy_bundle
from node_agent.services.deploy_bundle import (
    ALLOWED_MODES,
    MANIFEST_ENTRY_FIELDS,
    MAX_MANIFEST_FILES,
    MAX_MANIFEST_REL_PATH_LENGTH,
    MAX_MANIFEST_URL_LENGTH,
    MIN_MANIFEST_FILES,
    DeployManifestEntry,
)


NODE_REPOSITORY = Path(__file__).resolve().parents[2]
# 本仓作为 Panel 仓的 node/ 子模块检出，Panel 根即上级目录。
PANEL_REPOSITORY = NODE_REPOSITORY.parent
PANEL_SCHEMA_ROOT = PANEL_REPOSITORY / "src" / "protocol-contract" / "schemas"


def _load_panel_schema(filename: str) -> dict:
    path = PANEL_SCHEMA_ROOT / filename
    if not path.is_file():
        pytest.skip(f"相邻 Panel 契约仓不可用: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def test_panel_payload_schema_matches_node_parser_contract() -> None:
    schema = _load_panel_schema("file_deploy_bundle.json")
    expected_fields = {field.name for field in fields(DeployBundlePayload)}

    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == expected_fields
    assert set(schema["properties"]) == expected_fields
    assert set(schema["properties"]["bundle_type"]["enum"]) == {"file", "dir", "archive"}
    assert schema["properties"]["manifest_url"]["pattern"] == "^https://"
    assert schema["properties"]["manifest_url"]["maxLength"] == MAX_MANIFEST_URL_LENGTH
    assert schema["properties"]["manifest_hash"]["pattern"] == "^[0-9a-f]{64}$"
    assert schema["properties"]["backup"]["type"] == "boolean"
    assert schema["properties"]["rollback_on_fail"]["type"] == "boolean"

    parsed = parse_deploy_bundle({
        "task_uuid": "11111111-1111-4111-8111-111111111111",
        "bundle_type": "archive",
        "manifest_url": "https://artifacts.example.test/manifests/task.json",
        "manifest_hash": "a" * 64,
        "target_dir": "/tmp/deploy/app",
        "backup": True,
        "rollback_on_fail": True,
    })
    assert parsed.bundle_type == "archive"


def test_panel_manifest_schema_matches_node_deploy_limits() -> None:
    schema = _load_panel_schema("file_deploy_manifest.json")
    item_schema = schema["items"]
    expected_fields = {field.name for field in fields(DeployManifestEntry)}

    assert schema["minItems"] == MIN_MANIFEST_FILES
    assert schema["maxItems"] == MAX_MANIFEST_FILES
    assert item_schema["additionalProperties"] is False
    assert set(item_schema["required"]) == expected_fields
    assert set(item_schema["properties"]) == expected_fields
    assert expected_fields == MANIFEST_ENTRY_FIELDS
    assert item_schema["properties"]["rel_path"]["maxLength"] == MAX_MANIFEST_REL_PATH_LENGTH
    assert item_schema["properties"]["download_url"]["maxLength"] == MAX_MANIFEST_URL_LENGTH
    assert set(item_schema["properties"]["mode"]["enum"]) == ALLOWED_MODES
    assert item_schema["properties"]["download_url"]["pattern"] == "^https://"
    assert item_schema["properties"]["file_hash"]["pattern"] == "^[0-9a-f]{64}$"
