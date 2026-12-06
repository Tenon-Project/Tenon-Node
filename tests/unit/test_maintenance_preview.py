from __future__ import annotations

import pytest

from node_agent.protocol.parsers import (
    MaintenancePreviewTargetPayload,
    parse_maintenance_preview_execute,
)
from node_agent.services.maintenance_preview import execute_preview_targets
from node_agent.services.package_cache_preview import (
    collect_package_cache_preview,
    package_cache_snapshot_sha256,
)


class _Api:
    def __init__(self) -> None:
        self.removed = False

    def df(self) -> dict[str, object]:
        return {
            "LayersSize": 80 if self.removed else 100,
            "Images": [],
            "Containers": [],
        }


class _Image:
    attrs = {"Config": {"Labels": {"managed-by": "tenon"}}}
    labels = {"managed-by": "tenon"}


class _Images:
    def __init__(self, api: _Api) -> None:
        self.api = api
        self.requested: list[str] = []
        self.removed: list[tuple[str, bool, bool]] = []

    def get(self, resource_id: str) -> _Image:
        self.requested.append(resource_id)
        if resource_id != "sha256:approved":
            raise RuntimeError("unexpected resource")
        return _Image()

    def remove(self, *, image: str, force: bool, noprune: bool) -> None:
        self.removed.append((image, force, noprune))
        self.api.removed = True


class _RunningContainer:
    attrs = {"State": {"Running": True}, "Config": {"Labels": {}}}
    labels = {}
    status = "running"

    def remove(self, **_kwargs: object) -> None:
        raise AssertionError("运行中容器不得删除")


class _Containers:
    def get(self, resource_id: str) -> _RunningContainer:
        assert resource_id == "container-running"
        return _RunningContainer()


class _Client:
    def __init__(self) -> None:
        self.api = _Api()
        self.images = _Images(self.api)
        self.containers = _Containers()


class _Service:
    def __init__(self, client: _Client) -> None:
        self.client = client

    def _docker_client(self) -> _Client:
        return self.client


def test_maintenance_preview_only_removes_explicit_frozen_image_and_skips_running_container() -> None:
    client = _Client()
    result = execute_preview_targets((
        MaintenancePreviewTargetPayload("image", "sha256:approved", {"managed-by": "tenon"}),
        MaintenancePreviewTargetPayload("container", "container-running", {}),
    ), docker_service=_Service(client))

    assert client.images.requested == ["sha256:approved"]
    assert client.images.removed == [("sha256:approved", False, False)]
    assert result.actual_freed_bytes == 20
    assert result.items == (
        {"resource_type": "image", "resource_id": "sha256:approved", "status": "removed", "reason": ""},
        {"resource_type": "container", "resource_id": "container-running", "status": "skipped", "reason": "container_running"},
    )


def test_maintenance_preview_parser_accepts_explicit_volume_target_and_rejects_unknown_fields() -> None:
    payload = {
        "request_id": "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0",
        "preview_id": "cafecafe-cafe-4afe-8afe-cafecafecafe",
        "snapshot_sha256": "a" * 64,
        "targets": [{"resource_type": "volume", "resource_id": "important-data", "labels": {}}],
    }
    parsed = parse_maintenance_preview_execute(payload)
    assert parsed.targets == (MaintenancePreviewTargetPayload("volume", "important-data", {}),)
    payload["targets"] = [{"resource_type": "image", "resource_id": "sha256:allowed", "labels": {}, "force": True}]
    with pytest.raises(ValueError):
        parse_maintenance_preview_execute(payload)


class _VolumeApi:
    def __init__(self) -> None:
        self.removed = False

    def df(self) -> dict[str, object]:
        return {
            "LayersSize": 0,
            "Images": [],
            "Containers": [],
            "Volumes": [] if self.removed else [{"Size": 24}],
        }


class _UnusedVolume:
    attrs = {"Labels": {"managed-by": "tenon"}, "UsageData": {"RefCount": 0}}
    labels = {"managed-by": "tenon"}

    def __init__(self, api: _VolumeApi) -> None:
        self.api = api
        self.removed = False

    def remove(self, *, force: bool) -> None:
        assert force is False
        self.removed = True
        self.api.removed = True


class _Volumes:
    def __init__(self, api: _VolumeApi) -> None:
        self.volume = _UnusedVolume(api)

    def get(self, resource_id: str) -> _UnusedVolume:
        assert resource_id == "approved-volume"
        return self.volume


class _VolumeClient:
    def __init__(self) -> None:
        self.api = _VolumeApi()
        self.images = _Images(self.api)
        self.containers = _Containers()
        self.volumes = _Volumes(self.api)


def test_maintenance_preview_removes_only_explicit_unused_volume() -> None:
    client = _VolumeClient()
    result = execute_preview_targets((
        MaintenancePreviewTargetPayload("volume", "approved-volume", {"managed-by": "tenon"}),
    ), docker_service=_Service(client))

    assert client.volumes.volume.removed
    assert result.actual_freed_bytes == 24
    assert result.items == (
        {"resource_type": "volume", "resource_id": "approved-volume", "status": "removed", "reason": ""},
    )


def test_package_cache_preview_only_reports_structured_fixed_sources(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    cache = tmp_path / "apt-cache"
    cache.mkdir()
    (cache / "package.deb").write_bytes(b"cache")
    monkeypatch.setattr(
        "node_agent.services.package_cache_preview._platform_sources",
        lambda: (("apt-get", "download", cache),),
    )
    result = collect_package_cache_preview()
    assert result["estimated_reclaimable_bytes"] == 5
    assert result["sources"] == [{
        "source_id": "apt-get:download", "package_manager": "apt-get", "category": "download",
        "size_bytes": 5, "truncated": False,
    }]
    assert package_cache_snapshot_sha256(result) == package_cache_snapshot_sha256({
        "platform": result["platform"],
        "estimated_reclaimable_bytes": 5,
        "sources": result["sources"],
    })


def test_package_cache_snapshot_hash_rejects_unaccounted_source_bytes() -> None:
    with pytest.raises(ValueError):
        package_cache_snapshot_sha256({
            "platform": "linux",
            "estimated_reclaimable_bytes": 1,
            "sources": [{
                "source_id": "apt-get:download",
                "package_manager": "apt-get",
                "category": "download",
                "size_bytes": 2,
                "truncated": False,
            }],
        })


def test_package_cache_preview_can_be_bound_to_the_executing_manager(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    apt_cache = tmp_path / "apt-cache"
    brew_cache = tmp_path / "brew-cache"
    apt_cache.mkdir()
    brew_cache.mkdir()
    (apt_cache / "package.deb").write_bytes(b"apt")
    (brew_cache / "formula.tar.gz").write_bytes(b"brew")
    monkeypatch.setattr(
        "node_agent.services.package_cache_preview._platform_sources",
        lambda: (("apt-get", "download", apt_cache), ("brew", "download", brew_cache)),
    )

    result = collect_package_cache_preview(package_manager="apt-get")

    assert result["estimated_reclaimable_bytes"] == 3
    assert [source["package_manager"] for source in result["sources"]] == ["apt-get"]
