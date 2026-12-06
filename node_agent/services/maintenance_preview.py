"""按 Panel 冻结快照执行保守的 Docker 空间维护。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from node_agent.protocol.parsers import MaintenancePreviewTargetPayload
from node_agent.services.docker import DockerService


@dataclass(frozen=True)
class MaintenanceExecutionResult:
    items: tuple[dict[str, str], ...]
    actual_freed_bytes: int
    before_disk: dict[str, int]
    after_disk: dict[str, int]

    def to_data(self) -> dict[str, object]:
        return {
            "items": list(self.items),
            "actual_freed_bytes": self.actual_freed_bytes,
            "before_disk": self.before_disk,
            "after_disk": self.after_disk,
        }


def _disk_usage(client: object) -> dict[str, int]:
    api = getattr(client, "api", None)
    df = api.df() if api is not None else {}
    if not isinstance(df, dict):
        return {}
    return {
        "layers_size": max(0, int(df.get("LayersSize") or 0)),
        "images_size": max(0, sum(int(row.get("Size") or 0) for row in df.get("Images", []) if isinstance(row, dict))),
        "containers_size": max(0, sum(int(row.get("SizeRw") or row.get("Size") or 0) for row in df.get("Containers", []) if isinstance(row, dict))),
        "volumes_size": max(0, sum(int(row.get("Size") or (row.get("UsageData") or {}).get("Size") or 0) for row in df.get("Volumes", []) if isinstance(row, dict))),
    }


def _labels_match(actual: object, expected: dict[str, str]) -> bool:
    if not expected:
        return True
    labels = actual if isinstance(actual, dict) else {}
    return all(str(labels.get(key)) == value for key, value in expected.items())


def _outcome(target: MaintenancePreviewTargetPayload, status: str, reason: str = "") -> dict[str, str]:
    return {
        "resource_type": target.resource_type,
        "resource_id": target.resource_id,
        "status": status,
        "reason": reason[:512],
    }


def execute_preview_targets(targets: Iterable[MaintenancePreviewTargetPayload], *, docker_service: DockerService | None = None) -> MaintenanceExecutionResult:
    """只删除明确冻结的镜像或停止容器，重新校验失败一律跳过。"""
    service = docker_service or DockerService(ws=None)
    client = service._docker_client()
    before_disk = _disk_usage(client)
    outcomes: list[dict[str, str]] = []
    for target in targets:
        try:
            if target.resource_type == "image":
                image = client.images.get(target.resource_id)
                attrs = image.attrs if isinstance(image.attrs, dict) else {}
                config = attrs.get("Config") if isinstance(attrs.get("Config"), dict) else {}
                labels = (config.get("Labels") or image.labels) if isinstance(config, dict) else image.labels
                if not _labels_match(labels, target.labels):
                    outcomes.append(_outcome(target, "skipped", "resource_labels_changed"))
                    continue
                try:
                    client.images.remove(image=target.resource_id, force=False, noprune=False)
                except Exception:
                    outcomes.append(_outcome(target, "skipped", "resource_in_use_or_changed"))
                    continue
                outcomes.append(_outcome(target, "removed"))
                continue
            if target.resource_type == "volume":
                volume = client.volumes.get(target.resource_id)
                attrs = volume.attrs if isinstance(volume.attrs, dict) else {}
                labels = attrs.get("Labels") if isinstance(attrs.get("Labels"), dict) else getattr(volume, "labels", {})
                usage = attrs.get("UsageData") if isinstance(attrs.get("UsageData"), dict) else {}
                ref_count = usage.get("RefCount")
                if isinstance(ref_count, int) and not isinstance(ref_count, bool) and ref_count > 0:
                    outcomes.append(_outcome(target, "skipped", "volume_in_use"))
                elif not _labels_match(labels, target.labels):
                    outcomes.append(_outcome(target, "skipped", "resource_labels_changed"))
                else:
                    try:
                        volume.remove(force=False)
                    except Exception:
                        outcomes.append(_outcome(target, "skipped", "volume_in_use_or_changed"))
                    else:
                        outcomes.append(_outcome(target, "removed"))
                continue
            container = client.containers.get(target.resource_id)
            attrs = container.attrs if isinstance(container.attrs, dict) else {}
            state = attrs.get("State") if isinstance(attrs.get("State"), dict) else {}
            config = attrs.get("Config") if isinstance(attrs.get("Config"), dict) else {}
            labels = (config.get("Labels") or container.labels) if isinstance(config, dict) else container.labels
            if bool(state.get("Running")) or str(container.status or "").lower() == "running":
                outcomes.append(_outcome(target, "skipped", "container_running"))
            elif not _labels_match(labels, target.labels):
                outcomes.append(_outcome(target, "skipped", "resource_labels_changed"))
            else:
                try:
                    container.remove(force=False, v=False)
                except Exception:
                    outcomes.append(_outcome(target, "skipped", "resource_in_use_or_changed"))
                else:
                    outcomes.append(_outcome(target, "removed"))
        except Exception:
            outcomes.append(_outcome(target, "skipped", "resource_missing_or_changed"))
    after_disk = _disk_usage(client)
    actual_freed = max(0, before_disk.get("layers_size", 0) - after_disk.get("layers_size", 0))
    actual_freed += max(0, before_disk.get("volumes_size", 0) - after_disk.get("volumes_size", 0))
    return MaintenanceExecutionResult(tuple(outcomes), actual_freed, before_disk, after_disk)
