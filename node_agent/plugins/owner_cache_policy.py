"""Administrator-configured, owner-isolated managed cache primitives."""
from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from node_agent.services.system_storage.data_root import (
    LEASE_MARKER_NAME, RECLAIM_MARKER_NAME, WRITING_MARKER_NAME,
    WorkspaceReclaimer, _claim_for_reclaim, _release_reclaim_claim,
    _free_percent, _resource_mtime, _tree_size, release_resource_lock_file,
    resource_lock,
)
from utils.security import SecurityError

_OWNER = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
_RESOURCE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_JOB = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
_MARKER = ".tenon-managed-cache-v1"
_DEFAULTS = {"ttl_hours": 24, "max_entries": 4, "max_gib": 0, "retention": "reuse"}
_ENTRY_MARKER = ".tenon-cache-entry-v1"


def _integer(config: Mapping[str, object], key: str, maximum: int) -> int:
    value = config.get(key, _DEFAULTS[key])
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise ValueError(f"invalid cache profile {key}")
    return value


def _owner(value: str) -> str:
    if not isinstance(value, str) or not _OWNER.fullmatch(value) or value in {".", ".."} or ".." in value:
        raise SecurityError("invalid cache owner")
    return value


@dataclass(frozen=True)
class OwnerCachePolicy:
    owner: str
    path: Path
    ttl_hours: int
    max_count: int
    max_bytes: int
    discard_on_release: bool

    @classmethod
    def from_config(cls, owner: str, config: Mapping[str, object], base_root: Path) -> OwnerCachePolicy:
        _owner(owner)
        if set(config) - {"path", *_DEFAULTS}:
            raise ValueError("unknown cache profile fields")
        path_value = config.get("path")
        if not isinstance(path_value, str) or not path_value or "\x00" in path_value or len(path_value) > 512:
            raise ValueError("invalid cache profile path")
        path = Path(path_value)
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("cache path must be an absolute dedicated directory")
        root = base_root.resolve()
        path = path.absolute()
        if not path.name or path == root or root in path.parents or path in root.parents:
            raise ValueError("cache path cannot overlap plugin_runtime data root")
        for part in (path, *path.parents):
            if part.is_symlink():
                raise SecurityError("cache path cannot contain symbolic links")
        retention = config.get("retention", "reuse")
        if retention not in {"reuse", "discard_on_release"}:
            raise ValueError("cache retention must be reuse or discard_on_release")
        return cls(owner, path, _integer(config, "ttl_hours", 8760),
                   _integer(config, "max_entries", 1024),
                   _integer(config, "max_gib", 16384) * 1024**3, retention == "discard_on_release")


    def initialize(self, *, create: bool) -> bool:
        """Only claim an empty directory; never adopt/delete preexisting unrelated contents."""
        path = self.path
        if os.name != "posix":
            raise SecurityError("managed cache requires private POSIX directory isolation")
        for part in (path, *path.parents):
            if part.is_symlink():
                raise SecurityError("managed cache path cannot contain symbolic links")
            if part.exists() and os.name == "posix":
                info = part.stat()
                shared = info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                if info.st_uid not in {0, os.geteuid()} or (shared and not (info.st_mode & stat.S_ISVTX and info.st_uid == 0)):
                    raise SecurityError("managed cache ancestors must be administrator controlled")
        if not path.exists():
            if not create:
                return False
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not path.is_dir() or (os.name == "posix" and path.stat().st_uid != os.geteuid()):
            raise SecurityError("managed cache must be owned by the node agent")
        if stat.S_IMODE(path.stat().st_mode) != 0o700:
            raise SecurityError("managed cache root must be private mode 0700")
        marker = path / _MARKER
        if marker.is_symlink():
            raise SecurityError("managed cache marker cannot be a symlink")
        if marker.exists():
            if not marker.is_file() or marker.read_text() != self.owner:
                raise SecurityError("managed cache owner marker invalid")
            return True
        if not create:
            return False
        if any(path.iterdir()):
            raise SecurityError("managed cache path must be empty before first use")
        try:
            fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            if marker.read_text() != self.owner:
                raise SecurityError("managed cache owner marker invalid")
        else:
            with os.fdopen(fd, "w") as stream:
                stream.write(self.owner)
        return True

def configured_profiles(config: Mapping[str, object], base_root: Path) -> dict[str, OwnerCachePolicy]:
    profiles = config.get("cache_profiles", {})
    if not isinstance(profiles, Mapping):
        raise ValueError("cache_profiles must be a mapping")
    result = {}
    for owner, settings in profiles.items():
        if not isinstance(settings, Mapping):
            raise ValueError("cache profile must be a mapping")
        policy = OwnerCachePolicy.from_config(owner, settings, base_root)
        for existing in result.values():
            if policy.path == existing.path or policy.path in existing.path.parents or existing.path in policy.path.parents:
                raise SecurityError("cache profile paths must not overlap")
        result[owner] = policy
    return result


def _entry(directory: Path) -> dict[str, bool] | None:
    marker = directory / _ENTRY_MARKER
    if marker.is_symlink():
        raise SecurityError("invalid managed cache entry marker")
    if not marker.exists():
        return None
    if not marker.is_file() or marker.stat().st_size > 1024:
        raise SecurityError("invalid managed cache entry marker")
    value = json.loads(marker.read_text())
    if not isinstance(value, dict) or set(value) != {"counted", "discard", "launchable"} or any(type(flag) is not bool for flag in value.values()):
        raise SecurityError("invalid managed cache entry metadata")
    return value


def _ensure_entry(directory: Path, *, counted: bool, discard: bool, launchable: bool) -> None:
    if not isinstance(counted, bool) or not isinstance(discard, bool) or not isinstance(launchable, bool):
        raise SecurityError("invalid managed cache entry policy")
    value = {"counted": counted, "discard": discard, "launchable": launchable}
    existing = _entry(directory)
    if existing is not None:
        if existing != value:
            raise SecurityError("managed cache entry policy cannot change")
        return
    marker = directory / _ENTRY_MARKER
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(value, stream)


def _validate_resource(value: str) -> str:
    if not isinstance(value, str) or not _RESOURCE.fullmatch(value):
        raise SecurityError("invalid managed managed cache resource ID")
    return value


def _validate_job(value: str) -> str:
    if not isinstance(value, str) or not _JOB.fullmatch(value) or ".." in value:
        raise SecurityError("invalid managed cache lease job ID")
    return value


def _read_lease(directory: Path) -> set[str]:
    marker = directory / LEASE_MARKER_NAME
    if marker.is_symlink():
        raise SecurityError("invalid managed cache lease marker")
    if not marker.exists():
        return set()
    if not marker.is_file() or marker.stat().st_size > 128 * 1024:
        raise SecurityError("invalid managed cache lease marker")
    value = json.loads(marker.read_text(encoding="utf-8"))
    if not isinstance(value, list):
        raise SecurityError("invalid managed cache lease marker")
    return {_validate_job(item) for item in value}


def _write_lease(directory: Path, jobs: set[str]) -> None:
    marker = directory / LEASE_MARKER_NAME
    if jobs:
        temporary = marker.with_name(f".lease-tmp-{os.getpid()}")
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(sorted(jobs), stream)
            os.replace(temporary, marker)
        finally:
            with contextlib.suppress(FileNotFoundError):
                temporary.unlink()
    else:
        marker.unlink(missing_ok=True)
    os.utime(directory, None)  # TTL is time since last use, not creation.


def lease(policy: OwnerCachePolicy, resource_id: str, job_id: str, *, counted: bool = True, discard: bool | None = None, launchable: bool = True) -> bool:
    """Create/pin before checking readiness or writing; returns whether another job holds it."""
    policy.initialize(create=True)
    target = policy.path / _validate_resource(resource_id)
    job_id = _validate_job(job_id)
    if target.is_symlink():
        raise SecurityError("managed cache resource cannot be a symlink")
    with resource_lock(target):
        if target.is_symlink() or (target / RECLAIM_MARKER_NAME).exists():
            raise RuntimeError("managed cache resource being reclaimed")
        if _entry(target) is None and any(target.iterdir()):
            raise SecurityError("managed cache cannot adopt an unregistered nonempty entry")
        _ensure_entry(target, counted=counted, discard=policy.discard_on_release if discard is None else discard, launchable=launchable)
        jobs = _read_lease(target)
        other = bool(jobs - {job_id})
        jobs.add(job_id)
        _write_lease(target, jobs)
    return other


def release(policy: OwnerCachePolicy, resource_id: str, job_id: str, *, discard: bool = False) -> None:
    """Never discard while any other job leases the environment; idempotent on retries."""
    if not policy.initialize(create=False):
        return
    target = policy.path / _validate_resource(resource_id)
    job_id = _validate_job(job_id)
    if target.is_symlink():
        raise SecurityError("managed cache resource cannot be a symlink")
    deleted = False
    with resource_lock(target, create=False) as exists:
        if not exists:
            return
        jobs = _read_lease(target)
        if job_id not in jobs:
            return
        jobs.discard(job_id)
        _write_lease(target, jobs)
        entry = _entry(target)
        if entry and (discard or entry["discard"]) and not jobs and not (target / WRITING_MARKER_NAME).exists() and not (target / RECLAIM_MARKER_NAME).exists():
            shutil.rmtree(target)
            deleted = True
    if deleted:
        release_resource_lock_file(target)


def release_job(policy: OwnerCachePolicy, job_id: str) -> None:
    if not policy.initialize(create=False):
        return
    for directory in tuple(policy.path.iterdir()):
        if _RESOURCE.fullmatch(directory.name) and directory.is_dir() and not directory.is_symlink() and _entry(directory):
            release(policy, directory.name, job_id)
    # Enforce idle limits promptly after cleanup; disk-pressure sweep stays
    # periodic and shared with the node general storage policy.
    reclaim(policy, min_free_percent=0)


def managed_bytes(policy: OwnerCachePolicy) -> int:
    """Conservative logical bytes (hardlinked files are counted per environment)."""
    if not policy.initialize(create=False):
        return 0
    return sum(_tree_size(path) for path in policy.path.iterdir()
               if _RESOURCE.fullmatch(path.name) and not path.is_symlink() and path.is_dir() and _entry(path))


def reclaim(policy: OwnerCachePolicy, *, min_free_percent: int = 10, now: float | None = None) -> dict[str, int]:
    """TTL/count/size limits are soft during active leases, with oldest idle entries first."""
    report = {"scanned": 0, "removed": 0, "freed_bytes": 0, "skipped_lease": 0}
    if not policy.initialize(create=False):
        return report
    current = time.time() if now is None else now
    entries = []
    for path in tuple(policy.path.iterdir()):
        if _RESOURCE.fullmatch(path.name) and not path.is_symlink() and path.is_dir():
            try:
                age = current - _resource_mtime(path)
                size = _tree_size(path)
            except OSError:
                continue
            entry = _entry(path)
            if entry is None:
                continue
            ready = entry["counted"]
            entries.append((age, size, path, ready))
    entries.sort(key=lambda item: item[0], reverse=True)
    total = sum(row[1] for row in entries)
    count = sum(row[3] for row in entries)
    for age, size, path, ready in entries:
        report["scanned"] += 1
        ttl_expired = age >= policy.ttl_hours * 3600
        over_count = bool(ready and policy.max_count and count > policy.max_count)
        over_capacity = bool(policy.max_bytes and total > policy.max_bytes)
        pressure = min_free_percent > 0 and _free_percent(policy.path) < min_free_percent
        if not (ttl_expired or over_count or over_capacity or pressure):
            continue
        claim = _claim_for_reclaim(path)
        if claim is None:
            report["skipped_lease"] += 1
            continue
        deleted = False
        try:
            with resource_lock(path, create=False) as exists:
                if exists and (path / RECLAIM_MARKER_NAME).exists() and WorkspaceReclaimer._may_delete_locked(path):
                    shutil.rmtree(path)
                    deleted = True
        finally:
            if not deleted:
                _release_reclaim_claim(claim, path)
        if deleted:
            release_resource_lock_file(path)
            count -= ready
            total -= size
            report["removed"] += 1
            report["freed_bytes"] += size
    return report
