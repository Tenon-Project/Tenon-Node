"""跨平台包缓存的受限只读扫描。"""
from __future__ import annotations

import os
import shutil
import sys
import hashlib
import json
from pathlib import Path


_MAX_FILES_PER_SOURCE = 100_000
_MAX_BYTES_PER_SOURCE = 100 * 1024 * 1024 * 1024


def _source_size(path: Path) -> tuple[int, bool]:
    """只累计固定目录下的常规文件，拒绝跟随链接并设置扫描上限。"""
    if not path.exists() or path.is_symlink():
        return 0, False
    total, files = 0, 0
    try:
        for root, directories, names in os.walk(path, followlinks=False):
            directories[:] = [name for name in directories if not (Path(root) / name).is_symlink()]
            for name in names:
                candidate = Path(root) / name
                if candidate.is_symlink():
                    continue
                try:
                    size = candidate.stat().st_size
                except OSError:
                    continue
                files += 1
                total += max(0, size)
                if files >= _MAX_FILES_PER_SOURCE or total >= _MAX_BYTES_PER_SOURCE:
                    return total, True
    except OSError:
        return total, True
    return total, False


def _home_directory() -> Path | None:
    """返回用户 home；净化环境缺少 HOME/USERPROFILE 时返回 None。"""
    try:
        return Path.home()
    except RuntimeError:
        return None


def _linux_sources() -> tuple[tuple[str, str, Path], ...]:
    home = _home_directory()
    if home is None:
        return ()
    sources: list[tuple[str, str, Path]] = []
    mapping = (
        ("apt-get", "download", Path("/var/cache/apt/archives"), ("apt-get", "apt")),
        ("apt-get", "metadata", Path("/var/lib/apt/lists"), ("apt-get", "apt")),
        ("dnf", "download", Path("/var/cache/dnf"), ("dnf", "dnf5")),
        ("yum", "download", Path("/var/cache/yum"), ("yum",)),
        ("zypper", "download", Path("/var/cache/zypp"), ("zypper",)),
        ("pacman", "download", Path("/var/cache/pacman/pkg"), ("pacman",)),
        ("apk", "download", Path("/var/cache/apk"), ("apk",)),
        ("flatpak", "download", Path("/var/tmp/flatpak-cache"), ("flatpak",)),
        ("snap", "download", Path("/var/lib/snapd/cache"), ("snap",)),
        ("brew", "download", home / ".cache" / "Homebrew", ("brew",)),
    )
    for manager, category, path, binaries in mapping:
        if any(shutil.which(binary) for binary in binaries):
            sources.append((manager, category, path))
    return tuple(sources)


def _platform_sources() -> tuple[tuple[str, str, Path], ...]:
    if sys.platform.startswith("linux"):
        return _linux_sources()
    home = _home_directory()
    if home is None:
        return ()
    if sys.platform == "darwin":
        return (("brew", "download", home / "Library" / "Caches" / "Homebrew"),) if shutil.which("brew") else ()
    if os.name == "nt":
        local = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
        return (
            ("winget", "download", local / "Temp" / "WinGet"),
            ("chocolatey", "download", Path(os.environ.get("ProgramData", "C:/ProgramData")) / "chocolatey" / "cache"),
            ("scoop", "download", home / "scoop" / "cache"),
        )
    return ()


def collect_package_cache_preview(*, package_manager: str | None = None) -> dict[str, object]:
    """Scan only fixed cache paths, optionally bound to the executing manager."""
    sources: list[dict[str, object]] = []
    for manager, category, path in _platform_sources():
        if package_manager is not None and manager != package_manager:
            continue
        size_bytes, truncated = _source_size(path)
        sources.append({
            "source_id": f"{manager}:{category}",
            "package_manager": manager,
            "category": category,
            "size_bytes": size_bytes,
            "truncated": truncated,
        })
    return {
        "platform": sys.platform,
        "sources": sources,
        "estimated_reclaimable_bytes": sum(int(source["size_bytes"]) for source in sources),
    }


def normalized_package_cache_snapshot(value: object) -> dict[str, object]:
    """Return the exact bounded snapshot shape used by the Panel hash contract."""
    if not isinstance(value, dict):
        raise ValueError("包缓存预览必须是对象")
    platform_name = value.get("platform")
    estimated = value.get("estimated_reclaimable_bytes")
    sources = value.get("sources")
    if (
        not isinstance(platform_name, str)
        or len(platform_name) > 32
        or isinstance(estimated, bool)
        or not isinstance(estimated, int)
        or estimated < 0
        or not isinstance(sources, list)
        or len(sources) > 32
    ):
        raise ValueError("包缓存预览字段非法")

    normalized_sources: list[dict[str, object]] = []
    source_ids: set[str] = set()
    for source in sources:
        if not isinstance(source, dict) or set(source) != {
            "source_id", "package_manager", "category", "size_bytes", "truncated",
        }:
            raise ValueError("包缓存来源字段非法")
        source_id = source.get("source_id")
        package_manager = source.get("package_manager")
        category = source.get("category")
        size_bytes = source.get("size_bytes")
        truncated = source.get("truncated")
        if (
            not isinstance(source_id, str)
            or not source_id
            or len(source_id) > 128
            or not isinstance(package_manager, str)
            or not package_manager
            or len(package_manager) > 32
            or category not in {"download", "metadata"}
            or isinstance(size_bytes, bool)
            or not isinstance(size_bytes, int)
            or size_bytes < 0
            or not isinstance(truncated, bool)
            or source_id in source_ids
        ):
            raise ValueError("包缓存来源值非法")
        source_ids.add(source_id)
        normalized_sources.append({
            "source_id": source_id,
            "package_manager": package_manager,
            "category": category,
            "size_bytes": size_bytes,
            "truncated": truncated,
        })
    if sum(int(source["size_bytes"]) for source in normalized_sources) != estimated:
        raise ValueError("包缓存预计释放量不一致")
    return {
        "platform": platform_name,
        "sources": normalized_sources,
        "estimated_reclaimable_bytes": estimated,
    }


def package_cache_snapshot_sha256(value: object) -> str:
    snapshot = normalized_package_cache_snapshot(value)
    encoded = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
