"""只读 OS 包清单采集器，所有包管理器命令均来自固定适配器。"""
from __future__ import annotations

import json
import subprocess
from typing import Iterable

from node_agent.services.system_maintenance import detect_system_profile
from node_agent.services.system_maintenance.service import PackageManagerAdapter


MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_PACKAGES = 10_000


def _text(argv: tuple[str, ...]) -> str:
    completed = subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=30,
        check=False,
    )
    if completed.returncode != 0:
        raise ValueError(f"软件包清单命令失败，退出码 {completed.returncode}")
    return completed.stdout[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")


def _entry(name: object, version: object, source: str) -> dict[str, str] | None:
    normalized_name = str(name).strip()
    normalized_version = str(version).strip()
    if not normalized_name or not normalized_version or len(normalized_name) > 256 or len(normalized_version) > 256:
        return None
    return {"name": normalized_name, "version": normalized_version, "source": source}


def _line_entries(lines: Iterable[str], manager: str) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    for line in lines:
        if len(entries) >= MAX_PACKAGES:
            break
        fields = line.strip().split()
        if len(fields) < 2 or fields[0].lower() in {"installed", "name", "last", "available"}:
            continue
        item = _entry(fields[0], fields[1], manager)
        if item:
            entries.append(item)
    return entries


def _winget_entries(raw: str) -> list[dict[str, str]]:
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return []
    packages = parsed.get("Sources", []) if isinstance(parsed, dict) else []
    entries: list[dict[str, str]] = []
    for source in packages:
        if not isinstance(source, dict):
            continue
        for package in source.get("Packages", []):
            if not isinstance(package, dict) or len(entries) >= MAX_PACKAGES:
                continue
            item = _entry(package.get("PackageIdentifier") or package.get("PackageName"), package.get("InstalledVersion"), "winget")
            if item:
                entries.append(item)
    return entries


def collect_package_inventory() -> dict[str, object]:
    profile = detect_system_profile()
    manager = profile.package_manager
    if not manager:
        raise ValueError("当前节点未发现受支持的软件包管理器")
    argv = PackageManagerAdapter(manager).argv_for("list_installed_packages")
    raw = _text(argv)
    packages = _winget_entries(raw) if manager == "winget" else _line_entries(raw.splitlines(), manager)
    packages.sort(key=lambda item: (item["name"], item["version"], item["source"]))
    try:
        from node_agent import __version__ as agent_version
    except Exception:
        agent_version = ""
    return {
        "platform": profile.os_family,
        "package_manager": manager,
        "agent_version": str(agent_version or ""),
        "reboot_required": bool(profile.reboot_required),
        "truncated": len(raw.encode("utf-8", errors="replace")) >= MAX_OUTPUT_BYTES or len(packages) >= MAX_PACKAGES,
        "packages": packages,
    }
