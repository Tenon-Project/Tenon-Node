"""节点故障诊断包采集器：只采集固定系统摘要，绝不读取用户业务文件。"""
from __future__ import annotations

import json
import os
import platform
import re
import socket
import stat
import tarfile
import time
from dataclasses import dataclass
from pathlib import Path

from utils.security import data_root
from node_agent import __version__


_TEMPLATES = frozenset({"offline", "disk", "network", "time", "docker", "gpu", "update", "service", "agent"})
_SECRET = re.compile(r"(?i)(authorization|token|password|passwd|secret|api[_-]?key)\s*[=:]\s*[^\s,;]+")
MAX_DIAGNOSTIC_BYTES = 10 * 1024 * 1024


@dataclass(frozen=True)
class DiagnosticCollectionRequest:
    request_id: str
    template: str


def _redact(value: object) -> object:
    if isinstance(value, str):
        return _SECRET.sub(lambda match: f"{match.group(1)}=***", value)[:8192]
    if isinstance(value, dict):
        return {str(key)[:128]: _redact(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(item) for item in value[:200]]
    return value


def _read_fixed_text(path: str, maximum: int = 8192) -> str:
    """读取固定诊断文件；拒绝链接和非常规文件，避免采集器成为任意文件读取通道。"""
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            return ""
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode):
                return ""
            return os.read(descriptor, maximum + 1).decode("utf-8", errors="replace")[:maximum]
        finally:
            os.close(descriptor)
    except OSError:
        return ""


def _template_snapshot(template: str, result: dict[str, object]) -> None:
    """模板只决定固定、低风险采集项，绝不接收用户提供的路径或命令。"""
    if template == "offline":
        result["uptime"] = {"boot_time": int(psutil.boot_time()) if psutil is not None else None}
    elif template == "disk":
        disk_rows: list[dict[str, object]] = []
        for part in (psutil.disk_partitions(all=False)[:32] if psutil is not None else []):
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except OSError:
                continue
            disk_rows.append({
                "mountpoint": part.mountpoint,
                "total": usage.total,
                "free": usage.free,
            })
        result["disk_usage"] = disk_rows
    elif template == "network":
        result["resolver_config"] = _read_fixed_text("/etc/resolv.conf", 4096)
        result["fqdn"] = socket.getfqdn()[:255]
    elif template == "time":
        result["time_sync"] = {
            "epoch": int(time.time()),
            "utc_offset_seconds": -time.timezone,
            "timezone": list(time.tzname)[:2],
            "clock_source": _read_fixed_text("/sys/devices/system/clocksource/clocksource0/current_clocksource", 128).strip(),
        }
    elif template == "docker":
        result["docker"] = {
            "socket_present": os.path.exists("/var/run/docker.sock"),
            "socket_is_link": os.path.islink("/var/run/docker.sock"),
        }
    elif template == "gpu":
        result["gpu"] = {
            "nvidia_driver": _read_fixed_text("/proc/driver/nvidia/version", 4096),
            # RKNPU 驱动版本由 sysfs 暴露；非瑞芯微平台为未安装状态。
            "rknpu_driver": _read_fixed_text("/sys/module/rknpu/version", 128).strip(),
        }
    elif template == "update":
        result["package_managers"] = [name for name in ("apt-get", "dnf", "yum", "zypper", "pacman", "brew", "winget", "choco") if _executable_present(name)]
    elif template == "service":
        result["service_manager"] = "systemd" if os.path.exists("/run/systemd/system") else "unknown"
    elif template == "agent":
        result["agent"] = {"version": __version__, "data_root": str(data_root())[:512]}


def _executable_present(name: str) -> bool:
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return True
    return False


def _snapshot(template: str) -> dict[str, object]:
    result: dict[str, object] = {
        "template": template,
        "collected_at": int(time.time()),
        "platform": {"system": platform.system(), "release": platform.release(), "version": platform.version(), "machine": platform.machine()},
        "hostname": socket.gethostname()[:255],
        "pid": os.getpid(),
    }
    global psutil
    try:
        import psutil
        result["cpu"] = {"count": psutil.cpu_count(), "loadavg": list(os.getloadavg()) if hasattr(os, "getloadavg") else []}
        result["memory"] = {"total": psutil.virtual_memory().total, "available": psutil.virtual_memory().available}
        result["disks"] = [{"mountpoint": part.mountpoint, "fstype": part.fstype} for part in psutil.disk_partitions(all=False)[:64]]
        result["interfaces"] = sorted(str(name)[:128] for name in psutil.net_if_addrs())[:64]
    except Exception as exc:
        psutil = None
        result["collection_warnings"] = [f"psutil:{type(exc).__name__}"]
    _template_snapshot(template, result)
    return _redact(result)


def collect(request: DiagnosticCollectionRequest) -> tuple[str, int]:
    if request.template not in _TEMPLATES:
        raise ValueError("不支持的诊断模板")
    root = data_root() / "diagnostics"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    report_path = root / f"{request.request_id}.json"
    archive_path = root / f"{request.request_id}.tar.gz"
    report_path.write_text(json.dumps(_snapshot(request.template), ensure_ascii=True, separators=(",", ":")), encoding="utf-8")
    with tarfile.open(archive_path, "w:gz") as archive:
        archive.add(report_path, arcname="diagnostic.json", recursive=False)
    report_path.unlink(missing_ok=True)
    size = archive_path.stat().st_size
    if size > MAX_DIAGNOSTIC_BYTES:
        archive_path.unlink(missing_ok=True)
        raise ValueError("诊断包超过大小限制")
    return str(archive_path), size
