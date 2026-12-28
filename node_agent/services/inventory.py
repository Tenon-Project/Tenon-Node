"""节点硬件与系统清单采集，输出有界的结构化只读快照。"""
from __future__ import annotations

import json
import os
import platform
import socket
import subprocess
from collections.abc import Mapping
from pathlib import Path

from node_agent.services.accelerator_inventory import VENDOR_METADATA_FIELDS, collect_accelerators

_MAX_ITEMS = 128
_MAX_COMMAND_OUTPUT = 64 * 1024
# 硬件清单通道允许携带的厂商元数据；与 host 侧白名单保持一致。
_INVENTORY_GPU_OPTIONAL_FIELDS: tuple[str, ...] = VENDOR_METADATA_FIELDS


def _command_text(argv: tuple[str, ...]) -> str:
    try:
        completed = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if completed.returncode != 0:
        return ""
    return completed.stdout[:_MAX_COMMAND_OUTPUT].decode("utf-8", errors="replace")


def _gpu_inventory() -> tuple[list[dict[str, object]], bool]:
    """按已注册厂商采集器收集加速器清单；未安装驱动时返回空清单。

    各厂商采集器只使用固定 argv，单个厂商失败不影响其余厂商。

    硬件清单通道（``node:inventory_collect``）沿用宿主既有契约：只上报
    ``name`` / ``memory_mib`` / ``driver_version`` 与可选的厂商元数据字段。
    采集器的稳定标识、索引、MIG 切片等结构由 ``node:upload_mig_inventory``
    通道承载，这里必须裁掉，否则宿主白名单会判定整份清单非法并丢弃。
    """
    gpus = [
        {
            "name": str(item["name"]),
            "memory_mib": int(item["memory_total_mib"]),
            "driver_version": str(item["driver_version"]),
            **{
                field: str(item[field])
                for field in _INVENTORY_GPU_OPTIONAL_FIELDS
                if item.get(field)
            },
        }
        for item in collect_accelerators(lambda argv: _command_text(tuple(argv)))
    ]
    mig_output = _command_text(("nvidia-smi", "-L"))
    return gpus, any(line.lstrip().startswith("MIG ") for line in mig_output.splitlines())


def _container_runtime() -> dict[str, str]:
    version = _command_text(("docker", "version", "--format", "{{.Server.Version}}"))
    return {"name": "docker", "version": version.strip()[:128]} if version.strip() else {}


def _system_security(config: Mapping[str, object] | None) -> dict[str, object]:
    root = config if isinstance(config, Mapping) else {}
    safe = root.get("safe") if isinstance(root.get("safe"), Mapping) else {}
    server = root.get("server") if isinstance(root.get("server"), Mapping) else {}
    safe_names = (
        "artifact_upload", "diagnostic_collect", "gpu_health_collect", "inventory_collect",
        "package_inventory_collect", "network_diagnose", "system_maintenance", "node_upgrade",
    )
    return {
        "panel_tls": bool(server.get("enable_SSL", False)),
        "require_mtls": bool(server.get("require_mtls", False)),
        "signed_actions": True,
        "safe_flags": {name: bool(safe.get(name, False)) for name in safe_names},
    }


def _time_sync_state() -> str:
    # 与网络诊断复用同一组固定平台命令，不接受用户传入的子命令。
    from node_agent.services.network_diagnostics import _time_synchronization_state
    return _time_synchronization_state(timeout_seconds=2)


def _cpu_model_text(value: object) -> str:
    """清理硬件型号，拒绝误将架构标记作为型号。"""
    if not isinstance(value, str):
        return ""
    model = " ".join(value.split())[:256]
    known_arches = {"x86_64", "x86-64", "amd64", "x64", "i386", "i686", "aarch64",
                    "arm64", "arm", "armv7l", "loongarch64", "riscv64", "ppc64le", "s390x"}
    if model.casefold() in known_arches | {platform.machine().casefold()}:
        return ""
    return model if all(ord(char) >= 32 and ord(char) != 127 for char in model) else ""


def _linux_cpu_model() -> str:
    """从 Linux 的固定硬件信息源读取品牌/型号，绝不回退为 CPU 架构。"""
    try:
        with Path("/proc/cpuinfo").open("rb") as stream:
            raw = stream.read(_MAX_COMMAND_OUTPUT).decode("utf-8", errors="replace")
    except OSError:
        raw = ""
    for line in raw.splitlines():
        field, sep, value = line.partition(":")
        if sep and field.strip().casefold() in {"model name", "cpu model"}:
            model = _cpu_model_text(value)
            if model:
                return model
    # 某些 ARM/Linux 内核不提供 model name，lscpu 能识别 CPU part。
    try:
        payload = json.loads(_command_text(("env", "LC_ALL=C", "lscpu", "--json")))
        rows = payload.get("lscpu", []) if isinstance(payload, dict) else []
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and str(row.get("field", "")).strip().rstrip(":").casefold() == "model name":
                model = _cpu_model_text(row.get("data"))
                if model:
                    return model
    except (ValueError, TypeError):
        pass
    return ""


def _cpu_model() -> str:
    """获取已安装处理器的真实型号；无法获取时返回空字符串。"""
    system = platform.system()
    if system == "Linux":
        return _linux_cpu_model()
    if system == "Darwin":
        return _cpu_model_text(_command_text(("sysctl", "-n", "machdep.cpu.brand_string")))
    if system == "Windows":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
                value, _ = winreg.QueryValueEx(key, "ProcessorNameString")
            return _cpu_model_text(value)
        except (ImportError, OSError):
            return ""
    return ""


def _psutil_inventory(snapshot: dict[str, object]) -> None:
    try:
        import psutil
    except Exception:
        snapshot["collection_partial"] = True
        return
    memory = psutil.virtual_memory()
    snapshot["memory_total_bytes"] = int(memory.total)
    snapshot["cpu"] = {
        "model": _cpu_model(),
        "physical_count": int(psutil.cpu_count(logical=False) or 0),
        "logical_count": int(psutil.cpu_count(logical=True) or 0),
    }
    disks: list[dict[str, object]] = []
    for partition in psutil.disk_partitions(all=False)[:_MAX_ITEMS]:
        try:
            usage = psutil.disk_usage(partition.mountpoint)
        except (OSError, ValueError):
            continue
        disks.append({
            "device": partition.device[:256], "mountpoint": partition.mountpoint[:256],
            "fstype": partition.fstype[:64], "total_bytes": int(usage.total),
        })
    snapshot["disks"] = disks
    addresses = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    interfaces: list[dict[str, object]] = []
    link_family = getattr(psutil, "AF_LINK", None)
    for name in sorted(addresses)[:_MAX_ITEMS]:
        mac = ""
        for address in addresses[name]:
            if address.family == link_family or str(address.family).endswith("AF_PACKET"):
                mac = str(address.address)[:64]
                break
        state = stats.get(name)
        interfaces.append({
            "name": name[:128], "mac": mac,
            "speed_mbps": max(0, int(state.speed)) if state and state.speed else 0,
            "is_up": bool(state.isup) if state else False,
        })
    snapshot["network_interfaces"] = interfaces


def collect_inventory(config: Mapping[str, object] | None = None) -> dict[str, object]:
    """不读取业务数据，所有昂贵项均有固定 argv、超时和输出上限。"""
    from node_agent import __version__

    gpus, mig_enabled = _gpu_inventory()
    snapshot: dict[str, object] = {
        "hostname": socket.gethostname()[:255],
        "system": platform.system()[:64],
        "release": platform.release()[:128],
        "kernel": platform.version()[:256],
        "architecture": platform.machine()[:64],
        "cpu_count": os.cpu_count() or 0,
        "agent_version": str(__version__)[:64],
        "gpus": gpus,
        "mig_enabled": mig_enabled,
        "container_runtime": _container_runtime(),
        "security_capabilities": _system_security(config),
        "time_synchronization_state": _time_sync_state(),
    }
    _psutil_inventory(snapshot)
    return snapshot
