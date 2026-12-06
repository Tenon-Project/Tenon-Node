"""CLI 共享工具：配置定位、加载、敏感字段打码、节点信息采集。

这些函数纯本地、无副作用（除读取文件），供各子命令复用，
避免直接依赖 utils/config.py 的全局单例与 websocket_client.py 的 WS 实例。
"""
from __future__ import annotations

import os
import platform
import socket
import stat
import time
from dataclasses import dataclass
from datetime import datetime, timezone as datetime_timezone
from pathlib import Path
from typing import Any

import psutil

try:  # Python 3.11+ 内置 tomllib，低版本回退 tomli
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]

# 协议版本，与 node_agent/transport/websocket_client.py 握手保持一致
PROTOCOL_VERSION = 29

# 敏感字段：展示时默认打码
SENSITIVE_KEYS = {"client_token", "signing_token", "node_token", "password"}

# 服务名默认值（Linux/Windows 分流）
DEFAULT_SERVICE_NAME_LINUX = "node-client"
DEFAULT_SERVICE_NAME_WINDOWS = "TenonNode"


@dataclass(frozen=True)
class ConfigPaths:
    """CLI 运行相关的路径信息。"""

    config_path: str
    data_dir: str
    log_dir: str
    db_path: str


def project_root() -> Path:
    """返回节点进程的工作目录（即 config.toml 所在目录）。

    节点主进程由 systemd 以 WorkingDirectory 启动，
    本地调试时通常为仓库根目录，故统一用 cwd 作为根。
    """
    return Path.cwd()


def resolve_config_path(override: str | None = None) -> str:
    """解析 config.toml 路径。

    优先级：显式参数 > NODE_CONFIG 环境变量（systemd 单元里设置的）> ./config.toml
    """
    if override:
        return os.path.abspath(override)
    env_path = os.getenv("NODE_CONFIG")
    if env_path:
        return os.path.abspath(env_path)
    return str(project_root() / "config.toml")


def resolve_paths(config_path: str | None = None, raw_config: dict[str, Any] | None = None) -> ConfigPaths:
    """汇总运行相关路径。raw_config 可选用于读取自定义 data_dir/log 配置。"""
    cfg_path = resolve_config_path(config_path)
    data_dir = "data"
    log_dir = "logs"
    if raw_config is not None:
        data_dir = str(raw_config.get("data_dir", data_dir))
        env_log = os.getenv("TENON_NODE_LOG_DIR")
        if env_log:
            log_dir = env_log
        # 暂未从 config 读取 log_dir；沿用 logger.py 的环境变量逻辑
    db_path = os.path.join(data_dir, "database.db")
    return ConfigPaths(config_path=cfg_path, data_dir=data_dir, log_dir=log_dir, db_path=db_path)


def load_raw_config(config_path: str) -> dict[str, Any]:
    """读取并解析 config.toml；不存在则抛 FileNotFoundError。"""
    if not os.path.exists(config_path):
        raise FileNotFoundError(f"配置文件不存在: {config_path}")
    with open(config_path, "rb") as f:
        return tomllib.load(f)


def harden_config_permissions(config_path: str) -> bool:
    """收紧 config.toml 权限为 0600（仅 Unix）。返回是否发生了变更。"""
    if os.name == "nt" or not os.path.exists(config_path):
        return False
    try:
        mode = stat.S_IMODE(os.stat(config_path).st_mode)
        if mode & 0o077:
            os.chmod(config_path, 0o600)
            return True
    except OSError:
        pass
    return False


def mask_value(key: str, value: Any) -> Any:
    """敏感字段的展示打码：非空值显示为 ****** 前缀保留长度提示。"""
    if key.lower() not in SENSITIVE_KEYS:
        return value
    if isinstance(value, str) and value:
        return f"******({len(value)} chars)"
    return value


def mask_sensitive(raw: dict[str, Any]) -> dict[str, Any]:
    """递归打码敏感字段，用于 config show 默认输出。"""
    masked: dict[str, Any] = {}
    for k, v in raw.items():
        if isinstance(v, dict):
            masked[k] = mask_sensitive(v)
        else:
            masked[k] = mask_value(k, v)
    return masked


def get_nested(raw: dict[str, Any], dotted_key: str) -> Any:
    """按 `section.key` 形式取配置值。键不存在抛 KeyError。"""
    parts = dotted_key.split(".")
    cursor: Any = raw
    for part in parts:
        if not isinstance(cursor, dict) or part not in cursor:
            raise KeyError(dotted_key)
        cursor = cursor[part]
    return cursor


def toml_scalar_repr(value: Any) -> str:
    """把 Python 值渲染为 TOML 标量字面量（与 utils/config.py 的 __toml_value 对齐）。"""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def collect_node_info() -> dict[str, Any]:
    """采集本机系统信息（不发送），复用 utils/node.py:update_node_info 的字段结构。"""
    vm = psutil.virtual_memory()
    partitions = []
    for item in psutil.disk_partitions():
        total = used = 0
        try:
            usage = psutil.disk_usage(item.mountpoint)
            total, used = usage.total, usage.used
        except (PermissionError, OSError):
            pass
        partitions.append({
            "device": item.device,
            "mount_point": item.mountpoint,
            "fs_type": item.fstype,
            "total": total,
            "used": used,
        })
    boot_ts = psutil.boot_time()
    return {
        "system": platform.system(),
        "system_release": platform.release(),
        "system_build_version": platform.version(),
        "hostname": platform.node(),
        "cpu": {
            "architecture": platform.machine(),
            "logical_cores": psutil.cpu_count(logical=True),
            "physical_cores": psutil.cpu_count(logical=False),
        },
        "memory_total": vm.total,
        "memory_available": vm.available,
        "disks": partitions,
        "boot_time": datetime.fromtimestamp(boot_ts, tz=datetime_timezone.utc).isoformat(),
        "uptime_seconds": int(time.time() - boot_ts),
    }


def build_capabilities(safe: dict[str, Any]) -> list[str]:
    """根据 safe flags 构造能力清单，逻辑与 websocket_client._send_handshake 一致。"""
    def flag(key: str, default: bool = False) -> bool:
        return bool(safe.get(key, default))

    caps: list[str] = ["node:heartbeat"]
    if flag("execute_command"):
        caps.extend([
            "execute:run_shell",
            "execute:run_shell_abort",
            "execute:stdout_chunk",
            "node:exec_shell_single",
        ])
    if flag("artifact_upload"):
        caps.append("node:artifact_upload")
    if flag("download_file", True):
        caps.extend(["file:deploy_bundle", "download_file:add_tasks"])
    if flag("connect_terminal", True):
        caps.append("terminal:create_session")
    if flag("process_list", True):
        caps.append("process_list:start")
    if flag("process_kill"):
        caps.append("process_list:kill")
    if flag("file_manager", True):
        caps.append("file_manager:list")
    if flag("remote_desktop"):
        caps.append("remote_desktop:prepare")
    if flag("docker_manager"):
        caps.append("docker:container:start")
    if flag("drift_probe"):
        caps.append("drift:collect_probe")
    if flag("per_proc_gpu"):
        caps.extend([
            "node:per_proc_gpu_enable",
            "node:per_proc_gpu_disable",
            "node:per_proc_gpu_configure",
        ])
    return caps


def build_safe_flags_snapshot(safe: dict[str, Any]) -> dict[str, bool]:
    """构造 safe_flags 摘要，与握手 payload 字段一致。"""
    def flag(key: str, default: bool) -> bool:
        return bool(safe.get(key, default))

    return {
        "execute_command": flag("execute_command", False),
        "download_file": flag("download_file", True),
        "connect_terminal": flag("connect_terminal", True),
        "process_list": flag("process_list", True),
        "process_kill": flag("process_kill", False),
        "load_plugins": flag("load_plugins", False),
        "file_manager": flag("file_manager", True),
        "remote_desktop": flag("remote_desktop", False),
        "docker_manager": flag("docker_manager", False),
        "drift_probe": flag("drift_probe", False),
        "artifact_upload": flag("artifact_upload", False),
        "per_proc_gpu": flag("per_proc_gpu", False),
    }


def humanize_bytes(num: int) -> str:
    """字节数转人类可读。"""
    value = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if value < 1024.0 or unit == "PB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} {unit}"
        value /= 1024.0
    return f"{value:.1f} PB"  # 理论不可达


def detect_init_system() -> str:
    """探测 init 系统：systemd / openrc / launchd / windows / none。

    与 scripts/install.sh 的 detect_init_system 语义一致，并补充 macOS/Windows。
    """
    if os.name == "nt":
        return "windows"
    if _which("systemctl"):
        return "systemd"
    if _which("rc-update"):
        return "openrc"
    if _which("launchctl"):
        return "launchd"
    return "none"


def default_service_name() -> str:
    """按平台返回默认服务名。"""
    return DEFAULT_SERVICE_NAME_WINDOWS if os.name == "nt" else DEFAULT_SERVICE_NAME_LINUX


def _which(cmd: str) -> bool:
    """判断可执行文件是否在 PATH 中（避免 shutil.which 在某些容器环境的差异）。"""
    from shutil import which

    return which(cmd) is not None


def local_ips() -> list[str]:
    """本机 IPv4 列表（用于 status 展示）。"""
    ips: list[str] = []
    try:
        hostname = socket.gethostname()
        infos = socket.getaddrinfo(hostname, None, socket.AF_INET)
        for info in infos:
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return ips
