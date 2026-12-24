"""Load config.toml into typed NodeAgentConfig dataclasses."""
from __future__ import annotations

import os
import stat
from copy import deepcopy
from pathlib import Path
from typing import Any

from node_agent.config.schema import (
    CommandPolicyConfig,
    NodeAgentConfig,
    SafetyConfig,
    ServerConfig,
)

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]

_DEFAULT_SAFE_CONFIG: dict[str, Any] = {
    "execute_command": False,
    "connect_terminal": False,
    "terminal_default_user": "",
    "download_file": True,
    "process_list": False,
    "process_kill": False,
    "load_plugins": False,
    "file_manager": True,
    "file_manager_read": True,
    "file_manager_write": False,
    "file_manager_delete": False,
    "file_manager_chmod": False,
    "file_manager_upload": False,
    "remote_desktop": False,
    "docker_manager": False,
    "docker_image_manage": False,
    "docker_container_manage": False,
    "docker_network_manage": False,
    "docker_volume_manage": False,
    "docker_config_manage": False,
    "docker_compose_manage": False,
    "allow_docker_privileged": False,
    "allow_docker_host_mounts": False,
    "trusted_download_hosts": "",
    "allow_insecure_trusted_download_http": False,
    "allow_unrestricted_docker_registries": False,
    "docker_allowed_registries": "docker.io,registry-1.docker.io,index.docker.io",
    "file_manager_root": "data/file_manager",
    "allow_custom_file_manager_root": False,
    "allow_file_manager_host_path": False,
    "allow_unknown_ssh_host": False,
    "allow_custom_download_path": False,
    "allow_custom_exec_path": False,
    "strict_command_policy": True,
    "system_operation": False,
    "system_maintenance": False,
    "system_service_management": False,
    "system_firewall_management": False,
    "node_upgrade": False,
    "network_diagnose": False,
    "network_diagnostic_allow_hosts": "",
    "network_diagnostic_allow_cidrs": "",
    "gpu_health_collect": True,
    "storage_inventory": True,
    "storage_manage": False,
    "storage_destructive": False,
    "storage_config": False,
    "system_user_manage": False,
}

_DEFAULT_USER_MANAGEMENT_CONFIG: dict[str, Any] = {
    "gc_grace_hours": 72,
    "default_quota_mb": 0,
    "enforce_quota": "auto",
    "usage_scan_interval_minutes": 30,
    "reserved_uid_min": 1000,
    "allowed_shells": ["/usr/sbin/nologin", "/bin/bash", "/bin/sh", "/bin/zsh"],
    "allowed_extra_groups": [],
    "privileged_groups": [],
}

_DEFAULT_PLUGIN_RUNTIME_CONFIG: dict[str, Any] = {
    "trusted_signing_keys": [],
    "max_actions_per_plugin": 32,
    "max_channels_per_plugin": 3,
    "max_inflight_actions": 4,
    "max_messages_per_minute": 240,
    "max_messages_per_channel_per_minute": 120,
    "max_payload_bytes": 262144,
    "worker_restart_limit": 3,
    "worker_restart_window_seconds": 300,
    "worker_memory_limit_mb": 256,
    "worker_nofile_limit": 64,
    "worker_process_limit": 32,
    "worker_log_lines_per_minute": 120,
    "worker_log_line_bytes": 4096,
    "sandbox_user": "nobody",
    "worker_require_os_sandbox": True,
    "device_access_auto_create_user": False,
    "cache_profiles": {},
    "python_package_installer": "auto",
    "python_uv_sha256": "",
}


def _coerce_int(value: Any, default: int, minimum: int | None = None, maximum: int | None = None) -> int:
    try:
        result = int(value)
    except (TypeError, ValueError):
        result = default
    if minimum is not None:
        result = max(minimum, result)
    if maximum is not None:
        result = min(maximum, result)
    return result


def _ensure_safe_defaults(raw: dict[str, Any]) -> dict[str, Any]:
    safe = raw.setdefault("safe", {})
    missing = {k: v for k, v in _DEFAULT_SAFE_CONFIG.items() if k not in safe}
    if missing:
        safe.update(deepcopy(missing))
    runtime = raw.setdefault("plugin_runtime", {})
    runtime_missing = {
        key: value
        for key, value in _DEFAULT_PLUGIN_RUNTIME_CONFIG.items()
        if key not in runtime
    }
    if runtime_missing:
        runtime.update(deepcopy(runtime_missing))
    user_management = raw.setdefault("user_management", {})
    user_missing = {
        key: value
        for key, value in _DEFAULT_USER_MANAGEMENT_CONFIG.items()
        if key not in user_management
    }
    if user_missing:
        user_management.update(deepcopy(user_missing))
    return raw


def _harden_config_permissions(path: str) -> None:
    if os.name == "nt" or not os.path.exists(path):
        return
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode & 0o077:
            os.chmod(path, 0o600)
    except Exception:
        pass


def _build_server_config(raw: dict[str, Any]) -> ServerConfig:
    server = raw.get("server") or {}
    host = server.get("server_host", "127.0.0.1")
    port = _coerce_int(server.get("server_port"), 8080, minimum=1, maximum=65535)
    ssl = bool(server.get("enable_SSL", False))
    scheme = "wss" if ssl else "ws"
    url = f"{scheme}://{host}:{port}"
    return ServerConfig(
        url=url,
        heartbeat_interval=_coerce_int(server.get("heartbeat_interval"), 30, minimum=5),
        reconnect_delay=_coerce_int(server.get("reconnect_delay"), 5, minimum=1),
        max_reconnect_delay=_coerce_int(server.get("max_reconnect_delay"), 60, minimum=5),
    )


def _build_safety_config(raw: dict[str, Any]) -> SafetyConfig:
    safe = raw.get("safe") or {}
    return SafetyConfig(
        enable_safe_mode=True,
        allow_custom_exec_path=bool(safe.get("allow_custom_exec_path", False)),
        process_kill_enabled=bool(safe.get("process_kill", False)),
        docker_enabled=bool(safe.get("docker_manager", False)),
        file_write_enabled=bool(safe.get("file_manager_write", False)),
        terminal_enabled=bool(safe.get("connect_terminal", False)),
        remote_desktop_enabled=bool(safe.get("remote_desktop", False)),
    )


def _build_command_policy(raw: dict[str, Any]) -> CommandPolicyConfig:
    safe = raw.get("safe") or {}
    return CommandPolicyConfig(
        max_output_bytes=_coerce_int(safe.get("max_output_bytes"), 10 * 1024 * 1024, minimum=1024),
        timeout_seconds=_coerce_int(safe.get("timeout_seconds"), 300, minimum=1),
        allow_shell_expansion=bool(safe.get("allow_shell_expansion", False)),
    )


def load_config(config_path: str = "config.toml") -> NodeAgentConfig:
    if not os.path.exists(config_path):
        raise FileNotFoundError(f"Config file not found: {config_path}")
    _harden_config_permissions(config_path)
    with open(config_path, "rb") as f:
        raw = tomllib.load(f)
    _ensure_safe_defaults(raw)
    return NodeAgentConfig(
        server=_build_server_config(raw),
        safety=_build_safety_config(raw),
        command_policy=_build_command_policy(raw),
        upload_data_interval=_coerce_int(raw.get("upload_data_interval"), 60, minimum=5, maximum=3600),
        data_dir=str(raw.get("data_dir", "data")),
        log_level=str(raw.get("log_level", "INFO")).upper(),
    )


def load_raw_config(config_path: str = "config.toml") -> dict[str, Any]:
    if not os.path.exists(config_path):
        raise FileNotFoundError(f"Config file not found: {config_path}")
    with open(config_path, "rb") as f:
        raw = tomllib.load(f)
    _ensure_safe_defaults(raw)
    return raw
