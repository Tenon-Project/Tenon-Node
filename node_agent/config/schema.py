"""Node agent typed config schema"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ServerConfig:
    url: str = "ws://localhost:8000"
    heartbeat_interval: int = 30
    reconnect_delay: int = 5
    max_reconnect_delay: int = 60


@dataclass(frozen=True)
class SafetyConfig:
    enable_safe_mode: bool = True
    allow_custom_exec_path: bool = False
    process_kill_enabled: bool = True
    docker_enabled: bool = False
    file_write_enabled: bool = True
    terminal_enabled: bool = True
    remote_desktop_enabled: bool = False


@dataclass(frozen=True)
class CommandPolicyConfig:
    max_output_bytes: int = 10 * 1024 * 1024  # 10MB
    timeout_seconds: int = 300
    allow_shell_expansion: bool = False


@dataclass(frozen=True)
class NodeAgentConfig:
    server: ServerConfig = field(default_factory=ServerConfig)
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    command_policy: CommandPolicyConfig = field(default_factory=CommandPolicyConfig)
    upload_data_interval: int = 60
    data_dir: str = "data"
    log_level: str = "INFO"
