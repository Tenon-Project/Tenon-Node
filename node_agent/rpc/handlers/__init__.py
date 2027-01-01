"""13 个高内聚 gRPC 领域处理器模块。"""
from __future__ import annotations

from node_agent.rpc.handlers import (
    command,
    diagnostics,
    docker,
    files,
    lifecycle,
    plugins,
    process,
    remote_desktop,
    service_endpoints,
    service_proxy,
    stdio,
    storage,
    system_management,
    system_operations,
    terminal,
)

__all__ = [
    "command",
    "diagnostics",
    "docker",
    "files",
    "lifecycle",
    "plugins",
    "process",
    "remote_desktop",
    "service_endpoints",
    "service_proxy",
    "stdio",
    "storage",
    "system_management",
    "system_operations",
    "terminal",
]
