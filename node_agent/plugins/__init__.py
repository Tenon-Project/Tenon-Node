"""Node plugin system — manifest, loader, sandbox, and @plugin_action registry."""
from __future__ import annotations

from node_agent.plugins.registry import (
    PLUGIN_ACTION_REGISTRY,
    PluginActionRegistry,
    PluginActionSpec,
    PluginRegistry,
    plugin_action,
)

__all__ = [
    "PLUGIN_ACTION_REGISTRY",
    "PluginActionRegistry",
    "PluginActionSpec",
    "PluginRegistry",
    "plugin_action",
]
