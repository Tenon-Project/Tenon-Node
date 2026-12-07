"""Plugin registry"""
from __future__ import annotations

from node_agent.rpc.registry import (
    PLUGIN_ACTION_REGISTRY,
    PluginActionRegistry,
    PluginActionSpec,
    plugin_action,
)


class PluginRegistry:
    def __init__(self):
        self._plugins: dict = {}

    def register(self, manifest, module):
        self._plugins[manifest.plugin_id] = (manifest, module)

    def get(self, plugin_id: str):
        return self._plugins.get(plugin_id)


__all__ = [
    "PLUGIN_ACTION_REGISTRY",
    "PluginActionRegistry",
    "PluginActionSpec",
    "PluginRegistry",
    "plugin_action",
]
