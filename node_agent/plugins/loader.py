"""Plugin loader — discovers and loads node plugins from the plugins/ directory."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any

from node_agent.plugins.manifest import PluginManifest
from node_agent.plugins.registry import PluginRegistry
from node_agent.plugins.sandbox import PluginSandbox
from utils.logger import logger
from utils.plugin_manager import (
    NodePluginBase,
    NodePluginManager,
    NodePluginSandbox,
    enter_plugin_context,
    exit_plugin_context,
    node_plugin_manager,
)

__all__ = ["PluginLoader"]


class PluginLoader:
    """High-level plugin loader that bridges the old plugin_manager with the new plugin registry."""

    def __init__(self, registry: PluginRegistry | None = None):
        self._registry = registry or PluginRegistry()
        self._manager = node_plugin_manager

    @property
    def registry(self) -> PluginRegistry:
        return self._registry

    def discover(self, plugins_dir: str = "plugins") -> list[str]:
        return self._manager.discover_plugins()

    def load_all(self, ws=None, config=None) -> None:
        self._manager.load_all_plugins(ws, config)
        for plugin_id, plugin in self._manager.get_all_plugins().items():
            manifest_data = self._manager.get_manifest(plugin_id)
            manifest = PluginManifest(
                plugin_id=plugin_id,
                name=manifest_data.get("name", plugin_id) if manifest_data else plugin_id,
                version=manifest_data.get("version", "1.0.0") if manifest_data else "1.0.0",
                capabilities=tuple(plugin.declared_permissions),
                runtime_capabilities=tuple(manifest_data.get("runtime_capabilities", ())) if manifest_data else (),
            )
            self._registry.register(manifest, plugin)

    def load_single(self, dir_name: str, ws=None, config=None, confirm_sandbox_disable: bool = False) -> None:
        self._manager.load_plugin(dir_name, ws, config, confirm_sandbox_disable=confirm_sandbox_disable)
        plugin_id = dir_name
        plugin = self._manager.get_plugin(plugin_id)
        if plugin:
            manifest_data = self._manager.get_manifest(plugin_id)
            manifest = PluginManifest(
                plugin_id=plugin_id,
                name=manifest_data.get("name", plugin_id) if manifest_data else plugin_id,
                version=manifest_data.get("version", "1.0.0") if manifest_data else "1.0.0",
                capabilities=tuple(plugin.declared_permissions),
                runtime_capabilities=tuple(manifest_data.get("runtime_capabilities", ())) if manifest_data else (),
            )
            self._registry.register(manifest, plugin)

    def unload(self, plugin_id: str) -> None:
        self._manager.unload_plugin(plugin_id)

    async def handle_action(self, action: str, payload: dict) -> bool:
        return await self._manager.handle_action(action, payload)
