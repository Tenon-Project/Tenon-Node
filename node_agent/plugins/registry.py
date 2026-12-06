"""Plugin registry"""
from __future__ import annotations


class PluginRegistry:
    def __init__(self):
        self._plugins: dict = {}

    def register(self, manifest, module):
        self._plugins[manifest.plugin_id] = (manifest, module)

    def get(self, plugin_id: str):
        return self._plugins.get(plugin_id)
