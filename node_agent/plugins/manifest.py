"""Plugin manifest schema"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PluginManifest:
    plugin_id: str
    name: str
    version: str
    capabilities: tuple[str, ...] = ()
    api_routes: tuple[str, ...] = ()
    runtime_capabilities: tuple[str, ...] = ()
