"""Plugin sandbox"""
from __future__ import annotations

BLOCKED_BUILTINS = {
    "open",
    "exec",
    "eval",
    "compile",
    "__import__",
    "input",
    "breakpoint",
}


class PluginSandbox:
    def __init__(self, allowed_capabilities: tuple[str, ...] = ()):
        self._capabilities = set(allowed_capabilities)

    def has_capability(self, cap: str) -> bool:
        return cap in self._capabilities
