"""Deprecated legacy SSH terminal helper (removed in favor of local PTY).

All interactive node terminal sessions now run over native local PTY via
``node_agent.services.terminal.TerminalService`` with zero SSH/paramiko dependency.
"""
from __future__ import annotations


class Terminal:
    """Removed legacy Paramiko SSH client stub."""

    def __init__(self, *args, **kwargs) -> None:
        raise RuntimeError(
            "Legacy SSH Terminal has been removed; use node_agent.services.terminal.TerminalService (local PTY)."
        )
