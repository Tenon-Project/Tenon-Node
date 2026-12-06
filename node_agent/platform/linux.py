"""Linux 平台适配器"""
from __future__ import annotations
import os
import signal
from .base import PlatformAdapter


class LinuxAdapter(PlatformAdapter):
    def get_platform_name(self) -> str:
        return "linux"

    def kill_process_tree(self, pid: int) -> bool:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
            return True
        except (ProcessLookupError, PermissionError):
            try:
                os.kill(pid, signal.SIGKILL)
                return True
            except (ProcessLookupError, PermissionError):
                return False
