"""Windows 平台适配器"""
from __future__ import annotations
from .base import PlatformAdapter


class WindowsAdapter(PlatformAdapter):
    def get_platform_name(self) -> str:
        return "windows"

    def kill_process_tree(self, pid: int) -> bool:
        try:
            import subprocess
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)],
                         capture_output=True, timeout=10)
            return True
        except Exception:
            return False
