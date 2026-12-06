"""平台适配器基类"""
from __future__ import annotations
from abc import ABC, abstractmethod


class PlatformAdapter(ABC):
    @abstractmethod
    def get_platform_name(self) -> str: ...

    @abstractmethod
    def kill_process_tree(self, pid: int) -> bool: ...

    @staticmethod
    def detect() -> 'PlatformAdapter':
        import sys
        if sys.platform == 'linux':
            from .linux import LinuxAdapter
            return LinuxAdapter()
        elif sys.platform == 'win32':
            from .windows import WindowsAdapter
            return WindowsAdapter()
        return PlatformAdapter()
