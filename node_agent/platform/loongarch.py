"""LoongArch 平台适配器"""
from __future__ import annotations
from .linux import LinuxAdapter


class LoongArchAdapter(LinuxAdapter):
    def get_platform_name(self) -> str:
        return "loongarch64"
