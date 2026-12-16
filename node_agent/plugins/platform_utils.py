"""插件运行时的跨平台小工具。"""
from __future__ import annotations

import os


def current_euid() -> int:
    """读取有效 UID；Windows 无 POSIX 权限模型，固定按非 root（-1）处理。"""
    if os.name == "nt":
        return -1
    return os.geteuid()
