"""Tenon Node CLI 包。

通过 `python -m node_agent cli <command>` 调用，提供节点进程的命令行管理能力：
查看状态/配置/日志、控制系统服务、编辑安全配置。
"""
from __future__ import annotations

from node_agent.cli.app import build_app

__all__ = ["build_app"]
