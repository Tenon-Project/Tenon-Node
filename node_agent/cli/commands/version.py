"""`version` 命令：打印节点客户端版本信息。"""
from __future__ import annotations

import platform
import sys

import typer

from node_agent import __version__
from node_agent.cli.shared import PROTOCOL_VERSION


def version() -> None:
    """显示节点客户端版本号、协议版本与运行环境。"""
    typer.echo(f"节点客户端版本: {__version__}")
    typer.echo(f"协议版本: {PROTOCOL_VERSION}")
    typer.echo(f"Python: {sys.version.splitlines()[0]}")
    typer.echo(f"平台: {platform.platform()}")
    typer.echo(f"架构: {platform.machine()}")
