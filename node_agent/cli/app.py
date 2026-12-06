"""主 Typer app：聚合所有子命令组。"""
from __future__ import annotations

import typer

from node_agent.cli.commands import config as config_cmd
from node_agent.cli.commands import doctor as doctor_cmd
from node_agent.cli.commands import logs as logs_cmd
from node_agent.cli.commands import service as service_cmd
from node_agent.cli.commands import status as status_cmd
from node_agent.cli.commands import version as version_cmd


def build_app() -> typer.Typer:
    """构造 CLI app，挂载全部子命令。"""
    app = typer.Typer(
        help="Tenon Node 命令行管理工具",
        no_args_is_help=True,
        add_completion=False,
        pretty_exceptions_enable=False,
    )

    # 顶层单命令：version / status / info / doctor
    app.command(name="version")(version_cmd.version)
    app.command(name="status")(status_cmd.status)
    app.command(name="info")(status_cmd.info)
    app.command(name="doctor")(doctor_cmd.doctor)

    # 子命令组：config / service / logs
    app.add_typer(config_cmd.app, name="config", help="查看与编辑 config.toml")
    app.add_typer(service_cmd.app, name="service", help="控制系统服务（systemd/OpenRC/Windows）")
    app.add_typer(logs_cmd.app, name="logs", help="查看节点日志")

    return app
