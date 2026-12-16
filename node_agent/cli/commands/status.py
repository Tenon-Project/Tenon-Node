"""`status` 与 `info` 命令：展示节点连接/配置状态与系统硬件信息。"""
from __future__ import annotations

import os
from typing import Any

import typer

from node_agent import __version__
from node_agent.cli.commands import service as service_cmd  # 复用服务状态探测
from node_agent.cli.shared import (
    PROTOCOL_VERSION,
    build_capabilities,
    build_safe_flags_snapshot,
    collect_node_info,
    humanize_bytes,
    local_ips,
    load_raw_config,
    resolve_config_path,
    resolve_paths,
)


def _safe_get(raw: dict[str, Any], key: str, default: Any = "") -> Any:
    server = raw.get("server") or {}
    return server.get(key, default)


def status(
    config: str = typer.Option(None, "--config", "-c", help="指定 config.toml 路径"),
) -> None:
    """显示节点状态：身份、服务器、连接状态、能力与安全开关、运行路径。"""
    config_path = resolve_config_path(config)
    typer.echo(f"配置文件: {config_path}")

    if not os.path.exists(config_path):
        typer.secho("  [!] config.toml 不存在，节点未初始化", fg=typer.colors.YELLOW)
        typer.echo("提示：运行 `python -m node_agent cli config init` 生成默认配置。")
        raise typer.Exit(code=1)

    raw = load_raw_config(config_path)
    paths = resolve_paths(config_path, raw)
    safe = raw.get("safe") or {}

    server = raw.get("server") or {}
    scheme = "https" if server.get("enable_SSL") else "http"
    ws_scheme = "wss" if server.get("enable_SSL") else "ws"
    host = server.get("server_host", "")
    port = server.get("server_port", "")
    server_url = f"{scheme}://{host}:{port}" if host else "(未配置)"

    node_name = server.get("client_name") or "(未配置)"
    node_uuid = server.get("node_uuid") or node_name

    typer.echo("")
    typer.secho("== 节点身份 ==", bold=True)
    typer.echo(f"  节点名称: {node_name}")
    typer.echo(f"  节点 UUID: {node_uuid}")
    typer.echo(f"  客户端版本: {__version__}")
    typer.echo(f"  协议版本: {PROTOCOL_VERSION}")

    typer.echo("")
    typer.secho("== 服务器 ==", bold=True)
    typer.echo(f"  地址: {server_url}")
    typer.echo(f"  WebSocket: {ws_scheme}://{host}:{port}/ws/node/node_client" if host else "  WebSocket: (未配置)")
    typer.echo(f"  自动重连: {bool(server.get('re_connect', True))}")

    typer.echo("")
    typer.secho("== 服务状态 ==", bold=True)
    service_cmd.print_service_status()

    typer.echo("")
    typer.secho("== 能力清单 ==", bold=True)
    caps = build_capabilities(safe)
    for cap in caps:
        typer.echo(f"  - {cap}")

    typer.echo("")
    typer.secho("== 安全开关 ==", bold=True)
    for key, value in build_safe_flags_snapshot(safe).items():
        color = typer.colors.GREEN if value else typer.colors.RED
        mark = typer.style("*", fg=color)
        typer.echo(f"  {mark} {key}: {value}")

    typer.echo("")
    typer.secho("== 运行路径 ==", bold=True)
    typer.echo(f"  数据目录: {paths.data_dir}")
    typer.echo(f"  数据库: {paths.db_path}")
    typer.echo(f"  日志目录: {paths.log_dir}")

    typer.echo("")
    typer.secho("== 网络 ==", bold=True)
    ips = local_ips()
    typer.echo(f"  本机 IP: {', '.join(ips) if ips else '(未获取)'}")


def info(
    config: str = typer.Option(None, "--config", "-c", help="指定 config.toml 路径"),
) -> None:
    """显示本机系统硬件信息（OS/CPU/内存/磁盘）。"""
    info_data = collect_node_info()

    typer.secho("== 操作系统 ==", bold=True)
    typer.echo(f"  系统: {info_data['system']} {info_data['system_release']}")
    typer.echo(f"  主机名: {info_data['hostname']}")
    typer.echo(f"  启动时间: {info_data['boot_time']}")
    typer.echo(f"  运行时长: {info_data['uptime_seconds']} 秒")

    typer.echo("")
    typer.secho("== CPU ==", bold=True)
    cpu = info_data["cpu"]
    typer.echo(f"  架构: {cpu['architecture']}")
    typer.echo(f"  逻辑核数: {cpu['logical_cores']}")
    typer.echo(f"  物理核数: {cpu['physical_cores']}")

    typer.echo("")
    typer.secho("== 内存 ==", bold=True)
    typer.echo(f"  总计: {humanize_bytes(info_data['memory_total'])}")
    typer.echo(f"  可用: {humanize_bytes(info_data['memory_available'])}")

    typer.echo("")
    typer.secho("== 磁盘 ==", bold=True)
    for disk in info_data["disks"]:
        usage_pct = (disk["used"] / disk["total"] * 100) if disk["total"] else 0
        typer.echo(
            f"  {disk['device']} -> {disk['mount_point']} "
            f"({disk['fs_type']}) {humanize_bytes(disk['used'])}/{humanize_bytes(disk['total'])} "
            f"[{usage_pct:.1f}%]"
        )
