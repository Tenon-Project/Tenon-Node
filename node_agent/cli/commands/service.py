"""`service` 命令组：封装系统服务控制（systemd/OpenRC/Windows）。

探测逻辑与 scripts/install.sh 对齐；权限不足时给出明确提示而非崩溃。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

import typer

from node_agent.cli.shared import default_service_name, detect_init_system

app = typer.Typer(no_args_is_help=True, add_completion=False, help="控制系统服务")

# 通用 systemctl 动作 -> rc-service 动作映射（start/stop/restart/status 语义一致）
# enable/disable 在 OpenRC 下走 rc-update
_SERVICE_ACTIONS = ("start", "stop", "restart", "status", "enable", "disable")


def _resolve_service_name(override: str | None) -> str:
    return override or default_service_name()


def _build_service_argv(action: str, service_name: str, init: str) -> list[str]:
    """构造真正要执行的命令（不执行），便于测试与统一展示。"""
    if init == "systemd":
        if action == "enable":
            return ["systemctl", "enable", f"{service_name}.service"]
        if action == "disable":
            return ["systemctl", "disable", f"{service_name}.service"]
        return ["systemctl", action, f"{service_name}.service"]
    if init == "openrc":
        if action == "enable":
            return ["rc-update", "add", service_name, "default"]
        if action == "disable":
            return ["rc-update", "delete", service_name]
        return ["rc-service", service_name, action]
    if init == "windows":
        ps_action = {
            "start": "Start-Service",
            "stop": "Stop-Service",
            "restart": "Restart-Service",
            "status": "Get-Service",
            "enable": "Set-Service",
            "disable": "Set-Service",
        }[action]
        if action == "enable":
            return ["powershell", "-NoProfile", "-Command", f"{{ Set-Service -Name '{service_name}' -StartupType Automatic }}"]
        if action == "disable":
            return ["powershell", "-NoProfile", "-Command", f"{{ Set-Service -Name '{service_name}' -StartupType Disabled }}"]
        return ["powershell", "-NoProfile", "-Command", f"{{ {ps_action} -Name '{service_name}' }}"]
    raise typer.Exit(code=1)


def _run_service_action(action: str, service_name: str) -> int:
    """执行服务控制命令，返回子进程退出码；init 不支持时给出提示并返回非零。"""
    init = detect_init_system()
    if init == "none":
        typer.secho("当前系统未检测到 systemd/OpenRC/Windows 服务管理器", fg=typer.colors.RED)
        typer.echo("提示：开发环境可直接 `python main.py` 前台运行节点。")
        return 1
    if init == "launchd":
        typer.secho("macOS launchd 服务管理暂未实现，请手工管理节点进程。", fg=typer.colors.YELLOW)
        return 1

    argv = _build_service_argv(action, service_name, init)
    typer.echo(f"执行: {' '.join(argv)}")
    try:
        result = subprocess.run(argv, check=False)
    except FileNotFoundError:
        typer.secho(f"未找到命令: {argv[0]}（init={init}）", fg=typer.colors.RED)
        return 127
    if result.returncode != 0:
        # 常见原因：未 root / 服务未安装
        if os.name != "nt" and os.geteuid() != 0:
            typer.secho("提示：操作失败可能因权限不足，请使用 sudo 重试", fg=typer.colors.YELLOW)
    return result.returncode


def print_service_status(service_name: str | None = None) -> None:
    """在 status 命令里复用：打印服务状态摘要（只读、不退出）。"""
    name = _resolve_service_name(service_name)
    init = detect_init_system()
    if init == "none":
        typer.secho("  未检测到系统服务管理器", fg=typer.colors.YELLOW)
        return
    if init == "launchd":
        typer.secho(f"  服务 {name}: macOS launchd 暂不支持，请手工检查", fg=typer.colors.YELLOW)
        return

    # is-active/is-enabled 探测（只读）
    if init == "systemd":
        active = _run_quiet(["systemctl", "is-active", "--quiet", f"{name}.service"])
        enabled = _run_quiet(["systemctl", "is-enabled", "--quiet", f"{name}.service"])
        state = "active (running)" if active else "inactive"
        boot = "enabled" if enabled else "disabled"
        typer.echo(f"  服务 {name}: {state}, {boot} (systemd)")
    elif init == "openrc":
        rc = subprocess.run(["rc-service", name, "status"], capture_output=True, text=True)
        typer.echo(f"  服务 {name}: {rc.stdout.strip() or rc.stderr.strip() or 'unknown'} (openrc)")
    elif init == "windows":
        rc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"{{ Get-Service -Name '{name}' | Format-List Name,Status,StartType }}"],
            capture_output=True, text=True,
        )
        typer.echo(f"  服务 {name}:\n{rc.stdout.strip() or 'unknown'} (windows)")


def _run_quiet(argv: list[str]) -> bool:
    """静默运行命令，退出码为 0 即 True。"""
    if not shutil.which(argv[0]):
        return False
    try:
        return subprocess.run(argv, capture_output=True).returncode == 0
    except OSError:
        return False


@app.command(name="status")
def status_cmd(
    service_name: str = typer.Option(None, "--service-name", help="覆盖默认服务名"),
) -> None:
    """查询系统服务状态。"""
    name = _resolve_service_name(service_name)
    print_service_status(name)


@app.command(name="start")
def start_cmd(
    service_name: str = typer.Option(None, "--service-name", help="覆盖默认服务名"),
) -> None:
    """启动节点系统服务。"""
    code = _run_service_action("start", _resolve_service_name(service_name))
    raise typer.Exit(code=code)


@app.command(name="stop")
def stop_cmd(
    service_name: str = typer.Option(None, "--service-name", help="覆盖默认服务名"),
) -> None:
    """停止节点系统服务。"""
    code = _run_service_action("stop", _resolve_service_name(service_name))
    raise typer.Exit(code=code)


@app.command(name="restart")
def restart_cmd(
    service_name: str = typer.Option(None, "--service-name", help="覆盖默认服务名"),
) -> None:
    """重启节点系统服务。"""
    code = _run_service_action("restart", _resolve_service_name(service_name))
    raise typer.Exit(code=code)


@app.command(name="enable")
def enable_cmd(
    service_name: str = typer.Option(None, "--service-name", help="覆盖默认服务名"),
) -> None:
    """设置节点服务开机自启。"""
    code = _run_service_action("enable", _resolve_service_name(service_name))
    raise typer.Exit(code=code)


@app.command(name="disable")
def disable_cmd(
    service_name: str = typer.Option(None, "--service-name", help="覆盖默认服务名"),
) -> None:
    """关闭节点服务开机自启。"""
    code = _run_service_action("disable", _resolve_service_name(service_name))
    raise typer.Exit(code=code)
