"""`doctor` 命令：环境自检。

检查项：config.toml 存在性与权限、Python 版本、关键依赖可导入、数据库可写、
系统服务注册状态、与 Panel 的鉴权连通性（只读试探，不改任何状态）。
"""
from __future__ import annotations

import os
import sys
from typing import Callable

import typer

from node_agent import __version__
from node_agent.cli.shared import resolve_config_path

# 关键运行时依赖（与 requirements.txt 对齐）
_REQUIRED_IMPORTS = {
    "aiohttp": "aiohttp",
    "psutil": "psutil",
    "peewee": "peewee",
    "loguru": "loguru",
    "typer": "typer",
    "yaml": "PyYAML",
    "cryptography": "cryptography",
}


def doctor(
    config: str = typer.Option(None, "--config", "-c", help="指定 config.toml 路径"),
    skip_connectivity: bool = typer.Option(False, "--skip-connectivity", help="跳过与 Panel 的连通性测试"),
) -> None:
    """对节点运行环境做全面自检，输出问题清单。"""
    typer.secho(f"节点客户端版本: {__version__}", bold=True)
    checks: list[tuple[str, Callable[[], tuple[bool, str]]]] = [
        ("Python 版本", _check_python),
        ("config.toml", lambda: _check_config(resolve_config_path(config))),
        ("依赖完整性", _check_dependencies),
        ("数据库可写", _check_db_writable),
        ("系统服务", _check_service),
    ]
    if not skip_connectivity:
        checks.append(("面板连通性", lambda: _check_connectivity(resolve_config_path(config))))

    failures = 0
    for name, check in checks:
        typer.echo(f"\n[{name}]")
        try:
            ok, detail = check()
        except Exception as exc:  # 单项失败不影响其他项
            ok, detail = False, f"检查抛出异常: {exc}"
        color = typer.colors.GREEN if ok else typer.colors.RED
        mark = "[OK]" if ok else "[FAIL]"
        typer.secho(f"  {mark} {detail}", fg=color)
        if not ok:
            failures += 1

    typer.echo("")
    if failures:
        typer.secho(f"自检完成：{failures} 项失败", fg=typer.colors.RED, bold=True)
        raise typer.Exit(code=1)
    typer.secho("自检全部通过", fg=typer.colors.GREEN, bold=True)


# ----------------- 检查项 -----------------

def _check_python() -> tuple[bool, str]:
    major, minor = sys.version_info[:2]
    if (major, minor) >= (3, 9):
        return True, f"Python {major}.{minor}"
    return False, f"Python 版本过低: {major}.{minor}（需要 >=3.9）"


def _check_config(config_path: str) -> tuple[bool, str]:
    if os.path.islink(config_path):
        return False, f"配置文件不得为符号链接: {config_path}"
    if not os.path.exists(config_path):
        return False, f"配置文件不存在: {config_path}"
    # 权限检查（仅 Unix）
    if os.name != "nt":
        import stat
        mode = stat.S_IMODE(os.stat(config_path).st_mode)
        if mode & 0o077:
            return False, f"权限过松: {oct(mode)}（建议 0600）"
    # 必填字段
    try:
        try:
            import tomllib
        except ModuleNotFoundError:
            import tomli as tomllib  # type: ignore[no-redef]
        with open(config_path, "rb") as f:
            raw = tomllib.load(f)
        server = raw.get("server") or {}
        missing = [k for k in ("server_host", "server_port", "client_name", "client_token") if not server.get(k)]
        if missing:
            return False, f"缺少必填字段: {', '.join('server.' + m for m in missing)}"
        from node_agent.security.tls import build_panel_ssl_context

        build_panel_ssl_context(raw)
        safe = raw.get("safe") or {}
        plugin_runtime = raw.get("plugin_runtime") or {}
        if bool(safe.get("load_plugins", False)):
            if sys.platform == "win32":
                return (
                    False,
                    "Windows 平台不支持节点插件 OS 沙箱（seccomp/sandbox），"
                    "请保持 safe.load_plugins=false",
                )
            trusted_keys = plugin_runtime.get("trusted_signing_keys") or []
            if isinstance(trusted_keys, str):
                trusted_keys = [item.strip() for item in trusted_keys.split(",") if item.strip()]
            if not isinstance(trusted_keys, list) or not trusted_keys:
                return False, "已启用节点插件，但未配置 plugin_runtime.trusted_signing_keys"
            if plugin_runtime.get("worker_require_os_sandbox", True) is not True:
                return False, "已启用节点插件，但 worker_require_os_sandbox 未开启"
        return True, f"{config_path}（结构正常）"
    except Exception as exc:
        return False, f"解析失败: {exc}"


def _check_dependencies() -> tuple[bool, str]:
    missing: list[str] = []
    for module, package in _REQUIRED_IMPORTS.items():
        try:
            __import__(module)
        except ImportError:
            missing.append(package)
    if missing:
        return False, f"缺失依赖: {', '.join(missing)}"
    return True, "关键依赖均可导入"


def _check_db_writable() -> tuple[bool, str]:
    from utils.model import database

    db_path = database.database
    try:
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        # 轻量连接测试（不真正写数据）
        database.connect(reuse_if_open=True)
        database.close()
        return True, f"{db_path} 可访问"
    except Exception as exc:
        return False, f"数据库不可用: {exc}"


def _check_service() -> tuple[bool, str]:
    from node_agent.cli.shared import default_service_name, detect_init_system

    init = detect_init_system()
    name = default_service_name()
    if init == "none":
        return True, "无系统服务管理器（开发模式，前台运行即可）"
    if init == "launchd":
        return True, f"macOS launchd（服务名 {name}，请手工管理）"
    # 仅检查服务是否已注册（systemctl list-unit-files / Get-Service）
    import subprocess
    try:
        if init == "systemd":
            rc = subprocess.run(
                ["systemctl", "list-unit-files", f"{name}.service"],
                capture_output=True, text=True,
            )
            registered = name in rc.stdout
        elif init == "openrc":
            rc = subprocess.run(["rc-status", "--all"], capture_output=True, text=True)
            registered = name in rc.stdout
        elif init == "windows":
            rc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", f"{{ Get-Service -Name '{name}' -ErrorAction SilentlyContinue }}"],
                capture_output=True, text=True,
            )
            registered = bool(rc.stdout.strip())
        else:
            registered = False
        if registered:
            return True, f"{name} 已注册（{init}）"
        return False, f"{name} 未注册为 {init} 服务（请运行 scripts/install.sh）"
    except Exception as exc:
        return False, f"服务状态检查失败: {exc}"


def _check_connectivity(config_path: str) -> tuple[bool, str]:
    """与 Panel 做一次鉴权试探（只读，不维持 WS 连接）。"""
    import asyncio

    try:
        try:
            import tomllib
        except ModuleNotFoundError:
            import tomli as tomllib  # type: ignore[no-redef]
        with open(config_path, "rb") as f:
            raw = tomllib.load(f)
    except FileNotFoundError:
        return False, f"配置文件不存在: {config_path}"

    server = raw.get("server") or {}
    if not server.get("server_host") or not server.get("client_name") or not server.get("client_token"):
        return False, "缺少服务器地址/节点名/Token，无法测试连通性"

    try:
        import aiohttp
        from node_agent.security.tls import build_panel_ssl_context
        from node_agent.transport.connection_config import NodeConnectionConfig
        from utils.auth import authenticate
    except ImportError as exc:
        return False, f"连通性测试依赖缺失: {exc}"

    conn = NodeConnectionConfig.from_runtime_config(raw)
    ssl_context = build_panel_ssl_context(raw)

    async def _probe() -> tuple[bool, str]:
        connector = aiohttp.TCPConnector(ssl=ssl_context) if ssl_context is not None else None
        async with aiohttp.ClientSession(connector=connector) as session:
            _, ok, _, _ = await authenticate(session, conn.auth_path, conn.auth_data)
            if ok:
                return True, f"鉴权成功：{conn.auth_path}"
            return False, f"鉴权失败：{conn.auth_path}（请检查 server_host/client_name/client_token）"

    return asyncio.run(_probe())
