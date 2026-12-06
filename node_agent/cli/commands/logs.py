"""`logs` 命令组：查看节点日志（tail/follow）。

默认日志目录与 utils/logger.py 一致：环境变量 TENON_NODE_LOG_DIR，否则 ./logs。
日志文件名格式：YYYY-MM-DD.log（按天滚动）。
"""
from __future__ import annotations

import os
import time
from pathlib import Path

import typer

from node_agent.cli.shared import resolve_config_path, resolve_paths, load_raw_config

app = typer.Typer(no_args_is_help=True, add_completion=False, help="查看节点日志")


def _default_log_file(config_path: str | None) -> str:
    """定位今天的默认日志文件路径。"""
    cfg = resolve_config_path(config_path)
    log_dir = os.getenv("TENON_NODE_LOG_DIR")
    if not log_dir and os.path.exists(cfg):
        try:
            raw = load_raw_config(cfg)
            paths = resolve_paths(cfg, raw)
            log_dir = paths.log_dir
        except Exception:
            log_dir = "logs"
    if not log_dir:
        log_dir = "logs"
    today = time.strftime("%Y-%m-%d", time.localtime())
    return os.path.join(log_dir, f"{today}.log")


def _latest_log_file(log_dir: str) -> str | None:
    """在 log_dir 中返回最近修改的 *.log 文件。"""
    p = Path(log_dir)
    if not p.exists():
        return None
    logs = sorted(p.glob("*.log"), key=lambda f: f.stat().st_mtime, reverse=True)
    return str(logs[0]) if logs else None


@app.command(name="tail")
def tail(
    lines: int = typer.Option(200, "--lines", "-n", help="显示末尾 N 行"),
    file: str = typer.Option(None, "--file", "-f", help="指定日志文件，默认为今天的日志"),
    config: str = typer.Option(None, "--config", "-c", help="指定 config.toml 路径用于定位日志目录"),
) -> None:
    """查看日志末尾若干行。"""
    target = file or _default_log_file(config)
    if not os.path.exists(target):
        # 回退：找目录下最新的日志
        fallback = _latest_log_file(os.path.dirname(target) or "logs")
        if fallback:
            typer.secho(f"今日日志不存在，回退到最近文件: {fallback}", fg=typer.colors.YELLOW)
            target = fallback
        else:
            typer.secho(f"日志文件不存在: {target}", fg=typer.colors.RED)
            raise typer.Exit(code=1)

    try:
        with open(target, "r", encoding="utf-8", errors="replace") as f:
            all_lines = f.readlines()
    except OSError as exc:
        typer.secho(f"读取日志失败: {exc}", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    tail_lines = all_lines[-lines:] if lines > 0 else all_lines
    typer.echo(f"--- {target} (末尾 {len(tail_lines)} 行) ---")
    typer.echo("".join(tail_lines), nl=False)


@app.command(name="follow")
def follow(
    file: str = typer.Option(None, "--file", "-f", help="指定日志文件，默认为今天的日志"),
    config: str = typer.Option(None, "--config", "-c", help="指定 config.toml 路径用于定位日志目录"),
) -> None:
    """持续跟随日志输出（类似 tail -f）。按 Ctrl+C 退出。"""
    target = file or _default_log_file(config)
    if not os.path.exists(target):
        fallback = _latest_log_file(os.path.dirname(target) or "logs")
        if fallback:
            target = fallback
        else:
            typer.secho(f"日志文件不存在: {target}", fg=typer.colors.RED)
            raise typer.Exit(code=1)

    typer.echo(f"--- 跟随 {target} （Ctrl+C 退出）---")
    try:
        with open(target, "r", encoding="utf-8", errors="replace") as f:
            f.seek(0, os.SEEK_END)
            while True:
                line = f.readline()
                if line:
                    typer.echo(line, nl=False)
                else:
                    time.sleep(0.5)
    except KeyboardInterrupt:
        typer.echo("\n已停止跟随。")
    except OSError as exc:
        typer.secho(f"读取日志失败: {exc}", fg=typer.colors.RED)
        raise typer.Exit(code=1)
