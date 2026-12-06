"""固定 argv 的系统日志读取器，禁止用户控制命令、路径或 journal 参数。"""
from __future__ import annotations

import re
import shutil
import subprocess
import asyncio
import platform
from dataclasses import dataclass


SERVICE_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,128}$")
SECRET_RE = re.compile(r"(?i)(authorization|token|password|passwd|secret|api[_-]?key)\s*[=:]\s*[^\s,;]+")
SOURCES = frozenset({"system", "kernel", "agent", "service"})
SEVERITIES = frozenset({"", "debug", "info", "warning", "error", "critical"})
LINUX_PRIORITY = {"debug": "0..7", "info": "0..6", "warning": "0..4", "error": "0..3", "critical": "0..2"}
WINDOWS_LEVEL = {"debug": 5, "info": 4, "warning": 3, "error": 2, "critical": 1}
MACOS_MESSAGE_TYPE = {"error": "error", "critical": "fault"}
MAX_OUTPUT_BYTES = 256 * 1024


@dataclass(frozen=True)
class SystemLogQuery:
    source: str
    since_minutes: int
    limit: int
    service_id: str = ""
    contains: str = ""
    severity: str = ""


def _redact(line: str) -> str:
    return SECRET_RE.sub(lambda match: f"{match.group(1)}=***", line)[:4096]


def _validate_request(request: SystemLogQuery, *, follow: bool = False) -> None:
    if request.source not in SOURCES or request.severity not in SEVERITIES or not 1 <= request.limit <= 1000 or (not follow and not 1 <= request.since_minutes <= 1440):
        raise ValueError("日志查询参数非法")
    if request.source == "service" and not SERVICE_RE.fullmatch(request.service_id):
        raise ValueError("服务标识非法")
    if request.source != "service" and request.service_id:
        raise ValueError("非服务日志不能指定服务标识")
    if len(request.contains) > 128 or any(ord(char) < 32 and char not in "\t" for char in request.contains):
        raise ValueError("日志过滤词非法")


def _linux_argv(request: SystemLogQuery, *, follow: bool) -> list[str]:
    journalctl = shutil.which("journalctl")
    if not journalctl:
        raise ValueError("当前 Linux 节点不支持 journalctl 日志来源")
    argv = [journalctl, "--no-pager", "--output=short-iso"]
    if follow:
        argv.extend(("--follow", "-n", "0"))
    else:
        argv.extend(("--since", f"-{request.since_minutes}m", "-n", str(request.limit)))
    if request.severity:
        argv.extend(("--priority", LINUX_PRIORITY[request.severity]))
    if request.source == "kernel":
        argv.append("-k")
    elif request.source == "agent":
        argv.extend(("-u", "sm-agent"))
    elif request.source == "service":
        argv.extend(("-u", request.service_id))
    return argv


def _windows_query_argv(request: SystemLogQuery) -> list[str]:
    wevtutil = shutil.which("wevtutil")
    if not wevtutil:
        raise ValueError("当前 Windows 节点不支持 Windows Event Log")
    channel = "System" if request.source in {"system", "kernel"} else "Application"
    provider = "sm-agent" if request.source == "agent" else request.service_id if request.source == "service" else ""
    elapsed_ms = request.since_minutes * 60 * 1000
    condition = f"TimeCreated[timediff(@SystemTime) <= {elapsed_ms}]"
    if request.severity:
        condition = f"Level <= {WINDOWS_LEVEL[request.severity]} and {condition}"
    if provider:
        condition = f"Provider[@Name='{provider}'] and {condition}"
    query = f"*[System[{condition}]]"
    return [wevtutil, "qe", channel, f"/q:{query}", "/f:text", f"/c:{request.limit}", "/rd:true"]


def _macos_argv(request: SystemLogQuery, *, follow: bool) -> list[str]:
    log = shutil.which("log")
    if not log:
        raise ValueError("当前 macOS 节点不支持 Unified Logging")
    if request.severity and request.severity not in MACOS_MESSAGE_TYPE:
        raise ValueError("当前 macOS 节点仅支持按 error 或 critical 最低日志级别过滤")
    argv = [log, "stream" if follow else "show", "--style", "syslog"]
    if not follow:
        argv.extend(("--last", f"{request.since_minutes}m"))
    predicate = ""
    if request.source == "kernel":
        predicate = 'process == "kernel"'
    elif request.source == "agent":
        predicate = 'process == "sm-agent"'
    elif request.source == "service":
        predicate = f'process == "{request.service_id}"'
    if request.severity:
        severity_predicate = f'messageType == "{MACOS_MESSAGE_TYPE[request.severity]}"'
        predicate = f"({predicate}) AND ({severity_predicate})" if predicate else severity_predicate
    if predicate:
        argv.extend(("--predicate", predicate))
    return argv


def _query_argv(request: SystemLogQuery) -> list[str]:
    system = platform.system()
    if system == "Linux":
        return _linux_argv(request, follow=False)
    if system == "Windows":
        return _windows_query_argv(request)
    if system == "Darwin":
        return _macos_argv(request, follow=False)
    raise ValueError(f"当前系统不支持受限日志查询: {system or 'unknown'}")


def query_logs(request: SystemLogQuery) -> dict[str, object]:
    _validate_request(request)
    completed = subprocess.run(_query_argv(request), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, check=False)
    if completed.returncode != 0:
        detail = completed.stderr[:1024].decode("utf-8", errors="replace").strip()
        raise ValueError(detail or "系统日志查询失败")
    raw = completed.stdout[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
    needle = request.contains.casefold()
    lines = [_redact(line) for line in raw.splitlines() if not needle or needle in line.casefold()]
    return {"source": request.source, "entries": lines[:request.limit], "truncated": len(completed.stdout) > MAX_OUTPUT_BYTES}


def _follow_argv(request: SystemLogQuery) -> list[str]:
    _validate_request(request, follow=True)
    system = platform.system()
    if system == "Linux":
        return _linux_argv(request, follow=True)
    if system == "Darwin":
        return _macos_argv(request, follow=True)
    raise ValueError(f"当前系统不支持原生日志跟随: {system or 'unknown'}")


async def _follow_windows_logs(request: SystemLogQuery, *, max_seconds: int):
    """Windows Event Log 无安全的原生流式 CLI，使用有界低频受限查询去重。"""
    sequence = 0
    seen: set[str] = set()
    deadline = asyncio.get_running_loop().time() + max_seconds
    while asyncio.get_running_loop().time() < deadline:
        result = await asyncio.to_thread(query_logs, request)
        for entry in reversed(result["entries"]):
            if entry in seen:
                continue
            seen.add(entry)
            if len(seen) > 1000:
                seen.pop()
            sequence += 1
            yield sequence, entry
        await asyncio.sleep(min(2, max(0, deadline - asyncio.get_running_loop().time())))


async def follow_logs(request: SystemLogQuery, *, max_seconds: int):
    """按固定 argv 产生受限脱敏日志行，调用方负责网络回传。"""
    if not 30 <= max_seconds <= 600:
        raise ValueError("日志跟随时长非法")
    if platform.system() == "Windows":
        async for item in _follow_windows_logs(request, max_seconds=max_seconds):
            yield item
        return
    process = await asyncio.create_subprocess_exec(
        *_follow_argv(request), stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE, limit=16 * 1024,
    )
    sequence = 0
    deadline = asyncio.get_running_loop().time() + max_seconds
    try:
        while True:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                return
            try:
                raw = await asyncio.wait_for(process.stdout.readline(), timeout=remaining)
            except asyncio.TimeoutError:
                return
            if not raw:
                if process.returncode is not None:
                    detail = (await process.stderr.read())[:1024].decode("utf-8", errors="replace").strip()
                    if process.returncode:
                        raise ValueError(detail or "系统日志跟随失败")
                    return
                continue
            line = raw[:4096].decode("utf-8", errors="replace").rstrip("\r\n")
            if request.contains and request.contains.casefold() not in line.casefold():
                continue
            sequence += 1
            yield sequence, _redact(line)
    finally:
        if process.returncode is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=3)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
