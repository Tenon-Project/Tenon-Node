"""进程快照采集服务。

Linux 下直接读取 ``/proc/<pid>/stat``（单次读取即可拿到进程名、状态、
CPU 时间、启动时刻、RSS 与虚拟内存），进程属主通过 ``os.stat`` 获取，
避免 psutil 为每个进程额外读取 ``/proc/<pid>/status`` 与
``/proc/<pid>/statm`` 的多轮系统调用；非 Linux 平台回退到 psutil 单遍采集。

同一进程内的多次请求通过 TTL 缓存与单飞锁合并：多个面板订阅者同时拉取时
只触发一次全量扫描，扫描进行中到达的请求在锁上等待并复用扫描结果。
CPU 使用率由相邻两次采集的进程 CPU 时间差计算，因此缓存复用不会让
不同调用方互相干扰采样基线。
"""
from __future__ import annotations

import os
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable

import psutil

try:
    import pwd
except ImportError:  # pragma: no cover - Windows 节点走 psutil 采集
    pwd = None

from utils.logger import logger

PROC_ROOT = "/proc"

_DEFAULT_PAGE_SIZE = 4096
_DEFAULT_CLK_TCK = 100


def _sysconf(name: str, fallback: int) -> int:
    """读取 ``os.sysconf``；平台不提供时返回回退值。"""
    try:
        value = os.sysconf(name)
    except (AttributeError, OSError, ValueError):
        return fallback
    return int(value) if int(value) > 0 else fallback


_PAGE_SIZE = _sysconf("SC_PAGE_SIZE", _DEFAULT_PAGE_SIZE)
_CLK_TCK = _sysconf("SC_CLK_TCK", _DEFAULT_CLK_TCK)
_SYSTEM_LIMITS_TTL_SECONDS = 60.0
# 采集持续失败时最多回退展示多旧的快照；超过该年龄必须向上报错。
_STALE_CACHE_MAX_AGE_SECONDS = 30.0
_USERNAME_CACHE_LIMIT = 4096

# /proc/<pid>/stat 状态字符到 psutil 状态名的映射，与前端口径保持一致。
_PROCESS_STATE_NAMES = {
    "R": "running",
    "S": "sleeping",
    "D": "disk-sleep",
    "Z": "zombie",
    "T": "stopped",
    "t": "tracing-stop",
    "X": "dead",
    "x": "dead",
    "I": "idle",
    "K": "wake-kill",
    "W": "waking",
    "P": "parked",
}

# psutil 进程属性在 process_iter 构建时已读取，这里只声明一次复用字段；
# POSIX 平台自行按 uid 缓存用户名，Windows 继续使用 psutil 的域账号名。
_PSUTIL_BASE_ATTRS = ["pid", "name", "status", "memory_info"]
_PSUTIL_USERNAME_ATTRS = ["pid", "name", "username", "status", "memory_info"]


@dataclass(frozen=True)
class ProcessSnapshotEntry:
    """单个进程的只读快照。"""

    pid: int
    name: str
    username: str
    status: str
    cpu_percent: float
    memory_percent: float
    virtual_memory_bytes: int


@dataclass(frozen=True)
class ProcStatFields:
    """``/proc/<pid>/stat`` 中采集需要的字段。"""

    pid: int
    name: str
    state: str
    cpu_ticks: int
    start_time_ticks: int
    resident_pages: int
    virtual_memory_bytes: int


@dataclass(frozen=True)
class _CpuMark:
    """一次采集里记录的进程 CPU 基线。"""

    identity: int
    cpu_seconds: float
    sampled_at: float


def _clean_text(value: object) -> str:
    """把任意值转换为合法的 UTF-8 文本，剔除代理字符。"""
    if value is None:
        return ""
    return str(value).encode("utf-8", "replace").decode("utf-8")


def parse_proc_stat(data: bytes) -> ProcStatFields | None:
    """解析 ``/proc/<pid>/stat`` 原始内容；格式异常时返回 ``None``。

    ``comm`` 字段可能包含空格和括号，因此以最后一个 ``)`` 作为边界；
    其余字段从状态字符（field 3）开始按位置读取。
    """
    lparen = data.find(b"(")
    rparen = data.rfind(b")")
    if lparen <= 0 or rparen <= lparen:
        return None
    try:
        pid = int(data[:lparen].strip())
    except ValueError:
        return None

    fields = data[rparen + 2:].split()
    if len(fields) < 22:
        return None
    try:
        utime_ticks = int(fields[11])
        stime_ticks = int(fields[12])
        start_time_ticks = int(fields[19])
        virtual_memory_bytes = int(fields[20])
        resident_pages = int(fields[21])
    except (IndexError, ValueError):
        return None

    return ProcStatFields(
        pid=pid,
        name=_clean_text(data[lparen + 1:rparen].decode("utf-8", "replace")),
        state=fields[0].decode("ascii", "replace"),
        cpu_ticks=utime_ticks + stime_ticks,
        start_time_ticks=start_time_ticks,
        resident_pages=resident_pages,
        virtual_memory_bytes=virtual_memory_bytes,
    )


class ProcessSnapshotService:
    """进程快照采集、单飞合并与短时缓存。"""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        proc_root: str = PROC_ROOT,
        page_size: int | None = None,
    ) -> None:
        self._clock = clock
        self._proc_root = proc_root
        self._page_size = int(page_size or _PAGE_SIZE)
        self._lock = threading.Lock()
        self._cached: tuple[ProcessSnapshotEntry, ...] = ()
        self._cached_at = float("-inf")
        self._has_cache = False
        self._generation = 0
        self._cpu_marks: dict[int, _CpuMark] = {}
        self._usernames: dict[int, str] = {}
        self._cpu_count = 1
        self._total_memory = 1
        self._system_limits_at = float("-inf")

    def get_snapshot(self, *, max_age_seconds: float = 0.0) -> tuple[ProcessSnapshotEntry, ...]:
        """返回进程快照。

        Args:
            max_age_seconds: 可接受的缓存年龄；``0`` 表示要求全新快照。
                扫描进行中到达的调用方即使要求全新，也会在锁上等待并复用
                刚完成的同一次扫描结果。

        Returns:
            按 PID 升序排列的进程快照条目。
        """
        generation_before_wait = self._generation
        with self._lock:
            now = self._clock()
            reused_after_wait = self._generation != generation_before_wait
            cache_is_fresh = max_age_seconds > 0 and now - self._cached_at <= max_age_seconds
            if self._has_cache and (reused_after_wait or cache_is_fresh):
                return self._cached
            try:
                entries = self._collect()
            except Exception as exc:
                logger.warning(f"进程快照采集失败: {exc}")
                if self._has_cache and now - self._cached_at <= _STALE_CACHE_MAX_AGE_SECONDS:
                    return self._cached
                raise
            self._cached = entries
            self._cached_at = self._clock()
            self._has_cache = True
            self._generation += 1
            return entries

    def invalidate(self) -> None:
        """丢弃缓存，强制下一次请求重新采集（例如刚终止过进程）。"""
        with self._lock:
            self._has_cache = False
            self._cached = ()
            self._cached_at = float("-inf")

    def _collect(self) -> tuple[ProcessSnapshotEntry, ...]:
        """执行一次全量采集，Linux 优先走 /proc 快路径。"""
        sampled_at = self._clock()
        cpu_count, total_memory = self._system_limits()
        entries = self._collect_from_proc(sampled_at, cpu_count, total_memory)
        if entries is None:
            entries = self._collect_from_psutil(sampled_at, cpu_count, total_memory)
        entries.sort(key=lambda entry: entry.pid)
        return tuple(entries)

    def _system_limits(self) -> tuple[int, int]:
        """缓存 CPU 核数与物理内存总量，避免每次扫描都读 meminfo。"""
        now = self._clock()
        if now - self._system_limits_at >= _SYSTEM_LIMITS_TTL_SECONDS:
            self._cpu_count = psutil.cpu_count() or 1
            self._total_memory = psutil.virtual_memory().total or 1
            self._system_limits_at = now
        return self._cpu_count, self._total_memory

    def _collect_from_proc(
        self,
        sampled_at: float,
        cpu_count: int,
        total_memory: int,
    ) -> list[ProcessSnapshotEntry] | None:
        """Linux /proc 单遍采集；平台或目录不可用时返回 ``None`` 以触发 psutil 回退。"""
        if self._proc_root == PROC_ROOT and not sys.platform.startswith("linux"):
            return None
        try:
            proc_entries = list(os.scandir(self._proc_root))
        except OSError:
            return None

        entries: list[ProcessSnapshotEntry] = []
        marks: dict[int, _CpuMark] = {}
        for proc_entry in proc_entries:
            if not proc_entry.name.isdigit():
                continue
            stat_path = f"{proc_entry.path}/stat"
            try:
                with open(stat_path, "rb", buffering=0) as handle:
                    raw = handle.read()
            except OSError:
                continue
            stat = parse_proc_stat(raw)
            if stat is None:
                continue
            try:
                uid = proc_entry.stat(follow_symlinks=False).st_uid
            except OSError:
                uid = -1

            mark = _CpuMark(
                identity=stat.start_time_ticks,
                cpu_seconds=stat.cpu_ticks / float(_CLK_TCK),
                sampled_at=sampled_at,
            )
            marks[stat.pid] = mark
            entries.append(
                ProcessSnapshotEntry(
                    pid=stat.pid,
                    name=_clean_text(stat.name),
                    username=self._username_for_uid(uid),
                    status=_PROCESS_STATE_NAMES.get(stat.state, "unknown"),
                    cpu_percent=self._cpu_percent(stat.pid, mark, cpu_count),
                    memory_percent=round(
                        (stat.resident_pages * self._page_size / total_memory) * 100.0,
                        1,
                    ),
                    virtual_memory_bytes=stat.virtual_memory_bytes,
                )
            )
        self._cpu_marks = marks
        if not entries:
            # /proc 存在但读不到任何有效进程（如受限挂载），回退 psutil 采集。
            return None
        return entries

    def _collect_from_psutil(
        self,
        sampled_at: float,
        cpu_count: int,
        total_memory: int,
    ) -> list[ProcessSnapshotEntry]:
        """非 Linux 平台回退采集：复用 process_iter 已读取的进程属性。"""
        entries: list[ProcessSnapshotEntry] = []
        marks: dict[int, _CpuMark] = {}
        use_uid_cache = pwd is not None
        attrs = _PSUTIL_BASE_ATTRS if use_uid_cache else _PSUTIL_USERNAME_ATTRS
        for proc in psutil.process_iter(attrs):
            info = proc.info
            pid = int(info["pid"])
            cpu_times = None
            create_time = 0.0
            uid = -1
            try:
                with proc.oneshot():
                    try:
                        cpu_times = proc.cpu_times()
                        create_time = proc.create_time()
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        cpu_times = None
                    if use_uid_cache:
                        try:
                            uid = int(proc.uids().real)
                        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                            uid = -1
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                # oneshot 失败时仍保留 process_iter 已读取的基础字段。
                cpu_times = None

            if cpu_times is not None:
                mark = _CpuMark(
                    identity=int(float(create_time) * 1_000_000),
                    cpu_seconds=float(cpu_times.user) + float(cpu_times.system),
                    sampled_at=sampled_at,
                )
                marks[pid] = mark
                cpu_percent = self._cpu_percent(pid, mark, cpu_count)
            else:
                cpu_percent = 0.0

            memory_info = info["memory_info"]
            username = (
                self._username_for_uid(uid)
                if use_uid_cache
                else _clean_text(info["username"])
            )
            entries.append(
                ProcessSnapshotEntry(
                    pid=pid,
                    name=_clean_text(info["name"]),
                    username=username,
                    status=_clean_text(info["status"]),
                    cpu_percent=cpu_percent,
                    memory_percent=(
                        round((memory_info.rss / total_memory) * 100.0, 1)
                        if memory_info is not None
                        else 0.0
                    ),
                    virtual_memory_bytes=int(memory_info.vms) if memory_info is not None else 0,
                )
            )
        self._cpu_marks = marks
        return entries

    def _username_for_uid(self, uid: int) -> str:
        """按 uid 缓存用户名，避免每个进程都触发一次 NSS 查询。"""
        if uid < 0:
            return ""
        cached = self._usernames.get(uid)
        if cached is not None:
            return cached
        name = ""
        if pwd is not None:
            try:
                name = pwd.getpwuid(uid).pw_name
            except KeyError:
                name = ""
        if len(self._usernames) >= _USERNAME_CACHE_LIMIT:
            # 系统账号映射极少变化；缓存超限时整体清空，避免无限增长。
            self._usernames.clear()
        self._usernames[uid] = name
        return name

    def _cpu_percent(self, pid: int, mark: _CpuMark, cpu_count: int) -> float:
        """依据上一次采集的 CPU 时间差计算进程 CPU 使用率。"""
        previous = self._cpu_marks.get(pid)
        if previous is None or previous.identity != mark.identity:
            return 0.0
        elapsed = mark.sampled_at - previous.sampled_at
        if elapsed <= 0:
            return 0.0
        percent = (mark.cpu_seconds - previous.cpu_seconds) / elapsed / cpu_count * 100.0
        return round(min(max(percent, 0.0), 100.0), 1)
