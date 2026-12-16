"""进程快照采集服务。

各平台优先使用本地原生批量接口，避免逐进程多次系统调用：

- Linux：单遍读取 ``/proc/<pid>/stat``，进程属主通过 ``os.stat`` 获取，
  避免 psutil 额外读取 ``/proc/<pid>/status`` 与 ``/proc/<pid>/statm``；
- Windows（64 位）：一次 ``NtQuerySystemInformation(SystemProcessInformation)``
  调用取回全部进程的名称、创建时间、CPU 时间与内存，用户名按需查询并缓存；
- 其它平台或原生接口不可用时回退到 psutil 单遍采集（不丢弃权限受限进程）。

同一进程内的多次请求通过 TTL 缓存与单飞锁合并：多个面板订阅者同时拉取时
只触发一次全量扫描，扫描进行中到达的请求在锁上等待并复用扫描结果。
CPU 使用率由相邻两次采集的进程 CPU 时间差计算，因此缓存复用不会让
不同调用方互相干扰采样基线。
"""
from __future__ import annotations

import ctypes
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

# Windows 原生进程枚举常量与大小上限。
_WINDOWS_SYSTEM_PROCESS_INFORMATION_CLASS = 5
_WINDOWS_STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
_WINDOWS_STATUS_BUFFER_TOO_SMALL = 0xC0000023
_WINDOWS_STATUS_BUFFER_OVERFLOW = 0x80000005
_WINDOWS_INITIAL_BUFFER_BYTES = 256 * 1024
_WINDOWS_MAX_BUFFER_BYTES = 64 * 1024 * 1024
_WINDOWS_MAX_IMAGE_NAME_BYTES = 32 * 1024
_WINDOWS_MAX_PROCESS_ENTRIES = 100_000
_WINDOWS_FILETIME_TICKS_PER_SECOND = 10_000_000.0
_WINDOWS_SYSTEM_PID = 4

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


@dataclass(frozen=True)
class WindowsProcessRecord:
    """单条原生 Windows 进程记录。"""

    pid: int
    name: str
    create_time_ticks: int
    user_time_seconds: float
    kernel_time_seconds: float
    working_set_bytes: int
    pagefile_bytes: int


class _WindowsUnicodeString(ctypes.Structure):
    """``UNICODE_STRING``：长度单位字节，Buffer 指向缓冲区内部字符串。"""

    _fields_ = [
        ("length", ctypes.c_uint16),
        ("maximum_length", ctypes.c_uint16),
        ("buffer", ctypes.c_void_p),
    ]


class _WindowsSystemProcessInformation(ctypes.Structure):
    """``SYSTEM_PROCESS_INFORMATION``（Windows 7+ 布局，按指针宽度自适应）。"""

    _fields_ = [
        ("next_entry_offset", ctypes.c_uint32),
        ("number_of_threads", ctypes.c_uint32),
        ("working_set_private_size", ctypes.c_int64),
        ("hard_fault_count", ctypes.c_uint32),
        ("number_of_threads_high_watermark", ctypes.c_uint32),
        ("cycle_time", ctypes.c_uint64),
        ("create_time", ctypes.c_int64),
        ("user_time", ctypes.c_int64),
        ("kernel_time", ctypes.c_int64),
        ("image_name", _WindowsUnicodeString),
        ("base_priority", ctypes.c_int32),
        ("unique_process_id", ctypes.c_size_t),
        ("inherited_from_unique_process_id", ctypes.c_size_t),
        ("handle_count", ctypes.c_uint32),
        ("session_id", ctypes.c_uint32),
        ("unique_process_key", ctypes.c_size_t),
        ("peak_virtual_size", ctypes.c_size_t),
        ("virtual_size", ctypes.c_size_t),
        ("page_fault_count", ctypes.c_uint32),
        ("peak_working_set_size", ctypes.c_size_t),
        ("working_set_size", ctypes.c_size_t),
        ("quota_peak_paged_pool_usage", ctypes.c_size_t),
        ("quota_paged_pool_usage", ctypes.c_size_t),
        ("quota_peak_non_paged_pool_usage", ctypes.c_size_t),
        ("quota_non_paged_pool_usage", ctypes.c_size_t),
        ("pagefile_usage", ctypes.c_size_t),
        ("peak_pagefile_usage", ctypes.c_size_t),
        ("private_page_count", ctypes.c_size_t),
        ("read_operation_count", ctypes.c_int64),
        ("write_operation_count", ctypes.c_int64),
        ("other_operation_count", ctypes.c_int64),
        ("read_transfer_count", ctypes.c_int64),
        ("write_transfer_count", ctypes.c_int64),
        ("other_transfer_count", ctypes.c_int64),
    ]


def _windows_image_name(image_name: _WindowsUnicodeString, base: int, end: int) -> str:
    """读取并校验缓冲区内的进程映像路径，越界时返回空串。"""
    length = int(image_name.length)
    if length <= 0 or length > _WINDOWS_MAX_IMAGE_NAME_BYTES or length % 2 != 0:
        return ""
    address = image_name.buffer
    if not isinstance(address, int) or address < base or address + length > end:
        return ""
    raw = ctypes.string_at(address, length).decode("utf-16-le", errors="replace")
    return _clean_text(raw.replace("/", "\\").rsplit("\\", 1)[-1])


def parse_windows_process_buffer(
    buffer: ctypes.Array,
    length: int,
) -> list[WindowsProcessRecord] | None:
    """解析 ``NtQuerySystemInformation(SystemProcessInformation)`` 返回的变长缓冲区。

    遇到字段越界、PID 非法或链表步进异常时返回 ``None``，由调用方回退到 psutil，
    避免错误布局在未知 Windows 版本上产出脏数据。
    """
    header_size = ctypes.sizeof(_WindowsSystemProcessInformation)
    if length < header_size or length > _WINDOWS_MAX_BUFFER_BYTES:
        return None
    base = ctypes.addressof(buffer)
    end = base + length
    records: list[WindowsProcessRecord] = []
    offset = 0
    decoded_names = 0
    for _ in range(_WINDOWS_MAX_PROCESS_ENTRIES):
        if offset + header_size > length:
            return None
        entry = ctypes.cast(base + offset, ctypes.POINTER(_WindowsSystemProcessInformation)).contents
        pid = int(entry.unique_process_id)
        create_time_ticks = int(entry.create_time)
        if pid > 0xFFFFFFFF or create_time_ticks < 0:
            return None
        if pid > 0:
            name = _windows_image_name(entry.image_name, base, end)
            if name:
                decoded_names += 1
            elif pid == _WINDOWS_SYSTEM_PID:
                name = "System"
            records.append(
                WindowsProcessRecord(
                    pid=pid,
                    name=name,
                    create_time_ticks=create_time_ticks,
                    user_time_seconds=int(entry.user_time) / _WINDOWS_FILETIME_TICKS_PER_SECOND,
                    kernel_time_seconds=int(entry.kernel_time) / _WINDOWS_FILETIME_TICKS_PER_SECOND,
                    working_set_bytes=int(entry.working_set_size),
                    pagefile_bytes=int(entry.pagefile_usage),
                )
            )
        next_offset = int(entry.next_entry_offset)
        if next_offset == 0:
            # 名称指针全部越界说明布局或缓冲区假设不成立，回退 psutil。
            if not records or decoded_names == 0:
                return None
            return records
        if next_offset < 16 or next_offset % 4 != 0:
            return None
        offset += next_offset
    return None


def query_windows_process_records() -> list[WindowsProcessRecord] | None:
    """调用一次原生系统调用取回全部 Windows 进程；不可用或异常时返回 ``None``。"""
    if sys.platform != "win32" or ctypes.sizeof(ctypes.c_void_p) != 8:
        return None
    try:
        windows_version = sys.getwindowsversion()
        if (windows_version.major, windows_version.minor) < (6, 1):
            return None
        query = ctypes.WinDLL("ntdll").NtQuerySystemInformation
    except (AttributeError, OSError):
        return None
    try:
        query.argtypes = [
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        query.restype = ctypes.c_int32
    except (AttributeError, TypeError):
        return None

    size = _WINDOWS_INITIAL_BUFFER_BYTES
    retry_statuses = frozenset({
        _WINDOWS_STATUS_INFO_LENGTH_MISMATCH,
        _WINDOWS_STATUS_BUFFER_TOO_SMALL,
        _WINDOWS_STATUS_BUFFER_OVERFLOW,
    })
    while size <= _WINDOWS_MAX_BUFFER_BYTES:
        buffer = ctypes.create_string_buffer(size)
        returned = ctypes.c_uint32(0)
        try:
            status = int(
                query(
                    _WINDOWS_SYSTEM_PROCESS_INFORMATION_CLASS,
                    buffer,
                    size,
                    ctypes.byref(returned),
                )
            )
        except OSError:
            return None
        if status == 0:
            length = int(returned.value) if int(returned.value) > 0 else size
            if length > size:
                return None
            return parse_windows_process_buffer(buffer, length)
        if (status & 0xFFFFFFFF) in retry_statuses:
            needed = int(returned.value)
            size = max(size * 2, needed) if needed > 0 else size * 2
            continue
        return None
    return None


def _lookup_windows_username(pid: int) -> str:
    """按需查询单个 Windows 进程的域账号名；权限受限时返回空串。"""
    try:
        return _clean_text(psutil.Process(pid).username())
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return ""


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
        self._windows_usernames: dict[tuple[int, int], str] = {}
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
        """执行一次全量采集，优先使用平台原生批量接口。"""
        sampled_at = self._clock()
        cpu_count, total_memory = self._system_limits()
        entries: list[ProcessSnapshotEntry] | None = None
        if sys.platform == "win32":
            entries = self._collect_from_windows(sampled_at, cpu_count, total_memory)
        if entries is None:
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

    def _collect_from_windows(
        self,
        sampled_at: float,
        cpu_count: int,
        total_memory: int,
    ) -> list[ProcessSnapshotEntry] | None:
        """Windows 原生批量采集：一次 NtQuerySystemInformation 取回全量进程。

        批量结构不包含进程挂起状态，状态统一记为 ``running``；挂起检测需要
        逐进程调用 OpenProcess，不在原生快路径中引入。用户名按进程实例
        （PID + 创建时间）缓存，仅新进程调用一次 psutil 查询。
        """
        records = query_windows_process_records()
        if not records:
            return None
        entries: list[ProcessSnapshotEntry] = []
        marks: dict[int, _CpuMark] = {}
        usernames: dict[tuple[int, int], str] = {}
        for record in records:
            mark = _CpuMark(
                identity=record.create_time_ticks,
                cpu_seconds=record.user_time_seconds + record.kernel_time_seconds,
                sampled_at=sampled_at,
            )
            marks[record.pid] = mark
            cache_key = (record.pid, record.create_time_ticks)
            username = self._windows_usernames.get(cache_key)
            if username is None:
                username = _lookup_windows_username(record.pid)
            if len(usernames) >= _USERNAME_CACHE_LIMIT:
                usernames.clear()
            usernames[cache_key] = username
            entries.append(
                ProcessSnapshotEntry(
                    pid=record.pid,
                    name=record.name,
                    username=username,
                    status="running",
                    cpu_percent=self._cpu_percent(record.pid, mark, cpu_count),
                    memory_percent=round(
                        (record.working_set_bytes / total_memory) * 100.0,
                        1,
                    ),
                    virtual_memory_bytes=record.pagefile_bytes,
                )
            )
        self._cpu_marks = marks
        self._windows_usernames = usernames
        return entries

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
