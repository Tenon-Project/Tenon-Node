"""进程快照采集服务测试：/proc 解析、缓存合并、CPU 增量与单次快照 RPC。"""
from __future__ import annotations

import asyncio
import contextlib
import ctypes
import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from node_agent.gen.tenon_proto.tenon.node.v1 import process_pb2
from node_agent.rpc.handlers import process as process_handler
from node_agent.services import process_snapshot as process_snapshot_module
from node_agent.services.process_snapshot import (
    ProcessSnapshotEntry,
    ProcessSnapshotService,
    _CpuMark,
    parse_proc_stat,
)


def _stat_line(
    *,
    pid: int = 4321,
    comm: str = "python worker",
    state: str = "S",
    utime: int = 500,
    stime: int = 250,
    starttime: int = 12345,
    vsize: int = 987654321,
    rss: int = 1234,
) -> bytes:
    """构造一行 /proc/<pid>/stat，字段位置与内核布局一致。"""
    fields = [
        state, "1", "1", "1", "0", "-1", "4194304", "100", "200", "3", "4",
        str(utime), str(stime), "0", "0", "20", "0", "4", "0", str(starttime),
        str(vsize), str(rss),
    ]
    return f"{pid} ({comm}) ".encode() + " ".join(fields).encode()


def test_parse_proc_stat_extracts_required_fields() -> None:
    parsed = parse_proc_stat(_stat_line())

    assert parsed is not None
    assert parsed.pid == 4321
    assert parsed.name == "python worker"
    assert parsed.state == "S"
    assert parsed.cpu_ticks == 750
    assert parsed.start_time_ticks == 12345
    assert parsed.virtual_memory_bytes == 987654321
    assert parsed.resident_pages == 1234


def test_parse_proc_stat_handles_comm_with_parentheses_and_rejects_garbage() -> None:
    parsed = parse_proc_stat(_stat_line(comm="worker (gpu) #1"))

    assert parsed is not None
    assert parsed.name == "worker (gpu) #1"
    assert parse_proc_stat(b"not a stat line") is None
    assert parse_proc_stat(b"12 (short) S 1") is None


class _FakeClock:
    """可推进的单调时钟。"""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class _CountingService(ProcessSnapshotService):
    """记录真实采集次数的快照服务。"""

    def __init__(self, *, clock: _FakeClock) -> None:
        super().__init__(clock=clock, proc_root="/nonexistent")
        self.calls = 0

    def _collect(self) -> tuple[ProcessSnapshotEntry, ...]:
        self.calls += 1
        return (
            ProcessSnapshotEntry(
                pid=1,
                name="init",
                username="root",
                status="sleeping",
                cpu_percent=0.0,
                memory_percent=1.0,
                virtual_memory_bytes=1024,
            ),
        )


def test_get_snapshot_reuses_cache_within_max_age_and_refreshes_after() -> None:
    clock = _FakeClock()
    service = _CountingService(clock=clock)

    first = service.get_snapshot(max_age_seconds=1.0)
    clock.now = 0.5
    second = service.get_snapshot(max_age_seconds=1.0)
    assert service.calls == 1
    assert second == first

    clock.now = 1.5
    service.get_snapshot(max_age_seconds=1.0)
    assert service.calls == 2

    service.get_snapshot(max_age_seconds=0.0)
    assert service.calls == 3


def test_invalidate_forces_next_collection() -> None:
    clock = _FakeClock()
    service = _CountingService(clock=clock)

    service.get_snapshot(max_age_seconds=10.0)
    service.invalidate()
    service.get_snapshot(max_age_seconds=10.0)

    assert service.calls == 2


class _FailingService(ProcessSnapshotService):
    """可切换为采集失败的服务，用于验证陈旧缓存上限。"""

    def __init__(self, *, clock: _FakeClock) -> None:
        super().__init__(clock=clock, proc_root="/nonexistent")
        self.fail = False
        self.calls = 0

    def _collect(self) -> tuple[ProcessSnapshotEntry, ...]:
        self.calls += 1
        if self.fail:
            raise RuntimeError("collect failed")
        return (
            ProcessSnapshotEntry(
                pid=1,
                name="init",
                username="root",
                status="sleeping",
                cpu_percent=0.0,
                memory_percent=1.0,
                virtual_memory_bytes=1024,
            ),
        )


def test_collect_failure_falls_back_only_within_stale_cache_limit() -> None:
    clock = _FakeClock()
    service = _FailingService(clock=clock)
    service.get_snapshot(max_age_seconds=0.0)

    service.fail = True
    clock.now = 10.0
    entries = service.get_snapshot(max_age_seconds=0.0)
    assert len(entries) == 1
    assert service.calls == 2

    clock.now = 31.0
    with pytest.raises(RuntimeError, match="collect failed"):
        service.get_snapshot(max_age_seconds=0.0)


class _ConcurrencyService(ProcessSnapshotService):
    """统计并发采集峰值的快照服务。"""

    def __init__(self) -> None:
        super().__init__(proc_root="/nonexistent")
        self.calls = 0
        self.active = 0
        self.max_active = 0
        self._guard = threading.Lock()

    def _collect(self) -> tuple[ProcessSnapshotEntry, ...]:
        with self._guard:
            self.calls += 1
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        time.sleep(0.02)
        with self._guard:
            self.active -= 1
        return ()


def test_concurrent_requests_never_scan_in_parallel() -> None:
    service = _ConcurrencyService()
    results: list[tuple[ProcessSnapshotEntry, ...]] = []
    threads = [
        threading.Thread(target=lambda: results.append(service.get_snapshot(max_age_seconds=0.0)))
        for _ in range(6)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)

    assert service.max_active == 1
    assert len(results) == 6
    assert all(result == results[0] for result in results)


def test_cpu_percent_uses_delta_and_rejects_reused_pid() -> None:
    service = ProcessSnapshotService(proc_root="/nonexistent")

    service._cpu_marks = {7: _CpuMark(identity=10, cpu_seconds=1.0, sampled_at=100.0)}
    assert service._cpu_percent(7, _CpuMark(identity=10, cpu_seconds=1.5, sampled_at=101.0), 2) == 25.0
    assert service._cpu_percent(7, _CpuMark(identity=11, cpu_seconds=1.5, sampled_at=101.0), 2) == 0.0
    assert service._cpu_percent(7, _CpuMark(identity=10, cpu_seconds=1.5, sampled_at=100.0), 2) == 0.0


class _FixedLimitsService(ProcessSnapshotService):
    """固定 CPU 核数与内存总量，便于断言 /proc 采集结果。"""

    def _system_limits(self) -> tuple[int, int]:
        return 2, 1000


def _force_no_windows_native(monkeypatch: pytest.MonkeyPatch) -> None:
    """在 Windows 上模拟 Linux/psutil 回退时屏蔽原生 Windows 快路径。"""
    monkeypatch.setattr(process_snapshot_module, "query_windows_process_records", lambda: None)


def test_proc_collector_reads_single_stat_file_per_process(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _force_no_windows_native(monkeypatch)
    clock = _FakeClock()
    proc_root = tmp_path / "proc"
    process_dir = proc_root / "123"
    process_dir.mkdir(parents=True)
    stat_file = process_dir / "stat"
    stat_file.write_bytes(_stat_line(pid=123, comm="worker", utime=100, stime=0, vsize=4096, rss=5))

    service = _FixedLimitsService(clock=clock, proc_root=str(proc_root), page_size=100)
    first = service.get_snapshot(max_age_seconds=0.0)

    assert len(first) == 1
    entry = first[0]
    assert entry.pid == 123
    assert entry.name == "worker"
    assert entry.status == "sleeping"
    assert entry.cpu_percent == 0.0
    assert entry.memory_percent == 50.0
    assert entry.virtual_memory_bytes == 4096

    stat_file.write_bytes(_stat_line(pid=123, comm="worker", utime=150, stime=0, vsize=4096, rss=5))
    clock.now = 1.0
    second = service.get_snapshot(max_age_seconds=0.0)

    assert second[0].cpu_percent == 25.0


def test_proc_collector_maps_linux_state_names_to_psutil_conventions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _force_no_windows_native(monkeypatch)
    clock = _FakeClock()
    proc_root = tmp_path / "proc"
    process_dir = proc_root / "7"
    process_dir.mkdir(parents=True)
    (process_dir / "stat").write_bytes(_stat_line(pid=7, comm="worker", state="D", rss=1))

    service = _FixedLimitsService(clock=clock, proc_root=str(proc_root), page_size=100)
    entries = service.get_snapshot(max_age_seconds=0.0)

    assert entries[0].status == "disk-sleep"


def test_empty_proc_root_falls_back_to_psutil(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _force_no_windows_native(monkeypatch)
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    service = _FixedLimitsService(proc_root=str(proc_root))

    entries = service.get_snapshot(max_age_seconds=0.0)

    assert any(entry.pid == os.getpid() for entry in entries)


def test_psutil_fallback_returns_current_process(monkeypatch: pytest.MonkeyPatch) -> None:
    _force_no_windows_native(monkeypatch)
    service = ProcessSnapshotService(proc_root="/definitely-missing-proc")

    entries = service.get_snapshot(max_age_seconds=0.0)

    assert any(entry.pid == os.getpid() for entry in entries)


def test_psutil_fallback_keeps_processes_with_denied_or_zombie_stats(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """不可读 CPU 时间/僵尸进程仍必须出现在结果中（macOS/BSD/Windows 常见）。"""
    _force_no_windows_native(monkeypatch)

    class _FakePsutil:
        class NoSuchProcess(Exception):
            pass

        class AccessDenied(Exception):
            pass

        class ZombieProcess(Exception):
            pass

        @staticmethod
        def process_iter(_attrs: list[str]) -> list["_FakeProc"]:
            return [
                _FakeProc(11, "kernel_task", "running", 50, 100, access_error=True),
                _FakeProc(12, "defunct", "zombie", 10, 20, zombie_error=True),
                _FakeProc(13, "worker", "sleeping", 30, 40),
            ]

    class _FakeProc:
        def __init__(
            self,
            pid: int,
            name: str,
            status: str,
            rss: int,
            vms: int,
            *,
            access_error: bool = False,
            zombie_error: bool = False,
        ) -> None:
            self.info = {
                "pid": pid,
                "name": name,
                "status": status,
                "memory_info": SimpleNamespace(rss=rss, vms=vms),
            }
            self._access_error = access_error
            self._zombie_error = zombie_error

        def oneshot(self):
            return contextlib.nullcontext()

        def cpu_times(self) -> SimpleNamespace:
            if self._access_error:
                raise _FakePsutil.AccessDenied()
            if self._zombie_error:
                raise _FakePsutil.ZombieProcess()
            return SimpleNamespace(user=1.0, system=0.5)

        def create_time(self) -> float:
            return 123.0

        def uids(self) -> SimpleNamespace:
            return SimpleNamespace(real=0)

    class _FakePwd:
        @staticmethod
        def getpwuid(_uid: int) -> SimpleNamespace:
            return SimpleNamespace(pw_name="root")

    monkeypatch.setattr(process_snapshot_module, "psutil", _FakePsutil)
    monkeypatch.setattr(process_snapshot_module, "pwd", _FakePwd)
    service = _FixedLimitsService(proc_root="/definitely-missing-proc")

    entries = service.get_snapshot(max_age_seconds=0.0)

    by_pid = {entry.pid: entry for entry in entries}
    assert set(by_pid) == {11, 12, 13}
    assert by_pid[11].name == "kernel_task"
    assert by_pid[11].status == "running"
    assert by_pid[11].username == "root"
    assert by_pid[11].cpu_percent == 0.0
    assert by_pid[11].memory_percent == 5.0
    assert by_pid[12].status == "zombie"
    assert by_pid[12].cpu_percent == 0.0


def test_psutil_fallback_uses_psutil_username_without_pwd(monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows 等无 pwd 模块的平台必须继续使用 psutil 返回的域账号名。"""
    _force_no_windows_native(monkeypatch)

    class _FakeProcess:
        def __init__(
            self,
            *,
            pid: int = 77,
            username: str | None = "DOMAIN\\worker",
            status: str = "running",
            memory_info: SimpleNamespace | None = SimpleNamespace(rss=10, vms=20),
            access_error: bool = False,
        ) -> None:
            self.info = {
                "pid": pid,
                "name": "svc",
                "username": username,
                "status": status,
                "memory_info": memory_info,
            }
            self._access_error = access_error

        def oneshot(self):
            return contextlib.nullcontext()

        def cpu_times(self) -> SimpleNamespace:
            if self._access_error:
                raise _FakePsutil.AccessDenied()
            return SimpleNamespace(user=1.0, system=0.5)

        def create_time(self) -> float:
            return 123.0

        def uids(self) -> SimpleNamespace:
            raise AssertionError("无 pwd 平台不应查询 uid")

    class _FakePsutil:
        class NoSuchProcess(Exception):
            pass

        class AccessDenied(Exception):
            pass

        class ZombieProcess(Exception):
            pass

        @staticmethod
        def process_iter(attrs: list[str]) -> list[_FakeProcess]:
            assert "username" in attrs
            return [
                _FakeProcess(),
                _FakeProcess(pid=78, username=None, status="", memory_info=None, access_error=True),
            ]

    monkeypatch.setattr(process_snapshot_module, "psutil", _FakePsutil)
    monkeypatch.setattr(process_snapshot_module, "pwd", None)
    service = _FixedLimitsService(proc_root="/definitely-missing-proc")

    entries = service.get_snapshot(max_age_seconds=0.0)

    assert len(entries) == 2
    by_pid = {entry.pid: entry for entry in entries}
    assert by_pid[77].username == "DOMAIN\\worker"
    assert by_pid[77].memory_percent == 1.0
    assert by_pid[77].virtual_memory_bytes == 20
    assert by_pid[78].username == ""
    assert by_pid[78].status == ""
    assert by_pid[78].memory_percent == 0.0
    assert by_pid[78].cpu_percent == 0.0


_WINDOWS_STRUCT = process_snapshot_module._WindowsSystemProcessInformation
_WINDOWS_X64_ONLY = pytest.mark.skipif(
    ctypes.sizeof(ctypes.c_void_p) != 8,
    reason="Windows 原生快路径仅支持 64 位布局",
)


def _build_windows_process_buffer(
    records: list[dict],
) -> ctypes.Array:
    """按 x64 SYSTEM_PROCESS_INFORMATION 布局构造合成缓冲区。"""
    stride = 512
    buffer = ctypes.create_string_buffer(stride * max(1, len(records)) + 512)
    base = ctypes.addressof(buffer)
    for index, record in enumerate(records):
        offset = index * stride
        entry = ctypes.cast(base + offset, ctypes.POINTER(_WINDOWS_STRUCT)).contents
        entry.next_entry_offset = stride if index < len(records) - 1 else 0
        entry.number_of_threads = 1
        entry.create_time = int(record.get("create_time", 133_000_000_000_000_000))
        entry.user_time = int(record.get("user_time", 10_000_000))
        entry.kernel_time = int(record.get("kernel_time", 5_000_000))
        entry.unique_process_id = int(record["pid"])
        entry.working_set_size = int(record.get("working_set", 1024))
        entry.pagefile_usage = int(record.get("pagefile", 2048))
        image = record.get("image")
        if image:
            encoded = image.encode("utf-16-le")
            string_offset = offset + 300
            buffer[string_offset:string_offset + len(encoded)] = encoded
            entry.image_name.length = len(encoded)
            entry.image_name.maximum_length = len(encoded)
            entry.image_name.buffer = base + string_offset
        else:
            entry.image_name.length = 0
            entry.image_name.buffer = None
    return buffer


@_WINDOWS_X64_ONLY
def test_windows_process_struct_layout_matches_win64() -> None:
    assert ctypes.sizeof(_WINDOWS_STRUCT) == 256
    assert _WINDOWS_STRUCT.create_time.offset == 32
    assert _WINDOWS_STRUCT.image_name.offset == 56
    assert _WINDOWS_STRUCT.unique_process_id.offset == 80
    assert _WINDOWS_STRUCT.working_set_size.offset == 144
    assert _WINDOWS_STRUCT.pagefile_usage.offset == 184


@_WINDOWS_X64_ONLY
def test_parse_windows_process_buffer_extracts_records_and_skips_idle() -> None:
    buffer = _build_windows_process_buffer([
        {"pid": 0},
        {"pid": 4},
        {
            "pid": 123,
            "image": r"C:\Windows\System32\svchost.exe",
            "create_time": 133_000_000_123_456_789,
            "user_time": 20_000_000,
            "kernel_time": 5_000_000,
            "working_set": 4096,
            "pagefile": 8192,
        },
    ])

    records = process_snapshot_module.parse_windows_process_buffer(buffer, len(buffer))

    assert records is not None
    assert [record.pid for record in records] == [4, 123]
    assert records[0].name == "System"
    svchost = records[1]
    assert svchost.name == "svchost.exe"
    assert svchost.create_time_ticks == 133_000_000_123_456_789
    assert svchost.user_time_seconds == 2.0
    assert svchost.kernel_time_seconds == 0.5
    assert svchost.working_set_bytes == 4096
    assert svchost.pagefile_bytes == 8192


@_WINDOWS_X64_ONLY
def test_parse_windows_process_buffer_rejects_corrupted_layout() -> None:
    buffer = _build_windows_process_buffer([{"pid": 10}, {"pid": 11}])
    first = ctypes.cast(
        ctypes.addressof(buffer),
        ctypes.POINTER(_WINDOWS_STRUCT),
    ).contents

    assert process_snapshot_module.parse_windows_process_buffer(buffer, 16) is None
    first.next_entry_offset = 1
    assert process_snapshot_module.parse_windows_process_buffer(buffer, len(buffer)) is None

    first.next_entry_offset = 512
    first.unique_process_id = 0x1_0000_0000
    assert process_snapshot_module.parse_windows_process_buffer(buffer, len(buffer)) is None


@_WINDOWS_X64_ONLY
def test_parse_windows_process_buffer_ignores_out_of_range_image_name() -> None:
    buffer = _build_windows_process_buffer([
        {"pid": 99, "image": r"C:\svc.exe"},
        {"pid": 100, "image": r"C:\valid.exe"},
    ])
    entry = ctypes.cast(
        ctypes.addressof(buffer),
        ctypes.POINTER(_WINDOWS_STRUCT),
    ).contents
    entry.image_name.buffer = ctypes.addressof(buffer) + len(buffer) + 64

    records = process_snapshot_module.parse_windows_process_buffer(buffer, len(buffer))

    assert records is not None
    assert records[0].name == ""
    assert records[1].name == "valid.exe"


@_WINDOWS_X64_ONLY
def test_windows_collector_uses_native_records_and_caches_usernames(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _FakeClock()
    lookup_calls: list[int] = []

    def _fake_lookup(pid: int) -> str:
        lookup_calls.append(pid)
        return "NT AUTHORITY\\SYSTEM" if pid == 4 else "DOMAIN\\worker"

    def _records() -> list[process_snapshot_module.WindowsProcessRecord]:
        return [
            process_snapshot_module.WindowsProcessRecord(
                pid=4,
                name="System",
                create_time_ticks=1000,
                user_time_seconds=1.0,
                kernel_time_seconds=0.5,
                working_set_bytes=100,
                pagefile_bytes=200,
            ),
            process_snapshot_module.WindowsProcessRecord(
                pid=123,
                name="svchost.exe",
                create_time_ticks=2000,
                user_time_seconds=1.0,
                kernel_time_seconds=0.5,
                working_set_bytes=50,
                pagefile_bytes=80,
            ),
        ]

    monkeypatch.setattr(process_snapshot_module, "query_windows_process_records", _records)
    monkeypatch.setattr(process_snapshot_module, "_lookup_windows_username", _fake_lookup)
    service = _FixedLimitsService(clock=clock, proc_root="/definitely-missing-proc")

    first = service._collect_from_windows(0.0, 2, 1000)
    assert first is not None
    assert len(first) == 2
    assert lookup_calls == [4, 123]
    by_pid = {entry.pid: entry for entry in first}
    assert by_pid[123].name == "svchost.exe"
    assert by_pid[123].username == "DOMAIN\\worker"
    assert by_pid[123].status == "running"
    assert by_pid[123].cpu_percent == 0.0
    assert by_pid[123].memory_percent == 5.0
    assert by_pid[123].virtual_memory_bytes == 80

    def _updated_records() -> list[process_snapshot_module.WindowsProcessRecord]:
        return [
            process_snapshot_module.WindowsProcessRecord(
                pid=123,
                name="svchost.exe",
                create_time_ticks=2000,
                user_time_seconds=1.5,
                kernel_time_seconds=0.5,
                working_set_bytes=50,
                pagefile_bytes=80,
            ),
        ]

    monkeypatch.setattr(process_snapshot_module, "query_windows_process_records", _updated_records)
    second = service._collect_from_windows(1.0, 2, 1000)

    assert lookup_calls == [4, 123]
    assert second is not None
    assert second[0].cpu_percent == 25.0


def test_query_windows_process_records_returns_none_off_windows() -> None:
    if process_snapshot_module.sys.platform == "win32":
        pytest.skip("当前为 Windows 平台")
    assert process_snapshot_module.query_windows_process_records() is None


@_WINDOWS_X64_ONLY
def test_query_windows_process_records_retries_buffer_and_parses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    synthetic = _build_windows_process_buffer([{"pid": 123, "image": r"C:\svc.exe"}])
    total_length = len(synthetic)
    seen_sizes: list[int] = []

    def _fake_query(info_class, buffer, size, returned_ptr):
        assert info_class == 5
        seen_sizes.append(int(size))
        returned = ctypes.cast(returned_ptr, ctypes.POINTER(ctypes.c_uint32))
        if len(seen_sizes) == 1:
            returned[0] = total_length
            return -1073741820  # STATUS_INFO_LENGTH_MISMATCH
        ctypes.memmove(buffer, ctypes.addressof(synthetic), total_length)
        source_entry = ctypes.cast(
            ctypes.addressof(synthetic),
            ctypes.POINTER(_WINDOWS_STRUCT),
        ).contents
        if source_entry.image_name.buffer:
            name_offset = source_entry.image_name.buffer - ctypes.addressof(synthetic)
            target_entry = ctypes.cast(
                ctypes.addressof(buffer),
                ctypes.POINTER(_WINDOWS_STRUCT),
            ).contents
            target_entry.image_name.buffer = ctypes.addressof(buffer) + name_offset
        returned[0] = total_length
        return 0

    fake_ntdll = SimpleNamespace(NtQuerySystemInformation=_fake_query)
    monkeypatch.setattr(process_snapshot_module.sys, "platform", "win32")
    monkeypatch.setattr(
        process_snapshot_module.sys,
        "getwindowsversion",
        lambda: SimpleNamespace(major=10, minor=0),
        raising=False,
    )
    monkeypatch.setattr(
        process_snapshot_module.ctypes,
        "WinDLL",
        lambda _name: fake_ntdll,
        raising=False,
    )

    records = process_snapshot_module.query_windows_process_records()

    assert records is not None
    assert [record.pid for record in records] == [123]
    assert records[0].name == "svc.exe"
    assert len(seen_sizes) == 2
    assert seen_sizes[1] > seen_sizes[0]


@_WINDOWS_X64_ONLY
def test_query_windows_process_records_returns_none_on_query_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fake_query(info_class, buffer, size, returned_ptr):
        return -1073741823  # STATUS_UNSUCCESSFUL

    fake_ntdll = SimpleNamespace(NtQuerySystemInformation=_fake_query)
    monkeypatch.setattr(process_snapshot_module.sys, "platform", "win32")
    monkeypatch.setattr(
        process_snapshot_module.sys,
        "getwindowsversion",
        lambda: SimpleNamespace(major=10, minor=0),
        raising=False,
    )
    monkeypatch.setattr(
        process_snapshot_module.ctypes,
        "WinDLL",
        lambda _name: fake_ntdll,
        raising=False,
    )

    assert process_snapshot_module.query_windows_process_records() is None


@_WINDOWS_X64_ONLY
def test_collect_prefers_windows_native_path_on_win32(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    native_entry = ProcessSnapshotEntry(
        pid=42,
        name="native.exe",
        username="DOMAIN\\worker",
        status="running",
        cpu_percent=0.0,
        memory_percent=1.0,
        virtual_memory_bytes=2,
    )

    class _WindowsService(_FixedLimitsService):
        def _collect_from_windows(self, sampled_at: float, cpu_count: int, total_memory: int):
            return [native_entry]

        def _collect_from_proc(self, sampled_at: float, cpu_count: int, total_memory: int):
            raise AssertionError("Windows 快路径可用时不应再扫描 /proc")

    monkeypatch.setattr(process_snapshot_module.sys, "platform", "win32")
    service = _WindowsService(proc_root="/definitely-missing-proc")

    entries = service.get_snapshot(max_age_seconds=0.0)

    assert entries == (native_entry,)


class _FakeSnapshotService:
    """返回固定条目的快照服务替身。"""

    def get_snapshot(self, *, max_age_seconds: float = 0.0) -> tuple[ProcessSnapshotEntry, ...]:
        assert max_age_seconds >= 0
        return (
            ProcessSnapshotEntry(
                pid=321,
                name="python3",
                username="worker",
                status="running",
                cpu_percent=12.5,
                memory_percent=3.0,
                virtual_memory_bytes=2048,
            ),
        )


@pytest.mark.asyncio
async def test_stream_process_list_with_zero_interval_sends_single_frame(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Stream:
        def __init__(self) -> None:
            self.sent: list[process_pb2.ProcessListSnapshot] = []

        async def recv_message(self) -> process_pb2.StreamProcessListRequest:
            return process_pb2.StreamProcessListRequest(interval_seconds=0)

        async def send_message(self, message: process_pb2.ProcessListSnapshot) -> None:
            self.sent.append(message)

    monkeypatch.setattr(process_handler, "_SNAPSHOT_SERVICE", _FakeSnapshotService())
    stream = _Stream()

    await asyncio.wait_for(process_handler.stream_process_list(stream), timeout=2)

    assert len(stream.sent) == 1
    assert stream.sent[0].process_list[0].pid == 321
    assert stream.sent[0].process_list[0].cpu_percent == 12.5


class _InvalidatingSnapshotService:
    """记录是否收到缓存失效通知的快照服务替身。"""

    def __init__(self) -> None:
        self.invalidated = False

    def invalidate(self) -> None:
        self.invalidated = True


@pytest.mark.asyncio
async def test_kill_process_invalidates_snapshot_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Stream:
        def __init__(self) -> None:
            self.sent: list[object] = []

        async def recv_message(self) -> process_pb2.KillProcessRequest:
            return process_pb2.KillProcessRequest(pid=4321, tree_mode=True)

        async def send_message(self, message: object) -> None:
            self.sent.append(message)

    async def _noop_kill(pid: int, tree_mode: bool) -> None:
        assert pid == 4321
        assert tree_mode is True

    service = _InvalidatingSnapshotService()
    monkeypatch.setattr(process_handler, "_SNAPSHOT_SERVICE", service)
    monkeypatch.setattr(process_handler, "kill_process", _noop_kill)
    stream = _Stream()

    await asyncio.wait_for(process_handler.kill_process_rpc(stream), timeout=2)

    assert service.invalidated is True
    assert len(stream.sent) == 1
