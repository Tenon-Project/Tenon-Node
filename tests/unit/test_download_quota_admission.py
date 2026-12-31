"""节点批量下载的存储准入、取消与事件循环回归。"""
from __future__ import annotations

import asyncio
import hashlib
import shutil
import threading
from pathlib import Path

import pytest

from node_agent.plugins import owner_cache_policy
from node_agent.plugins.runtime_port import NodePluginRuntimePort
from node_agent.services import workload_files
from node_agent.services.system_storage import data_root
from utils.security import SecurityError


class _Websocket:
    """测试所需的最小上行边界。"""

    async def websocket_send_json(self, payload: dict[str, object]) -> None:
        """本测试不使用上行消息。"""


@pytest.fixture
def admission_port(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """使用真实 Port 和写租约，仅替换网络文件输入。"""
    config = {"plugin_runtime": {"node_quota_gb": 0, "min_free_percent": 0}}
    port = NodePluginRuntimePort(
        plugin_id="quota-test",
        websocket=_Websocket(),
        config_getter=lambda: config,
        permissions=("runtime.workspace", "runtime.artifact.download"),
        capabilities=("workspace", "artifact.download"),
        root=tmp_path,
    )
    content = b"verified dataset"
    files = [{"path": "data.bin", "size_bytes": len(content),
              "sha256": hashlib.sha256(content).hexdigest(),
              "presigned_url": "https://example.invalid/data.bin"}]
    calls: list[Path] = []

    async def download(target: Path, entries: list, *, config_getter=None) -> None:
        """替代网络传输，但使用真实工作负载路径与落盘。"""
        assert (target.parent / data_root.WRITING_MARKER_NAME).exists()
        assert entries == files
        calls.append(target)
        target.mkdir(parents=True, exist_ok=True)
        (target / "data.bin").write_bytes(content)

    monkeypatch.setattr(workload_files, "download_workload_files", download)
    yield port, config, files, calls
    asyncio.run(port.close())


def test_unlimited_download_does_not_measure_usage(admission_port, monkeypatch: pytest.MonkeyPatch) -> None:
    """不限额的下载不读数据根或缓存逻辑用量。"""
    port, _config, files, calls = admission_port
    # 下载目标在 data root 下；独立 cache 的计量同样不能执行。
    port._cache_policy = owner_cache_policy.OwnerCachePolicy(
        "quota-test", port._root.parent.parent / "dedicated", 24, 4, 0, False,
    )

    def forbidden(_path: object) -> int:
        pytest.fail("unlimited admission scanned logical usage")

    monkeypatch.setattr(data_root, "_tree_size", forbidden)
    monkeypatch.setattr(owner_cache_policy, "managed_bytes", forbidden)
    asyncio.run(port.download_files(workload_id="job", directory="inputs", files=files))
    assert len(calls) == 1
    assert (calls[0] / "data.bin").read_bytes() == b"verified dataset"


@pytest.mark.parametrize("free,min_free", [(4, 0), (100, 100)])
def test_unlimited_download_rejects_insufficient_space(
    admission_port, monkeypatch: pytest.MonkeyPatch, free: int, min_free: int,
) -> None:
    """不限额也必须检查物理空间和配置的最小剩余百分比。"""
    port, config, files, calls = admission_port
    config["plugin_runtime"]["min_free_percent"] = min_free
    usage_type = type(shutil.disk_usage(port._root.parent))
    monkeypatch.setattr(shutil, "disk_usage", lambda _path: usage_type(1000, 1000 - free, free))
    with pytest.raises(SecurityError, match="节点存储配额不足"):
        asyncio.run(port.download_files(workload_id="job", directory="inputs", files=files))
    assert not calls
    assert not (port._root / "workload" / "job" / data_root.WRITING_MARKER_NAME).exists()


def test_finite_download_measures_root_and_dedicated_cache(admission_port, monkeypatch: pytest.MonkeyPatch) -> None:
    """有限额仍计量真实数据根和独立缓存。"""
    port, config, files, calls = admission_port
    config["plugin_runtime"]["node_quota_gb"] = 1
    existing = port._root / "existing"
    with existing.open("wb") as stream:
        stream.truncate(1024 ** 3 - 64)
    port._cache_policy = owner_cache_policy.OwnerCachePolicy(
        "quota-test", port._root.parent.parent / "dedicated", 24, 4, 0, False,
    )
    # 刚好使总逻辑空间不足；读取真实 data root（稀疏文件不占真实 1 GiB）。
    monkeypatch.setattr(owner_cache_policy, "managed_bytes", lambda _policy: 64)
    with pytest.raises(SecurityError, match="quota_exceeded"):
        asyncio.run(port.download_files(workload_id="job", directory="inputs", files=files))
    assert not calls


def test_finite_download_scan_does_not_block_event_loop(admission_port, monkeypatch: pytest.MonkeyPatch) -> None:
    """有限额慢计量不占用节点事件循环，并保持写标记。"""
    port, config, files, calls = admission_port
    config["plugin_runtime"]["node_quota_gb"] = 1
    loop_thread = threading.get_ident()
    real_size = data_root._tree_size
    scanned: list[int] = []

    def counted(path: Path) -> int:
        scanned.append(threading.get_ident())
        assert (port._root / "workload" / "job" / data_root.WRITING_MARKER_NAME).exists()
        return real_size(path)

    monkeypatch.setattr(data_root, "_tree_size", counted)

    async def scenario() -> None:
        await port.download_files(workload_id="job", directory="inputs", files=files)

    asyncio.run(scenario())
    assert len(calls) == 1
    assert scanned and all(thread != loop_thread for thread in scanned)


def test_cancelled_scan_holds_write_protection_until_thread_exits(
    admission_port, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """取消慢扫描时没有数据写入，而且不会提前释放资源标记。"""
    port, config, files, calls = admission_port
    config["plugin_runtime"]["node_quota_gb"] = 1
    started = threading.Event()
    stopped = threading.Event()
    real_size = data_root._tree_size
    marker = port._root / "workload" / "job" / data_root.WRITING_MARKER_NAME

    def paused_size(path: Path) -> int:
        started.set()
        assert stopped.wait(5), "test did not release the simulated slow filesystem"
        assert marker.exists()
        return real_size(path)

    monkeypatch.setattr(data_root, "_tree_size", paused_size)

    async def scenario() -> None:
        task = asyncio.create_task(port.download_files(
            workload_id="job", directory="inputs", files=files,
        ))
        try:
            assert await asyncio.to_thread(started.wait, 2)
            task.cancel()
            await asyncio.sleep(0)
            assert marker.exists()
            assert not task.done()
            task.cancel()
            await asyncio.sleep(0)
            assert marker.exists()
            assert not task.done()
        finally:
            stopped.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not marker.exists()

    asyncio.run(scenario())
    assert not calls
    # The canceled operation held no lock after completion.
    from node_agent.services.system_storage.gate import acquire_switch, release_switch
    switch = acquire_switch(port._root.parent, request_id="after-cancel")
    assert switch is not None
    release_switch(port._root.parent, request_id="after-cancel")
    switch.release()


def test_unlimited_explicit_usage_still_reports_bytes(tmp_path: Path) -> None:
    """显示用量的旧接口仍准确统计不限额数据。"""
    (tmp_path / "sample").write_bytes(b"before")
    guard = data_root.QuotaGuard(root=tmp_path, quota_bytes=0, min_free_percent=0)
    assert guard.check(0)["used_bytes"] == 6
    assert guard.check_admission(0)["allowed"] is True


def test_unlimited_disk_stat_error_fails_closed(
    admission_port, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IO异常时不将未知可用空间误判为无限可用。"""
    port, _config, files, calls = admission_port

    def unavailable(_path: Path) -> None:
        raise OSError("fixture disk unavailable")

    monkeypatch.setattr(shutil, "disk_usage", unavailable)
    with pytest.raises(SecurityError, match="disk_usage_unavailable"):
        asyncio.run(port.download_files(workload_id="job", directory="inputs", files=files))
    assert not calls


def test_cancelled_lease_acquisition_releases_lease_after_thread_finishes(
    admission_port, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """线程已提交但尚未获准时取消，不遗留共享锁或开始下载。"""
    from node_agent.services.system_storage.gate import WriteLease, acquire_switch, release_switch

    port, _config, files, calls = admission_port
    started = threading.Event()
    proceed = threading.Event()
    acquire = WriteLease.acquire

    def delayed(lease: WriteLease) -> None:
        started.set()
        assert proceed.wait(5)
        acquire(lease)

    monkeypatch.setattr(WriteLease, "acquire", delayed)

    async def scenario() -> None:
        task = asyncio.create_task(port.download_files(
            workload_id="job", directory="inputs", files=files,
        ))
        try:
            assert await asyncio.to_thread(started.wait, 2)
            task.cancel()
            await asyncio.sleep(0)
            assert not task.done()
        finally:
            proceed.set()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    assert not calls
    switch = acquire_switch(port._root.parent, request_id="after-acquire-cancel")
    assert switch is not None
    release_switch(port._root.parent, request_id="after-acquire-cancel")
    switch.release()
