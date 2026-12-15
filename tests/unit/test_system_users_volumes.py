"""有界磁盘卷的数据保留、中断恢复与命令边界测试。"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from node_agent.services.system_users.contracts import SystemUserError
from node_agent.services.system_users.volumes import BoundedVolumeManager


@pytest.fixture
def volume(tmp_path, monkeypatch):
    """以临时目录模拟挂载，保留真实文件复制和恢复行为。"""
    manager = BoundedVolumeManager(tmp_path, "macos")
    mounts = set()
    monkeypatch.setattr("node_agent.services.system_users.volumes.os.path.ismount", lambda path: Path(path) in mounts)
    monkeypatch.setattr(manager, "_create", lambda state, limit: manager._image(state).write_bytes(b"image"))

    def attach(state, path, *, initialize):
        mounts.add(path)

    def detach(state, path):
        if path in mounts:
            for entry in path.iterdir():
                if entry.is_dir() and not entry.is_symlink():
                    shutil.rmtree(entry)
                else:
                    entry.unlink()
            mounts.remove(path)

    monkeypatch.setattr(manager, "_attach", attach)
    monkeypatch.setattr(manager, "_detach", detach)
    path = tmp_path / "owner" / "workload" / "job" / "workspace"
    path.mkdir(parents=True)
    (path / "checkpoint").write_text("important data")
    return manager, path, mounts


def test_volume_copy_keeps_existing_data_and_limit(volume) -> None:
    """容量卷挂载后原有训练文件保持可用，重复申请不重建镜像。"""
    manager, path, mounts = volume
    manager.apply(path, 128 * 1024**2)
    assert (path / "checkpoint").read_text() == "important data"
    assert path in mounts
    data = json.loads((manager._state(path) / "state.json").read_text())
    assert data["quota_bytes"] == 128 * 1024**2 and data["stage"] == "ready"
    (path / "checkpoint").write_text("new progress")
    manager.apply(path, 128 * 1024**2)
    assert (path / "checkpoint").read_text() == "new progress"


def test_linux_growth_resumes_without_recreating_image(volume, monkeypatch) -> None:
    manager, path, mounts = volume
    manager.platform = "linux"
    unit = 1024**2
    manager.apply(path, 16 * unit)
    state = manager._state(path)
    image = manager._image(state)
    with image.open("r+b") as stream:
        stream.truncate(16 * unit)
    monkeypatch.setattr(shutil, "which", lambda command: command)
    commands = []

    def run(argv):
        commands.append(argv[0])
        if commands == ["e2fsck", "resize2fs"]:
            raise SystemUserError("operation_failed", "interrupted")

    monkeypatch.setattr(manager, "_run", run)
    with pytest.raises(SystemUserError, match="interrupted"):
        manager.apply(path, 32 * unit)
    assert path not in mounts and manager._read(state, path)["grow_to"] == 32 * unit
    manager.restore_all()
    assert path in mounts and manager._read(state, path)["quota_bytes"] == 32 * unit
    assert commands == ["e2fsck", "resize2fs"] * 2
    with pytest.raises(SystemUserError, match="缩容"):
        manager.apply(path, 16 * unit)
    assert image.stat().st_size == 32 * unit
    with image.open("rb") as stream:
        assert stream.read(5) == b"image"


def test_interrupted_copy_preserves_original_for_cleanup(volume, monkeypatch) -> None:
    """迁移失败后原数据仍有恢复副本，清理能还原未完成的迁移。"""
    manager, path, mounts = volume
    copy = shutil.copytree

    def fail(*args, **kwargs):
        (path / "partial").write_text("partial")
        raise OSError("volume full")

    monkeypatch.setattr("node_agent.services.system_users.volumes.shutil.copytree", fail)
    with pytest.raises(OSError, match="volume full"):
        manager.apply(path, 128 * 1024**2)
    state = manager._state(path)
    assert (state / "source" / "checkpoint").read_text() == "important data"
    monkeypatch.setattr("node_agent.services.system_users.volumes.shutil.copytree", copy)
    manager.release(path.parent)
    assert (path / "checkpoint").read_text() == "important data"
    assert not (path / "partial").exists()
    assert not state.exists() and not mounts


def test_linux_workload_release_retries_busy_mount_once_detached(volume, monkeypatch) -> None:
    manager, path, mounts = volume
    manager.platform = "linux"
    manager.apply(path, 128 * 1024**2)
    state = manager._state(path)
    calls = []

    def run(command):
        calls.append(command)
        if len(calls) == 2:
            mounts.remove(path)

    monkeypatch.setattr(manager, "_run", run)
    monkeypatch.setattr(manager, "_detach", BoundedVolumeManager._detach.__get__(manager))
    with pytest.raises(SystemUserError, match="配额卷仍被占用"):
        manager.release(path.parent)
    assert manager._image(state).exists()
    manager.release(path.parent)
    manager.release(path.parent)
    assert calls == [("umount", "--", str(path))] * 2
    assert not state.exists()


def test_detach_failure_keeps_volume_record(volume, monkeypatch) -> None:
    """卸载失败不能删除镜像或恢复日志。"""
    manager, path, _mounts = volume
    manager.apply(path, 128 * 1024**2)
    state = manager._state(path)

    def fail(*args):
        raise SystemUserError("operation_failed", "busy")

    monkeypatch.setattr(manager, "_detach", fail)
    with pytest.raises(SystemUserError, match="busy"):
        manager.release(path.parent)
    assert manager._image(state).exists()
    assert (state / "state.json").exists()
    assert (path / "checkpoint").read_text() == "important data"


def test_volume_rejects_link_and_other_root(tmp_path) -> None:
    """路径替换与跨根目录不得触发任何平台命令。"""
    root = tmp_path / "managed"
    root.mkdir()
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    (root / "link").symlink_to(foreign, target_is_directory=True)
    manager = BoundedVolumeManager(root, "macos")
    for path in (root / "link", foreign):
        with pytest.raises(SystemUserError) as error:
            manager.apply(path, 128 * 1024**2)
        assert error.value.code == "permission_denied"
    assert not manager.state_root.exists()


def test_mac_attach_requires_verified_mount(tmp_path, monkeypatch) -> None:
    """即使命令退出为零，没有指定挂载点也不得宣称执行成功。"""
    manager = BoundedVolumeManager(tmp_path, "macos")
    monkeypatch.setattr(manager, "_run", lambda *a, **k: b"<?xml version='1.0'?><plist version='1.0'><dict><key>system-entities</key><array/></dict></plist>")
    with pytest.raises(SystemUserError, match="没有挂载"):
        manager._attach(tmp_path, tmp_path / "target", initialize=True)


def test_windows_reattach_does_not_format(tmp_path, monkeypatch) -> None:
    """恢复既有VHD只选已有分区，不能重新格式化。"""
    manager = BoundedVolumeManager(tmp_path, "windows")
    commands = []
    monkeypatch.setattr(manager, "_diskpart", lambda batch: commands.extend(batch))
    monkeypatch.setattr("node_agent.services.system_users.volumes.os.path.ismount", lambda path: True)
    manager._attach(tmp_path, tmp_path / "target", initialize=False)
    assert "select partition 1" in commands
    assert not any(command.startswith(("format", "create partition")) for command in commands)
    assert not any("noerr" in command for command in commands)


@pytest.mark.parametrize("unsafe", ['C:\\bad"\nformat fs=ntfs', 'C:\\bad\0path'])
def test_windows_script_path_injection_rejected(unsafe) -> None:
    """DiskPart脚本中的路径不允许引号或控制字符。"""
    with pytest.raises(SystemUserError):
        BoundedVolumeManager._quoted(Path(unsafe))
