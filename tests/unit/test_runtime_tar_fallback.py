"""插件运行时 tar 解包在无 ``tarfile.data_filter`` 环境下的安全等价性。"""
from __future__ import annotations

import io
import tarfile

import pytest

from node_agent.plugins.runtime_port import NodePluginRuntimePort
from utils.security import SecurityError


def _member(name: str, *, mode: int = 0o644, type_: bytes = tarfile.REGTYPE) -> tarfile.TarInfo:
    """构造最小 tar 成员。"""
    info = tarfile.TarInfo(name)
    info.type = type_
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    return info


def test_sanitize_tar_members_matches_data_filter_mode_rules() -> None:
    """高位权限被剥离、去 group/other 写位、属主信息被清空。"""
    sanitized = NodePluginRuntimePort._sanitize_tar_members([
        _member("bin/run", mode=0o4755),
        _member("data.txt", mode=0o666),
        _member("dir", mode=0o1777, type_=tarfile.DIRTYPE),
    ])

    run, data, directory = sanitized
    assert run.mode == 0o755
    assert data.mode == 0o644
    # Python 3.10 的 extractall 会对目录执行 chmod，mode 不能为 None。
    assert directory.mode == 0o755
    assert all(item.uid is None and item.gid is None for item in sanitized)
    assert all(item.uname is None and item.gname is None for item in sanitized)


def test_sanitize_tar_members_rejects_special_files() -> None:
    """设备/FIFO 等特殊成员必须拒绝，不能落到宿主文件系统。"""
    with pytest.raises(SecurityError):
        NodePluginRuntimePort._sanitize_tar_members([
            _member("dev/null", type_=tarfile.CHRTYPE),
        ])


def test_sanitize_tar_members_clears_exec_for_non_executable_file() -> None:
    """没有用户执行位的文件清掉全部执行位，与 data filter 一致。"""
    sanitized = NodePluginRuntimePort._sanitize_tar_members([
        _member("script.sh", mode=0o011),
    ])

    assert sanitized[0].mode == 0o600


@pytest.mark.filterwarnings(
    "ignore:Python 3.14 will, by default, filter extracted tar archives:DeprecationWarning"
)
def test_extract_without_data_filter_handles_directories_and_files(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """无 data_filter 的 Python 3.10 也必须能真实解包含目录/文件/链接的 tar。"""
    monkeypatch.delattr(tarfile, "data_filter", raising=False)
    monkeypatch.delattr(tarfile, "FilterError", raising=False)
    archive_path = tmp_path / "bundle.tar"
    with tarfile.open(archive_path, "w") as archive:
        directory = _member("pkg/", mode=0o1777, type_=tarfile.DIRTYPE)
        archive.addfile(directory)
        payload = b"print('ok')\n"
        file_info = _member("pkg/main.py", mode=0o4755)
        file_info.size = len(payload)
        archive.addfile(file_info, io.BytesIO(payload))
        link = _member("pkg/current", type_=tarfile.SYMTYPE)
        link.linkname = "main.py"
        archive.addfile(link)
    target = tmp_path / "out"
    target.mkdir()

    NodePluginRuntimePort._extract_tar_into(
        object.__new__(NodePluginRuntimePort),
        archive_path,
        target,
        allow_links=True,
    )

    assert (target / "pkg" / "main.py").read_bytes() == b"print('ok')\n"
    assert (target / "pkg" / "current").is_symlink()

