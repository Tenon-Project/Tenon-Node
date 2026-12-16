import os

import pytest

from node_agent.services import workload_files
from node_agent.services.workload_files import _open_regular_file, _path
from utils.security import SecurityError


@pytest.mark.parametrize("path", ["../escaped", "/absolute", "sub//file", "sub/../file", "sub/*.bin", "C:\\file"])
def test_workload_files_reject_ambiguous_paths(path):
    with pytest.raises(SecurityError):
        _path(path)


def test_workload_files_reject_windows_reserved_names(monkeypatch):
    """Windows 保留设备名与尾随点/空格会被系统解析成别的对象，必须拒绝。"""
    monkeypatch.setattr(workload_files.os, "name", "nt")
    for path in ("CON", "sub/nul.txt", "com1", "LPT9.log", "trailing.", "trailing "):
        with pytest.raises(SecurityError):
            _path(path)
    assert _path("normal/file.txt") == ("normal", "file.txt")


def test_output_listing_is_scoped_and_does_not_follow_links(tmp_path):
    from node_agent.services.workload_files import _list_output_files

    assert _list_output_files(tmp_path, ("out",)) == []
    directory = tmp_path / "out" / "run"
    directory.mkdir(parents=True)
    (directory / "metric").write_bytes(b"123")
    (directory / "link").symlink_to(tmp_path, target_is_directory=True)
    assert _list_output_files(tmp_path, ("out",)) == [{"path": "run/metric", "size_bytes": 3}]
    with pytest.raises(OSError):
        _list_output_files(tmp_path, ("out", "run", "link"))


def test_output_directory_pattern_requires_one_real_directory(tmp_path):
    from node_agent.services.workload_files import _output_path

    parts = _output_path("run_*/best.pt")
    (tmp_path / "run_link").symlink_to(tmp_path.parent, target_is_directory=True)
    with pytest.raises(FileNotFoundError), _open_regular_file(tmp_path, parts):
        pytest.fail("link matched")
    (tmp_path / "run_001").mkdir()
    (tmp_path / "run_001/best.pt").write_bytes(b"model")
    with _open_regular_file(tmp_path, parts) as (stream, size):
        assert size == 5 and stream.read() == b"model"
    (tmp_path / "run_002").mkdir()
    with pytest.raises(SecurityError), _open_regular_file(tmp_path, parts):
        pytest.fail("ambiguous match")
    for value in ("../*/best.pt", "run_*/*.pt", "run_*/../file", "**/best.pt"):
        with pytest.raises(SecurityError):
            _output_path(value)


def test_workload_file_opens_only_regular_files_without_links(tmp_path):
    root = tmp_path / "workload"
    outputs = root / "outputs"
    outputs.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "file"
    secret.write_bytes(b"outside the workload")
    (outputs / "real").write_bytes(b"artifact")
    (outputs / "symlink").symlink_to(secret)
    (outputs / "redirect").symlink_to(outside, target_is_directory=True)
    os.link(secret, outputs / "hardlink")
    with _open_regular_file(root, ("outputs", "real")) as (stream, size):
        assert size == 8
        assert stream.read() == b"artifact"
    for parts in (("outputs", "symlink"), ("outputs", "redirect", "file"), ("outputs", "hardlink")):
        with pytest.raises((OSError, SecurityError)):
            with _open_regular_file(root, parts):
                pytest.fail("linked file was opened")
