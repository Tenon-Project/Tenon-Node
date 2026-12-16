"""日志目录不可写时的临时回退路径测试。"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from utils import logger as logger_module


def test_fallback_log_dir_uses_tempdir_and_posix_uid(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """POSIX 回退目录按 UID 隔离到临时目录。"""
    monkeypatch.setattr(logger_module.os, "name", "posix")
    monkeypatch.setattr(logger_module.os, "getuid", lambda: 1001, raising=False)
    monkeypatch.setattr(logger_module.tempfile, "gettempdir", lambda: str(tmp_path))

    result = logger_module._fallback_log_dir()

    assert result == os.path.join(str(tmp_path), "tenon-node-logs-1001")


def test_fallback_log_dir_uses_username_on_windows(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Windows 无 getuid，回退目录按 USERNAME 生成且清理非法字符。"""
    monkeypatch.setattr(logger_module.os, "name", "nt")
    monkeypatch.setattr(logger_module.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setenv("USERNAME", "corp\\user name")

    result = logger_module._fallback_log_dir()

    assert result == os.path.join(str(tmp_path), "tenon-node-logs-corp_user_name")


def test_fallback_log_dir_survives_missing_windows_username(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """USERNAME 缺失时仍返回可创建的临时目录。"""
    monkeypatch.setattr(logger_module.os, "name", "nt")
    monkeypatch.setattr(logger_module.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.delenv("USERNAME", raising=False)

    result = logger_module._fallback_log_dir()

    expected_prefix = os.path.join(str(tmp_path), "tenon-node-logs-")
    assert result.startswith(expected_prefix)
    assert len(result) > len(expected_prefix)


def test_logger_falls_back_when_primary_dir_unwritable(monkeypatch: pytest.MonkeyPatch) -> None:
    """主日志目录不可写时使用回退目录而不是给节点启动抛错。"""
    calls: list[str] = []
    warnings: list[str] = []

    monkeypatch.setenv("TENON_NODE_LOG_DIR", "/unwritable-log-dir")
    monkeypatch.setattr(logger_module, "_fallback_log_dir", lambda: "/tmp/fallback-logs")

    def fake_makedirs(path: str, exist_ok: bool = False) -> None:
        del exist_ok
        if path == "/unwritable-log-dir":
            raise PermissionError("denied")
        calls.append(path)

    added: list[str] = []

    def fake_add(sink: str, **_kwargs: object) -> int:
        added.append(sink)
        return 1

    monkeypatch.setattr(logger_module.os, "makedirs", fake_makedirs)
    monkeypatch.setattr(logger_module.logger, "add", fake_add)
    monkeypatch.setattr(logger_module.logger, "warning", warnings.append)

    logger_module._configure_file_logger()

    assert "/tmp/fallback-logs" in calls
    assert any(path.startswith("/tmp/fallback-logs") for path in added)
    assert warnings
