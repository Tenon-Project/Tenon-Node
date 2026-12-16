"""终端会话关闭与读取循环的平台差异回归测试。"""
from __future__ import annotations

import sys
import time

import pytest

from node_agent.services import terminal as terminal_module


class _FakeWinPty:
    """模拟 pywinpty 3.x PTY：有 cancel_io/pid，没有 close()。"""

    def __init__(self, pid: int = 999_999) -> None:
        self.cancel_calls = 0
        self.pid = pid

    def cancel_io(self) -> None:
        self.cancel_calls += 1


def test_close_terminal_handle_uses_cancel_io_without_close(monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows WinPTY 没有 close()，关闭必须先解阻读取再按 pid 清理。"""
    monkeypatch.setattr(terminal_module.sys, "platform", "win32")
    handle = _FakeWinPty()

    terminal_module._close_terminal_handle(handle)

    assert handle.cancel_calls == 1


def test_close_terminal_handle_ignores_dead_pid(monkeypatch: pytest.MonkeyPatch) -> None:
    """pid 已不存在时关闭不得抛出（会话清理是尽力而为）。"""
    monkeypatch.setattr(terminal_module.sys, "platform", "win32")
    handle = _FakeWinPty(pid=0)

    terminal_module._close_terminal_handle(handle)

    assert handle.cancel_calls == 1


def test_close_terminal_handle_uses_close_on_posix(monkeypatch: pytest.MonkeyPatch) -> None:
    """POSIX 会话仍走原生 close()。"""
    monkeypatch.setattr(terminal_module.sys, "platform", "linux")
    closed: list[bool] = []

    class _FakeChannel:
        def close(self) -> None:
            closed.append(True)

    terminal_module._close_terminal_handle(_FakeChannel())

    assert closed == [True]


def test_read_loop_exits_and_releases_session_on_winpty_eof(monkeypatch: pytest.MonkeyPatch) -> None:
    """WinPTY 子进程退出后 read() 返回空串：读循环必须退出并释放会话名额。"""

    class _ExitedPty:
        pid = 0

        def read(self) -> str:
            return ""

        def iseof(self) -> bool:
            return True

        def isalive(self) -> bool:
            return False

        def cancel_io(self) -> None:
            return

    class _FakeWs:
        async def websocket_send_json(self, _payload: dict[str, object]) -> None:
            return

    monkeypatch.setattr(terminal_module.sys, "platform", "win32")
    service = terminal_module.TerminalService()
    service._sessions["session-1"] = _ExitedPty()

    service.terminal_output("session-1", _FakeWs())

    deadline = time.monotonic() + 2
    while time.monotonic() < deadline and service.has_session("session-1"):
        time.sleep(0.02)

    assert not service.has_session("session-1")
