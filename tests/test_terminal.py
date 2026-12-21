"""Node local PTY terminal service & RPC handler unit tests."""
from __future__ import annotations

import asyncio
import os
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from node_agent.gen.tenon_proto.tenon.node.v1 import terminal_pb2
from node_agent.rpc.handlers import terminal as terminal_rpc
from node_agent.services import terminal as terminal_service
from utils.config import DEFAULT_SAFE_CONFIG
from utils.terminal import Terminal as LegacyTerminal


def test_default_safe_config_includes_terminal_default_user() -> None:
    assert "terminal_default_user" in DEFAULT_SAFE_CONFIG
    assert DEFAULT_SAFE_CONFIG["terminal_default_user"] == ""


def test_legacy_paramiko_terminal_removed() -> None:
    with pytest.raises(RuntimeError, match="Legacy SSH Terminal has been removed"):
        LegacyTerminal()


def test_terminal_create_session_proto_has_no_ssh_fields() -> None:
    field_names = {f.name for f in terminal_pb2.TerminalCreateSession.DESCRIPTOR.fields}
    for legacy in ("host", "port", "password_encrypted", "allow_pivot"):
        assert legacy not in field_names
    assert {"index", "username", "cols", "rows", "os_user", "shell"} <= field_names


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell resolution test")
def test_resolve_unix_shell_rejects_disallowed_shell() -> None:
    with pytest.raises(ValueError):
        terminal_service._resolve_unix_shell_and_env(requested_shell="/usr/bin/python3")
    with pytest.raises(ValueError):
        terminal_service._resolve_unix_shell_and_env(requested_shell="../bin/sh")
    argv, _env, _cwd, _drop = terminal_service._resolve_unix_shell_and_env(requested_shell="/bin/sh")
    assert argv == ["/bin/sh", "-l"]


def test_terminal_service_create_session_rejects_legacy_ssh_kwargs() -> None:
    svc = terminal_service.TerminalService()
    with pytest.raises(TypeError):
        svc.create_session(host="127.0.0.1", port=22)  # type: ignore[call-arg]


def test_open_session_enforces_terminal_default_user_over_request_os_user() -> None:
    captured: dict[str, object] = {}

    class _FakeTty:
        def create_session(self, *, os_user: str = "", shell: str = "", cols: int = 80, rows: int = 24):
            captured.update({"os_user": os_user, "shell": shell, "cols": cols, "rows": rows})
            return "sess-1", True

        def terminal_output(self, _sid: str, _bridge: object) -> None:
            return None

        def close_session(self, _sid: str) -> None:
            return None

    class _FakeStream:
        def __init__(self, frames):
            self._frames = list(frames)
            self.sent = []

        def __aiter__(self):
            return self

        async def __anext__(self):
            if not self._frames:
                raise StopAsyncIteration
            return self._frames.pop(0)

        async def send_message(self, frame):
            self.sent.append(frame)

    fake_ctx = SimpleNamespace(
        services=SimpleNamespace(tty=_FakeTty()),
        safe_config=lambda: {"connect_terminal": True, "terminal_default_user": "nobody"},
    )
    frame = terminal_pb2.TerminalClientFrame(
        create_session=terminal_pb2.TerminalCreateSession(
            index="1",
            username="root",
            os_user="root",
            shell="/bin/sh",
            cols=100,
            rows=30,
        )
    )
    stream = _FakeStream([frame])

    async def _run():
        with patch.object(terminal_rpc, "get_rpc_context", return_value=fake_ctx):
            await terminal_rpc.open_session(stream)

    asyncio.run(_run())
    assert captured["os_user"] == "nobody"
    assert captured["shell"] == "/bin/sh"
    assert captured["cols"] == 100
    assert captured["rows"] == 30
    assert any(f.WhichOneof("frame") == "session_created" for f in stream.sent)


def test_open_session_ignores_panel_actor_username_when_os_user_empty() -> None:
    """Panel actor username (e.g. 'admin') must NOT be used as Linux os_user."""
    captured: dict[str, object] = {}

    class _FakeTty:
        def create_session(self, *, os_user: str = "", shell: str = "", cols: int = 80, rows: int = 24):
            captured.update({"os_user": os_user, "shell": shell})
            return "sess-2", True

        def terminal_output(self, _sid: str, _bridge: object) -> None:
            return None

        def close_session(self, _sid: str) -> None:
            return None

    class _FakeStream:
        def __init__(self, frames):
            self._frames = list(frames)
            self.sent = []

        def __aiter__(self):
            return self

        async def __anext__(self):
            if not self._frames:
                raise StopAsyncIteration
            return self._frames.pop(0)

        async def send_message(self, frame):
            self.sent.append(frame)

    fake_ctx = SimpleNamespace(
        services=SimpleNamespace(tty=_FakeTty()),
        safe_config=lambda: {"connect_terminal": True, "terminal_default_user": ""},
    )
    frame = terminal_pb2.TerminalClientFrame(
        create_session=terminal_pb2.TerminalCreateSession(
            index="1",
            username="admin",
            os_user="",
            cols=80,
            rows=24,
        )
    )
    stream = _FakeStream([frame])

    async def _run():
        with patch.object(terminal_rpc, "get_rpc_context", return_value=fake_ctx):
            await terminal_rpc.open_session(stream)

    asyncio.run(_run())
    assert captured["os_user"] == ""
    assert any(f.WhichOneof("frame") == "session_created" for f in stream.sent)
