"""TerminalService — self-contained local PTY terminal session management.

Manages native local PTY sessions on Unix (pty + termios + subprocess) and
WinPTY sessions on Windows, with zero dependency on sshd or SSH credentials.
Records terminal output to local files under data/terminal_record/.
"""
from __future__ import annotations

import asyncio
import contextlib
import os
import select
import signal
import struct
import subprocess
import sys
import uuid
from threading import Thread
from time import sleep

if sys.platform == "win32":
    from winpty import PTY as WinPty
else:
    import fcntl
    import pty
    import pwd
    import termios

from utils.logger import logger
from utils.security import coerce_int, safe_data_dir, safe_join


MAX_TERMINAL_SESSIONS = 8
MAX_TERMINAL_RECORD_BYTES = 20 * 1024 * 1024


class _UnixPtySession:
    """基于 POSIX PTY 的原生本机交互终端会话，不依赖 sshd。"""

    def __init__(self, master_fd: int, proc: subprocess.Popen[bytes]) -> None:
        self.master_fd = master_fd
        self.proc = proc
        self._closed = False

    def send(self, data: str) -> None:
        if self._closed or self.master_fd < 0:
            return
        os.write(self.master_fd, data.encode("utf-8", errors="replace"))

    def resize_pty(self, cols: int, rows: int) -> None:
        if self._closed or self.master_fd < 0:
            return
        winsize = struct.pack("HHHH", rows, cols, 0, 0)
        with contextlib.suppress(OSError):
            fcntl.ioctl(self.master_fd, termios.TIOCSWINSZ, winsize)
        if self.proc.poll() is None:
            with contextlib.suppress(ProcessLookupError, OSError):
                os.killpg(self.proc.pid, signal.SIGWINCH)

    def read_chunk(self, timeout: float = 0.05) -> tuple[str, bool]:
        """返回 (output, eof)。"""
        if self._closed or self.master_fd < 0:
            return "", True
        try:
            ready, _, _ = select.select([self.master_fd], [], [], timeout)
        except (OSError, ValueError):
            return "", True
        if not ready:
            return "", self.proc.poll() is not None
        try:
            raw = os.read(self.master_fd, 4096)
        except OSError:
            return "", True
        if not raw:
            return "", True
        return raw.decode("utf-8", errors="replace"), False

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        fd = self.master_fd
        self.master_fd = -1
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if self.proc.poll() is None:
            with contextlib.suppress(ProcessLookupError, OSError):
                os.killpg(self.proc.pid, signal.SIGHUP)
            try:
                self.proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError, OSError):
                    os.killpg(self.proc.pid, signal.SIGKILL)
                with contextlib.suppress(Exception):
                    self.proc.wait(timeout=1.0)


_DEFAULT_ALLOWED_SHELLS = frozenset({
    "/bin/sh",
    "/bin/bash",
    "/bin/zsh",
    "/bin/dash",
    "/bin/ash",
    "/usr/bin/sh",
    "/usr/bin/bash",
    "/usr/bin/zsh",
    "/usr/bin/fish",
})


def _allowed_unix_shells() -> set[str]:
    shells = set(_DEFAULT_ALLOWED_SHELLS)
    try:
        with open("/etc/shells", "r", encoding="utf-8") as handle:
            for raw in handle:
                line = raw.strip()
                if line and not line.startswith("#") and os.path.isabs(line):
                    shells.add(line)
    except OSError:
        pass
    return shells


def _resolve_unix_shell_and_env(
    username: str = "",
    requested_shell: str = "",
) -> tuple[list[str], dict[str, str], str, object | None]:
    """解析本机 Shell、环境变量、工作目录与可选降权 preexec 钩子。"""
    target_user = str(username or "").strip()
    env = dict(os.environ)
    env["TERM"] = "xterm-256color"
    env.setdefault("LANG", "C.UTF-8")

    pw = None
    if target_user:
        pw = pwd.getpwnam(target_user)
    else:
        with contextlib.suppress(KeyError):
            pw = pwd.getpwuid(os.geteuid())

    custom_shell = str(requested_shell or "").strip()
    if custom_shell:
        if not os.path.isabs(custom_shell) or ".." in custom_shell.split("/"):
            raise ValueError(f"非法 Shell 路径: {custom_shell}")
        allowed = _allowed_unix_shells()
        if custom_shell not in allowed or not os.path.isfile(custom_shell) or not os.access(custom_shell, os.X_OK):
            raise ValueError(f"不支持的本机 Shell: {custom_shell}")
        shell = custom_shell
    else:
        shell = (pw.pw_shell if pw and pw.pw_shell else "") or env.get("SHELL") or "/bin/bash"
        if not os.path.exists(shell):
            shell = "/bin/sh"
    home_dir = (pw.pw_dir if pw and pw.pw_dir and os.path.isdir(pw.pw_dir) else None) or os.getcwd()
    env["HOME"] = home_dir
    if pw:
        env["USER"] = pw.pw_name
        env["LOGNAME"] = pw.pw_name
    env["SHELL"] = shell

    drop_uid = pw.pw_uid if (pw and os.geteuid() == 0 and pw.pw_uid != 0) else None
    drop_gid = pw.pw_gid if drop_uid is not None else None
    drop_name = pw.pw_name if drop_uid is not None else None
    return [shell, "-l"], env, home_dir, (drop_name, drop_uid, drop_gid) if drop_uid is not None else None


def _close_terminal_handle(session: object) -> None:
    """关闭终端会话；Windows WinPTY 无 close()，需终止子进程并解阻读取。"""
    if sys.platform != "win32":
        session.close()
        return
    with contextlib.suppress(Exception):
        session.cancel_io()
    try:
        pid = int(session.pid)
    except Exception:
        return
    if pid <= 0:
        return
    import psutil

    with contextlib.suppress(Exception):
        parent = psutil.Process(pid)
        for child in parent.children(recursive=True):
            with contextlib.suppress(Exception):
                child.kill()
        parent.kill()


class TerminalService:
    def __init__(self):
        self._sessions: dict[str, object] = {}

    def create_session(
        self,
        *,
        os_user: str = "",
        username: str = "",
        shell: str = "",
        cols: int = 80,
        rows: int = 24,
    ) -> tuple[str, bool]:
        if len(self._sessions) >= MAX_TERMINAL_SESSIONS:
            logger.warning("终端会话数量已达上限")
            return "", False

        effective_user = str(os_user or username or "").strip()
        effective_shell = str(shell or "").strip()
        cols = coerce_int(cols, 80, minimum=20, maximum=300)
        rows = coerce_int(rows, 24, minimum=5, maximum=120)
        child = None
        login_status = False

        if sys.platform != "win32":
            child = self._spawn_unix_pty(
                username=effective_user,
                shell=effective_shell,
                cols=cols,
                rows=rows,
            )
            login_status = child is not None
        else:
            try:
                win32_terminal = WinPty(cols=cols, rows=rows)
                win32_terminal.spawn("C:\\windows\\system32\\WindowsPowerShell\\v1.0\\powershell.exe")
                child = win32_terminal
                login_status = True
            except Exception as exc:
                logger.error(f"启动 WinPTY 失败: {exc}")

        session_uuid = str(uuid.uuid4())
        if login_status and child is not None:
            self._sessions[session_uuid] = child
            logger.debug(f"create local pty session uuid: {session_uuid}")
            return session_uuid, True
        return "", False

    def _spawn_unix_pty(
        self,
        *,
        username: str = "",
        shell: str = "",
        cols: int = 80,
        rows: int = 24,
    ) -> _UnixPtySession | None:
        master_fd = -1
        slave_fd = -1
        try:
            argv, env, cwd, drop_identity = _resolve_unix_shell_and_env(username, requested_shell=shell)
            master_fd, slave_fd = pty.openpty()
            winsize = struct.pack("HHHH", rows, cols, 0, 0)
            with contextlib.suppress(OSError):
                fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsize)

            def _child_setup() -> None:
                os.setsid()
                with contextlib.suppress(OSError):
                    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
                if drop_identity is not None:
                    drop_name, drop_uid, drop_gid = drop_identity
                    os.initgroups(drop_name, drop_gid)
                    os.setgid(drop_gid)
                    os.setuid(drop_uid)

            proc = subprocess.Popen(
                argv,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                cwd=cwd,
                env=env,
                preexec_fn=_child_setup,
                close_fds=True,
            )
            os.close(slave_fd)
            slave_fd = -1
            return _UnixPtySession(master_fd, proc)
        except Exception as exc:
            logger.error(f"启动本机 PTY 终端失败: {exc}")
            if slave_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(slave_fd)
            if master_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(master_fd)
            return None

    def close_session(self, session_id: str) -> None:
        if session_id in self._sessions:
            session = self._sessions.pop(session_id)
            try:
                _close_terminal_handle(session)
            except Exception as e:
                logger.warning(f"[{session_id}]关闭终端会话异常: {e}")
        else:
            logger.warning(f"[{session_id}]终端会话不存在")

    def send_command(self, session_id: str, command: str) -> None:
        if session_id not in self._sessions:
            logger.warning(f"[{session_id}]终端会话不存在")
            return
        if not isinstance(command, str):
            logger.warning(f"[{session_id}]终端输入非法")
            return
        if sys.platform != "win32":
            self._sessions[session_id].send(command)
        else:
            self._sessions[session_id].write(command)

    def resize(self, session_id: str, cols: int, rows: int) -> None:
        if session_id not in self._sessions:
            logger.warning(f"[{session_id}]终端会话不存在")
            return
        cols = coerce_int(cols, 80, minimum=20, maximum=300)
        rows = coerce_int(rows, 25, minimum=5, maximum=120)
        if sys.platform != "win32":
            self._sessions[session_id].resize_pty(cols, rows)
        else:
            self._sessions[session_id].set_size(cols, rows)

    def terminal_output(self, session_id: str, ws) -> None:
        async def _send(ws_bridge, data: str):
            await ws_bridge.websocket_send_json({
                "action": "terminal:output",
                "data": {"uuid": session_id, "output": data},
            })

        if session_id not in self._sessions:
            raise RuntimeError("终端会话不存在")

        def _read_loop():
            base_path = safe_data_dir("terminal_record", create=True)
            fd = open(safe_join(base_path, session_id + ".txt"), "w+", encoding="utf-8")
            try:
                while True:
                    session = self._sessions.get(session_id)
                    if session is None:
                        break
                    output = ""
                    if sys.platform != "win32":
                        output, eof = session.read_chunk(timeout=0.05)
                        if output:
                            if fd.tell() < MAX_TERMINAL_RECORD_BYTES:
                                fd.write(output)
                            asyncio.run(_send(ws, output))
                        if eof:
                            break
                    else:
                        try:
                            output = session.read()
                        except (EOFError, OSError):
                            break
                        if (
                            not output
                            and hasattr(session, "iseof")
                            and hasattr(session, "isalive")
                            and (session.iseof() or not session.isalive())
                        ):
                            break
                        if output:
                            if fd.tell() < MAX_TERMINAL_RECORD_BYTES:
                                fd.write(output)
                            asyncio.run(_send(ws, output))
                        else:
                            sleep(0.02)
            finally:
                fd.close()
                dead = self._sessions.pop(session_id, None)
                if dead is not None:
                    with contextlib.suppress(Exception):
                        _close_terminal_handle(dead)
            logger.debug(f"session {session_id} get output stop")

        thread = Thread(target=_read_loop, daemon=True)
        thread.start()

    def get_session_list(self):
        return list(self._sessions.keys())

    def get_session(self, session_id: str):
        return self._sessions.get(session_id)

    def has_session(self, session_id: str) -> bool:
        return session_id in self._sessions

    def close(self) -> None:
        for session_id in list(self._sessions.keys()):
            self.close_session(session_id)
