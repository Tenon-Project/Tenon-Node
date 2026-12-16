"""TerminalService — self-contained terminal session management.

Manages SSH (Paramiko) sessions on Unix and WinPTY sessions on Windows.
Records terminal output to local files under data/terminal_record/.
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
import sys
import uuid
from threading import Thread
from time import sleep

if sys.platform == "win32":
    from winpty import PTY as WinPty
else:
    import paramiko

from utils.logger import logger
from utils.security import DISABLED_SSH_ALGORITHMS, coerce_int, safe_data_dir, safe_join


MAX_TERMINAL_SESSIONS = 8
MAX_TERMINAL_RECORD_BYTES = 20 * 1024 * 1024


def _is_loopback_host(host: str) -> bool:
    host = str(host or "").strip().rstrip(".")
    if not host or len(host) > 255 or any(ch.isspace() for ch in host) or "/" in host or "\\" in host:
        return False
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False
    addresses = {item[4][0] for item in infos if item and item[4]}
    return bool(addresses) and all(ipaddress.ip_address(address).is_loopback for address in addresses)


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
        host: str,
        port: int,
        username: str,
        password: str,
        allow_unknown_host: bool = False,
        allow_pivot: bool = False,
    ) -> tuple[str, bool]:
        if len(self._sessions) >= MAX_TERMINAL_SESSIONS:
            logger.warning("终端会话数量已达上限")
            return "", False
        child = None
        login_status = False
        if sys.platform != "win32":
            child = self._ssh_connect(host, port, username, password, allow_unknown_host, allow_pivot)
            if child is False:
                logger.warning("终端登录失败")
            else:
                login_status = True
        else:
            win32_terminal = WinPty(cols=80, rows=25)
            win32_terminal.spawn("C:\\windows\\system32\\WindowsPowerShell\\v1.0\\powershell.exe")
            child = win32_terminal
            login_status = True

        session_uuid = str(uuid.uuid4())
        if login_status:
            self._sessions[session_uuid] = child
            logger.debug(f"create session uuid: {session_uuid}")
        else:
            del child
        return session_uuid, login_status

    def _ssh_connect(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        allow_unknown_host: bool,
        allow_pivot: bool = False,
    ):
        if not _is_loopback_host(host) and not allow_pivot:
            logger.warning(f"拒绝连接非本机 SSH 目标: {host}")
            return False
        port = coerce_int(port, 22, minimum=1, maximum=65535)
        client = paramiko.SSHClient()
        known_hosts = safe_join(safe_data_dir("ssh", create=True), "known_hosts")
        open(known_hosts, "a", encoding="utf-8").close()
        client.load_host_keys(str(known_hosts))
        client.set_missing_host_key_policy(
            paramiko.AutoAddPolicy() if allow_unknown_host else paramiko.RejectPolicy()
        )
        try:
            client.connect(
                host,
                port,
                username,
                password,
                disabled_algorithms=DISABLED_SSH_ALGORITHMS,
            )
            client.save_host_keys(str(known_hosts))
            channel = client.invoke_shell()
            return channel
        except Exception as e:
            logger.error(f"SSH连接失败: {e}")
            try:
                client.close()
            except Exception:
                pass
            return False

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
        async def _send(ws, data):
            await ws.websocket_send_json({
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
                        if session.recv_ready():
                            try:
                                output = session.recv(1024).decode("utf-8", errors="replace")
                            except Exception as e:
                                logger.error(f"[Session: {session_id}] Get terminal output error! {e}")
                    else:
                        try:
                            output = session.read()
                        except (EOFError, OSError):
                            break
                        # pywinpty 在子进程退出后 read() 返回空串而不抛异常；
                        # 若不显式判定 EOF，线程会永久空转并占用会话名额。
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
                if sys.platform == "win32":
                    # 子进程自然退出后读取线程自行收尾，释放会话名额。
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
