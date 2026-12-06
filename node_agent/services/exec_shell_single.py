"""ExecShellSingleService — P0-4 单节点签名命令执行（流式输出 + 硬超时）。

服务端 (`node:exec_shell_single`) 通过 `NodeCommandBus` 派发到节点；节点：
1. 用直接 argv 启动子进程（不走 shell；与 executeUtils 同策略复用 `utils.security`）。
2. 异步读取 stdout/stderr，按字节窗口 / 行数分块发回 `panel:exec_shell_single_output`。
3. 超时硬 kill（SIGTERM → 2s → SIGKILL），并发送 `panel:exec_shell_single_completed`。
4. 在到达 ``max_output_lines`` 时截断输出，置 ``truncated=True``。
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import os
import signal
import sys
import time
from dataclasses import dataclass

from utils.logger import logger
from utils.security import (
    SecurityError,
    build_command_argv,
    command_is_allowed,
    safe_data_dir,
    safe_join,
)


MAX_CHUNK_BYTES = 8 * 1024
FLUSH_INTERVAL_SECONDS = 0.1
FLUSH_LINE_COUNT = 50


@dataclass
class _ChunkBuffer:
    buf: bytearray
    seq: int = 0
    lines_pending: int = 0
    last_flush: float = 0.0

    def __init__(self):
        self.buf = bytearray()
        self.seq = 0
        self.lines_pending = 0
        self.last_flush = time.monotonic()


class ExecShellSingleService:
    """服务节点端 ``node:exec_shell_single`` 的单实例。"""

    def __init__(self, client, command_policy: dict | None = None):
        self._client = client
        self._command_policy = command_policy or {}
        self._processes: dict[str, asyncio.subprocess.Process] = {}

    def set_command_policy(self, command_policy: dict | None) -> None:
        self._command_policy = command_policy or {}

    async def execute(
        self,
        *,
        request_id: str,
        shell: str,
        base_path: str,
        timeout_seconds: int,
        capture_stdout: bool,
        max_output_lines: int,
    ) -> None:
        if request_id in self._processes:
            await self._send_completed(request_id, exit_code=None, error="duplicate request_id")
            return

        allowed, reason = command_is_allowed(
            shell,
            self._command_policy.get("disable_command_list"),
            bool(self._command_policy.get("strict", True)),
        )
        if not allowed:
            await self._send_completed(request_id, exit_code=-126, error=f"command rejected: {reason}")
            return

        try:
            argv = build_command_argv(shell)
        except SecurityError as exc:
            await self._send_completed(request_id, exit_code=-126, error=f"command rejected: {exc}")
            return

        try:
            cwd = self._resolve_cwd(base_path)
        except SecurityError as exc:
            await self._send_completed(request_id, exit_code=-126, error=f"base_path rejected: {exc}")
            return

        try:
            process = await asyncio.create_subprocess_exec(
                *argv,
                cwd=cwd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            logger.error(f"启动子进程失败({request_id}): {exc}")
            await self._send_completed(request_id, exit_code=-127, error=str(exc))
            return

        self._processes[request_id] = process
        truncated = False
        try:
            tasks = [
                asyncio.create_task(
                    self._pump_stream(request_id, process.stdout, "stdout", max_output_lines)
                ),
                asyncio.create_task(
                    self._pump_stream(request_id, process.stderr, "stderr", max_output_lines)
                ),
            ]
            try:
                await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=timeout_seconds)
                await process.wait()
            except asyncio.TimeoutError:
                logger.warning(f"单节点命令超时强制终止: {request_id}")
                truncated = True
                await self._terminate(process)
                for t in tasks:
                    t.cancel()
            exit_code = process.returncode
        finally:
            self._processes.pop(request_id, None)

        await self._send_completed(
            request_id,
            exit_code=exit_code,
            finished_at=time.time(),
            truncated=truncated,
        )

    async def abort(self, request_id: str) -> None:
        process = self._processes.get(request_id)
        if process is None:
            return
        await self._terminate(process)

    async def close(self) -> None:
        for request_id, process in list(self._processes.items()):
            with contextlib.suppress(Exception):
                await self._terminate(process)
            await self._send_completed(
                request_id,
                exit_code=-1,
                error="node disconnected",
                finished_at=time.time(),
            )
        self._processes.clear()

    async def _pump_stream(
        self,
        request_id: str,
        stream: asyncio.StreamReader | None,
        stream_kind: str,
        max_output_lines: int,
    ) -> None:
        if stream is None:
            return
        buffer = _ChunkBuffer()
        lines_emitted = 0
        try:
            while True:
                chunk = await stream.read(MAX_CHUNK_BYTES)
                if not chunk:
                    break
                buffer.buf.extend(chunk)
                buffer.lines_pending += chunk.count(b"\n")
                lines_emitted += chunk.count(b"\n")
                now = time.monotonic()
                if (
                    len(buffer.buf) >= MAX_CHUNK_BYTES
                    or buffer.lines_pending >= FLUSH_LINE_COUNT
                    or now - buffer.last_flush >= FLUSH_INTERVAL_SECONDS
                ):
                    await self._flush(request_id, stream_kind, buffer)
                if lines_emitted >= max_output_lines:
                    logger.warning(f"单节点命令输出已达上限 {max_output_lines} 行，截断: {request_id}")
                    break
            await self._flush(request_id, stream_kind, buffer)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error(f"读取子进程流失败({request_id} {stream_kind}): {exc}")

    async def _flush(self, request_id: str, stream_kind: str, buffer: _ChunkBuffer) -> None:
        if not buffer.buf:
            buffer.last_flush = time.monotonic()
            return
        payload = bytes(buffer.buf)
        buffer.buf.clear()
        buffer.lines_pending = 0
        buffer.last_flush = time.monotonic()
        await self._client.websocket_send_json({
            "action": "panel:exec_shell_single_output",
            "data": {
                "request_id": request_id,
                "stream": stream_kind,
                "seq": buffer.seq,
                "bytes_b64": base64.b64encode(payload).decode("ascii"),
            },
        })
        buffer.seq += 1

    async def _send_completed(
        self,
        request_id: str,
        *,
        exit_code: int | None,
        finished_at: float | None = None,
        truncated: bool = False,
        error: str = "",
    ) -> None:
        data: dict = {
            "request_id": request_id,
            "exit_code": exit_code,
            "finished_at": finished_at if finished_at is not None else time.time(),
            "truncated": bool(truncated),
        }
        if error:
            data["error"] = error
        await self._client.websocket_send_json({
            "action": "panel:exec_shell_single_completed",
            "data": data,
        })

    async def _terminate(self, process: asyncio.subprocess.Process) -> None:
        if process.returncode is not None:
            return
        try:
            if sys.platform == "win32":
                process.terminate()
            else:
                os.kill(process.pid, signal.SIGTERM)
        except (ProcessLookupError, OSError):
            return
        try:
            await asyncio.wait_for(process.wait(), timeout=2)
        except asyncio.TimeoutError:
            with contextlib.suppress(ProcessLookupError, OSError):
                if sys.platform == "win32":
                    process.kill()
                else:
                    os.kill(process.pid, signal.SIGKILL)
            with contextlib.suppress(Exception):
                await process.wait()

    def _resolve_cwd(self, base_path: str) -> str:
        if base_path and base_path.strip() and base_path != "/":
            try:
                return str(safe_join(base_path, create_dir=False))
            except SecurityError:
                raise
        return str(safe_data_dir("exec_shell_single", create=True))
