"""不经 shell 的有界子进程执行器。"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass

from .contracts import ManagementError


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


class CommandRunner:
    async def run(
        self,
        argv: tuple[str, ...],
        *,
        timeout: int = 20,
        stdin: bytes | None = None,
    ) -> CommandResult:
        try:
            process = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE if stdin is not None else None,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            raise ManagementError("unsupported_backend", "无法启动平台管理工具", raw_summary=str(exc)) from exc
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(stdin), timeout=max(1, timeout))
        except asyncio.TimeoutError as exc:
            process.kill()
            await process.communicate()
            raise ManagementError("operation_timeout", "平台管理操作超时") from exc
        return CommandResult(
            process.returncode or 0,
            stdout.decode("utf-8", errors="replace")[:65536],
            stderr.decode("utf-8", errors="replace")[:8192],
        )

    async def checked(
        self,
        argv: tuple[str, ...],
        *,
        timeout: int = 20,
        error_code: str = "operation_failed",
        stdin: bytes | None = None,
    ) -> CommandResult:
        result = await self.run(argv, timeout=timeout, stdin=stdin)
        if result.returncode:
            code = "permission_denied" if "permission denied" in result.stderr.lower() or "access is denied" in result.stderr.lower() else error_code
            raise ManagementError(code, "平台管理操作失败", raw_summary=result.stderr or result.stdout)
        return result
