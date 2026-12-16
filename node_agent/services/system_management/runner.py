"""不经 shell 的有界子进程执行器。"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass

from .contracts import ManagementError

# Win32_Service 等 JSON 全量输出在常规 Windows 上可超过 64 KiB，过小的截断会让
# json.loads 直接失败；上限保持有界但覆盖整机服务/规则清单。
_MAX_STDOUT_BYTES = 1024 * 1024
_MAX_STDERR_BYTES = 8192
# PowerShell 5.1 重定向 stdout 默认使用系统 ANSI/OEM 代码页（中文 Windows 为 GBK），
# 预先切换为无 BOM UTF-8，确保 JSON 中的中文服务名/描述可正确解码。
POWERSHELL_UTF8_PREFIX = (
    "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
)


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
        encoding: str = "utf-8",
    ) -> CommandResult:
        """执行固定 argv；``encoding`` 用于本地化控制台工具（如 sc.exe）的输出。"""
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
            # 先按字节截断再解码：字符数截断在上限附近会放大内存占用。
            stdout[:_MAX_STDOUT_BYTES].decode(encoding, errors="replace"),
            stderr[:_MAX_STDERR_BYTES].decode(encoding, errors="replace"),
        )

    async def checked(
        self,
        argv: tuple[str, ...],
        *,
        timeout: int = 20,
        error_code: str = "operation_failed",
        stdin: bytes | None = None,
        encoding: str = "utf-8",
    ) -> CommandResult:
        result = await self.run(argv, timeout=timeout, stdin=stdin, encoding=encoding)
        if result.returncode:
            code = "permission_denied" if "permission denied" in result.stderr.lower() or "access is denied" in result.stderr.lower() else error_code
            raise ManagementError(code, "平台管理操作失败", raw_summary=result.stderr or result.stdout)
        return result
