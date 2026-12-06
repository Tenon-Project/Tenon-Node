"""CommandService — 命令执行"""
from __future__ import annotations

import asyncio
from utils.logger import logger as Log
from utils.security import SecurityError, build_command_argv, command_is_allowed


class CommandService:
    def __init__(self, safety_config=None, max_concurrent: int = 4):
        self._safety = safety_config
        self._max_output_bytes = 10 * 1024 * 1024
        self._semaphore = asyncio.Semaphore(max(1, int(max_concurrent)))

    async def execute(self, payload: dict) -> dict:
        """执行 shell 命令"""
        command = payload.get("command", "")
        timeout = payload.get("timeout", 300)

        allowed, reason = command_is_allowed(command, strict=True)
        if not allowed:
            Log.warning(f"Dangerous command blocked: {reason}")
            return {"success": False, "error": f"command rejected: {reason}"}
        try:
            args = build_command_argv(command)
        except SecurityError as e:
            return {"success": False, "error": str(e)}
        if not args:
            return {"success": False, "error": "empty command"}

        try:
            async with self._semaphore:
                proc = await asyncio.create_subprocess_exec(
                    *args,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            return {
                "success": proc.returncode == 0,
                "returncode": proc.returncode,
                "stdout": stdout.decode(errors="replace")[-self._max_output_bytes:],
                "stderr": stderr.decode(errors="replace")[-self._max_output_bytes:],
            }
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            return {"success": False, "error": f"Command timed out after {timeout}s"}
        except Exception as e:
            Log.error(f"Command execution failed: {e}")
            return {"success": False, "error": str(e)}
