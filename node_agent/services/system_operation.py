"""受控节点系统操作执行器：只执行固定 argv，绝不接受远端 Shell。"""
from __future__ import annotations

import asyncio
import platform
import shutil


class SystemOperationExecutionError(RuntimeError):
    pass


class SystemOperationExecutor:
    async def execute(self, operation: str) -> None:
        argv = self._command_for(operation)
        try:
            process = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            raise SystemOperationExecutionError("无法启动受控系统操作；请检查 sudoers 或 polkit 授权") from exc
        try:
            _, stderr = await asyncio.wait_for(process.communicate(), timeout=10)
        except asyncio.TimeoutError:
            # 系统服务可能在断开前不返回；已发送 ACK，Panel 会以离线/重连完成判定。
            return
        if process.returncode not in (0, None):
            detail = (stderr or b"").decode("utf-8", errors="replace").strip()[:256]
            raise SystemOperationExecutionError(detail or "系统操作被拒绝；请检查最小 sudoers/polkit 授权")

    @staticmethod
    def _command_for(operation: str) -> tuple[str, ...]:
        if operation not in {"reboot", "shutdown"}:
            raise SystemOperationExecutionError("不支持的受控系统操作")
        system = platform.system()
        if system == "Linux":
            systemctl = shutil.which("systemctl")
            if systemctl:
                return ("sudo", "-n", systemctl, "reboot" if operation == "reboot" else "poweroff")
            command = shutil.which("reboot" if operation == "reboot" else "shutdown")
            if command:
                suffix = () if operation == "reboot" else ("-h", "now")
                return ("sudo", "-n", command, *suffix)
        if system == "Darwin":
            return ("sudo", "-n", "/sbin/shutdown", "-r" if operation == "reboot" else "-h", "now")
        raise SystemOperationExecutionError(f"当前平台 {system!r} 不支持节点系统操作")
