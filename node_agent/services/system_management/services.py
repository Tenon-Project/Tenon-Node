"""服务管理适配器；全部命令由固定 argv 组成。"""
from __future__ import annotations

import platform
import shutil
import base64
import json
import os
import plistlib
import re
from pathlib import Path

from .contracts import ManagementError, SERVICE_NAME_RE, ServiceRecord
from .runner import POWERSHELL_UTF8_PREFIX, CommandRunner


def _windows_console_encoding() -> str:
    """返回控制台工具（sc.exe）使用的 OEM 代码页编码名。"""
    import codecs
    import locale

    try:
        import ctypes

        codec = f"cp{int(ctypes.windll.kernel32.GetOEMCP())}"
        codecs.lookup(codec)
        return codec
    except (AttributeError, OSError, LookupError, ValueError):
        return locale.getpreferredencoding(False) or "utf-8"


def _service_status(raw: str) -> str:
    value = raw.strip().lower()
    if value in {"active", "running", "started"}:
        return "running"
    if value in {"inactive", "stopped", "dead", "exited"}:
        return "inactive"
    if value in {"failed", "crashed", "error"}:
        return "failed"
    if value in {"activating", "starting"}:
        return "starting"
    if value in {"deactivating", "stopping"}:
        return "stopping"
    return "unknown"


class ServiceManager:
    def __init__(self, backend: str, runner: CommandRunner | None = None) -> None:
        self.backend = backend
        self.runner = runner or CommandRunner()

    async def list(self) -> list[ServiceRecord]:
        if self.backend == "systemd":
            result = await self.runner.checked(("systemctl", "list-units", "--all", "--type=service", "--plain", "--no-legend", "--no-pager"))
            records: list[ServiceRecord] = []
            for line in result.stdout.splitlines():
                cleaned = line.lstrip(" ●*•")
                fields = cleaned.split(None, 4)
                if len(fields) < 4:
                    continue
                name, load, active, sub = fields[:4]
                records.append(ServiceRecord(name, name, name, _service_status(active), "unknown", "systemd", raw_status=f"{load}/{active}/{sub}", supports=("start", "stop", "restart", "reload", "enable", "disable", "logs")))
            return records
        if self.backend == "openrc":
            result = await self.runner.checked(("rc-status", "--all"))
            return [
                ServiceRecord(line.split()[0], line.split()[0], line.split()[0], _service_status(line), "unknown", "openrc", raw_status=line, supports=("start", "stop", "restart", "enable", "disable"))
                for line in result.stdout.splitlines() if line.split()
            ]
        if self.backend == "runit":
            root = Path("/etc/service")
            if not root.is_dir():
                raise ManagementError("unsupported_backend", "runit 服务目录不存在")
            records: list[ServiceRecord] = []
            for entry in sorted(root.iterdir()):
                if not entry.name or entry.name.startswith("."):
                    continue
                result = await self.runner.run(("sv", "status", entry.name))
                raw = (result.stdout or result.stderr).strip()
                records.append(ServiceRecord(entry.name, entry.name, entry.name, _service_status(raw), "unknown", "runit", raw_status=raw, supports=("start", "stop", "restart")))
            return records
        if self.backend == "sysvinit":
            # SysV 没有稳定全量状态 API；以 init.d 可见服务清单为准，详情时再查询。
            import os
            return [ServiceRecord(item, item, item, "unknown", "unknown", "sysvinit", supports=("start", "stop", "restart", "reload", "enable", "disable")) for item in sorted(os.listdir("/etc/init.d")) if item and not item.startswith(".")]
        if self.backend in {"windows_scm", "windows_sc"}:
            return await self._windows_list()
        if self.backend == "launchd":
            return await self._launchd_list()
        raise ManagementError("unsupported_backend", "当前节点没有受支持的服务管理器")

    async def detail(self, service_id: str) -> ServiceRecord:
        if self.backend == "systemd":
            result = await self.runner.run(("systemctl", "show", service_id, "--no-pager", "--property=Id,Description,ActiveState,SubState,UnitFileState,MainPID,ExecStart,FragmentPath,LoadState"))
            if result.returncode:
                if "not found" in (result.stderr + result.stdout).lower():
                    raise ManagementError("service_not_found", "服务不存在")
                raise ManagementError("operation_failed", "无法读取服务详情", raw_summary=result.stderr)
            values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
            return ServiceRecord(
                service_id, values.get("Id", service_id), values.get("Description", service_id),
                _service_status(values.get("ActiveState", "")), values.get("UnitFileState", "unknown"), "systemd",
                raw_status=f"{values.get('ActiveState', '')}/{values.get('SubState', '')}", pid=int(values["MainPID"]) if values.get("MainPID", "0").isdigit() and values.get("MainPID") != "0" else None,
                command=values.get("ExecStart", ""), config_path=values.get("FragmentPath", ""),
                supports=("start", "stop", "restart", "reload", "enable", "disable", "logs"),
            )
        if self.backend == "windows_sc":
            return await self._windows_sc_detail(service_id)
        if self.backend == "windows_scm":
            return await self._windows_detail(service_id)
        records = await self.list()
        for record in records:
            if record.service_id == service_id:
                return record
        raise ManagementError("service_not_found", "服务不存在")

    async def operate(self, service_id: str, operation: str) -> ServiceRecord:
        if self.backend == "systemd":
            argv = ("systemctl", operation, service_id) if operation not in {"enable", "disable"} else ("systemctl", operation, service_id)
        elif self.backend == "openrc":
            mapping = {"start": "start", "stop": "stop", "restart": "restart", "reload": "reload", "enable": "add", "disable": "del"}
            if operation not in mapping:
                raise ManagementError("unsupported_backend", "该服务后端不支持此操作")
            argv = ("rc-update", mapping[operation], service_id) if operation in {"enable", "disable"} else ("rc-service", service_id, mapping[operation])
        elif self.backend == "runit":
            mapping = {"start": "up", "stop": "down", "restart": "restart"}
            if operation not in mapping:
                raise ManagementError("unsupported_backend", "runit 不支持此操作")
            argv = ("sv", mapping[operation], service_id)
        elif self.backend == "sysvinit":
            if operation not in {"start", "stop", "restart", "reload"}:
                raise ManagementError("unsupported_backend", "SysVinit 不支持此操作")
            argv = ("service", service_id, operation)
        elif self.backend in {"windows_scm", "windows_sc"}:
            return await self._windows_operate(service_id, operation)
        elif self.backend == "launchd":
            return await self._launchd_operate(service_id, operation)
        else:
            raise ManagementError("unsupported_backend", "当前节点没有受支持的服务管理器")
        await self.runner.checked(argv, timeout=60)
        return await self.detail(service_id)

    async def logs(self, service_id: str, limit: int = 200) -> str:
        if self.backend == "systemd":
            return (await self.runner.checked(("journalctl", "-u", service_id, "-n", str(min(max(limit, 1), 1000)), "--no-pager"))).stdout
        raise ManagementError("unsupported_backend", "该服务后端不支持读取日志")

    async def _windows_list(self) -> list[ServiceRecord]:
        powershell = shutil.which("powershell") or shutil.which("pwsh")
        if not powershell:
            raise ManagementError("unsupported_backend", "sc.exe 回退不提供全量服务枚举；请按服务标识查询")
        script = POWERSHELL_UTF8_PREFIX + "Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,ProcessId,PathName,Description | ConvertTo-Json -Compress"
        result = await self.runner.checked((powershell, "-NoProfile", "-NonInteractive", "-Command", script))
        try:
            rows = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise ManagementError("operation_failed", "Windows 服务列表返回了无效的结构化数据") from exc
        if isinstance(rows, dict): rows = [rows]
        return [ServiceRecord(str(row.get("Name", "")), str(row.get("Name", "")), str(row.get("DisplayName", "")), _service_status(str(row.get("State", ""))), str(row.get("StartMode", "unknown")).lower(), "windows_scm", description=str(row.get("Description", "")), raw_status=str(row.get("State", "")), pid=int(row["ProcessId"]) if isinstance(row.get("ProcessId"), int) and row["ProcessId"] else None, command=str(row.get("PathName", "")), supports=("start", "stop", "restart", "enable", "disable")) for row in rows if row.get("Name")]

    async def _windows_detail(self, service_id: str) -> ServiceRecord:
        records = await self._windows_list()
        for record in records:
            if record.service_id == service_id:
                return record
        raise ManagementError("service_not_found", "服务不存在")

    @staticmethod
    def _sc_executable() -> str:
        executable = shutil.which("sc.exe") or shutil.which("sc")
        if not executable:
            raise ManagementError("unsupported_backend", "sc.exe 不可用")
        return executable

    async def _windows_sc_detail(self, service_id: str) -> ServiceRecord:
        # sc.exe 按系统 OEM 代码页输出（中文 Windows 为 GBK），不能按 UTF-8 解码。
        result = await self.runner.run(
            (self._sc_executable(), "query", service_id),
            timeout=20,
            encoding=_windows_console_encoding(),
        )
        combined = f"{result.stdout}\n{result.stderr}"
        if result.returncode:
            if re.search(r"\b1060\b", combined):
                raise ManagementError("service_not_found", "服务不存在")
            if re.search(r"\[\s*SC\s*\][^\r\n]*\b5\b", combined, re.IGNORECASE):
                raise ManagementError("permission_denied", "没有管理该 Windows 服务的权限", raw_summary=combined)
            raise ManagementError("operation_failed", "无法读取 Windows 服务状态", raw_summary=combined)
        # sc.exe 的说明文字会本地化，状态值本身是稳定的单字节 SCM 枚举。
        match = re.search(r"(?m)^\s*[^:\r\n]+:\s*([1-7])\s+\S+", combined)
        state = {1: "stopped", 2: "starting", 3: "stopping", 4: "running", 7: "stopping"}.get(int(match.group(1)) if match else 0, "unknown")
        return ServiceRecord(service_id, service_id, service_id, state, "unknown", "windows_sc", raw_status=combined[:1024], supports=("start", "stop", "restart", "enable", "disable"))

    async def _windows_operate(self, service_id: str, operation: str) -> ServiceRecord:
        powershell = shutil.which("powershell") or shutil.which("pwsh")
        if operation not in {"start", "stop", "restart", "enable", "disable"}:
            raise ManagementError("unsupported_backend", "Windows 当前不支持此服务操作")
        if self.backend == "windows_sc" or not powershell:
            return await self._windows_sc_operate(service_id, operation)
        # 参数作为 JSON 传给固定脚本；不把服务名插入 PowerShell 源码。
        payload = base64.b64encode(json.dumps({"name": service_id, "operation": operation}).encode("utf-8")).decode("ascii")
        script = (
            "$ErrorActionPreference='Stop';"
            "$request=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + payload + "'))|ConvertFrom-Json;"
            "switch($request.operation){"
            "'start'{Start-Service -Name $request.name -ErrorAction Stop};"
            "'stop'{Stop-Service -Name $request.name -ErrorAction Stop};"
            "'restart'{Restart-Service -Name $request.name -ErrorAction Stop};"
            "'enable'{Set-Service -Name $request.name -StartupType Automatic -ErrorAction Stop};"
            "'disable'{Set-Service -Name $request.name -StartupType Disabled -ErrorAction Stop}"
            "}"
        )
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        await self.runner.checked((powershell, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded), timeout=60)
        return await self.detail(service_id)

    async def _windows_sc_operate(self, service_id: str, operation: str) -> ServiceRecord:
        executable = self._sc_executable()
        if operation == "restart":
            await self.runner.checked((executable, "stop", service_id), timeout=60)
            await self.runner.checked((executable, "start", service_id), timeout=60)
        elif operation in {"enable", "disable"}:
            await self.runner.checked((executable, "config", service_id, "start=", "auto" if operation == "enable" else "disabled"), timeout=60)
        else:
            await self.runner.checked((executable, operation, service_id), timeout=60)
        return await self._windows_sc_detail(service_id)

    async def _launchd_list(self) -> list[ServiceRecord]:
        result = await self.runner.checked(("launchctl", "list"))
        scope = "system" if os.geteuid() == 0 else "user"
        records: dict[str, ServiceRecord] = {}
        for line in result.stdout.splitlines()[1:]:
            fields = line.split(None, 2)
            if len(fields) != 3: continue
            pid, status, label = fields
            service_id = f"{scope}:{label}"
            status_value = "running" if pid.isdigit() and pid != "-" else ("inactive" if pid == "-" and status == "0" else _service_status(status))
            records[service_id] = ServiceRecord(service_id, label, label, status_value, "unknown", "launchd", scope=scope, raw_status=status, pid=int(pid) if pid.isdigit() else None, supports=("start", "stop"))
        config_directory = Path("/Library/LaunchDaemons") if scope == "system" else Path.home() / "Library/LaunchAgents"
        try:
            entries = tuple(sorted(config_directory.glob("*.plist")))
        except OSError:
            entries = ()
        for entry in entries:
            try:
                with entry.open("rb") as handle:
                    payload = plistlib.load(handle)
            except (OSError, plistlib.InvalidFileException):
                continue
            label = payload.get("Label") if isinstance(payload, dict) else ""
            if not isinstance(label, str) or not SERVICE_NAME_RE.fullmatch(label):
                continue
            service_id = f"{scope}:{label}"
            records.setdefault(service_id, ServiceRecord(service_id, label, label, "inactive", "enabled", "launchd", scope=scope, config_path=str(entry), supports=("start", "stop")))
        return list(records.values())

    async def _launchd_operate(self, service_id: str, operation: str) -> ServiceRecord:
        if operation not in {"start", "stop"}:
            raise ManagementError("unsupported_backend", "launchd 当前仅支持启动和停止")
        scope, separator, label = service_id.partition(":")
        if not separator or scope not in {"system", "user"} or not SERVICE_NAME_RE.fullmatch(label):
            raise ManagementError("invalid_parameter", "launchd 服务标识必须为 system:label 或 user:label")
        current_scope = "system" if os.geteuid() == 0 else "user"
        if scope != current_scope:
            raise ManagementError("permission_denied", "Agent 只能操作自身运行域中的 launchd 服务")
        domain = "system" if scope == "system" else f"user/{os.getuid()}"
        target = f"{domain}/{label}"
        argv = ("launchctl", "kickstart", "-k", target) if operation == "start" else ("launchctl", "kill", "SIGTERM", target)
        await self.runner.checked(argv, timeout=60)
        return await self.detail(service_id)
