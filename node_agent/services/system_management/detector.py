"""平台、服务管理器和防火墙实际管理面的保守探测。"""
from __future__ import annotations

import os
import json
import platform
import shutil
import subprocess
import time
from pathlib import Path
from typing import Callable

from .contracts import CapabilityReport


def _os_release(paths: tuple[Path, ...] = (Path("/etc/os-release"), Path("/usr/lib/os-release"))) -> dict[str, str]:
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        result: dict[str, str] = {}
        for line in text.splitlines():
            if not line or line.lstrip().startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key.replace("_", "").isalnum() and key.upper() == key:
                result[key] = value.strip().strip('"').strip("'")
        if result:
            return result
    return {}


def _windows_service_running(value: object) -> bool:
    """PowerShell 5.1 将 ServiceControllerStatus 序列化为枚举整数（Running=4）。"""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 4
    return str(value).strip().lower() in {"running", "4"}


def _windows_firewall_profile_disabled(raw: str) -> bool:
    """解析 Get-NetFirewallProfile 的 Enabled 字段（PowerShell 5.1 为 1/0）。"""
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return '"enabled":false' in raw.lower().replace(" ", "")
    rows = parsed if isinstance(parsed, list) else [parsed]
    for row in rows:
        if not isinstance(row, dict):
            continue
        enabled = row.get("Enabled")
        if enabled is False:
            return True
        if isinstance(enabled, int) and not isinstance(enabled, bool) and enabled == 0:
            return True
        if isinstance(enabled, str) and enabled.strip().lower() in {"false", "0"}:
            return True
    return False


class CapabilityProbe:
    """只运行固定、只读探针；缓存可减少握手与列表刷新负担。"""

    CACHE_SECONDS = 300

    def __init__(
        self,
        *,
        which: Callable[[str], str | None] = shutil.which,
        run: Callable[[tuple[str, ...], int], tuple[int, str, str]] | None = None,
        now: Callable[[], float] = time.time,
    ) -> None:
        self._which = which
        self._run = run or self._run_command
        self._now = now
        self._cached: CapabilityReport | None = None
        self._cached_at = 0.0

    @staticmethod
    def _run_command(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
        try:
            completed = subprocess.run(argv, check=False, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 127, "", str(exc)
        return completed.returncode, completed.stdout[:8192], completed.stderr[:8192]

    def invalidate(self) -> None:
        self._cached = None
        self._cached_at = 0.0

    def detect(self, *, refresh: bool = False) -> CapabilityReport:
        if not refresh and self._cached and self._now() - self._cached_at < self.CACHE_SECONDS:
            return self._cached
        system = platform.system()
        if system == "Linux":
            report = self._linux()
        elif system == "Windows":
            report = self._windows()
        elif system == "Darwin":
            report = self._macos()
        else:
            report = CapabilityReport(
                platform=system.lower() or "unknown", version=platform.release(), distribution="",
                service_backend="", firewall_backend="", service_operations=(), firewall_capabilities=(),
                elevated=False, restricted=True, reasons=("unsupported_platform",),
            )
        self._cached = report
        self._cached_at = self._now()
        return report

    def _linux(self) -> CapabilityReport:
        release = _os_release()
        distribution = release.get("ID", "unknown").lower()
        restricted = self._linux_container()
        elevated = bool(hasattr(os, "geteuid") and os.geteuid() == 0)
        service_backend = self._linux_service_backend(restricted)
        firewall_backend, firewall_reasons = self._linux_firewall_backend()
        reasons = list(firewall_reasons)
        if not service_backend:
            reasons.append("service_backend_not_detected")
        if restricted:
            reasons.append("container_or_restricted_environment")
        if not elevated:
            reasons.append("permission_denied")
        return CapabilityReport(
            platform="linux", version=release.get("VERSION_ID", platform.release()), distribution=distribution,
            service_backend=service_backend, firewall_backend=firewall_backend,
            service_operations=self._service_operations(service_backend, writable=elevated),
            firewall_capabilities=self._firewall_capabilities(firewall_backend, nft_write_supported=self._nft_write_supported() if firewall_backend == "nftables" else False, writable=elevated), elevated=elevated, restricted=restricted,
            reasons=tuple(reasons),
        )

    def _linux_container(self) -> bool:
        try:
            cgroup = Path("/proc/1/cgroup").read_text(encoding="utf-8", errors="replace").lower()
        except OSError:
            return False
        return any(token in cgroup for token in ("docker", "containerd", "kubepods", "lxc"))

    def _linux_service_backend(self, restricted: bool) -> str:
        if self._which("systemctl") and (Path("/run/systemd/system").exists() or self._run(("systemctl", "is-system-running"), 2)[0] in {0, 1}):
            return "systemd"
        if self._which("rc-status") and self._run(("rc-status", "--all"), 2)[0] in {0, 1}:
            return "openrc"
        if self._which("sv") and (Path("/etc/service").exists() or Path("/var/service").exists()):
            return "runit"
        if not restricted and (self._which("service") or Path("/etc/init.d").exists()):
            return "sysvinit"
        return ""

    def _linux_firewall_backend(self) -> tuple[str, tuple[str, ...]]:
        active: list[str] = []
        if self._which("firewall-cmd") and self._run(("firewall-cmd", "--state"), 3)[0] == 0:
            active.append("firewalld")
        if self._which("ufw"):
            code, stdout, _ = self._run(("ufw", "status"), 3)
            if code == 0 and "status: active" in stdout.lower():
                active.append("ufw")
        nft_rules = False
        if self._which("nft"):
            code, stdout, _ = self._run(("nft", "list", "ruleset"), 3)
            nft_rules = code == 0 and bool(stdout.strip())
        iptables_nft = False
        if self._which("iptables"):
            _, stdout, stderr = self._run(("iptables", "-V"), 3)
            iptables_nft = "nf_tables" in f"{stdout} {stderr}".lower()
        # firewalld 本身可使用 nft；它仍是唯一应写入的管理面。
        if not active and nft_rules:
            active.append("nftables")
        if not active and self._which("iptables") and not iptables_nft:
            code, stdout, _ = self._run(("iptables", "-S"), 3)
            if code == 0 and stdout.strip():
                active.append("iptables")
        if len(active) == 1:
            return active[0], ()
        if len(active) > 1:
            return "", ("backend_not_detected_multiple_active",)
        if iptables_nft and self._which("nft"):
            return "nftables", ("iptables_nft_compatibility",)
        return "", ("backend_not_detected",)

    def _nft_write_supported(self) -> bool:
        """仅当可唯一定位两个 inet filter base chain 时开放受控 nft 写入。"""
        if not self._which("nft"):
            return False
        code, stdout, _ = self._run(("nft", "-a", "-j", "list", "ruleset"), 5)
        if code:
            return False
        try:
            entries = json.loads(stdout).get("nftables", [])
        except (AttributeError, json.JSONDecodeError):
            return False
        if not isinstance(entries, list):
            return False
        hooks: dict[str, int] = {"input": 0, "output": 0}
        for entry in entries:
            chain = entry.get("chain") if isinstance(entry, dict) else None
            if not isinstance(chain, dict) or chain.get("family") != "inet" or chain.get("type") != "filter":
                continue
            hook = chain.get("hook")
            if hook in hooks:
                hooks[str(hook)] += 1
        return hooks["input"] == 1 and hooks["output"] == 1

    def _windows(self) -> CapabilityReport:
        ps = self._which("powershell") or self._which("pwsh")
        firewall = ""
        reasons: list[str] = []
        service = ""
        elevated = self._windows_elevated()
        if ps:
            code, stdout, _ = self._run((ps, "-NoProfile", "-NonInteractive", "-Command", "Get-Command Get-Service,Get-CimInstance,Start-Service,Stop-Service,Restart-Service,Set-Service -ErrorAction SilentlyContinue|Select-Object -ExpandProperty Name"), 5)
            service = "windows_scm" if code == 0 and {"Get-Service", "Get-CimInstance", "Start-Service", "Stop-Service", "Restart-Service", "Set-Service"}.issubset(set(stdout.split())) else ""
            net_code, net_commands, _ = self._run((ps, "-NoProfile", "-NonInteractive", "-Command", "Get-Command Get-NetFirewallRule,New-NetFirewallRule,Remove-NetFirewallRule,Set-NetFirewallRule,Get-NetFirewallProfile,Get-NetFirewallPortFilter,Set-NetFirewallPortFilter,Get-NetFirewallAddressFilter,Set-NetFirewallAddressFilter -ErrorAction SilentlyContinue|Select-Object -ExpandProperty Name"), 5)
            profile_code, profile_json, _ = self._run((ps, "-NoProfile", "-NonInteractive", "-Command", "Get-NetFirewallProfile -ErrorAction Stop|Select-Object Name,Enabled|ConvertTo-Json -Compress"), 5)
            active_code, active_json, _ = self._run((ps, "-NoProfile", "-NonInteractive", "-Command", "Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop|Measure-Object|Select-Object Count|ConvertTo-Json -Compress"), 5)
            firewall_service_code, firewall_service_json, _ = self._run((ps, "-NoProfile", "-NonInteractive", "-Command", "Get-Service MpsSvc -ErrorAction Stop|Select-Object Status|ConvertTo-Json -Compress"), 5)
            try:
                service_status = json.loads(firewall_service_json).get("Status", "")
            except (AttributeError, json.JSONDecodeError, TypeError):
                service_status = ""
            service_running = _windows_service_running(service_status)
            required = {"Get-NetFirewallRule", "New-NetFirewallRule", "Remove-NetFirewallRule", "Set-NetFirewallRule", "Get-NetFirewallProfile", "Get-NetFirewallPortFilter", "Set-NetFirewallPortFilter", "Get-NetFirewallAddressFilter", "Set-NetFirewallAddressFilter"}
            if net_code == 0 and required.issubset(set(net_commands.split())) and profile_code == 0 and bool(profile_json.strip()) and active_code == 0 and bool(active_json.strip()) and firewall_service_code == 0 and service_running:
                firewall = "windows_defender"
                if _windows_firewall_profile_disabled(profile_json):
                    reasons.append("windows_defender_disabled")
            else:
                if firewall_service_code == 0 and service_status not in ("", None) and not service_running:
                    reasons.append("windows_defender_service_stopped")
                else:
                    reasons.append("windows_defender_not_ready")
        if not service:
            service = "windows_sc" if self._which("sc.exe") or self._which("sc") else ""
        if not firewall and self._which("netsh"):
            reasons.append("windows_defender_module_unavailable")
        if not elevated:
            reasons.append("permission_denied")
        # PowerShell 路径提供结构化全量服务数据；精简系统退回 sc.exe 的受控单服务操作。
        return CapabilityReport(
            platform="windows", version=platform.version(), distribution=platform.win32_ver()[0] or "Windows",
            service_backend=service, firewall_backend=firewall,
            service_operations=self._service_operations(service, writable=elevated),
            firewall_capabilities=self._firewall_capabilities(firewall, writable=elevated), elevated=elevated, restricted=False,
            reasons=tuple(([] if ps else ["powershell_unavailable"]) + ([] if service else ["service_backend_not_detected"]) + ([] if firewall else ["backend_not_detected"]) + reasons),
        )

    @staticmethod
    def _windows_elevated() -> bool:
        # 不触发 UAC；无法可靠判断时保守按未提权处理。
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False

    def _macos(self) -> CapabilityReport:
        launchctl = bool(self._which("launchctl"))
        pf = bool(self._which("pfctl"))
        app = bool(self._which("socketfilterfw") or Path("/usr/libexec/ApplicationFirewall/socketfilterfw").exists())
        firewall = "pf" if pf else ("macos_application" if app else "")
        capabilities = list(self._firewall_capabilities(firewall))
        if app:
            capabilities.append("application_firewall")
        return CapabilityReport(
            platform="macos", version=platform.mac_ver()[0] or platform.release(), distribution="macos",
            service_backend="launchd" if launchctl else "", firewall_backend=firewall,
            service_operations=self._service_operations("launchd" if launchctl else ""),
            firewall_capabilities=tuple(capabilities), elevated=bool(hasattr(os, "geteuid") and os.geteuid() == 0), restricted=False,
            reasons=(() if launchctl else ("service_backend_not_detected",)) + (() if firewall else ("backend_not_detected",)),
        )

    def _sudo_usable(self) -> bool:
        return bool(self._which("sudo") and self._run(("sudo", "-n", "true"), 2)[0] == 0)

    @staticmethod
    def _firewall_capabilities(backend: str, *, nft_write_supported: bool = False, writable: bool = True) -> tuple[str, ...]:
        # 仅宣告当前适配器已经可安全执行的能力；不能表达或无法可靠回滚的字段绝不伪装支持。
        if backend == "ufw":
            return ("status", "list", "preview", "ipv4", "ipv6", "inbound", "outbound") + (("create", "persistent") if writable else ())
        if backend == "firewalld":
            return ("status", "list", "preview", "ipv4", "ipv6", "inbound") + (("create", "persistent") if writable else ())
        if backend == "iptables":
            return ("status", "list", "preview", "ipv4", "inbound", "outbound") + (("create", "rollback") if writable else ())
        if backend == "nftables":
            base = ("status", "list", "preview", "ipv4", "ipv6", "inbound", "outbound")
            return base + (("create", "update", "delete", "temporary") if nft_write_supported and writable else ())
        if backend == "windows_defender":
            base = ("status", "list", "preview", "ipv4", "inbound", "outbound", "persistent")
            return base + (("create", "update", "delete") if writable else ())
        if backend == "netsh":
            return ()
        if backend == "pf":
            return ("status", "list", "ipv4", "ipv6", "inbound", "outbound")
        if backend == "macos_application":
            return ("status", "application_firewall")
        return ()

    @staticmethod
    def _service_operations(backend: str, *, writable: bool = True) -> tuple[str, ...]:
        if backend == "systemd":
            return ("list", "detail", "logs") + (("start", "stop", "restart", "reload", "enable", "disable") if writable else ())
        if backend == "openrc":
            return ("list", "detail") + (("start", "stop", "restart", "reload", "enable", "disable") if writable else ())
        if backend == "runit":
            return ("list", "detail") + (("start", "stop", "restart") if writable else ())
        if backend == "sysvinit":
            return ("list", "detail") + (("start", "stop", "restart", "reload") if writable else ())
        if backend == "windows_scm":
            return ("list", "detail") + (("start", "stop", "restart", "enable", "disable") if writable else ())
        if backend == "windows_sc":
            return ("detail",) + (("start", "stop", "restart", "enable", "disable") if writable else ())
        if backend == "launchd":
            return ("list", "detail", "start", "stop")
        return ()
