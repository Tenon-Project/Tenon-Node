"""节点侧系统识别、包管理适配与受控维护执行。

此模块的输入是经协议 parser 校验后的枚举和包标识。它从不接受
shell、PowerShell 或任意可执行路径；每个适配器只返回固定 argv。
"""
from __future__ import annotations

import asyncio
import json
import os
import platform
import re
import socket
import shutil
import signal
import subprocess
import threading
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from itertools import chain, islice
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

import psutil


MAX_OUTPUT_BYTES = 256 * 1024
MAX_REPOSITORY_CONFIG_FILES = 32
MAX_REPOSITORY_CONFIG_BYTES = 64 * 1024
MAX_REPOSITORY_CONFIG_LINES = 512
REPOSITORY_PROBE_TIMEOUT_SECONDS = 3.0
REPOSITORY_PROBE_CACHE_TTL_SECONDS = 15.0
PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.@-]{0,127}$")
SEARCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+@-]{0,127}$")
SECRET_RE = re.compile(r"(?i)(token|password|passwd|secret|authorization|api[_-]?key)\s*[=:]\s*[^\s,;]+")
URL_CREDENTIAL_RE = re.compile(r"(?i)(https?://)([^\s/@:]+):([^\s/@]+)@")
AUTHORIZATION_RE = re.compile(r"(?i)(authorization\s*:\s*)(?:bearer|basic)\s+[^\s,;]+")
QUERY_SECRET_RE = re.compile(r"(?i)([?&](?:token|password|passwd|secret|api[_-]?key)=)[^&#\s]+")
READ_OPERATIONS = frozenset({
    "check_system_updates", "check_package_updates", "list_installed_packages", "search_packages", "get_package_info", "get_reboot_required",
})
PACKAGE_STATE_OPERATIONS = frozenset({
    "refresh_package_metadata", "install_system_updates", "install_packages", "remove_packages",
    "upgrade_packages", "upgrade_all_packages", "clean_package_cache", "autoremove_packages",
    "repair_package_manager", "release_upgrade",
})
OperationName = Literal[
    "check_system_updates", "check_package_updates", "refresh_package_metadata", "install_system_updates", "list_installed_packages",
    "search_packages", "get_package_info", "install_packages", "remove_packages",
    "upgrade_packages", "upgrade_all_packages", "clean_package_cache",
    "autoremove_packages", "repair_package_manager", "release_upgrade", "get_reboot_required",
]

_repository_probe_cache: dict[tuple[str, ...], tuple[float, tuple[tuple[str, str], ...]]] = {}
_repository_probe_cache_lock = threading.Lock()


class MaintenanceExecutionError(RuntimeError):
    """对最终用户可读的、可归类的维护失败。"""

    def __init__(self, code: str, message: str, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable


@dataclass(frozen=True)
class SystemProfile:
    os_family: str
    product_name: str
    version: str
    build_version: str
    architecture: str
    system_role: str = ""
    linux_id: str = ""
    id_like: tuple[str, ...] = ()
    version_id: str = ""
    version_codename: str = ""
    pretty_name: str = ""
    init_system: str = ""
    package_manager: str = ""
    execution_identity: str = ""
    elevated: bool = False
    supports_sudo: bool = False
    capabilities: tuple[str, ...] = ()
    support_state: str = "supported"
    reboot_required: bool = False
    windows_update_api_supported: bool = False
    windows_update_service_state: str = ""
    windows_update_policy_state: str = ""
    windows_update_wsus_managed: bool = False
    openwrt_target: str=""
    openwrt_arch: str=""
    kernel_vermagic: str=""
    repository_endpoints: tuple[str, ...] = ()
    repository_configuration_verified: bool = True

    def to_data(self) -> dict[str, object]:
        return {
            "os_family": self.os_family,
            "product_name": self.product_name,
            "version": self.version,
            "build_version": self.build_version,
            "architecture": self.architecture,
            "system_role": self.system_role,
            "linux_id": self.linux_id,
            "id_like": list(self.id_like),
            "version_id": self.version_id,
            "version_codename": self.version_codename,
            "openwrt_target":self.openwrt_target,"openwrt_arch":self.openwrt_arch,"kernel_vermagic":self.kernel_vermagic,
            "pretty_name": self.pretty_name,
            "init_system": self.init_system,
            "package_manager": self.package_manager,
            "execution_identity": self.execution_identity,
            "elevated": self.elevated,
            "supports_sudo": self.supports_sudo,
            "capabilities": list(self.capabilities),
            "support_state": self.support_state,
            "reboot_required": self.reboot_required,
            "windows_update_api_supported": self.windows_update_api_supported,
            "windows_update_service_state": self.windows_update_service_state,
            "windows_update_policy_state": self.windows_update_policy_state,
            "windows_update_wsus_managed": self.windows_update_wsus_managed,
        }


def _read_os_release(paths: Iterable[Path] = (Path("/etc/os-release"), Path("/usr/lib/os-release"))) -> dict[str, str]:
    """按 os-release 规则解析键值，不执行来源文件。"""
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        values: dict[str, str] = {}
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if not re.fullmatch(r"[A-Z0-9_]+", key):
                continue
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                value = value[1:-1]
            values[key] = value.replace(r"\"", '"').replace(r"\\", "\\")
        if values:
            return values
    return {}


def _first_command(*names: str) -> str:
    for name in names:
        if shutil.which(name):
            return name
    return ""


_LINUX_MANAGER_FAMILIES = {
    "apt-get": frozenset({"debian", "ubuntu", "linuxmint", "kali", "raspbian", "deepin", "uos", "loongnix", "openkylin"}),
    "dnf5": frozenset({"rhel", "fedora", "centos", "rocky", "almalinux", "amzn", "ol", "openeuler", "opencloudos", "anolis", "kylin"}),
    "dnf": frozenset({"rhel", "fedora", "centos", "rocky", "almalinux", "amzn", "ol", "openeuler", "opencloudos", "anolis", "kylin"}),
    "yum": frozenset({"rhel", "fedora", "centos", "rocky", "almalinux", "amzn", "ol", "openeuler", "opencloudos", "anolis", "kylin"}),
    "zypper": frozenset({"opensuse", "sles", "sled", "suse"}),
    "pacman": frozenset({"arch", "manjaro"}),
    "apk": frozenset({"alpine","openwrt"}),
}


def _linux_package_manager(linux_id: str, id_like: Iterable[str]) -> str:
    """只在 os-release 家族和实际可执行文件共同确认时选择包管理器。"""
    identities = frozenset({linux_id, *id_like}) - {""}
    for manager in ("apt-get", "dnf5", "dnf", "yum", "zypper", "pacman", "apk"):
        if identities & _LINUX_MANAGER_FAMILIES[manager] and shutil.which(manager):
            return manager
    return ""


def _redact_output(value: str) -> str:
    value=re.sub(r"(?i)\b(?:task|node)_[A-Za-z0-9_-]{43}\b","[redacted]",value)
    value=re.sub(r"(?i)\bHTTP_AUTH\s*=\s*[^\s]+","HTTP_AUTH=[redacted]",value)
    value = URL_CREDENTIAL_RE.sub(r"\1***:***@", value)
    value = AUTHORIZATION_RE.sub(r"\1***", value)
    value = QUERY_SECRET_RE.sub(r"\1***", value)
    return SECRET_RE.sub(lambda match: f"{match.group(1)}=***", value)


def _parse_size_bytes(value: str) -> int:
    match = re.search(r"(\d+(?:\.\d+)?)\s*(KB|MB|GB|TB)", value, flags=re.IGNORECASE)
    if not match:
        return 0
    multiplier = {"KB": 1024, "MB": 1024**2, "GB": 1024**3, "TB": 1024**4}[match.group(2).upper()]
    return int(float(match.group(1)) * multiplier)


def _parse_softwareupdate_output(output: str) -> dict[str, object]:
    """兼容 softwareupdate 常见文本格式，无法识别时保守返回空更新集。"""
    updates: list[dict[str, object]] = []
    current: dict[str, object] | None = None
    for raw in output.splitlines():
        line = raw.strip()
        label = re.match(r"^[*\-]\s*(?:Label:\s*)?(.+)$", line, flags=re.IGNORECASE)
        if label:
            if current is not None:
                updates.append(current)
            update_id = label.group(1).strip()[:128]
            current = {"id": update_id, "title": update_id[:512], "kb": [], "categories": ["system"], "size_bytes": 0, "reboot_required": False}
            continue
        if current is None:
            continue
        detail = re.match(r"^(Title|Version|Size|Action):\s*(.*)$", line, flags=re.IGNORECASE)
        if not detail:
            continue
        key, value = detail.group(1).lower(), detail.group(2).strip()
        if key == "title" and value:
            current["title"] = value[:512]
        elif key == "size":
            current["size_bytes"] = _parse_size_bytes(value)
        elif key == "action" and "restart" in value.lower():
            current["reboot_required"] = True
    if current is not None:
        updates.append(current)
    return {"updates": updates, "reboot_required": any(bool(item["reboot_required"]) for item in updates)}


def _parse_package_search_output(output: str, package_kind: str) -> list[dict[str, str]]:
    """从固定包管理器查询输出提取受限候选项，宁可少报也不猜测命令。"""
    candidates: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(identifier: object, name: object, version: object = "") -> None:
        item_id = str(identifier or "").strip()
        if not PACKAGE_RE.fullmatch(item_id) or item_id in seen or len(candidates) >= 100:
            return
        seen.add(item_id)
        candidates.append({"id": item_id, "name": str(name or item_id).strip()[:256], "version": str(version or "").strip()[:128], "kind": package_kind})

    try:
        parsed = json.loads(output)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, (dict, list)):
        def visit(value: object) -> None:
            if isinstance(value, dict):
                identifier = value.get("PackageIdentifier") or value.get("Id") or value.get("id")
                name = value.get("PackageName") or value.get("Name") or value.get("name")
                if identifier is not None:
                    add(identifier, name, value.get("Version") or value.get("version"))
                for child in value.values():
                    visit(child)
            elif isinstance(value, list):
                for child in value:
                    visit(child)
        visit(parsed)
        return candidates
    for raw in output.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "Warning", "Last metadata")):
            continue
        token = re.split(r"\s+|\s+-\s+", line, maxsplit=1)[0].split("/")[0]
        add(token, line)
    return candidates


def _parse_package_listing_output(output: str, *, manager: str, operation: OperationName) -> dict[str, object]:
    rows: list[dict[str, object]] = []
    try:
        json_data = json.loads(output)
    except json.JSONDecodeError:
        json_data = None
    if manager == "brew" and isinstance(json_data, dict):
        for section, kind in (("formulae", "formula"), ("casks", "cask")):
            for item in json_data.get(section, []):
                if not isinstance(item, dict):
                    continue
                identifier = item.get("name") or item.get("token")
                if not isinstance(identifier, str) or not PACKAGE_RE.fullmatch(identifier):
                    continue
                rows.append({"id": identifier, "title": str(item.get("name") or identifier)[:512], "kb": [], "categories": ["homebrew", kind], "size_bytes": 0, "reboot_required": False, "version": str(item.get("current_version") or item.get("version") or "")[:128]})
        if operation == "check_package_updates":
            return {"updates": [{"id": item["id"], "title": item["title"], "kb": [], "categories": item["categories"], "size_bytes": 0, "reboot_required": False} for item in rows]}
        return {"packages": [{"id": item["id"], "name": item["title"], "version": item.get("version", ""), "kind": "cask" if "cask" in item["categories"] else "formula"} for item in rows]}
    if manager == "winget" and isinstance(json_data, (dict, list)):
        def collect(value: object) -> None:
            if isinstance(value, dict):
                identifier = value.get("PackageIdentifier") or value.get("full_name") or value.get("name")
                name = value.get("PackageName") or value.get("name") or identifier
                version = value.get("Version") or value.get("installed_versions") or value.get("versions") or ""
                if isinstance(identifier, str) and PACKAGE_RE.fullmatch(identifier) and len(rows) < 256:
                    rows.append({"id": identifier, "title": str(name)[:512], "kb": [], "categories": ["package"], "size_bytes": 0, "reboot_required": False, "version": str(version)[:128]})
                for child in value.values(): collect(child)
            elif isinstance(value, list):
                for child in value: collect(child)
        collect(json_data)
        if operation == "check_package_updates":
            return {"updates": [{"id": item["id"], "title": item["title"], "kb": [], "categories": ["homebrew"], "size_bytes": 0, "reboot_required": False} for item in rows]}
        return {"packages": [{"id": item["id"], "name": item["title"], "version": item.get("version", ""), "kind": "formula"} for item in rows]}
    for raw in output.splitlines():
        line = raw.strip()
        if not line or line.startswith(("Listing", "Last metadata", "Loading", "Reading", "Installed Packages", "Available Packages", "Obsoleting Packages")):
            continue
        if manager == "apt-get" and operation == "check_system_updates":
            match = re.match(r"^Inst\s+(\S+)", line)
            if not match:
                continue
            token = match.group(1).split(":")[0]
        elif manager == "apt-get" and operation == "get_package_info":
            match = re.match(r"^Package:\s*(\S+)", line)
            if not match:
                continue
            token = match.group(1)
        elif manager == "zypper":
            columns = [value.strip() for value in line.split("|")]
            index = 2 if operation == "check_system_updates" else 1
            if len(columns) <= index:
                continue
            token = columns[index]
            if token.lower() in {"name", "repository", "current version", "available version", "arch"}:
                continue
        elif manager in {"dnf", "dnf5", "yum", "pacman"} and operation == "get_package_info":
            match = re.match(r"^Name\s*:\s*(\S+)", line, flags=re.IGNORECASE)
            if not match:
                continue
            token = match.group(1)
        else:
            token = re.split(r"\s+", line, maxsplit=1)[0].split("/")[0]
        if not PACKAGE_RE.fullmatch(token):
            continue
        row = {"id": token, "title": line[:512], "kb": [], "categories": ["package"], "size_bytes": 0, "reboot_required": False}
        rows.append(row)
        if len(rows) >= 256:
            break
    return {"updates": rows} if operation == "check_system_updates" else {"packages": [{"id": item["id"], "name": item["title"], "version": "", "kind": "formula"} for item in rows]}


def _init_system() -> str:
    if os.name == "nt":
        return "windows"
    if shutil.which("systemctl"):
        return "systemd"
    if shutil.which("rc-update"):
        return "openrc"
    if shutil.which("launchctl"):
        return "launchd"
    return "unknown"


def _identity() -> tuple[str, bool, bool]:
    if os.name == "nt":
        try:
            import ctypes
            elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            elevated = False
        return os.environ.get("USERNAME", "unknown"), elevated, False
    uid = os.geteuid() if hasattr(os, "geteuid") else -1
    import pwd

    try:
        username = pwd.getpwuid(uid).pw_name
    except KeyError:
        username = f"UID {uid}"
    return username, uid == 0, bool(shutil.which("sudo"))


def _run_text(argv: tuple[str, ...], timeout: int = 3) -> str:
    try:
        result = subprocess.run(argv, check=False, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def _windows_identity() -> tuple[str, str]:
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        return str(winreg.QueryValueEx(key, "ProductName")[0]), str(winreg.QueryValueEx(key, "CurrentBuildNumber")[0])
    except (ImportError, OSError):
        return "", ""


def _windows_reboot_pending() -> bool:
    """检查 Windows 原生 Pending Reboot 注册表标记；读取失败不猜测为真。"""
    try:
        import winreg
        checks = (
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending", None),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired", None),
            (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations"),
        )
        for hive, path, value in checks:
            try:
                key = winreg.OpenKey(hive, path)
                if value is None:
                    return True
                if winreg.QueryValueEx(key, value)[0]:
                    return True
            except OSError:
                continue
    except ImportError:
        return False
    return False


def _windows_update_status() -> tuple[bool, str, str, bool]:
    """只读取原生配置，区分 API 缺失、服务禁用与 WSUS/策略管理。"""
    api_supported = bool(_first_command("powershell.exe", "powershell"))
    service_state = "unknown"
    policy_state = "unknown"
    wsus_managed = False
    try:
        import winreg

        try:
            service_key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\wuauserv")
            start_type = int(winreg.QueryValueEx(service_key, "Start")[0])
            service_state = "disabled" if start_type == 4 else "available"
        except (OSError, ValueError, TypeError):
            pass
        try:
            update_key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate")
            wsus_managed = bool(str(winreg.QueryValueEx(update_key, "WUServer")[0]).strip())
        except OSError:
            pass
        def policy_enabled(path: str, name: str) -> bool:
            try:
                policy_key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path)
                return int(winreg.QueryValueEx(policy_key, name)[0]) != 0
            except (OSError, ValueError, TypeError):
                return False

        policy_restricted = (
            policy_enabled(r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "DisableWindowsUpdateAccess")
            or policy_enabled(r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate")
        )
        policy_state = "restricted" if policy_restricted else ("wsus_managed" if wsus_managed else "unmanaged")
    except ImportError:
        pass
    return api_supported, service_state, policy_state, wsus_managed


def _repository_config_paths(manager: str) -> Iterable[Path]:
    """惰性枚举固定目录内的源配置，调用方必须限制消费数量。"""
    if manager == "apt-get":
        return chain(
            (Path("/etc/apt/sources.list"),),
            Path("/etc/apt/sources.list.d").glob("*.list"),
            Path("/etc/apt/sources.list.d").glob("*.sources"),
        )
    if manager in {"dnf", "dnf5", "yum"}:
        return Path("/etc/yum.repos.d").glob("*.repo")
    if manager == "zypper":
        return Path("/etc/zypp/repos.d").glob("*.repo")
    if manager == "apk":
        return (Path("/etc/apk/repositories"),)
    return ()


def _repository_configuration(manager: str) -> tuple[tuple[str, ...], bool]:
    """有界读取源配置；任何不能完整验证的配置都阻断包管理写操作。"""
    endpoints: list[str] = []
    verified = True
    try:
        paths = tuple(islice(_repository_config_paths(manager), MAX_REPOSITORY_CONFIG_FILES + 1))
    except OSError:
        return (), False
    if len(paths) > MAX_REPOSITORY_CONFIG_FILES:
        paths = paths[:MAX_REPOSITORY_CONFIG_FILES]
        verified = False
    if not paths and manager in {"apt-get", "dnf", "dnf5", "yum", "zypper", "apk"}:
        return (), False
    readable_source_found = False
    for path in paths:
        try:
            with path.open("rb") as source:
                raw = source.read(MAX_REPOSITORY_CONFIG_BYTES + 1)
        except FileNotFoundError:
            continue
        except OSError:
            verified = False
            continue
        readable_source_found = True
        if len(raw) > MAX_REPOSITORY_CONFIG_BYTES:
            raw = raw[:MAX_REPOSITORY_CONFIG_BYTES]
            verified = False
        lines = raw.decode("utf-8", errors="replace").splitlines()
        if len(lines) > MAX_REPOSITORY_CONFIG_LINES:
            lines = lines[:MAX_REPOSITORY_CONFIG_LINES]
            verified = False
        for raw in lines:
            endpoint = _repository_endpoint_from_line(raw)
            if not endpoint:
                continue
            if endpoint not in endpoints and len(endpoints) < 3:
                endpoints.append(endpoint)
    if manager in {"apt-get", "dnf", "dnf5", "yum", "zypper", "apk"} and not readable_source_found:
        verified = False
    return tuple(endpoints), verified


def _repository_endpoints(manager: str) -> tuple[str, ...]:
    """供只需端点的调用方使用；验证状态由配置快照一并返回。"""
    return _repository_configuration(manager)[0]


def _repository_endpoint_from_line(raw: str) -> str | None:
    """解析一个受限的软件源配置行，返回 host:port，绝不执行配置内容。"""
    line = raw.strip()
    if not line or line.startswith("#"):
        return None
    match = re.search(
        r"(?:(?:baseurl|metalink|mirrorlist)\s*=\s*|deb(?:\s+\[[^]]+\])?\s+|Server\s*=\s*|URIs:\s*)?(https?://[^\s#]+)",
        line,
    )
    if not match:
        return None
    try:
        parsed = urlparse(match.group(1))
        if not parsed.hostname:
            return None
        return f"{parsed.hostname}:{parsed.port or (443 if parsed.scheme == 'https' else 80)}"
    except ValueError:
        return None


def _probe_repositories(endpoints: Iterable[str]) -> list[dict[str, str]]:
    """有界只读 DNS/TCP 探测，不刷新缓存也不调用包管理器。"""
    key = tuple(endpoints)[:3]
    now = time.monotonic()
    with _repository_probe_cache_lock:
        cached = _repository_probe_cache.get(key)
    if cached is not None and cached[0] > now:
        return [{"code": code, "message": message} for code, message in cached[1]]
    blockers: list[dict[str, str]] = []
    deadline = now + REPOSITORY_PROBE_TIMEOUT_SECONDS
    for endpoint in key:
        if time.monotonic() >= deadline:
            blockers.append({"code": "PRECHECK_TIMEOUT", "message": "软件源网络预检超时，请稍后重试"})
            break
        host, separator, port_text = endpoint.rpartition(":")
        if not separator or not host or not port_text.isdecimal():
            continue
        port = int(port_text)
        try:
            socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror:
            blockers.append({"code": "DNS_FAILURE", "message": f"无法解析软件源主机 {host}"})
            continue
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                blockers.append({"code": "PRECHECK_TIMEOUT", "message": "软件源网络预检超时，请稍后重试"})
                break
            with socket.create_connection((host, port), timeout=min(1.0, remaining)):
                pass
        except OSError:
            blockers.append({"code": "REPOSITORY_UNAVAILABLE", "message": f"无法连接软件源 {host}:{port}"})
    cached_result = tuple((item["code"], item["message"]) for item in blockers)
    with _repository_probe_cache_lock:
        _repository_probe_cache[key] = (time.monotonic() + REPOSITORY_PROBE_CACHE_TTL_SECONDS, cached_result)
    return blockers


def detect_system_profile() -> SystemProfile:
    """检测系统及明确可用的维护能力；不能识别时从不猜测包管理器。"""
    system = platform.system()
    architecture = platform.machine() or "unknown"
    identity, elevated, supports_sudo = _identity()
    if system == "Linux":
        release = _read_os_release()
        linux_id = release.get("ID", "").lower()
        like = tuple(item.lower() for item in release.get("ID_LIKE", "").split() if item)
        manager = _linux_package_manager(linux_id, like)
        capabilities = _capabilities_for_manager(manager, elevated or supports_sudo)
        wrt=_read_os_release((Path("/etc/openwrt_release"),)) if linux_id=="openwrt" else {}
        kver=""
        if wrt:
            try:
                # The active kernel's installed feed file declares an exact kmods ABI.
                files=sorted(Path("/etc/apk/repositories.d").glob("*.list"))[:16]
                for rf in files:
                    if rf.is_symlink() or rf.stat().st_size>65536:continue
                    m=re.search(r"/kmods/([A-Za-z0-9._+-]{1,128})/packages\.adb(?:\s|$)",rf.read_text())
                    if m:kver=m[1];break
            except OSError:pass
        if manager in ("apt-get","dnf","dnf5","yum","apk") and elevated:
            capabilities = (*capabilities,"os_package_proxy_v1")
        repository_endpoints, repository_configuration_verified = _repository_configuration(manager)
        return SystemProfile(
            os_family="linux", product_name=release.get("NAME", "Linux"),
            version=release.get("VERSION", platform.release()), build_version=platform.version(),
            architecture=architecture, linux_id=linux_id, id_like=like,
            openwrt_target=wrt.get("DISTRIB_TARGET",""),openwrt_arch=wrt.get("DISTRIB_ARCH",""),kernel_vermagic=kver,
            version_id=release.get("VERSION_ID", ""), version_codename=release.get("VERSION_CODENAME", ""),
            pretty_name=release.get("PRETTY_NAME", ""), init_system=_init_system(), package_manager=manager,
            execution_identity=identity, elevated=elevated, supports_sudo=supports_sudo,
            capabilities=capabilities, support_state="supported" if manager else "unrecognized",
            reboot_required=Path("/var/run/reboot-required").exists(),
            repository_endpoints=repository_endpoints,
            repository_configuration_verified=repository_configuration_verified and (bool(repository_endpoints) or manager not in {"apt-get", "dnf", "dnf5", "yum", "zypper", "apk"}),
        )
    if system == "Windows":
        release, version, csd, _ = platform.win32_ver()
        product_name, build_number = _windows_identity()
        winget = bool(shutil.which("winget"))
        windows_api, windows_service, windows_policy, wsus_managed = _windows_update_status()
        capabilities = ["detect_system", "get_reboot_required"]
        if windows_api and windows_service != "disabled":
            capabilities.extend(("check_system_updates", "install_system_updates"))
        if winget:
            capabilities.extend(("list_installed_packages", "search_packages", "get_package_info", "install_packages", "remove_packages", "upgrade_packages", "upgrade_all_packages"))
        return SystemProfile(
            os_family="windows", product_name=product_name or release or "Windows", version=version or platform.release(),
            build_version=build_number or csd or platform.version(), architecture=architecture,
            system_role="server" if "server" in (product_name or release or "").lower() else "desktop", init_system="windows",
            package_manager="winget" if winget else "", execution_identity=identity, elevated=elevated,
            supports_sudo=False, capabilities=tuple(capabilities), support_state="supported",
            windows_update_api_supported=windows_api, windows_update_service_state=windows_service,
            windows_update_policy_state=windows_policy, windows_update_wsus_managed=wsus_managed,
        )
    if system == "Darwin":
        product_version = _run_text(("sw_vers", "-productVersion")) or platform.mac_ver()[0]
        build = _run_text(("sw_vers", "-buildVersion")) or platform.version()
        brew = bool(shutil.which("brew"))
        softwareupdate = bool(shutil.which("softwareupdate"))
        capabilities = ["detect_system", "get_reboot_required"]
        if softwareupdate:
            capabilities.extend(("check_system_updates", "install_system_updates"))
        if brew:
            capabilities.extend(("check_package_updates", "refresh_package_metadata", "list_installed_packages", "search_packages", "get_package_info", "install_packages", "remove_packages", "upgrade_packages", "upgrade_all_packages", "clean_package_cache"))
        return SystemProfile(
            os_family="macos", product_name="macOS", version=product_version, build_version=build,
            architecture=architecture, init_system="launchd", package_manager="brew" if brew else "",
            execution_identity=identity, elevated=elevated, supports_sudo=supports_sudo,
            capabilities=tuple(capabilities), support_state="supported" if softwareupdate else "unsupported",
        )
    return SystemProfile(
        os_family=system.lower() or "unknown", product_name=system or "Unknown", version=platform.release(),
        build_version=platform.version(), architecture=architecture, execution_identity=identity,
        elevated=elevated, supports_sudo=supports_sudo, capabilities=("detect_system",), support_state="unsupported",
    )


def _capabilities_for_manager(manager: str, privileged: bool) -> tuple[str, ...]:
    base = ["detect_system", "get_reboot_required", "check_system_updates", "list_installed_packages", "search_packages", "get_package_info"]
    if not manager:
        return tuple(base)
    base.extend(("install_packages", "remove_packages", "upgrade_packages", "upgrade_all_packages", "clean_package_cache", "autoremove_packages"))
    if manager in {"apt-get", "dnf5", "dnf", "yum", "zypper", "apk"}:
        base.append("refresh_package_metadata")
    if manager in {"apt-get", "dnf5", "dnf", "yum", "zypper"}:
        base.append("repair_package_manager")
    if manager in {"apt-get", "dnf5", "dnf", "zypper"}:
        base.append("release_upgrade")
    if privileged:
        base.append("privileged_maintenance")
    return tuple(base)


def _validate_packages(packages: Iterable[str]) -> tuple[str, ...]:
    values = tuple(str(item).strip() for item in packages)
    if not values or len(values) > 64 or any(not PACKAGE_RE.fullmatch(value) for value in values):
        raise MaintenanceExecutionError("INVALID_PACKAGE", "软件包标识非法或数量超限")
    return values


def _validate_search(query: str) -> str:
    value = str(query).strip()
    if not SEARCH_RE.fullmatch(value):
        raise MaintenanceExecutionError("INVALID_SEARCH", "软件包搜索词非法")
    return value


def _success_exit_codes(profile: SystemProfile, operation: OperationName) -> frozenset[int]:
    """仅保留各工具已文档化的非零成功码，绝不把通用失败码吞掉。"""
    if operation == "check_system_updates" and profile.package_manager in {"dnf", "dnf5", "yum"}:
        return frozenset({0, 100})
    return frozenset({0})


def _execution_environment(profile: SystemProfile) -> dict[str, str] | None:
    """只为已知需要的适配器添加固定非交互环境，不接收用户输入。"""
    if profile.package_manager != "apt-get":
        return None
    return {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "DEBIAN_FRONTEND": "noninteractive",
    }


class PackageManagerAdapter:
    """只负责把受限维护操作映射为固定 argv。"""

    def __init__(self, manager: str):
        self.manager = manager

    def argv_for(self, operation: OperationName, packages: Iterable[str] = (), query: str = "", package_kind: str = "formula") -> tuple[str, ...]:
        package_operations = {"get_package_info", "install_packages", "remove_packages", "upgrade_packages"}
        package_values = _validate_packages(packages) if operation in package_operations else ()
        search = _validate_search(query) if operation == "search_packages" else ""
        if self.manager == "apt-get":
            return self._apt(operation, package_values, search)
        if self.manager in {"dnf", "dnf5", "yum"}:
            return self._dnf(operation, package_values, search)
        if self.manager == "zypper":
            return self._zypper(operation, package_values, search)
        if self.manager == "pacman":
            return self._pacman(operation, package_values, search)
        if self.manager == "apk":
            return self._apk(operation, package_values, search)
        if self.manager == "winget":
            return self._winget(operation, package_values, search)
        if self.manager == "brew":
            return self._brew(operation, package_values, search, package_kind)
        raise MaintenanceExecutionError("PACKAGE_MANAGER_NOT_FOUND", "节点没有受支持的软件包管理器")

    def _apt(self, op: OperationName, packages: tuple[str, ...], query: str) -> tuple[str, ...]:
        mapping = {
            "check_system_updates": ("apt-get", "-s", "upgrade"), "list_installed_packages": ("dpkg-query", "-W", "-f=${binary:Package}\t${Version}\n"),
            "refresh_package_metadata": ("apt-get", "update"),
            "search_packages": ("apt-cache", "search", query), "get_package_info": ("apt-cache", "show", *packages),
            "install_packages": ("apt-get", "-y", "install", *packages), "remove_packages": ("apt-get", "-y", "remove", *packages),
            "upgrade_packages": ("apt-get", "-y", "--only-upgrade", "install", *packages), "upgrade_all_packages": ("apt-get", "-y", "full-upgrade"),
            "clean_package_cache": ("apt-get", "clean"), "autoremove_packages": ("apt-get", "-y", "autoremove"), "repair_package_manager": ("dpkg", "--configure", "-a"),
            "release_upgrade": ("do-release-upgrade", "-f", "DistUpgradeViewNonInteractive"),
        }
        return mapping[op]

    def _dnf(self, op: OperationName, packages: tuple[str, ...], query: str) -> tuple[str, ...]:
        tool = self.manager
        mapping = {
            "check_system_updates": (tool, "check-update"), "list_installed_packages": (tool, "list", "installed"),
            "refresh_package_metadata": (tool, "makecache"),
            "search_packages": (tool, "search", query), "get_package_info": (tool, "info", *packages),
            "install_packages": (tool, "-y", "install", *packages), "remove_packages": (tool, "-y", "remove", *packages),
            "upgrade_packages": (tool, "-y", "upgrade", *packages), "upgrade_all_packages": (tool, "-y", "upgrade"),
            "clean_package_cache": (tool, "clean", "all"), "autoremove_packages": (tool, "-y", "autoremove"), "repair_package_manager": (tool, "check"),
            "release_upgrade": (tool, "-y", "system-upgrade", "download"),
        }
        return mapping[op]

    def _zypper(self, op: OperationName, packages: tuple[str, ...], query: str) -> tuple[str, ...]:
        if op == "autoremove_packages":
            raise MaintenanceExecutionError("OPERATION_UNSUPPORTED", "Zypper 自动清理在 v1 需要显式影响清单，因此已拒绝")
        mapping = {
            "check_system_updates": ("zypper", "--non-interactive", "list-updates"), "list_installed_packages": ("zypper", "--non-interactive", "search", "--installed-only"),
            "refresh_package_metadata": ("zypper", "--non-interactive", "refresh"),
            "search_packages": ("zypper", "--non-interactive", "search", query), "get_package_info": ("zypper", "--non-interactive", "info", *packages),
            "install_packages": ("zypper", "--non-interactive", "install", *packages), "remove_packages": ("zypper", "--non-interactive", "remove", *packages),
            "upgrade_packages": ("zypper", "--non-interactive", "update", *packages), "upgrade_all_packages": ("zypper", "--non-interactive", "update"),
            "clean_package_cache": ("zypper", "--non-interactive", "clean", "--all"), "repair_package_manager": ("zypper", "--non-interactive", "verify"),
            "release_upgrade": ("zypper", "--non-interactive", "dup"),
        }
        return mapping[op]

    def _pacman(self, op: OperationName, packages: tuple[str, ...], query: str) -> tuple[str, ...]:
        mapping = {
            "check_system_updates": ("pacman", "-Qu"), "list_installed_packages": ("pacman", "-Q"),
            "search_packages": ("pacman", "-Ss", query), "get_package_info": ("pacman", "-Si", *packages),
            "install_packages": ("pacman", "--noconfirm", "-S", *packages), "remove_packages": ("pacman", "--noconfirm", "-Rns", *packages),
            "upgrade_packages": ("pacman", "--noconfirm", "-S", *packages), "upgrade_all_packages": ("pacman", "--noconfirm", "-Syu"),
            "clean_package_cache": ("pacman", "--noconfirm", "-Scc"),
        }
        if op == "autoremove_packages":
            raise MaintenanceExecutionError("OPERATION_UNSUPPORTED", "Pacman 自动清理需要先计算孤立包，v1 不执行动态命令")
        if op not in mapping:
            raise MaintenanceExecutionError("OPERATION_UNSUPPORTED", "Pacman 不支持该受控维护操作")
        return mapping[op]

    def _apk(self, op: OperationName, packages: tuple[str, ...], query: str) -> tuple[str, ...]:
        if op == "autoremove_packages":
            raise MaintenanceExecutionError("OPERATION_UNSUPPORTED", "APK 自动清理在 v1 需要显式影响清单，因此已拒绝")
        mapping = {
            "check_system_updates": ("apk", "version", "-l", "<"), "list_installed_packages": ("apk", "info", "-v"),
            "refresh_package_metadata": ("apk", "update"),
            "search_packages": ("apk", "search", query), "get_package_info": ("apk", "info", *packages),
            "install_packages": ("apk", "add", *packages), "remove_packages": ("apk", "del", *packages),
            "upgrade_packages": ("apk", "upgrade", *packages), "upgrade_all_packages": ("apk", "upgrade"),
            "clean_package_cache": ("apk", "cache", "clean"),
        }
        if op not in mapping:
            raise MaintenanceExecutionError("OPERATION_UNSUPPORTED", "APK 不支持该受控维护操作")
        return mapping[op]

    def _winget(self, op: OperationName, packages: tuple[str, ...], query: str) -> tuple[str, ...]:
        if op in {"get_package_info", "install_packages", "remove_packages", "upgrade_packages"} and len(packages) != 1:
            raise MaintenanceExecutionError("WINGET_SINGLE_PACKAGE_REQUIRED", "winget 单项操作一次只能处理一个软件包")
        common = ("--disable-interactivity", "--accept-source-agreements", "--accept-package-agreements")
        mapping = {
            "list_installed_packages": ("winget", "list", "--output", "json"), "search_packages": ("winget", "search", "--query", query, "--output", "json"),
            "get_package_info": ("winget", "show", "--id", packages[0], "--exact", "--output", "json"),
            "install_packages": ("winget", "install", "--id", packages[0], "--exact", *common), "remove_packages": ("winget", "uninstall", "--id", packages[0], "--exact", *common),
            "upgrade_packages": ("winget", "upgrade", "--id", packages[0], "--exact", *common), "upgrade_all_packages": ("winget", "upgrade", "--all", *common),
        }
        if op not in mapping:
            raise MaintenanceExecutionError("OPERATION_UNSUPPORTED", "winget 不支持该受控维护操作")
        return mapping[op]

    def _brew(self, op: OperationName, packages: tuple[str, ...], query: str, kind: str) -> tuple[str, ...]:
        if kind not in {"formula", "cask"}:
            raise MaintenanceExecutionError("INVALID_PACKAGE_KIND", "Homebrew 软件包类型必须是 formula 或 cask")
        cask = ("--cask",) if kind == "cask" else ()
        mapping = {
            "check_system_updates": ("brew", "outdated", "--json=v2"), "list_installed_packages": ("brew", "list", "--versions", *cask),
            "check_package_updates": ("brew", "outdated", "--json=v2", *cask),
            "refresh_package_metadata": ("brew", "update"),
            "search_packages": ("brew", "search", query), "get_package_info": ("brew", "info", "--json=v2", *cask, *packages),
            "install_packages": ("brew", "install", *cask, *packages), "remove_packages": ("brew", "uninstall", *cask, *packages),
            "upgrade_packages": ("brew", "upgrade", *cask, *packages), "upgrade_all_packages": ("brew", "upgrade"),
            "clean_package_cache": ("brew", "cleanup"),
        }
        if op not in mapping:
            raise MaintenanceExecutionError("OPERATION_UNSUPPORTED", "Homebrew 不支持该受控维护操作")
        return mapping[op]


ProgressCallback = Callable[[dict[str, object]], Awaitable[None]]


class SystemMaintenanceExecutor:
    """以固定 argv 运行适配器命令，支持流式输出、取消和输出限额。"""

    def __init__(self) -> None:
        self._processes: dict[str, asyncio.subprocess.Process] = {}
        self._structured_results: dict[str, dict[str, object]] = {}
        self._captured_stdout: dict[str, str] = {}

    @staticmethod
    def _requires_elevation(profile: SystemProfile, operation: OperationName) -> bool:
        """Homebrew 写入自身用户目录，不应因为它修改状态就错误要求 root。"""
        return operation not in READ_OPERATIONS and profile.package_manager != "brew"

    def preflight(self, profile: SystemProfile, operation: OperationName) -> dict[str, object]:
        blockers: list[dict[str, str]] = []
        if profile.support_state != "supported":
            blockers.append({"code": "OS_UNSUPPORTED", "message": "节点操作系统无法识别或不受支持"})
        if operation not in profile.capabilities:
            blockers.append({"code": "CAPABILITY_UNSUPPORTED", "message": "节点不支持该维护操作"})
        if profile.os_family == "windows" and operation in {"check_system_updates", "install_system_updates"}:
            if not profile.windows_update_api_supported:
                blockers.append({"code": "WINDOWS_UPDATE_UNAVAILABLE", "message": "Windows Update 原生 API 或 PowerShell 不可用"})
            elif profile.windows_update_service_state == "disabled":
                blockers.append({"code": "WINDOWS_UPDATE_SERVICE_DISABLED", "message": "Windows Update 服务已被禁用"})
            elif profile.windows_update_policy_state == "restricted":
                blockers.append({"code": "WINDOWS_UPDATE_POLICY_RESTRICTED", "message": "Windows 更新策略限制了此节点的受控更新"})
        if self._requires_elevation(profile, operation) and not profile.elevated:
            blockers.append({"code": "INSUFFICIENT_PRIVILEGE", "message": "Agent 未以管理员/root 身份运行；不会请求 sudo 密码"})
        if operation in PACKAGE_STATE_OPERATIONS and self._package_manager_busy(profile.package_manager):
            blockers.append({"code": "PACKAGE_MANAGER_BUSY", "message": "检测到另一个包管理器进程正在运行，请等待后重试"})
        if profile.package_manager == "apt-get" and self._dpkg_incomplete():
            blockers.append({"code": "DPKG_INCOMPLETE", "message": "检测到未完成的 dpkg 配置；请先通过受控修复流程处理"})
        disk = psutil.disk_usage("/")
        if operation in PACKAGE_STATE_OPERATIONS and disk.free < 512 * 1024 * 1024:
            blockers.append({"code": "DISK_SPACE_LOW", "message": "系统盘剩余空间低于 512 MiB"})
        if operation in PACKAGE_STATE_OPERATIONS:
            if not profile.repository_configuration_verified:
                blockers.append({"code": "REPOSITORY_CONFIGURATION_UNVERIFIABLE", "message": "未找到可验证的软件源配置，已拒绝修改包管理器状态"})
            blockers.extend(_probe_repositories(profile.repository_endpoints))
        return {"ok": not blockers, "blockers": blockers, "disk_free_bytes": disk.free, "requires_privilege": self._requires_elevation(profile, operation)}

    @staticmethod
    def _dpkg_incomplete() -> bool:
        updates = Path("/var/lib/dpkg/updates")
        try:
            return updates.is_dir() and any(updates.iterdir())
        except OSError:
            return False

    @staticmethod
    def _package_manager_busy(manager: str) -> bool:
        names = {
            "apt-get": {"apt", "apt-get", "dpkg", "unattended-upgr"},
            "dnf": {"dnf", "dnf5", "yum", "rpm"},
            "dnf5": {"dnf", "dnf5", "yum", "rpm"},
            "yum": {"dnf", "dnf5", "yum", "rpm"},
            "zypper": {"zypper", "rpm"},
            "pacman": {"pacman"},
            "apk": {"apk"},
            "winget": {"winget", "appinstaller"},
            "brew": {"brew"},
        }.get(manager, set())
        if not names:
            return False
        current_pid = os.getpid()
        try:
            for process in psutil.process_iter(("pid", "name")):
                if process.info.get("pid") == current_pid:
                    continue
                name = str(process.info.get("name") or "").lower()
                if any(candidate in name for candidate in names):
                    return True
        except (psutil.Error, OSError):
            # 无法可靠枚举进程时不猜测“安全”，由真正执行阶段继续受平台锁保护。
            return False
        return False

    async def execute(self, request_id: str, profile: SystemProfile, operation: OperationName, *, packages: Iterable[str] = (), update_ids: Iterable[str] = (), query: str = "", package_kind: str = "formula", timeout_seconds: int = 3600, progress: ProgressCallback | None = None,
                      repo_config=None) -> int:
        if operation not in profile.capabilities:
            raise MaintenanceExecutionError("CAPABILITY_UNSUPPORTED", "节点不支持该维护操作")
        if self._requires_elevation(profile, operation) and not profile.elevated:
            raise MaintenanceExecutionError("INSUFFICIENT_PRIVILEGE", "Agent 未以管理员/root 身份运行；不会请求 sudo 密码")
        if operation == "get_reboot_required":
            if profile.os_family == "macos":
                code = await self._run(request_id, ("softwareupdate", "--list"), timeout_seconds, progress, capture_stdout=True)
                structured = _parse_softwareupdate_output(self._captured_stdout.pop(request_id, ""))
                self._structured_results[request_id] = structured
                reboot = bool(structured.get("reboot_required", False))
                if progress:
                    await progress({"phase": "completed", "reboot_required": reboot})
                return code
            if progress:
                await progress({"phase": "completed", "reboot_required": self.reboot_required(profile)})
            return 0
        if operation in {"check_system_updates", "install_system_updates"} and profile.os_family == "macos":
            selected_updates = tuple(update_ids)
            if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._+-]{0,127}", item) for item in selected_updates):
                raise MaintenanceExecutionError("MACOS_UPDATE_ID_INVALID", "macOS 更新标识非法")
            argv = ("softwareupdate", "--install", *selected_updates) if operation == "install_system_updates" and selected_updates else (("softwareupdate", "--install", "--all") if operation == "install_system_updates" else ("softwareupdate", "--list"))
            code = await self._run(request_id, argv, timeout_seconds, progress, capture_stdout=True)
            self._structured_results[request_id] = _parse_softwareupdate_output(self._captured_stdout.pop(request_id, ""))
            return code
        elif operation in {"check_system_updates", "install_system_updates"} and profile.os_family == "windows":
            selected_kbs = tuple(update_ids)
            if any(not re.fullmatch(r"KB\d{1,12}", item, flags=re.IGNORECASE) for item in selected_kbs):
                raise MaintenanceExecutionError("WINDOWS_UPDATE_ID_INVALID", "Windows 更新选择必须使用检查结果中的 KB 标识")
            script = Path(__file__).with_name("windows_update.ps1")
            if not script.is_file():
                raise MaintenanceExecutionError("WINDOWS_UPDATE_UNAVAILABLE", "Windows Update 原生适配脚本不可用")
            executable = _first_command("powershell.exe", "powershell")
            if not executable:
                raise MaintenanceExecutionError("WINDOWS_UPDATE_UNAVAILABLE", "未找到 Windows PowerShell")
            argv = (executable, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script))
            code = await self._run(request_id, argv, timeout_seconds, progress, input_data=json.dumps({"operation": operation, "update_ids": list(selected_kbs)}).encode("utf-8"), capture_stdout=True)
            return code
        else:
            argv = PackageManagerAdapter(profile.package_manager).argv_for(operation, packages, query, package_kind)
        if repo_config is not None:
            from node_agent.services.managed_repos import ephemeral
            bundle,origin=repo_config
            if argv[0] not in ("apt-get","apt-cache","dnf","dnf5","yum","apk"):
                raise MaintenanceExecutionError("REPOSITORY_UNSUPPORTED","该操作不能使用隔离软件源")
            with ephemeral(bundle,origin,request_id) as overrides:
                if argv[0]=="apk":
                    from node_agent.services.managed_apk import ephemeral_auth
                    with ephemeral_auth(bundle,repo=overrides[1]) as (private_env,fds):
                        env=dict(_execution_environment(profile) or os.environ)
                        for k in ("HTTP_AUTH","HTTP_PROXY_AUTH","http_proxy","https_proxy","HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","all_proxy"):env.pop(k,None)
                        env.update(private_env)
                        code=await self._run(request_id,(argv[0],*overrides,*argv[1:]),timeout_seconds,progress,environment=env,
                            inherited_fds=fds,capture_stdout=operation in {"search_packages","check_system_updates","check_package_updates","list_installed_packages","get_package_info"})
                else:
                    if argv[0] in ("apt-get","apt-cache") and operation!="refresh_package_metadata":
                        refresh=await self._run(request_id,("apt-get",*overrides,"update"),min(timeout_seconds,180),progress,
                            environment=_execution_environment(profile))
                        if refresh:return refresh
                    code=await self._run(request_id,(argv[0],*overrides,*argv[1:]),timeout_seconds,progress,
                        capture_stdout=operation in {"search_packages","check_system_updates","check_package_updates","list_installed_packages","get_package_info"},
                        success_exit_codes=_success_exit_codes(profile,operation),environment=_execution_environment(profile))
            if operation=="search_packages":
                self._structured_results[request_id]={"packages":_parse_package_search_output(self._captured_stdout.pop(request_id,""),package_kind)}
            elif operation in {"check_system_updates","check_package_updates","list_installed_packages","get_package_info"}:
                self._structured_results[request_id]=_parse_package_listing_output(self._captured_stdout.pop(request_id,""),manager=profile.package_manager,operation=operation)
            return code
        if argv[0]=="apk":
            from node_agent.services import openwrt_apk_scope as scoped
            managed=Path("/")/scoped.SCOPE
            if (managed/"repositories").exists():
                # An active scoped OpenWrt binding must never fall back to the original public sources.
                env=scoped.scoped_env(Path("/"),managed/"repositories");env["SSL_CERT_FILE"]=str(managed/"ca.pem")
                argv=(argv[0],"--repositories-file",str(managed/"repositories"),"--keys-dir",str(managed/"keys"),"--no-cache",*argv[1:])
            else:env=_execution_environment(profile)
        else:env=_execution_environment(profile)
        capture_output = operation in {"search_packages", "check_system_updates", "check_package_updates", "list_installed_packages", "get_package_info"}
        code = await self._run(
            request_id, argv, timeout_seconds, progress, capture_stdout=capture_output,
            success_exit_codes=_success_exit_codes(profile, operation), environment=env,
        )
        if operation == "search_packages":
            self._structured_results[request_id] = {"packages": _parse_package_search_output(self._captured_stdout.pop(request_id, ""), package_kind)}
        elif operation in {"check_system_updates", "check_package_updates", "list_installed_packages", "get_package_info"}:
            self._structured_results[request_id] = _parse_package_listing_output(self._captured_stdout.pop(request_id, ""), manager=profile.package_manager, operation=operation)
        return code

    @staticmethod
    def reboot_required(profile: SystemProfile) -> bool:
        if profile.os_family == "linux":
            return Path("/var/run/reboot-required").exists()
        if profile.os_family == "windows":
            return _windows_reboot_pending()
        return False

    async def cancel(self, request_id: str) -> None:
        process = self._processes.get(request_id)
        if process is not None:
            await self._terminate(process)

    def take_structured_result(self, request_id: str) -> dict[str, object]:
        return self._structured_results.pop(request_id, {})

    async def _run(self, request_id: str, argv: tuple[str, ...], timeout_seconds: int, progress: ProgressCallback | None, input_data: bytes | None = None, capture_stdout: bool = False, success_exit_codes: frozenset[int] = frozenset({0}), environment: dict[str, str] | None = None, inherited_fds: tuple[int,...]=()) -> int:
        try:
            process = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.PIPE if input_data else asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, start_new_session=os.name != "nt", env=environment, **({"pass_fds":inherited_fds} if inherited_fds else {}))
        except OSError as exc:
            raise MaintenanceExecutionError("EXECUTION_START_FAILED", "无法启动受控维护进程", retryable=True) from exc
        self._processes[request_id] = process
        if input_data and process.stdin is not None:
            process.stdin.write(input_data)
            await process.stdin.drain()
            process.stdin.close()
        used = 0
        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []

        async def read_stream(stream: asyncio.StreamReader | None, name: str) -> None:
            nonlocal used
            if stream is None:
                return
            while True:
                chunk = await stream.read(4096)
                if not chunk:
                    return
                remaining = MAX_OUTPUT_BYTES - used
                if remaining <= 0:
                    continue
                payload = _redact_output(chunk[:remaining].decode("utf-8", errors="replace"))
                if name == "stdout" and len("".join(stdout_chunks)) < 128 * 1024:
                    stdout_chunks.append(chunk[:remaining].decode("utf-8", errors="replace"))
                if name == "stderr" and len("".join(stderr_chunks)) < 32 * 1024:
                    stderr_chunks.append(chunk[:remaining].decode("utf-8", errors="replace"))
                used += len(chunk[:remaining])
                if progress:
                    await progress({"phase": "running", "stream": name, "output": payload, "output_truncated": used >= MAX_OUTPUT_BYTES})

        readers = [asyncio.create_task(read_stream(process.stdout, "stdout")), asyncio.create_task(read_stream(process.stderr, "stderr"))]
        try:
            await asyncio.wait_for(process.wait(), timeout=max(1, min(timeout_seconds, 4 * 3600)))
        except asyncio.TimeoutError as exc:
            await self._terminate(process)
            raise MaintenanceExecutionError("TASK_TIMEOUT", "维护任务超时并已安全终止", retryable=True) from exc
        finally:
            await asyncio.gather(*readers, return_exceptions=True)
            self._processes.pop(request_id, None)
        raw_stdout = "".join(stdout_chunks).strip()
        if process.returncode not in success_exit_codes:
            try:
                structured_error = json.loads(raw_stdout)
            except json.JSONDecodeError:
                structured_error = None
            if isinstance(structured_error, dict) and structured_error.get("error_code") == "WINDOWS_UPDATE_FAILED":
                code = str(structured_error.get("hresult") or "WINDOWS_UPDATE_FAILED")[:64]
                message = _redact_output(str(structured_error.get("error_message") or "Windows Update 执行失败"))[:512]
                raise MaintenanceExecutionError(code, message, retryable=False)
            stderr = _redact_output("".join(stderr_chunks).strip())
            windows_error = re.search(r"WINDOWS_UPDATE_FAILED:\s*(.+)", stderr, flags=re.IGNORECASE)
            if windows_error:
                raise MaintenanceExecutionError("WINDOWS_UPDATE_FAILED", windows_error.group(1)[:512], retryable=False)
            raise MaintenanceExecutionError("PACKAGE_MANAGER_FAILED", f"受控维护命令失败，退出码 {process.returncode}", retryable=process.returncode in {1, 4, 5})
        if capture_stdout:
            self._captured_stdout[request_id] = raw_stdout
        if raw_stdout.startswith("{"):
            try:
                parsed = json.loads(raw_stdout)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                self._structured_results[request_id] = parsed
        return int(process.returncode or 0)

    async def _terminate(self, process: asyncio.subprocess.Process) -> None:
        if process.returncode is not None:
            return
        try:
            if os.name == "nt":
                process.terminate()
            else:
                os.killpg(process.pid, signal.SIGTERM)
            await asyncio.wait_for(process.wait(), timeout=5)
        except (ProcessLookupError, OSError, asyncio.TimeoutError):
            if process.returncode is None:
                process.kill()
                await process.wait()
