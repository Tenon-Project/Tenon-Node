import os
import ipaddress
import re
import shlex
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


UUID_RE = re.compile(r"^[0-9a-fA-F-]{1,64}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DANGEROUS_COMMAND_NAMES = {
    "rm", "mkfs", "dd", "shutdown", "reboot", "halt", "poweroff", "init",
    "systemctl", "service", "mount", "umount", "chmod", "chown", "chattr",
    "iptables", "nft", "firewall-cmd", "userdel", "groupdel", "passwd",
    "su", "sudo", "nc", "netcat", "socat",
    "bash", "sh", "zsh", "ksh", "fish", "python", "python3", "perl", "ruby",
    "php", "node", "lua", "openssl", "curl", "wget",
}
DANGEROUS_SHELL_PATTERNS = [
    re.compile(r"`[^`]+`"),
    re.compile(r"\$\([^)]*\)"),
    re.compile(r"\$\{[^}]+\}"),
    re.compile(r"\|\s*(sh|bash|zsh|python|python3|perl|ruby|php|node)\b"),
    re.compile(r"\bbase64\b.*\|\s*(sh|bash|zsh)\b"),
    re.compile(r"\b(?:bash|sh|zsh|ksh|fish|python|python3|perl|ruby|php|node|lua)\s+-[ce]\b"),
    re.compile(r"\b(?:curl|wget)\b.*\|\s*(?:sh|bash|zsh|python|python3|perl|ruby|php|node)\b"),
]
DEFAULT_DOCKER_REGISTRIES = {"docker.io", "registry-1.docker.io", "index.docker.io"}
SENSITIVE_HOST_PATHS = {
    "/", "/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/run", "/var/run",
    "/var/lib/docker", "/usr/bin", "/usr/sbin", "/bin", "/sbin",
}
METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
}


class SecurityError(ValueError):
    """Raised when a request crosses the node safety boundary."""


def data_root() -> Path:
    return Path.cwd().joinpath("data").resolve()


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def safe_join(base: str | os.PathLike, *parts: str | os.PathLike, create_dir: bool = False) -> Path:
    base_path = Path(base).resolve()
    target = base_path.joinpath(*[str(part) for part in parts]).resolve()
    if target != base_path and base_path not in target.parents:
        raise SecurityError(f"路径越界: {target}")
    if create_dir:
        target.mkdir(parents=True, exist_ok=True)
    return target


def safe_data_dir(name: str, create: bool = True) -> Path:
    if not name or "/" in name or "\\" in name or name in {".", ".."}:
        raise SecurityError(f"非法数据目录: {name}")
    path = safe_join(data_root(), name, create_dir=create)
    return path


def validate_uuid(value: Any, field: str = "uuid") -> str:
    value = str(value or "")
    if not UUID_RE.match(value) or ".." in value or "/" in value or "\\" in value:
        raise SecurityError(f"{field}格式不正确")
    return value


def validate_sha256(value: Any, field: str = "hash") -> str:
    value = str(value or "")
    if not SHA256_RE.match(value):
        raise SecurityError(f"{field}格式不正确")
    return value.lower()


def sanitize_filename(filename: Any, fallback: str) -> str:
    fallback = os.path.basename(str(fallback or "download"))
    filename = os.path.basename(str(filename or fallback))
    filename = filename.replace("\x00", "").strip()
    if not filename or filename in {".", ".."}:
        filename = fallback or "download"
    return filename[:255]


def coerce_int(value: Any, default: int, minimum: int | None = None, maximum: int | None = None) -> int:
    try:
        result = int(value)
    except (TypeError, ValueError):
        result = default
    if minimum is not None:
        result = max(minimum, result)
    if maximum is not None:
        result = min(maximum, result)
    return result


SHELL_CONTROL_OPERATORS = {
    ";", ";;", "&", "&&", "|", "||", "|&", "<", ">", ">>", "<<",
    "2>", "2>>", ">&", "<&", "(", ")",
}
SHELL_PUNCTUATION_CHARS = "|&;<>()"


def build_command_argv(command: str) -> list[str]:
    """Build a direct argv command and reject shell control operators."""
    if not isinstance(command, str) or not command.strip():
        raise SecurityError("empty command")
    if "\x00" in command:
        raise SecurityError("NUL byte")

    try:
        if os.name == "nt":
            tokens = shlex.split(command, posix=False)
        else:
            lexer = shlex.shlex(command, posix=True, punctuation_chars=SHELL_PUNCTUATION_CHARS)
            lexer.whitespace_split = True
            tokens = list(lexer)
    except ValueError as e:
        raise SecurityError(f"invalid command syntax: {e}") from e

    if not tokens:
        raise SecurityError("empty command")
    for token in tokens:
        if token in SHELL_CONTROL_OPERATORS or (
            token and all(char in SHELL_PUNCTUATION_CHARS for char in token)
        ):
            raise SecurityError(f"shell control operator not allowed: {token}")
    return tokens


def command_is_allowed(command: Any, disabled_patterns: Any = None, strict: bool = True) -> tuple[bool, str]:
    if not isinstance(command, str) or not command.strip():
        return False, "empty command"
    command = command.strip()
    if "\x00" in command:
        return False, "NUL byte"

    for pattern in _normalize_patterns(disabled_patterns):
        try:
            if re.search(pattern, command):
                return False, f"disabled pattern: {pattern}"
        except re.error:
            if pattern in command:
                return False, f"disabled text: {pattern}"

    if not strict:
        return True, ""

    for pattern in DANGEROUS_SHELL_PATTERNS:
        if pattern.search(command):
            return False, "dangerous shell expansion or pipe"

    try:
        tokens = build_command_argv(command) if strict else shlex.split(command, posix=os.name != "nt")
    except (SecurityError, ValueError) as e:
        return False, str(e) or "invalid command syntax"
    for token in tokens:
        lowered = os.path.basename(token).lower()
        # 检查精确匹配和前缀匹配（如 mkfs.ext4 匹配 mkfs）
        cmd_base = lowered.split('.')[0]
        if lowered in DANGEROUS_COMMAND_NAMES or cmd_base in DANGEROUS_COMMAND_NAMES:
            return False, f"dangerous command: {lowered}"
    return True, ""


def validate_http_url(
    url: Any,
    field: str = "url",
    *,
    allow_private_network: bool = True,
    allow_loopback: bool = False,
    allow_link_local: bool = False,
) -> str:
    text = str(url or "").strip()
    parsed = urlparse(text)
    if parsed.scheme not in {"http", "https"}:
        raise SecurityError(f"{field}只允许http/https")
    if not parsed.hostname:
        raise SecurityError(f"{field}缺少主机")
    if parsed.username or parsed.password:
        raise SecurityError(f"{field}不允许携带用户名或密码")
    _validate_host_network(
        parsed.hostname,
        field,
        allow_private_network=allow_private_network,
        allow_loopback=allow_loopback,
        allow_link_local=allow_link_local,
    )
    return text


def validate_ws_url(
    url: Any,
    field: str = "url",
    *,
    allow_private_network: bool = True,
    allow_loopback: bool = False,
    allow_link_local: bool = False,
) -> str:
    text = str(url or "").strip()
    parsed = urlparse(text)
    if parsed.scheme not in {"ws", "wss"}:
        raise SecurityError(f"{field}只允许ws/wss")
    if not parsed.hostname:
        raise SecurityError(f"{field}缺少主机")
    if parsed.username or parsed.password:
        raise SecurityError(f"{field}不允许携带用户名或密码")
    _validate_host_network(
        parsed.hostname,
        field,
        allow_private_network=allow_private_network,
        allow_loopback=allow_loopback,
        allow_link_local=allow_link_local,
    )
    return text


def validate_loopback_tcp_target(host: Any, port: Any, field: str = "target") -> tuple[str, int]:
    host_text = str(host or "127.0.0.1").strip()
    port_int = coerce_int(port, 0, minimum=1, maximum=65535)
    if port_int <= 0:
        raise SecurityError(f"{field}端口非法")
    addresses = _resolve_host_ips(host_text, field)
    if not addresses or not all(address.is_loopback for address in addresses):
        raise SecurityError(f"{field}只能连接节点本机回环地址")
    return host_text, port_int


def docker_registry_allowed(image: Any, allowed_registries: Any = None, unrestricted: bool = False) -> tuple[bool, str]:
    if unrestricted:
        return True, ""
    registry = _docker_registry(str(image or ""))
    allowed = _normalize_registry_allowlist(allowed_registries)
    if registry in allowed:
        return True, ""
    return False, f"docker registry not allowed: {registry}"


def validate_docker_bind_mounts(volumes: Any, allow_host_mounts: bool = False) -> None:
    if not volumes:
        return
    for source in _iter_docker_mount_sources(volumes):
        if not _looks_like_host_path(source):
            continue
        if not allow_host_mounts:
            raise SecurityError("Docker宿主机路径挂载未启用")
        path = Path(str(source)).expanduser().resolve()
        for sensitive in SENSITIVE_HOST_PATHS:
            sensitive_path = Path(sensitive).resolve()
            if _matches_sensitive_path(path, sensitive_path):
                raise SecurityError(f"拒绝挂载敏感宿主机路径: {path}")


def validate_docker_privileged(privileged: Any, allow_privileged: bool = False) -> None:
    if _coerce_bool(privileged) and not allow_privileged:
        raise SecurityError("Docker privileged模式未启用")


def validate_docker_volume_driver_opts(
    driver: Any,
    driver_opts: Any,
    allow_host_mounts: bool = False,
) -> None:
    """Reject Docker local volume driver bind mounts unless explicitly enabled."""
    if not isinstance(driver_opts, dict) or not driver_opts:
        return
    driver_name = str(driver or "local").strip().lower() or "local"
    if driver_name != "local":
        return
    opts = {str(key).strip().lower(): value for key, value in driver_opts.items()}
    device = opts.get("device")
    mount_type = str(opts.get("type") or "").strip().lower()
    flags = {
        item.strip().lower()
        for item in str(opts.get("o") or opts.get("opts") or "").split(",")
        if item.strip()
    }
    bind_like = (
        mount_type in {"bind", "none"}
        or "bind" in flags
        or _looks_like_host_path(device)
    )
    if not bind_like:
        return
    if not allow_host_mounts:
        raise SecurityError("Docker local volume宿主机路径挂载未启用")
    if device:
        validate_host_path_not_sensitive(device, "Docker local volume device")


def validate_docker_isolation_options(options: Any, allow_privileged: bool = False) -> None:
    """Reject container options that punch through host isolation by default."""
    if not isinstance(options, dict):
        return
    validate_docker_privileged(options.get("privileged"), allow_privileged=allow_privileged)
    if allow_privileged:
        return

    host_namespace_fields = {
        "network": "host",
        "network_mode": "host",
        "pid": "host",
        "pid_mode": "host",
        "ipc": "host",
        "ipc_mode": "host",
        "cgroupns_mode": "host",
        "cgroupns": "host",
        "uts_mode": "host",
        "userns_mode": "host",
    }
    for field, denied_value in host_namespace_fields.items():
        value = str(options.get(field) or "").strip().lower()
        if value == denied_value:
            raise SecurityError(f"Docker {field}=host 未启用")

    dangerous_list_fields = (
        "cap_add",
        "devices",
        "device_cgroup_rules",
    )
    for field in dangerous_list_fields:
        if _docker_option_non_empty(options.get(field)):
            raise SecurityError(f"Docker {field} 需要启用 privileged 边界")

    for item in _normalize_docker_security_opts(options.get("security_opt")):
        normalized = item.replace(" ", "").lower()
        if normalized in {
            "seccomp=unconfined",
            "apparmor=unconfined",
            "label=disable",
            "systempaths=unconfined",
        } or normalized.startswith("seccomp=unconfined"):
            raise SecurityError(f"Docker security_opt 不安全: {item}")


def validate_host_path_not_sensitive(path: Any, field: str = "path") -> Path:
    resolved = Path(str(path or "")).expanduser().resolve()
    for sensitive in SENSITIVE_HOST_PATHS:
        sensitive_path = Path(sensitive).resolve()
        if _matches_sensitive_path(resolved, sensitive_path):
            raise SecurityError(f"{field}指向敏感宿主机路径: {resolved}")
    return resolved


def _normalize_patterns(value: Any) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.splitlines() if item.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def _validate_host_network(
    host: str,
    field: str,
    *,
    allow_private_network: bool,
    allow_loopback: bool,
    allow_link_local: bool,
) -> None:
    host_lower = host.strip().lower().rstrip(".")
    if host_lower in {"localhost", "localhost.localdomain"} and not allow_loopback:
        raise SecurityError(f"{field}不允许localhost")
    for address in _resolve_host_ips(host, field):
        if address in METADATA_IPS:
            raise SecurityError(f"{field}不允许云元数据地址")
        if address.is_loopback and not allow_loopback:
            raise SecurityError(f"{field}不允许回环地址")
        if address.is_link_local and not allow_link_local:
            raise SecurityError(f"{field}不允许链路本地地址")
        if (
            address.is_private
            or address.is_reserved
            or getattr(address, "is_site_local", False)
        ) and not allow_private_network:
            raise SecurityError(f"{field}不允许内网地址")
        if address.is_multicast or address.is_unspecified:
            raise SecurityError(f"{field}地址非法")


def _resolve_host_ips(host: str, field: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        infos = None
    if infos is None:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise SecurityError(f"{field}主机无法解析: {host}") from e
    addresses = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        try:
            addresses.append(ipaddress.ip_address(sockaddr[0]))
        except ValueError:
            continue
    if not addresses:
        raise SecurityError(f"{field}主机无法解析: {host}")
    return list(dict.fromkeys(addresses))


def _docker_registry(image: str) -> str:
    image = image.strip()
    if not image:
        return ""
    parts = image.split("/")
    first = parts[0].lower()
    if len(parts) > 1 and ("." in first or ":" in first or first == "localhost"):
        return first
    return "docker.io"


def _normalize_registry_allowlist(value: Any) -> set[str]:
    if not value:
        return set(DEFAULT_DOCKER_REGISTRIES)
    if isinstance(value, str):
        parts = re.split(r"[\s,]+", value)
    elif isinstance(value, (list, tuple, set)):
        parts = [str(item) for item in value]
    else:
        parts = []
    registries = {item.strip().lower() for item in parts if item.strip()}
    return registries or set(DEFAULT_DOCKER_REGISTRIES)


def _iter_docker_mount_sources(volumes: Any):
    if isinstance(volumes, dict):
        for source in volumes.keys():
            yield source
        return
    if isinstance(volumes, (list, tuple, set)):
        for item in volumes:
            if isinstance(item, dict):
                source = item.get("source") or item.get("src") or item.get("host")
                if source:
                    yield source
            else:
                text = str(item)
                if ":" in text:
                    yield text.split(":", 1)[0]


def _looks_like_host_path(value: Any) -> bool:
    text = str(value or "").strip()
    return bool(text) and (
        text.startswith("/")
        or text.startswith("\\")
        or text.startswith(".")
        or re.match(r"^[a-zA-Z]:[\\/]", text) is not None
    )


def _matches_sensitive_path(path: Path, sensitive_path: Path) -> bool:
    if sensitive_path == Path(sensitive_path.anchor):
        return path == sensitive_path
    return path == sensitive_path or sensitive_path in path.parents


def _coerce_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _docker_option_non_empty(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple, set, dict)):
        return bool(value)
    return bool(value)


def _normalize_docker_security_opts(value: Any) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [f"{key}={val}" for key, val in value.items()]
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if str(item).strip()]
    return [str(value)]


DISABLED_SSH_ALGORITHMS: dict[str, list[str]] = {
    "kex": [
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1",
    ],
    "pubkeys": ["ssh-dss", "ssh-rsa"],
    "keys": ["ssh-dss", "ssh-rsa"],
    "macs": ["hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96"],
    "ciphers": ["3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc"],
}
