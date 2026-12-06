"""固定参数的节点网络诊断，拒绝任意命令和 SSRF 目标。"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import platform
import socket
import ssl
import subprocess
import time
from datetime import datetime, timezone
from collections.abc import Mapping, Sequence

@dataclass(frozen=True)
class DiagnosticRequest:
    kind: str
    target: str
    port: int = 0
    timeout_seconds: int = 5
    panel_time_unix_ms: int | None = None


def _normalized_hosts(value: object) -> frozenset[str]:
    if isinstance(value, str):
        values: Sequence[object] = tuple(item.strip() for item in value.split(","))
    elif isinstance(value, (list, tuple, set, frozenset)):
        values = tuple(value)
    else:
        values = ()
    return frozenset(str(item).strip().lower().rstrip(".") for item in values if str(item).strip())


def _allowed_networks(value: object) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    if isinstance(value, str):
        values: Sequence[object] = tuple(item.strip() for item in value.split(","))
    elif isinstance(value, (list, tuple, set, frozenset)):
        values = tuple(value)
    else:
        values = ()
    networks = []
    for item in values:
        try:
            networks.append(ipaddress.ip_network(str(item).strip(), strict=False))
        except ValueError:
            continue
    return tuple(networks)


def _policy(config: Mapping[str, object] | None) -> tuple[frozenset[str], tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]]:
    raw_safe = config.get("safe") if isinstance(config, Mapping) else None
    safe = raw_safe if isinstance(raw_safe, Mapping) else config or {}
    return _normalized_hosts(safe.get("network_diagnostic_allow_hosts")), _allowed_networks(safe.get("network_diagnostic_allow_cidrs"))


def _is_metadata_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return str(address) in {"169.254.169.254", "169.254.170.2", "fd00:ec2::254"}


def _resolve_allowed(host: str, *, allow_hosts: frozenset[str], allow_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]) -> list[str]:
    try:
        answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("DNS 解析失败") from exc
    normalized_host = host.strip().lower().rstrip(".")
    addresses: list[str] = []
    for answer in answers:
        address = ipaddress.ip_address(answer[4][0])
        if _is_metadata_address(address):
            raise ValueError("诊断目标解析到云元数据地址")
        explicitly_allowed = normalized_host in allow_hosts or any(address in network for network in allow_networks)
        if not address.is_global and not explicitly_allowed:
            raise ValueError("诊断目标解析到受限地址")
        addresses.append(str(address))
    if not addresses:
        raise ValueError("DNS 解析未返回可用地址")
    return sorted(set(addresses))


def validate_request(request: DiagnosticRequest, *, config: Mapping[str, object] | None = None) -> DiagnosticRequest:
    if request.kind not in {"dns", "tcp", "tls", "http", "https", "route", "mtu", "ntp", "time"}:
        raise ValueError("不支持的网络诊断类型")
    target = str(request.target or "").strip()
    if not 1 <= int(request.timeout_seconds) <= 15:
        raise ValueError("诊断超时非法")
    if request.kind == "time":
        if target != "panel" or int(request.port) != 0 or isinstance(request.panel_time_unix_ms, bool) or not isinstance(request.panel_time_unix_ms, int):
            raise ValueError("时间诊断参数非法")
        if not 1_500_000_000_000 <= request.panel_time_unix_ms <= 4_200_000_000_000:
            raise ValueError("Panel 时间戳非法")
        return DiagnosticRequest(kind="time", target="panel", timeout_seconds=int(request.timeout_seconds), panel_time_unix_ms=request.panel_time_unix_ms)
    if not target or len(target) > 253:
        raise ValueError("诊断目标非法")
    if "://" in target or "/" in target or "\\" in target or "@" in target:
        raise ValueError("网络诊断目标必须是主机名或 IP 地址")
    if request.kind in {"tcp", "tls", "http", "https"} and not 1 <= int(request.port) <= 65535:
        raise ValueError("诊断端口非法")
    if request.kind in {"dns", "route", "mtu", "ntp"} and int(request.port) != 0:
        raise ValueError("当前网络诊断类型不能指定端口")
    allow_hosts, allow_networks = _policy(config)
    _resolve_allowed(target, allow_hosts=allow_hosts, allow_networks=allow_networks)
    return DiagnosticRequest(kind=request.kind, target=target, port=int(request.port), timeout_seconds=int(request.timeout_seconds))


def _read_http_head(connection: socket.socket, *, target: str, timeout_seconds: int) -> tuple[int, str]:
    """发送固定 HEAD 请求，只保留状态码与 Content-Type，绝不读取正文。"""
    connection.settimeout(timeout_seconds)
    request = (
        f"HEAD / HTTP/1.1\r\nHost: {target}\r\nUser-Agent: Tenon-Node-Diagnostic\r\n"
        "Connection: close\r\nAccept: */*\r\n\r\n"
    ).encode("ascii", errors="strict")
    connection.sendall(request)
    response = bytearray()
    while b"\r\n\r\n" not in response:
        chunk = connection.recv(min(1024, 8192 - len(response)))
        if not chunk:
            break
        response.extend(chunk)
        if len(response) >= 8192:
            raise ValueError("HTTP 响应头过大")
    header = bytes(response).split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", errors="replace")
    lines = header.split("\r\n")
    if not lines or not lines[0].startswith("HTTP/"):
        raise ValueError("HTTP 响应状态行非法")
    parts = lines[0].split()
    if len(parts) < 2 or not parts[1].isdigit() or not 100 <= int(parts[1]) <= 599:
        raise ValueError("HTTP 响应状态码非法")
    content_type = ""
    for line in lines[1:]:
        name, separator, value = line.partition(":")
        if separator and name.strip().lower() == "content-type":
            content_type = value.strip()[:256]
            break
    return int(parts[1]), content_type


def _time_synchronization_state(*, timeout_seconds: int) -> str:
    """读取本机时间服务状态；诊断命令固定且失败时不影响偏差测量。"""
    system = platform.system()
    if system == "Linux":
        argv = ["timedatectl", "show", "--property=NTPSynchronized", "--value"]
    elif system == "Windows":
        argv = ["w32tm", "/query", "/status"]
    elif system == "Darwin":
        argv = ["systemsetup", "-getusingnetworktime"]
    else:
        return "unknown"
    try:
        completed = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=max(1, min(timeout_seconds, 5)),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    if completed.returncode != 0:
        return "unknown"
    output = completed.stdout.strip().lower()
    if system == "Linux":
        if output in {"yes", "true", "1"}:
            return "synchronized"
        if output in {"no", "false", "0"}:
            return "unsynchronized"
    elif system == "Darwin":
        if output.endswith(": on"):
            return "synchronized"
        if output.endswith(": off"):
            return "unsynchronized"
    elif system == "Windows":
        if "source:" not in output:
            return "unknown"
        if "local cmos clock" in output or "free-running system clock" in output:
            return "unsynchronized"
        return "synchronized"
    return "unknown"


def _fixed_command(argv: list[str], *, timeout_seconds: int) -> tuple[bool, str]:
    """运行已固定的诊断 argv，返回受限文本摘要。"""
    try:
        completed = subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, timeout=max(1, min(timeout_seconds, 5)), check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False, ""
    return completed.returncode == 0, " ".join(completed.stdout.split())[:1024]


def _route_summary(address: str, *, timeout_seconds: int) -> str:
    system = platform.system()
    if system == "Linux":
        _, output = _fixed_command(["ip", "route", "get", address], timeout_seconds=timeout_seconds)
    elif system == "Darwin":
        _, output = _fixed_command(["route", "-n", "get", address], timeout_seconds=timeout_seconds)
    elif system == "Windows":
        _, output = _fixed_command(["route", "print", address], timeout_seconds=timeout_seconds)
    else:
        output = ""
    return output or "unavailable"


def _path_mtu(address: str, *, timeout_seconds: int) -> tuple[str, int]:
    """对固定三档 ICMP payload 做 DF 探测；不执行任意用户命令。"""
    system = platform.system()
    if system not in {"Linux", "Darwin", "Windows"}:
        return "unsupported_platform", 0
    payloads = (1200, 1400, 1472)
    largest = 0
    for payload in payloads:
        if system == "Linux":
            argv = ["ping", *( ["-6"] if ":" in address else [] ), "-n", "-c", "1", "-W", str(max(1, min(timeout_seconds, 5))), "-M", "do", "-s", str(payload), address]
        elif system == "Darwin":
            argv = ["ping", *( ["-6"] if ":" in address else [] ), "-n", "-D", "-c", "1", "-W", str(max(1, min(timeout_seconds, 5)) * 1000), "-s", str(payload), address]
        else:
            argv = ["ping", "-n", "1", "-w", str(max(1, min(timeout_seconds, 5)) * 1000), "-f", "-l", str(payload), address]
        success, _ = _fixed_command(argv, timeout_seconds=timeout_seconds)
        if success:
            largest = payload
    return ("ok", largest + 28) if largest else ("no_df_reply", 0)


def _ntp_offset(address: str, *, timeout_seconds: int) -> tuple[int, int]:
    packet = bytearray(48)
    packet[0] = 0x23  # client, version 4, no leap warning
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    destination = (address, 123, 0, 0) if family == socket.AF_INET6 else (address, 123)
    with socket.socket(family, socket.SOCK_DGRAM) as connection:
        connection.settimeout(timeout_seconds)
        connection.connect(destination)
        sent = time.time()
        connection.send(packet)
        response = connection.recv(48)
        received = time.time()
    if len(response) < 48 or response[0] & 0x7 != 4:
        raise ValueError("NTP 响应非法")
    seconds = int.from_bytes(response[40:44], "big")
    fraction = int.from_bytes(response[44:48], "big")
    if seconds == 0:
        raise ValueError("NTP 响应缺少发送时间")
    remote = seconds - 2_208_988_800 + fraction / 2**32
    return int((remote - (sent + received) / 2) * 1000), int(response[1])


def execute(request: DiagnosticRequest, *, config: Mapping[str, object] | None = None) -> dict[str, object]:
    request = validate_request(request, config=config)
    started = time.monotonic()
    if request.kind == "time":
        node_time_unix_ms = int(time.time() * 1000)
        local_time = datetime.now().astimezone()
        utc_offset = local_time.utcoffset()
        return {
            "kind": "time", "target": "panel", "panel_time_unix_ms": request.panel_time_unix_ms,
            "node_time_unix_ms": node_time_unix_ms,
            "clock_offset_ms": node_time_unix_ms - request.panel_time_unix_ms,
            "timezone": str(local_time.tzinfo or timezone.utc),
            "utc_offset_seconds": int(utc_offset.total_seconds()) if utc_offset else 0,
            "time_synchronization_state": _time_synchronization_state(timeout_seconds=request.timeout_seconds),
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
    allow_hosts, allow_networks = _policy(config)
    # 在实际网络 I/O 前再次解析并校验；后续直接连接该地址，避免 DNS rebinding。
    addresses = _resolve_allowed(request.target, allow_hosts=allow_hosts, allow_networks=allow_networks)
    if request.kind == "dns":
        return {"kind": "dns", "target": request.target, "addresses": addresses, "duration_ms": int((time.monotonic() - started) * 1000)}
    if request.kind == "route":
        return {"kind": "route", "target": request.target, "route_summary": _route_summary(addresses[0], timeout_seconds=request.timeout_seconds), "duration_ms": int((time.monotonic() - started) * 1000)}
    if request.kind == "mtu":
        mtu_status, path_mtu_bytes = _path_mtu(addresses[0], timeout_seconds=request.timeout_seconds)
        return {"kind": "mtu", "target": request.target, "mtu_status": mtu_status, "path_mtu_bytes": path_mtu_bytes, "duration_ms": int((time.monotonic() - started) * 1000)}
    if request.kind == "ntp":
        offset, stratum = _ntp_offset(addresses[0], timeout_seconds=request.timeout_seconds)
        return {"kind": "ntp", "target": request.target, "ntp_offset_ms": offset, "ntp_stratum": stratum, "duration_ms": int((time.monotonic() - started) * 1000)}
    if request.kind in {"tcp", "tls"}:
        with socket.create_connection((addresses[0], request.port), timeout=request.timeout_seconds) as connection:
            result: dict[str, object] = {"kind": request.kind, "target": request.target, "port": request.port}
            if request.kind == "tls":
                with ssl.create_default_context().wrap_socket(connection, server_hostname=request.target) as secured:
                    cert = secured.getpeercert() or {}
                    result["certificate_subject"] = str(cert.get("subject") or "")[:512]
            result["duration_ms"] = int((time.monotonic() - started) * 1000)
            return result
    if request.kind in {"http", "https"}:
        with socket.create_connection((addresses[0], request.port), timeout=request.timeout_seconds) as connection:
            if request.kind == "https":
                with ssl.create_default_context().wrap_socket(connection, server_hostname=request.target) as secured:
                    status, content_type = _read_http_head(secured, target=request.target, timeout_seconds=request.timeout_seconds)
            else:
                status, content_type = _read_http_head(connection, target=request.target, timeout_seconds=request.timeout_seconds)
        return {
            "kind": request.kind, "target": request.target, "port": request.port,
            "http_status": status, "response_content_type": content_type,
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
    raise ValueError("不支持的网络诊断类型")
