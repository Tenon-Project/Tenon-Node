"""严格的系统管理协议 DTO 和输入校验。"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from time import time
from typing import Any, Literal


SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")
INTERFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
RULE_NAME_RE = re.compile(r"^[\w .:@/-]{1,128}$", re.UNICODE)

ServiceOperation = Literal[
    "list", "detail", "start", "stop", "restart", "reload", "enable", "disable", "logs",
]
FirewallOperation = Literal[
    "status", "list", "detail", "preview", "create", "update", "delete", "enable", "disable",
    "set_default_policy", "rollback", "confirm",
]


class ManagementError(RuntimeError):
    """可安全返回给 Panel 的、带标准化错误码的错误。"""

    def __init__(self, code: str, message: str, *, raw_summary: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.raw_summary = raw_summary[:1024]


def _strict_dict(data: object, allowed: frozenset[str], label: str) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ManagementError("invalid_parameter", f"{label} 必须是对象")
    unknown = set(data) - allowed
    if unknown:
        raise ManagementError("invalid_parameter", f"{label} 包含未知字段: {sorted(unknown)}")
    return data


def _string_list(value: object, label: str, limit: int = 32) -> tuple[str, ...]:
    if value in (None, []):
        return ()
    if not isinstance(value, list) or len(value) > limit or any(not isinstance(item, str) for item in value):
        raise ManagementError("invalid_parameter", f"{label} 必须是不超过 {limit} 项的字符串数组")
    return tuple(item.strip() for item in value if item.strip())


def _ports(value: object, label: str) -> tuple[str, ...]:
    values = _string_list(value, label)
    result: list[str] = []
    for item in values:
        if not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", item):
            raise ManagementError("invalid_parameter", f"{label} 端口格式非法")
        start, _, end = item.partition("-")
        if not 1 <= int(start) <= 65535 or (end and (not 1 <= int(end) <= 65535 or int(start) > int(end))):
            raise ManagementError("invalid_parameter", f"{label} 端口范围非法")
        result.append(item)
    return tuple(result)


def _addresses(value: object, label: str) -> tuple[str, ...]:
    values = _string_list(value, label)
    result: list[str] = []
    for item in values:
        try:
            if "-" in item:
                left, right = item.split("-", 1)
                if ipaddress.ip_address(left.strip()).version != ipaddress.ip_address(right.strip()).version:
                    raise ValueError
            else:
                ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise ManagementError("invalid_parameter", f"{label} 地址或 CIDR 非法") from exc
        result.append(item)
    return tuple(result)


@dataclass(frozen=True)
class ServiceRecord:
    service_id: str
    name: str
    display_name: str
    status: str
    startup: str
    backend: str
    scope: str = "system"
    description: str = ""
    raw_status: str = ""
    failure_reason: str = ""
    pid: int | None = None
    command: str = ""
    config_path: str = ""
    supports: tuple[str, ...] = ()

    def to_data(self) -> dict[str, object]:
        return {
            "service_id": self.service_id, "name": self.name, "display_name": self.display_name,
            "status": self.status, "startup": self.startup, "backend": self.backend, "scope": self.scope,
            "description": self.description, "raw_status": self.raw_status, "failure_reason": self.failure_reason,
            "pid": self.pid, "command": self.command, "config_path": self.config_path, "supports": list(self.supports),
        }


@dataclass(frozen=True)
class FirewallRule:
    rule_id: str
    name: str
    backend: str
    enabled: bool
    direction: str
    action: str
    protocol: str
    source_addresses: tuple[str, ...] = ()
    destination_addresses: tuple[str, ...] = ()
    source_ports: tuple[str, ...] = ()
    destination_ports: tuple[str, ...] = ()
    interfaces: tuple[str, ...] = ()
    address_family: str = "any"
    priority: int | None = None
    scope: str = "system"
    persistent: bool = False
    description: str = ""
    raw_rule: str = ""

    def to_data(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id, "name": self.name, "backend": self.backend, "enabled": self.enabled,
            "direction": self.direction, "action": self.action, "protocol": self.protocol,
            "source_addresses": list(self.source_addresses), "destination_addresses": list(self.destination_addresses),
            "source_ports": list(self.source_ports), "destination_ports": list(self.destination_ports),
            "interfaces": list(self.interfaces), "address_family": self.address_family, "priority": self.priority,
            "scope": self.scope, "persistent": self.persistent, "description": self.description,
            "raw_rule": self.raw_rule,
        }


@dataclass(frozen=True)
class FirewallRuleDraft:
    name: str
    direction: Literal["in", "out"]
    action: Literal["allow", "deny", "reject"]
    protocol: Literal["tcp", "udp", "icmp", "any"] = "any"
    source_addresses: tuple[str, ...] = ()
    destination_addresses: tuple[str, ...] = ()
    source_ports: tuple[str, ...] = ()
    destination_ports: tuple[str, ...] = ()
    interfaces: tuple[str, ...] = ()
    address_family: Literal["ipv4", "ipv6", "any"] = "any"
    priority: int | None = None
    persistent: bool = True
    description: str = ""

    @classmethod
    def from_data(cls, data: object) -> "FirewallRuleDraft":
        fields = frozenset({
            "name", "direction", "action", "protocol", "source_addresses", "destination_addresses",
            "source_ports", "destination_ports", "interfaces", "address_family", "priority", "persistent", "description",
        })
        value = _strict_dict(data, fields, "firewall_rule")
        name = str(value.get("name") or "").strip()
        if not RULE_NAME_RE.fullmatch(name):
            raise ManagementError("invalid_parameter", "规则名称非法")
        direction = str(value.get("direction") or "")
        action = str(value.get("action") or "")
        protocol = str(value.get("protocol") or "any")
        family = str(value.get("address_family") or "any")
        if direction not in {"in", "out"} or action not in {"allow", "deny", "reject"}:
            raise ManagementError("invalid_parameter", "规则方向或动作非法")
        if protocol not in {"tcp", "udp", "icmp", "any"} or family not in {"ipv4", "ipv6", "any"}:
            raise ManagementError("invalid_parameter", "协议或地址族非法")
        source_ports = _ports(value.get("source_ports"), "source_ports")
        destination_ports = _ports(value.get("destination_ports"), "destination_ports")
        if protocol in {"icmp", "any"} and (source_ports or destination_ports):
            raise ManagementError("invalid_parameter", "当前协议不支持端口字段")
        interfaces = _string_list(value.get("interfaces"), "interfaces")
        if any(not INTERFACE_RE.fullmatch(item) for item in interfaces):
            raise ManagementError("invalid_parameter", "网卡名称非法")
        priority = value.get("priority")
        if priority is not None and (isinstance(priority, bool) or not isinstance(priority, int) or not 0 <= priority <= 65535):
            raise ManagementError("invalid_parameter", "priority 必须是 0 到 65535 的整数")
        description = str(value.get("description") or "")
        if len(description) > 512:
            raise ManagementError("invalid_parameter", "规则描述超过长度限制")
        return cls(
            name=name, direction=direction, action=action, protocol=protocol,
            source_addresses=_addresses(value.get("source_addresses"), "source_addresses"),
            destination_addresses=_addresses(value.get("destination_addresses"), "destination_addresses"),
            source_ports=source_ports, destination_ports=destination_ports, interfaces=interfaces,
            address_family=family, priority=priority, persistent=bool(value.get("persistent", True)), description=description,
        )

    def to_data(self) -> dict[str, object]:
        return {
            "name": self.name, "direction": self.direction, "action": self.action, "protocol": self.protocol,
            "source_addresses": list(self.source_addresses), "destination_addresses": list(self.destination_addresses),
            "source_ports": list(self.source_ports), "destination_ports": list(self.destination_ports),
            "interfaces": list(self.interfaces), "address_family": self.address_family, "priority": self.priority,
            "persistent": self.persistent, "description": self.description,
        }


@dataclass(frozen=True)
class ManagementOperation:
    request_id: str
    domain: Literal["service", "firewall"]
    operation: str
    resource_id: str = ""
    service_ids: tuple[str, ...] = ()
    rule: FirewallRuleDraft | None = None
    confirm_token: str = ""
    preview_operation: str = "create"
    risk_approved: bool = False

    @classmethod
    def from_data(cls, data: object) -> "ManagementOperation":
        fields = frozenset({"request_id", "domain", "operation", "resource_id", "service_ids", "rule", "confirm_token", "preview_operation", "risk_approved"})
        value = _strict_dict(data, fields, "system_management")
        request_id = str(value.get("request_id") or "").strip()
        if not re.fullmatch(r"[0-9a-fA-F-]{36}", request_id):
            raise ManagementError("invalid_parameter", "request_id 必须是 UUID")
        domain = str(value.get("domain") or "")
        operation = str(value.get("operation") or "")
        if domain not in {"service", "firewall"}:
            raise ManagementError("invalid_parameter", "domain 非法")
        valid = {"list", "detail", "start", "stop", "restart", "reload", "enable", "disable", "logs"} if domain == "service" else {
            "status", "list", "detail", "preview", "create", "update", "delete", "enable", "disable", "set_default_policy", "rollback", "confirm",
        }
        if operation not in valid:
            raise ManagementError("invalid_parameter", "operation 非法")
        preview_operation = str(value.get("preview_operation") or "create")
        if operation == "preview" and preview_operation not in {"create", "update", "delete", "set_default_policy"}:
            raise ManagementError("invalid_parameter", "preview_operation 非法")
        resource_id = str(value.get("resource_id") or "").strip()
        if resource_id and not RULE_ID_RE.fullmatch(resource_id):
            raise ManagementError("invalid_parameter", "resource_id 非法")
        service_ids = _string_list(value.get("service_ids"), "service_ids", limit=50)
        if any(not SERVICE_NAME_RE.fullmatch(item) for item in service_ids):
            raise ManagementError("invalid_parameter", "服务标识非法")
        rule = FirewallRuleDraft.from_data(value["rule"]) if "rule" in value and value["rule"] is not None else None
        if domain == "service" and operation not in {"list"} and not (resource_id or service_ids):
            raise ManagementError("invalid_parameter", "服务操作缺少服务标识")
        if domain == "firewall" and operation in {"create", "update", "preview"} and rule is None:
            raise ManagementError("invalid_parameter", "规则操作缺少 rule")
        if domain == "firewall" and operation in {"update", "delete"} and not resource_id:
            raise ManagementError("invalid_parameter", "防火墙更新或删除缺少 resource_id")
        risk_approved = value.get("risk_approved", False)
        if not isinstance(risk_approved, bool):
            raise ManagementError("invalid_parameter", "risk_approved 必须是布尔值")
        return cls(request_id=request_id, domain=domain, operation=operation, resource_id=resource_id, service_ids=service_ids, rule=rule, confirm_token=str(value.get("confirm_token") or ""), preview_operation=preview_operation, risk_approved=risk_approved)


@dataclass(frozen=True)
class CapabilityReport:
    platform: str
    version: str
    distribution: str
    service_backend: str
    firewall_backend: str
    service_operations: tuple[str, ...]
    firewall_capabilities: tuple[str, ...]
    elevated: bool
    restricted: bool
    reasons: tuple[str, ...] = ()
    detected_at: int = field(default_factory=lambda: int(time()))

    def to_data(self) -> dict[str, object]:
        return {
            "platform": self.platform, "version": self.version, "distribution": self.distribution,
            "service_backend": self.service_backend, "firewall_backend": self.firewall_backend,
            "service_operations": list(self.service_operations), "firewall_capabilities": list(self.firewall_capabilities),
            "elevated": self.elevated, "restricted": self.restricted, "reasons": list(self.reasons), "detected_at": self.detected_at,
        }


@dataclass(frozen=True)
class OperationResult:
    request_id: str
    ok: bool
    operation: str
    platform: str
    backend: str
    before: dict[str, object] = field(default_factory=dict)
    after: dict[str, object] = field(default_factory=dict)
    changes: dict[str, object] = field(default_factory=dict)
    error_code: str = ""
    message: str = ""
    raw_error_summary: str = ""
    rollback_performed: bool = False
    rollback_ok: bool | None = None
    duration_ms: int = 0

    def to_data(self) -> dict[str, object]:
        return {
            "request_id": self.request_id, "ok": self.ok, "operation": self.operation,
            "platform": self.platform, "backend": self.backend, "before": self.before, "after": self.after,
            "changes": self.changes, "error_code": self.error_code, "message": self.message,
            "raw_error_summary": self.raw_error_summary, "rollback_performed": self.rollback_performed,
            "rollback_ok": self.rollback_ok, "duration_ms": self.duration_ms,
        }
