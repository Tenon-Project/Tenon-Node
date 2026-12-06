"""磁盘与存储管理的严格协议 DTO、闭集枚举与设备校验。

所有操作只接受结构化字段，绝不接受命令行、argv、自由路径或 shell 片段。
设备以 ``fingerprint`` 标识，节点侧总在落盘前把指纹重新解析成当前设备节点，
因此设备盘符漂移不会把命令打到另一块盘上。
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Literal


# 允许管理的块设备路径：Linux /dev/<name>、macOS /dev/disk<num>[s<num>]。
_LINUX_DEVICE_RE = re.compile(r"/dev/[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}")
_MACOS_DEVICE_RE = re.compile(r"/dev/disk[0-9]{1,4}(?:s[0-9]{1,3})?")

# 文件系统闭集。键为对外枚举值，值为 Linux 的 mkfs 子命令后缀；
# 不在表中的值一律拒绝，避免把用户输入拼进可执行命令名。
LINUX_FILESYSTEMS: dict[str, str] = {
    "ext4": "ext4",
    "xfs": "xfs",
    "btrfs": "btrfs",
    "f2fs": "f2fs",
}
WINDOWS_FILESYSTEMS: frozenset[str] = frozenset({"NTFS", "ReFS"})
MOUNT_FILESYSTEMS: frozenset[str] = frozenset({"cifs", "nfs", "nfs4"})

# 允许的挂载点前缀：只允许在显式存储根下挂载，禁止覆盖系统目录。
ALLOWED_MOUNT_PREFIXES: tuple[str, ...] = ("/mnt/", "/media/", "/srv/", "/data/")

StorageTier = Literal["a_read", "b_reversible", "c_destructive"]

# 读取类操作：不需要写入权限与 safe_flag 之外的额外门控。
READ_OPERATIONS: frozenset[str] = frozenset({"inventory", "health"})

# 可逆操作：挂载/卸载与网络存储连接，失败可回退。
REVERSIBLE_OPERATIONS: frozenset[str] = frozenset({
    "mount_device",
    "unmount_device",
    "connect_smb",
    "connect_nfs",
    "connect_iscsi",
    "disconnect_network_mount",
})

# 破坏性操作：会改变分区表或文件系统内容。
DESTRUCTIVE_OPERATIONS: frozenset[str] = frozenset({
    "create_partition",
    "delete_partition",
    "format_device",
    "create_raid",
    "destroy_raid",
    "create_zpool",
    "destroy_zpool",
})

ALL_OPERATIONS: frozenset[str] = READ_OPERATIONS | REVERSIBLE_OPERATIONS | DESTRUCTIVE_OPERATIONS

# 每种操作允许出现的 payload 字段。未知字段一律拒绝整份请求。
_OPERATION_FIELDS: dict[str, frozenset[str]] = {
    "inventory": frozenset({"request_id"}),
    "health": frozenset({"request_id", "device_fingerprints"}),
    "mount_device": frozenset({"device_fingerprint", "mount_point", "read_only"}),
    "unmount_device": frozenset({"mount_point"}),
    "connect_smb": frozenset({"share", "mount_point", "credential_ref", "read_only", "domain", "username"}),
    "connect_nfs": frozenset({"server", "export_path", "mount_point", "credential_ref", "read_only"}),
    "connect_iscsi": frozenset({"portal", "target_iqn", "mount_point", "credential_ref", "read_only"}),
    "disconnect_network_mount": frozenset({"mount_point"}),
    # 面板对所有 C 档下发 payload 都带 ``confirmation``（设备指纹末 6 位）。
    # 白名单漏掉它时，节点会把整条请求拒成 ``invalid_parameter``——审批通过
    # 的操作反而永远无法执行。分区两项最容易漏，因为它们的其余字段很少。
    "create_partition": frozenset({"device_fingerprint", "size_bytes", "label", "partition_table", "confirmation"}),
    "delete_partition": frozenset({"device_fingerprint", "partition_number", "confirmation"}),
    "format_device": frozenset({"device_fingerprint", "filesystem", "label", "confirmation"}),
    # ``resolved_unique_id`` 由面板在审批时冻结的阵列稳定标识；节点用它
    # 校验"审批的目标"与"当前解析到的目标"是同一个对象。白名单必须包含它，
    # 否则面板注入该字段后节点会整条拒绝为 invalid_parameter。
    "create_raid": frozenset({"device_fingerprints", "level", "name", "confirmation", "resolved_unique_id"}),
    "destroy_raid": frozenset({"name", "confirmation", "resolved_unique_id"}),
    "create_zpool": frozenset({"device_fingerprints", "name", "raid_level", "confirmation", "resolved_unique_id"}),
    "destroy_zpool": frozenset({"name", "confirmation", "resolved_unique_id"}),
}


class StorageError(RuntimeError):
    """可安全回传给 Panel 的、带标准化错误码的错误。"""

    def __init__(self, code: str, message: str, *, raw_summary: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.raw_summary = raw_summary[:1024]


def strict_dict(data: object, allowed: frozenset[str], label: str) -> dict[str, object]:
    """校验入参为字典且不含未知字段。"""
    if not isinstance(data, dict):
        raise StorageError("invalid_parameter", f"{label} 必须是对象")
    unknown = set(data) - set(allowed)
    if unknown:
        raise StorageError("invalid_parameter", f"{label} 包含未知字段: {sorted(unknown)}")
    return data


def bounded_text(value: object, label: str, *, limit: int = 512) -> str:
    """把字段规约为受限长度的非空字符串。"""
    if not isinstance(value, str) or not value.strip():
        raise StorageError("invalid_parameter", f"{label} 必须是非空字符串")
    text = value.strip()
    if len(text) > limit:
        raise StorageError("invalid_parameter", f"{label} 长度超过 {limit}")
    return text


def optional_text(value: object, label: str, *, limit: int = 512) -> str:
    """可选文本：缺省或空返回空串，非字符串拒绝。"""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise StorageError("invalid_parameter", f"{label} 必须是字符串")
    text = value.strip()
    if len(text) > limit:
        raise StorageError("invalid_parameter", f"{label} 长度超过 {limit}")
    return text


def bounded_bool(value: object, label: str, *, default: bool = False) -> bool:
    """严格布尔：只接受真正的 bool，避免 "false" 被当成真值。"""
    if value is None:
        return default
    if not isinstance(value, bool):
        raise StorageError("invalid_parameter", f"{label} 必须是布尔值")
    return value


def bounded_int(value: object, label: str, *, minimum: int, maximum: int) -> int:
    """有界整数。"""
    if isinstance(value, bool) or not isinstance(value, int):
        raise StorageError("invalid_parameter", f"{label} 必须是整数")
    if not minimum <= value <= maximum:
        raise StorageError("invalid_parameter", f"{label} 必须在 {minimum} 到 {maximum} 之间")
    return value


_WINDOWS_DISK_RE = re.compile(r"disk[0-9]{1,4}")


def device_path(value: object, label: str = "device", *, platform_name: str = "linux") -> str:
    """校验块设备标识。

    Windows 用 ``disk<N>``（``Get-Disk`` 的 Number），POSIX 用 ``/dev/*``；
    两套形态互斥，用同一套正则会把其中一端的合法目标全部拒掉。
    """
    text = bounded_text(value, label, limit=128)
    if "\x00" in text or ".." in text:
        raise StorageError("invalid_parameter", f"{label} 路径非法")
    if platform_name == "windows":
        if not _WINDOWS_DISK_RE.fullmatch(text):
            raise StorageError("invalid_parameter", f"{label} 必须形如 disk0")
        return text
    if not (_LINUX_DEVICE_RE.fullmatch(text) or _MACOS_DEVICE_RE.fullmatch(text)):
        raise StorageError("invalid_parameter", f"{label} 不是受支持的设备路径")
    return text


_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:\\?$")


def mount_point(value: object, label: str = "mount_point", *, platform_name: str = "linux") -> str:
    """校验挂载点/目标路径。

    POSIX 与 Windows 的路径形态完全不同：Windows 只允许单个盘符根（形如 Z:），
    用 POSIX 前缀规则会把所有 Windows 目标拒掉；反之放行 Windows 形态会让
    POSIX 节点拿到无法使用的路径。因此按平台分流，不共用一套前缀表。
    """
    text = bounded_text(value, label, limit=512)
    if ".." in text or "\x00" in text:
        raise StorageError("invalid_parameter", f"{label} 路径非法")
    if platform_name == "windows":
        if not _WINDOWS_DRIVE_RE.fullmatch(text):
            raise StorageError("invalid_parameter", f"{label} 必须是单个盘符根")
        return text.upper()
    if not text.startswith("/"):
        raise StorageError("invalid_parameter", f"{label} 必须是绝对路径")
    if not any(text == prefix.rstrip("/") or text.startswith(prefix) for prefix in ALLOWED_MOUNT_PREFIXES):
        raise StorageError("invalid_parameter", f"{label} 必须在 {', '.join(ALLOWED_MOUNT_PREFIXES)} 下")
    return text.rstrip("/") or text


def share_unc(value: object, label: str = "share") -> str:
    """校验 SMB 共享的 UNC 形式，拒绝凭据内联与路径穿越。"""
    text = bounded_text(value, label, limit=512)
    if not re.fullmatch(r"\\\\[A-Za-z0-9_.-]{1,253}\\[^\s\\]{1,255}", text):
        raise StorageError("invalid_parameter", f"{label} 必须形如 \\\\server\\share")
    return text


def nfs_export(value: object, label: str = "export_path") -> str:
    """校验 NFS 导出路径。"""
    text = bounded_text(value, label, limit=512)
    if not text.startswith("/") or ".." in text or "\x00" in text:
        raise StorageError("invalid_parameter", f"{label} 必须是绝对路径")
    return text


def iscsi_portal(value: object, label: str = "portal") -> str:
    """校验 iSCSI 门户：``host[:port]``，端口 1-65535。"""
    text = bounded_text(value, label, limit=261)
    host, _, port = text.partition(":")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}", host):
        raise StorageError("invalid_parameter", f"{label} 主机名非法")
    if port and not (port.isdigit() and 1 <= int(port) <= 65535):
        raise StorageError("invalid_parameter", f"{label} 端口非法")
    return text


def iscsi_iqn(value: object, label: str = "target_iqn") -> str:
    """校验 iSCSI 目标 IQN 格式。"""
    text = bounded_text(value, label, limit=223)
    if not re.fullmatch(r"iqn\.\d{4}-\d{2}\.[A-Za-z0-9.-]+:[A-Za-z0-9._:-]{1,200}", text):
        raise StorageError("invalid_parameter", f"{label} 不是合法的 iqn.* 形式")
    return text


def filesystem_name(value: object, platform_name: str) -> str:
    """按平台校验文件系统枚举。"""
    text = bounded_text(value, "filesystem", limit=32)
    if platform_name == "windows":
        if text not in WINDOWS_FILESYSTEMS:
            raise StorageError("invalid_parameter", f"不支持的文件系统: {text}")
        return text
    if text not in LINUX_FILESYSTEMS:
        raise StorageError("invalid_parameter", f"不支持的文件系统: {text}")
    return text


def fingerprint_for(*, serial: str, model: str, wwn: str = "") -> str:
    """由序列号/型号/WWN 派生稳定指纹。

    兜底顺序：WWN（最稳定）→ serial → model。三者皆空时返回空串，调用方
    必须拒绝把空指纹用于任何写操作。
    """
    parts = [part.strip().lower() for part in (wwn, serial, model)]
    material = "|".join(part for part in parts if part)
    if not material:
        return ""
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


@dataclass(frozen=True)
class StorageCapability:
    """节点侧存储管理能力的探测结果。"""

    platform: str
    device_backend: str
    health_backend: str
    raid_backends: tuple[str, ...]
    network_backends: tuple[str, ...]
    device_operations: tuple[str, ...]
    health_operations: tuple[str, ...]
    raid_operations: tuple[str, ...]
    network_operations: tuple[str, ...]
    elevated: bool
    restricted: bool
    reasons: tuple[str, ...] = ()
    detected_at: int = field(default_factory=lambda: int(time.time()))

    def to_data(self) -> dict[str, object]:
        return {
            "platform": self.platform,
            "device_backend": self.device_backend,
            "health_backend": self.health_backend,
            "raid_backends": list(self.raid_backends),
            "network_backends": list(self.network_backends),
            "device_operations": list(self.device_operations),
            "health_operations": list(self.health_operations),
            "raid_operations": list(self.raid_operations),
            "network_operations": list(self.network_operations),
            "elevated": self.elevated,
            "restricted": self.restricted,
            "reasons": list(self.reasons),
            "detected_at": self.detected_at,
        }


@dataclass(frozen=True)
class StorageOperation:
    """一次经过校验的存储操作请求。"""

    request_id: str
    operation: str
    tier: StorageTier
    payload: dict[str, object]

    @classmethod
    def parse(cls, raw: object) -> "StorageOperation":
        """从不可信 payload 解析操作请求，拒绝未知字段与越界 tier。"""
        data = strict_dict(raw, frozenset({"request_id", "operation", "tier", "payload"}), "storage_operation")
        request_id = bounded_text(data.get("request_id"), "request_id", limit=64)
        operation = bounded_text(data.get("operation"), "operation", limit=48)
        if operation not in ALL_OPERATIONS:
            raise StorageError("invalid_parameter", f"不支持的操作: {operation}")
        tier = _tier_for(operation)
        declared = bounded_text(data.get("tier"), "tier", limit=16)
        if declared != tier:
            # tier 由服务端按操作名推导，客户端不能用它把破坏性操作降级。
            raise StorageError("invalid_parameter", "tier 与操作不匹配")
        body = data.get("payload")
        payload = strict_dict(body if body is not None else {}, _OPERATION_FIELDS[operation], f"{operation}.payload")
        return cls(request_id=request_id, operation=operation, tier=tier, payload=dict(payload))

    def to_data(self) -> dict[str, object]:
        return {"request_id": self.request_id, "operation": self.operation, "tier": self.tier, "payload": self.payload}


def _tier_for(operation: str) -> StorageTier:
    """把操作名映射到固定风险档；未登记的操作在解析阶段即被拒绝。"""
    if operation in READ_OPERATIONS:
        return "a_read"
    if operation in REVERSIBLE_OPERATIONS:
        return "b_reversible"
    if operation in DESTRUCTIVE_OPERATIONS:
        return "c_destructive"
    raise StorageError("invalid_parameter", f"未登记风险等级的操作: {operation}")


@dataclass(frozen=True)
class StorageOperationResult:
    """存储操作执行结果。"""

    request_id: str
    ok: bool
    operation: str
    platform: str
    tier: StorageTier
    before: dict[str, object] = field(default_factory=dict)
    after: dict[str, object] = field(default_factory=dict)
    data: dict[str, object] = field(default_factory=dict)
    error_code: str = ""
    message: str = ""
    raw_error_summary: str = ""
    duration_ms: int = 0

    def to_data(self) -> dict[str, object]:
        return {
            "request_id": self.request_id,
            "ok": self.ok,
            "operation": self.operation,
            "platform": self.platform,
            "tier": self.tier,
            "before": self.before,
            "after": self.after,
            "data": self.data,
            "error_code": self.error_code,
            "message": self.message,
            "raw_error_summary": self.raw_error_summary,
            "duration_ms": self.duration_ms,
        }
