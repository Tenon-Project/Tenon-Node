"""存储管理门面：按平台分派只读采集与受控写入。

门面本身不判断权限——权限与 safe_flag 由调用方（action dispatcher）在
进入本模块之前裁决，这样同一份能力可以被多次复用而不会绕过门控。
"""
from __future__ import annotations

import platform
import re
import shutil
import time
from pathlib import Path
from typing import Callable, Protocol

from .contracts import (
    DESTRUCTIVE_OPERATIONS,
    REVERSIBLE_OPERATIONS,
    StorageError,
    StorageOperation,
    StorageOperationResult,
    bounded_bool,
    bounded_int,
    bounded_text,
    device_path,
    filesystem_name,
    mount_point,
    nfs_export,
    optional_text,
    share_unc,
)
from .credentials import CredentialStore
from .platform_linux import LinuxStorageBackend
from .platform_macos import MacosStorageBackend
from .platform_windows import WindowsStorageBackend


class _Backend(Protocol):
    """各平台后端必须实现的最小接口。"""

    platform_name: str

    def capabilities(self) -> object: ...

    def collect_devices(self) -> tuple[list[dict[str, object]], list[str]]: ...

    def collect_mounts(self) -> list[dict[str, object]]: ...

    def collect_network_mounts(self) -> list[dict[str, object]]: ...

    def collect_raids(self) -> list[dict[str, object]]: ...

    def collect_health(self, device_paths: tuple[str, ...]) -> tuple[list[dict[str, object]], list[str]]: ...


def build_backend(
    *,
    run: Callable[[tuple[str, ...], int], tuple[int, str, str]],
    which: Callable[[str], str | None] = shutil.which,
) -> _Backend:
    """按当前操作系统选择后端；不支持的系统直接报错而不是降级猜测。"""
    system = platform.system()
    if system == "Linux":
        return LinuxStorageBackend(run=run, which=which)
    if system == "Windows":
        return WindowsStorageBackend(run=run, which=which)
    if system == "Darwin":
        return MacosStorageBackend(run=run, which=which)
    raise StorageError("unsupported_platform", f"不支持的操作系统: {system}")


class StorageManagementService:
    """执行一次存储操作，并把结果规约为闭集 DTO。"""

    def __init__(
        self,
        *,
        backend: _Backend,
        credential_store: CredentialStore | None = None,
    ) -> None:
        self._backend = backend
        self._credentials = credential_store

    @property
    def backend(self) -> _Backend:
        """当前平台后端，测试可据此断言分派结果。"""
        return self._backend

    def capabilities_data(self) -> dict[str, object]:
        """返回当前平台的能力字典。"""
        capability = self._backend.capabilities()
        to_data = getattr(capability, "to_data", None)
        if callable(to_data):
            return to_data()
        raise StorageError("capability_unavailable", "平台能力对象缺少序列化方法")

    def execute(self, operation: StorageOperation, *, read_only: bool = False) -> StorageOperationResult:
        """执行已校验的操作。

        ``read_only`` 表示调用方只允许读操作；它在此处作为最后一道防线，
        防止上游权限判定出错时把写操作放过去。
        """
        started = time.monotonic()
        if read_only and operation.tier != "a_read":
            return StorageOperationResult(
                request_id=operation.request_id,
                ok=False,
                operation=operation.operation,
                platform=self._backend.platform_name,
                tier=operation.tier,
                error_code="permission_denied",
                message="当前调用只允许只读操作",
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        try:
            data = self._dispatch(operation)
            result = StorageOperationResult(
                request_id=operation.request_id,
                ok=True,
                operation=operation.operation,
                platform=self._backend.platform_name,
                tier=operation.tier,
                data=data,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        except StorageError as exc:
            result = StorageOperationResult(
                request_id=operation.request_id,
                ok=False,
                operation=operation.operation,
                platform=self._backend.platform_name,
                tier=operation.tier,
                error_code=exc.code,
                message=exc.message,
                raw_error_summary=exc.raw_summary,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        return result

    def _dispatch(self, operation: StorageOperation) -> dict[str, object]:
        """把操作名映射到后端方法；未知操作已在解析阶段拒绝。"""
        payload = operation.payload
        name = operation.operation
        if name == "inventory":
            devices, warnings = self._backend.collect_devices()
            # 只读采集时阵列探测失败降级为 warning：设备与挂载已经采到了，
            # 因为这些信息连整份清单一起丢掉，界面就只剩"采集失败"。
            # 写操作路径（_existing_raid_members）仍保持严格抛错。
            try:
                raids = self._backend.collect_raids()
            except StorageError as exc:
                raids = []
                warnings = [*warnings, f"raid_probe_failed:{exc.code}"]
            return {
                "devices": devices,
                "mounts": self._backend.collect_mounts(),
                "network_mounts": self._backend.collect_network_mounts(),
                "raids": raids,
                "warnings": warnings,
            }
        if name == "health":
            fingerprints = payload.get("device_fingerprints")
            devices, _ = self._backend.collect_devices()
            if fingerprints is None:
                paths = tuple(str(item.get("device_path") or "") for item in devices if item.get("device_path"))
            else:
                if not isinstance(fingerprints, list) or len(fingerprints) > 64:
                    raise StorageError("invalid_parameter", "device_fingerprints 必须是不超过 64 项的数组")
                wanted = {str(item) for item in fingerprints}
                paths = tuple(
                    str(item.get("device_path") or "")
                    for item in devices
                    if str(item.get("fingerprint") or "") in wanted
                )
            samples, warnings = self._backend.collect_health(tuple(path for path in paths if path))
            by_path = {str(item.get("device_path") or ""): item for item in devices}
            for sample in samples:
                fingerprint = str(by_path.get(str(sample.get("device_path") or ""), {}).get("fingerprint") or "")
                sample["device_fingerprint"] = fingerprint
            return {"samples": samples, "warnings": warnings}

        if name in {"mount_device", "format_device"}:
            resolved = self._resolve_fingerprint(
                bounded_text(payload.get("device_fingerprint"), "device_fingerprint", limit=64),
                destructive=True,
            )
            if name == "format_device":
                return self._format_device(resolved, payload)
            return self._backend.mount_device(  # type: ignore[attr-defined]
                resolved,
                mount_point(payload.get("mount_point"), "mount_point", platform_name=self._backend.platform_name),
                read_only=bounded_bool(payload.get("read_only"), "read_only", default=False),
            )

        if name == "unmount_device":
            return self._backend.unmount_device(  # type: ignore[attr-defined]
                mount_point(payload.get("mount_point"), "mount_point", platform_name=self._backend.platform_name)
            )

        if name == "connect_smb":
            return self._connect_smb(payload)
        if name == "connect_nfs":
            return self._connect_nfs(payload)
        if name == "connect_iscsi":
            return self._connect_iscsi(payload)
        if name == "disconnect_network_mount":
            target = mount_point(payload.get("mount_point"), "mount_point", platform_name=self._backend.platform_name)
            disconnect = getattr(self._backend, "disconnect_network_mount", None)
            if not callable(disconnect):
                raise StorageError("unsupported_on_platform", "当前平台不支持断开网络存储")
            return disconnect(target)

        if name == "create_partition":
            resolved = self._resolve_fingerprint(
                bounded_text(payload.get("device_fingerprint"), "device_fingerprint", limit=64),
                destructive=True,
            )
            return self._backend.create_partition(  # type: ignore[attr-defined]
                device_path=resolved,
                size_bytes=bounded_int(payload.get("size_bytes"), "size_bytes", minimum=1, maximum=2**50),
                label=optional_text(payload.get("label"), "label", limit=64),
                table_type=str(payload.get("partition_table") or "gpt"),
            )
        if name == "delete_partition":
            resolved = self._resolve_fingerprint(
                bounded_text(payload.get("device_fingerprint"), "device_fingerprint", limit=64),
                destructive=True,
            )
            return self._backend.delete_partition(  # type: ignore[attr-defined]
                device_path=resolved,
                partition_number=bounded_int(payload.get("partition_number"), "partition_number", minimum=1, maximum=128),
            )
        if name in {"create_raid", "create_zpool"}:
            # 创建类阵列操作暂停开放：影响面/审批链未完整交付。节点执行层
            # 也必须拒绝，不能只靠面板拦截。
            #
            # 重开前必须先补齐设备身份绑定：指纹解析与序列号读取必须是**同
            # 一次采集**里的同一份设备记录。分两次采集（先解析指纹、再按盘号
            # 重查序列号）会让"解析到 disk17" 与 "重查得到另一块盘" 之间成
            # 为可换目标的窗口，期望序列号会被绑定到错的盘上。
            raise StorageError(
                "operation_disabled",
                "阵列创建功能尚未开放（影响面预览与审批链未完整交付）",
            )
        if name == "destroy_raid":
            return self._backend.destroy_raid(  # type: ignore[attr-defined]
                name=self._raid_target(payload, kind="md"),
            )
        if name == "destroy_zpool":
            return self._backend.destroy_zpool(  # type: ignore[attr-defined]
                name=self._raid_target(payload, kind="zfs"),
            )
        raise StorageError("invalid_parameter", f"不支持的操作: {name}")

    def _raid_target(self, payload: dict[str, object], *, kind: str) -> str:
        """确定销毁操作的执行目标，**优先稳定标识**。

        审批时冻结了 ``resolved_unique_id``；执行前必须核对当前清单里该稳定
        标识仍然存在且属于同一后端。只按名字执行会让"审批后被改名/替换"的
        目标被误删。

        ``kind`` 是**抽象后端族**（``md`` / ``zfs``），按平台映射到实际
        上报类型：Linux 是 ``mdadm``/``zfs``，Windows 是
        ``storage_spaces``（无 zfs），macOS 是 ``appleraid``（无 zfs）。
        硬编码 ``mdadm`` 会让 Windows/macOS 的合法请求恒报 TARGET_CHANGED。
        """
        platform_name = self._backend.platform_name
        kind_map: dict[tuple[str, str], frozenset[str]] = {
            ("linux", "md"): frozenset({"mdadm"}),
            ("linux", "zfs"): frozenset({"zfs"}),
            ("windows", "md"): frozenset({"storage_spaces"}),
            ("macos", "md"): frozenset({"appleraid"}),
        }
        allowed_kinds = kind_map.get((platform_name, kind), frozenset({kind}))
        stable = optional_text(payload.get("resolved_unique_id"), "resolved_unique_id", limit=128)
        name = bounded_text(payload.get("name"), "name", limit=64)
        try:
            raids = self._backend.collect_raids()
        except StorageError:
            raids = []
        matching_kind = [
            raid for raid in raids
            if isinstance(raid, dict) and str(raid.get("kind") or "") in allowed_kinds
        ]
        if stable:
            # 只用**稳定标识**匹配，绝不用名字兜底：名字兜底会让一个已失效
            # 的 ID 改绑到"名字恰好等于该 ID"的另一个阵列上。
            matched = [
                raid for raid in matching_kind
                if isinstance(raid, dict) and str(raid.get("unique_id") or "") == stable
            ]
            if len(matched) > 1:
                raise StorageError(
                    "TARGET_AMBIGUOUS",
                    f"稳定标识 {stable} 命中多个 {kind} 阵列，无法确定目标",
                )
            if matched:
                return self._execution_target(
                    matched[0], platform=platform_name, kind=kind, fallback=name,
                )
            raise StorageError(
                "TARGET_CHANGED",
                f"审批时的目标 {stable} 已不在当前 {kind} 阵列清单中",
            )
        hits = [
            raid for raid in matching_kind
            if isinstance(raid, dict) and str(raid.get("name") or "") == name
        ]
        if len(hits) > 1:
            raise StorageError(
                "TARGET_AMBIGUOUS",
                f"阵列名 {name} 命中多个 {kind} 阵列，无法确定目标",
            )
        if not hits:
            # 无稳定标识且零命中：不能"回传名字继续执行"——那等于盲执行。
            raise StorageError(
                "TARGET_NOT_FOUND",
                f"阵列 {name} 不在当前 {kind} 清单中",
            )
        return self._execution_target(hits[0], platform=platform_name, kind=kind, fallback=name)

    @staticmethod
    def _execution_target(
        raid: dict[str, object], *, platform: str, kind: str, fallback: str,
    ) -> str:
        """把清单条目换算成**后端执行命令需要的标识**。

        稳定标识用于"确认是同一个对象"，但它不一定是执行参数：
        - mdadm 的 ``--stop`` 要 ``/dev/md0``，而 UUID 只用于核验；
        - zpool 的 ``destroy`` 要池名，GUID 只用于核验；
        - Windows 的 ``Remove-StoragePool`` 接受 UniqueId，优先用它；
        - macOS 的 ``appleRAID delete`` 要集合名。

        直接把 UUID/GUID 传给命令会指向不存在的对象。
        """
        unique_id = str(raid.get("unique_id") or "")
        name = str(raid.get("name") or "") or fallback
        if platform == "windows":
            # Storage Spaces 的 ``UniqueId`` 是**不透明字符串**，不一定是 GUID
            # 形态，因此不能靠 `[guid]::TryParse` 判断"该不该回退友好名"。
            # 这里要求清单必须提供 unique_id：缺失即视为无法安全定位，拒绝执行
            # 而不是退回可重名的 FriendlyName。
            if not unique_id:
                raise StorageError(
                    "device_identity_unverified",
                    f"存储池 {name} 缺少稳定标识，无法安全销毁",
                )
            return unique_id
        # Linux 的 ``destroy_raid`` 内部会调 ``_md_array_path`` 拼 /dev/mdX，
        # 因此这里必须给**阵列名**（md0 / md/data），给路径会被再拼一次。
        # ZFS 与 AppleRAID 都用名字执行。
        return name

    def _format_device(self, resolved: str, payload: dict[str, object]) -> dict[str, object]:
        """格式化前要求调用方回传设备指纹后 6 位作为确认。"""
        fingerprint = bounded_text(payload.get("device_fingerprint"), "device_fingerprint", limit=64)
        confirmation = optional_text(payload.get("confirmation"), "confirmation", limit=16)
        if confirmation != fingerprint[-6:]:
            raise StorageError("confirmation_mismatch", "设备指纹确认码不匹配")
        return self._backend.format_device(  # type: ignore[attr-defined]
            device_path=resolved,
            filesystem=filesystem_name(payload.get("filesystem"), self._backend.platform_name),
            label=optional_text(payload.get("label"), "label", limit=64),
        )

    def _connect_smb(self, payload: dict[str, object]) -> dict[str, object]:
        """连接 SMB 共享；密码只经加密凭据存储传递。"""
        store = self._require_credential_store()
        reference = optional_text(payload.get("credential_ref"), "credential_ref", limit=64)
        username = optional_text(payload.get("username"), "username", limit=256)
        domain = optional_text(payload.get("domain"), "domain", limit=256)
        password = ""
        if reference:
            entry = store.get(reference)
            password = entry.get("password", "")
            username = username or entry.get("username", "")
            domain = domain or entry.get("domain", "")
        return self._backend.connect_smb(  # type: ignore[attr-defined]
            share=share_unc(payload.get("share")),
            target=mount_point(payload.get("mount_point"), "mount_point", platform_name=self._backend.platform_name),
            username=username,
            password=password,
            domain=domain,
            read_only=bounded_bool(payload.get("read_only"), "read_only", default=False),
        )

    def _connect_nfs(self, payload: dict[str, object]) -> dict[str, object]:
        """连接 NFS 导出。"""
        return self._backend.connect_nfs(  # type: ignore[attr-defined]
            server=bounded_text(payload.get("server"), "server", limit=253),
            export_path=nfs_export(payload.get("export_path")),
            target=mount_point(payload.get("mount_point"), "mount_point", platform_name=self._backend.platform_name),
            read_only=bounded_bool(payload.get("read_only"), "read_only", default=False),
        )

    def _resolve_fingerprint(self, fingerprint: str, *, destructive: bool = False) -> str:
        """把指纹解析成当前设备节点；找不到或有歧义就拒绝，绝不猜测盘符。

        同名同型号的盘（例如两块无序列号的同型号 SSD）会派生出相同指纹：
        此时必须拒绝而不是取第一条，否则命令可能落到另一块盘上。
        """
        devices, _ = self._backend.collect_devices()
        matches = [device for device in devices if str(device.get("fingerprint") or "") == fingerprint]
        if not matches:
            raise StorageError("device_not_found", "设备指纹未匹配到当前设备，请刷新磁盘清单")
        if len(matches) > 1:
            raise StorageError(
                "device_ambiguous",
                "设备指纹对应多块设备，无法确定目标；请为该设备补充序列号后重试",
            )
        device = matches[0]
        if not bool(device.get("writable", False)):
            raise StorageError("device_not_writable", "该设备缺少稳定标识，不能作为写操作目标")
        if destructive:
            _require_safe_target(device)
        return device_path(device.get("device_path"), platform_name=self._backend.platform_name)

    def _resolve_fingerprints(self, value: object, *, destructive: bool = False) -> tuple[str, ...]:
        """批量解析指纹，用于 RAID/ZFS 这类多设备操作。

        除逐个做安全目标校验外，还拒绝"成员已被现有阵列占用"的设备：
        把已属于某个 md/zpool 的盘再加进新阵列会破坏既有阵列。
        """
        if not isinstance(value, list) or not 1 <= len(value) <= 64:
            raise StorageError("invalid_parameter", "device_fingerprints 必须是 1 到 64 项的数组")
        resolved: list[str] = []
        for item in value:
            resolved.append(self._resolve_fingerprint(
                bounded_text(item, "device_fingerprint", limit=64), destructive=destructive,
            ))
        if len(set(resolved)) != len(resolved):
            raise StorageError("invalid_parameter", "device_fingerprints 包含重复设备")
        if destructive:
            occupied = {self._canonical_member(item) for item in self._existing_raid_members()}
            # Windows 上无法解析序列号的设备视为"占用状态未知"：不能判定它
            # 空闲，也就不能在破坏性操作里使用。宁可拒绝，也不要在信息不全
            # 时把池内成员盘重新分区。
            unresolved = [
                item for item in resolved
                if self._canonical_member(item).startswith("__UNRESOLVED__")
            ]
            if unresolved:
                raise StorageError(
                    "device_identity_unverified",
                    f"无法确认以下设备是否属于现有阵列: {', '.join(sorted(unresolved)[:8])}",
                )
            conflict = sorted(
                item for item in resolved if self._canonical_member(item) in occupied
            )
            if conflict:
                raise StorageError(
                    "device_in_use",
                    f"设备已是现有阵列成员: {', '.join(conflict)}",
                )
        return tuple(resolved)

    def _canonical_member(self, value: str) -> str:
        """把成员标识归一成**可与阵列成员清单直接比较**的形式。

        阵列清单里的成员标识按后端而异：Linux/macOS 是设备路径，Windows 是
        磁盘序列号。待校验的设备来自 ``device_fingerprints`` 解析后的路径
        （Windows 上是 ``disk<N>`` / ``\\\\.\\PhysicalDriveN``）。若不把两边
        都归一到同一个口径，比对永远不命中，池内成员盘会被当成空闲盘。

        归一策略：
        - 路径形态 → 先做真实路径归一（消除 by-id/by-path 别名）；
        - POSIX 裸设备名（``sdb``、``md0``，无 ``/dev/`` 前缀）→ 补前缀再
          归一，否则与清单里的 ``/dev/sdb`` 永不相等，池内成员盘会被当成
          空闲盘；
        - Windows ``diskN`` / ``PhysicalDriveN`` → 查一次序列号；
        - 其它（已经是序列号）→ 原样返回，仅去空白。
        """
        raw = str(value or "").strip()
        if not raw:
            return ""
        if self._backend.platform_name == "windows":
            # 只有形如 ``diskN`` / ``PhysicalDriveN`` 的才是**待解析的设备**；
            # 其它形态（阵列清单里的序列号）本身就是稳定标识，不能送进
            # 序列号查询，否则已知成员 SN-A 会被误标成"身份未确认"。
            if not re.search(r"(?:PhysicalDrive|disk)\d{1,4}$", raw, re.IGNORECASE):
                return raw.upper()
            serial = self._disk_serial(raw)
            if serial:
                return serial.upper()
            # 解析不出序列号时**不能**退回原名比较：原名是 ``diskN``，而阵列
            # 成员清单里是序列号，两者永不相等——池内成员盘会被当成空闲盘。
            # 用带前缀的哨兵让调用方识别为"身份未确认"并拒绝。
            return f"__unresolved__:{raw}".upper()
        if not raw.startswith("/"):
            raw = f"/dev/{raw}"
        return self._canonical_device(raw)

    def _disk_serial(self, device: str) -> str:
        """把 ``diskN`` / ``PhysicalDriveN`` 解析成磁盘序列号。

        解析失败返回空串，由调用方按原值比较——宁可漏判也不要把所有设备
        都归成同一个空标识，那会让一切设备都"冲突"。
        """
        number: int | None = None
        match = re.search(r"(?:PhysicalDrive|disk)(\d{1,4})", device, re.IGNORECASE)
        if match:
            number = int(match.group(1))
        if number is None:
            return ""
        getter = getattr(self._backend, "disk_serial", None)
        if not callable(getter):
            return ""
        try:
            return str(getter(number) or "")
        except Exception:  # noqa: BLE001 - 解析失败退回原值比较
            return ""

    @staticmethod
    def _canonical_device(path: str) -> str:
        """把设备路径归一到真实路径，消除 by-id/by-path 别名。

        同一块盘可能同时以 ``/dev/sdb`` 与 ``/dev/disk/by-id/...`` 出现；
        不做归一，成员冲突判定会被别名绕过。
        """
        try:
            from pathlib import Path

            resolved = Path(path).resolve()
            return str(resolved)
        except OSError:
            return path

    def _existing_raid_members(self) -> set[str]:
        """收集现有阵列成员标识。

        探测失败必须抛错而不是返回空集：空集等于"没有阵列占用"，会把可能
        破坏既有阵列的创建操作放过去。宁可拒绝，也不要在信息不全时下手。

        成员标识按后端而异：Linux 是 ``/dev/...`` 路径，Windows 是磁盘
        序列号，macOS 是 ``/dev/diskN``。**所有非空字符串都要收**——只收
        ``/dev/`` 前缀会让 Windows 的成员盘被当成空闲盘，创建新阵列时被
        重新分区。
        """
        members: set[str] = set()
        try:
            raids = self._backend.collect_raids()
        except StorageError as exc:
            raise StorageError(
                "raid_probe_failed",
                "无法读取现有阵列信息，已拒绝创建操作以避免破坏既有阵列",
                raw_summary=exc.raw_summary,
            ) from exc
        for raid in raids:
            if not isinstance(raid, dict):
                continue
            for item in raid.get("members") or []:
                if isinstance(item, str) and item.strip():
                    members.add(item.strip())
            if raid.get("members"):
                continue
            # 兼容只给 detail 字符串的后端：从文本里提取任何设备/序列号形状。
            detail = str(raid.get("detail") or "")
            for token in detail.replace(",", " ").split():
                if token.startswith("/dev/") or len(token) >= 4:
                    members.add(token)
        return members

    def _connect_iscsi(self, payload: dict[str, object]) -> dict[str, object]:
        """连接 iSCSI 目标；CHAP 密码只经加密凭据存储传递。"""
        from .contracts import iscsi_iqn, iscsi_portal

        connect = getattr(self._backend, "connect_iscsi", None)
        if not callable(connect):
            raise StorageError("unsupported_on_platform", "当前平台不支持 iSCSI 连接")
        reference = optional_text(payload.get("credential_ref"), "credential_ref", limit=64)
        username = ""
        password = ""
        if reference:
            entry = self._require_credential_store().get(reference)
            username = entry.get("username", "")
            password = entry.get("password", "")
        return connect(
            portal=iscsi_portal(payload.get("portal")),
            target_iqn=iscsi_iqn(payload.get("target_iqn")),
            target=mount_point(payload.get("mount_point"), "mount_point", platform_name=self._backend.platform_name),
            username=username,
            password=password,
            read_only=bounded_bool(payload.get("read_only"), "read_only", default=False),
        )

    def _require_credential_store(self) -> CredentialStore:
        """凭据按需注入；未配置时拒绝需要凭据的操作。"""
        if self._credentials is None:
            raise StorageError("credential_unavailable", "节点未配置凭据存储")
        return self._credentials


def _require_safe_target(device: dict[str, object]) -> None:
    """拒绝把破坏性操作打到在用盘、系统盘或承载关键挂载的盘上。

    判据只依赖采集结果，不做额外探测：任一条件命中即拒绝，且不提供绕过
    参数——真要重建系统盘，应当走重装流程而不是磁盘管理界面。
    """
    if bool(device.get("is_boot")) or bool(device.get("is_system")):
        raise StorageError("device_in_use", "目标是系统盘或启动盘，禁止在磁盘管理中重建")
    if bool(device.get("is_read_only")):
        raise StorageError("device_read_only", "目标设备为只读，无法写入")
    mount_point = str(device.get("mount_point") or "").strip()
    if mount_point == "/":
        raise StorageError("device_in_use", "目标设备承载根文件系统，禁止重建")
    protected_prefixes = ("/boot", "/etc", "/usr", "/var", "/home", "/opt", "/srv/sm", "/data/sm")
    candidates = [mount_point]
    for part in device.get("partitions") or []:
        if isinstance(part, dict):
            candidates.append(str(part.get("mount_point") or ""))
    for candidate in candidates:
        if not candidate:
            continue
        if candidate == "/" or any(
            candidate == prefix or candidate.startswith(prefix + "/") for prefix in protected_prefixes
        ):
            raise StorageError(
                "device_in_use",
                f"目标设备承载受保护挂载点 {candidate}，禁止重建",
            )


def _load_mount_points() -> tuple[str, ...]:
    """读取当前挂载点，用于判断操作目标是否正在被使用。"""
    try:
        from pathlib import Path

        entries: list[str] = []
        for line in Path("/proc/mounts").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                entries.append(parts[1])
        return tuple(entries)
    except OSError:
        return ()


def build_service(
    *,
    run: Callable[[tuple[str, ...], int], tuple[int, str, str]],
    node_token: str = "",
    credential_path: Path | None = None,
    which: Callable[[str], str | None] = shutil.which,
) -> StorageManagementService:
    """装配服务；凭据文件可选，用于纯只读场景。"""
    backend = build_backend(run=run, which=which)
    store = None
    if credential_path is not None and node_token:
        store = CredentialStore(path=credential_path, node_token=node_token)
    return StorageManagementService(backend=backend, credential_store=store)


def tier_is_destructive(tier: str) -> bool:
    """判断 tier 是否属于破坏性档，供调用方做门控。"""
    return tier == "c_destructive"


def operation_is_reversible(operation: str) -> bool:
    """判断操作是否可逆，供调用方决定是否需要审批。"""
    return operation in REVERSIBLE_OPERATIONS


def operation_is_destructive(operation: str) -> bool:
    """判断操作是否破坏性。"""
    return operation in DESTRUCTIVE_OPERATIONS
