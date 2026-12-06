"""macOS 存储管理后端：device 清单用 diskutil，健康优先 smartctl。"""
from __future__ import annotations

import json
import os
import plistlib
import re
import shutil
from typing import Callable

from .contracts import StorageCapability, StorageError, fingerprint_for


class MacosStorageBackend:
    """macOS 上的只读采集与受控写入。"""

    platform_name = "macos"

    def __init__(
        self,
        *,
        run: Callable[[tuple[str, ...], int], tuple[int, str, str]],
        which: Callable[[str], str | None] = shutil.which,
    ) -> None:
        self._run = run
        self._which = which

    def capabilities(self) -> StorageCapability:
        """探测 diskutil 与 smartctl。"""
        reasons: list[str] = []
        elevated = bool(hasattr(os, "geteuid") and os.geteuid() == 0)
        device_backend = "diskutil" if self._which("diskutil") else ""
        health_backends = ["smartctl"] if self._which("smartctl") else []
        network_backends = ["mount"] if self._which("mount") else []
        raid_backends = ["diskutil_raid"] if device_backend else []
        if not device_backend:
            reasons.append("diskutil_unavailable")
        if not health_backends:
            reasons.append("smart_health_unavailable")
        if not elevated:
            reasons.append("permission_denied")
        device_operations: tuple[str, ...] = ()
        if device_backend:
            device_operations = ("inventory", "health")
            # macOS 只能整体擦除卷（eraseVolume），不支持按分区号增删分区，
            # 因此不宣告 create/delete_partition——宣告了却 raise 会让界面
            # 显示可用按钮而操作必然失败。
            if elevated:
                device_operations += ("format_device",)
        return StorageCapability(
            platform="macos",
            device_backend=device_backend,
            health_backend=",".join(health_backends),
            raid_backends=tuple(raid_backends),
            network_backends=tuple(network_backends),
            device_operations=device_operations,
            health_operations=("inventory", "health") if health_backends else ("inventory",),
            raid_operations=("create_raid", "destroy_raid") if device_backend and elevated else (),
            network_operations=("connect_smb", "connect_nfs", "disconnect_network_mount") if network_backends else (),
            elevated=elevated,
            restricted=False,
            reasons=tuple(reasons),
        )

    def _diskutil_list(self) -> list[dict[str, object]]:
        """读取磁盘与分区的 plist。"""
        if not self._which("diskutil"):
            raise StorageError("backend_not_detected", "节点未安装 diskutil")
        code, stdout, stderr = self._run(("diskutil", "list", "-plist"), 30)
        if code != 0:
            raise StorageError("collection_failed", "读取磁盘列表失败", raw_summary=stderr)
        try:
            return _plist_devices(stdout)
        except (ValueError, plistlib.InvalidFileException) as exc:
            raise StorageError("collection_failed", "磁盘列表不是有效 plist", raw_summary=str(exc)) from exc

    def _diskutil_info(self, identifier: str) -> dict[str, object]:
        """读取单块磁盘/分区的详细信息。"""
        code, stdout, _ = self._run(("diskutil", "info", "-plist", identifier), 20)
        if code != 0:
            return {}
        try:
            loaded = plistlib.loads(stdout.encode("utf-8"))
        except (ValueError, plistlib.InvalidFileException):
            return {}
        return loaded if isinstance(loaded, dict) else {}

    def collect_devices(self) -> tuple[list[dict[str, object]], list[str]]:
        """组装磁盘与分区清单。"""
        devices: list[dict[str, object]] = []
        warnings: list[str] = []
        for entry in self._diskutil_list():
            identifier = str(entry.get("identifier") or "").strip()
            if not identifier:
                continue
            info = self._diskutil_info(identifier)
            serial = str(info.get("IOPlatformSerialNumber") or info.get("DeviceSerialNumber") or "").strip()
            model = str(info.get("MediaName") or info.get("DeviceModel") or "").strip()
            stable = fingerprint_for(serial=serial, model=model, wwn="")
            volatile = False
            if not stable:
                stable = fingerprint_for(serial="", model="", wwn=f"volatile:{identifier}")
                volatile = True
                warnings.append(f"device_without_stable_identity:{identifier}")
            partitions: list[dict[str, object]] = []
            for part in entry.get("partitions") or []:
                if not isinstance(part, dict):
                    continue
                part_identifier = str(part.get("identifier") or "")
                part_info = self._diskutil_info(part_identifier) if part_identifier else {}
                partitions.append({
                    "name": str(part.get("name") or part_identifier)[:128],
                    "size_bytes": _int_or_none(part.get("size")),
                    "fstype": str(part_info.get("FilesystemType") or part.get("content") or "")[:64],
                    "mount_point": str(part_info.get("MountPoint") or "")[:512],
                    "partition_type": str(part.get("content") or "")[:32],
                })
            devices.append({
                "fingerprint": stable,
                "device_path": f"/dev/{identifier}"[:128],
                "model": model[:128],
                "serial": serial[:128],
                "wwn": str(info.get("DeviceWWN") or "")[:128],
                "size_bytes": _int_or_none(entry.get("size")),
                "rotational": None,
                "transport": str(info.get("BusProtocol") or "")[:32],
                "device_type": str(entry.get("content") or "")[:32],
                "fstype": str(info.get("FilesystemType") or "")[:64],
                "mount_point": str(info.get("MountPoint") or "")[:512],
                "parent": "",
                "partitions": partitions,
                "writable": not volatile,
                "internal": bool(info.get("Internal")),
                "removable": bool(info.get("Removable")),
                "smart_status": str(info.get("SMARTStatus") or "")[:32],
            })
        return devices, warnings

    def collect_mounts(self) -> list[dict[str, object]]:
        """用固定 argv 读取挂载表。"""
        code, stdout, _ = self._run(("mount",), 15)
        if code != 0:
            return []
        mounts: list[dict[str, object]] = []
        for line in (stdout or "").splitlines():
            if " on " not in line or " (" not in line:
                continue
            left, _, right = line.partition(" on ")
            target, _, options = right.partition(" (")
            mounts.append({
                "device": left.strip()[:256],
                "mount_point": target.strip()[:512],
                "fstype": options.split(",")[0].strip()[:64] if options else "",
                "options": options.rstrip(")")[:256],
            })
        return mounts

    def collect_network_mounts(self) -> list[dict[str, object]]:
        """筛出 smbfs / nfs 挂载。"""
        result: list[dict[str, object]] = []
        for entry in self.collect_mounts():
            fstype = str(entry.get("fstype") or "").lower()
            if fstype in {"smbfs", "autofs", "nfs"}:
                result.append({
                    "kind": "smb" if fstype == "smbfs" else "nfs",
                    "source": entry.get("device"),
                    "mount_point": entry.get("mount_point"),
                    "options": entry.get("options"),
                })
        return result

    def collect_raids(self) -> list[dict[str, object]]:
        """读取 AppleRAID 集合的名称与成员磁盘。

        ``diskutil appleRAID list`` 的输出是分块文本，每块形如::

            AppleRAID sets (1 found)
            ==========================
            Name:                 MacRAID
            Unique ID:            A1B2C3D4-....
            Type:                 Mirror
            Status:               Online
            Size:                 499.4 GB (499400000000 Bytes)
            Member Disks:         2
            Disk:                 disk2  ...
            Disk:                 disk3  ...

        只保留 ``detail`` 一行的做法既拿不到名称（销毁操作按名称匹配），
        也拿不到成员（预览无法展示"哪些盘会受影响"）。
        """
        if not self._which("diskutil"):
            return []
        code, stdout, stderr = self._run(("diskutil", "appleRAID", "list"), 20)
        if code != 0:
            # 探测失败必须抛错：返回空列表会被当成"没有阵列"，放行可能破坏
            # 既有 RAID 集的创建操作。唯一例外是明确的"没有 AppleRAID 集"。
            message = (stderr or "").lower()
            if "no appleraid" in message or "could not find" in message:
                return []
            raise StorageError(
                "raid_probe_failed", "读取 AppleRAID 失败", raw_summary=stderr,
            )
        current: dict[str, object] | None = None
        members: list[str] = []
        raids: list[dict[str, object]] = []

        def _flush() -> None:
            if current is None:
                return
            current["members"] = members[:64]
            raids.append(current)

        for raw_line in (stdout or "").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("=") or line.startswith("AppleRAID sets"):
                continue
            label, _, value = line.partition(":")
            key = label.strip().lower()
            text = value.strip()
            if key == "name":
                _flush()
                members = []
                current = {
                    "kind": "appleraid",
                    "name": text[:128],
                    "detail": line[:512],
                    "state": "present",
                }
            elif current is None:
                continue
            elif key == "unique id":
                current["unique_id"] = text[:128]
            elif key == "type":
                current["level"] = text[:32]
            elif key == "status":
                current["state"] = text[:32] or "present"
            elif key == "size":
                current["size_bytes"] = _parse_size(text)
            elif key == "disk":
                # 成员行形如 ``disk2  mirrored  ...``
                token = text.split()[0] if text else ""
                if token:
                    members.append(f"/dev/{token}"[:128])
        _flush()
        return raids

    def collect_health(self, device_paths: tuple[str, ...]) -> tuple[list[dict[str, object]], list[str]]:
        """smartctl 优先，缺失时仅返回 unknown。"""
        samples: list[dict[str, object]] = []
        warnings: list[str] = []
        for path in device_paths:
            if not self._which("smartctl"):
                warnings.append(f"smartctl_unavailable:{path}")
                samples.append(_unknown_sample(path))
                continue
            code, stdout, _ = self._run(("smartctl", "-j", "-a", path), 20)
            if code in {0, 1, 2, 3, 4} and stdout.strip():
                try:
                    payload = json.loads(stdout)
                except json.JSONDecodeError:
                    payload = None
                if isinstance(payload, dict):
                    samples.append(_smart_sample(path, payload))
                    continue
            warnings.append(f"health_unavailable:{path}")
            samples.append(_unknown_sample(path))
        return samples, warnings

    # ---------------------------------------------------------------- 受控写入

    def mount_device(self, device_path: str, target: str, *, read_only: bool) -> dict[str, object]:
        """用 diskutil 挂载卷。

        macOS 的挂载只读与否在 HFS/APFS 卷上由 ``diskutil mount readOnly``
        之外的卷标志决定，本系统不改卷标志，因此只挂载不声明只读。
        """
        if not self._which("diskutil"):
            raise StorageError("backend_not_detected", "节点未安装 diskutil")
        identifier = device_path.removeprefix("/dev/")
        code, _, stderr = self._run(("diskutil", "mount", identifier), 60)
        if code != 0:
            raise StorageError("mount_failed", "挂载失败", raw_summary=stderr)
        return {"mount_point": target, "device_path": device_path, "read_only": False}

    def unmount_device(self, target: str) -> dict[str, object]:
        """卸载挂载点。"""
        if not self._which("diskutil"):
            raise StorageError("backend_not_detected", "节点未安装 diskutil")
        code, _, stderr = self._run(("diskutil", "unmount", target), 60)
        if code != 0:
            raise StorageError("unmount_failed", "卸载失败", raw_summary=stderr)
        return {"mount_point": target}

    def connect_smb(self, *, share: str, target: str, username: str, password: str, domain: str, read_only: bool) -> dict[str, object]:
        """macOS 的 SMB 挂载需要 URL 形式；凭据不写入 argv。

        ``read_only`` 通过 ``-o rdonly`` 真正施加到挂载点：只回报 ``True``
        而不给参数，调用方会以为挂载只读而放心写入。NFS 分支用 ``ro``，
        SMB 对应的选项名是 ``rdonly``（``mount_smbfs`` 的选项集不同）。
        """
        # mount_smbfs 从 URL 读取用户名，密码通过 stdin 不可行；改用临时凭据不可靠，
        # 因此这里只支持匿名或以系统钥匙串中已保存的凭据挂载。
        if password:
            raise StorageError(
                "credential_not_supported",
                "macOS 不支持通过本系统传入 SMB 密码，请先在系统钥匙串中保存凭据",
            )
        url = "smb://" + share.removeprefix("\\\\").replace("\\", "/")
        if read_only:
            code, _, stderr = self._run(
                ("mount", "-t", "smbfs", "-o", "rdonly", url, target), 120,
            )
        else:
            code, _, stderr = self._run(("mount", "-t", "smbfs", url, target), 120)
        if code != 0:
            raise StorageError("mount_failed", "连接 SMB 共享失败", raw_summary=stderr)
        return {"kind": "smb", "source": share, "mount_point": target, "read_only": read_only}

    def connect_nfs(self, *, server: str, export_path: str, target: str, read_only: bool) -> dict[str, object]:
        """挂载 NFS 导出。"""
        source = f"{server}:{export_path}"
        options = "ro" if read_only else "rw"
        code, _, stderr = self._run(("mount", "-t", "nfs", "-o", options, source, target), 120)
        if code != 0:
            raise StorageError("mount_failed", "连接 NFS 导出失败", raw_summary=stderr)
        return {"kind": "nfs", "source": source, "mount_point": target, "read_only": read_only}

    def create_partition(self, *, device_path: str, size_bytes: int, label: str, table_type: str) -> dict[str, object]:
        """用 diskutil 在卷上创建分区。"""
        if not self._which("diskutil"):
            raise StorageError("backend_not_detected", "节点未安装 diskutil")
        identifier = device_path.removeprefix("/dev/")
        raise StorageError(
            "unsupported_on_platform",
            f"macOS 分区需要图形化磁盘工具确认容器与卷关系，请使用「格式化卷」或手动分区（目标 {identifier}）",
        )

    def delete_partition(self, *, device_path: str, partition_number: int) -> dict[str, object]:
        """macOS 分区删除需容器级操作，本系统不提供。"""
        raise StorageError("unsupported_on_platform", "macOS 不支持按分区号删除分区")

    def format_device(self, *, device_path: str, filesystem: str, label: str) -> dict[str, object]:
        """用 diskutil eraseVolume 格式化卷。"""
        if not self._which("diskutil"):
            raise StorageError("backend_not_detected", "节点未安装 diskutil")
        fs_map = {"ext4": "ExFAT", "xfs": "ExFAT", "btrfs": "ExFAT", "f2fs": "ExFAT"}
        target_fs = fs_map.get(filesystem)
        if target_fs is None:
            raise StorageError("invalid_parameter", f"macOS 不支持的文件系统: {filesystem}")
        identifier = device_path.removeprefix("/dev/")
        code, _, stderr = self._run(("diskutil", "eraseVolume", target_fs, label[:32] or "data", identifier), 300)
        if code != 0:
            raise StorageError("format_failed", "格式化失败", raw_summary=stderr)
        return {"device_path": device_path, "filesystem": target_fs, "label": label}

    def create_raid(self, *, device_paths: tuple[str, ...], level: str, name: str) -> dict[str, object]:
        """创建 AppleRAID 集。"""
        if not self._which("diskutil"):
            raise StorageError("backend_not_detected", "节点未安装 diskutil")
        if level not in {"0", "1"}:
            raise StorageError("invalid_parameter", f"AppleRAID 不支持级别: {level}")
        members = [path.removeprefix("/dev/") for path in device_paths]
        # ``diskutil appleRAID create`` 的语法是
        # ``create <type> <name> <format> <disks...>``——缺 ``format`` 会直接
        # 失败。固定用 APFS 之外的 jhfs+（HFS+）：AppleRAID 不支持容器化 APFS，
        # 且这是 diskutil 对 RAID 集默认可用的文件系统。
        code, _, stderr = self._run(
            (
                "diskutil", "appleRAID", "create",
                "stripe" if level == "0" else "mirror",
                name,
                "jhfs+",
                *members,
            ),
            300,
        )
        if code != 0:
            raise StorageError("raid_failed", "创建 RAID 失败", raw_summary=stderr)
        return {"name": name, "level": level, "devices": list(device_paths)}

    def destroy_raid(self, *, name: str) -> dict[str, object]:
        """删除 AppleRAID 集。"""
        if not self._which("diskutil"):
            raise StorageError("backend_not_detected", "节点未安装 diskutil")
        code, _, stderr = self._run(("diskutil", "appleRAID", "delete", name), 120)
        if code != 0:
            raise StorageError("raid_failed", "删除 RAID 失败", raw_summary=stderr)
        return {"name": name}

    def create_zpool(self, *, device_paths: tuple[str, ...], name: str, raid_level: str) -> dict[str, object]:
        """macOS 无原生 ZFS。"""
        raise StorageError("unsupported_on_platform", "macOS 不支持 ZFS")

    def destroy_zpool(self, *, name: str) -> dict[str, object]:
        """macOS 无原生 ZFS。"""
        raise StorageError("unsupported_on_platform", "macOS 不支持 ZFS")


def _plist_devices(raw: str) -> list[dict[str, object]]:
    """把 diskutil list -plist 展开成设备列表。"""
    document = plistlib.loads(raw.encode("utf-8"))
    result: list[dict[str, object]] = []
    for item in document.get("AllDisksAndPartitions") or []:
        if not isinstance(item, dict):
            continue
        record = {
            "identifier": str(item.get("DeviceIdentifier") or ""),
            "size": item.get("Size"),
            "content": str(item.get("Content") or ""),
            "partitions": [],
        }
        partitions: list[dict[str, object]] = []
        for part in item.get("Partitions") or []:
            if not isinstance(part, dict):
                continue
            partitions.append({
                "identifier": str(part.get("DeviceIdentifier") or ""),
                "name": str(part.get("VolumeName") or ""),
                "size": part.get("Size"),
                "content": str(part.get("Content") or ""),
            })
        record["partitions"] = partitions
        result.append(record)
    return result


def _parse_size(text: str) -> int | None:
    """从 ``499.4 GB (499400000000 Bytes)`` 里取出精确字节数。"""
    match = re.search(r"\(([0-9]+)\s*Bytes?\)", text, re.IGNORECASE)
    if match:
        return _int_or_none(match.group(1))
    return None


def _int_or_none(value: object) -> int | None:
    """规约整数。"""
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _unknown_sample(device_path: str) -> dict[str, object]:
    """读不到健康数据时的显式 unknown 样本。"""
    return {
        "device_path": device_path,
        "status": "unknown",
        "temperature_c": None,
        "power_on_hours": None,
        "wear_level_percent": None,
        "reallocated_sectors": None,
        "raw": {},
    }


def _smart_sample(device_path: str, payload: dict[str, object]) -> dict[str, object]:
    """把 smartctl JSON 规约为闭集字段。"""
    status_block = payload.get("smart_status")
    passed = status_block.get("passed") if isinstance(status_block, dict) else None
    temperature = payload.get("temperature")
    temperature_c = temperature.get("current") if isinstance(temperature, dict) else None
    power_on = payload.get("power_on_time")
    power_on_hours = power_on.get("hours") if isinstance(power_on, dict) else None
    status = "unknown"
    if passed is True:
        status = "passed"
    elif passed is False:
        status = "failed"
    return {
        "device_path": device_path,
        "status": status,
        "temperature_c": _int_or_none(temperature_c),
        "power_on_hours": _int_or_none(power_on_hours),
        "wear_level_percent": None,
        "reallocated_sectors": None,
        "raw": {
            "model": str(payload.get("model_name") or "")[:128],
            "serial": str(payload.get("serial_number") or "")[:128],
        },
    }
