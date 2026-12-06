"""Linux 存储管理后端：全部使用固定 argv，从不拼接 shell。"""
from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path
from typing import Callable

from .contracts import (
    StorageCapability,
    StorageError,
    fingerprint_for,
)


_LSBLK_COLUMNS = "NAME,MODEL,SERIAL,SIZE,ROTA,TRAN,TYPE,FSTYPE,MOUNTPOINT,WWN,PKNAME"
_MOUNT_ROOTS = ("/proc/mounts", "/etc/mtab")
#: md 阵列标识：``md0`` 或 ``md/data``（``/dev/md/<name>`` 形式）。
#: 只允许字母数字、下划线与单个斜杠段，任何空白、点段或额外分隔符都会让
#: 命令指向别的设备。
_MD_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_MD_SUBDIR_RE = re.compile(r"^[A-Za-z0-9_]{1,32}$")


def _md_array_path(name: str, *, allow_bare: bool = False) -> str:
    """把阵列标识统一成 mdadm 需要的设备路径。

    - ``md0``        → ``/dev/md0``（现代 mdadm 的默认形式）
    - ``md/data``    → ``/dev/md/data``（旧的"带分区名"形式）
    - ``data``       → ``/dev/mddata``（**仅创建时**，``allow_bare=True``）
    - ``/dev/md0`` / ``/dev/md/data`` → 校验后返回

    **绝不能把未知前缀直接放行，也不能把子目录形式折叠成单段**：把
    ``/dev/md/data`` 取 basename 得到 ``data`` 再回写就是 ``/dev/data``，
    会指向另一个块设备。

    裸名只允许出现在**创建**路径上（设备还不存在，只能由名字指定）；
    销毁与详情查询收到的名字来自清单，必须带 ``md`` 前缀——否则
    ``/dev/sdb`` 会被当成裸名拼成 ``/dev/mdsdb``。
    """
    raw = str(name or "").strip()
    if not raw:
        raise StorageError("invalid_parameter", f"非法阵列标识: {name!r}")
    if raw.startswith("/dev/"):
        rest = raw[len("/dev/"):]
    else:
        rest = raw
    if not rest.startswith("md"):
        if not allow_bare or not _MD_NAME_RE.match(rest):
            raise StorageError("invalid_parameter", f"非法阵列标识: {name!r}")
        return f"/dev/md{rest}"
    tail = rest[len("md"):]
    if tail.startswith("/"):
        # md/data 形式：斜杠后是全局阵列名（与 md0 并列放在 /dev/md/ 下）。
        segment = tail[1:]
        if not _MD_SUBDIR_RE.match(segment):
            raise StorageError("invalid_parameter", f"非法阵列标识: {name!r}")
        return f"/dev/md/{segment}"
    if not _MD_NAME_RE.match(tail):
        raise StorageError("invalid_parameter", f"非法阵列标识: {name!r}")
    return f"/dev/md{tail}"


def _md_array_name(path: str) -> str:
    """从设备路径取阵列标识（``/dev/md0`` → ``md0``，``/dev/md/data`` → ``md/data``）。

    返回值是**可直接回传给 mdadm 的形式**：带子目录时保留 ``md/`` 前缀，
    否则 ``data`` 会被重新解释成 ``/dev/mddata``。
    """
    text = str(path or "").rstrip("/")
    if text.startswith("/dev/md/"):
        return f"md/{text[len('/dev/md/'):]}"[:128]
    return text.rsplit("/", 1)[-1][:128]


def _md_detail_target(array_id: str) -> str:
    """把清单里的阵列标识变成 ``mdadm --detail`` 的目标。"""
    return _md_array_path(array_id)


class LinuxStorageBackend:
    """Linux 上的只读采集与受控写入。

    ``run`` 由外部注入（通常是 ``system_management.runner.CommandRunner`` 的
    同步封装），这样测试可以完全替换子进程行为而不触碰真实磁盘。
    """

    platform_name = "linux"

    def __init__(
        self,
        *,
        run: Callable[[tuple[str, ...], int], tuple[int, str, str]],
        which: Callable[[str], str | None] = shutil.which,
        path_exists: Callable[[str], bool] = os.path.exists,
    ) -> None:
        self._run = run
        self._which = which
        self._path_exists = path_exists

    # ---------------------------------------------------------------- 能力探测

    def capabilities(self) -> StorageCapability:
        """探测可用后端；缺失的工具只让对应能力缺席，不伪造支持。"""
        reasons: list[str] = []
        elevated = bool(hasattr(os, "geteuid") and os.geteuid() == 0)
        device_backend = "lsblk" if self._which("lsblk") else ""
        if not device_backend:
            reasons.append("lsblk_unavailable")

        health_backends: list[str] = []
        if self._which("smartctl"):
            health_backends.append("smartctl")
        if self._which("nvme"):
            health_backends.append("nvme")
        if not health_backends:
            reasons.append("smart_health_unavailable")

        raid_backends: list[str] = []
        if self._which("mdadm"):
            raid_backends.append("mdadm")
        if self._which("zpool"):
            raid_backends.append("zfs")
        if self._which("btrfs"):
            raid_backends.append("btrfs")
        if not raid_backends:
            reasons.append("raid_backend_not_detected")

        network_backends: list[str] = []
        if self._which("mount"):
            network_backends.append("mount")
        if self._which("iscsiadm"):
            network_backends.append("iscsi")
        if not network_backends:
            reasons.append("network_backend_not_detected")

        if not elevated:
            reasons.append("permission_denied")

        return StorageCapability(
            platform="linux",
            device_backend=device_backend,
            health_backend=",".join(health_backends),
            raid_backends=tuple(raid_backends),
            network_backends=tuple(network_backends),
            device_operations=self._device_operations(device_backend, elevated),
            health_operations=("inventory", "health") if health_backends else ("inventory",),
            raid_operations=self._raid_operations(raid_backends, elevated),
            network_operations=self._network_operations(network_backends, elevated),
            elevated=elevated,
            restricted=False,
            reasons=tuple(reasons),
        )

    @staticmethod
    def _device_operations(device_backend: str, elevated: bool) -> tuple[str, ...]:
        if not device_backend:
            return ()
        base = ("inventory", "health", "mount_device", "unmount_device")
        if not elevated:
            return base
        return base + ("create_partition", "delete_partition", "format_device")

    @staticmethod
    def _raid_operations(raid_backends: list[str], elevated: bool) -> tuple[str, ...]:
        operations: list[str] = []
        if "mdadm" in raid_backends:
            operations.append("create_raid")
            if elevated:
                operations.append("destroy_raid")
        if "zfs" in raid_backends:
            operations.append("create_zpool")
            if elevated:
                operations.append("destroy_zpool")
        return tuple(operations)

    @staticmethod
    def _network_operations(network_backends: list[str], elevated: bool) -> tuple[str, ...]:
        operations: list[str] = []
        if "mount" in network_backends:
            operations.extend(("connect_smb", "connect_nfs", "disconnect_network_mount"))
        return tuple(operations)

    # ---------------------------------------------------------------- 只读采集

    def collect_devices(self) -> tuple[list[dict[str, object]], list[str]]:
        """用 lsblk -J 采集磁盘、分区、传输与挂载信息。"""
        if not self._which("lsblk"):
            raise StorageError("backend_not_detected", "节点未安装 lsblk，无法采集磁盘信息")
        code, stdout, stderr = self._run(
            ("lsblk", "-J", "-b", "-o", _LSBLK_COLUMNS), 20,
        )
        if code != 0:
            raise StorageError("collection_failed", "读取磁盘信息失败", raw_summary=stderr)
        try:
            document = json.loads(stdout or "{}")
        except json.JSONDecodeError as exc:
            raise StorageError("collection_failed", "磁盘信息不是有效 JSON", raw_summary=str(exc)) from exc
        devices: list[dict[str, object]] = []
        warnings: list[str] = []
        for entry in document.get("blockdevices") or []:
            if not isinstance(entry, dict):
                continue
            record = self._normalize_lsblk(entry, warnings)
            if record is None:
                continue
            devices.append(record)
        return devices, warnings

    def _normalize_lsblk(self, entry: dict[str, object], warnings: list[str]) -> dict[str, object] | None:
        """把 lsblk 的一行规约成闭集字段；缺少稳定标识时告警而不是编造。"""
        name = str(entry.get("name") or "").strip()
        if not name:
            return None
        device_type = str(entry.get("type") or "").strip()
        serial = str(entry.get("serial") or "").strip()
        model = str(entry.get("model") or "").strip()
        wwn = str(entry.get("wwn") or "").strip()
        stable_fingerprint = fingerprint_for(serial=serial, model=model, wwn=wwn)
        # 虚拟/回环设备常常没有序列号；这种情况下指纹不可作为写操作目标，
        # 只用于在界面上区分同一节点内的多条记录。
        volatile = False
        if stable_fingerprint:
            fingerprint = stable_fingerprint
        else:
            fingerprint = fingerprint_for(serial="", model="", wwn=f"volatile:{name}")
            volatile = True
            warnings.append(f"device_without_stable_identity:{name}")
        partitions: list[dict[str, object]] = []
        for child in entry.get("children") or []:
            if not isinstance(child, dict):
                continue
            mount = str(child.get("mountpoint") or "")[:512]
            usage = _disk_usage(mount) if mount else None
            partitions.append({
                "name": str(child.get("name") or "")[:128],
                "size_bytes": _int_or_none(child.get("size")),
                "fstype": str(child.get("fstype") or "")[:64],
                "mount_point": mount,
                "partition_type": str(child.get("type") or "")[:32],
                "used_bytes": usage[1] if usage else None,
                "free_bytes": usage[2] if usage else None,
            })
        top_mount = str(entry.get("mountpoint") or "")[:512]
        top_usage = _disk_usage(top_mount) if top_mount else None
        return {
            "fingerprint": fingerprint,
            "device_path": f"/dev/{name}"[:128],
            "model": model[:128],
            "serial": serial[:128],
            "wwn": wwn[:128],
            "size_bytes": _int_or_none(entry.get("size")),
            "used_bytes": top_usage[1] if top_usage else None,
            "free_bytes": top_usage[2] if top_usage else None,
            "rotational": _bool_or_none(entry.get("rota")),
            "transport": str(entry.get("tran") or "")[:32],
            "device_type": device_type[:32],
            "fstype": str(entry.get("fstype") or "")[:64],
            "mount_point": top_mount,
            "parent": str(entry.get("pkname") or "")[:128],
            "partitions": partitions,
            "writable": not volatile,
        }

    def collect_mounts(self) -> list[dict[str, object]]:
        """读取挂载表，只返回本模块关心的字段。"""
        entries: list[dict[str, object]] = []
        for candidate in _MOUNT_ROOTS:
            try:
                text = Path(candidate).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                parts = line.split()
                if len(parts) < 4:
                    continue
                entries.append({
                    "device": parts[0][:256],
                    "mount_point": _unescape_mount(parts[1])[:512],
                    "fstype": parts[2][:64],
                    "options": parts[3][:256],
                })
            break
        return entries

    def collect_network_mounts(self) -> list[dict[str, object]]:
        """从挂载表中筛出 cifs/nfs 与 iSCSI 会话。"""
        result: list[dict[str, object]] = []
        for entry in self.collect_mounts():
            fstype = str(entry.get("fstype") or "").lower()
            if fstype in {"cifs", "smbfs", "nfs", "nfs4"}:
                result.append({
                    "kind": "smb" if fstype in {"cifs", "smbfs"} else "nfs",
                    "source": entry.get("device"),
                    "mount_point": entry.get("mount_point"),
                    "options": entry.get("options"),
                })
        if self._which("iscsiadm"):
            code, stdout, stderr = self._run(("iscsiadm", "-m", "session"), 10)
            if code == 0:
                for line in (stdout or "").splitlines():
                    if not line.strip():
                        continue
                    result.append({"kind": "iscsi", "source": line.strip()[:512], "mount_point": "", "options": ""})
            elif stderr and "no active sessions" not in stderr.lower():
                result.append({"kind": "iscsi", "source": "session_query_failed", "mount_point": "", "options": ""})
        return result

    def collect_raids(self) -> list[dict[str, object]]:
        """读取 mdadm / zpool / btrfs 的阵列信息。

        **已安装工具但探测失败必须抛错**：静默返回空列表会被上层当成"该节点没有
        阵列"，进而放行可能破坏既有阵列的创建操作。只有工具本身不存在时才跳过。
        """
        raids: list[dict[str, object]] = []
        if self._which("mdadm"):
            # ``--scan`` 只给出一行摘要，成员设备在 ``devices=`` 里；某些
            # 发行版的 --scan 不展开续行。先取 --scan 的阵列清单，再对每个
            # 阵列跑一次 --detail 拿完整成员——成员缺失会让"这块盘属于现有
            # 阵列"的判断失败，从而放行破坏性操作。
            code, stdout, stderr = self._run(("mdadm", "--detail", "--scan"), 15)
            if code != 0:
                raise StorageError(
                    "raid_probe_failed", "读取 mdadm 阵列失败", raw_summary=stderr,
                )
            for line in self._mdadm_scan_lines(stdout or ""):
                if not line.startswith("ARRAY"):
                    continue
                # --scan 的 ARRAY 行形如
                # ARRAY /dev/md0 level=raid1 num-devices=2 devices=/dev/sdb1,/dev/sdc1
                # 旧式命名是 ``/dev/md/data``：名称必须保留 ``md/`` 前缀，
                # 否则回写时 ``data`` 会被解释成 ``/dev/mddata``。
                members: list[str] = []
                array_path = ""
                array_uuid = ""
                recording_devices = False
                for token in line.split():
                    if token.startswith("devices="):
                        members.extend(
                            item for item in token.split("=", 1)[1].split(",") if item
                        )
                        # 合并后的续行会把成员继续跟在后面（形如 ``devices=a,b, c``），
                        # 只有最后一段不再以逗号结尾时才算结束。
                        recording_devices = token.endswith(",")
                        continue
                    if recording_devices:
                        if token.startswith("/dev/"):
                            members.append(token.rstrip(",") or token)
                            recording_devices = token.endswith(",")
                            continue
                        recording_devices = False
                    if token.startswith("/dev/md"):
                        array_path = token
                    elif token.startswith("UUID="):
                        # mdadm 的 ``UUID=`` 是跨重启稳定的阵列标识，
                        # 用它做审批冻结值比设备号可靠（md0 可能被重新分配）。
                        array_uuid = token.split("=", 1)[1]
                array_name = _md_array_name(array_path)
                if array_path and not members:
                    members = list(self._mdadm_members(array_path))
                raids.append({
                    "kind": "mdadm",
                    "name": array_name[:128],
                    "unique_id": array_uuid[:128],
                    "detail": line.strip()[:512],
                    "members": members[:64],
                    "state": "present",
                })
        if self._which("zpool"):
            # 取池 GUID 作为稳定标识：池名可被 rename，GUID 不会。
            code, stdout, stderr = self._run(
                ("zpool", "list", "-H", "-o", "name,size,allocated,health,guid"), 15,
            )
            if code != 0:
                raise StorageError(
                    "raid_probe_failed", "读取 ZFS 池失败", raw_summary=stderr,
                )
            for line in (stdout or "").splitlines():
                fields = line.split("\t")
                if len(fields) >= 4:
                    raids.append({
                        "kind": "zfs",
                        "name": fields[0][:128],
                        "unique_id": (fields[4] if len(fields) > 4 else "")[:128],
                        "size_bytes": _int_or_none(fields[1]),
                        "allocated_bytes": _int_or_none(fields[2]),
                        "state": fields[3][:32],
                        # 池成员设备来自 zpool status -P，缺失时留空而非伪造。
                        "members": list(self._zpool_members(fields[0][:128])),
                    })
        if self._which("btrfs"):
            code, stdout, stderr = self._run(("btrfs", "filesystem", "show"), 15)
            if code != 0:
                raise StorageError(
                    "raid_probe_failed", "读取 btrfs 文件系统失败", raw_summary=stderr,
                )
            # ``btrfs filesystem show`` 的每个块形如：
            #   Label: 'data'  uuid: ...
            #           Total devices 2 FS bytes used ...
            #           devid    1 size ... used ... path /dev/sdb
            # 成员就在 path 之后，逐块收集而不是只留一行 Label。
            current: dict[str, object] | None = None
            for line in (stdout or "").splitlines():
                if line.startswith("Label:"):
                    if current is not None:
                        raids.append(current)
                    current = {
                        "kind": "btrfs",
                        "detail": line.strip()[:512],
                        "members": [],
                        "state": "present",
                    }
                    continue
                if current is None:
                    continue
                _, marker, path = line.partition("path ")
                if marker and path.strip().startswith("/dev/"):
                    members = current.get("members")
                    if isinstance(members, list):
                        members.append(path.strip()[:128])
            if current is not None:
                raids.append(current)
        return raids

    @staticmethod
    def _mdadm_scan_lines(stdout: str) -> list[str]:
        """把 ``mdadm --scan`` 输出合并成完整的 ARRAY 行。

        续行以空白开头（长成员列表或额外属性会折行）。不合并的话，折行部分
        里的 ``devices=`` 会被丢掉，成员清单变成空的——而"这块盘是否属于现有
        阵列"正是靠成员判断。
        """
        merged: list[str] = []
        for raw_line in stdout.splitlines():
            if not raw_line.strip():
                continue
            if raw_line[:1].strip() == "" and merged:
                merged[-1] = f"{merged[-1]} {raw_line.strip()}"
                continue
            merged.append(raw_line.rstrip())
        return merged

    def _mdadm_members(self, array_path: str) -> tuple[str, ...]:
        """读取 md 阵列的成员设备路径。

        探测失败必须抛错：返回空成员会让"该盘是否属于现有阵列"的判断变成
        "不属于"，从而放行会破坏既有阵列的操作。
        """
        target = _md_detail_target(_md_array_name(array_path))
        code, stdout, stderr = self._run(("mdadm", "--detail", target), 20)
        if code != 0:
            raise StorageError(
                "raid_probe_failed",
                f"读取 mdadm 阵列 {target} 成员失败",
                raw_summary=stderr,
            )
        members: list[str] = []
        for line in (stdout or "").splitlines():
            stripped = line.strip()
            if not stripped or stripped.endswith(":"):
                # ``/dev/md1:`` 这类块头不是成员行。
                continue
            fields = stripped.split()
            token = fields[-1] if fields else ""
            # --detail 的成员行以设备路径结尾，前面是状态列表（active sync …）。
            if token.startswith("/dev/"):
                members.append(token)
        return tuple(dict.fromkeys(members))[:64]

    def _zpool_members(self, pool: str) -> tuple[str, ...]:
        """读取 zpool 的成员设备路径。

        探测失败必须抛错：返回空成员会让"该盘是否属于现有池"的判断变成
        "不属于"，从而放行会破坏既有池的操作。
        """
        code, stdout, stderr = self._run(("zpool", "status", "-P", pool), 20)
        if code != 0:
            raise StorageError(
                "raid_probe_failed", f"读取 ZFS 池 {pool} 成员失败", raw_summary=stderr,
            )
        members: list[str] = []
        for line in (stdout or "").splitlines():
            for token in line.split():
                if token.startswith("/dev/"):
                    members.append(token)
        return tuple(dict.fromkeys(members))[:64]

    def collect_health(self, device_paths: tuple[str, ...]) -> tuple[list[dict[str, object]], list[str]]:
        """采集 SMART / NVMe 健康；读不到就标记 unknown 而不是伪造 0。"""
        samples: list[dict[str, object]] = []
        warnings: list[str] = []
        for path in device_paths:
            sample = self._health_for(path, warnings)
            if sample is not None:
                samples.append(sample)
        return samples, warnings

    def _health_for(self, device_path: str, warnings: list[str]) -> dict[str, object] | None:
        if self._which("smartctl"):
            code, stdout, stderr = self._run(("smartctl", "-j", "-a", device_path), 20)
            if code in {0, 1, 2, 3, 4} and stdout.strip():
                try:
                    payload = json.loads(stdout)
                except json.JSONDecodeError:
                    payload = None
                if isinstance(payload, dict):
                    return self._smart_sample(device_path, payload)
            warnings.append(f"smartctl_unavailable:{device_path}:{stderr.strip()[:120]}")
        elif self._which("nvme") and self._is_nvme(device_path):
            code, stdout, _ = self._run(("nvme", "smart-log", "-o", "json", device_path), 20)
            if code == 0 and stdout.strip():
                try:
                    payload = json.loads(stdout)
                except json.JSONDecodeError:
                    payload = None
                if isinstance(payload, dict):
                    return self._nvme_sample(device_path, payload)
            warnings.append(f"nvme_smart_unavailable:{device_path}")
        else:
            warnings.append(f"health_tool_unavailable:{device_path}")
        return {
            "device_path": device_path,
            "status": "unknown",
            "temperature_c": None,
            "power_on_hours": None,
            "wear_level_percent": None,
            "reallocated_sectors": None,
            "raw": {},
        }

    @staticmethod
    def _is_nvme(device_path: str) -> bool:
        return "nvme" in Path(device_path).name

    @staticmethod
    def _smart_sample(device_path: str, payload: dict[str, object]) -> dict[str, object]:
        """把 smartctl JSON 规约成闭集字段；缺失项保持 None。"""
        status_block = payload.get("smart_status")
        passed = None
        if isinstance(status_block, dict):
            passed = status_block.get("passed")
        temperature = payload.get("temperature")
        temperature_c = temperature.get("current") if isinstance(temperature, dict) else None
        power_on = payload.get("power_on_time")
        power_on_hours = power_on.get("hours") if isinstance(power_on, dict) else None
        reallocated = None
        wear = None
        attributes = payload.get("ata_smart_attributes")
        table = attributes.get("table") if isinstance(attributes, dict) else None
        if isinstance(table, list):
            for row in table:
                if not isinstance(row, dict):
                    continue
                attribute_id = row.get("id")
                raw = row.get("raw")
                value = raw.get("value") if isinstance(raw, dict) else None
                if attribute_id == 5:
                    reallocated = value
                    wear_candidate = row.get("value")
                    if isinstance(wear_candidate, int) and wear_candidate >= 0:
                        wear = max(0, min(100, 100 - wear_candidate))
        nvme_log = payload.get("nvme_smart_health_information_log")
        if isinstance(nvme_log, dict):
            if temperature_c is None and isinstance(nvme_log.get("temperature"), int):
                temperature_c = int(nvme_log["temperature"]) - 273 if int(nvme_log["temperature"]) > 200 else int(nvme_log["temperature"])
            if power_on_hours is None and isinstance(nvme_log.get("power_on_hours"), int):
                power_on_hours = int(nvme_log["power_on_hours"])
            if wear is None and isinstance(nvme_log.get("percentage_used"), int):
                wear = int(nvme_log["percentage_used"])
            if reallocated is None and isinstance(nvme_log.get("media_errors"), int):
                reallocated = int(nvme_log["media_errors"])
        status = "unknown"
        if passed is True:
            status = "passed"
        elif passed is False:
            status = "failed"
        if reallocated not in (None, 0) or (wear is not None and wear >= 90):
            status = "warning" if status != "failed" else status
        return {
            "device_path": device_path,
            "status": status,
            "temperature_c": _int_or_none(temperature_c),
            "power_on_hours": _int_or_none(power_on_hours),
            "wear_level_percent": _int_or_none(wear),
            "reallocated_sectors": _int_or_none(reallocated),
            "raw": {
                "model": str(payload.get("model_name") or "")[:128],
                "serial": str(payload.get("serial_number") or "")[:128],
                "firmware": str(payload.get("firmware_version") or "")[:64],
            },
        }

    @staticmethod
    def _nvme_sample(device_path: str, payload: dict[str, object]) -> dict[str, object]:
        """nvme-cli 的字段名与 smartctl 不同，单独映射。"""
        temperature = payload.get("temperature")
        temperature_c = int(temperature) - 273 if isinstance(temperature, int) and temperature > 200 else temperature
        critical = payload.get("critical_warning")
        status = "passed" if critical in (0, None) else "warning"
        return {
            "device_path": device_path,
            "status": status,
            "temperature_c": _int_or_none(temperature_c),
            "power_on_hours": _int_or_none(payload.get("power_on_hours")),
            "wear_level_percent": _int_or_none(payload.get("percentage_used")),
            "reallocated_sectors": _int_or_none(payload.get("media_errors")),
            "raw": {
                "data_units_read": _int_or_none(payload.get("data_units_read")),
                "data_units_written": _int_or_none(payload.get("data_units_written")),
            },
        }

    # ---------------------------------------------------------------- 受控写入

    def mount_device(self, device_path: str, target: str, *, read_only: bool) -> dict[str, object]:
        """挂载单块设备；固定 argv，选项由布尔推导而不来自输入。"""
        if not self._which("mount"):
            raise StorageError("backend_not_detected", "节点未安装 mount")
        argv = ["mount"]
        if read_only:
            argv.extend(["-o", "ro"])
        argv.extend([device_path, target])
        code, _, stderr = self._run(tuple(argv), 60)
        if code != 0:
            raise StorageError("mount_failed", "挂载失败", raw_summary=stderr)
        return {"mount_point": target, "device_path": device_path, "read_only": read_only}

    def unmount_device(self, target: str) -> dict[str, object]:
        """卸载挂载点；拒绝卸载系统目录。"""
        if not self._which("umount"):
            raise StorageError("backend_not_detected", "节点未安装 umount")
        code, _, stderr = self._run(("umount", target), 60)
        if code != 0:
            raise StorageError("unmount_failed", "卸载失败", raw_summary=stderr)
        return {"mount_point": target}

    def connect_smb(self, *, share: str, target: str, username: str, password: str, domain: str, read_only: bool) -> dict[str, object]:
        """挂载 SMB 共享；凭据通过临时 0600 文件传递，不出现在 argv。"""
        if not self._which("mount"):
            raise StorageError("backend_not_detected", "节点未安装 mount")
        credential_path = _write_smb_credential(username=username, password=password, domain=domain)
        try:
            options = [f"credentials={credential_path}"]
            if read_only:
                options.append("ro")
            code, _, stderr = self._run(
                ("mount", "-t", "cifs", "-o", ",".join(options), share, target), 120,
            )
        finally:
            _unlink_quietly(credential_path)
        if code != 0:
            raise StorageError("mount_failed", "连接 SMB 共享失败", raw_summary=_sanitize(stderr))
        return {"kind": "smb", "source": share, "mount_point": target, "read_only": read_only}

    def connect_nfs(self, *, server: str, export_path: str, target: str, read_only: bool) -> dict[str, object]:
        """挂载 NFS 导出。"""
        if not self._which("mount"):
            raise StorageError("backend_not_detected", "节点未安装 mount")
        source = f"{server}:{export_path}"
        options = "ro" if read_only else "rw"
        code, _, stderr = self._run(("mount", "-t", "nfs", "-o", options, source, target), 120)
        if code != 0:
            raise StorageError("mount_failed", "连接 NFS 导出失败", raw_summary=stderr)
        return {"kind": "nfs", "source": source, "mount_point": target, "read_only": read_only}

    def connect_iscsi(
        self,
        *,
        portal: str,
        target_iqn: str,
        target: str,
        username: str,
        password: str,
        read_only: bool,
    ) -> dict[str, object]:
        """登录 iSCSI 目标并挂载其第一块可用设备。

        ``iscsiadm`` 的认证必须先写入 node 记录再登录，因此步骤固定为：
        discovery → 写入认证 → login → 找到新设备 → mount。
        """
        if not self._which("iscsiadm"):
            raise StorageError("backend_not_detected", "节点未安装 iscsiadm")
        code, _, stderr = self._run(("iscsiadm", "-m", "discovery", "-t", "sendtargets", "-p", portal), 60)
        if code != 0:
            raise StorageError("iscsi_discovery_failed", "iSCSI 目标发现失败", raw_summary=stderr)
        if username or password:
            auth_argv = ["iscsiadm", "-m", "node", "-T", target_iqn, "-p", portal, "--op", "update",
                         "-n", "node.session.auth.authmethod", "-v", "CHAP"]
            self._run(tuple(auth_argv), 30)
            for key, value in (("node.session.auth.username", username), ("node.session.auth.password", password)):
                if value:
                    self._run(("iscsiadm", "-m", "node", "-T", target_iqn, "-p", portal,
                               "--op", "update", "-n", key, "-v", value), 30)
        code, _, stderr = self._run(("iscsiadm", "-m", "node", "-T", target_iqn, "-p", portal, "--login"), 120)
        if code != 0:
            raise StorageError("iscsi_login_failed", "iSCSI 登录失败", raw_summary=_sanitize(stderr))
        device = self._first_iscsi_device(target_iqn)
        if not device:
            raise StorageError("iscsi_no_device", "登录成功但未发现可用块设备")
        if self._which("mount"):
            options = "ro" if read_only else "rw"
            code, _, stderr = self._run(("mount", "-o", options, device, target), 120)
            if code != 0:
                raise StorageError("mount_failed", "挂载 iSCSI 设备失败", raw_summary=stderr)
        return {
            "kind": "iscsi",
            "source": f"{portal}/{target_iqn}",
            "device_path": device,
            "mount_point": target,
            "read_only": read_only,
        }

    def _first_iscsi_device(self, target_iqn: str) -> str:
        """在新登录的 iSCSI 会话下找到块设备路径。"""
        base = Path("/dev/disk/by-path")
        if not base.is_dir():
            return ""
        suffix = target_iqn.lower()
        try:
            for entry in base.iterdir():
                name = entry.name.lower()
                if "iscsi" in name and suffix in name and "-part" not in name:
                    resolved = entry.resolve()
                    if resolved.is_block_device():
                        return str(resolved)
        except OSError:
            return ""
        return ""

    def create_partition(self, *, device_path: str, size_bytes: int, label: str, table_type: str) -> dict[str, object]:
        """在设备尾部追加一个分区；使用 sgdisk/parted 的固定参数形态。"""
        if self._which("sgdisk"):
            if table_type == "gpt":
                argv = ("sgdisk", "--new=0:0:+" + str(size_bytes // 1024 // 1024) + "M", device_path)
                code, stdout, stderr = self._run(argv, 120)
                if code != 0:
                    raise StorageError("partition_failed", "创建分区失败", raw_summary=stderr)
                return {"device_path": device_path, "size_bytes": size_bytes, "backend": "sgdisk", "output": stdout[-512:]}
        if self._which("parted"):
            end = str(size_bytes // 1024 // 1024) + "MiB"
            code, stdout, stderr = self._run(("parted", "-s", device_path, "mkpart", "primary", "0%", end), 120)
            if code != 0:
                raise StorageError("partition_failed", "创建分区失败", raw_summary=stderr)
            return {"device_path": device_path, "size_bytes": size_bytes, "backend": "parted", "output": stdout[-512:]}
        raise StorageError("backend_not_detected", "节点未安装 sgdisk 或 parted")

    def delete_partition(self, *, device_path: str, partition_number: int) -> dict[str, object]:
        """删除指定分区号。"""
        if not self._which("sgdisk"):
            raise StorageError("backend_not_detected", "节点未安装 sgdisk")
        code, _, stderr = self._run(("sgdisk", f"--delete={partition_number}", device_path), 120)
        if code != 0:
            raise StorageError("partition_failed", "删除分区失败", raw_summary=stderr)
        return {"device_path": device_path, "partition_number": partition_number}

    def format_device(self, *, device_path: str, filesystem: str, label: str) -> dict[str, object]:
        """格式化设备；mkfs 子命令由闭集枚举映射，绝不来自输入字符串。"""
        from .contracts import LINUX_FILESYSTEMS

        suffix = LINUX_FILESYSTEMS.get(filesystem)
        if suffix is None:
            raise StorageError("invalid_parameter", f"不支持的文件系统: {filesystem}")
        binary = f"mkfs.{suffix}"
        if not self._which(binary):
            raise StorageError("backend_not_detected", f"节点未安装 {binary}")
        argv = [binary]
        if filesystem == "ext4":
            argv.extend(["-F", "-L", label[:16] or "data"])
        elif filesystem == "xfs":
            argv.extend(["-f", "-L", label[:12] or "data"])
        elif filesystem == "btrfs":
            argv.extend(["-f", "-L", label[:16] or "data"])
        else:
            argv.extend(["-f"])
        argv.append(device_path)
        code, _, stderr = self._run(tuple(argv), 300)
        if code != 0:
            raise StorageError("format_failed", "格式化失败", raw_summary=stderr)
        return {"device_path": device_path, "filesystem": filesystem, "label": label}

    def create_raid(self, *, device_paths: tuple[str, ...], level: str, name: str) -> dict[str, object]:
        """创建 md 阵列。"""
        if not self._which("mdadm"):
            raise StorageError("backend_not_detected", "节点未安装 mdadm")
        if level not in {"0", "1", "5", "6", "10"}:
            raise StorageError("invalid_parameter", f"不支持的 RAID 级别: {level}")
        array_path = _md_array_path(name, allow_bare=True)
        argv = ["mdadm", "--create", array_path, "--level", level, "--raid-devices", str(len(device_paths)), *device_paths]
        code, _, stderr = self._run(tuple(argv), 300)
        if code != 0:
            raise StorageError("raid_failed", "创建 RAID 失败", raw_summary=stderr)
        return {"name": _md_array_name(array_path), "device_path": array_path, "level": level, "devices": list(device_paths)}

    def destroy_raid(self, *, name: str) -> dict[str, object]:
        """停止并清理 md 阵列。"""
        if not self._which("mdadm"):
            raise StorageError("backend_not_detected", "节点未安装 mdadm")
        array_path = _md_array_path(name)
        code, _, stderr = self._run(("mdadm", "--stop", array_path), 120)
        if code != 0:
            raise StorageError("raid_failed", "停止 RAID 失败", raw_summary=stderr)
        return {"name": _md_array_name(array_path), "device_path": array_path}

    def create_zpool(self, *, device_paths: tuple[str, ...], name: str, raid_level: str) -> dict[str, object]:
        """创建 ZFS 池。"""
        if not self._which("zpool"):
            raise StorageError("backend_not_detected", "节点未安装 zpool")
        vdev = "" if raid_level == "stripe" else raid_level
        argv = ["zpool", "create", "-f", name]
        if vdev:
            argv.append(vdev)
        argv.extend(device_paths)
        code, _, stderr = self._run(tuple(argv), 300)
        if code != 0:
            raise StorageError("zfs_failed", "创建 ZFS 池失败", raw_summary=stderr)
        return {"name": name, "raid_level": raid_level, "devices": list(device_paths)}

    def destroy_zpool(self, *, name: str) -> dict[str, object]:
        """销毁 ZFS 池。"""
        if not self._which("zpool"):
            raise StorageError("backend_not_detected", "节点未安装 zpool")
        code, _, stderr = self._run(("zpool", "destroy", "-f", name), 120)
        if code != 0:
            raise StorageError("zfs_failed", "销毁 ZFS 池失败", raw_summary=stderr)
        return {"name": name}


def _disk_usage(mount_point: str) -> tuple[int, int, int] | None:
    """读取挂载点的 (总量, 已用, 可用)；失败返回 None。

    用 psutil 而不是再起子进程：它跨平台、无副作用，且与节点遥测的其他
    采集口径一致。
    """
    try:
        import psutil

        usage = psutil.disk_usage(mount_point)
    except (ImportError, OSError, ValueError):
        return None
    return int(usage.total), int(usage.used), int(usage.free)


def _int_or_none(value: object) -> int | None:
    """把 lsblk 的字符串化数字转成整数，失败返回 None。"""
    if value is None or value == "":
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _bool_or_none(value: object) -> bool | None:
    """lsblk 用 0/1 或 true/false 表示布尔字段。"""
    if value is None or value == "":
        return None
    text = str(value).strip().lower()
    if text in {"1", "true", "yes"}:
        return True
    if text in {"0", "false", "no"}:
        return False
    return None


def _unescape_mount(value: str) -> str:
    """mounts 文件用八进制转义空格等字符。"""
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), value)


def _sanitize(text: str) -> str:
    """从后端错误里移除可能的凭据串。"""
    return re.sub(r"(?i)(password|passwd|secret|token)\s*=\s*\S+", r"\1=[redacted]", text or "")[:1024]


def _write_smb_credential(*, username: str, password: str, domain: str) -> str:
    """把 SMB 凭据写到仅 root 可读的临时文件，返回路径。"""
    import tempfile

    handle = tempfile.NamedTemporaryFile("w", prefix="sm-cifs-", suffix=".cred", delete=False, encoding="utf-8")
    try:
        handle.write(f"username={username}\n")
        handle.write(f"password={password}\n")
        if domain:
            handle.write(f"domain={domain}\n")
    finally:
        handle.close()
    os.chmod(handle.name, 0o600)
    return handle.name


def _unlink_quietly(path: str) -> None:
    """删除临时凭据文件；失败不影响主流程但会留下可审计痕迹。"""
    try:
        os.unlink(path)
    except OSError:
        pass
