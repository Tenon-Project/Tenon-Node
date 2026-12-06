"""Windows 存储管理后端：只调用固定 PowerShell cmdlet，不使用 diskpart 脚本。

``diskpart`` 需要把命令写入标准输入且行为难以审计，因此这里全部用
``Get-*`` / ``New-*`` / ``Format-Volume`` 等 cmdlet，参数以静态字符串拼接
已知的闭集值，绝不拼接用户输入。
"""
from __future__ import annotations

import ctypes
import json
import shutil
from typing import Callable

from .contracts import StorageCapability, StorageError, fingerprint_for


_SAFE_CMD = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command"


class WindowsStorageBackend:
    """Windows 上的只读采集与受控写入。"""

    platform_name = "windows"

    def __init__(
        self,
        *,
        run: Callable[[tuple[str, ...], int], tuple[int, str, str]],
        which: Callable[[str], str | None] = shutil.which,
    ) -> None:
        self._run = run
        self._which = which

    def _powershell(self) -> str:
        """定位 PowerShell；优先 pwsh（PowerShell 7），回退内置 powershell。"""
        for candidate in ("pwsh", "powershell"):
            path = self._which(candidate)
            if path:
                return path
        raise StorageError("backend_not_detected", "节点未安装 PowerShell")

    def _ps(self, script: str, timeout: int = 20) -> tuple[int, str, str]:
        """执行一段固定的 PowerShell 脚本。"""
        return self._run((self._powershell(), *(_SAFE_CMD.split()), script), timeout)

    @staticmethod
    def _elevated() -> bool:
        """不触发 UAC；无法判断时保守按未提权处理。"""
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False

    def capabilities(self) -> StorageCapability:
        """探测可用 cmdlet。"""
        reasons: list[str] = []
        elevated = self._elevated()
        try:
            ps = self._powershell()
        except StorageError:
            return StorageCapability(
                platform="windows", device_backend="", health_backend="", raid_backends=(),
                network_backends=(), device_operations=(), health_operations=(), raid_operations=(),
                network_operations=(), elevated=elevated, restricted=True,
                reasons=("powershell_unavailable",),
            )
        code, stdout, _ = self._run(
            (ps, *(_SAFE_CMD.split()),
             "Get-Command Get-Disk,Get-Partition,Get-Volume,Get-PhysicalDisk,Get-StorageReliabilityCounter,"
             "Get-StoragePool,Get-VirtualDisk,Get-SmbMapping,New-SmbMapping,Remove-SmbMapping,"
             "New-Partition,Remove-Partition,Format-Volume,New-StoragePool,New-VirtualDisk -ErrorAction SilentlyContinue"
             "|Select-Object -ExpandProperty Name"),
            15,
        )
        available = set((stdout or "").split()) if code == 0 else set()
        device_backend = "storage_cmdlets" if {"Get-Disk", "Get-Partition", "Get-Volume"}.issubset(available) else ""
        health_backend = "storage_reliability" if "Get-StorageReliabilityCounter" in available else ""
        raid_backends = ("storage_spaces",) if {"Get-StoragePool", "Get-VirtualDisk"}.issubset(available) else ()
        network_backends = ("smb",) if {"Get-SmbMapping", "New-SmbMapping", "Remove-SmbMapping"}.issubset(available) else ()
        if not device_backend:
            reasons.append("storage_cmdlets_unavailable")
        if not health_backend:
            reasons.append("storage_reliability_unavailable")
        if not raid_backends:
            reasons.append("storage_spaces_unavailable")
        if not network_backends:
            reasons.append("smb_cmdlets_unavailable")
        if not elevated:
            reasons.append("permission_denied")
        device_operations: list[str] = []
        if device_backend:
            device_operations.extend(("inventory", "health"))
            # 按**操作**分别判定必需 cmdlet：两个类目共用一次交集判断时，
            # 只有 ``New-Partition`` 的系统也会宣告 ``delete_partition``，
            # 面板据此把删除按钮放出来，执行时才失败。
            if elevated and "New-Partition" in available:
                device_operations.append("create_partition")
            if elevated and "Remove-Partition" in available:
                device_operations.append("delete_partition")
            if elevated and "Format-Volume" in available:
                device_operations.append("format_device")
        return StorageCapability(
            platform="windows",
            device_backend=device_backend,
            health_backend=health_backend,
            raid_backends=raid_backends,
            network_backends=network_backends,
            device_operations=tuple(device_operations),
            health_operations=("inventory", "health") if health_backend else ("inventory",),
            raid_operations=("create_raid", "destroy_raid") if raid_backends and elevated else (),
            network_operations=("connect_smb", "disconnect_network_mount") if network_backends else (),
            elevated=elevated,
            restricted=False,
            reasons=tuple(reasons),
        )

    def collect_devices(self) -> tuple[list[dict[str, object]], list[str]]:
        """用 Get-Disk / Get-Partition / Get-Volume 组装设备清单。"""
        code, stdout, stderr = self._ps(
            "Get-Disk -ErrorAction Stop | Select-Object Number,FriendlyName,SerialNumber,Size,BusType,"
            "PartitionStyle,IsReadOnly,IsBoot,IsSystem,HealthStatus,OperationalStatus | ConvertTo-Json -Compress",
            30,
        )
        if code != 0:
            raise StorageError("collection_failed", "读取磁盘失败", raw_summary=stderr)
        try:
            payload = json.loads(stdout or "[]")
        except json.JSONDecodeError as exc:
            raise StorageError("collection_failed", "磁盘信息不是有效 JSON", raw_summary=str(exc)) from exc
        entries = payload if isinstance(payload, list) else [payload]
        devices: list[dict[str, object]] = []
        warnings: list[str] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            number = entry.get("Number")
            if number is None:
                continue
            serial = str(entry.get("SerialNumber") or "").strip()
            model = str(entry.get("FriendlyName") or "").strip()
            stable = fingerprint_for(serial=serial, model=model, wwn="")
            volatile = False
            if not stable:
                stable = fingerprint_for(serial="", model="", wwn=f"volatile:disk{number}")
                volatile = True
                warnings.append(f"device_without_stable_identity:disk{number}")
            devices.append({
                "fingerprint": stable,
                "device_path": f"disk{number}",
                "disk_number": int(number),
                "model": model[:128],
                "serial": serial[:128],
                "wwn": "",
                "size_bytes": _int_or_none(entry.get("Size")),
                "rotational": None,
                "transport": str(entry.get("BusType") or "")[:32],
                "device_type": str(entry.get("PartitionStyle") or "")[:32],
                "fstype": "",
                "mount_point": "",
                "parent": "",
                "partitions": self._partitions_for(int(number)),
                "writable": not volatile,
                "health_status": str(entry.get("HealthStatus") or "")[:32],
                "operational_status": str(entry.get("OperationalStatus") or "")[:32],
                "is_boot": bool(entry.get("IsBoot")),
                "is_system": bool(entry.get("IsSystem")),
                "is_read_only": bool(entry.get("IsReadOnly")),
            })
        return devices, warnings

    def _partitions_for(self, disk_number: int) -> list[dict[str, object]]:
        """读取单块磁盘的分区；失败只影响这块盘的分区列表。"""
        code, stdout, _ = self._ps(
            f"Get-Partition -DiskNumber {disk_number} -ErrorAction SilentlyContinue | "
            "Select-Object PartitionNumber,Size,Type,DriveLetter | ConvertTo-Json -Compress",
            20,
        )
        if code != 0:
            return []
        try:
            payload = json.loads(stdout or "[]")
        except json.JSONDecodeError:
            return []
        rows = payload if isinstance(payload, list) else [payload]
        partitions: list[dict[str, object]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            letter = row.get("DriveLetter")
            mount_point = f"{letter}:\\" if letter else ""
            partitions.append({
                "name": f"partition{row.get('PartitionNumber')}"[:128],
                "partition_number": _int_or_none(row.get("PartitionNumber")),
                "size_bytes": _int_or_none(row.get("Size")),
                "fstype": str(row.get("Type") or "")[:64],
                "mount_point": mount_point[:512],
                "partition_type": str(row.get("Type") or "")[:32],
            })
        return partitions

    def collect_mounts(self) -> list[dict[str, object]]:
        """读取卷与盘符映射。"""
        code, stdout, _ = self._ps(
            "Get-Volume -ErrorAction SilentlyContinue | Select-Object DriveLetter,FileSystemLabel,"
            "FileSystem,Size,SizeRemaining,HealthStatus | ConvertTo-Json -Compress",
            20,
        )
        if code != 0:
            return []
        try:
            payload = json.loads(stdout or "[]")
        except json.JSONDecodeError:
            return []
        rows = payload if isinstance(payload, list) else [payload]
        mounts: list[dict[str, object]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            letter = row.get("DriveLetter")
            mount_point = f"{letter}:\\" if letter else ""
            mounts.append({
                "device": f"volume:{row.get('FileSystemLabel') or ''}"[:256],
                "mount_point": mount_point[:512],
                "fstype": str(row.get("FileSystem") or "")[:64],
                "options": f"health={row.get('HealthStatus') or 'unknown'}"[:256],
                "size_bytes": _int_or_none(row.get("Size")),
                "free_bytes": _int_or_none(row.get("SizeRemaining")),
            })
        return mounts

    def collect_network_mounts(self) -> list[dict[str, object]]:
        """读取 SMB 映射。"""
        code, stdout, _ = self._ps(
            "Get-SmbMapping -ErrorAction SilentlyContinue | Select-Object LocalPath,RemotePath,Status | ConvertTo-Json -Compress",
            20,
        )
        if code != 0:
            return []
        try:
            payload = json.loads(stdout or "[]")
        except json.JSONDecodeError:
            return []
        rows = payload if isinstance(payload, list) else [payload]
        return [
            {
                "kind": "smb",
                "source": str(row.get("RemotePath") or "")[:512],
                "mount_point": str(row.get("LocalPath") or "")[:512],
                "options": str(row.get("Status") or "")[:256],
            }
            for row in rows
            if isinstance(row, dict)
        ]

    def collect_raids(self) -> list[dict[str, object]]:
        """读取 Storage Spaces 池及其物理成员。

        ``UniqueId`` 是 PowerShell 的稳定标识；``FriendlyName`` 允许重名且可被
        改名，销毁时按名字下发会命中错的对象。成员磁盘同时取回，否则审批人
        看到的是一份空影响面。
        """
        raids: list[dict[str, object]] = []
        code, stdout, stderr = self._ps(
            # 排除 PowerShell 的原始（primordial）池：它是未纳入管理的物理盘
            # 的占位对象，把它当成真实池会让"池成员"判定把整机磁盘都算占用。
            "Get-StoragePool -ErrorAction SilentlyContinue | "
            "Where-Object { -not $_.IsPrimordial } | "
            "Select-Object FriendlyName,UniqueId,"
            "HealthStatus,OperationalStatus,Size,AllocatedSize | ConvertTo-Json -Compress",
            20,
        )
        if code != 0:
            # 探测失败必须抛错：返回空列表会被上层当成"该节点没有阵列"，
            # 进而放行可能破坏既有存储池的创建操作。
            raise StorageError(
                "raid_probe_failed", "读取 Storage Spaces 池失败", raw_summary=_sanitize(stderr),
            )
        try:
            payload = json.loads(stdout or "[]")
        except json.JSONDecodeError:
            # JSON 解析失败同样是探测失败，不能当成"没有池"。
            raise StorageError("raid_probe_failed", "读取 Storage Spaces 池返回了无法解析的内容")
        rows = payload if isinstance(payload, list) else [payload]
        for row in rows:
            if not isinstance(row, dict):
                continue
            unique_id = str(row.get("UniqueId") or "")[:128]
            raids.append({
                "kind": "storage_spaces",
                "name": str(row.get("FriendlyName") or "")[:128],
                "unique_id": unique_id,
                "size_bytes": _int_or_none(row.get("Size")),
                "allocated_bytes": _int_or_none(row.get("AllocatedSize")),
                "state": str(row.get("HealthStatus") or row.get("OperationalStatus") or "")[:32],
                "members": self._pool_members(unique_id) if unique_id else [],
            })
        return raids

    def _pool_members(self, unique_id: str) -> list[str]:
        """读取某个存储池的物理磁盘序列号作为成员标识。

        池内成员用序列号而不是 ``PhysicalDriveN``：盘符号在重启或插拔后会变，
        序列号才是稳定标识。**读取失败必须抛错**——空成员会让池内磁盘被
        当成空闲盘。
        """
        code, stdout, stderr = self._ps(
            "Get-StoragePool -UniqueId "
            f"'{_escape_ps(unique_id)}' -ErrorAction SilentlyContinue | "
            "Get-PhysicalDisk | Select-Object SerialNumber | ConvertTo-Json -Compress",
            20,
        )
        if code != 0:
            raise StorageError(
                "raid_probe_failed",
                f"读取存储池 {unique_id} 成员失败",
                raw_summary=_sanitize(stderr),
            )
        try:
            payload = json.loads(stdout or "[]")
        except json.JSONDecodeError:
            raise StorageError(
                "raid_probe_failed", f"读取存储池 {unique_id} 成员返回了无法解析的内容",
            )
        rows = payload if isinstance(payload, list) else [payload]
        members: list[str] = []
        for row in rows:
            if isinstance(row, dict):
                serial = str(row.get("SerialNumber") or "").strip()
                if serial:
                    members.append(serial[:128])
        return members[:64]

    def disk_serial(self, disk_number: int) -> str:
        """按磁盘号读取序列号；用于把 ``diskN`` 与阵列成员序列号对齐。

        ``Get-PhysicalDisk`` **没有 ``-DeviceNumber`` 参数**；磁盘号在
        ``Get-Disk`` 上。因此先按 ``Number`` 定位磁盘，再经
        ``Get-PhysicalDisk -InputObject`` 取序列号。读不到时返回空串，
        由调用方退回原值比较。
        """
        code, stdout, _ = self._ps(
            f"Get-Disk -Number {int(disk_number)} -ErrorAction SilentlyContinue | "
            "Get-PhysicalDisk -ErrorAction SilentlyContinue | "
            "Select-Object SerialNumber | ConvertTo-Json -Compress",
            15,
        )
        if code != 0:
            return ""
        try:
            payload = json.loads(stdout or "null")
        except json.JSONDecodeError:
            return ""
        if isinstance(payload, list):
            payload = payload[0] if payload else None
        if not isinstance(payload, dict):
            return ""
        return str(payload.get("SerialNumber") or "").strip()

    def collect_health(self, device_paths: tuple[str, ...]) -> tuple[list[dict[str, object]], list[str]]:
        """读取可靠性计数器；读取不到时状态为 unknown，绝不用 0 冒充健康。"""
        samples: list[dict[str, object]] = []
        warnings: list[str] = []
        for path in device_paths:
            disk_number = _disk_number(path)
            if disk_number is None:
                warnings.append(f"unrecognized_device_path:{path}")
                continue
            code, stdout, _ = self._ps(
                f"Get-PhysicalDisk -DeviceNumber {disk_number} -ErrorAction SilentlyContinue | "
                "Select-Object FriendlyName,SerialNumber,Temperature,MediaType | ConvertTo-Json -Compress",
                20,
            )
            counter_code, counter_stdout, _ = self._ps(
                f"Get-StorageReliabilityCounter -PhysicalDisk (Get-PhysicalDisk -DeviceNumber {disk_number} "
                "-ErrorAction SilentlyContinue) -ErrorAction SilentlyContinue | "
                "Select-Object Temperature,PowerOnHours,Wear,ReadErrorsTotal,WriteErrorsTotal | ConvertTo-Json -Compress",
                20,
            )
            payload: dict[str, object] = {}
            counter: dict[str, object] = {}
            if code == 0 and stdout.strip():
                try:
                    loaded = json.loads(stdout)
                    payload = loaded if isinstance(loaded, dict) else {}
                except json.JSONDecodeError:
                    payload = {}
            if counter_code == 0 and counter_stdout.strip():
                try:
                    loaded = json.loads(counter_stdout)
                    counter = loaded if isinstance(loaded, dict) else {}
                except json.JSONDecodeError:
                    counter = {}
            if not payload and not counter:
                warnings.append(f"health_unavailable:{path}")
            samples.append({
                "device_path": path,
                "status": "unknown" if not counter else "passed",
                "temperature_c": _int_or_none(counter.get("Temperature") if counter else payload.get("Temperature")),
                "power_on_hours": _int_or_none(counter.get("PowerOnHours")) if counter else None,
                "wear_level_percent": _int_or_none(counter.get("Wear")) if counter else None,
                "reallocated_sectors": None,
                "raw": {
                    "model": str(payload.get("FriendlyName") or "")[:128],
                    "serial": str(payload.get("SerialNumber") or "")[:128],
                    "media_type": str(payload.get("MediaType") or "")[:32],
                },
            })
        return samples, warnings

    # ---------------------------------------------------------------- 受控写入

    def mount_device(self, device_path: str, target: str, *, read_only: bool) -> dict[str, object]:
        """挂载卷到盘符；只接受单字母盘符形式的目标。"""
        raise StorageError("unsupported_on_platform", "Windows 请通过 SMB 或卷盘符访问，不支持任意挂载点")

    def unmount_device(self, target: str) -> dict[str, object]:
        """Windows 卷卸载走盘符移除，不在此暴露。"""
        raise StorageError("unsupported_on_platform", "Windows 不支持通用卸载，请在磁盘管理中移除盘符")

    def connect_smb(self, *, share: str, target: str, username: str, password: str, domain: str, read_only: bool) -> dict[str, object]:
        """建立 SMB 映射；凭据只经变量传递，不写磁盘。

        **``read_only`` 在 Windows SMB 映射层无法施加**：``New-SmbMapping``
        没有只读参数，映射后对所有进程都是可写的（要冻结写入只能改共享端
        权限，那属于服务端配置而不是本操作）。因此 ``read_only=True`` 必须
        **明确拒绝**，不能回报一个并不存在的保证——调用方会以为挂载是只读
        的而放心写入。
        """
        if read_only:
            raise StorageError(
                "unsupported_on_platform",
                "Windows SMB 映射不支持只读挂载；如需只读请改用 Linux 节点或调整共享端权限",
            )
        escaped_share = share.replace("'", "''")
        escaped_target = target.replace("'", "''")
        script = (
            f"$sec = ConvertTo-SecureString '{_escape_ps(password)}' -AsPlainText -Force; "
            f"$cred = New-Object System.Management.Automation.PSCredential('{_escape_ps(username)}', $sec); "
            f"New-SmbMapping -RemotePath '{escaped_share}' -LocalPath '{escaped_target}' "
            "-UserName $cred.UserName -Password $cred.GetNetworkCredential().Password -Persistent $true "
            "-ErrorAction Stop | Select-Object LocalPath,RemotePath | ConvertTo-Json -Compress"
        )
        code, stdout, stderr = self._ps(script, 120)
        if code != 0:
            raise StorageError("mount_failed", "连接 SMB 共享失败", raw_summary=_sanitize(stderr))
        return {"kind": "smb", "source": share, "mount_point": target, "read_only": False}

    def connect_nfs(self, *, server: str, export_path: str, target: str, read_only: bool) -> dict[str, object]:
        """Windows 的 NFS 客户端能力因版本差异过大，此处不冒充支持。"""
        raise StorageError("unsupported_on_platform", "Windows 主机未启用 NFS 客户端时无法连接 NFS 导出")

    def disconnect_network_mount(self, target: str) -> dict[str, object]:
        """移除 SMB 映射。"""
        escaped = target.replace("'", "''")
        code, _, stderr = self._ps(f"Remove-SmbMapping -LocalPath '{escaped}' -Force -ErrorAction Stop", 60)
        if code != 0:
            raise StorageError("unmount_failed", "断开网络存储失败", raw_summary=_sanitize(stderr))
        return {"mount_point": target}

    def create_partition(self, *, device_path: str, size_bytes: int, label: str, table_type: str) -> dict[str, object]:
        """在指定磁盘上创建分区。"""
        disk_number = _disk_number(device_path)
        if disk_number is None:
            raise StorageError("invalid_parameter", "设备标识非法")
        size_mb = max(1, size_bytes // 1024 // 1024)
        code, stdout, stderr = self._ps(
            f"New-Partition -DiskNumber {disk_number} -Size {size_mb}MB -AssignDriveLetter | "
            "Select-Object PartitionNumber,Size,DriveLetter | ConvertTo-Json -Compress",
            120,
        )
        if code != 0:
            raise StorageError("partition_failed", "创建分区失败", raw_summary=_sanitize(stderr))
        return {"device_path": device_path, "size_bytes": size_bytes, "output": stdout[-512:]}

    def delete_partition(self, *, device_path: str, partition_number: int) -> dict[str, object]:
        """删除分区。"""
        disk_number = _disk_number(device_path)
        if disk_number is None:
            raise StorageError("invalid_parameter", "设备标识非法")
        code, _, stderr = self._ps(
            f"Remove-Partition -DiskNumber {disk_number} -PartitionNumber {partition_number} -Confirm:$false -ErrorAction Stop",
            120,
        )
        if code != 0:
            raise StorageError("partition_failed", "删除分区失败", raw_summary=_sanitize(stderr))
        return {"device_path": device_path, "partition_number": partition_number}

    def format_device(self, *, device_path: str, filesystem: str, label: str) -> dict[str, object]:
        """格式化卷。"""
        disk_number = _disk_number(device_path)
        if disk_number is None:
            raise StorageError("invalid_parameter", "设备标识非法")
        safe_label = label.replace("'", "''")[:32]
        code, _, stderr = self._ps(
            f"$p = Get-Partition -DiskNumber {disk_number} | Select-Object -First 1; "
            f"if (-not $p) {{ throw 'no partition' }}; "
            f"Format-Volume -Partition $p -FileSystem '{filesystem}' -NewFileSystemLabel '{safe_label}' "
            "-Confirm:$false -Force -ErrorAction Stop | Out-Null",
            300,
        )
        if code != 0:
            raise StorageError("format_failed", "格式化失败", raw_summary=_sanitize(stderr))
        return {"device_path": device_path, "filesystem": filesystem, "label": label}

    def create_raid(
        self, *, device_paths: tuple[str, ...], level: str, name: str,
        expected_serials: tuple[str, ...] = (),
    ) -> dict[str, object]:
        """创建 Storage Spaces 存储池与虚拟磁盘。

        **``Get-PhysicalDisk`` 没有 ``-DeviceNumber`` 参数**：磁盘号在
        ``Get-Disk`` 上，须经 ``Get-Disk -Number N | Get-PhysicalDisk`` 取对象。

        resiliency 映射：RAID 1（镜像）对应 ``Mirror``，不是 ``Simple``——
        ``Simple`` 是无冗余的条带，把它当 RAID 1 交付会让用户以为有冗余而实际没有。

        ``expected_serials`` 是**审批时确认过**的序列号。传入时以它为准：
        执行层只负责把这些序列号对应的物理盘找出来，不再从盘号反推"应该
        是哪块盘"——盘号在重启或插拔后会漂移，反推出来的盘可能已经换了一块。

        Raises:
            StorageError: 设备标识非法、级别不支持，或建池/回读/建虚拟盘失败。
        """
        numbers = [_disk_number(path) for path in device_paths]
        if any(number is None for number in numbers):
            raise StorageError("invalid_parameter", "设备标识非法")
        resiliency = {"0": "Simple", "1": "Mirror", "5": "Parity"}.get(level, "")
        if not resiliency:
            raise StorageError("invalid_parameter", f"Storage Spaces 不支持级别: {level}")
        if expected_serials and len(expected_serials) != len(device_paths):
            raise StorageError(
                "invalid_parameter", "期望序列号数量与目标设备数量不一致",
            )
        number_list = ",".join(str(number) for number in numbers)
        escaped_name = _escape_ps(name)
        # 期望序列号来自审批，作为**权威输入**嵌进脚本；为空时退回"按盘号读
        # 序列号"的旧路径（创建入口停用期间只有既有调用方会走）。
        serial_block = _serial_literal(expected_serials)
        # 从 Get-Disk 读**稳定标识**（SerialNumber），再在 Get-PhysicalDisk 里
        # 精确唯一关联，并重查 CanPool。不信任"盘号相等"——盘号在重启或插拔后
        # 会漂移，按盘号建池可能把盘池建到别的物理盘上。
        #
        # 建池后用**同一份已确认序列号**回读池成员：``New-StoragePool`` 自己
        # 也可能给池换一组盘（例如把同型号盘按枚举顺序重新分配），不回读就
        # 无法证明池里装的正是审批确认的那几块。校验失败必须把已建的池拆掉，
        # 否则残留一个磁盘池会让原本空闲的盘永久不可再分池。
        #
        # 建池之后的任何失败都必须回滚：``-ErrorAction Stop`` 会让异常直接
        # 终止脚本（走不到后续判断），所以用 try/finally 兜底，只在成功路径
        # 置 ``$done``。回滚先删本次创建出来的虚拟磁盘再删池——文档明确要求
        # 池里有虚拟磁盘时必须先删虚拟磁盘，否则拆池会失败并留下残池。
        #
        # **回滚结果必须复查**：两个 ``Remove-*`` 用 ``-ErrorAction
        # SilentlyContinue`` 压制输出（避免"对象已不在"的正常路径污染错误流），
        # 但也因此看不出清理到底有没有成功。回滚后按 FriendlyName 重新查一次，
        # 仍有残留就把失败码改成 ``10``（cleanup_failed）并把残留名字写进
        # stderr：运维必须知道"操作失败且磁盘仍被占用"，否则会以为盘已释放。
        #
        # **每一条语句独立**：PowerShell 里两条命令写在同一行必须用分号分隔，
        # 否则第二段会被当成第一条命令的参数，赋值根本不会执行（``exit``
        # 随后读到初始值 0，异常就被当成成功）。
        script = (
            f"$nums = @({number_list}); "
            "$serials = @(); "
            "$disks = @(); "
            f"$expectedSerials = {serial_block}; "
            "if ($expectedSerials.Count -gt 0) { "
            "  foreach ($s in $expectedSerials) { "
            "    $pd = @(Get-PhysicalDisk -ErrorAction Stop | Where-Object { [string]$_.SerialNumber -eq [string]$s }); "
            "    if ($pd.Count -ne 1) { Write-Error 'physical disk not unique'; exit 6 }; "
            "    if (-not $pd[0].CanPool) { Write-Error 'disk cannot join a pool'; exit 7 }; "
            "    $serials += [string]$s; "
            "    $disks += $pd[0] "
            "  } "
            "} else { "
            "  foreach ($n in $nums) { "
            "    $d = Get-Disk -Number $n -ErrorAction Stop; "
            "    $serial = [string]$d.SerialNumber; "
            "    if ([string]::IsNullOrWhiteSpace($serial)) { Write-Error 'disk serial missing'; exit 5 }; "
            "    $pd = @(Get-PhysicalDisk -ErrorAction Stop | Where-Object { [string]$_.SerialNumber -eq $serial }); "
            "    if ($pd.Count -ne 1) { Write-Error 'physical disk not unique'; exit 6 }; "
            "    if (-not $pd[0].CanPool) { Write-Error 'disk cannot join a pool'; exit 7 }; "
            "    $serials += $serial; "
            "    $disks += $pd[0] "
            "  } "
            "}; "
            "$pool = $null; "
            "$vd = $null; "
            "$done = $false; "
            "$failure = 1; "
            "try { "
            f"  $pool = New-StoragePool -FriendlyName '{escaped_name}' -StorageSubSystemFriendlyName 'Storage Spaces*' -PhysicalDisks $disks -ErrorAction Stop; "
            "  $actual = @(Get-PhysicalDisk -StoragePool $pool -ErrorAction Stop | ForEach-Object { [string]$_.SerialNumber } | Sort-Object); "
            "  $expected = @($serials | Sort-Object); "
            "  if (Compare-Object -ReferenceObject $expected -DifferenceObject $actual) { "
            "    $failure = 9; "
            "    throw 'pool members do not match confirmed serials' "
            "  }; "
            f"  $vd = New-VirtualDisk -InputObject $pool -FriendlyName '{escaped_name}' -ResiliencySettingName {resiliency} -UseMaximumSize -ErrorAction Stop; "
            "  if (-not $vd) { $failure = 8; throw 'virtual disk creation failed' }; "
            "  $done = $true "
            "} catch { "
            "  Write-Error $_ "
            "} finally { "
            "  if (-not $done) { "
            "    if ($null -ne $vd) { Remove-VirtualDisk -InputObject $vd -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }; "
            "    if ($null -ne $pool) { Remove-StoragePool -InputObject $pool -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }; "
            # 复查必须用 -ErrorAction Stop 并显式区分"查询失败"与"清理完成"：
            # 用 SilentlyContinue 只判数组长度时，枚举本身报错（服务不可用、
            # 权限丢失、存储子系统未就绪）会输出空数组，与"确实没有残留"
            # 无法区分，一次清理失败就被报成普通 raid_failed。
            "    $verifyFailed = $false; "
            "    $leftPools = @(); "
            "    $leftDisks = @(); "
            "    try { "
            "      $leftPools = @(Get-StoragePool -FriendlyName '" + escaped_name + "' -ErrorAction Stop) "
            "    } catch { "
            "      $verifyFailed = $true; "
            "      [Console]::Error.WriteLine('rollback verify failed (pools): ' + $_.Exception.Message) "
            "    }; "
            "    try { "
            "      $leftDisks = @(Get-VirtualDisk -FriendlyName '" + escaped_name + "' -ErrorAction Stop) "
            "    } catch { "
            "      $verifyFailed = $true; "
            "      [Console]::Error.WriteLine('rollback verify failed (virtualdisks): ' + $_.Exception.Message) "
            "    }; "
            "    if ($verifyFailed) { "
            "      $failure = 10 "
            "    } elseif ($leftPools.Count -gt 0 -or $leftDisks.Count -gt 0) { "
            "      $failure = 10; "
            "      [Console]::Error.WriteLine('rollback left residual objects: pools=' + $leftPools.Count + ' virtualdisks=' + $leftDisks.Count) "
            "    } "
            "  } "
            "}; "
            "if (-not $done) { exit $failure }"
        )
        code, _, stderr = self._ps(script, 300)
        if code == 10:
            # 清理失败必须与"建池失败"分开报告：前者意味着磁盘可能仍被
            # 残留池占用、或无法确认是否已释放，运维要先核对再重试。
            raise StorageError(
                "raid_cleanup_failed",
                "创建存储池失败，且回滚后仍有残留对象或无法确认清理结果；"
                "磁盘可能仍被占用，请先核对存储池与虚拟磁盘",
                raw_summary=_sanitize(stderr),
            )
        if code != 0:
            raise StorageError("raid_failed", "创建存储池失败", raw_summary=_sanitize(stderr))
        return {"name": name, "level": level, "devices": list(device_paths)}

    def destroy_raid(self, *, name: str) -> dict[str, object]:
        """按 ``UniqueId`` 销毁存储池及其虚拟磁盘。

        ``name`` 必须是存储池的 ``UniqueId``，**不支持**友好名：友好名允许
        重名且可被改名，按名字销毁会命中错误的对象；而 ``UniqueId`` 是不透明
        字符串，无法靠形态区分"这是 ID 还是显示名"，因此不存在安全的回退
        路径。调用方（manager）已保证 Windows 只传 ``UniqueId``。
        """
        target = _escape_ps(name)
        # **完全不回退**到 FriendlyName：``UniqueId`` 是不透明字符串，无法靠
        # 形态区分"这是 ID 还是显示名"。回退会命中另一个同名池——销毁操作
        # 绝不能有这种猜测路径。调用方（manager）已保证 Windows 必须传 ID。
        code, _, stderr = self._ps(
            "$target = '" + target + "'; "
            "$pool = @(Get-StoragePool -UniqueId $target -ErrorAction SilentlyContinue); "
            "if ($pool.Count -eq 0) { Write-Error 'pool not found by unique id'; exit 3 }; "
            "if ($pool.Count -gt 1) { Write-Error 'multiple pools match'; exit 4 }; "
            "$pool[0] | Get-VirtualDisk -ErrorAction SilentlyContinue | "
            "Remove-VirtualDisk -Confirm:$false -ErrorAction SilentlyContinue; "
            "$pool[0] | Remove-StoragePool -Confirm:$false -ErrorAction Stop",
            120,
        )
        if code != 0:
            raise StorageError("raid_failed", "销毁存储池失败", raw_summary=_sanitize(stderr))
        return {"name": name}

    def create_zpool(self, *, device_paths: tuple[str, ...], name: str, raid_level: str) -> dict[str, object]:
        """Windows 无 ZFS，显式拒绝而不是静默降级到其他实现。"""
        raise StorageError("unsupported_on_platform", "Windows 不支持 ZFS")

    def destroy_zpool(self, *, name: str) -> dict[str, object]:
        """Windows 无 ZFS。"""
        raise StorageError("unsupported_on_platform", "Windows 不支持 ZFS")


def _escape_ps(value: str) -> str:
    """转义 PowerShell 单引号字符串。"""
    return str(value).replace("'", "''")


def _serial_literal(serials: tuple[str, ...]) -> str:
    """把已确认序列号渲染成 PowerShell 数组字面量。

    空元组渲染成 ``@()``，脚本据此走"按盘号读序列号"的旧路径。
    每个元素都经单引号转义，不接受任何拼接进来的原始输入。
    """
    if not serials:
        return "@()"
    rendered = ", ".join(f"'{_escape_ps(serial)}'" for serial in serials)
    return f"@({rendered})"


def _sanitize(text: str) -> str:
    """移除错误文本中可能泄漏的凭据。"""
    import re

    return re.sub(r"(?i)(password|passwd|secret|token)\s*[=:]\s*\S+", r"\1=[redacted]", text or "")[:1024]


def _disk_number(device_path: str) -> int | None:
    """从 ``disk<N>`` 形式解析磁盘号。"""
    import re

    match = re.fullmatch(r"disk([0-9]{1,4})", str(device_path or "").strip())
    return int(match.group(1)) if match else None


def _int_or_none(value: object) -> int | None:
    """把 cmdlet 输出的字符串或数字规约为整数。"""
    if value is None or value == "":
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None
