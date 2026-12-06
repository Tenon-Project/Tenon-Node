"""macOS / Windows 存储后端测试：阵列标识、成员采集与平台能力边界。

这两个后端此前完全没有测试，导致"只采明细行、没有名称与成员"这类缺陷
无法被发现。这里用替身替代真实子进程，断言的是**解析结果的结构**，
不需要真实硬件。
"""
from __future__ import annotations

import unittest

from node_agent.services.system_storage.platform_macos import MacosStorageBackend
from node_agent.services.system_storage.platform_windows import WindowsStorageBackend


def _which(*names: str):
    available = set(names)

    def which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in available else None

    return which


_APPLERAID_LIST = """AppleRAID sets (1 found)
===============================================================================
Name:                 MacRAID
Unique ID:            A1B2C3D4-E5F6-7890-ABCD-EF1234567890
Type:                 Mirror
Status:               Online
Size:                 499.4 GB (499400000000 Bytes)
Member Disks:         2
Disk:                 disk2
Disk:                 disk3
===============================================================================
"""


class MacosRaidTests(unittest.TestCase):
    """AppleRAID 必须报出名称与成员，否则销毁操作匹配不到、预览为空。"""

    def _backend(self) -> MacosStorageBackend:
        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            if argv[:2] == ("diskutil", "appleRAID"):
                return 0, _APPLERAID_LIST, ""
            return 127, "", "not found"

        return MacosStorageBackend(run=run, which=_which("diskutil"))

    def test_name_and_members_are_reported(self) -> None:
        raids = self._backend().collect_raids()
        self.assertEqual(len(raids), 1)
        raid = raids[0]
        self.assertEqual(raid["kind"], "appleraid")
        self.assertEqual(raid["name"], "MacRAID")
        self.assertEqual(tuple(raid["members"]), ("/dev/disk2", "/dev/disk3"))

    def test_state_and_size_parsed(self) -> None:
        raid = self._backend().collect_raids()[0]
        self.assertEqual(raid["state"], "Online")
        self.assertEqual(raid["size_bytes"], 499400000000)
        self.assertEqual(raid["unique_id"], "A1B2C3D4-E5F6-7890-ABCD-EF1234567890")

    def test_missing_diskutil_returns_empty(self) -> None:
        backend = MacosStorageBackend(
            run=lambda argv, timeout: (127, "", "not found"), which=_which(),
        )
        self.assertEqual(backend.collect_raids(), [])


_STORAGE_POOL_JSON = (
    '[{"FriendlyName":"Pool1","UniqueId":"11111111-2222-3333-4444-555555555555",'
    '"HealthStatus":"Healthy","OperationalStatus":"OK","Size":1000000,"AllocatedSize":500000}]'
)
_POOL_MEMBER_JSON = '[{"SerialNumber":"SN-A"},{"SerialNumber":"SN-B"}]'


class WindowsRaidTests(unittest.TestCase):
    """Storage Spaces 必须报出稳定标识与成员序列号。"""

    def _backend(self) -> WindowsStorageBackend:
        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            joined = " ".join(argv)
            if "Get-PhysicalDisk" in joined:
                return 0, _POOL_MEMBER_JSON, ""
            if "Get-StoragePool" in joined:
                return 0, _STORAGE_POOL_JSON, ""
            return 127, "", "not found"

        return WindowsStorageBackend(run=run, which=_which("powershell"))

    def test_pool_reports_unique_id_and_members(self) -> None:
        raids = self._backend().collect_raids()
        self.assertEqual(len(raids), 1)
        raid = raids[0]
        self.assertEqual(raid["kind"], "storage_spaces")
        self.assertEqual(raid["name"], "Pool1")
        self.assertEqual(raid["unique_id"], "11111111-2222-3333-4444-555555555555")
        self.assertEqual(tuple(raid["members"]), ("SN-A", "SN-B"))

    def test_zfs_operations_explicitly_unsupported(self) -> None:
        from node_agent.services.system_storage.contracts import StorageError

        backend = self._backend()
        with self.assertRaises(StorageError) as ctx:
            backend.create_zpool(device_paths=("disk1",), name="p", raid_level="stripe")
        self.assertEqual(ctx.exception.code, "unsupported_on_platform")

    def test_primordial_pool_is_excluded(self) -> None:
        """primordial 是未纳管磁盘的占位池，不能当成真实池。"""
        captured: list[str] = []

        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            captured.append(" ".join(argv))
            return 0, "[]", ""

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        backend.collect_raids()
        self.assertTrue(
            any("IsPrimordial" in item for item in captured),
            "查询必须显式排除 primordial 池",
        )

    def test_probe_failure_raises_instead_of_empty(self) -> None:
        from node_agent.services.system_storage.contracts import StorageError

        backend = WindowsStorageBackend(
            run=lambda argv, timeout: (1, "", "access denied"),
            which=_which("powershell"),
        )
        with self.assertRaises(StorageError) as ctx:
            backend.collect_raids()
        self.assertEqual(ctx.exception.code, "raid_probe_failed")

    def test_raid1_maps_to_mirror_not_simple(self) -> None:
        """RAID 1 必须映射 Mirror；Simple 是无冗余条带。"""
        captured: list[str] = []

        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            captured.append(" ".join(argv))
            return 0, "", ""

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        backend.create_raid(device_paths=("disk1", "disk2"), level="1", name="pool")
        joined = " ".join(captured)
        self.assertIn("Mirror", joined)
        self.assertNotIn("ResiliencySettingName Simple", joined)

    def test_create_uses_get_disk_pipeline(self) -> None:
        """必须经 Get-Disk 读稳定标识、精确关联并重查 CanPool。

        ``Get-PhysicalDisk`` 没有 ``-DeviceNumber``；而按盘号直接关联会在
        盘号漂移后把池建到别的物理盘上。
        """
        captured: list[str] = []

        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            captured.append(" ".join(argv))
            return 0, "", ""

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        backend.create_raid(device_paths=("disk1",), level="0", name="pool")
        joined = " ".join(captured)
        self.assertIn("Get-Disk -Number $n", joined)
        self.assertIn("SerialNumber", joined)
        self.assertIn("CanPool", joined)
        self.assertIn("New-VirtualDisk -InputObject $pool", joined)
        self.assertNotIn("Get-PhysicalDisk -DeviceNumber", joined)

    def test_create_verifies_pool_members_against_confirmed_serials(self) -> None:
        """建池后必须用**同一份已确认序列号**回读池成员并比对。

        不回读就无法证明池里装的正是审批确认的那几块盘。
        """
        captured: list[str] = []

        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            captured.append(" ".join(argv))
            return 0, "", ""

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        backend.create_raid(device_paths=("disk1", "disk2"), level="1", name="pool")
        joined = " ".join(captured)
        # 已确认序列号收集、池成员回读、集合比对三者缺一不可。
        self.assertIn("$serials += $serial", joined)
        self.assertIn("Get-PhysicalDisk -StoragePool $pool", joined)
        self.assertIn("Compare-Object -ReferenceObject $expected -DifferenceObject $actual", joined)
        self.assertIn("pool members do not match confirmed serials", joined)

    def test_create_rolls_back_pool_on_any_failure(self) -> None:
        """建池后的任何失败都必须回滚，不能留下占用磁盘的空池。

        回滚顺序必须是先删本次创建的虚拟磁盘、再删池：文档要求池里有虚拟
        磁盘时先删虚拟磁盘，否则拆池会失败并留下残池。
        """
        captured: list[str] = []

        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            captured.append(" ".join(argv))
            return 0, "", ""

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        backend.create_raid(device_paths=("disk1",), level="0", name="pool")
        joined = " ".join(captured)
        # finally 兜底 + 仅成功路径置位 $done，才覆盖异常中断的情形。
        self.assertIn("finally {", joined)
        self.assertIn("if (-not $done) {", joined)
        self.assertIn("Remove-VirtualDisk -InputObject $vd", joined)
        self.assertIn("Remove-StoragePool -InputObject $pool", joined)
        # 虚拟磁盘必须在池之前删除。
        self.assertLess(
            joined.index("Remove-VirtualDisk"), joined.index("Remove-StoragePool"),
        )
        self.assertIn("$done = $true", joined)
        self.assertIn("exit $failure", joined)

    def test_create_uses_explicit_statements(self) -> None:
        """catch/try 体内不得有"两条命令写在同一行而无分号"的片段。

        PowerShell 会把第二段当成第一条命令的参数，赋值不会执行，
        随后 ``exit`` 读到初始值 0，异常被当成成功。
        """
        captured: list[str] = []

        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            captured.append(argv[-1])
            return 0, "", ""

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        backend.create_raid(device_paths=("disk1",), level="0", name="pool")
        script = captured[-1]
        catch_body = script.split("} catch {", 1)[1].split("}", 1)[0]
        # catch 体只应有 Write-Error 一条语句（失败码在抛错点已设好）。
        self.assertNotIn("$failure = 1", catch_body)
        self.assertIn("Write-Error", catch_body)
        # 失败码在 throw 之前已经赋值，不依赖 catch 体补设。
        self.assertIn("$failure = 9;", script)
        self.assertIn("$failure = 8;", script)

    def test_create_accepts_confirmed_serials(self) -> None:
        """传入已确认序列号时必须作为权威输入嵌入脚本，不再按盘号反推。"""
        captured: list[str] = []

        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            captured.append(argv[-1])
            return 0, "", ""

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        backend.create_raid(
            device_paths=("disk1", "disk2"), level="1", name="pool",
            expected_serials=("SN-A", "SN-B"),
        )
        script = captured[-1]
        self.assertIn("$expectedSerials = @('SN-A', 'SN-B')", script)
        # 走期望序列号分支时按 SerialNumber 找盘，而不是按盘号。
        self.assertIn("Where-Object { [string]$_.SerialNumber -eq [string]$s }", script)

    def test_create_rejects_serial_count_mismatch(self) -> None:
        """期望序列号数量与设备数量不一致必须直接拒绝。"""
        from node_agent.services.system_storage.contracts import StorageError

        backend = WindowsStorageBackend(run=lambda *a: (0, "", ""), which=_which("powershell"))
        with self.assertRaises(StorageError) as ctx:
            backend.create_raid(
                device_paths=("disk1", "disk2"), level="1", name="pool",
                expected_serials=("SN-A",),
            )
        self.assertEqual(ctx.exception.code, "invalid_parameter")

    def test_create_failure_raises_raid_failed(self) -> None:
        """脚本返回非零必须抛 ``raid_failed``，不能当作成功。"""
        from node_agent.services.system_storage.contracts import StorageError

        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            return 9, "", "pool members do not match confirmed serials"

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        with self.assertRaises(StorageError) as ctx:
            backend.create_raid(device_paths=("disk1",), level="0", name="pool")
        self.assertEqual(ctx.exception.code, "raid_failed")

    def test_create_verifies_rollback_left_nothing_behind(self) -> None:
        """回滚后必须复查残留：压制了 ``Remove-*`` 的错误，就得更验一次。"""
        captured: list[str] = []

        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            captured.append(argv[-1])
            return 0, "", ""

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        backend.create_raid(device_paths=("disk1",), level="0", name="pool")
        script = captured[-1]
        self.assertIn("$leftPools = @(Get-StoragePool -FriendlyName", script)
        self.assertIn("$leftDisks = @(Get-VirtualDisk -FriendlyName", script)
        self.assertIn("$failure = 10", script)
        # 复查必须在两个 Remove-* 之后，否则查的是回滚前的状态。
        self.assertLess(script.index("Remove-StoragePool"), script.index("$leftPools"))
        self.assertLess(script.index("Remove-VirtualDisk"), script.index("$leftDisks"))

    def test_create_verify_queries_fail_closed(self) -> None:
        """复查查询必须 ``-ErrorAction Stop``：查询失败与"无残留"不能混同。

        用 ``SilentlyContinue`` 只判数组长度时，枚举报错（存储服务不可用、
        权限丢失）输出空数组，与"确实没有残留"无法区分——一次清理失败会被
        报成普通 ``raid_failed``，运维不知道盘可能还被占着。
        """
        captured: list[str] = []

        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            captured.append(argv[-1])
            return 0, "", ""

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        backend.create_raid(device_paths=("disk1",), level="0", name="pool")
        script = captured[-1]
        # 两条复查都必须带 Stop，且在各自的 try 里把失败标记出来。
        for cmdlet in ("Get-StoragePool -FriendlyName", "Get-VirtualDisk -FriendlyName"):
            segment = script.split(cmdlet, 1)[1]
            self.assertIn("-ErrorAction Stop", segment.split(";", 1)[0])
        self.assertIn("$verifyFailed = $true", script)
        self.assertIn("rollback verify failed (pools)", script)
        self.assertIn("rollback verify failed (virtualdisks)", script)
        # 查询失败必须也落到失败码 10。
        verify_block = script.split("if ($verifyFailed)", 1)[1]
        self.assertIn("$failure = 10", verify_block.split("elseif", 1)[0])

    def test_create_reports_cleanup_failure_separately(self) -> None:
        """回滚留下残留必须报 ``raid_cleanup_failed``，不能混成普通失败。

        两者对运维的含义完全不同：前者磁盘仍被占用、重试前要手工拆池；
        后者磁盘已释放、可以直接重试。
        """
        from node_agent.services.system_storage.contracts import StorageError

        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            return 10, "", "rollback left residual objects: pools=1 virtualdisks=0"

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        with self.assertRaises(StorageError) as ctx:
            backend.create_raid(device_paths=("disk1",), level="0", name="pool")
        self.assertEqual(ctx.exception.code, "raid_cleanup_failed")
        self.assertIn("pools=1", str(ctx.exception.raw_summary))

    def test_create_does_not_exit_inside_try_block(self) -> None:
        """``exit`` 不能出现在 try 体内：它绕过 finally 的回滚语义。"""
        captured: list[str] = []

        def run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
            captured.append(" ".join(argv))
            return 0, "", ""

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        backend.create_raid(device_paths=("disk1",), level="0", name="pool")
        joined = " ".join(captured)
        try_body = joined.split("try {", 1)[1].split("} catch", 1)[0]
        self.assertNotIn("exit ", try_body)


if __name__ == "__main__":
    unittest.main()


class SmbReadOnlyTests(unittest.TestCase):
    """``read_only`` 必须真的施加到挂载，或明确拒绝——不能只回报。

    审查者复现：Windows 与 macOS 都回报 ``read_only=true``，生成的命令却
    没有任何只读约束，调用方会以为挂载只读而放心写入。
    """

    def test_windows_rejects_read_only_smb(self) -> None:
        """``New-SmbMapping`` 没有只读参数：必须拒绝，不能假报。"""
        from node_agent.services.system_storage.contracts import StorageError

        captured: list[str] = []

        def run(argv, timeout):
            captured.append(" ".join(argv))
            return 0, "", ""

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        with self.assertRaises(StorageError) as ctx:
            backend.connect_smb(
                share="\\\\server\\share", target="Z:", username="alice",
                password="x", domain="", read_only=True,
            )
        self.assertEqual(ctx.exception.code, "unsupported_on_platform")
        self.assertEqual(captured, [], "只读请求不应真的建立可写映射")

    def test_windows_read_write_mapping_reports_read_only_false(self) -> None:
        """可写映射必须如实回报 ``read_only=False``。"""
        captured: list[str] = []

        def run(argv, timeout):
            captured.append(" ".join(argv))
            return 0, "", ""

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        result = backend.connect_smb(
            share="\\\\server\\share", target="Z:", username="alice",
            password="x", domain="", read_only=False,
        )
        self.assertFalse(result["read_only"])
        self.assertIn("New-SmbMapping", captured[0])

    def test_macos_applies_rdonly_option(self) -> None:
        """macOS 只读 SMB 必须在命令里带 ``-o rdonly``。"""
        captured: list[tuple[str, ...]] = []

        def run(argv, timeout):
            captured.append(tuple(argv))
            return 0, "", ""

        backend = MacosStorageBackend(run=run, which=_which("mount"))
        result = backend.connect_smb(
            share="\\\\server\\share", target="/Volumes/smb", username="alice",
            password="", domain="", read_only=True,
        )
        self.assertTrue(result["read_only"])
        argv = captured[0]
        self.assertIn("-o", argv)
        self.assertEqual(argv[argv.index("-o") + 1], "rdonly")

    def test_macos_read_write_has_no_rdonly(self) -> None:
        captured: list[tuple[str, ...]] = []

        def run(argv, timeout):
            captured.append(tuple(argv))
            return 0, "", ""

        backend = MacosStorageBackend(run=run, which=_which("mount"))
        backend.connect_smb(
            share="\\\\server\\share", target="/Volumes/smb", username="alice",
            password="", domain="", read_only=False,
        )
        self.assertNotIn("rdonly", captured[0])


class WindowsCapabilityTests(unittest.TestCase):
    """分区能力必须按**操作**分别判定必需 cmdlet。

    审查者模拟只有 ``New-Partition`` 的系统：能力里仍出现
    ``delete_partition``，面板放出删除按钮、执行时才失败。
    """

    def _capability(self, cmdlets: str, *, elevated: bool = True):
        def run(argv, timeout):
            return 0, cmdlets, ""

        backend = WindowsStorageBackend(run=run, which=_which("powershell"))
        backend._elevated = lambda: elevated  # noqa: SLF001 - 绕过真实提权探测
        return backend.capabilities()

    def test_only_new_partition_does_not_claim_delete(self) -> None:
        capability = self._capability(
            "Get-Disk Get-Partition Get-Volume New-Partition",
        )
        self.assertIn("create_partition", capability.device_operations)
        self.assertNotIn(
            "delete_partition", capability.device_operations,
            "只有 New-Partition 却宣告了 delete_partition",
        )

    def test_only_remove_partition_does_not_claim_create(self) -> None:
        capability = self._capability(
            "Get-Disk Get-Partition Get-Volume Remove-Partition",
        )
        self.assertIn("delete_partition", capability.device_operations)
        self.assertNotIn("create_partition", capability.device_operations)

    def test_both_cmdlets_claim_both_operations(self) -> None:
        capability = self._capability(
            "Get-Disk Get-Partition Get-Volume New-Partition Remove-Partition",
        )
        self.assertIn("create_partition", capability.device_operations)
        self.assertIn("delete_partition", capability.device_operations)

    def test_non_elevated_claims_no_partition_operations(self) -> None:
        capability = self._capability(
            "Get-Disk Get-Partition Get-Volume New-Partition Remove-Partition",
            elevated=False,
        )
        self.assertNotIn("create_partition", capability.device_operations)
        self.assertNotIn("delete_partition", capability.device_operations)
