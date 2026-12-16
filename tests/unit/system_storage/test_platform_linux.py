"""Linux 存储后端测试：固定 argv、缺失工具降级、健康解析与凭据不外泄。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from node_agent.services.system_storage.contracts import StorageError
from node_agent.services.system_storage.platform_linux import LinuxStorageBackend


_LSBLK_SAMPLE = {
    "blockdevices": [
        {
            "name": "sda",
            "model": "Samsung SSD 870",
            "serial": "S6PENX0T123456",
            "size": 1000204886016,
            "rota": 0,
            "tran": "sata",
            "type": "disk",
            "fstype": None,
            "mountpoint": None,
            "wwn": "0x5002538e40a1b2c3",
            "pkname": None,
            "children": [
                {
                    "name": "sda1",
                    "size": 536870912000,
                    "fstype": "ext4",
                    "mountpoint": "/",
                    "type": "part",
                }
            ],
        },
        {
            "name": "loop0",
            "model": None,
            "serial": None,
            "size": 2147483648,
            "rota": 0,
            "tran": None,
            "type": "loop",
            "fstype": None,
            "mountpoint": None,
            "wwn": None,
            "pkname": None,
        },
    ]
}

_SMART_SAMPLE = {
    "smart_status": {"passed": True},
    "temperature": {"current": 38},
    "power_on_time": {"hours": 12345},
    "model_name": "Samsung SSD 870",
    "serial_number": "S6PENX0T123456",
    "ata_smart_attributes": {
        "table": [
            {"id": 5, "value": 100, "raw": {"value": 0}},
        ]
    },
}


class _Runner:
    """按 argv 前缀返回预设输出的替身，同时记录所有调用。"""

    def __init__(self, responses: dict[str, tuple[int, str, str]]) -> None:
        self._responses = responses
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
        self.calls.append(argv)
        for prefix, response in self._responses.items():
            if argv[0] == prefix:
                return response
        return 127, "", "not found"


def _which_available(*names: str):
    available = set(names)

    def which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in available else None

    return which


class CapabilityTests(unittest.TestCase):
    def test_missing_tools_reported_as_reasons_not_faked(self) -> None:
        backend = LinuxStorageBackend(run=_Runner({}), which=_which_available())
        capability = backend.capabilities()
        self.assertEqual(capability.device_backend, "")
        self.assertIn("lsblk_unavailable", capability.reasons)
        self.assertIn("smart_health_unavailable", capability.reasons)
        self.assertIn("raid_backend_not_detected", capability.reasons)
        self.assertEqual(capability.device_operations, ())
        self.assertNotIn("format_device", capability.device_operations)

    def test_non_root_cannot_offer_destructive_operations(self) -> None:
        backend = LinuxStorageBackend(
            run=_Runner({}),
            which=_which_available("lsblk", "smartctl", "mdadm", "mount"),
        )
        with patch("os.geteuid", return_value=1000, create=True):
            capability = backend.capabilities()
        self.assertFalse(capability.elevated)
        self.assertIn("permission_denied", capability.reasons)
        self.assertNotIn("create_partition", capability.device_operations)
        self.assertNotIn("format_device", capability.device_operations)
        self.assertNotIn("destroy_raid", capability.raid_operations)

    def test_root_offers_destructive_operations(self) -> None:
        backend = LinuxStorageBackend(
            run=_Runner({}),
            which=_which_available("lsblk", "smartctl", "mdadm", "zpool", "mount"),
        )
        with patch("os.geteuid", return_value=0, create=True):
            capability = backend.capabilities()
        self.assertTrue(capability.elevated)
        self.assertIn("create_partition", capability.device_operations)
        self.assertIn("format_device", capability.device_operations)
        self.assertIn("create_raid", capability.raid_operations)
        self.assertIn("destroy_zpool", capability.raid_operations)


class CollectDevicesTests(unittest.TestCase):
    def test_devices_normalized_with_stable_fingerprint(self) -> None:
        runner = _Runner({"lsblk": (0, json.dumps(_LSBLK_SAMPLE), "")})
        backend = LinuxStorageBackend(run=runner, which=_which_available("lsblk"))
        devices, warnings = backend.collect_devices()
        self.assertEqual(len(devices), 2)
        disk = devices[0]
        self.assertEqual(disk["device_path"], "/dev/sda")
        self.assertTrue(disk["writable"])
        self.assertEqual(len(disk["fingerprint"]), 32)
        self.assertEqual(disk["partitions"][0]["mount_point"], "/")
        loop = devices[1]
        self.assertFalse(loop["writable"])
        self.assertIn("device_without_stable_identity:loop0", warnings)

    def test_lsblk_argv_is_fixed_and_read_only(self) -> None:
        runner = _Runner({"lsblk": (0, json.dumps(_LSBLK_SAMPLE), "")})
        backend = LinuxStorageBackend(run=runner, which=_which_available("lsblk"))
        backend.collect_devices()
        argv = runner.calls[0]
        self.assertEqual(argv[0], "lsblk")
        self.assertIn("-J", argv)
        self.assertIn("-b", argv)
        self.assertIsInstance(argv, tuple)

    def test_missing_lsblk_raises_backend_not_detected(self) -> None:
        backend = LinuxStorageBackend(run=_Runner({}), which=_which_available())
        with self.assertRaises(StorageError) as ctx:
            backend.collect_devices()
        self.assertEqual(ctx.exception.code, "backend_not_detected")

    def test_malformed_json_raises_collection_failed(self) -> None:
        backend = LinuxStorageBackend(
            run=_Runner({"lsblk": (0, "{not json", "")}),
            which=_which_available("lsblk"),
        )
        with self.assertRaises(StorageError) as ctx:
            backend.collect_devices()
        self.assertEqual(ctx.exception.code, "collection_failed")


class HealthTests(unittest.TestCase):
    def test_smartctl_output_parsed_into_closed_fields(self) -> None:
        runner = _Runner({"smartctl": (0, json.dumps(_SMART_SAMPLE), "")})
        backend = LinuxStorageBackend(run=runner, which=_which_available("smartctl"))
        samples, warnings = backend.collect_health(("/dev/sda",))
        self.assertEqual(len(samples), 1)
        sample = samples[0]
        self.assertEqual(sample["status"], "passed")
        self.assertEqual(sample["temperature_c"], 38)
        self.assertEqual(sample["power_on_hours"], 12345)
        self.assertEqual(sample["wear_level_percent"], 0)
        self.assertEqual(sample["reallocated_sectors"], 0)
        self.assertEqual(warnings, [])

    def test_missing_smartctl_yields_unknown_not_zero(self) -> None:
        backend = LinuxStorageBackend(run=_Runner({}), which=_which_available())
        samples, warnings = backend.collect_health(("/dev/sda",))
        self.assertEqual(samples[0]["status"], "unknown")
        self.assertIsNone(samples[0]["temperature_c"])
        self.assertIsNone(samples[0]["wear_level_percent"])
        self.assertTrue(warnings)

    def test_reallocated_sectors_escalate_to_warning(self) -> None:
        payload = json.loads(json.dumps(_SMART_SAMPLE))
        payload["ata_smart_attributes"]["table"][0]["raw"]["value"] = 8
        backend = LinuxStorageBackend(
            run=_Runner({"smartctl": (0, json.dumps(payload), "")}),
            which=_which_available("smartctl"),
        )
        samples, _ = backend.collect_health(("/dev/sda",))
        self.assertEqual(samples[0]["status"], "warning")
        self.assertEqual(samples[0]["reallocated_sectors"], 8)


class WriteOperationTests(unittest.TestCase):
    def test_format_uses_closed_filesystem_binary_only(self) -> None:
        runner = _Runner({"mkfs.ext4": (0, "", "")})
        backend = LinuxStorageBackend(run=runner, which=_which_available("mkfs.ext4"))
        backend.format_device(device_path="/dev/sdb1", filesystem="ext4", label="data")
        argv = runner.calls[0]
        self.assertEqual(argv[0], "mkfs.ext4")
        self.assertIn("-F", argv)
        self.assertIn("/dev/sdb1", argv)

    def test_unknown_filesystem_never_reaches_subprocess(self) -> None:
        runner = _Runner({})
        backend = LinuxStorageBackend(run=runner, which=_which_available("mkfs.ext4"))
        with self.assertRaises(StorageError):
            backend.format_device(device_path="/dev/sdb1", filesystem="ext4; rm -rf /", label="x")
        self.assertEqual(runner.calls, [])

    def test_missing_mkfs_binary_rejected_without_execution(self) -> None:
        runner = _Runner({})
        backend = LinuxStorageBackend(run=runner, which=_which_available())
        with self.assertRaises(StorageError) as ctx:
            backend.format_device(device_path="/dev/sdb1", filesystem="ext4", label="x")
        self.assertEqual(ctx.exception.code, "backend_not_detected")
        self.assertEqual(runner.calls, [])

    def test_mount_options_derived_from_bool_not_input(self) -> None:
        runner = _Runner({"mount": (0, "", "")})
        backend = LinuxStorageBackend(run=runner, which=_which_available("mount"))
        backend.mount_device("/dev/sdb1", "/mnt/data", read_only=True)
        argv = runner.calls[0]
        self.assertEqual(argv, ("mount", "-o", "ro", "/dev/sdb1", "/mnt/data"))

    def test_unmount_uses_fixed_argv(self) -> None:
        runner = _Runner({"umount": (0, "", "")})
        backend = LinuxStorageBackend(run=runner, which=_which_available("umount"))
        backend.unmount_device("/mnt/data")
        self.assertEqual(runner.calls[0], ("umount", "/mnt/data"))

    def test_smb_credentials_never_appear_in_argv(self) -> None:
        runner = _Runner({"mount": (0, "", "")})
        backend = LinuxStorageBackend(run=runner, which=_which_available("mount"))
        backend.connect_smb(
            share="\\\\server\\share",
            target="/mnt/smb",
            username="alice",
            password="s3cr3t-value",
            domain="WORKGROUP",
            read_only=True,
        )
        argv = runner.calls[0]
        joined = " ".join(argv)
        self.assertNotIn("s3cr3t-value", joined)
        self.assertNotIn("alice", joined)
        # 凭据文件路径必须通过 0600 临时文件传递，并在调用后清理。
        credential_option = [item for item in argv if item.startswith("credentials=")]
        self.assertEqual(len(credential_option), 1)
        credential_path = credential_option[0].split("=", 1)[1]
        self.assertFalse(Path(credential_path).exists())

    def test_smb_error_message_is_redacted(self) -> None:
        runner = _Runner({"mount": (32, "", "mount error: password=leaked-secret")})
        backend = LinuxStorageBackend(run=runner, which=_which_available("mount"))
        with self.assertRaises(StorageError) as ctx:
            backend.connect_smb(
                share="\\\\server\\share",
                target="/mnt/smb",
                username="alice",
                password="x",
                domain="",
                read_only=False,
            )
        self.assertNotIn("leaked-secret", ctx.exception.raw_summary)

    def test_create_partition_requires_sgdisk_or_parted(self) -> None:
        runner = _Runner({})
        backend = LinuxStorageBackend(run=runner, which=_which_available())
        with self.assertRaises(StorageError) as ctx:
            backend.create_partition(device_path="/dev/sdb", size_bytes=1024, label="", table_type="gpt")
        self.assertEqual(ctx.exception.code, "backend_not_detected")

    def test_create_partition_argv_contains_no_shell_metacharacters(self) -> None:
        runner = _Runner({"sgdisk": (0, "", "")})
        backend = LinuxStorageBackend(run=runner, which=_which_available("sgdisk"))
        backend.create_partition(device_path="/dev/sdb", size_bytes=1024 * 1024 * 100, label="", table_type="gpt")
        argv = runner.calls[0]
        self.assertEqual(argv[0], "sgdisk")
        for token in argv:
            self.assertNotIn(";", token)
            self.assertNotIn("&&", token)
            self.assertNotIn("|", token)


class MdadmArrayTests(unittest.TestCase):
    """md 阵列的标识与设备路径必须一致，成员不能为空。"""

    _SCAN = (
        0,
        "ARRAY /dev/md0 level=raid1 num-devices=2 devices=/dev/sdb1,/dev/sdc1\n"
        "ARRAY /dev/md1 metadata=1.2 name=host:data UUID=abc\n",
        "",
    )
    _DETAIL = (
        0,
        "/dev/md1:\n"
        "           Version : 1.2\n"
        "        Raid Level : raid1\n"
        "\n"
        "    Number   Major   Minor   RaidDevice State\n"
        "       0       8       17        0      active sync   /dev/sdb2\n"
        "       1       8       33        1      active sync   /dev/sdc2\n",
        "",
    )

    def test_scan_arrays_report_name_matching_device_path(self) -> None:
        """清单里的 name 必须能从设备路径直接还原（md0，而不是 /dev/md0）。"""
        runner = _Runner({"mdadm": self._SCAN})
        backend = LinuxStorageBackend(run=runner, which=_which_available("mdadm"))
        raids = backend.collect_raids()
        self.assertEqual([raid["name"] for raid in raids], ["md0", "md1"])

    def test_members_filled_from_detail_when_scan_omits_them(self) -> None:
        """--scan 不带 devices= 时必须回查 --detail 拿成员。"""
        runner = _DetailRunner(self._SCAN, self._DETAIL)
        backend = LinuxStorageBackend(run=runner, which=_which_available("mdadm"))
        raids = backend.collect_raids()
        md1 = next(raid for raid in raids if raid["name"] == "md1")
        self.assertEqual(tuple(md1["members"]), ("/dev/sdb2", "/dev/sdc2"))

    def test_destroy_raid_uses_exact_device_path(self) -> None:
        """``destroy_raid('md0')`` 必须执行 ``/dev/md0``，不能拼成 ``/dev/md/md0``。"""
        runner = _Runner({"mdadm": (0, "", "")})
        backend = LinuxStorageBackend(run=runner, which=_which_available("mdadm"))
        backend.destroy_raid(name="md0")
        self.assertEqual(runner.calls[0], ("mdadm", "--stop", "/dev/md0"))

    def test_destroy_raid_rejects_path_injection(self) -> None:
        runner = _Runner({"mdadm": (0, "", "")})
        backend = LinuxStorageBackend(run=runner, which=_which_available("mdadm"))
        with self.assertRaises(StorageError) as ctx:
            backend.destroy_raid(name="../../etc/passwd")
        self.assertEqual(ctx.exception.code, "invalid_parameter")
        self.assertEqual(runner.calls, [])

    def test_subdir_array_keeps_md_prefix(self) -> None:
        """``/dev/md/data`` 不能被折叠成 ``/dev/data``。

        取 basename 再回写会指向一个完全不同的块设备——这是破坏性操作里
        最危险的一类错位。
        """
        from node_agent.services.system_storage.platform_linux import (
            _md_array_name,
            _md_array_path,
        )

        self.assertEqual(_md_array_path("md/data"), "/dev/md/data")
        self.assertEqual(_md_array_path("/dev/md/data"), "/dev/md/data")
        self.assertEqual(_md_array_name("/dev/md/data"), "md/data")
        # 回写必须落回 /dev/md 命名空间，绝不能变成 /dev/mddata 或 /dev/data。
        self.assertEqual(_md_array_path(_md_array_name("/dev/md/data")), "/dev/md/data")
        self.assertNotEqual(_md_array_path(_md_array_name("/dev/md/data")), "/dev/data")

    def test_subdir_array_destroy_uses_correct_path(self) -> None:
        runner = _Runner({"mdadm": (0, "", "")})
        backend = LinuxStorageBackend(run=runner, which=_which_available("mdadm"))
        backend.destroy_raid(name="md/data")
        self.assertEqual(runner.calls[0], ("mdadm", "--stop", "/dev/md/data"))

    def test_detail_target_for_subdir_array(self) -> None:
        runner = _Runner({"mdadm": (0, "", "")})
        backend = LinuxStorageBackend(run=runner, which=_which_available("mdadm"))
        backend._mdadm_members("/dev/md/data")  # noqa: SLF001
        self.assertEqual(runner.calls[0], ("mdadm", "--detail", "/dev/md/data"))

    def test_scan_continuation_lines_are_merged(self) -> None:
        """折行的 ARRAY 行必须合并，否则续行里的 devices= 会被丢掉。"""
        scan = (
            0,
            "ARRAY /dev/md0 level=raid1 num-devices=3\n"
            "   devices=/dev/sdb1,/dev/sdc1,\n"
            "   /dev/sdd1\n",
            "",
        )
        runner = _DetailRunner(scan, (0, "", ""))
        backend = LinuxStorageBackend(run=runner, which=_which_available("mdadm"))
        raids = backend.collect_raids()
        self.assertEqual(len(raids), 1)
        self.assertEqual(raids[0]["name"], "md0")
        self.assertEqual(
            tuple(raids[0]["members"]),
            ("/dev/sdb1", "/dev/sdc1", "/dev/sdd1"),
        )

    def test_mdadm_scan_rejects_unknown_dev_prefix(self) -> None:
        """``/dev/sdb`` 这类非 md 设备不能被当成阵列接受。"""
        from node_agent.services.system_storage.platform_linux import _md_array_path

        with self.assertRaises(StorageError):
            _md_array_path("/dev/sdb")
        with self.assertRaises(StorageError):
            _md_array_path("../../etc/passwd")


class _DetailRunner:
    """--scan 与 --detail 返回不同输出的替身。"""

    def __init__(self, scan: tuple[int, str, str], detail: tuple[int, str, str]) -> None:
        self._scan = scan
        self._detail = detail
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
        self.calls.append(argv)
        if "--scan" in argv:
            return self._scan
        if "--detail" in argv:
            return self._detail
        return 127, "", "not found"


class NetworkMountTests(unittest.TestCase):
    def test_network_mounts_filtered_from_mount_table(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            proc_mounts = Path(directory) / "mounts"
            proc_mounts.write_text(
                "/dev/sda1 / ext4 rw,relatime 0 0\n"
                "//server/share /mnt/smb cifs rw,vers=3.0 0 0\n"
                "10.0.0.1:/exports /mnt/nfs nfs4 rw 0 0\n",
                encoding="utf-8",
            )
            backend = LinuxStorageBackend(run=_Runner({}), which=_which_available("mount"))
            with patch.object(Path, "read_text", return_value=proc_mounts.read_text(encoding="utf-8")):
                mounts = backend.collect_network_mounts()
        kinds = sorted(item["kind"] for item in mounts)
        self.assertEqual(kinds, ["nfs", "smb"])


if __name__ == "__main__":
    unittest.main()
