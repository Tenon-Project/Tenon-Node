"""存储契约的双向测试：合法输入被接受，越界输入被拒。"""
from __future__ import annotations

import unittest

from node_agent.services.system_storage.contracts import (
    ALL_OPERATIONS,
    DESTRUCTIVE_OPERATIONS,
    READ_OPERATIONS,
    REVERSIBLE_OPERATIONS,
    StorageError,
    StorageOperation,
    bounded_bool,
    bounded_int,
    device_path,
    filesystem_name,
    fingerprint_for,
    mount_point,
    nfs_export,
    share_unc,
)


class StorageOperationParseTests(unittest.TestCase):
    def test_read_operation_parses_with_empty_payload(self) -> None:
        operation = StorageOperation.parse({
            "request_id": "req-1",
            "operation": "inventory",
            "tier": "a_read",
            "payload": {},
        })
        self.assertEqual(operation.tier, "a_read")
        self.assertEqual(operation.payload, {})

    def test_missing_payload_defaults_to_empty_dict(self) -> None:
        operation = StorageOperation.parse({
            "request_id": "req-1",
            "operation": "health",
            "tier": "a_read",
        })
        self.assertEqual(operation.payload, {})

    def test_tier_cannot_be_downgraded_by_client(self) -> None:
        with self.assertRaises(StorageError) as ctx:
            StorageOperation.parse({
                "request_id": "req-1",
                "operation": "format_device",
                "tier": "b_reversible",
                "payload": {},
            })
        self.assertEqual(ctx.exception.code, "invalid_parameter")

    def test_tier_cannot_be_upgraded_either(self) -> None:
        with self.assertRaises(StorageError):
            StorageOperation.parse({
                "request_id": "req-1",
                "operation": "mount_device",
                "tier": "c_destructive",
                "payload": {},
            })

    def test_unknown_operation_rejected(self) -> None:
        with self.assertRaises(StorageError):
            StorageOperation.parse({
                "request_id": "req-1",
                "operation": "exec_shell",
                "tier": "a_read",
                "payload": {},
            })

    def test_unknown_top_level_field_rejected(self) -> None:
        with self.assertRaises(StorageError):
            StorageOperation.parse({
                "request_id": "req-1",
                "operation": "inventory",
                "tier": "a_read",
                "payload": {},
                "argv": ["rm", "-rf", "/"],
            })

    def test_unknown_payload_field_rejected(self) -> None:
        with self.assertRaises(StorageError):
            StorageOperation.parse({
                "request_id": "req-1",
                "operation": "mount_device",
                "tier": "b_reversible",
                "payload": {"device_fingerprint": "abc", "mount_point": "/mnt/x", "command": "rm -rf /"},
            })

    def test_request_id_required(self) -> None:
        with self.assertRaises(StorageError):
            StorageOperation.parse({"operation": "inventory", "tier": "a_read", "payload": {}})

    def test_every_operation_has_exactly_one_tier(self) -> None:
        read = set(READ_OPERATIONS)
        reversible = set(REVERSIBLE_OPERATIONS)
        destructive = set(DESTRUCTIVE_OPERATIONS)
        self.assertEqual(read | reversible | destructive, set(ALL_OPERATIONS))
        self.assertFalse(read & reversible)
        self.assertFalse(read & destructive)
        self.assertFalse(reversible & destructive)


class FieldValidationTests(unittest.TestCase):
    def test_device_path_accepts_linux_and_macos_forms(self) -> None:
        self.assertEqual(device_path("/dev/sda"), "/dev/sda")
        self.assertEqual(device_path("/dev/nvme0n1"), "/dev/nvme0n1")
        self.assertEqual(device_path("/dev/disk2s1"), "/dev/disk2s1")

    def test_device_path_rejects_traversal_and_relative(self) -> None:
        for value in ("/dev/../etc/passwd", "dev/sda", "/etc/passwd", "/dev/sda\x00", "/dev/"):
            with self.subTest(value=value):
                with self.assertRaises(StorageError):
                    device_path(value)

    def test_mount_point_requires_allowed_prefix(self) -> None:
        self.assertEqual(mount_point("/mnt/data"), "/mnt/data")
        self.assertEqual(mount_point("/data/vol1/"), "/data/vol1")
        for value in ("/", "/etc", "/root", "mnt/data", "/mnt/../etc"):
            with self.subTest(value=value):
                with self.assertRaises(StorageError):
                    mount_point(value)

    def test_bool_is_strict(self) -> None:
        self.assertTrue(bounded_bool(True, "x"))
        self.assertFalse(bounded_bool(False, "x"))
        self.assertFalse(bounded_bool(None, "x"))
        # 字符串 "false" 是真值，绝不能当 False 用。
        with self.assertRaises(StorageError):
            bounded_bool("false", "x")

    def test_int_rejects_bool_and_out_of_range(self) -> None:
        self.assertEqual(bounded_int(5, "x", minimum=1, maximum=10), 5)
        for value in (True, 0, 11, "5", 1.5):
            with self.subTest(value=value):
                with self.assertRaises(StorageError):
                    bounded_int(value, "x", minimum=1, maximum=10)

    def test_filesystem_is_closed_set(self) -> None:
        self.assertEqual(filesystem_name("ext4", "linux"), "ext4")
        self.assertEqual(filesystem_name("NTFS", "windows"), "NTFS")
        for value in ("vfat", "ntfs", "ext4; rm -rf /", ""):
            with self.subTest(value=value):
                with self.assertRaises(StorageError):
                    filesystem_name(value, "linux")

    def test_share_requires_unc_form(self) -> None:
        self.assertEqual(share_unc("\\\\server\\share"), "\\\\server\\share")
        for value in ("server/share", "\\\\server", "\\\\server\\share name", "\\\\server\\..\\x"):
            with self.subTest(value=value):
                with self.assertRaises(StorageError):
                    share_unc(value)

    def test_nfs_export_must_be_absolute(self) -> None:
        self.assertEqual(nfs_export("/exports/data"), "/exports/data")
        for value in ("exports/data", "/exports/../etc"):
            with self.subTest(value=value):
                with self.assertRaises(StorageError):
                    nfs_export(value)

    def test_fingerprint_prefers_wwn_then_serial(self) -> None:
        first = fingerprint_for(serial="S1", model="M1", wwn="W1")
        second = fingerprint_for(serial="S1", model="M1", wwn="W1")
        self.assertEqual(first, second)
        self.assertEqual(len(first), 32)
        self.assertNotEqual(first, fingerprint_for(serial="S2", model="M1", wwn="W1"))
        self.assertEqual(fingerprint_for(serial="", model="", wwn=""), "")


if __name__ == "__main__":
    unittest.main()


class PanelDownlinkShapeTests(unittest.TestCase):
    """面板真实下发形状必须被节点接受。

    审查者把真实下发 payload 交给 ``StorageOperation.parse``，分区两项都被
    拒成 ``invalid_parameter``（未知字段 ``confirmation``）——审批通过的操作
    反而永远执行不了。这类断链只能靠"按面板形状构造"的契约测试发现。
    """

    def test_every_destructive_operation_accepts_confirmation(self) -> None:
        """每个 C 档操作都必须接受面板固定附带的 ``confirmation``。"""
        payloads: dict[str, dict[str, object]] = {
            "create_partition": {
                "device_fingerprint": "fp-1", "size_bytes": 1024,
                "label": "data", "partition_table": "gpt", "confirmation": "abc123",
            },
            "delete_partition": {
                "device_fingerprint": "fp-1", "partition_number": 2, "confirmation": "abc123",
            },
            "format_device": {
                "device_fingerprint": "fp-1", "filesystem": "ext4", "label": "x",
                "confirmation": "abc123",
            },
            "create_raid": {
                "device_fingerprints": ["fp-1"], "level": "1", "name": "md0",
                "confirmation": "MD0000", "resolved_unique_id": "uid-1",
            },
            "destroy_raid": {"name": "md0", "confirmation": "MD0000", "resolved_unique_id": "uid-1"},
            "create_zpool": {
                "device_fingerprints": ["fp-1"], "name": "tank", "raid_level": "mirror",
                "confirmation": "TANK00", "resolved_unique_id": "uid-1",
            },
            "destroy_zpool": {"name": "tank", "confirmation": "TANK00", "resolved_unique_id": "uid-1"},
        }
        self.assertEqual(
            set(payloads), set(DESTRUCTIVE_OPERATIONS),
            "新增 C 档操作时必须在这里补一条真实下发形状",
        )
        for operation, payload in payloads.items():
            with self.subTest(operation=operation):
                parsed = StorageOperation.parse({
                    "request_id": "req-1",
                    "operation": operation,
                    "tier": "c_destructive",
                    "payload": payload,
                })
                self.assertEqual(parsed.payload["confirmation"], payload["confirmation"])

    def test_unknown_field_still_rejected_after_adding_confirmation(self) -> None:
        """补字段不能放宽闭集：真未知字段仍要拒。"""
        with self.assertRaises(StorageError) as ctx:
            StorageOperation.parse({
                "request_id": "req-1",
                "operation": "create_partition",
                "tier": "c_destructive",
                "payload": {
                    "device_fingerprint": "fp-1", "size_bytes": 1024,
                    "label": "data", "partition_table": "gpt",
                    "confirmation": "abc123", "injected": "x",
                },
            })
        self.assertEqual(ctx.exception.code, "invalid_parameter")
