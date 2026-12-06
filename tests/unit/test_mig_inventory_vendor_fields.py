"""MIG/加速器清单协议层的厂商字段正反向测试。

覆盖 ``parse_mig_inventory`` 对新增可选字段的处理，以及非 NVIDIA 设备
``mig_mode`` 允许空串的语义。
"""
from __future__ import annotations

import unittest

from node_agent.protocol.parsers import parse_mig_inventory


def _payload(**gpu_overrides: object) -> dict[str, object]:
    """构造最小合法清单，按需覆盖 gpu 层字段。"""
    gpu: dict[str, object] = {
        "gpu_uuid": "TCA24619050501",
        "gpu_index": 0,
        "name": "Hygon DCU BW",
        "mig_mode": "",
        "memory_total_mib": 65520,
        "slices": [],
    }
    gpu.update(gpu_overrides)
    return {"node_uuid": "node-dcu", "timestamp": 1710000000, "gpus": [gpu]}


class VendorMetadataForwardTests(unittest.TestCase):
    def test_parses_all_vendor_fields(self) -> None:
        parsed = parse_mig_inventory(_payload(
            vendor="Hygon",
            accelerator_backend="hip",
            architecture="BW",
            generation="BW",
            sdk_family="dtk",
            sdk_version="1.24.0",
            compute_capability="0x6320",
            driver_version="6.3.31-V1.5.0a",
        ))
        gpu = parsed.gpus[0]
        self.assertEqual(gpu.vendor, "Hygon")
        self.assertEqual(gpu.accelerator_backend, "hip")
        self.assertEqual(gpu.architecture, "BW")
        self.assertEqual(gpu.generation, "BW")
        self.assertEqual(gpu.sdk_family, "dtk")
        self.assertEqual(gpu.sdk_version, "1.24.0")
        self.assertEqual(gpu.compute_capability, "0x6320")
        self.assertEqual(gpu.driver_version, "6.3.31-V1.5.0a")

    def test_missing_vendor_fields_default_to_empty_string(self) -> None:
        gpu = parse_mig_inventory(_payload()).gpus[0]
        self.assertEqual(gpu.vendor, "")
        self.assertEqual(gpu.accelerator_backend, "")
        self.assertEqual(gpu.architecture, "")
        self.assertEqual(gpu.driver_version, "")

    def test_vendor_fields_are_trimmed(self) -> None:
        """首尾空白被去掉，与宿主 value.strip() 语义一致。"""
        gpu = parse_mig_inventory(_payload(vendor="  Hygon  ")).gpus[0]
        self.assertEqual(gpu.vendor, "Hygon")

    def test_whitespace_only_vendor_field_becomes_empty(self) -> None:
        gpu = parse_mig_inventory(_payload(architecture="   ")).gpus[0]
        self.assertEqual(gpu.architecture, "")


class VendorMetadataRejectTests(unittest.TestCase):
    def test_rejects_non_string_vendor(self) -> None:
        with self.assertRaises(ValueError):
            parse_mig_inventory(_payload(vendor=42))

    def test_rejects_overlong_vendor_field(self) -> None:
        with self.assertRaises(ValueError):
            parse_mig_inventory(_payload(architecture="x" * 65))

    def test_accepts_field_at_length_limit(self) -> None:
        gpu = parse_mig_inventory(_payload(architecture="x" * 64)).gpus[0]
        self.assertEqual(len(gpu.architecture), 64)

    def test_rejects_unknown_field(self) -> None:
        with self.assertRaises(ValueError):
            parse_mig_inventory(_payload(unexpected="x"))

    def test_rejects_null_vendor_value_typed_field(self) -> None:
        """显式 null 视为缺省，不报错但落为空串。"""
        gpu = parse_mig_inventory(_payload(sdk_version=None)).gpus[0]
        self.assertEqual(gpu.sdk_version, "")


class MigModeSemanticsTests(unittest.TestCase):
    def test_accepts_empty_mig_mode_for_non_nvidia_devices(self) -> None:
        """海光 DCU 与 AMD 没有 MIG 概念，空串必须被接受。"""
        gpu = parse_mig_inventory(_payload(mig_mode="")).gpus[0]
        self.assertEqual(gpu.mig_mode, "")

    def test_accepts_enabled_and_disabled(self) -> None:
        for value in ("enabled", "disabled"):
            gpu = parse_mig_inventory(_payload(mig_mode=value)).gpus[0]
            self.assertEqual(gpu.mig_mode, value)

    def test_normalizes_case_and_whitespace(self) -> None:
        gpu = parse_mig_inventory(_payload(mig_mode="  Enabled ")).gpus[0]
        self.assertEqual(gpu.mig_mode, "enabled")

    def test_rejects_unknown_mig_mode_value(self) -> None:
        with self.assertRaises(ValueError):
            parse_mig_inventory(_payload(mig_mode="partial"))

    def test_rejects_missing_mig_mode_key(self) -> None:
        """键本身必须存在，缺失与空串不能混为一谈。"""
        payload = _payload()
        del payload["gpus"][0]["mig_mode"]  # type: ignore[index]
        with self.assertRaises(ValueError):
            parse_mig_inventory(payload)

    def test_rejects_non_string_mig_mode(self) -> None:
        with self.assertRaises(ValueError):
            parse_mig_inventory(_payload(mig_mode=1))


if __name__ == "__main__":
    unittest.main()