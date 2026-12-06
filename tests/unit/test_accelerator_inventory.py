"""多厂商加速器静态清单采集的单元测试。

覆盖范围：
- 注册表顺序与去重语义（NVIDIA → Hygon → AMD）。
- 海光 DCU：真实 hy-smi 输出格式解析、UUID 回退链、字段透传。
- NVIDIA：计算能力到架构代号映射、缺失列容错。
- ROCm：仅收 GPU 类型，HCU 设备交给海光采集器。
- 失败隔离：单个采集器抛错不影响其余厂商。
- 安全：所有命令都是固定 argv，不接受 shell 拼接。
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from node_agent.services.accelerator_inventory import (
    AcceleratorDevice,
    collect_accelerators,
    registered_collectors,
)

# 以下样本来自真实海光 DCU 节点（hy-smi / rocminfo）的只读输出。
HY_SMI_PRODUCT = """
================================= System Management Interface ==================================
================================================================================================
HCU[0]\t\t: Card Series:\t\t BW
HCU[0]\t\t: Card Vendor:\t\t C-3000 IC Design Co., Ltd.
================================================================================================
"""

HY_SMI_PRODUCT_TWO_CARDS = """
HCU[0]\t\t: Card Series:\t\t BW
HCU[0]\t\t: Card Vendor:\t\t C-3000 IC Design Co., Ltd.
HCU[1]\t\t: Card Series:\t\t BW
HCU[1]\t\t: Card Vendor:\t\t C-3000 IC Design Co., Ltd.
"""

HY_SMI_MEMORY = """
HCU[0]\t\t: vram Total Memory (MiB): 65520
HCU[0]\t\t: vram Total Used Memory (MiB): 2
"""

HY_SMI_DEVICE = """
HCU[0]\t\t: Device ID: 0x6320
"""

HY_SMI_UNIQUE = """
HCU[0]\t\t\t: Unique ID: TCA24619050501
"""

HY_SMI_SERIAL = """
HCU[0]\t\t\t: Serial Number: 01-000206-07SCC2
"""

HY_SMI_DRIVER = "Driver Version: 6.3.31-V1.5.0a\n"

HY_SMI_VERSION = "Version 1.24.0 (Mar 23 2026 12:58:40 f983f5e26ce8d43542a5c35c53779d81a4856922)\n"

NVIDIA_CSV = "0, GPU-abc123, NVIDIA H100 80GB HBM3, 81559, 550.54.15, 9.0\n"

ROCMINFO_OUTPUT = """
=====================
HSA Agents
=====================
*******
Agent 1
*******
  Name:                    Hygon C86 (OPN:7581B)
  Device Type:             CPU
  Uuid:                    CPU-XX
*******
Agent 2
*******
  Name:                    gfx90a
  Uuid:                    GPU-DEADBEEF
  Marketing Name:          AMD Instinct MI250X
  Vendor Name:             AMD
  Device Type:             GPU
  Chip ID:                 29711(0x740f)
*******
Agent 3
*******
  Name:                    gfx936
  Uuid:                    GPU-0014ba8a5d7240e1
  Marketing Name:          BW
  Vendor Name:             C-3000
  Device Type:             HCU
  Chip ID:                 25376(0x6320)
"""


def hy_smi_runner(overrides: dict[str, str] | None = None):
    """构造按 hy-smi 子命令返回固定样本的执行器。"""

    samples = {
        "--showproductname": HY_SMI_PRODUCT,
        "--showmeminfo": HY_SMI_MEMORY,
        "-i": HY_SMI_DEVICE,
        "--showuniqueid": HY_SMI_UNIQUE,
        "--showserial": HY_SMI_SERIAL,
        "--showdriverversion": HY_SMI_DRIVER,
        "--version": HY_SMI_VERSION,
    }
    if overrides:
        samples.update(overrides)

    def run(argv):
        arguments = tuple(argv)
        for key, value in samples.items():
            if key in arguments:
                return value
        return ""

    return run


class CollectorRegistryTests(unittest.TestCase):
    def test_collectors_are_ordered_by_priority(self) -> None:
        """NVIDIA 有专用 SDK，排在通用 ROCm 探测之前；瑞芯微最后兜底。"""
        vendors = [spec.vendor for spec in registered_collectors()]
        self.assertEqual(vendors, ["NVIDIA", "Hygon", "AMD", "Rockchip"])

    def test_registry_is_frozen_after_import(self) -> None:
        """导入完成后不再接受新的采集器，防止运行期被动态追加。"""
        from node_agent.services import accelerator_inventory

        with self.assertRaises(RuntimeError):
            accelerator_inventory.register_collector(vendor="Late", priority=99)(lambda run: [])
        self.assertEqual(
            [spec.vendor for spec in registered_collectors()],
            ["NVIDIA", "Hygon", "AMD", "Rockchip"],
        )

    def test_collectors_receive_fixed_argv_only(self) -> None:
        """所有采集器只能以 argv 元组调用，不接受 shell 字符串。"""
        seen: list[tuple[str, ...]] = []

        def run(argv):
            seen.append(tuple(argv))
            return ""

        collect_accelerators(run)
        self.assertTrue(seen)
        for argv in seen:
            self.assertIsInstance(argv, tuple)
            self.assertTrue(all(isinstance(item, str) for item in argv))

    def test_failing_collector_does_not_block_other_vendors(self) -> None:
        """单个厂商抛错时其余厂商仍应上报。"""

        def run(argv):
            arguments = tuple(argv)
            if arguments[0] == "nvidia-smi":
                raise RuntimeError("driver exploded")
            if "--showproductname" in arguments:
                return HY_SMI_PRODUCT
            if "--showmeminfo" in arguments:
                return HY_SMI_MEMORY
            return ""

        devices = collect_accelerators(run)
        self.assertEqual([item["vendor"] for item in devices], ["Hygon"])


class HygonDcuCollectorTests(unittest.TestCase):
    def test_parses_real_hy_smi_output_into_structured_device(self) -> None:
        devices = collect_accelerators(hy_smi_runner())
        self.assertEqual(len(devices), 1)
        device = devices[0]
        self.assertEqual(device["gpu_uuid"], "TCA24619050501")
        self.assertEqual(device["vendor"], "Hygon")
        self.assertEqual(device["accelerator_backend"], "hip")
        self.assertEqual(device["architecture"], "BW")
        self.assertEqual(device["sdk_family"], "dtk")
        self.assertEqual(device["sdk_version"], "1.24.0")
        self.assertEqual(device["compute_capability"], "0x6320")
        self.assertEqual(device["driver_version"], "6.3.31-V1.5.0a")
        self.assertEqual(device["memory_total_mib"], 65520)
        self.assertEqual(device["mig_mode"], "")
        self.assertEqual(device["slices"], [])
        # 展示名必须是可读产品名，不能是 PCI 设计公司名。
        self.assertEqual(device["name"], "Hygon DCU BW")
        self.assertNotIn("C-3000", device["name"])

    def test_two_cards_get_distinct_identities(self) -> None:
        two_unique = "HCU[0]: Unique ID: TCA0001\nHCU[1]: Unique ID: TCA0002\n"
        devices = collect_accelerators(hy_smi_runner({
            "--showproductname": HY_SMI_PRODUCT_TWO_CARDS,
            "--showuniqueid": two_unique,
        }))
        identities = [item["gpu_uuid"] for item in devices if item["vendor"] == "Hygon"]
        self.assertEqual(identities, ["TCA0001", "TCA0002"])

    def test_identity_falls_back_to_serial_then_index(self) -> None:
        """unique id 缺失时回退序列号，两者都缺失时用索引占位。"""
        without_unique = collect_accelerators(hy_smi_runner({"--showuniqueid": ""}))
        self.assertEqual(
            [item["gpu_uuid"] for item in without_unique if item["vendor"] == "Hygon"],
            ["01-000206-07SCC2"],
        )
        without_identity = collect_accelerators(hy_smi_runner({
            "--showuniqueid": "",
            "--showserial": "",
        }))
        self.assertEqual(
            [item["gpu_uuid"] for item in without_identity if item["vendor"] == "Hygon"],
            ["hygon-dcu-0"],
        )

    def test_missing_memory_and_driver_only_drop_those_fields(self) -> None:
        """子命令缺失时仍应上报设备，只丢对应字段。"""
        devices = collect_accelerators(hy_smi_runner({
            "--showmeminfo": "",
            "--showdriverversion": "",
        }))
        dcu = [item for item in devices if item["vendor"] == "Hygon"]
        self.assertEqual(len(dcu), 1)
        self.assertEqual(dcu[0]["memory_total_mib"], 0)
        self.assertEqual(dcu[0]["driver_version"], "")
        self.assertEqual(dcu[0]["architecture"], "BW")

    def test_absent_hy_smi_yields_no_device(self) -> None:
        devices = collect_accelerators(lambda argv: "")
        self.assertEqual(devices, [])

    def test_hy_smi_falls_back_to_absolute_path(self) -> None:
        """hy-smi 未必在 PATH 中，应回退到 /opt/hyhal/bin/hy-smi。"""
        seen: list[str] = []

        def run(argv):
            arguments = tuple(argv)
            if "--showproductname" not in arguments:
                return ""
            seen.append(arguments[0])
            return HY_SMI_PRODUCT if arguments[0] == "/opt/hyhal/bin/hy-smi" else ""

        devices = collect_accelerators(run)
        self.assertIn("/opt/hyhal/bin/hy-smi", seen)
        self.assertTrue([item for item in devices if item["vendor"] == "Hygon"])

    def test_executable_is_resolved_once_not_per_subcommand(self) -> None:
        """可执行文件只探测一次，且探针输出被复用，不重复执行同一子命令。"""
        calls: list[tuple[str, ...]] = []

        def run(argv):
            arguments = tuple(argv)
            calls.append(arguments)
            if "--showproductname" in arguments:
                return HY_SMI_PRODUCT
            if "--showmeminfo" in arguments:
                return HY_SMI_MEMORY
            if "--showuniqueid" in arguments:
                return HY_SMI_UNIQUE
            return ""

        collect_accelerators(run)
        # PATH 命中时只执行一次型号查询：探针结果直接复用，不再重跑。
        product_calls = [c[0] for c in calls if "--showproductname" in c]
        self.assertEqual(product_calls, ["hy-smi"])
        # 后续子命令沿用同一个已解析的可执行文件。
        later = [c[0] for c in calls if "--showmeminfo" in c or "--showuniqueid" in c]
        self.assertTrue(later)
        self.assertTrue(all(item == "hy-smi" for item in later))

    def test_executable_fallback_still_queries_product_once(self) -> None:
        """PATH 未命中而回退绝对路径时，型号查询也只有成功的那一次。"""
        calls: list[tuple[str, ...]] = []

        def run(argv):
            arguments = tuple(argv)
            calls.append(arguments)
            if "--showproductname" not in arguments:
                return ""
            return HY_SMI_PRODUCT if arguments[0] == "/opt/hyhal/bin/hy-smi" else ""

        collect_accelerators(run)
        product_calls = [c[0] for c in calls if "--showproductname" in c]
        self.assertEqual(product_calls, ["hy-smi", "/opt/hyhal/bin/hy-smi"])


class NvidiaCollectorTests(unittest.TestCase):
    def test_maps_compute_capability_to_architecture(self) -> None:
        devices = collect_accelerators(lambda argv: NVIDIA_CSV if "--query-gpu=index,uuid,name,memory.total,driver_version,compute_cap" in " ".join(argv) else "")
        self.assertEqual(len(devices), 1)
        device = devices[0]
        self.assertEqual(device["vendor"], "NVIDIA")
        self.assertEqual(device["accelerator_backend"], "cuda")
        self.assertEqual(device["architecture"], "Hopper")
        self.assertEqual(device["compute_capability"], "9.0")
        self.assertEqual(device["memory_total_mib"], 81559)

    def test_unknown_compute_capability_leaves_architecture_empty(self) -> None:
        """未知计算能力不猜测架构名。"""
        csv_row = "0, GPU-x, NVIDIA Future, 1000, 1.0, 99.9\n"
        devices = collect_accelerators(lambda argv: csv_row if "nvidia-smi" in argv[0] else "")
        nvidia = [item for item in devices if item["vendor"] == "NVIDIA"]
        self.assertEqual(nvidia[0]["architecture"], "")

    def test_row_with_missing_columns_is_skipped(self) -> None:
        devices = collect_accelerators(lambda argv: "0, GPU-x, name\n" if "nvidia-smi" in argv[0] else "")
        self.assertEqual(devices, [])


class RocmCollectorTests(unittest.TestCase):
    def test_only_gpu_agents_are_collected(self) -> None:
        """CPU 与 HCU agent 不出现在 ROCm 结果里。"""
        devices = collect_accelerators(lambda argv: ROCMINFO_OUTPUT if argv[0] == "rocminfo" else "")
        self.assertEqual(len(devices), 1)
        device = devices[0]
        self.assertEqual(device["gpu_uuid"], "GPU-DEADBEEF")
        self.assertEqual(device["vendor"], "AMD")
        self.assertEqual(device["accelerator_backend"], "rocm")
        self.assertEqual(device["architecture"], "gfx90a")
        self.assertEqual(device["name"], "AMD Instinct MI250X")


class DeduplicationTests(unittest.TestCase):
    def test_repeated_identity_from_two_vendors_is_reported_once(self) -> None:
        """同一 gpu_uuid 被两个厂商采集器命中时，只保留优先级更高的首个结果。

        NVIDIA 采集器返回 GPU-dup 后，海光采集器返回同一个标识，最终只应出现一次。
        """
        duplicate = "GPU-dup"
        both = (
            "0, GPU-dup, NVIDIA H100, 81559, 550.54.15, 9.0\n"
        )

        def run(argv):
            arguments = tuple(argv)
            if arguments[0] == "nvidia-smi":
                return both
            if "--showuniqueid" in arguments:
                return f"HCU[0]: Unique ID: {duplicate}\n"
            if "--showproductname" in arguments:
                return HY_SMI_PRODUCT
            return ""

        devices = collect_accelerators(run)
        matching = [item for item in devices if item["gpu_uuid"] == duplicate]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["vendor"], "NVIDIA")

    def test_empty_identity_is_dropped(self) -> None:
        """标识为空时不产出占位设备。"""
        devices = collect_accelerators(lambda argv: "")
        self.assertEqual(devices, [])


class PayloadBoundsTests(unittest.TestCase):
    def test_long_text_is_truncated_to_declared_maximum(self) -> None:
        device = AcceleratorDevice(
            accelerator_id="x" * 500,
            index=0,
            name="n" * 500,
            vendor="Hygon",
            accelerator_backend="hip",
            architecture="a" * 500,
        )
        payload = device.to_payload()
        self.assertEqual(len(payload["gpu_uuid"]), 128)
        self.assertEqual(len(payload["name"]), 120)
        self.assertEqual(len(payload["architecture"]), 64)

    def test_invalid_memory_falls_back_to_zero(self) -> None:
        device = AcceleratorDevice(
            accelerator_id="x", index=0, name="n", vendor="Hygon",
            accelerator_backend="hip", memory_total_mib="not-a-number",
        )
        self.assertEqual(device.to_payload()["memory_total_mib"], 0)

    def test_float_memory_is_truncated_not_zeroed(self) -> None:
        """nvidia-smi 某些版本返回 ``81559.0``，不能因此把显存降级为 0。"""
        for raw in ("81559.0", 81559.0, " 81559 "):
            device = AcceleratorDevice(
                accelerator_id="x", index=0, name="n", vendor="NVIDIA",
                accelerator_backend="cuda", memory_total_mib=raw,
            )
            self.assertEqual(device.to_payload()["memory_total_mib"], 81559)

    def test_non_finite_memory_is_zeroed(self) -> None:
        for raw in ("nan", "inf", "-inf"):
            device = AcceleratorDevice(
                accelerator_id="x", index=0, name="n", vendor="Hygon",
                accelerator_backend="hip", memory_total_mib=raw,
            )
            self.assertEqual(device.to_payload()["memory_total_mib"], 0)

    def test_negative_memory_is_clamped_to_zero(self) -> None:
        device = AcceleratorDevice(
            accelerator_id="x", index=0, name="n", vendor="Hygon",
            accelerator_backend="hip", memory_total_mib="-1024",
        )
        self.assertEqual(device.to_payload()["memory_total_mib"], 0)


class RockchipNpuCollectorTests(unittest.TestCase):
    """瑞芯微 RKNPU 静态清单采集。

    该平台没有可用的清单查询命令，全部信息来自伪文件系统，因此用
    ``unittest.mock.patch`` 替换模块内的探测函数，样本取自真实开发板
    （Orange Pi CM4 / RK3566）。
    """

    def _collect(self, *, soc="rockchip,rk3566-orangepi-cm4",
                 driver="0.8.8", rknn="1.4.0", module_present=True):
        """以固定探测结果执行采集器，返回 payload 列表。"""
        from node_agent.services import accelerator_inventory as module

        with patch.object(module, "os") as os_mock, patch.object(
            module, "_probe_text", side_effect=lambda path, maximum=4096: {
                module._ROCKCHIP_RKNPU_DRIVER_VERSION_PATH: driver,
                f"{module._ROCKCHIP_DEVICE_TREE_ROOT}/compatible": soc,
            }.get(path, ""),
        ), patch.object(module, "_probe_rknn_runtime_version", return_value=rknn):
            os_mock.path.isdir.return_value = module_present
            devices = module._rockchip_npu_devices(lambda argv: "")
        return [device.to_payload() for device in devices]

    def test_single_npu_reports_one_device(self) -> None:
        """RK3566 的 NPU 必须只上报一台设备，且元数据完整。"""
        devices = self._collect()
        self.assertEqual(len(devices), 1)
        device = devices[0]
        self.assertEqual(device["vendor"], "Rockchip")
        self.assertEqual(device["accelerator_backend"], "rknn")
        self.assertEqual(device["architecture"], "RK3566")
        self.assertEqual(device["generation"], "RK3566")
        self.assertEqual(device["name"], "Rockchip RK3566 NPU")
        self.assertEqual(device["sdk_family"], "rknn")
        self.assertEqual(device["sdk_version"], "1.4.0")
        self.assertEqual(device["driver_version"], "0.8.8")
        self.assertEqual(device["gpu_uuid"], "rockchip-npu-rk3566-0")
        self.assertEqual(device["gpu_index"], 0)

    def test_multi_core_soc_still_reports_one_device(self) -> None:
        """RK3588 的三个核心属于同一个 NPU IP 块，必须只上报一台设备。

        回归保护：曾把「核心数」当成「设备数」，在 RK3588 上伪造出
        ``-0/-1/-2`` 三台 NPU，导致调度收到重复的物理索引。
        """
        devices = self._collect(soc="rockchip,rk3588")
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["gpu_uuid"], "rockchip-npu-rk3588-0")
        self.assertEqual(devices[0]["gpu_index"], 0)
        self.assertEqual(devices[0]["name"], "Rockchip RK3588 NPU")

    def test_npu_has_no_dedicated_memory(self) -> None:
        """NPU 与 CPU 共享系统内存，显存字段必须为 0 而不是虚构值。"""
        self.assertEqual(self._collect()[0]["memory_total_mib"], 0)

    def test_mig_fields_are_empty(self) -> None:
        """RKNPU 不支持 MIG，相关字段必须为空。"""
        device = self._collect()[0]
        self.assertEqual(device["mig_mode"], "")
        self.assertEqual(device["slices"], [])

    def test_absent_driver_module_yields_no_device(self) -> None:
        """没有加载 rknpu 模块的平台不得上报 NPU。"""
        self.assertEqual(self._collect(module_present=False), [])

    def test_missing_debugfs_driver_version_keeps_other_fields(self) -> None:
        """驱动版本读不到时只丢该字段，设备仍然上报。"""
        device = self._collect(driver="")[0]
        self.assertEqual(device["driver_version"], "")
        self.assertEqual(device["vendor"], "Rockchip")
        self.assertEqual(device["sdk_version"], "1.4.0")

    def test_unknown_soc_falls_back_to_generic_identity(self) -> None:
        """device-tree 无法识别 SoC 时用通用标识，不能产出空设备 id。"""
        devices = self._collect(soc="")
        self.assertEqual(devices[0]["gpu_uuid"], "rockchip-npu-soc-0")
        self.assertEqual(devices[0]["name"], "Rockchip NPU")
        self.assertEqual(devices[0]["architecture"], "")

    def test_compatible_entries_are_scanned_in_order(self) -> None:
        """compatible 多行时取第一个 rockchip,rkXXXX 条目。"""
        devices = self._collect(soc="rockchip,rk3588s-orangepi-5\0rockchip,rk3588")
        self.assertEqual(devices[0]["architecture"], "RK3588S")
        self.assertEqual(devices[0]["gpu_uuid"], "rockchip-npu-rk3588s-0")

    def test_rknn_version_is_parsed_from_runtime_library(self) -> None:
        """版本串解析必须容忍二进制前后噪声，并只取版本号部分。"""
        from node_agent.services.accelerator_inventory import _ROCKCHIP_RKNN_VERSION_RE

        raw = b"\x00\x01noise librknnrt version: 1.4.0\x00tail binary"
        match = _ROCKCHIP_RKNN_VERSION_RE.search(raw)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), b"1.4.0")

    def test_collector_ignores_command_runner(self) -> None:
        """该采集器不得依赖外部命令，传入会抛错的 runner 也要正常上报。"""
        from node_agent.services import accelerator_inventory as module

        def explode(argv):
            raise AssertionError(f"瑞芯微采集器不应执行外部命令: {argv}")

        with patch.object(module, "os") as os_mock, patch.object(
            module, "_probe_text", return_value="rockchip,rk3566",
        ), patch.object(module, "_probe_rknn_runtime_version", return_value="1.4.0"):
            os_mock.path.isdir.return_value = True
            devices = module._rockchip_npu_devices(explode)
        self.assertEqual(len(devices), 1)

    def test_collector_does_not_enumerate_devfreq(self) -> None:
        """设备数与 devfreq 目录无关；核心共用时钟，不是一个目录一台设备。"""
        from node_agent.services import accelerator_inventory as module

        with patch.object(module, "os") as os_mock, patch.object(
            module, "_probe_text", side_effect=lambda path, maximum=4096: (
                "rockchip,rk3588" if path.endswith("/compatible") else "0.8.8"
            ),
        ), patch.object(module, "_probe_rknn_runtime_version", return_value="1.4.0"):
            os_mock.path.isdir.return_value = True
            os_mock.listdir.return_value = [
                "fdc00000.npu", "fde40000.npu", "fde80000.npu",
            ]
            devices = module._rockchip_npu_devices(lambda argv: "")
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0].to_payload()["gpu_uuid"], "rockchip-npu-rk3588-0")


if __name__ == "__main__":
    unittest.main()