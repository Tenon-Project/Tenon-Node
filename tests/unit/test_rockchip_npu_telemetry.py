"""瑞芯微 RKNPU 实时遥测采集的单元测试。

采集器只读伪文件系统（``/sys/module/rknpu``、``/sys/kernel/debug/rknpu``、
``/proc/device-tree``），因此用 ``patch.object`` 替换模块内的探测函数注入样本，
样本取自真实开发板（Orange Pi CM4 / RK3566，rknpu 驱动 0.8.8）。

设备语义：一个 NPU IP 块（含多个核心）就是一个逻辑加速器设备，恒上报 1 台；
多核心平台把各核心占用聚合为一个整体读数，不拆成多台设备。
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

import utils.node as node_module


def _probe(samples: dict[str, str]):
    """构造按固定路径返回样本的伪文件读取替身。"""

    def read(path: str, maximum: int = 4096) -> str:
        return samples.get(path, "")

    return read


class RockchipNpuTelemetryTests(unittest.TestCase):
    def setUp(self) -> None:
        # 静态信息在进程内缓存，必须逐用例重置，否则会读到上一个用例的 SoC。
        node_module._ROCKCHIP_NPU_STATIC_CACHE = None

    def tearDown(self) -> None:
        node_module._ROCKCHIP_NPU_STATIC_CACHE = None

    def _collect(self, *, load: str = "NPU load:  0%",
                 compatible: str = "rockchip,rk3566-orangepi-cm4",
                 module_present: bool = True):
        """以固定探测结果执行实时采集器。"""
        samples = {
            node_module._ROCKCHIP_DEVICE_TREE_COMPATIBLE: compatible,
            node_module._ROCKCHIP_RKNPU_DEBUGFS_LOAD: load,
        }
        with patch.object(node_module, "_rockchip_probe_text", side_effect=_probe(samples)), patch.object(
            node_module.os.path, "isdir", return_value=module_present,
        ):
            return node_module._collect_rockchip_npu_accelerators()

    def test_idle_npu_reports_zero_usage(self) -> None:
        """空载时 debugfs 报 0%，必须如实上报 0 而不是省略字段。"""
        devices = self._collect(load="NPU load:  0%")
        self.assertEqual(len(devices), 1)
        device = devices[0]
        self.assertEqual(device["type"], "NPU")
        self.assertEqual(device["vendor"], "Rockchip")
        self.assertEqual(device["index"], 0)
        self.assertEqual(device["name"], "Rockchip RK3566 NPU")
        self.assertEqual(device["uuid"], "rockchip-npu-rk3566-0")
        self.assertEqual(device["usage"], 0.0)
        self.assertEqual(device["source"], "rknpu")

    def test_busy_npu_reports_measured_usage(self) -> None:
        """真实推理负载下驱动报 100%，必须按实际读数上报。"""
        devices = self._collect(load="NPU load: 100%")
        self.assertEqual(devices[0]["usage"], 100.0)

    def test_partial_load_is_reported_without_rounding_to_extremes(self) -> None:
        devices = self._collect(load="NPU load:  37%")
        self.assertEqual(devices[0]["usage"], 37.0)

    def test_multi_core_platform_still_reports_one_device(self) -> None:
        """多核平台的核心属于同一 NPU，不能拆成多台设备。

        回归保护：曾按核心数上报 3 台设备，造成调度侧重复物理索引与图表串线。
        """
        devices = self._collect(
            load="NPU load:  Core0:  20%, Core1:  40%, Core2:  60%,",
            compatible="rockchip,rk3588",
        )
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["uuid"], "rockchip-npu-rk3588-0")
        self.assertEqual(devices[0]["index"], 0)

    def test_multi_core_readings_are_averaged_into_single_usage(self) -> None:
        """各核心读数的平均即整块占用，与面板 gpu_usage 的平均口径一致。"""
        devices = self._collect(
            load="NPU load:  Core0:  20%, Core1:  40%, Core2:  60%,",
            compatible="rockchip,rk3588",
        )
        self.assertEqual(devices[0]["usage"], 40.0)

    def test_single_core_overload_is_reflected_in_the_average(self) -> None:
        """单核满载会被平均稀释，但仍应体现为非零的整体占用。"""
        devices = self._collect(
            load="NPU load:  Core0: 100%, Core1:   0%, Core2:   0%,",
            compatible="rockchip,rk3588",
        )
        self.assertEqual(len(devices), 1)
        self.assertAlmostEqual(devices[0]["usage"], 33.33, places=2)

    def test_core_label_order_does_not_affect_the_average(self) -> None:
        """读数按标签解析成集合，输出顺序不影响平均值。"""
        ordered = self._collect(
            load="NPU load:  Core0:  10%, Core1:  20%, Core2:  30%,",
            compatible="rockchip,rk3588",
        )
        shuffled = self._collect(
            load="NPU load:  Core2:  30%, Core0:  10%, Core1:  20%,",
            compatible="rockchip,rk3588",
        )
        self.assertEqual(ordered[0]["usage"], shuffled[0]["usage"])

    def test_missing_core_is_excluded_from_the_average(self) -> None:
        """只报部分核心时按已报核心求平均，不把缺失核心当 0 拉低读数。"""
        devices = self._collect(
            load="NPU load:  Core0:  50%, Core2:  90%,",
            compatible="rockchip,rk3588",
        )
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["usage"], 70.0)

    def test_duplicate_core_label_keeps_first_reading(self) -> None:
        """同一核心重复出现时只保留首个读数。"""
        devices = self._collect(
            load="NPU load:  Core0: 10%, Core0: 20%, Core1: 30%,",
            compatible="rockchip,rk3588",
        )
        self.assertEqual(devices[0]["usage"], 20.0)

    def test_out_of_range_core_label_is_discarded(self) -> None:
        """越界核心号必须丢弃，不能污染平均值。"""
        devices = self._collect(
            load="NPU load:  Core0: 10%, Core5:  90%,",
            compatible="rockchip,rk3588",
        )
        self.assertEqual(devices[0]["usage"], 50.0)

    def test_core_index_upper_bound_is_exclusive(self) -> None:
        """核心号上限为半开区间：127 参与计算，128 被丢弃。"""
        with patch.object(node_module, "_rockchip_probe_text",
                          side_effect=_probe({node_module._ROCKCHIP_RKNPU_DEBUGFS_LOAD:
                                              "NPU load:  Core127:  50%,"})):
            self.assertEqual(node_module._rockchip_npu_load_percent(), 50.0)

        with patch.object(node_module, "_rockchip_probe_text",
                          side_effect=_probe({node_module._ROCKCHIP_RKNPU_DEBUGFS_LOAD:
                                              "NPU load:  Core128:  50%,"})):
            self.assertIsNone(node_module._rockchip_npu_load_percent())

    def test_usage_without_percent_sign_is_ignored(self) -> None:
        """无法识别输出时宁可不上报使用率，也不要填 0 冒充真实读数。"""
        devices = self._collect(load="garbage without numbers")
        self.assertEqual(len(devices), 1)
        self.assertNotIn("usage", devices[0])

    def test_missing_usage_never_fabricates_memory_or_power(self) -> None:
        """RKNPU 不暴露显存与功耗接口，缺失字段必须省略而不是填 0。"""
        device = self._collect()[0]
        for field in ("memory", "temperature", "power"):
            self.assertNotIn(field, device)

    def test_unreadable_debugfs_degrades_to_device_without_usage(self) -> None:
        """非 root 运行时 debugfs 不可读；设备仍要上报，只是没有使用率。"""
        device = self._collect(load="")[0]
        self.assertEqual(device["vendor"], "Rockchip")
        self.assertNotIn("usage", device)

    def test_absent_driver_module_yields_no_device(self) -> None:
        """未加载 rknpu 的平台不得上报 NPU。"""
        self.assertEqual(self._collect(module_present=False), [])

    def test_static_info_is_probed_once_across_cycles(self) -> None:
        """SoC 型号在进程内只探测一次，避免每 5 秒重复读取。"""
        calls: list[str] = []

        def read(path: str, maximum: int = 4096) -> str:
            calls.append(path)
            return {
                node_module._ROCKCHIP_DEVICE_TREE_COMPATIBLE: "rockchip,rk3566",
                node_module._ROCKCHIP_RKNPU_DEBUGFS_LOAD: "NPU load:  5%",
            }.get(path, "")

        with patch.object(node_module, "_rockchip_probe_text", side_effect=read), patch.object(
            node_module.os.path, "isdir", return_value=True,
        ):
            node_module._collect_rockchip_npu_accelerators()
            first_round = len(calls)
            node_module._collect_rockchip_npu_accelerators()
            second_round = calls[first_round:]

        self.assertEqual(first_round, 2)
        # 第二轮只应读取动态的 debugfs 使用率。
        self.assertEqual(second_round, [node_module._ROCKCHIP_RKNPU_DEBUGFS_LOAD])

    def test_unknown_soc_falls_back_to_generic_identity(self) -> None:
        """device-tree 无法识别时用通用标识，避免产出空 uuid。"""
        device = self._collect(compatible="")[0]
        self.assertEqual(device["uuid"], "rockchip-npu-soc-0")
        self.assertEqual(device["name"], "Rockchip NPU")

    def test_soc_variant_suffix_is_preserved(self) -> None:
        device = self._collect(compatible="rockchip,rk3588s")[0]
        self.assertEqual(device["name"], "Rockchip RK3588S NPU")
        self.assertEqual(device["uuid"], "rockchip-npu-rk3588s-0")

    def test_devfreq_load_file_is_not_used_as_usage(self) -> None:
        """devfreq 的 ``load`` 在电源域关闭时恒报满载，绝不能当作使用率。

        该文件不在采集器的读取清单里，因此即使存在也不会影响结果。
        """
        with patch.object(node_module, "_rockchip_probe_text", side_effect=_probe({
            node_module._ROCKCHIP_DEVICE_TREE_COMPATIBLE: "rockchip,rk3566",
            "/sys/class/devfreq/fde40000.npu/load": "100@600000000Hz",
        })), patch.object(node_module.os.path, "isdir", return_value=True):
            devices = node_module._collect_rockchip_npu_accelerators()
        self.assertEqual(len(devices), 1)
        self.assertNotIn("usage", devices[0])


if __name__ == "__main__":
    unittest.main()