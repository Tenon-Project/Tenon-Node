"""海光 DCU 遥测与 ROCm HCU 过滤的单元测试。

``utils.node`` 中的采集器依赖 ``_run_command``，这里通过替换它注入真实
hy-smi 输出样本，验证解析、缓存与厂商隔离语义。
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

import utils.node as node_module

HY_SMI_SAMPLES = {
    "--showproductname": (
        "================================= System Management Interface ==================================\n"
        "HCU[0]\t\t: Card Series:\t\t BW\n"
        "HCU[0]\t\t: Card Vendor:\t\t C-3000 IC Design Co., Ltd.\n"
    ),
    "-a": (
        "HCU[0]\t\t: HCU use (%): 42.5\n"
        "HCU[0]\t\t: HCU memory use (%): 13\n"
        "HCU[0]\t\t: Temperature (Sensor edge) (C): 54.0\n"
        "HCU[0]\t\t: Average Graphics Package Power (W): 79.0\n"
    ),
    "--showmeminfo": (
        "HCU[0]\t\t: vram Total Memory (MiB): 65520\n"
        "HCU[0]\t\t: vram Total Used Memory (MiB): 8190\n"
    ),
    "--showuniqueid": "HCU[0]\t\t\t: Unique ID: TCA24619050501\n",
}


def _runner(commands: list[list[str]] | None = None, *, available: str | None = "hy-smi"):
    """构造按子命令返回样本的 _run_command 替身。"""

    def run(command: list[str], timeout: int = 3) -> str | None:
        if commands is not None:
            commands.append(list(command))
        executable = command[0]
        if executable != available:
            return None
        for flag, output in HY_SMI_SAMPLES.items():
            if flag in command:
                return output.strip()
        return None

    return run


class HygonDcuTelemetryTests(unittest.TestCase):
    def setUp(self) -> None:
        # 每个用例都要绕过进程级缓存，否则后续用例读到上一个用例的静态值。
        node_module._HYGON_STATIC_CACHE = None
        node_module._COMMAND_PATH_CACHE.clear()

    def tearDown(self) -> None:
        node_module._HYGON_STATIC_CACHE = None
        node_module._COMMAND_PATH_CACHE.clear()

    def test_collects_memory_and_identity_from_hy_smi(self) -> None:
        with patch.object(node_module, "_run_command", side_effect=_runner()), patch.object(
            node_module.shutil, "which", side_effect=lambda name: name,
        ):
            devices = node_module._collect_hygon_dcu_accelerators()

        self.assertEqual(len(devices), 1)
        device = devices[0]
        self.assertEqual(device["vendor"], "Hygon")
        self.assertEqual(device["type"], "DCU")
        self.assertEqual(device["name"], "Hygon DCU BW")
        self.assertEqual(device["uuid"], "TCA24619050501")
        self.assertEqual(device["memory"]["total"], 65520 * 1024 * 1024)
        self.assertEqual(device["memory"]["used"], 8190 * 1024 * 1024)
        self.assertEqual(device["memory"]["usage"], 13.0)
        self.assertEqual(device["usage"], 42.5)
        self.assertEqual(device["temperature"], 54.0)
        self.assertEqual(device["power"], 79.0)
        self.assertEqual(device["source"], "hy-smi")

    def test_no_device_when_hy_smi_missing(self) -> None:
        with patch.object(node_module, "_run_command", side_effect=_runner()), patch.object(
            node_module.shutil, "which", return_value=None,
        ):
            self.assertEqual(node_module._collect_hygon_dcu_accelerators(), [])

    def test_static_metrics_are_queried_once_across_cycles(self) -> None:
        """型号与唯一标识在一轮遥测后不再重复查询，避免每 5 秒启动重型进程。"""
        commands: list[list[str]] = []
        with patch.object(node_module, "_run_command", side_effect=_runner(commands)), patch.object(
            node_module.shutil, "which", side_effect=lambda name: name,
        ):
            node_module._collect_hygon_dcu_accelerators()
            first_round = len(commands)
            node_module._collect_hygon_dcu_accelerators()
            second_round = len(commands) - first_round

        static_flags = ("--showproductname", "--showuniqueid")
        first_static = [c for c in commands[:first_round] if any(f in c for f in static_flags)]
        second_calls = commands[first_round:]
        second_static = [c for c in second_calls if any(f in c for f in static_flags)]
        self.assertEqual(len(first_static), 2)
        self.assertEqual(second_static, [])
        # 动态查询每轮执行两次：-a 取利用率/温度/功耗，showmeminfo 取显存容量。
        # -a 不包含 vram 标签，两者不可互相替代。
        dynamic = [c for c in second_calls if "-a" in c or "--showmeminfo" in c]
        self.assertEqual(dynamic, [["hy-smi", "-a"], ["hy-smi", "--showmeminfo", "vram"]])
        self.assertEqual(second_round, 2)

    def test_missing_live_output_yields_device_without_live_metrics(self) -> None:
        samples = dict(HY_SMI_SAMPLES)
        samples.pop("-a")
        samples.pop("--showmeminfo")

        def run(command: list[str], timeout: int = 3) -> str | None:
            if command[0] != "hy-smi":
                return None
            for flag, output in samples.items():
                if flag in command:
                    return output.strip()
            return None

        with patch.object(node_module, "_run_command", side_effect=run), patch.object(
            node_module.shutil, "which", side_effect=lambda name: name,
        ):
            devices = node_module._collect_hygon_dcu_accelerators()

        self.assertEqual(len(devices), 1)
        self.assertNotIn("memory", devices[0])
        self.assertNotIn("usage", devices[0])

    def test_absolute_path_is_used_when_not_on_path(self) -> None:
        """hy-smi 只在 /opt/hyhal/bin 时也应被采集。"""
        with patch.object(node_module, "_run_command", side_effect=_runner(available="/opt/hyhal/bin/hy-smi")), patch.object(
            node_module.shutil, "which", side_effect=lambda name: name if name.startswith("/") else None,
        ):
            devices = node_module._collect_hygon_dcu_accelerators()

        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["uuid"], "TCA24619050501")


class RocmHcuFilterTests(unittest.TestCase):
    def test_hcu_only_output_is_not_reported_as_amd(self) -> None:
        """纯 DCU 节点上 rocm-smi 输出 HCU，不能标记成 AMD GPU。"""
        hcu_json = '{"card0": {"Card series": "HCU BW", "GPU use (%)": "0"}}'
        with patch.object(node_module, "_run_command", return_value=hcu_json):
            self.assertEqual(node_module._collect_rocm_accelerators(), [])

    def test_mixed_node_keeps_amd_and_drops_only_hcu(self) -> None:
        """混装节点上 AMD 卡必须保留，只过滤 HCU 条目。"""
        mixed = (
            '{"card0": {"Card series": "AMD Instinct MI250X", "GPU use (%)": "42"},'
            ' "card1": {"Card series": "HCU BW", "GPU use (%)": "0"}}'
        )
        with patch.object(node_module, "_run_command", return_value=mixed):
            devices = node_module._collect_rocm_accelerators()

        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["vendor"], "AMD")
        self.assertEqual(devices[0]["name"], "AMD Instinct MI250X")

    def test_absent_rocm_smi_yields_nothing(self) -> None:
        with patch.object(node_module, "_run_command", return_value=None):
            self.assertEqual(node_module._collect_rocm_accelerators(), [])

    def test_text_fallback_does_not_invent_amd_device_from_hcu_output(self) -> None:
        """hy-smi 不支持 --json 时的文本输出不得被解析成 AMD 卡。

        回归保护：``Card Vendor: C-3000 ...`` 曾被宽松的设备行正则命中，
        把 3000 当成设备索引，产生一台不存在的 ``AMD GPU 3000``。
        """
        hcu_text = (
            "================================= System Management Interface ==================================\n"
            "HCU[0]\t\t: Card Series:\t\t BW\n"
            "HCU[0]\t\t: Card Vendor:\t\t C-3000 IC Design Co., Ltd.\n"
            "HCU[0]\t\t: HCU use (%): 0.0\n"
        )
        with patch.object(node_module, "_run_command", return_value=hcu_text):
            devices = node_module._collect_rocm_accelerators()

        self.assertEqual(devices, [])

    def test_text_fallback_still_reports_real_gpu_rows(self) -> None:
        """真正的 GPU 文本行仍应被解析，不能因修 HCU 误报而丢掉 AMD。"""
        gpu_text = (
            "GPU[0]\t\t: GPU use (%): 42\n"
            "GPU[0]\t\t: GPU memory use (%): 30\n"
        )
        with patch.object(node_module, "_run_command", return_value=gpu_text):
            devices = node_module._collect_rocm_accelerators()

        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["vendor"], "AMD")
        self.assertEqual(devices[0]["index"], 0)
        self.assertEqual(devices[0]["usage"], 42.0)

    def test_text_fallback_ignores_vendor_attribute_lines(self) -> None:
        """属性行（Card Vendor / Card Series）不得被当作设备行。"""
        attribute_only = (
            "Card Vendor: Advanced Micro Devices\n"
            "Card Series: Radeon Instinct MI100\n"
        )
        with patch.object(node_module, "_run_command", return_value=attribute_only):
            self.assertEqual(node_module._collect_rocm_accelerators(), [])


if __name__ == "__main__":
    unittest.main()