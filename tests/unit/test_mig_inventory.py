from __future__ import annotations

import unittest
from collections.abc import Sequence
from subprocess import CompletedProcess

from node_agent.protocol.actions import get_all_actions, needs_signature
from node_agent.protocol.parsers import parse_mig_inventory
from node_agent.services.mig_inventory import collect_static_mig_inventory


VALID_PAYLOAD = {
    "node_uuid": "node-1",
    "timestamp": 1710000000,
    "gpus": [
        {
            "gpu_uuid": "GPU-parent-1",
            "gpu_index": 0,
            "name": "NVIDIA A100-SXM4-40GB",
            "mig_mode": "enabled",
            "memory_total_mib": 40960,
            "slices": [
                {
                    "slice_uuid": "MIG-GPU-parent-1/1/0",
                    "parent_gpu_uuid": "GPU-parent-1",
                    "gpu_index": 0,
                    "gi_id": 1,
                    "ci_id": 0,
                    "profile": "profile_14",
                    "memory_size_mib": 10240,
                    "compute_slices": 2,
                }
            ],
        }
    ],
}


class MigInventoryParserTests(unittest.TestCase):
    def test_accepts_valid_payload(self):
        parsed = parse_mig_inventory(VALID_PAYLOAD)
        self.assertEqual(parsed.node_uuid, "node-1")
        self.assertEqual(parsed.gpus[0].gpu_uuid, "GPU-parent-1")
        self.assertEqual(parsed.gpus[0].slices[0].parent_gpu_uuid, "GPU-parent-1")
        self.assertEqual(parsed.gpus[0].slices[0].memory_size_mib, 10240)

    def test_rejects_unknown_top_level_field(self):
        payload = dict(VALID_PAYLOAD)
        payload["extra"] = True
        with self.assertRaises(ValueError):
            parse_mig_inventory(payload)

    def test_rejects_unknown_gpu_field(self):
        payload = dict(VALID_PAYLOAD)
        gpu = dict(VALID_PAYLOAD["gpus"][0])
        gpu["extra"] = True
        payload["gpus"] = [gpu]
        with self.assertRaises(ValueError):
            parse_mig_inventory(payload)

    def test_rejects_unknown_slice_field(self):
        payload = dict(VALID_PAYLOAD)
        gpu = dict(VALID_PAYLOAD["gpus"][0])
        mig_slice = dict(gpu["slices"][0])
        mig_slice["extra"] = True
        gpu["slices"] = [mig_slice]
        payload["gpus"] = [gpu]
        with self.assertRaises(ValueError):
            parse_mig_inventory(payload)

    def test_rejects_parent_mismatch(self):
        payload = dict(VALID_PAYLOAD)
        gpu = dict(VALID_PAYLOAD["gpus"][0])
        mig_slice = dict(gpu["slices"][0])
        mig_slice["parent_gpu_uuid"] = "GPU-other"
        gpu["slices"] = [mig_slice]
        payload["gpus"] = [gpu]
        with self.assertRaises(ValueError):
            parse_mig_inventory(payload)

    def test_rejects_missing_required_field(self):
        payload = dict(VALID_PAYLOAD)
        payload.pop("timestamp")
        with self.assertRaises(ValueError):
            parse_mig_inventory(payload)


class _MemoryInfo:
    total = 40 * 1024 * 1024 * 1024


class _Placement:
    size = 2


class _GpuInstanceInfo:
    profileId = 14
    placement = _Placement()
    device = "gpu0"


class _ComputeInstanceInfo:
    profileId = 14
    placement = _Placement()


class _ProfileInfo:
    memorySizeMB = 10240


class _FakeNvml:
    def __init__(self, count=1, mig_enabled=True):
        self.count = count
        self.mig_enabled = mig_enabled
        self.init_calls = 0
        self.shutdown_calls = 0

    def nvmlInit(self):
        self.init_calls += 1

    def nvmlShutdown(self):
        self.shutdown_calls += 1

    def nvmlDeviceGetCount(self):
        return self.count

    def nvmlDeviceGetHandleByIndex(self, index):
        return f"gpu{index}"

    def nvmlDeviceGetUUID(self, handle):
        if str(handle).startswith("mig"):
            return "MIG-GPU-parent-1/1/0"
        return "GPU-parent-1"

    def nvmlDeviceGetName(self, handle):
        return b"NVIDIA A100-SXM4-40GB"

    def nvmlDeviceGetMemoryInfo(self, handle):
        return _MemoryInfo()

    def nvmlDeviceGetMigMode(self, handle):
        return (1 if self.mig_enabled else 0, 1 if self.mig_enabled else 0)

    def nvmlDeviceGetMaxMigDeviceCount(self, handle):
        return 1

    def nvmlDeviceGetMigDeviceHandleByIndex(self, handle, index):
        return f"mig{index}"

    def nvmlDeviceGetGpuInstanceId(self, handle):
        return 1

    def nvmlDeviceGetComputeInstanceId(self, handle):
        return 0

    def nvmlDeviceGetGpuInstanceById(self, handle, gi_id):
        return f"gi{gi_id}"

    def nvmlGpuInstanceGetComputeInstanceById(self, handle, ci_id):
        return f"ci{ci_id}"

    def nvmlGpuInstanceGetInfo(self, handle):
        return _GpuInstanceInfo()

    def nvmlComputeInstanceGetInfo(self, handle):
        return _ComputeInstanceInfo()

    def nvmlDeviceGetGpuInstanceProfileInfo(self, handle, profile_id):
        return _ProfileInfo()


class _BrokenMigModeNvml(_FakeNvml):
    """模拟 nvmlDeviceGetMigMode 抛异常的卡（如 V100 不支持 MIG）。"""

    def nvmlDeviceGetMigMode(self, handle):
        raise RuntimeError("Not Supported")


def _no_accelerator_commands(argv: Sequence[str]) -> str:
    """测试用空执行器：确保非 NVIDIA 采集器不会读取宿主机真实设备。"""
    return ""


class MigInventoryDiscoveryTests(unittest.TestCase):
    def test_normalizes_mocked_mig_layout(self):
        nvml = _FakeNvml()
        payload = collect_static_mig_inventory(
            "node-1", nvml_module=nvml, accelerator_runner=_no_accelerator_commands, timestamp=123,
        )
        self.assertEqual(payload["node_uuid"], "node-1")
        self.assertEqual(payload["timestamp"], 123)
        self.assertEqual(payload["gpus"][0]["gpu_uuid"], "GPU-parent-1")
        self.assertEqual(payload["gpus"][0]["mig_mode"], "enabled")
        self.assertEqual(payload["gpus"][0]["slices"][0]["parent_gpu_uuid"], "GPU-parent-1")
        self.assertEqual(payload["gpus"][0]["slices"][0]["profile"], "profile_14")
        self.assertEqual(payload["gpus"][0]["slices"][0]["memory_size_mib"], 10240)
        self.assertEqual(nvml.shutdown_calls, 1)
        parse_mig_inventory(payload)

    def test_mig_disabled_returns_gpu_with_empty_slices(self):
        payload = collect_static_mig_inventory(
            "node-1", nvml_module=_FakeNvml(mig_enabled=False),
            accelerator_runner=_no_accelerator_commands, timestamp=123,
        )
        self.assertEqual(payload["gpus"][0]["mig_mode"], "disabled")
        self.assertEqual(payload["gpus"][0]["slices"], [])
        parse_mig_inventory(payload)

    def test_no_nvidia_returns_empty_gpu_list(self):
        """NVML 报告零设备时不应再去探测宿主机上的其他工具。"""
        payload = collect_static_mig_inventory(
            "node-1",
            nvml_module=_FakeNvml(count=0),
            # 零设备会触发 nvidia-smi 回退，两个 runner 都必须封闭。
            nvidia_smi_runner=lambda command: CompletedProcess(
                args=command, returncode=0, stdout="", stderr="",
            ),
            accelerator_runner=_no_accelerator_commands,
            timestamp=123,
        )
        self.assertEqual(payload["gpus"], [])
        parse_mig_inventory(payload)

    def test_nvml_failure_falls_back_to_fixed_nvidia_smi_query(self):
        class _FailingNvml:
            def nvmlInit(self):
                raise RuntimeError("NVML unavailable")

        commands = []

        def run_command(command):
            commands.append(command)
            return CompletedProcess(
                args=command,
                returncode=0,
                stdout=(
                    "0, GPU-aaa, Tesla V100-SXM2-16GB, 16384, [N/A]\n"
                    "1, GPU-bbb, NVIDIA A100-SXM4-40GB, 40960, Enabled\n"
                ),
                stderr="",
            )

        payload = collect_static_mig_inventory(
            "node-1",
            nvml_module=_FailingNvml(),
            nvidia_smi_runner=run_command,
            accelerator_runner=_no_accelerator_commands,
            timestamp=123,
        )

        self.assertEqual(commands, [(
            "nvidia-smi",
            "--query-gpu=index,uuid,name,memory.total,mig.mode.current",
            "--format=csv,noheader,nounits",
        )])
        self.assertEqual([gpu["gpu_uuid"] for gpu in payload["gpus"]], ["GPU-aaa", "GPU-bbb"])
        self.assertEqual(payload["gpus"][0]["mig_mode"], "disabled")
        self.assertEqual(payload["gpus"][1]["mig_mode"], "enabled")
        parse_mig_inventory(payload)


class CrossVendorInventoryTests(unittest.TestCase):
    def test_non_nvidia_devices_are_appended_to_nvidia_results(self):
        """NVIDIA 走 NVML 后，海光 DCU 仍由通用采集器补充上报。"""

        def run(argv):
            arguments = tuple(argv)
            if "--showproductname" in arguments:
                return "HCU[0]\t\t: Card Series:\t\t BW"
            if "--showmeminfo" in arguments:
                return "HCU[0]\t\t: vram Total Memory (MiB): 65520"
            if "--showuniqueid" in arguments:
                return "HCU[0]: Unique ID: TCA24619050501"
            return ""

        payload = collect_static_mig_inventory(
            "node-1",
            nvml_module=_FakeNvml(),
            accelerator_runner=run,
            timestamp=123,
        )

        identities = [gpu["gpu_uuid"] for gpu in payload["gpus"]]
        self.assertIn("GPU-parent-1", identities)
        dcu = [gpu for gpu in payload["gpus"] if gpu["gpu_uuid"] == "TCA24619050501"]
        self.assertEqual(len(dcu), 1)
        self.assertEqual(dcu[0]["vendor"], "Hygon")
        self.assertEqual(dcu[0]["architecture"], "BW")
        parse_mig_inventory(payload)

    def test_already_reported_identity_is_not_duplicated(self):
        """通用采集器返回的标识已被 NVIDIA 上报时不得重复追加。"""

        def run(argv):
            arguments = tuple(argv)
            if "--showproductname" in arguments:
                return "HCU[0]\t\t: Card Series:\t\t BW"
            if "--showuniqueid" in arguments:
                return "HCU[0]: Unique ID: GPU-parent-1"
            return ""

        payload = collect_static_mig_inventory(
            "node-1",
            nvml_module=_FakeNvml(),
            accelerator_runner=run,
            timestamp=123,
        )

        identities = [gpu["gpu_uuid"] for gpu in payload["gpus"]]
        self.assertEqual(identities.count("GPU-parent-1"), 1)

    def test_nvidia_entries_declare_vendor_and_backend(self):
        """NVIDIA 设备必须显式声明厂商，否则调度器会记为未知厂商。"""
        payload = collect_static_mig_inventory(
            "node-1",
            nvml_module=_FakeNvml(),
            accelerator_runner=_no_accelerator_commands,
            timestamp=123,
        )

        gpu = payload["gpus"][0]
        self.assertEqual(gpu["vendor"], "NVIDIA")
        self.assertEqual(gpu["accelerator_backend"], "cuda")


class MigInventoryActionTests(unittest.TestCase):
    def test_upload_action_registered_and_signed(self):
        actions = get_all_actions()
        self.assertIn("node:upload_mig_inventory", actions)
        self.assertEqual(actions["node:upload_mig_inventory"].direction, "node_to_panel")
        self.assertEqual(actions["node:upload_mig_inventory"].protocol_version, 4)
        self.assertTrue(needs_signature("node:upload_mig_inventory"))


if __name__ == "__main__":
    unittest.main()

    def test_nvml_failure_falls_back_to_disabled_contract_value(self):
        """不支持 MIG 的卡（NVML 抛错）必须返回契约允许的 disabled。

        面板与调度器的 mig_mode 值域只有 enabled/disabled/空串；历史上
        NVML 异常路径返回 unknown，导致 V100 等非 MIG 卡的整批 accelerator
        清单被面板拒收，节点上线后设备永远 offline。
        """
        nvml = _BrokenMigModeNvml()
        payload = collect_static_mig_inventory(
            "node-1", nvml_module=nvml, accelerator_runner=_no_accelerator_commands, timestamp=123,
        )
        self.assertEqual(payload["gpus"][0]["mig_mode"], "disabled")
        self.assertEqual(payload["gpus"][0]["slices"], [])
        parse_mig_inventory(payload)
