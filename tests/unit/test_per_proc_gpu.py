"""P0-8 node-side tests for PerProcessGpuService."""
from __future__ import annotations

import asyncio
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from node_agent.protocol.parsers import (
    parse_per_proc_gpu_configure,
    parse_per_proc_gpu_disable,
    parse_per_proc_gpu_enable,
)
from node_agent.services.per_proc_gpu import (
    DEFAULT_JOB_ID_ENV_VAR,
    PerProcessGpuService,
    _extract_container_id_from_cgroup,
    _read_process_start_time_ns,
)


class ParserBoundsTests(unittest.TestCase):
    def test_enable_rejects_low_interval(self):
        result = parse_per_proc_gpu_enable({
            "node_uuid": "n",
            "sample_interval_seconds": 0,
            "batch_seconds": 30,
            "max_samples_per_batch": 60,
        })
        self.assertEqual(result.sample_interval_seconds, 1)

    def test_enable_clamps_high_interval(self):
        result = parse_per_proc_gpu_enable({
            "node_uuid": "n",
            "sample_interval_seconds": 99999,
            "batch_seconds": 30,
            "max_samples_per_batch": 60,
        })
        self.assertEqual(result.sample_interval_seconds, 300)

    def test_enable_requires_node_uuid(self):
        with self.assertRaises(ValueError):
            parse_per_proc_gpu_enable({"node_uuid": "", "sample_interval_seconds": 5})

    def test_disable_returns_node_uuid(self):
        payload = parse_per_proc_gpu_disable({"node_uuid": "abc"})
        self.assertEqual(payload.node_uuid, "abc")

    def test_configure_validates_all_fields(self):
        payload = parse_per_proc_gpu_configure({
            "node_uuid": "n",
            "enabled": True,
            "sample_interval_seconds": 10,
            "batch_seconds": 60,
            "max_samples_per_batch": 100,
        })
        self.assertTrue(payload.enabled)
        self.assertEqual(payload.sample_interval_seconds, 10)


class ProcessStartTimeTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix" and os.path.exists("/proc"), "requires Linux /proc")
    def test_current_process_start_time_is_positive(self):
        start = _read_process_start_time_ns(os.getpid())
        self.assertIsInstance(start, int)
        self.assertGreater(start, 0)


class CgroupExtractionTests(unittest.TestCase):
    def test_docker_cgroup_format(self):
        text = "12:devices:/docker/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        self.assertEqual(
            _extract_container_id_from_cgroup(text),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )

    def test_containerd_cgroup_format(self):
        text = (
            "12:pids:/kubepods/burstable/pod1234/cri-containerd-"
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789.scope\n"
        )
        self.assertEqual(
            _extract_container_id_from_cgroup(text),
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        )

    def test_empty_cgroup_returns_host(self):
        self.assertEqual(_extract_container_id_from_cgroup(""), "host")

    def test_host_process_returns_host(self):
        self.assertEqual(
            _extract_container_id_from_cgroup("12:pids:/user.slice/user-1000.slice\n"),
            "host",
        )


class NvmlAbsenceTests(unittest.IsolatedAsyncioTestCase):
    async def test_enable_returns_disabled_when_pynvml_missing(self):
        service = PerProcessGpuService(nvml_module=None)
        with patch.dict("sys.modules", {"pynvml": None}):
            import builtins
            real_import = builtins.__import__

            def fake_import(name, *args, **kwargs):
                if name == "pynvml":
                    raise ImportError("pynvml not installed")
                return real_import(name, *args, **kwargs)

            with patch("builtins.__import__", side_effect=fake_import):
                result = await service.enable(sample_interval_seconds=5)
        self.assertFalse(result["enabled"])
        self.assertIn("pynvml", result["reason"])
        await service.close()

    async def test_enable_returns_disabled_when_no_gpus(self):
        class _FakeNvml:
            def nvmlInit(self):
                return None

            def nvmlDeviceGetCount(self):
                return 0

            def nvmlShutdown(self):
                return None

        service = PerProcessGpuService(nvml_module=_FakeNvml())
        result = await service.enable(sample_interval_seconds=5)
        self.assertFalse(result["enabled"])
        self.assertIn("no NVIDIA", result["reason"])
        await service.close()


class DrainSamplesTests(unittest.IsolatedAsyncioTestCase):
    """采样缓冲只由 TelemetryBatch 统一取走，不再保留独立批量上报通道。"""

    @staticmethod
    def _sample() -> dict:
        return {
            "ts": 1,
            "accelerator_id": "GPU-x",
            "pid": 1,
            "container_id": "host",
            "process_start_time_ns": 100,
            "gpu_mem_used_bytes": 0,
            "sm_util_pct": 0.0,
            "enc_util_pct": 0.0,
            "dec_util_pct": 0.0,
            "job_id_hint": "",
        }

    async def test_drain_samples_returns_buffer_and_clears_it(self):
        service = PerProcessGpuService()
        service._state.buffer.append(self._sample())

        samples = await service.drain_samples()

        self.assertEqual(len(samples), 1)
        self.assertEqual(samples[0]["process_start_time_ns"], 100)
        self.assertEqual(await service.drain_samples(), [])
        await service.close()

    async def test_disable_clears_buffered_samples(self):
        service = PerProcessGpuService()
        service._state.buffer.append(self._sample())

        await service.disable()

        self.assertEqual(len(service._state.buffer), 0)
        self.assertEqual(await service.drain_samples(), [])
        await service.close()

    async def test_sample_once_reuses_process_metadata_across_ticks(self):
        class _FakeProc:
            pid = 4242
            usedGpuMemory = 2048

        class _FakeNvml:
            def nvmlDeviceGetCount(self):
                return 1

            def nvmlDeviceGetHandleByIndex(self, index):
                return object()

            def nvmlDeviceGetUUID(self, handle):
                return b"GPU-1234"

            def nvmlDeviceGetComputeRunningProcesses(self, handle):
                return [_FakeProc()]

            def nvmlDeviceGetProcessUtilization(self, handle, since):
                return [SimpleNamespace(pid=4242, smUtil=30, encUtil=1, decUtil=2)]

        container_reads: list[int] = []
        job_reads: list[int] = []
        service = PerProcessGpuService(nvml_module=_FakeNvml(), time_func=lambda: 1000.0)
        with patch(
            "node_agent.services.per_proc_gpu._read_process_start_time_ns",
            return_value=123,
        ), patch(
            "node_agent.services.per_proc_gpu._read_container_id",
            side_effect=lambda pid: container_reads.append(pid) or "cid-1",
        ), patch(
            "node_agent.services.per_proc_gpu._read_job_id_hint",
            side_effect=lambda pid, env: job_reads.append(pid) or "job-1",
        ):
            await service._sample_once()
            await service._sample_once()

        self.assertEqual(container_reads, [4242])
        self.assertEqual(job_reads, [4242])
        samples = await service.drain_samples()
        self.assertGreaterEqual(len(samples), 1)
        self.assertEqual({sample["container_id"] for sample in samples}, {"cid-1"})
        self.assertEqual({sample["job_id_hint"] for sample in samples}, {"job-1"})
        await service.close()

    async def test_sample_once_counts_and_warns_when_proc_pid_not_visible(self):
        class _FakeProc:
            pid = 999999
            usedGpuMemory = 1024

        class _FakeNvml:
            def nvmlDeviceGetCount(self):
                return 1

            def nvmlDeviceGetHandleByIndex(self, index):
                return object()

            def nvmlDeviceGetUUID(self, handle):
                return b"GPU-1234"

            def nvmlDeviceGetComputeRunningProcesses(self, handle):
                return [_FakeProc()]

            def nvmlDeviceGetProcessUtilization(self, handle, since):
                return []

        now = [1000.0]
        service = PerProcessGpuService(nvml_module=_FakeNvml(), time_func=lambda: now[0])
        with patch(
            "node_agent.services.per_proc_gpu._read_process_start_time_ns",
            side_effect=FileNotFoundError("/proc/999999/stat"),
        ), patch("node_agent.services.per_proc_gpu.logger.warning") as warn_mock:
            await service._sample_once()
            # 同一 60 秒窗口内不再刷屏告警，但丢弃计数继续累加
            now[0] = 1010.0
            await service._sample_once()
            # 超过 60 秒窗口后再次告警
            now[0] = 1065.0
            await service._sample_once()

        self.assertEqual(service.diagnostics()["dropped_proc_visibility"], 3)
        self.assertEqual(warn_mock.call_count, 2)
        self.assertIn("--pid=host", warn_mock.call_args_list[0].args[0])
        await service.close()


class ActionRegistryTests(unittest.TestCase):
    def test_per_proc_gpu_actions_registered_and_critical(self):
        from node_agent.protocol.actions import get_all_actions, needs_signature
        all_actions = get_all_actions()
        for action in (
            "node:per_proc_gpu_enable",
            "node:per_proc_gpu_disable",
            "node:per_proc_gpu_configure",
            "panel:per_proc_gpu_batch",
        ):
            self.assertIn(action, all_actions, f"action {action} not registered")
            self.assertTrue(needs_signature(action), f"{action} must be SIGNED")
        self.assertEqual(all_actions["node:per_proc_gpu_enable"].safe_flag, "per_proc_gpu")


if __name__ == "__main__":
    unittest.main()
