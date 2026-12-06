"""P0-8 node-side tests for PerProcessGpuService."""
from __future__ import annotations

import asyncio
import os
import unittest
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
        service = PerProcessGpuService(client=None, nvml_module=None)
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

        service = PerProcessGpuService(client=None, nvml_module=_FakeNvml())
        result = await service.enable(sample_interval_seconds=5)
        self.assertFalse(result["enabled"])
        self.assertIn("no NVIDIA", result["reason"])
        await service.close()


class BatchFlushTests(unittest.IsolatedAsyncioTestCase):
    async def test_flush_invokes_batch_sender(self):
        captured = []

        async def fake_sender(payload):
            captured.append(payload)

        class _FakeNvml:
            def nvmlInit(self):
                return None

            def nvmlDeviceGetCount(self):
                return 0

            def nvmlShutdown(self):
                return None

        service = PerProcessGpuService(
            client=None,
            nvml_module=_FakeNvml(),
            batch_sender=fake_sender,
        )
        service._state.buffer.append({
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
        })
        async with service._lock:
            await service._flush_locked()
        self.assertEqual(len(captured), 1)
        self.assertEqual(len(captured[0]["samples"]), 1)
        self.assertEqual(captured[0]["samples"][0]["process_start_time_ns"], 100)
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
