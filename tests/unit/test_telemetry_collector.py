"""遥测批次采集测试：异步采集函数必须被 await 并组装七类数据。"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from node_agent.rpc import client_tunnel


def _fake_psutil() -> SimpleNamespace:
    def cpu_percent(*, interval=None, percpu=False):
        return [10.0, 20.0] if percpu else 12.5

    def disk_partitions():
        return [SimpleNamespace(device="/dev/sda1", mountpoint="/", fstype="ext4")]

    def disk_usage(_mountpoint):
        return SimpleNamespace(total=1000, used=400, free=600)

    return SimpleNamespace(
        getloadavg=lambda: (0.5, 0.4, 0.3),
        cpu_percent=cpu_percent,
        virtual_memory=lambda: SimpleNamespace(total=2000, used=800),
        swap_memory=lambda: SimpleNamespace(total=100, used=10),
        disk_partitions=disk_partitions,
        disk_usage=disk_usage,
    )


def test_collect_telemetry_batch_awaits_io_and_maps_process_samples() -> None:
    disk_io = AsyncMock(return_value={"read": 11, "write": 22})
    net_io = AsyncMock(return_value={"eth0": {"sent": 33, "recv": 44}})
    from utils import node

    csv = "\n".join(
        f"{i}, GPU-{i}, Tesla V100-SXM2-16GB, 0, 0, 16160, 0, 42, 30"
        for i in range(1, 5)
    )
    with patch.object(node, "_run_command", return_value=csv):
        v100s = node._collect_nvidia_accelerators()
    accelerators = AsyncMock(
        return_value=[
            {
                "accelerator_id": "GPU-0",
                "type": "gpu",
                "vendor": "nvidia",
                "name": "Tesla P4",
                "index": 0,
                "usage": 55.0,
                "memory_total": 8192,
                "memory_used": 1024,
                "memory_usage": 12.5,
                "temperature": 60.0,
                "power": 25.0,
                "source": "nvml",
            },
            *v100s,
            {"uuid": "GPU-5", "index": 5, "memory": None},
        ]
    )
    process_samples = [
        {
            "ts": 1_700_000_000_123_000_000,
            "accelerator_id": "GPU-0",
            "pid": 4242,
            "container_id": "host",
            "process_start_time_ns": 555,
            "gpu_mem_used_bytes": 256,
            "sm_util_pct": 30.0,
            "enc_util_pct": 1.0,
            "dec_util_pct": 2.0,
            "job_id_hint": "job-1",
        },
        {"pid": "not-an-int", "accelerator_id": "GPU-0"},
    ]

    async def run():
        with patch.object(client_tunnel, "psutil", _fake_psutil()), \
                patch.object(client_tunnel, "get_disk_io_counters", disk_io), \
                patch.object(client_tunnel, "get_network_io_counters", net_io), \
                patch.object(client_tunnel, "get_accelerator_usage", accelerators):
            return await client_tunnel._collect_telemetry_batch_proto(
                "node-1", 7, process_samples
            )

    batch = asyncio.run(run())

    disk_io.assert_awaited_once_with(0.2)
    net_io.assert_awaited_once_with(0.2)
    accelerators.assert_awaited_once_with()
    assert batch.node_uuid == "node-1"
    assert batch.batch_seq == 7
    assert len(batch.node_usages) == 1
    assert batch.node_usages[0].disk_io_read == 11
    assert batch.node_usages[0].disk_io_write == 22
    assert [core.core_index for core in batch.cpu_cores] == [0, 1]
    assert batch.networks[0].port_name == "eth0"
    assert batch.accelerators[0].accelerator_id == "GPU-0"
    assert batch.accelerators[0].memory_total == 8192
    assert len(batch.accelerators) == 6
    for i, v100 in enumerate(batch.accelerators[1:5], 1):
        assert v100.accelerator_id == f"GPU-{i}" and v100.device_index == i
        assert v100.has_memory_total and v100.memory_total == 16160 * 1024**2
        assert v100.has_memory_used and v100.memory_used == 0
        assert v100.has_memory_usage and v100.memory_usage == 0
    assert not batch.accelerators[5].has_memory_total
    assert len(batch.accelerator_processes) == 1
    process = batch.accelerator_processes[0]
    assert process.ts_ms == 1_700_000_000_123
    assert process.pid == 4242
    assert process.gpu_mem_used_bytes == 256
    assert process.job_id_hint == "job-1"
