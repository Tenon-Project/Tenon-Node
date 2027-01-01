"""遥测批次采集测试：异步采集函数必须被 await 并组装七类数据。"""
from __future__ import annotations

import asyncio
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from node_agent.rpc import client_tunnel


def test_telemetry_period_includes_sampling_and_skips_missed_ticks(monkeypatch):
    from unittest.mock import MagicMock

    async def exercise():
        client = SimpleNamespace(_closing=False, _services=None, _telemetry_interval=5)
        stream = AsyncMock()
        stub = MagicMock()
        stub.PushTelemetry.open.return_value.__aenter__.return_value = stream
        waits = []

        async def sleep(delay):
            waits.append(delay)
            client._closing = len(waits) == 2

        ticks = iter([0, 0.25, 5, 11])
        monkeypatch.setattr(client_tunnel, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
        monkeypatch.setattr(client_tunnel, "asyncio", SimpleNamespace(sleep=sleep))
        monkeypatch.setattr(client_tunnel, "_collect_telemetry_batch_proto", AsyncMock())
        await client_tunnel.NodeGrpcTunnelClient._telemetry_loop(client, stub, "example")
        assert waits == [4.75, 4]

    asyncio.run(exercise())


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
    disk_io = AsyncMock(return_value={"read_bytes": 11, "write_bytes": 22})
    net_io = AsyncMock(return_value={"eth0": {"bytes_sent": 33, "bytes_recv": 44}})
    from utils import node

    csv = "\n".join(
        f"{i}, GPU-{i}, Tesla V100-SXM2-16GB, 0, 0, 16160, 0, 42, 30"
        for i in range(1, 5)
    )
    with patch.object(node, "_run_command", return_value=csv), \
            patch.object(node, "_NVML_IMPORT_ATTEMPTED", True), \
            patch.object(node, "_NVML_MODULE", None):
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
    assert batch.node_usages[0].disk_partitions[0].device == "/dev/sda1"
    assert batch.node_usages[0].disk_partitions[0].mount_point == "/"
    assert batch.node_usages[0].disk_partitions[0].total == 1000
    assert [core.core_index for core in batch.cpu_cores] == [0, 1]
    assert batch.networks[0].port_name == "eth0"
    assert batch.networks[0].bytes_sent == 33
    assert batch.networks[0].bytes_recv == 44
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


def test_io_rate_per_second_converts_delta_and_ignores_counter_reset() -> None:
    from utils import node as node_utils

    assert node_utils._io_rate_per_second(100, 0.2) == 500
    assert node_utils._io_rate_per_second(-100, 1.0) == 0
    assert node_utils._io_rate_per_second(100, 0.0) == 0


def test_apple_accelerator_skips_powermetrics_when_not_root(monkeypatch) -> None:
    from utils import node as node_utils

    calls: list[list[str]] = []

    monkeypatch.setattr(node_utils, "platform", SimpleNamespace(system=lambda: "Darwin"))
    monkeypatch.setattr(node_utils, "os", SimpleNamespace(geteuid=lambda: 1000))
    monkeypatch.setattr(node_utils, "_apple_accelerator_devices", lambda: [{"index": 0, "name": "Apple M2"}])
    monkeypatch.setattr(
        node_utils,
        "_run_command",
        lambda command, timeout=3: calls.append(command) or None,
    )

    accelerators = node_utils._collect_apple_accelerators()

    assert calls == []
    assert accelerators
    assert accelerators[0]["name"] == "Apple M2"
    assert "usage" not in accelerators[0]


def test_disk_partition_collection_timeout_reuses_last_result(monkeypatch) -> None:
    release = threading.Event()
    started = threading.Event()
    calls: list[int] = []

    def _slow_collect() -> list:
        calls.append(1)
        started.set()
        release.wait(2)
        return [
            client_tunnel.common_pb2.DiskPartition(
                device="/dev/new",
                mount_point="/new",
                fs_type="ext4",
                total=100,
                used=50,
                free=50,
            )
        ]

    old_partition = client_tunnel.common_pb2.DiskPartition(
        device="/dev/old",
        mount_point="/old",
        fs_type="ext4",
        total=10,
        used=1,
        free=9,
    )
    monkeypatch.setattr(client_tunnel, "_collect_disk_partitions_sync", _slow_collect)
    monkeypatch.setattr(client_tunnel, "_TELEMETRY_DISK_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(client_tunnel, "_TELEMETRY_DISK_FUTURE", None)
    monkeypatch.setattr(client_tunnel, "_TELEMETRY_LAST_DISK_PARTITIONS", (old_partition,))

    async def run():
        first_task = asyncio.create_task(client_tunnel._collect_disk_partitions_proto())
        await asyncio.to_thread(started.wait, 1)
        first = await first_task
        release.set()
        for _ in range(100):
            await asyncio.sleep(0.01)
            second = await client_tunnel._collect_disk_partitions_proto()
            if second and second[0].device == "/dev/new":
                return first, second
        raise AssertionError("挂载点采集超时后未在后续周期取到新结果")

    first, second = asyncio.run(run())

    assert first[0].device == "/dev/old"
    assert second[0].device == "/dev/new"
    assert calls == [1]


class _FakeNvml:
    """可控的进程内 NVML 模块替身。"""

    def __init__(
        self,
        *,
        count: int = 2,
        init_error: Exception | None = None,
        power_error: bool = False,
        temperature_error: bool = False,
        handle_error_at: int | None = None,
    ) -> None:
        self.init_calls = 0
        self._count = count
        self._init_error = init_error
        self._power_error = power_error
        self._temperature_error = temperature_error
        self._handle_error_at = handle_error_at

    def nvmlInit(self) -> None:
        self.init_calls += 1
        if self._init_error is not None:
            raise self._init_error

    def nvmlDeviceGetCount(self) -> int:
        return self._count

    def nvmlDeviceGetHandleByIndex(self, index: int) -> int:
        if self._handle_error_at == index:
            raise RuntimeError("device handle unavailable")
        return index

    def nvmlDeviceGetUUID(self, handle: int) -> bytes:
        return f"GPU-{handle}".encode("utf-8")

    def nvmlDeviceGetName(self, handle: int) -> str:
        return f"Tesla T4 {handle}"

    def nvmlDeviceGetUtilizationRates(self, handle: int) -> SimpleNamespace:
        return SimpleNamespace(gpu=30 + handle, memory=10 + handle)

    def nvmlDeviceGetMemoryInfo(self, handle: int) -> SimpleNamespace:
        return SimpleNamespace(
            total=16 * 1024**3,
            used=4 * 1024**3,
            free=12 * 1024**3,
        )

    def nvmlDeviceGetTemperature(self, handle: int, sensor: int) -> int:
        if self._temperature_error:
            raise RuntimeError("temperature not supported")
        return 45

    def nvmlDeviceGetPowerUsage(self, handle: int) -> int:
        if self._power_error:
            raise RuntimeError("power not supported")
        return 70_000


def _reset_nvml_state(monkeypatch, *, module, initialized: bool = False) -> None:
    from utils import node as node_utils

    monkeypatch.setattr(node_utils, "_NVML_MODULE", module)
    monkeypatch.setattr(node_utils, "_NVML_IMPORT_ATTEMPTED", True)
    monkeypatch.setattr(node_utils, "_NVML_INITIALIZED", initialized)
    monkeypatch.setattr(node_utils, "_NVML_INIT_RETRY_AFTER", 0.0)


def test_nvidia_collector_prefers_in_process_nvml(monkeypatch) -> None:
    from utils import node as node_utils

    nvml = _FakeNvml()
    _reset_nvml_state(monkeypatch, module=nvml)

    def _forbidden_command(*_args, **_kwargs):
        raise AssertionError("NVML 可用时不应拉起 nvidia-smi 子进程")

    monkeypatch.setattr(node_utils, "_run_command", _forbidden_command)

    first = node_utils._collect_nvidia_accelerators()
    second = node_utils._collect_nvidia_accelerators()

    assert nvml.init_calls == 1
    assert len(first) == 2 and len(second) == 2
    gpu = first[0]
    assert gpu["uuid"] == "GPU-0"
    assert gpu["name"] == "Tesla T4 0"
    assert gpu["index"] == 0
    assert gpu["usage"] == 30.0
    assert gpu["memory"] == {
        "total": 16 * 1024**3,
        "used": 4 * 1024**3,
        "usage": 10.0,
    }
    assert gpu["temperature"] == 45.0
    assert gpu["power"] == 70.0
    assert gpu["source"] == "nvml"
    assert first[1]["uuid"] == "GPU-1"
    assert first[1]["usage"] == 31.0


def test_nvidia_collector_falls_back_to_nvidia_smi_when_nvml_init_fails(monkeypatch) -> None:
    from utils import node as node_utils

    nvml = _FakeNvml(init_error=RuntimeError("NVML Shared Library Not Found"))
    _reset_nvml_state(monkeypatch, module=nvml)
    calls: list[list[str]] = []

    def _run(command, timeout=3):
        calls.append(command)
        return "0, GPU-0, Tesla P4, 55, 12, 8192, 1024, 60, 25"

    monkeypatch.setattr(node_utils, "_run_command", _run)

    first = node_utils._collect_nvidia_accelerators()
    second = node_utils._collect_nvidia_accelerators()

    # 初始化失败后退避，窗口内不再重复 nvmlInit；两轮均回退到 nvidia-smi。
    assert nvml.init_calls == 1
    assert len(calls) == 2
    assert first[0]["uuid"] == "GPU-0"
    assert first[0]["usage"] == 55.0
    assert first[0]["source"] == "nvidia-smi"
    assert second == first


def test_nvidia_nvml_collector_tolerates_unsupported_metrics(monkeypatch) -> None:
    from utils import node as node_utils

    nvml = _FakeNvml(power_error=True, temperature_error=True)
    _reset_nvml_state(monkeypatch, module=nvml, initialized=True)
    monkeypatch.setattr(node_utils, "_run_command", lambda *_args, **_kwargs: None)

    result = node_utils._collect_nvidia_accelerators()

    assert len(result) == 2
    assert "power" not in result[0]
    assert "temperature" not in result[0]
    assert result[0]["usage"] == 30.0
    assert result[0]["memory"]["total"] == 16 * 1024**3


def test_nvidia_nvml_zero_devices_skips_nvidia_smi(monkeypatch) -> None:
    from utils import node as node_utils

    nvml = _FakeNvml(count=0)
    _reset_nvml_state(monkeypatch, module=nvml, initialized=True)

    def _forbidden_command(*_args, **_kwargs):
        raise AssertionError("NVML 报告零设备时不应拉起 nvidia-smi")

    monkeypatch.setattr(node_utils, "_run_command", _forbidden_command)

    assert node_utils._collect_nvidia_accelerators() == []


def test_nvidia_nvml_handle_failure_falls_back_to_nvidia_smi(monkeypatch) -> None:
    from utils import node as node_utils

    nvml = _FakeNvml(handle_error_at=1)
    _reset_nvml_state(monkeypatch, module=nvml, initialized=True)
    calls: list[list[str]] = []

    def _run(command, timeout=3):
        calls.append(command)
        return "0, GPU-0, Tesla P4, 55, 12, 8192, 1024, 60, 25"

    monkeypatch.setattr(node_utils, "_run_command", _run)

    result = node_utils._collect_nvidia_accelerators()

    assert len(calls) == 1
    assert result[0]["uuid"] == "GPU-0"
    assert result[0]["source"] == "nvidia-smi"


def test_history_backpressure_restarts_only_telemetry_stream(monkeypatch):
    from unittest.mock import MagicMock
    from grpclib.const import Status
    from grpclib.exceptions import GRPCError

    async def exercise():
        client = SimpleNamespace(_closing=False, _services=None, _telemetry_interval=5)
        failed, recovered = AsyncMock(), AsyncMock()
        failed.send_message.side_effect = GRPCError(Status.RESOURCE_EXHAUSTED, "telemetry buffer full")
        stub = MagicMock()
        first, second = MagicMock(), MagicMock()
        first.__aenter__ = AsyncMock(return_value=failed)
        first.__aexit__ = AsyncMock(return_value=False)
        second.__aenter__ = AsyncMock(return_value=recovered)
        second.__aexit__ = AsyncMock(return_value=False)
        stub.PushTelemetry.open.side_effect = [first, second]
        waits = []
        async def sleep(delay):
            waits.append(delay)
            if len(waits) == 2:
                client._closing = True
        collect = AsyncMock()
        monkeypatch.setattr(client_tunnel, "_collect_telemetry_batch_proto", collect)
        monkeypatch.setattr(client_tunnel, "asyncio", SimpleNamespace(sleep=sleep))
        await client_tunnel.NodeGrpcTunnelClient._telemetry_loop(client, stub, "example")
        assert stub.PushTelemetry.open.call_count == 2
        assert waits[0] == 5
        assert [call.args[1] for call in collect.await_args_list] == [1, 2]
        recovered.end.assert_awaited_once()
        recovered.recv_message.assert_awaited_once()
    asyncio.run(exercise())


def test_telemetry_non_history_errors_and_cancellation_propagate(monkeypatch):
    import pytest
    from unittest.mock import MagicMock
    from grpclib.const import Status
    from grpclib.exceptions import GRPCError

    async def exercise(exc):
        client = SimpleNamespace(_closing=False, _services=None, _telemetry_interval=5)
        stream = AsyncMock()
        stream.send_message.side_effect = exc
        stub = MagicMock()
        stub.PushTelemetry.open.return_value.__aenter__.return_value = stream
        monkeypatch.setattr(client_tunnel, "_collect_telemetry_batch_proto", AsyncMock())
        with pytest.raises(type(exc)) as result:
            await client_tunnel.NodeGrpcTunnelClient._telemetry_loop(client, stub, "example")
        assert result.value is exc
        assert stub.PushTelemetry.open.call_count == 1

    for exc in (GRPCError(Status.RESOURCE_EXHAUSTED, "other quota"), GRPCError(Status.UNAUTHENTICATED, "cert"), GRPCError(Status.UNAVAILABLE, "disconnected"), asyncio.CancelledError()):
        asyncio.run(exercise(exc))


def test_new_inventory_loop_republishes_unchanged_inventory(monkeypatch):
    async def exercise():
        client = SimpleNamespace(
            _closing=False, _last_inventory_hash="previous-generation", _heartbeat_interval=5
        )
        report = AsyncMock()
        stub = SimpleNamespace(ReportInventory=report)
        inventory = SimpleNamespace(SerializeToString=lambda deterministic: b"same inventory")
        async def collect_in_thread(_func, _node_uuid):
            return inventory
        current_ticks = 0
        async def sleep(_delay):
            nonlocal current_ticks
            current_ticks += 1
            if current_ticks == 2:
                client._closing = True
        monkeypatch.setattr(client_tunnel,"asyncio",SimpleNamespace(to_thread=collect_in_thread,sleep=sleep))
        await client_tunnel.NodeGrpcTunnelClient._inventory_loop(client,stub,"node")
        report.assert_awaited_once_with(inventory)
        current_ticks = 0
        client._closing = False
        await client_tunnel.NodeGrpcTunnelClient._inventory_loop(client,stub,"node")
        assert report.await_count == 2
    asyncio.run(exercise())
