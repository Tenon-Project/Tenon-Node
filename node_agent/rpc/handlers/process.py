"""进程监控与逐进程 GPU 采集 RPC 处理器（ProcessService）。"""
from __future__ import annotations

import asyncio
import time
from typing import Any

from node_agent.gen.tenon_proto.tenon.common.v1.common_pb2 import Ack
from node_agent.gen.tenon_proto.tenon.node.v1 import process_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.process_grpc import ProcessServiceStub
from node_agent.rpc.context import get_rpc_context
from node_agent.rpc.proto_helpers import ack_ok
from node_agent.rpc.registry import RpcModuleRegistry
from node_agent.services.per_proc_gpu import PerProcessGpuService
from utils.node import kill_process, _sanitize_str
from utils.security import coerce_int

REGISTRY = RpcModuleRegistry("process")


def _snapshot_processes() -> process_pb2.ProcessListSnapshot:
    import psutil

    total_memory = psutil.virtual_memory().total or 1
    cpu_count = psutil.cpu_count() or 1
    items: list[process_pb2.ProcessInfo] = []
    for proc in psutil.process_iter(["pid", "name", "username", "status", "cpu_percent", "memory_info"]):
        try:
            with proc.oneshot():
                info = proc.as_dict(attrs=["pid", "name", "username", "status", "cpu_percent", "memory_info"])
            mem_info = info.get("memory_info")
            items.append(
                process_pb2.ProcessInfo(
                    pid=int(info.get("pid") or 0),
                    name=str(_sanitize_str(info.get("name")) or ""),
                    username=str(_sanitize_str(info.get("username")) or ""),
                    status=str(_sanitize_str(info.get("status")) or ""),
                    cpu_percent=round(float(info.get("cpu_percent") or 0.0) / cpu_count, 1),
                    memory_usage=round((float(mem_info.rss) / total_memory) * 100.0, 1) if mem_info else 0.0,
                    swap_usage=int(mem_info.vms) if mem_info else 0,
                )
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return process_pb2.ProcessListSnapshot(
        timestamp_ms=int(time.time() * 1000),
        process_list=items,
    )


@REGISTRY.rpc_method(
    ProcessServiceStub,
    "StreamProcessList",
    critical=True,
    safe_flag="process_list",
    timeout_seconds=0.0,
)
async def stream_process_list(stream: Any) -> None:
    req: process_pb2.StreamProcessListRequest = await stream.recv_message()
    interval = coerce_int(req.interval_seconds, 5, minimum=1, maximum=60)
    while True:
        snapshot = await asyncio.to_thread(_snapshot_processes)
        await stream.send_message(snapshot)
        await asyncio.sleep(interval)


@REGISTRY.rpc_method(
    ProcessServiceStub,
    "KillProcess",
    critical=True,
    safe_flag="process_kill",
    timeout_seconds=15.0,
)
async def kill_process_rpc(stream: Any) -> None:
    req: process_pb2.KillProcessRequest = await stream.recv_message()
    if req.pid:
        await kill_process(int(req.pid), bool(req.tree_mode))
    await stream.send_message(ack_ok("process kill requested"))


@REGISTRY.rpc_method(
    ProcessServiceStub,
    "ConfigurePerProcGpu",
    critical=True,
    safe_flag="per_proc_gpu",
    timeout_seconds=15.0,
)
async def configure_per_proc_gpu(stream: Any) -> None:
    req: process_pb2.ConfigurePerProcGpuRequest = await stream.recv_message()
    ctx = get_rpc_context()
    service: PerProcessGpuService | None = ctx.services.per_proc_gpu if ctx.services is not None else None
    if service is None:
        service = PerProcessGpuService()

    mode = req.mode
    if mode == process_pb2.PER_PROC_GPU_MODE_DISABLE or (
        mode == process_pb2.PER_PROC_GPU_MODE_UNSPECIFIED and not req.enabled
    ):
        await service.disable()
        await stream.send_message(
            process_pb2.ConfigurePerProcGpuResponse(ok=True, enabled=False, reason="disabled")
        )
        return

    result = await service.enable(
        sample_interval_seconds=req.sample_interval_seconds or 5,
        batch_seconds=req.batch_seconds or 15,
        max_samples_per_batch=req.max_samples_per_batch or 100,
    )
    enabled = bool(result.get("enabled"))
    reason = str(result.get("reason") or "")
    await stream.send_message(
        process_pb2.ConfigurePerProcGpuResponse(ok=enabled, enabled=enabled, reason=reason)
    )
