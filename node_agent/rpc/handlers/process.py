"""进程监控与逐进程 GPU 采集 RPC 处理器（ProcessService）。"""
from __future__ import annotations

import asyncio
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from node_agent.gen.tenon_proto.tenon.node.v1 import process_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.process_grpc import ProcessServiceStub
from node_agent.rpc.context import get_rpc_context
from node_agent.rpc.proto_helpers import ack_ok
from node_agent.rpc.registry import RpcModuleRegistry
from node_agent.services.per_proc_gpu import PerProcessGpuService
from node_agent.services.process_snapshot import (
    ProcessSnapshotEntry,
    ProcessSnapshotService,
)
from utils.node import kill_process
from utils.security import coerce_int

REGISTRY = RpcModuleRegistry("process")

_DEFAULT_STREAM_INTERVAL_SECONDS = 2
_MAX_STREAM_INTERVAL_SECONDS = 60
# 单次快照可以复用 1 秒内的采集结果：多个面板同时打开时只扫描一次进程表。
_ONESHOT_MAX_AGE_SECONDS = 1.0

_SNAPSHOT_SERVICE = ProcessSnapshotService()
# 进程扫描固定在单线程池执行：既保证同一进程内的扫描串行，也避免多个
# 查看者同时拉取时占满 asyncio 默认线程池、挤掉其它节点的阻塞型 RPC。
_SNAPSHOT_EXECUTOR = ThreadPoolExecutor(max_workers=1, thread_name_prefix="process-snapshot")


async def _build_snapshot_async(max_age_seconds: float) -> process_pb2.ProcessListSnapshot:
    """在线程池中构建快照，避免阻塞节点事件循环。"""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(
        _SNAPSHOT_EXECUTOR,
        build_process_list_snapshot,
        max_age_seconds,
    )


def build_process_list_snapshot(max_age_seconds: float = 0.0) -> process_pb2.ProcessListSnapshot:
    """把共享快照服务的采集结果转换为 RPC 响应。

    Args:
        max_age_seconds: 可接受的缓存年龄，``0`` 表示必须重新采集。

    Returns:
        包含全部进程条目的 ``ProcessListSnapshot``。
    """
    entries: tuple[ProcessSnapshotEntry, ...] = _SNAPSHOT_SERVICE.get_snapshot(
        max_age_seconds=max_age_seconds,
    )
    return process_pb2.ProcessListSnapshot(
        timestamp_ms=int(time.time() * 1000),
        process_list=[
            process_pb2.ProcessInfo(
                pid=entry.pid,
                name=entry.name,
                username=entry.username,
                status=entry.status,
                cpu_percent=entry.cpu_percent,
                memory_usage=entry.memory_percent,
                swap_usage=entry.virtual_memory_bytes,
            )
            for entry in entries
        ],
    )


@REGISTRY.rpc_method(
    ProcessServiceStub,
    "StreamProcessList",
    critical=True,
    safe_flag="process_list",
    timeout_seconds=0.0,
)
async def stream_process_list(stream: Any) -> None:
    """推送进程快照。

    ``interval_seconds == 0`` 表示单次快照：发送一帧后正常结束流，面板轮询
    不再依赖客户端取消来终止节点侧的采集循环。
    """
    req: process_pb2.StreamProcessListRequest = await stream.recv_message()
    interval = coerce_int(
        req.interval_seconds,
        _DEFAULT_STREAM_INTERVAL_SECONDS,
        minimum=0,
        maximum=_MAX_STREAM_INTERVAL_SECONDS,
    )
    if interval == 0:
        snapshot = await _build_snapshot_async(_ONESHOT_MAX_AGE_SECONDS)
        await stream.send_message(snapshot)
        return

    while True:
        # 订阅者按各自间隔拉取时复用半个间隔内的采集结果，避免重复全量扫描。
        snapshot = await _build_snapshot_async(interval * 0.5)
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
        # 终止成功后丢弃缓存，避免下一次快照仍返回已被杀掉的进程。
        # 失效动作放进扫描线程池，避免等待扫描锁时阻塞节点事件循环。
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(_SNAPSHOT_EXECUTOR, _SNAPSHOT_SERVICE.invalidate)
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
