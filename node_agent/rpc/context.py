"""gRPC 服务端上下文、有界执行器池与异步事件出站桥接。"""
from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Awaitable, Callable, TypeVar

from grpclib.const import Status
from grpclib.exceptions import GRPCError

from node_agent.gen.tenon_proto.tenon.gateway.v1 import async_events_pb2
from utils.logger import logger

T = TypeVar("T")

_POOL_SPECS: MappingProxyType[str, tuple[int, float]] = MappingProxyType({
    "maintenance_preflight": (2, 5.0),
    "package_cache": (1, 10.0),
    "default_blocking": (4, 10.0),
})


class BoundedExecutorManager:
    """隔离的有界线程池与并发信号量管理器。"""

    def __init__(self, specs: MappingProxyType[str, tuple[int, float]] = _POOL_SPECS) -> None:
        self._specs = specs
        self._semaphores: dict[str, asyncio.Semaphore] = {}
        self._executors: dict[str, ThreadPoolExecutor] = {}
        for pool_name, (limit, _timeout) in specs.items():
            self._executors[pool_name] = ThreadPoolExecutor(
                max_workers=limit,
                thread_name_prefix=f"tenon-rpc-{pool_name}",
            )

    def _get_semaphore(self, pool_name: str) -> asyncio.Semaphore:
        sem = self._semaphores.get(pool_name)
        if sem is None:
            limit, _timeout = self._specs[pool_name]
            sem = asyncio.Semaphore(limit)
            self._semaphores[pool_name] = sem
        return sem

    def acquire_timeout(self, pool_name: str) -> float:
        spec = self._specs.get(pool_name)
        if spec is None:
            return 10.0
        return spec[1]

    async def acquire_slot(self, pool_name: str) -> asyncio.Semaphore:
        if pool_name not in self._specs:
            raise KeyError(f"Unknown executor pool: {pool_name!r}")
        sem = self._get_semaphore(pool_name)
        timeout = self.acquire_timeout(pool_name)
        try:
            await asyncio.wait_for(sem.acquire(), timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise GRPCError(
                Status.RESOURCE_EXHAUSTED,
                f"Bounded executor pool {pool_name!r} is busy",
            ) from exc
        return sem

    async def run_blocking(
        self,
        pool_name: str,
        func: Callable[..., T],
        *args: Any,
    ) -> T:
        if pool_name not in self._executors:
            pool_name = "default_blocking"
        executor = self._executors[pool_name]
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(executor, func, *args)

    def shutdown(self, wait: bool = False) -> None:
        for executor in self._executors.values():
            executor.shutdown(wait=wait)


class GrpcOutboundBridge:
    """将既有服务层的异步进度/结果投递桥接到 Uplink ``ReportEvent`` 队列。"""

    def __init__(
        self,
        node_uuid_getter: Callable[[], str],
        event_queue: asyncio.Queue[async_events_pb2.AsyncNodeEvent] | None = None,
    ) -> None:
        self._node_uuid_getter = node_uuid_getter
        self._event_queue = event_queue or asyncio.Queue(maxsize=1024)
        self._stream_listeners: dict[str, tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]] = {}
        self.output_batch_session: str | None = None
        self.output_conn_epoch: str | None = None
        self._output_batch_events: dict[str, str] = {}

    def set_output_batch_session(self, session: str | None, *, conn_epoch: str | None = None) -> None:
        self.output_batch_session = session
        self.output_conn_epoch = conn_epoch if session else None
        self._output_batch_events.clear()

    @staticmethod
    def _is_output_batch(event: async_events_pb2.AsyncNodeEvent) -> bool:
        return (event.HasField("plugin_node_action") and
                re.fullmatch(r"plugin:[a-zA-Z0-9_.-]+:output_batch",
                             event.plugin_node_action.action) is not None)

    def accept_output_batch_event(self, event: async_events_pb2.AsyncNodeEvent) -> bool:
        if not self._is_output_batch(event):
            return True
        epoch = self._output_batch_events.pop(event.event_id, None)
        return bool(epoch and epoch == self.output_batch_session)

    def register_stream_listener(
        self,
        key: str,
        queue: asyncio.Queue[dict[str, Any]],
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        active_loop = loop or asyncio.get_running_loop()
        self._stream_listeners[key] = (active_loop, queue)

    def unregister_stream_listener(self, key: str) -> None:
        self._stream_listeners.pop(key, None)

    @property
    def queue(self) -> asyncio.Queue[async_events_pb2.AsyncNodeEvent]:
        return self._event_queue

    def current_node_uuid(self) -> str:
        """返回当前节点绑定的唯一 UUID 标识。"""
        return str(self._node_uuid_getter() or "")

    def _base_event(self) -> async_events_pb2.AsyncNodeEvent:
        return async_events_pb2.AsyncNodeEvent(
            node_uuid=self._node_uuid_getter(),
            event_id=uuid.uuid4().hex,
            timestamp_ms=int(time.time() * 1000),
        )

    async def emit_event(self, event: async_events_pb2.AsyncNodeEvent) -> None:
        if not event.node_uuid:
            event.node_uuid = self._node_uuid_getter()
        if not event.event_id:
            event.event_id = uuid.uuid4().hex
        if not event.timestamp_ms:
            event.timestamp_ms = int(time.time() * 1000)
        if self._is_output_batch(event):
            if not self.output_batch_session:
                return
            self._output_batch_events[event.event_id] = self.output_batch_session
        try:
            self._event_queue.put_nowait(event)
        except asyncio.QueueFull:
            try:
                dropped = self._event_queue.get_nowait()
                self._output_batch_events.pop(dropped.event_id, None)
            except asyncio.QueueEmpty:
                pass
            try:
                self._event_queue.put_nowait(event)
            except asyncio.QueueFull:
                self._output_batch_events.pop(event.event_id, None)
                logger.warning("GrpcOutboundBridge event queue saturated; dropping oldest event")

    async def send_json(self, payload: dict[str, Any]) -> None:
        """兼容旧服务的 ``ws.send_json(payload)`` 接口，将 dict 转换为 ``AsyncNodeEvent`` 或流监听器帧。"""
        if not isinstance(payload, dict):
            return
        data = payload.get("data")
        body = data if isinstance(data, dict) else payload
        for key_field in ("request_id", "uuid"):
            candidate = body.get(key_field)
            if candidate and str(candidate) in self._stream_listeners:
                target_loop, q = self._stream_listeners[str(candidate)]
                if asyncio.get_running_loop() is target_loop:
                    await q.put(payload)
                else:
                    target_loop.call_soon_threadsafe(q.put_nowait, payload)
                return
        event = self._translate_legacy_payload(payload)
        if event is not None:
            await self.emit_event(event)

    async def websocket_send_json(self, payload: dict[str, Any]) -> None:
        await self.send_json(payload)

    async def send_json_queued(self, payload: dict[str, Any]) -> None:
        await self.send_json(payload)

    def _translate_legacy_payload(
        self, payload: dict[str, Any]
    ) -> async_events_pb2.AsyncNodeEvent | None:
        raw_kind = str(payload.get("action") or payload.get("type") or "")
        msg_type = raw_kind[6:] if raw_kind.startswith("panel:") else raw_kind
        data = payload.get("data")
        body = data if isinstance(data, dict) else payload
        ev = self._base_event()

        if raw_kind == "plugin:runtime_log":
            ev.plugin_runtime_log.CopyFrom(
                async_events_pb2.PluginRuntimeLogEvent(
                    plugin_id=str(body.get("plugin_id") or ""),
                    level=str(body.get("level") or "INFO"),
                    event=str(body.get("event") or ""),
                    message=str(body.get("message") or ""),
                    sequence=int(body.get("sequence") or 0),
                    timestamp=float(body.get("timestamp") or 0.0),
                )
            )
            return ev

        if raw_kind.startswith("plugin:"):
            parts = raw_kind.split(":", 2)
            if len(parts) != 3 or not parts[1] or not parts[2] or not isinstance(body, dict):
                logger.warning("GrpcOutboundBridge dropped malformed plugin node event")
                return None
            payload_json = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
            if len(payload_json.encode("utf-8")) > 1024 * 1024:
                logger.warning("GrpcOutboundBridge dropped oversized plugin node event")
                return None
            ev.plugin_node_action.CopyFrom(
                async_events_pb2.PluginNodeActionEvent(
                    action=raw_kind,
                    payload_json=payload_json,
                )
            )
            return ev

        task_kind = {
            "task:process_start": "start",
            "task:process_output": "output",
            "task:process_stop": "stop",
        }.get(raw_kind)
        if task_kind is not None:
            ev.task_process.CopyFrom(
                async_events_pb2.TaskProcessEvent(
                    event_kind=task_kind,
                    uuid=str(body.get("uuid") or ""),
                    mark=str(body.get("mark") or ""),
                    timestamp=float(body.get("timestamp") or 0.0),
                    line=str(body.get("line") or body.get("data") or ""),
                    code=int(body.get("code") or 0),
                    has_code=body.get("code") is not None,
                    error=str(body.get("error") or ""),
                    interrupted=bool(body.get("interrupted", False)),
                )
            )
            return ev

        if raw_kind == "file:deploy_bundle_progress":
            msg_type = "deploy_bundle_progress"
        elif raw_kind == "file:deploy_bundle_complete":
            msg_type = "deploy_bundle_complete"

        if raw_kind in {"file_download:success", "file_download:failure"}:
            success = raw_kind.endswith(":success")
            ev.file_download_result.CopyFrom(
                async_events_pb2.FileDownloadResultEvent(
                    task=str(body.get("task") or body.get("task_uuid") or ""),
                    file=str(body.get("file") or body.get("file_hash") or ""),
                    success=success,
                    save_path=str(body.get("save_path") or ""),
                    error_type=str(body.get("error_type") or ""),
                    error_content=str(body.get("error_content") or body.get("error") or ""),
                    size_bytes=int(body.get("size_bytes") or 0),
                )
            )
            return ev

        if raw_kind in {"remote_desktop:ready", "remote_desktop:error"}:
            ready = raw_kind.endswith(":ready")
            ev.remote_desktop_status.CopyFrom(
                async_events_pb2.RemoteDesktopStatusEvent(
                    session_id=str(body.get("session_id") or ""),
                    ready=ready,
                    protocol=str(body.get("protocol") or ""),
                    target_host=str(body.get("target_host") or ""),
                    target_port=int(body.get("target_port") or 0),
                    msg=str(body.get("msg") or body.get("error") or ""),
                )
            )
            return ev

        if raw_kind == "panel:per_proc_gpu_batch":
            # per-process GPU samples are carried by TelemetryBatch.accelerator_processes.
            logger.debug("per_proc_gpu legacy batch ignored; TelemetryBatch path is authoritative")
            return None

        if msg_type == "system_maintenance_progress":
            ev.system_maintenance_progress.CopyFrom(
                async_events_pb2.SystemMaintenanceProgressEvent(
                    request_id=str(body.get("request_id") or ""),
                    phase=str(body.get("phase") or ""),
                    current_package=str(body.get("current_package") or ""),
                    completed=int(body.get("completed") or 0),
                    total=int(body.get("total") or 0),
                    output=str(body.get("output") or ""),
                    stream=str(body.get("stream") or ""),
                    output_truncated=bool(body.get("output_truncated", False)),
                )
            )
            return ev

        if msg_type == "system_maintenance_result":
            ev.system_maintenance_result.CopyFrom(
                async_events_pb2.SystemMaintenanceResultEvent(
                    request_id=str(body.get("request_id") or ""),
                    status=str(body.get("status") or ""),
                    error_code=str(body.get("error_code") or ""),
                    error_message=str(body.get("error_message") or ""),
                    exit_code=int(body.get("exit_code") or 0),
                    has_exit_code=body.get("exit_code") is not None,
                    reboot_required=bool(body.get("reboot_required", False)),
                )
            )
            return ev

        if msg_type == "upgrade_status":
            ev.upgrade_status.CopyFrom(
                async_events_pb2.UpgradeStatusEvent(
                    request_id=str(body.get("request_id") or ""),
                    phase=str(body.get("phase") or ""),
                    version=str(body.get("version") or ""),
                    percent=int(body.get("percent") or 0),
                    message=str(body.get("message") or ""),
                    error=str(body.get("error") or ""),
                )
            )
            return ev

        if msg_type == "deploy_bundle_progress":
            ev.deploy_bundle_progress.CopyFrom(
                async_events_pb2.DeployBundleProgressEvent(
                    task_uuid=str(body.get("task_uuid") or ""),
                    event=str(body.get("event") or ""),
                    file=str(body.get("file") or ""),
                    downloaded=int(body.get("downloaded") or 0),
                    timestamp=float(body.get("timestamp") or 0.0),
                )
            )
            return ev

        if msg_type == "deploy_bundle_complete":
            ev.deploy_bundle_complete.CopyFrom(
                async_events_pb2.DeployBundleCompleteEvent(
                    task_uuid=str(body.get("task_uuid") or ""),
                    status=str(body.get("status") or ""),
                    error=str(body.get("error") or ""),
                    downloaded=int(body.get("downloaded") or 0),
                    skipped=int(body.get("skipped") or 0),
                    timestamp=float(body.get("timestamp") or 0.0),
                )
            )
            return ev

        if msg_type == "download_file_result":
            ev.file_download_result.CopyFrom(
                async_events_pb2.FileDownloadResultEvent(
                    task=str(body.get("task") or ""),
                    file=str(body.get("file") or ""),
                    success=bool(body.get("success", False)),
                    save_path=str(body.get("save_path") or ""),
                    error_type=str(body.get("error_type") or ""),
                    error_content=str(body.get("error_content") or ""),
                    size_bytes=int(body.get("size_bytes") or 0),
                )
            )
            return ev

        if msg_type in {"task_process", "task_finish", "task_error", "task_stop", "command_output"}:
            ev.task_process.CopyFrom(
                async_events_pb2.TaskProcessEvent(
                    event_kind=msg_type,
                    uuid=str(body.get("uuid") or ""),
                    mark=str(body.get("mark") or ""),
                    timestamp=float(body.get("timestamp") or 0.0),
                    line=str(body.get("line") or body.get("data") or ""),
                    code=int(body.get("code") or 0),
                    has_code=body.get("code") is not None,
                    error=str(body.get("error") or ""),
                    interrupted=bool(body.get("interrupted", False)),
                )
            )
            return ev

        if msg_type == "exec_shell_single_output":
            raw_payload = body.get("payload") or b""
            if isinstance(raw_payload, str):
                raw_payload = raw_payload.encode("utf-8", errors="replace")
            ev.shell_single_output.CopyFrom(
                async_events_pb2.ShellSingleOutputEvent(
                    request_id=str(body.get("request_id") or ""),
                    stream=str(body.get("stream") or "stdout"),
                    seq=int(body.get("seq") or 0),
                    payload=raw_payload,
                )
            )
            return ev

        if msg_type == "exec_shell_single_completed":
            ev.shell_single_completed.CopyFrom(
                async_events_pb2.ShellSingleCompletedEvent(
                    request_id=str(body.get("request_id") or ""),
                    exit_code=int(body.get("exit_code") or 0),
                    has_exit_code=body.get("exit_code") is not None,
                    finished_at=int(body.get("finished_at") or 0),
                    truncated=bool(body.get("truncated", False)),
                    error=str(body.get("error") or ""),
                )
            )
            return ev

        if msg_type in {"command_async_output", "command_async_completed"}:
            raw_chunk = body.get("chunk") or b""
            if isinstance(raw_chunk, str):
                raw_chunk = raw_chunk.encode("utf-8", errors="replace")
            ev.command_async_output.CopyFrom(
                async_events_pb2.CommandAsyncOutputEvent(
                    event_kind=msg_type,
                    uuid=str(body.get("uuid") or ""),
                    request_id=str(body.get("request_id") or ""),
                    stream=str(body.get("stream") or ""),
                    seq=int(body.get("seq") or 0),
                    chunk=raw_chunk,
                    line=str(body.get("line") or ""),
                    code=int(body.get("code") or 0),
                    has_code=body.get("code") is not None,
                    error=str(body.get("error") or ""),
                    timestamp=float(body.get("timestamp") or 0.0),
                )
            )
            return ev

        if msg_type == "artifact_upload_result":
            ev.artifact_upload_result.CopyFrom(
                async_events_pb2.ArtifactUploadResultEvent(
                    request_id=str(body.get("request_id") or ""),
                    status=str(body.get("status") or ""),
                    checksum_hex=str(body.get("checksum_hex") or ""),
                    size_bytes=int(body.get("size_bytes") or 0),
                    error=str(body.get("error") or ""),
                    completed_at=int(body.get("completed_at") or 0),
                )
            )
            return ev

        if msg_type == "plugin_runtime_log":
            ev.plugin_runtime_log.CopyFrom(
                async_events_pb2.PluginRuntimeLogEvent(
                    plugin_id=str(body.get("plugin_id") or ""),
                    level=str(body.get("level") or "INFO"),
                    event=str(body.get("event") or ""),
                    message=str(body.get("message") or ""),
                    sequence=int(body.get("sequence") or 0),
                    timestamp=float(body.get("timestamp") or 0.0),
                )
            )
            return ev

        if msg_type in {"node_message", "system_message"}:
            ev.node_message.CopyFrom(
                async_events_pb2.NodeMessageEvent(
                    type=msg_type,
                    desc=str(body.get("desc") or body.get("message") or ""),
                    level=str(body.get("level") or "info"),
                )
            )
            return ev

        if msg_type == "action_failed":
            ev.action_failed.CopyFrom(
                async_events_pb2.ActionFailedEvent(
                    request_id=str(body.get("request_id") or ""),
                    action=str(body.get("action") or ""),
                    ok=bool(body.get("ok", False)),
                    error=str(body.get("error") or ""),
                )
            )
            return ev

        if msg_type == "system_operation_result":
            ev.system_operation_result.CopyFrom(
                async_events_pb2.SystemOperationResultEvent(
                    request_id=str(body.get("request_id") or ""),
                    status=str(body.get("status") or ""),
                    error_code=str(body.get("error_code") or ""),
                    error_message=str(body.get("error_message") or ""),
                )
            )
            return ev

        if msg_type == "remote_desktop_status":
            ev.remote_desktop_status.CopyFrom(
                async_events_pb2.RemoteDesktopStatusEvent(
                    session_id=str(body.get("session_id") or ""),
                    ready=bool(body.get("ready", False)),
                    protocol=str(body.get("protocol") or ""),
                    target_host=str(body.get("target_host") or ""),
                    target_port=int(body.get("target_port") or 0),
                    msg=str(body.get("msg") or ""),
                )
            )
            return ev

        if msg_type == "plugin_lifecycle":
            ev.plugin_lifecycle.CopyFrom(
                async_events_pb2.PluginLifecycleEvent(
                    event_kind=str(body.get("event_kind") or ""),
                    plugin_id=str(body.get("plugin_id") or ""),
                    version=str(body.get("version") or ""),
                    sha256=str(body.get("sha256") or ""),
                    ok=bool(body.get("ok", False)),
                    changed=bool(body.get("changed", False)),
                    error=str(body.get("error") or ""),
                    request_id=str(body.get("request_id") or ""),
                )
            )
            return ev

        if msg_type == "drift_probe_result":
            items = []
            raw_results = body.get("results") or []
            if isinstance(raw_results, list):
                for item in raw_results:
                    if isinstance(item, dict):
                        items.append(
                            async_events_pb2.DriftProbeItemResult(
                                probe_uuid=str(item.get("probe_uuid") or ""),
                                value=str(item.get("value") or ""),
                                actual_value=str(item.get("actual_value") or ""),
                            )
                        )
            ev.drift_probe_result.CopyFrom(
                async_events_pb2.DriftProbeResultEvent(
                    run_uuid=str(body.get("run_uuid") or ""),
                    request_id=str(body.get("request_id") or ""),
                    results=items,
                    timestamp=float(body.get("timestamp") or 0.0),
                )
            )
            return ev

        # Unknown legacy actions must be visible in node logs, not silently
        # converted into panel-side Node_Event rows (which would reintroduce a
        # hot-path database write storm).
        logger.warning(f"未映射的节点异步事件已丢弃: action={raw_kind!r}")
        return None


class RequestCaptureBridge:
    """面向单次 RPC 的轻量化 ``ws`` 代理，捕获 ``websocket_send_json`` / ``send_json`` 输出。"""

    def __init__(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        self._loop = loop
        self.messages: list[dict[str, Any]] = []
        self.queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    async def websocket_send_json(self, payload: dict[str, Any]) -> None:
        if isinstance(payload, dict):
            self.messages.append(payload)
            await self.queue.put(payload)

    async def send_json(self, payload: dict[str, Any]) -> None:
        await self.websocket_send_json(payload)

    async def send_json_queued(self, payload: dict[str, Any]) -> None:
        await self.websocket_send_json(payload)

    def push_threadsafe(self, payload: dict[str, Any]) -> None:
        if not isinstance(payload, dict):
            return
        if self._loop is not None and self._loop.is_running():
            self._loop.call_soon_threadsafe(self.messages.append, payload)
            self._loop.call_soon_threadsafe(self.queue.put_nowait, payload)
        else:
            self.messages.append(payload)
            self.queue.put_nowait(payload)

    def last_data(self) -> dict[str, Any]:
        if not self.messages:
            return {}
        last = self.messages[-1]
        data = last.get("data")
        return data if isinstance(data, dict) else last


@dataclass
class RpcNodeContext:
    """运行期注入到 gRPC handler 与拦截器的节点上下文。"""

    config_getter: Callable[[], dict[str, Any]]
    token_getter: Callable[[], str]
    outbound: GrpcOutboundBridge
    services: Any | None = None
    executor_manager: BoundedExecutorManager = field(default_factory=BoundedExecutorManager)
    data_root_getter: Callable[[], Path] | None = None
    on_init_config: Callable[[dict[str, Any]], Awaitable[None]] | None = None
    on_disconnect: Callable[[str], Awaitable[None]] | None = None

    def safe_config(self) -> dict[str, Any]:
        cfg = self.config_getter() or {}
        safe = cfg.get("safe")
        return safe if isinstance(safe, dict) else {}

    def node_uuid(self) -> str:
        """返回当前节点的规范化 UUID（优先读取配置 base.uuid，回退到出站桥绑定标识）。"""
        cfg = self.config_getter() or {}
        base = cfg.get("base")
        if isinstance(base, dict) and base.get("uuid"):
            return str(base["uuid"])
        return self.outbound.current_node_uuid()

    def data_root(self) -> Path:
        if self.data_root_getter is not None:
            return self.data_root_getter()
        from node_agent.storage import get_data_root

        return get_data_root()


_CURRENT_CONTEXT: ContextVar[RpcNodeContext | None] = ContextVar("tenon_rpc_node_context", default=None)
_ACTIVE_POOL: ContextVar[str] = ContextVar("tenon_rpc_active_pool", default="default_blocking")


def get_rpc_context() -> RpcNodeContext:
    ctx = _CURRENT_CONTEXT.get()
    if ctx is None:
        raise GRPCError(Status.INTERNAL, "RPC runtime context not initialized")
    return ctx


def set_rpc_context(ctx: RpcNodeContext):
    return _CURRENT_CONTEXT.set(ctx)


def reset_rpc_context(token) -> None:
    _CURRENT_CONTEXT.reset(token)


def get_active_executor_pool() -> str:
    return _ACTIVE_POOL.get()


def set_active_executor_pool(pool_name: str):
    return _ACTIVE_POOL.set(pool_name)


def reset_active_executor_pool(token) -> None:
    _ACTIVE_POOL.reset(token)
