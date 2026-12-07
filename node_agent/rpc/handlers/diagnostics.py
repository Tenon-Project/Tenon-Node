"""诊断、日志检索/跟随、清单采集、GPU 健康与漂移探针 RPC 处理器（DiagnosticsService）。"""
from __future__ import annotations

import asyncio
from collections import OrderedDict
import json
import subprocess
import time
from typing import Any

from node_agent.gen.tenon_proto.tenon.gateway.v1 import lifecycle_pb2
from node_agent.gen.tenon_proto.tenon.node.v1 import diagnostics_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.diagnostics_grpc import DiagnosticsServiceStub
from node_agent.protocol.parsers import (
    parse_collect_drift_probe,
    parse_diagnostic_collect,
    parse_gpu_health_collect,
    parse_inventory_collect,
    parse_network_diagnose,
    parse_package_inventory_collect,
    parse_system_log_follow,
    parse_system_log_query,
)
from node_agent.rpc.context import RpcNodeContext, get_rpc_context
from node_agent.rpc.proto_helpers import json_fallback_from_obj, json_fallback_to_obj
from node_agent.rpc.registry import RpcModuleRegistry
from node_agent.services.diagnostics import (
    DiagnosticCollectionRequest,
    collect as collect_diagnostic,
)
from node_agent.services.drift_probe import DriftProbeService
from node_agent.services.gpu_health import collect_gpu_health
from node_agent.services.inventory import collect_inventory
from node_agent.services.network_diagnostics import (
    DiagnosticRequest,
    execute as execute_network_diagnostic,
)
from node_agent.services.package_inventory import collect_package_inventory
from node_agent.services.system_logs import SystemLogQuery, follow_logs, query_logs
from utils.node import collect_static_mig_inventory
from utils.security import SecurityError

REGISTRY = RpcModuleRegistry("diagnostics")

_INVENTORY_CACHE: OrderedDict[tuple[str, str], tuple[float, dict[str, Any]]] = OrderedDict()
_INVENTORY_TASKS: dict[tuple[str, str], asyncio.Task[Any]] = {}


async def _collect_inventory_once(
    *,
    collection_kind: str,
    request_id: str,
    collector: Any,
    args: tuple[object, ...],
) -> dict[str, Any]:
    now = time.monotonic()
    key = (collection_kind, request_id)
    for expired_key, (expires_at, _result) in tuple(_INVENTORY_CACHE.items()):
        if expires_at <= now:
            _INVENTORY_CACHE.pop(expired_key, None)
    cached = _INVENTORY_CACHE.get(key)
    if cached is not None:
        _INVENTORY_CACHE.move_to_end(key)
        return cached[1]
    task = _INVENTORY_TASKS.get(key)
    if task is None:
        task = asyncio.create_task(asyncio.to_thread(collector, *args))
        _INVENTORY_TASKS[key] = task
    try:
        result = await asyncio.shield(task)
    finally:
        if task.done():
            _INVENTORY_TASKS.pop(key, None)
    if not isinstance(result, dict):
        raise ValueError("节点清单结果格式非法")
    _INVENTORY_CACHE[key] = (time.monotonic() + 300.0, result)
    _INVENTORY_CACHE.move_to_end(key)
    while len(_INVENTORY_CACHE) > 32:
        _INVENTORY_CACHE.popitem(last=False)
    return result


def build_mig_inventory_pb(raw: dict[str, Any]) -> lifecycle_pb2.MigInventoryReport:
    gpus_pb = []
    for gpu in raw.get("gpus") or ():
        if not isinstance(gpu, dict):
            continue
        slices_pb = [
            lifecycle_pb2.MigSliceInfo(
                slice_uuid=str(s.get("slice_uuid") or ""),
                parent_gpu_uuid=str(s.get("parent_gpu_uuid") or ""),
                gpu_index=int(s.get("gpu_index") or 0),
                gi_id=int(s.get("gi_id") or 0),
                ci_id=int(s.get("ci_id") or 0),
                profile=str(s.get("profile") or ""),
                memory_size_mib=int(s.get("memory_size_mib") or 0),
                compute_slices=int(s.get("compute_slices") or 0),
            )
            for s in (gpu.get("slices") or ())
            if isinstance(s, dict)
        ]
        gpus_pb.append(
            lifecycle_pb2.MigGpuInfo(
                gpu_uuid=str(gpu.get("gpu_uuid") or ""),
                gpu_index=int(gpu.get("gpu_index") or 0),
                name=str(gpu.get("name") or ""),
                mig_mode=str(gpu.get("mig_mode") or ""),
                memory_total_mib=int(gpu.get("memory_total_mib") or 0),
                slices=slices_pb,
                vendor=str(gpu.get("vendor") or ""),
                accelerator_backend=str(gpu.get("accelerator_backend") or ""),
                architecture=str(gpu.get("architecture") or ""),
                generation=str(gpu.get("generation") or ""),
                sdk_family=str(gpu.get("sdk_family") or ""),
                sdk_version=str(gpu.get("sdk_version") or ""),
                compute_capability=str(gpu.get("compute_capability") or ""),
                driver_version=str(gpu.get("driver_version") or ""),
            )
        )
    return lifecycle_pb2.MigInventoryReport(
        node_uuid=str(raw.get("node_uuid") or ""),
        timestamp=int(raw.get("timestamp") or 0),
        gpus=gpus_pb,
    )


@REGISTRY.rpc_method(
    DiagnosticsServiceStub,
    "NetworkDiagnose",
    critical=True,
    safe_flag="network_diagnose",
    timeout_seconds=20.0,
)
async def network_diagnose(stream: Any) -> None:
    req: diagnostics_pb2.NetworkDiagnoseRequest = await stream.recv_message()
    ctx = get_rpc_context()
    try:
        payload: dict[str, Any] = {
            "request_id": req.request_id,
            "kind": req.kind,
            "target": req.target,
        }
        if req.port:
            payload["port"] = int(req.port)
        if req.timeout_seconds:
            payload["timeout_seconds"] = int(req.timeout_seconds)
        if req.has_panel_time_unix_ms:
            payload["panel_time_unix_ms"] = int(req.panel_time_unix_ms)
        parsed = parse_network_diagnose(payload)
        result = await asyncio.to_thread(
            execute_network_diagnostic,
            DiagnosticRequest(
                kind=parsed.kind,
                target=parsed.target,
                port=parsed.port,
                timeout_seconds=parsed.timeout_seconds,
                panel_time_unix_ms=parsed.panel_time_unix_ms,
            ),
            config=ctx.config_getter(),
        )
        await stream.send_message(
            diagnostics_pb2.NetworkDiagnoseResponse(
                request_id=parsed.request_id,
                ok=True,
                result=json_fallback_from_obj(result),
            )
        )
    except Exception as exc:
        await stream.send_message(
            diagnostics_pb2.NetworkDiagnoseResponse(
                request_id=req.request_id,
                ok=False,
                error_code="NETWORK_DIAGNOSE_FAILED",
                error=str(exc)[:512],
            )
        )


@REGISTRY.rpc_method(
    DiagnosticsServiceStub,
    "CollectDiagnostic",
    critical=True,
    safe_flag="diagnostic_collect",
    timeout_seconds=60.0,
)
async def collect_diagnostic_rpc(stream: Any) -> None:
    req: diagnostics_pb2.CollectDiagnosticRequest = await stream.recv_message()
    try:
        parsed = parse_diagnostic_collect(
            {"request_id": req.request_id, "template": req.template}
        )
        local_path, size_bytes = await asyncio.to_thread(
            collect_diagnostic,
            DiagnosticCollectionRequest(parsed.request_id, parsed.template),
        )
        await stream.send_message(
            diagnostics_pb2.CollectDiagnosticResponse(
                request_id=parsed.request_id,
                ok=True,
                local_path=str(local_path),
                size_bytes=int(size_bytes),
            )
        )
    except (ValueError, SecurityError, OSError) as exc:
        await stream.send_message(
            diagnostics_pb2.CollectDiagnosticResponse(
                request_id=req.request_id,
                ok=False,
                error_code="DIAGNOSTIC_COLLECT_FAILED",
                error=str(exc)[:512],
            )
        )


@REGISTRY.rpc_method(
    DiagnosticsServiceStub,
    "QuerySystemLogs",
    critical=True,
    safe_flag="system_log_query",
    timeout_seconds=30.0,
)
async def query_system_logs(stream: Any) -> None:
    req: diagnostics_pb2.QuerySystemLogsRequest = await stream.recv_message()
    try:
        payload: dict[str, Any] = {
            "request_id": req.request_id,
            "source": req.source,
        }
        if req.since_minutes:
            payload["since_minutes"] = int(req.since_minutes)
        if req.limit:
            payload["limit"] = int(req.limit)
        if req.service_id:
            payload["service_id"] = req.service_id
        if req.contains:
            payload["contains"] = req.contains
        if req.severity:
            payload["severity"] = req.severity
        parsed = parse_system_log_query(payload)
        result = await asyncio.to_thread(
            query_logs,
            SystemLogQuery(
                parsed.source,
                parsed.since_minutes,
                parsed.limit,
                parsed.service_id,
                parsed.contains,
                parsed.severity,
            ),
        )
        await stream.send_message(
            diagnostics_pb2.QuerySystemLogsResponse(
                request_id=parsed.request_id,
                ok=True,
                result=json_fallback_from_obj(result),
            )
        )
    except (ValueError, SecurityError, OSError, subprocess.TimeoutExpired) as exc:
        await stream.send_message(
            diagnostics_pb2.QuerySystemLogsResponse(
                request_id=req.request_id,
                ok=False,
                error_code="SYSTEM_LOG_QUERY_FAILED",
                error=str(exc)[:512],
            )
        )


@REGISTRY.rpc_method(
    DiagnosticsServiceStub,
    "FollowSystemLogs",
    critical=True,
    safe_flag="system_log_follow",
    timeout_seconds=0.0,
)
async def follow_system_logs(stream: Any) -> None:
    req: diagnostics_pb2.FollowSystemLogsRequest = await stream.recv_message()
    payload: dict[str, Any] = {
        "request_id": req.request_id,
        "source": req.source,
    }
    if req.service_id:
        payload["service_id"] = req.service_id
    if req.contains:
        payload["contains"] = req.contains
    if req.max_seconds:
        payload["max_seconds"] = int(req.max_seconds)
    parsed = parse_system_log_follow(payload)

    await stream.send_message(
        diagnostics_pb2.SystemLogFollowFrame(
            event_kind="started",
            request_id=parsed.request_id,
        )
    )
    status = "completed"
    error_code = ""
    error = ""
    try:
        query = SystemLogQuery(parsed.source, 1, 1000, parsed.service_id, parsed.contains)
        async for sequence, entry in follow_logs(query, max_seconds=parsed.max_seconds):
            entry_text = entry if isinstance(entry, str) else json.dumps(entry, ensure_ascii=False, default=str)
            entry_fb = json_fallback_from_obj(entry) if isinstance(entry, dict) else None
            await stream.send_message(
                diagnostics_pb2.SystemLogFollowFrame(
                    event_kind="entry",
                    request_id=parsed.request_id,
                    sequence=int(sequence),
                    entry=entry_text,
                    entry_data=entry_fb,
                )
            )
    except asyncio.CancelledError:
        status = "stopped"
    except Exception as exc:
        status = "failed"
        error_code = "SYSTEM_LOG_FOLLOW_FAILED"
        error = str(exc)[:512]
    await stream.send_message(
        diagnostics_pb2.SystemLogFollowFrame(
            event_kind="result",
            request_id=parsed.request_id,
            status=status,
            error_code=error_code,
            error=error,
        )
    )


@REGISTRY.rpc_method(
    DiagnosticsServiceStub,
    "CollectInventory",
    critical=True,
    safe_flag="inventory_collect",
    timeout_seconds=30.0,
)
async def collect_inventory_rpc(stream: Any) -> None:
    req: diagnostics_pb2.CollectInventoryRequest = await stream.recv_message()
    ctx = get_rpc_context()
    try:
        parsed = parse_inventory_collect({"request_id": req.request_id})
        result = await _collect_inventory_once(
            collection_kind="hardware",
            request_id=parsed.request_id,
            collector=collect_inventory,
            args=(ctx.config_getter(),),
        )
        await stream.send_message(
            diagnostics_pb2.CollectInventoryResponse(
                request_id=parsed.request_id,
                ok=True,
                result=json_fallback_from_obj(result),
            )
        )
    except (ValueError, SecurityError, OSError) as exc:
        await stream.send_message(
            diagnostics_pb2.CollectInventoryResponse(
                request_id=req.request_id,
                ok=False,
                error_code="INVENTORY_COLLECT_FAILED",
                error=str(exc)[:512],
            )
        )


@REGISTRY.rpc_method(
    DiagnosticsServiceStub,
    "CollectPackageInventory",
    critical=True,
    safe_flag="package_inventory_collect",
    timeout_seconds=45.0,
)
async def collect_package_inventory_rpc(stream: Any) -> None:
    req: diagnostics_pb2.CollectPackageInventoryRequest = await stream.recv_message()
    try:
        parsed = parse_package_inventory_collect({"request_id": req.request_id})
        result = await _collect_inventory_once(
            collection_kind="packages",
            request_id=parsed.request_id,
            collector=collect_package_inventory,
            args=(),
        )
        pkgs = [
            diagnostics_pb2.PackageInventoryEntry(
                name=str(p.get("name") or ""),
                version=str(p.get("version") or ""),
                source=str(p.get("source") or ""),
            )
            for p in (result.get("packages") or ())
            if isinstance(p, dict)
        ]
        await stream.send_message(
            diagnostics_pb2.CollectPackageInventoryResponse(
                request_id=parsed.request_id,
                ok=True,
                result=diagnostics_pb2.PackageInventoryData(
                    platform=str(result.get("platform") or ""),
                    package_manager=str(result.get("package_manager") or ""),
                    agent_version=str(result.get("agent_version") or ""),
                    reboot_required=bool(result.get("reboot_required", False)),
                    truncated=bool(result.get("truncated", False)),
                    packages=pkgs,
                ),
            )
        )
    except (ValueError, SecurityError, OSError, subprocess.TimeoutExpired) as exc:
        await stream.send_message(
            diagnostics_pb2.CollectPackageInventoryResponse(
                request_id=req.request_id,
                ok=False,
                error_code="PACKAGE_INVENTORY_COLLECT_FAILED",
                error=str(exc)[:512],
            )
        )


@REGISTRY.rpc_method(
    DiagnosticsServiceStub,
    "CollectGpuHealth",
    critical=True,
    safe_flag="gpu_health_collect",
    timeout_seconds=30.0,
)
async def collect_gpu_health_rpc(stream: Any) -> None:
    req: diagnostics_pb2.CollectGpuHealthRequest = await stream.recv_message()
    try:
        parsed = parse_gpu_health_collect({"request_id": req.request_id})
        result = await _collect_inventory_once(
            collection_kind="gpu_health",
            request_id=parsed.request_id,
            collector=collect_gpu_health,
            args=(),
        )
        await stream.send_message(
            diagnostics_pb2.CollectGpuHealthResponse(
                request_id=parsed.request_id,
                ok=True,
                result=json_fallback_from_obj(result),
            )
        )
    except (ValueError, SecurityError, OSError, subprocess.TimeoutExpired) as exc:
        await stream.send_message(
            diagnostics_pb2.CollectGpuHealthResponse(
                request_id=req.request_id,
                ok=False,
                error_code="GPU_HEALTH_COLLECT_FAILED",
                error=str(exc)[:512],
            )
        )


@REGISTRY.rpc_method(
    DiagnosticsServiceStub,
    "CollectMigInventory",
    critical=True,
    safe_flag=None,
    timeout_seconds=30.0,
)
async def collect_mig_inventory_rpc(stream: Any) -> None:
    req: diagnostics_pb2.CollectMigInventoryRequest = await stream.recv_message()
    ctx = get_rpc_context()
    cfg = ctx.config_getter() or {}
    server_cfg = cfg.get("server") if isinstance(cfg, dict) else {}
    node_uuid = str(
        (server_cfg or {}).get("node_uuid") or (server_cfg or {}).get("client_name") or ""
    ).strip()
    try:
        raw = await asyncio.to_thread(collect_static_mig_inventory, node_uuid)
        await stream.send_message(
            diagnostics_pb2.CollectMigInventoryResponse(
                request_id=req.request_id,
                ok=True,
                inventory=build_mig_inventory_pb(raw if isinstance(raw, dict) else {}),
            )
        )
    except Exception as exc:
        await stream.send_message(
            diagnostics_pb2.CollectMigInventoryResponse(
                request_id=req.request_id,
                ok=False,
                error=str(exc)[:512],
            )
        )


@REGISTRY.rpc_method(
    DiagnosticsServiceStub,
    "CollectDriftProbe",
    critical=True,
    safe_flag="drift_probe",
    timeout_seconds=30.0,
)
async def collect_drift_probe_rpc(stream: Any) -> None:
    req: diagnostics_pb2.CollectDriftProbeRequest = await stream.recv_message()
    ctx = get_rpc_context()
    probes_raw = [
        {
            "uuid": p.uuid,
            "type": p.type,
            "config": json_fallback_to_obj(p.config, {}),
        }
        for p in req.probes
    ]
    parsed = parse_collect_drift_probe(
        {
            "run_uuid": req.run_uuid,
            "request_id": req.request_id,
            "probes": probes_raw,
        }
    )
    from node_agent.rpc.context import RequestCaptureBridge

    bridge = RequestCaptureBridge()
    service = DriftProbeService(bridge)
    await service.collect(
        run_uuid=parsed.run_uuid,
        probes=list(parsed.probes),
        request_id=parsed.request_id,
    )
    data = bridge.last_data()
    items = [
        diagnostics_pb2.DriftProbeResultItem(
            probe_uuid=str(item.get("probe_uuid") or ""),
            value=str(item.get("value") or ""),
            actual_value=str(item.get("actual_value") or ""),
        )
        for item in (data.get("results") or ())
        if isinstance(item, dict)
    ]
    await stream.send_message(
        diagnostics_pb2.CollectDriftProbeResponse(
            run_uuid=str(data.get("run_uuid") or parsed.run_uuid),
            request_id=str(data.get("request_id") or parsed.request_id),
            results=items,
            timestamp=float(data.get("timestamp") or time.time()),
        )
    )
