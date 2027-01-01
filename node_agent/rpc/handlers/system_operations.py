"""系统电源、维护、取消墓碑与包缓存预览/执行 RPC 处理器（SystemOperationService）。"""
from __future__ import annotations

import asyncio
from collections import OrderedDict
import json
from pathlib import Path
import time
from typing import Any
import uuid

from node_agent.gen.tenon_proto.tenon.common.v1.common_pb2 import Ack, SystemProfile
from node_agent.gen.tenon_proto.tenon.gateway.v1 import async_events_pb2
from node_agent.gen.tenon_proto.tenon.node.v1 import system_operation_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.system_operation_grpc import (
    SystemOperationServiceStub,
)
from node_agent.protocol.parsers import (
    parse_maintenance_preview_execute,
    parse_package_cache_execute,
    parse_package_cache_preview,
    parse_system_maintenance,
    parse_system_maintenance_cancel,
    parse_system_operation,
)
from node_agent.rpc.context import RpcNodeContext, get_rpc_context
from node_agent.rpc.proto_helpers import ack_ok
from node_agent.rpc.registry import RpcModuleRegistry
from node_agent.services.maintenance_preview import execute_preview_targets
from node_agent.services.package_cache_preview import (
    collect_package_cache_preview,
    package_cache_snapshot_sha256,
)
from node_agent.services.system_maintenance import (
    MaintenanceExecutionError,
    SystemMaintenanceExecutor,
    detect_system_profile,
)
from node_agent.services.system_operation import (
    SystemOperationExecutionError,
    SystemOperationExecutor,
)
from utils.logger import logger
from utils.security import SecurityError

REGISTRY = RpcModuleRegistry("system_operations")

def _managed_origin(ctx: RpcNodeContext) -> str:
    """只有节点本地登记的 HTTPS 面板可接收仓库凭证。"""
    cfg=ctx.config_getter() or {}; server=cfg.get("server",{})
    if not isinstance(server,dict):raise ValueError("未登记受管软件源")
    origin=server.get("os_repo_origin","")
    if not isinstance(origin,str) or not origin:raise ValueError("未登记受管软件源")
    return origin.rstrip("/")

@REGISTRY.rpc_method(SystemOperationServiceStub,"ApplyManagedRepo",critical=True,safe_flag="system_maintenance",timeout_seconds=30.0,executor_pool="maintenance_preflight")
async def apply_managed_repo(stream: Any) -> None:
    from node_agent.services.managed_repos import Manager
    req=await stream.recv_message();ctx=get_rpc_context()
    def apply():
        profile=detect_system_profile()
        if not profile.elevated or profile.package_manager not in (("apt-get",) if req.sources.format=="apt" else ("dnf","dnf5","yum")):
            raise ValueError("节点不支持该仓库格式")
        return Manager().apply(req.sources,_managed_origin(ctx),req.request_id,int(req.revision))
    result=await ctx.executor_manager.run_blocking("maintenance_preflight",apply)
    await stream.send_message(system_operation_pb2.ManagedRepoState(**result))

@REGISTRY.rpc_method(SystemOperationServiceStub,"RestoreManagedRepo",critical=True,safe_flag="system_maintenance",timeout_seconds=30.0,executor_pool="maintenance_preflight")
async def restore_managed_repo(stream: Any) -> None:
    from node_agent.services.managed_repos import Manager
    req=await stream.recv_message();ctx=get_rpc_context()
    uuid.UUID(req.request_id)
    result=await ctx.executor_manager.run_blocking("maintenance_preflight",lambda:Manager().restore(req.snapshot_id))
    await stream.send_message(system_operation_pb2.ManagedRepoState(**result))

@REGISTRY.rpc_method(SystemOperationServiceStub,"GetManagedRepoState",critical=True,safe_flag="system_maintenance",timeout_seconds=10.0,executor_pool="maintenance_preflight")
async def get_managed_repo_state(stream: Any) -> None:
    from node_agent.services.managed_repos import Manager
    await stream.recv_message();ctx=get_rpc_context()
    result=await ctx.executor_manager.run_blocking("maintenance_preflight",lambda:Manager().status())
    await stream.send_message(system_operation_pb2.ManagedRepoState(**result))

MAINTENANCE_CANCEL_TOMBSTONE_LIMIT = 1024
MAINTENANCE_CANCEL_TOMBSTONE_TTL_SECONDS = 4 * 3600

_SHARED_MAINTENANCE_EXECUTOR = SystemMaintenanceExecutor()
_BACKGROUND_TASKS: set[asyncio.Task[Any]] = set()
_CANCELLED_REQUESTS: OrderedDict[str, float] | None = None


def _maintenance_cancel_tombstone_file() -> Path:
    return Path(__file__).resolve().parents[3] / "data" / "system-maintenance-cancellations.json"


def load_maintenance_cancel_tombstones() -> OrderedDict[str, float]:
    try:
        raw = json.loads(_maintenance_cancel_tombstone_file().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return OrderedDict()
    if not isinstance(raw, list):
        return OrderedDict()
    now = time.time()
    entries: OrderedDict[str, float] = OrderedDict()
    for item in raw[-MAINTENANCE_CANCEL_TOMBSTONE_LIMIT:]:
        if not isinstance(item, dict):
            continue
        req_id, expires_at = item.get("request_id"), item.get("expires_at")
        try:
            uuid.UUID(str(req_id))
        except (ValueError, TypeError, AttributeError):
            continue
        if isinstance(expires_at, (int, float)) and expires_at > now:
            entries[str(req_id)] = float(expires_at)
    return entries


def save_maintenance_cancel_tombstones(entries: OrderedDict[str, float]) -> None:
    path = _maintenance_cancel_tombstone_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(
            json.dumps(
                [{"request_id": rid, "expires_at": exp} for rid, exp in entries.items()],
                separators=(",", ":"),
            ),
            encoding="utf-8",
        )
        temporary.replace(path)
    except OSError as exc:
        logger.warning(f"无法持久化系统维护取消标记: {exc}")


def _cancelled_map() -> OrderedDict[str, float]:
    global _CANCELLED_REQUESTS
    if _CANCELLED_REQUESTS is None:
        _CANCELLED_REQUESTS = load_maintenance_cancel_tombstones()
    return _CANCELLED_REQUESTS


def _profile_pb(profile_data: dict[str, Any]) -> SystemProfile:
    return SystemProfile(
        os_family=str(profile_data.get("os_family") or ""),
        product_name=str(profile_data.get("product_name") or ""),
        version=str(profile_data.get("version") or ""),
        build_version=str(profile_data.get("build_version") or ""),
        architecture=str(profile_data.get("architecture") or ""),
        system_role=str(profile_data.get("system_role") or ""),
        linux_id=str(profile_data.get("linux_id") or ""),
        id_like=str(profile_data.get("id_like") or ""),
        version_id=str(profile_data.get("version_id") or ""),
        version_codename=str(profile_data.get("version_codename") or ""),
        pretty_name=str(profile_data.get("pretty_name") or ""),
        init_system=str(profile_data.get("init_system") or ""),
        package_manager=str(profile_data.get("package_manager") or ""),
        execution_identity=str(profile_data.get("execution_identity") or ""),
        elevated=bool(profile_data.get("elevated", False)),
        supports_sudo=bool(profile_data.get("supports_sudo", False)),
        capabilities=[str(c) for c in (profile_data.get("capabilities") or ())],
        support_state=str(profile_data.get("support_state") or ""),
        reboot_required=bool(profile_data.get("reboot_required", False)),
    )


def _preflight_pb(preflight: dict[str, Any]) -> async_events_pb2.MaintenancePreflight:
    blockers = [
        async_events_pb2.MaintenanceBlocker(
            code=str(b.get("code") or ""),
            message=str(b.get("message") or ""),
        )
        for b in (preflight.get("blockers") or ())
        if isinstance(b, dict)
    ]
    return async_events_pb2.MaintenancePreflight(
        ok=bool(preflight.get("ok", False)),
        blockers=blockers,
        disk_free_bytes=int(preflight.get("disk_free_bytes") or 0),
        requires_privilege=bool(preflight.get("requires_privilege", False)),
    )


async def _emit_maintenance_result(
    ctx: RpcNodeContext,
    request_id: str,
    status: str,
    error_code: str = "",
    error_message: str = "",
    *,
    exit_code: int | None = None,
    preflight: dict[str, Any] | None = None,
    reboot_required: bool = False,
) -> None:
    ev = async_events_pb2.AsyncNodeEvent(
        system_maintenance_result=async_events_pb2.SystemMaintenanceResultEvent(
            request_id=request_id,
            status=status,
            error_code=error_code,
            error_message=error_message[:512] if error_message else "",
            exit_code=int(exit_code) if exit_code is not None else 0,
            has_exit_code=exit_code is not None,
            preflight=_preflight_pb(preflight) if preflight is not None else None,
            reboot_required=bool(reboot_required),
        )
    )
    await ctx.outbound.emit_event(ev)


async def _run_power_operation_bg(ctx: RpcNodeContext, request_id: str, operation: str) -> None:
    await ctx.outbound.emit_event(
        async_events_pb2.AsyncNodeEvent(
            system_operation_result=async_events_pb2.SystemOperationResultEvent(
                request_id=request_id,
                status="executing",
            )
        )
    )
    try:
        await SystemOperationExecutor().execute(operation)
    except SystemOperationExecutionError as exc:
        await ctx.outbound.emit_event(
            async_events_pb2.AsyncNodeEvent(
                system_operation_result=async_events_pb2.SystemOperationResultEvent(
                    request_id=request_id,
                    status="failed",
                    error_code="SYSTEM_OPERATION_FAILED",
                    error_message=str(exc)[:512],
                )
            )
        )


@REGISTRY.rpc_method(
    SystemOperationServiceStub,
    "ExecutePowerOperation",
    critical=True,
    safe_flag="system_operation",
    timeout_seconds=15.0,
)
async def execute_power_operation(stream: Any) -> None:
    req: system_operation_pb2.PowerOperationRequest = await stream.recv_message()
    ctx = get_rpc_context()
    try:
        parsed = parse_system_operation({"request_id": req.request_id, "operation": req.operation})
    except (ValueError, SecurityError) as exc:
        await stream.send_message(
            system_operation_pb2.PowerOperationResponse(
                request_id=str(req.request_id or ""),
                status="failed",
                error_code="INVALID_ARGUMENT",
                error_message=str(exc)[:512],
            )
        )
        return

    task = asyncio.create_task(_run_power_operation_bg(ctx, parsed.request_id, parsed.operation))
    _BACKGROUND_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_TASKS.discard)
    await stream.send_message(
        system_operation_pb2.PowerOperationResponse(
            request_id=parsed.request_id,
            status="accepted",
        )
    )


async def _execute_maintenance_bg(ctx: RpcNodeContext, parsed: Any, profile: Any, repo_config=None) -> None:
    cancelled = _cancelled_map()
    if parsed.request_id in cancelled:
        await _emit_maintenance_result(
            ctx, parsed.request_id, "cancelled", "CANCELLED", "维护任务已在执行前取消"
        )
        return

    async def report(event: dict[str, Any]) -> None:
        await ctx.outbound.emit_event(
            async_events_pb2.AsyncNodeEvent(
                system_maintenance_progress=async_events_pb2.SystemMaintenanceProgressEvent(
                    request_id=parsed.request_id,
                    phase=str(event.get("phase") or ""),
                    current_package=str(event.get("current_package") or ""),
                    completed=int(event.get("completed") or 0),
                    total=int(event.get("total") or 0),
                    output=str(event.get("output") or ""),
                    stream=str(event.get("stream") or ""),
                    output_truncated=bool(event.get("output_truncated", False)),
                )
            )
        )

    try:
        exit_code = await _SHARED_MAINTENANCE_EXECUTOR.execute(
            parsed.request_id,
            profile,
            parsed.operation,
            packages=parsed.packages,
            query=parsed.query,
            package_kind=parsed.package_kind,
            update_ids=parsed.update_ids,
            timeout_seconds=parsed.timeout_seconds,
            progress=report,
            **({"repo_config":repo_config} if repo_config else {}),
        )
    except MaintenanceExecutionError as exc:
        if parsed.request_id in cancelled:
            await _emit_maintenance_result(ctx, parsed.request_id, "cancelled", "CANCELLED", "维护任务已取消")
            return
        await _emit_maintenance_result(ctx, parsed.request_id, "failed", exc.code, exc.message)
        return

    if parsed.request_id in cancelled:
        await _emit_maintenance_result(ctx, parsed.request_id, "cancelled", "CANCELLED", "维护任务已取消")
        return

    structured_result = _SHARED_MAINTENANCE_EXECUTOR.take_structured_result(parsed.request_id)
    structured_reboot = bool(structured_result.get("reboot_required", False)) if structured_result else False
    await _emit_maintenance_result(
        ctx,
        parsed.request_id,
        "succeeded",
        exit_code=exit_code,
        reboot_required=structured_reboot or _SHARED_MAINTENANCE_EXECUTOR.reboot_required(profile),
    )


@REGISTRY.rpc_method(
    SystemOperationServiceStub,
    "ExecuteMaintenance",
    critical=True,
    safe_flag="system_maintenance",
    timeout_seconds=30.0,
    executor_pool="maintenance_preflight",
)
async def execute_maintenance(stream: Any) -> None:
    req: system_operation_pb2.ExecuteMaintenanceRequest = await stream.recv_message()
    ctx = get_rpc_context()
    raw_payload: dict[str, Any] = {
        "request_id": req.request_id,
        "operation": req.operation,
    }
    if req.packages:
        raw_payload["packages"] = list(req.packages)
    if req.update_ids:
        raw_payload["update_ids"] = list(req.update_ids)
    if req.query:
        raw_payload["query"] = req.query
    if req.package_kind:
        raw_payload["package_kind"] = req.package_kind
    if req.timeout_seconds:
        raw_payload["timeout_seconds"] = int(req.timeout_seconds)

    parsed = parse_system_maintenance(raw_payload)
    if parsed.request_id in _cancelled_map():
        await _emit_maintenance_result(
            ctx, parsed.request_id, "cancelled", "CANCELLED", "维护任务已在启动前取消"
        )
        await stream.send_message(ack_ok("maintenance already cancelled", code="CANCELLED"))
        return

    profile = detect_system_profile()
    repo_config=None
    if req.HasField("ephemeral_repo"):
        from dataclasses import replace
        from urllib.parse import urlsplit
        from node_agent.services.managed_repos import validate
        bundle=req.ephemeral_repo
        try:
            origin=_managed_origin(ctx)
            validate(bundle,origin)
            if not bundle.password.startswith("task_") or profile.package_manager not in (("apt-get",) if bundle.format=="apt" else ("dnf","dnf5","yum")):
                raise ValueError
            endpoint=urlsplit(origin)
            profile=replace(profile,repository_configuration_verified=True,
                repository_endpoints=(f"{endpoint.hostname}:{endpoint.port or 443}",))
            repo_config=(bundle,origin)
        except (ValueError,TypeError):
            await stream.send_message(Ack(ok=False,code="REPOSITORY_CONFIG_INVALID",message="受管软件源配置无效"))
            return
    try:
        preflight = await asyncio.wait_for(
            ctx.executor_manager.run_blocking(
                "maintenance_preflight",
                _SHARED_MAINTENANCE_EXECUTOR.preflight,
                profile,
                parsed.operation,
            ),
            timeout=5.0,
        )
    except asyncio.TimeoutError:
        preflight = {
            "ok": False,
            "blockers": [{"code": "PRECHECK_TIMEOUT", "message": "软件源预检超时，请确认网络和 DNS 后重试"}],
            "disk_free_bytes": 0,
            "requires_privilege": False,
        }

    if not bool(preflight.get("ok")):
        await _emit_maintenance_result(
            ctx,
            parsed.request_id,
            "failed",
            "PRECHECK_FAILED",
            "系统维护预检未通过",
            preflight=preflight,
        )
        await stream.send_message(Ack(ok=False, code="PRECHECK_FAILED", message="系统维护预检未通过"))
        return

    await ctx.outbound.emit_event(
        async_events_pb2.AsyncNodeEvent(
            system_maintenance_progress=async_events_pb2.SystemMaintenanceProgressEvent(
                request_id=parsed.request_id,
                phase="accepted",
                profile=_profile_pb(profile.to_data()),
                preflight=_preflight_pb(preflight),
            )
        )
    )
    task = asyncio.create_task(_execute_maintenance_bg(ctx, parsed, profile, repo_config) if repo_config else _execute_maintenance_bg(ctx, parsed, profile))
    _BACKGROUND_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_TASKS.discard)
    await stream.send_message(ack_ok("maintenance accepted", code="ACCEPTED"))


@REGISTRY.rpc_method(
    SystemOperationServiceStub,
    "CancelMaintenance",
    critical=True,
    safe_flag="system_maintenance",
    timeout_seconds=15.0,
)
async def cancel_maintenance(stream: Any) -> None:
    req: system_operation_pb2.CancelMaintenanceRequest = await stream.recv_message()
    ctx = get_rpc_context()
    parsed = parse_system_maintenance_cancel({"request_id": req.request_id})
    cancelled = _cancelled_map()
    cancelled[parsed.request_id] = time.time() + MAINTENANCE_CANCEL_TOMBSTONE_TTL_SECONDS
    cancelled.move_to_end(parsed.request_id)
    while len(cancelled) > MAINTENANCE_CANCEL_TOMBSTONE_LIMIT:
        cancelled.popitem(last=False)
    save_maintenance_cancel_tombstones(cancelled)
    await _SHARED_MAINTENANCE_EXECUTOR.cancel(parsed.request_id)
    await ctx.outbound.emit_event(
        async_events_pb2.AsyncNodeEvent(
            system_maintenance_progress=async_events_pb2.SystemMaintenanceProgressEvent(
                request_id=parsed.request_id,
                phase="cancelling",
            )
        )
    )
    await stream.send_message(ack_ok("maintenance cancellation recorded"))


@REGISTRY.rpc_method(
    SystemOperationServiceStub,
    "PreviewMaintenanceExecute",
    critical=True,
    safe_flag="maintenance_preview_execute",
    timeout_seconds=120.0,
)
async def preview_maintenance_execute(stream: Any) -> None:
    req: system_operation_pb2.PreviewMaintenanceExecuteRequest = await stream.recv_message()
    payload = {
        "request_id": req.request_id,
        "preview_id": req.preview_id,
        "snapshot_sha256": req.snapshot_sha256,
        "targets": [
            {
                "resource_type": t.resource_type,
                "resource_id": t.resource_id,
                "labels": dict(t.labels),
            }
            for t in req.targets
        ],
    }
    try:
        parsed = parse_maintenance_preview_execute(payload)
        res = await asyncio.to_thread(execute_preview_targets, parsed.targets)
        res_data = res.to_data()
        items = [
            system_operation_pb2.MaintenancePreviewOutcomeItem(
                resource_type=str(i.get("resource_type") or ""),
                resource_id=str(i.get("resource_id") or ""),
                status=str(i.get("status") or ""),
                reason=str(i.get("reason") or ""),
            )
            for i in (res_data.get("items") or ())
            if isinstance(i, dict)
        ]
        await stream.send_message(
            system_operation_pb2.PreviewMaintenanceExecuteResponse(
                request_id=parsed.request_id,
                preview_id=parsed.preview_id,
                snapshot_sha256=parsed.snapshot_sha256,
                ok=True,
                result=system_operation_pb2.MaintenancePreviewResultData(
                    items=items,
                    actual_freed_bytes=int(res_data.get("actual_freed_bytes") or 0),
                    before_disk={str(k): int(v) for k, v in (res_data.get("before_disk") or {}).items()},
                    after_disk={str(k): int(v) for k, v in (res_data.get("after_disk") or {}).items()},
                ),
            )
        )
    except (ValueError, SecurityError, OSError) as exc:
        await stream.send_message(
            system_operation_pb2.PreviewMaintenanceExecuteResponse(
                request_id=req.request_id,
                preview_id=req.preview_id,
                snapshot_sha256=req.snapshot_sha256,
                ok=False,
                error_code="MAINTENANCE_PREVIEW_EXECUTE_FAILED",
                error=str(exc)[:512],
            )
        )


@REGISTRY.rpc_method(
    SystemOperationServiceStub,
    "PreviewPackageCache",
    critical=True,
    safe_flag="package_cache_preview",
    timeout_seconds=30.0,
    executor_pool="package_cache",
)
async def preview_package_cache(stream: Any) -> None:
    req: system_operation_pb2.PreviewPackageCacheRequest = await stream.recv_message()
    ctx = get_rpc_context()
    try:
        parsed = parse_package_cache_preview({"request_id": req.request_id})
        profile = detect_system_profile()
        if not profile.package_manager:
            raise ValueError("当前节点未发现受支持的软件包管理器")
        result = await asyncio.wait_for(
            ctx.executor_manager.run_blocking(
                "package_cache",
                lambda: collect_package_cache_preview(package_manager=profile.package_manager),
            ),
            timeout=10.0,
        )
        sources = [
            system_operation_pb2.PackageCacheSource(
                source_id=str(s.get("source_id") or ""),
                package_manager=str(s.get("package_manager") or ""),
                category=str(s.get("category") or ""),
                size_bytes=int(s.get("size_bytes") or 0),
                truncated=bool(s.get("truncated", False)),
            )
            for s in (result.get("sources") or ())
            if isinstance(s, dict)
        ]
        await stream.send_message(
            system_operation_pb2.PreviewPackageCacheResponse(
                request_id=parsed.request_id,
                ok=True,
                result=system_operation_pb2.PackageCachePreviewData(
                    platform=str(result.get("platform") or ""),
                    sources=sources,
                    estimated_reclaimable_bytes=int(result.get("estimated_reclaimable_bytes") or 0),
                    snapshot_sha256=str(result.get("snapshot_sha256") or ""),
                ),
            )
        )
    except Exception as exc:
        await stream.send_message(
            system_operation_pb2.PreviewPackageCacheResponse(
                request_id=req.request_id,
                ok=False,
                error_code="PACKAGE_CACHE_PREVIEW_FAILED",
                error=str(exc)[:512],
            )
        )


@REGISTRY.rpc_method(
    SystemOperationServiceStub,
    "ExecutePackageCache",
    critical=True,
    safe_flag="package_cache_execute",
    timeout_seconds=120.0,
    executor_pool="package_cache",
)
async def execute_package_cache(stream: Any) -> None:
    req: system_operation_pb2.ExecutePackageCacheRequest = await stream.recv_message()
    ctx = get_rpc_context()
    try:
        parsed = parse_package_cache_execute(
            {
                "request_id": req.request_id,
                "preview_id": req.preview_id,
                "snapshot_sha256": req.snapshot_sha256,
                "package_manager": req.package_manager,
            }
        )
        profile = detect_system_profile()
        if profile.package_manager != parsed.package_manager:
            raise ValueError("包管理器与冻结预览不一致")
        preflight = await asyncio.to_thread(
            _SHARED_MAINTENANCE_EXECUTOR.preflight,
            profile,
            "clean_package_cache",
        )
        if not preflight.get("ok"):
            raise ValueError("包缓存清理预检未通过")
        before = await ctx.executor_manager.run_blocking(
            "package_cache",
            lambda: collect_package_cache_preview(package_manager=parsed.package_manager),
        )
        if package_cache_snapshot_sha256(before) != parsed.snapshot_sha256:
            raise ValueError("包缓存资源已变化，冻结预览不再有效")
        await _SHARED_MAINTENANCE_EXECUTOR.execute(parsed.request_id, profile, "clean_package_cache")
        after = await ctx.executor_manager.run_blocking(
            "package_cache",
            lambda: collect_package_cache_preview(package_manager=parsed.package_manager),
        )
        freed = max(
            0,
            int(before["estimated_reclaimable_bytes"]) - int(after["estimated_reclaimable_bytes"]),
        )
        await stream.send_message(
            system_operation_pb2.ExecutePackageCacheResponse(
                request_id=parsed.request_id,
                preview_id=parsed.preview_id,
                snapshot_sha256=parsed.snapshot_sha256,
                ok=True,
                result=system_operation_pb2.PackageCacheExecutionData(
                    actual_freed_bytes=freed,
                    before_reclaimable_bytes=int(before["estimated_reclaimable_bytes"]),
                    after_reclaimable_bytes=int(after["estimated_reclaimable_bytes"]),
                    package_manager=parsed.package_manager,
                ),
            )
        )
    except Exception as exc:
        await stream.send_message(
            system_operation_pb2.ExecutePackageCacheResponse(
                request_id=req.request_id,
                preview_id=req.preview_id,
                snapshot_sha256=req.snapshot_sha256,
                ok=False,
                error_code="PACKAGE_CACHE_EXECUTE_FAILED",
                error=str(exc)[:512],
            )
        )
