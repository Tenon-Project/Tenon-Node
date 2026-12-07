"""系统服务/防火墙受控管理与系统用户管理 RPC 处理器（SystemManagementService）。"""
from __future__ import annotations

import asyncio
from typing import Any

from node_agent.gen.tenon_proto.tenon.node.v1 import system_management_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.system_management_grpc import (
    SystemManagementServiceStub,
)
from node_agent.rpc.context import RpcNodeContext, get_rpc_context
from node_agent.rpc.proto_helpers import json_fallback_from_obj
from node_agent.rpc.registry import RpcModuleRegistry
from node_agent.services.system_management import (
    ManagementError,
    ManagementOperation,
    SystemManagementService,
)
from utils.logger import logger

REGISTRY = RpcModuleRegistry("system_management")

_SHARED_MANAGEMENT = SystemManagementService()


async def recover_system_management_rollbacks(ctx: RpcNodeContext | None = None) -> None:
    try:
        outcomes = await _SHARED_MANAGEMENT.recover_expired_rollbacks()
    except Exception as exc:
        logger.error(f"系统管理防火墙回滚恢复失败: {exc}")
        return
    for request_id, outcome in outcomes:
        if outcome == "rollback_failed":
            logger.error(f"防火墙回滚恢复失败 request_id={request_id}")
        else:
            logger.warning(f"已恢复过期防火墙快照 request_id={request_id}")


async def system_user_reconcile(ctx: RpcNodeContext) -> None:
    from node_agent.rpc.handlers.storage import _active_workload_ids, build_context_storage_actions
    from node_agent.services.system_users import UserGarbageCollector
    from node_agent.services.system_users.actions import _service_from_config

    storage_actions = build_context_storage_actions(ctx)
    collector = UserGarbageCollector(
        _service_from_config(ctx.config_getter),
        active_workloads=lambda: _active_workload_ids(ctx, storage_actions),
    )
    report = await asyncio.to_thread(collector.reconcile_on_start)
    if report.get("orphaned_records") or report.get("adopted_accounts"):
        logger.warning(
            "受管用户启动恢复: 孤儿记录 "
            f"{len(report.get('orphaned_records') or ())} 项, "
            f"收编账户 {len(report.get('adopted_accounts') or ())} 项"
        )


async def system_user_gc(ctx: RpcNodeContext) -> None:
    from node_agent.rpc.handlers.storage import _active_workload_ids, build_context_storage_actions
    from node_agent.services.system_users import UserGarbageCollector
    from node_agent.services.system_users.actions import _service_from_config

    storage_actions = build_context_storage_actions(ctx)
    collector = UserGarbageCollector(
        _service_from_config(ctx.config_getter),
        active_workloads=lambda: _active_workload_ids(ctx, storage_actions),
    )
    report = await asyncio.to_thread(collector.run_once)
    if report.error:
        logger.warning(f"受管用户 GC 未完成: {report.error}")


@REGISTRY.rpc_method(
    SystemManagementServiceStub,
    "ProbeCapabilities",
    critical=True,
    safe_flag="system_service_management",
    timeout_seconds=15.0,
)
async def probe_capabilities(stream: Any) -> None:
    req: system_management_pb2.ProbeCapabilitiesRequest = await stream.recv_message()
    report = _SHARED_MANAGEMENT.probe.detect(refresh=bool(req.refresh))
    data = report.to_data()
    await stream.send_message(
        system_management_pb2.ProbeCapabilitiesResponse(
            platform=str(data.get("platform") or ""),
            version=str(data.get("version") or ""),
            distribution=str(data.get("distribution") or ""),
            service_backend=str(data.get("service_backend") or ""),
            firewall_backend=str(data.get("firewall_backend") or ""),
            service_operations=[str(x) for x in (data.get("service_operations") or ())],
            firewall_capabilities=[str(x) for x in (data.get("firewall_capabilities") or ())],
            elevated=bool(data.get("elevated", False)),
            restricted=bool(data.get("restricted", False)),
            reasons=[str(x) for x in (data.get("reasons") or ())],
            detected_at=int(data.get("detected_at") or 0),
        )
    )


@REGISTRY.rpc_method(
    SystemManagementServiceStub,
    "ApplyManagementOperation",
    critical=True,
    safe_flag="system_service_management",
    timeout_seconds=60.0,
)
async def apply_management_operation(stream: Any) -> None:
    req: system_management_pb2.ManagementOperationRequest = await stream.recv_message()
    ctx = get_rpc_context()
    payload: dict[str, Any] = {
        "request_id": req.request_id,
        "domain": req.domain,
        "operation": req.operation,
        "resource_id": req.resource_id,
        "confirm_token": req.confirm_token,
        "preview_operation": req.preview_operation,
        "risk_approved": bool(req.risk_approved),
    }
    if req.service_ids:
        payload["service_ids"] = list(req.service_ids)
    if req.HasField("rule"):
        rule_dict: dict[str, Any] = {
            "name": req.rule.name,
            "direction": req.rule.direction,
            "action": req.rule.action,
            "protocol": req.rule.protocol,
            "source_addresses": list(req.rule.source_addresses),
            "destination_addresses": list(req.rule.destination_addresses),
            "source_ports": list(req.rule.source_ports),
            "destination_ports": list(req.rule.destination_ports),
            "interfaces": list(req.rule.interfaces),
            "address_family": req.rule.address_family,
            "persistent": bool(req.rule.persistent),
            "description": req.rule.description,
        }
        if req.rule.has_priority:
            rule_dict["priority"] = int(req.rule.priority)
        payload["rule"] = rule_dict

    try:
        operation = ManagementOperation.from_data(payload)
    except ManagementError as exc:
        await stream.send_message(
            system_management_pb2.ManagementOperationResponse(
                request_id=req.request_id,
                ok=False,
                operation=req.operation,
                error_code="invalid_parameter",
                message=exc.message,
            )
        )
        return

    if operation.domain == "firewall" and not ctx.safe_config().get("system_firewall_management", False):
        await stream.send_message(
            system_management_pb2.ManagementOperationResponse(
                request_id=operation.request_id,
                ok=False,
                operation=operation.operation,
                error_code="permission_denied",
                message="节点未启用系统防火墙管理能力",
            )
        )
        return

    res = await _SHARED_MANAGEMENT.execute(operation, risk_confirmed=operation.risk_approved)
    data = res.to_data()
    rollback_ok_val = data.get("rollback_ok")
    await stream.send_message(
        system_management_pb2.ManagementOperationResponse(
            request_id=operation.request_id,
            ok=bool(data.get("ok", False)),
            operation=str(data.get("operation") or operation.operation),
            platform=str(data.get("platform") or ""),
            backend=str(data.get("backend") or ""),
            before=json_fallback_from_obj(data.get("before")) if data.get("before") is not None else None,
            after=json_fallback_from_obj(data.get("after")) if data.get("after") is not None else None,
            changes=json_fallback_from_obj(data.get("changes")) if data.get("changes") is not None else None,
            error_code=str(data.get("error_code") or ""),
            message=str(data.get("message") or ""),
            raw_error_summary=str(data.get("raw_error_summary") or ""),
            rollback_performed=bool(data.get("rollback_performed", False)),
            rollback_ok=bool(rollback_ok_val) if rollback_ok_val is not None else False,
            has_rollback_ok=rollback_ok_val is not None,
            duration_ms=int(data.get("duration_ms") or 0),
        )
    )


@REGISTRY.rpc_method(
    SystemManagementServiceStub,
    "QuerySystemUsers",
    critical=True,
    safe_flag="system_user_manage",
    timeout_seconds=30.0,
)
async def query_system_users(stream: Any) -> None:
    req: system_management_pb2.QuerySystemUsersRequest = await stream.recv_message()
    ctx = get_rpc_context()
    from node_agent.services.system_users.actions import handle_query

    payload: dict[str, Any] = {
        "request_id": req.request_id,
        "include_usage": bool(req.include_usage),
    }
    if req.source:
        payload["source"] = req.source
    if req.tags:
        payload["tags"] = list(req.tags)
    if req.statuses:
        payload["statuses"] = list(req.statuses)
    if req.page:
        payload["page"] = int(req.page)
    if req.page_size:
        payload["page_size"] = int(req.page_size)

    res = await asyncio.to_thread(handle_query, payload, config_getter=ctx.config_getter)
    data = res.to_data()
    users_pb: list[system_management_pb2.SystemUserRecord] = []
    for u in data.get("users") or ():
        if not isinstance(u, dict):
            continue
        users_pb.append(
            system_management_pb2.SystemUserRecord(
                username=str(u.get("username") or ""),
                uid=int(u.get("uid") or 0),
                gid=int(u.get("gid") or 0),
                group_name=str(u.get("group_name") or ""),
                shell=str(u.get("shell") or ""),
                home=str(u.get("home") or ""),
                extra_groups=[str(g) for g in (u.get("extra_groups") or ())],
                locked=bool(u.get("locked", False)),
                source=str(u.get("source") or ""),
                kind=str(u.get("kind") or ""),
                tags=[str(t) for t in (u.get("tags") or ())],
                owner_plugin_id=str(u.get("owner_plugin_id") or ""),
                external_key=str(u.get("external_key") or ""),
                status=str(u.get("status") or ""),
                quota_bytes=int(u.get("quota_bytes") or 0),
                quota_enforced=bool(u.get("quota_enforced", False)),
                quota_used_bytes=int(u.get("quota_used_bytes") or 0),
                has_quota_used_bytes=u.get("quota_used_bytes") is not None,
                active_refs=int(u.get("active_refs") or 0),
                active_workloads=int(u.get("active_workloads") or 0),
                last_active_at=float(u.get("last_active_at") or 0.0),
                has_last_active_at=u.get("last_active_at") is not None,
                created_at=float(u.get("created_at") or 0.0),
                has_created_at=u.get("created_at") is not None,
                created_by=str(u.get("created_by") or ""),
                note=str(u.get("note") or ""),
            )
        )
    scanned_at = data.get("usage_scanned_at")
    await stream.send_message(
        system_management_pb2.QuerySystemUsersResponse(
            request_id=str(data.get("request_id") or req.request_id),
            ok=bool(data.get("ok", False)),
            users=users_pb,
            total=int(data.get("total") or 0),
            page=int(data.get("page") or 1),
            page_size=int(data.get("page_size") or 50),
            quota_mode=str(data.get("quota_mode") or ""),
            usage_scanned_at=float(scanned_at or 0.0),
            has_usage_scanned_at=scanned_at is not None,
            error_code=str(data.get("error_code") or ""),
            message=str(data.get("message") or ""),
        )
    )


@REGISTRY.rpc_method(
    SystemManagementServiceStub,
    "ManageSystemUser",
    critical=True,
    safe_flag="system_user_manage",
    timeout_seconds=60.0,
)
async def manage_system_user(stream: Any) -> None:
    req: system_management_pb2.ManageSystemUserRequest = await stream.recv_message()
    ctx = get_rpc_context()
    from node_agent.services.system_users.actions import handle_manage

    payload: dict[str, Any] = {
        "request_id": req.request_id,
        "operation": req.operation,
    }
    spec_kind = req.WhichOneof("spec")
    if spec_kind == "create":
        payload["username"] = req.create.username
        if req.create.shell:
            payload["shell"] = req.create.shell
        if req.create.extra_groups:
            payload["extra_groups"] = list(req.create.extra_groups)
        if req.create.tags:
            payload["tags"] = list(req.create.tags)
        payload["create_home"] = bool(req.create.create_home)
        if req.create.note:
            payload["note"] = req.create.note
    elif spec_kind == "update":
        payload["username"] = req.update.username
        if req.update.has_shell:
            payload["shell"] = req.update.shell
        if req.update.has_extra_groups:
            payload["extra_groups"] = list(req.update.extra_groups)
        if req.update.has_locked:
            payload["locked"] = bool(req.update.locked)
        if req.update.has_note:
            payload["note"] = req.update.note
    elif spec_kind == "delete":
        payload["username"] = req.delete.username
        payload["remove_home"] = bool(req.delete.remove_home)
    elif spec_kind == "cleanup":
        payload["usernames"] = list(req.cleanup.usernames)
        payload["force"] = bool(req.cleanup.force)

    res = await asyncio.to_thread(handle_manage, payload, config_getter=ctx.config_getter)
    data = res.to_data()
    raw_results = data.get("results") or ()
    await stream.send_message(
        system_management_pb2.ManageSystemUserResponse(
            request_id=str(data.get("request_id") or req.request_id),
            ok=bool(data.get("ok", False)),
            operation=str(data.get("operation") or req.operation),
            target=str(data.get("target") or ""),
            detail=json_fallback_from_obj(data.get("detail")) if data.get("detail") is not None else None,
            results=[json_fallback_from_obj(item) for item in raw_results],
            error_code=str(data.get("error_code") or ""),
            message=str(data.get("message") or ""),
            duration_ms=int(data.get("duration_ms") or 0),
        )
    )
