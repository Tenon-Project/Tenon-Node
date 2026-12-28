"""节点存储管理与切根对账 RPC 处理器（StorageService）。"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

from google.protobuf import json_format

from node_agent.gen.tenon_proto.tenon.node.v1 import storage_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.storage_grpc import StorageServiceStub
from node_agent.rpc.context import RpcNodeContext, get_rpc_context
from node_agent.rpc.proto_helpers import json_fallback_from_obj, json_fallback_to_obj
from node_agent.rpc.registry import RpcModuleRegistry
from node_agent.services.system_storage.actions import StorageActions
from node_agent.services.system_storage.contracts import StorageError
from node_agent.services.system_storage.gate import _RECEIPT_LIMIT, list_receipts, read_receipt
from utils.logger import logger

REGISTRY = RpcModuleRegistry("storage")


def _persist_node_config(section: str, key: str, value: object) -> None:
    from utils.config import config as node_config

    node_config().set_section_value(section, key, value)


def _storage_config(ctx: RpcNodeContext) -> dict[str, Any]:
    config = ctx.config_getter() or {}
    safe = config.get("safe") or {}
    runtime = config.get("plugin_runtime") or {}
    merged: dict[str, Any] = {
        "node_token": str((config.get("server") or {}).get("client_token") or ""),
        "storage_credential_path": str(runtime.get("storage_credential_path") or ""),
        "data_root": str(runtime.get("data_root") or ""),
    }
    for key in ("storage_inventory", "storage_manage", "storage_destructive", "storage_config"):
        merged[key] = bool(safe.get(key, key == "storage_inventory"))
    for key in (
        "node_quota_gb",
        "workload_ttl_hours",
        "cache_ttl_hours",
        "cache_profiles",
        "retained_ttl_days",
        "gc_interval_minutes",
        "min_free_percent",
        "docker_prune_enabled",
        "docker_prune_threshold_percent",
        "docker_builder_cache_gb",
        "storage_drain_timeout_seconds",
    ):
        if key in runtime:
            merged[key] = runtime[key]
    return merged


def _resource_from_path(root: Path, raw_path: str) -> str:
    try:
        relative = Path(raw_path).relative_to(root)
    except (ValueError, OSError):
        return ""
    parts = relative.parts
    for index in range(len(parts) - 1):
        if parts[index] in {"workload", "cache", "retained"}:
            candidate = parts[index + 1]
            if candidate and candidate not in {"workload", "cache", "retained"}:
                return candidate
    return ""


def _active_workload_ids(ctx: RpcNodeContext, storage_actions: StorageActions) -> tuple[str, ...]:
    try:
        from node_agent.plugins.runtime_port import _resolve_data_root
    except ImportError:
        return ()
    root = _resolve_data_root(ctx.config_getter)
    found: list[str] = []
    for runtime in storage_actions.registered_runtimes():
        try:
            found.extend(str(item) for item in runtime.active_storage_workload_ids())
        except Exception:
            # A partial inventory cannot authorize data-root cutover or GC.
            # The original exception may include a private staged input path.
            raise StorageError("STORAGE_ACTIVITY_UNAVAILABLE",
                               "节点活动负载清单不可用，已取消存储操作，请稍后重试") from None
    if not root.is_dir():
        # Missing/unmounted data root is not proof of drained registered
        # runtime state; preserve exact active identities from the host.
        return tuple(dict.fromkeys(found))
    try:
        import psutil
    except ImportError:
        psutil = None
    if psutil is not None:
        for process in psutil.process_iter(["cwd"]):
            paths: list[str] = []
            try:
                cwd = process.info.get("cwd")
                if cwd:
                    paths.append(str(cwd))
                for handle in process.open_files():
                    candidate = str(handle.path or "")
                    if candidate:
                        paths.append(candidate)
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
            for raw in paths:
                res = _resource_from_path(root, raw)
                if res:
                    found.append(res)
    try:
        from node_agent.services.system_storage.data_root import (
            _iter_scope_dirs, _workload_attempt_barrier,
        )
        import time

        from node_agent.plugins.managed_docker_identity import protected_workload_owners
        from utils.security import SecurityError
        try:
            protected = protected_workload_owners()
            for owner in protected:
                managed_root = root / owner
                managed_scope = managed_root / "workload"
                if managed_root.is_symlink() or managed_scope.is_symlink():
                    raise OSError("managed workload scope is a link")
                if managed_scope.exists():
                    if not managed_scope.is_dir():
                        raise OSError("managed workload scope is not a directory")
                    tuple(managed_scope.iterdir())
        except (OSError, SecurityError):
            raise StorageError("STORAGE_ACTIVITY_UNAVAILABLE", "节点活动负载清单不可用，已取消存储操作，请稍后重试") from None
        cutoff = time.time() - 300
        for scope in ("workload", "cache", "retained"):
            for scope_dir in _iter_scope_dirs(root, scope):
                try:
                    for child in scope_dir.iterdir():
                        try:
                            if child.is_symlink() or not child.is_dir():
                                continue
                            if (scope == "workload" and _workload_attempt_barrier(root, child)) or child.stat().st_mtime >= cutoff:
                                found.append(child.name)
                        except OSError:
                            if scope == "workload" and scope_dir.parent.name in protected:
                                raise StorageError("STORAGE_ACTIVITY_UNAVAILABLE", "节点活动负载清单不可用，已取消存储操作，请稍后重试") from None
                            continue
                except OSError:
                    if scope == "workload" and scope_dir.parent.name in protected:
                        raise StorageError("STORAGE_ACTIVITY_UNAVAILABLE", "节点活动负载清单不可用，已取消存储操作，请稍后重试") from None
                    continue
    except ImportError:
        pass
    return tuple(dict.fromkeys(found))


def build_context_storage_actions(ctx: RpcNodeContext) -> StorageActions:
    actions = StorageActions(
        config_getter=lambda: _storage_config(ctx),
        active_resources=lambda: _active_workload_ids(ctx, actions),
        persist_config=_persist_node_config,
    )
    return actions


async def run_storage_reclaim(ctx: RpcNodeContext, payload: dict[str, Any] | None = None) -> None:
    actions = build_context_storage_actions(ctx)
    try:
        report = await actions.reclaim(payload or {})
    except Exception as exc:
        logger.warning(f"工作区回收失败: {type(exc).__name__}: {exc}")
        return
    if int(report.get("removed") or 0) > 0:
        logger.info(
            f"工作区回收完成: 删除 {report['removed']} 项, "
            f"释放 {report['freed_bytes']} 字节, 跳过活动 {report['skipped_active']} 项"
        )


def _storage_operation_payload(req: storage_pb2.ExecuteStorageOperationRequest) -> dict[str, Any]:
    raw_extra = json_fallback_to_obj(req.raw_payload, {})
    payload: dict[str, Any] = dict(raw_extra) if isinstance(raw_extra, dict) else {}
    payload["request_id"] = req.request_id
    payload["operation"] = req.operation
    if req.tier:
        payload["tier"] = req.tier

    detail_kind = req.WhichOneof("detail")
    if detail_kind is not None:
        detail_msg = {
            "health": req.health,
            "mount_device": req.mount_device,
            "unmount_device": req.unmount_device,
            "connect_smb": req.connect_smb,
            "connect_nfs": req.connect_nfs,
            "connect_iscsi": req.connect_iscsi,
            "disconnect_network_mount": req.disconnect_network_mount,
            "create_partition": req.create_partition,
            "delete_partition": req.delete_partition,
            "format_device": req.format_device,
            "create_raid": req.create_raid,
            "destroy_raid": req.destroy_raid,
            "create_zpool": req.create_zpool,
            "destroy_zpool": req.destroy_zpool,
        }.get(detail_kind)
        if detail_msg is not None:
            detail_dict = json_format.MessageToDict(detail_msg, preserving_proto_field_name=True)
            payload.update(detail_dict)
    return payload


def _to_storage_op_response(req_id: str, op_name: str, result: dict[str, Any]) -> storage_pb2.StorageOperationResponse:
    return storage_pb2.StorageOperationResponse(
        request_id=str(result.get("request_id") or req_id),
        ok=bool(result.get("ok", False)),
        operation=str(result.get("operation") or op_name),
        platform=str(result.get("platform") or ""),
        tier=str(result.get("tier") or ""),
        before=json_fallback_from_obj(result.get("before")) if result.get("before") is not None else json_fallback_from_obj({}),
        after=json_fallback_from_obj(result.get("after")) if result.get("after") is not None else json_fallback_from_obj({}),
        data=json_fallback_from_obj(result.get("data")) if result.get("data") is not None else json_fallback_from_obj(result),
        error_code=str(result.get("error_code") or ""),
        message=str(result.get("message") or ""),
        raw_error_summary=str(result.get("raw_error_summary") or ""),
        error=str(result.get("error") or ""),
        duration_ms=int(result.get("duration_ms") or 0),
    )


@REGISTRY.rpc_method(
    StorageServiceStub,
    "CollectStorageInventory",
    critical=True,
    safe_flag="storage_inventory",
    timeout_seconds=30.0,
)
async def collect_storage_inventory(stream: Any) -> None:
    req: storage_pb2.CollectStorageInventoryRequest = await stream.recv_message()
    ctx = get_rpc_context()
    actions = build_context_storage_actions(ctx)
    try:
        result = await actions.collect_inventory({
            "request_id": req.request_id,
            "operation": "inventory",
            "tier": "a_read",
            "payload": {},
        })
        if isinstance(result, dict) and result.get("ok"):
            inner_data = result.get("data")
            if isinstance(inner_data, dict) and "elevated" not in inner_data:
                if "elevated" in result:
                    inner_data["elevated"] = bool(result.get("elevated"))
                elif os.name == "posix":
                    inner_data["elevated"] = os.geteuid() == 0
        await stream.send_message(
            _to_storage_op_response(req.request_id, "inventory", result)
        )
    except (StorageError, ValueError, OSError) as exc:
        err_code = exc.code if isinstance(exc, StorageError) else "storage_inventory_failed"
        await stream.send_message(
            storage_pb2.StorageOperationResponse(
                request_id=req.request_id,
                ok=False,
                operation="inventory",
                error_code=err_code,
                message=str(exc)[:512],
                error=str(exc)[:512],
            )
        )


@REGISTRY.rpc_method(
    StorageServiceStub,
    "ExecuteStorageOperation",
    critical=True,
    safe_flag="storage_manage",
    timeout_seconds=120.0,
    refuse_when_switching=True,
)
async def execute_storage_operation(stream: Any) -> None:
    req: storage_pb2.ExecuteStorageOperationRequest = await stream.recv_message()
    ctx = get_rpc_context()
    actions = build_context_storage_actions(ctx)
    payload = _storage_operation_payload(req)
    result = await actions.execute_operation(payload)
    await stream.send_message(_to_storage_op_response(req.request_id, req.operation, result))


@REGISTRY.rpc_method(
    StorageServiceStub,
    "SetStorageConfig",
    critical=True,
    safe_flag="storage_config",
    timeout_seconds=300.0,
)
async def set_storage_config(stream: Any) -> None:
    req: storage_pb2.SetStorageConfigRequest = await stream.recv_message()
    ctx = get_rpc_context()
    actions = build_context_storage_actions(ctx)
    payload: dict[str, Any] = {
        "request_id": req.request_id,
        "data_root": req.data_root,
        "migrate_existing": bool(req.migrate_existing),
    }
    if req.expected_scopes:
        payload["expected_scopes"] = list(req.expected_scopes)
    result = await actions.set_data_root(payload)
    await stream.send_message(
        storage_pb2.SetStorageConfigResponse(
            request_id=str(result.get("request_id") or req.request_id),
            ok=bool(result.get("ok", False)),
            changed=bool(result.get("changed", False)),
            root=str(result.get("root") or ""),
            migrated=bool(result.get("migrated", False)),
            data=json_fallback_from_obj(result),
            error_code=str(result.get("error_code") or ""),
            message=str(result.get("message") or ""),
            error=str(result.get("error") or ""),
        )
    )


@REGISTRY.rpc_method(
    StorageServiceStub,
    "QueryStorageConfigReceipt",
    critical=True,
    safe_flag="storage_config",
    timeout_seconds=15.0,
)
async def query_storage_config_receipt(stream: Any) -> None:
    req: storage_pb2.QueryStorageConfigReceiptRequest = await stream.recv_message()
    request_id = str(req.request_id or "").strip()[:64]
    if request_id:
        receipt = read_receipt(request_id)
        receipts_raw = [receipt] if receipt else []
    else:
        receipts_raw = list_receipts()

    if len(receipts_raw) > _RECEIPT_LIMIT:
        receipts_raw = receipts_raw[-_RECEIPT_LIMIT:]

    receipts_pb: list[storage_pb2.StorageConfigReceipt] = []
    for item in receipts_raw:
        if not isinstance(item, dict):
            continue
        receipts_pb.append(
            storage_pb2.StorageConfigReceipt(
                request_id=str(item.get("request_id") or ""),
                ok=bool(item.get("ok", False)),
                root=str(item.get("root") or ""),
                cancelled_after_commit=bool(item.get("cancelled_after_commit", False)),
                error_code=str(item.get("error_code") or ""),
                message=str(item.get("message") or ""),
                timestamp=int(item.get("timestamp") or 0),
                extra=json_fallback_from_obj(item),
            )
        )
    await stream.send_message(
        storage_pb2.QueryStorageConfigReceiptResponse(
            request_id=request_id,
            ok=True,
            receipts=receipts_pb,
        )
    )


@REGISTRY.rpc_method(
    StorageServiceStub,
    "PutStorageCredential",
    critical=True,
    safe_flag="storage_manage",
    timeout_seconds=15.0,
)
async def put_storage_credential(stream: Any) -> None:
    req: storage_pb2.PutStorageCredentialRequest = await stream.recv_message()
    ctx = get_rpc_context()
    actions = build_context_storage_actions(ctx)
    payload = {
        "request_id": req.request_id,
        "kind": req.kind,
        "username": req.username,
        "password": req.password,
        "domain": req.domain,
    }
    result = await actions.put_credential(payload)
    await stream.send_message(
        storage_pb2.PutStorageCredentialResponse(
            request_id=str(result.get("request_id") or req.request_id),
            ok=bool(result.get("ok", False)),
            credential_ref=str(result.get("credential_ref") or ""),
            error_code=str(result.get("error_code") or ""),
            message=str(result.get("message") or ""),
            error=str(result.get("error") or ""),
        )
    )
