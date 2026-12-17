"""节点插件生命周期、动作调用与流式执行 RPC 处理器（PluginService）。"""
from __future__ import annotations

import asyncio
import inspect
import json
from typing import Any

from node_agent.gen.tenon_proto.tenon.node.v1 import plugin_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.plugin_grpc import PluginServiceStub
from node_agent.plugins.error_detail import PLUGIN_ERROR_DETAIL_LIMIT
from node_agent.protocol.parsers import parse_plugin_sync, parse_plugin_uninstall
from node_agent.rpc.context import RequestCaptureBridge, get_rpc_context
from node_agent.rpc.proto_helpers import json_fallback_from_obj, json_fallback_to_obj
from node_agent.rpc.registry import (
    PLUGIN_ACTION_REGISTRY,
    RpcModuleRegistry,
    qualify_plugin_action_name,
)
from utils.logger import logger
from utils.security import SecurityError

REGISTRY = RpcModuleRegistry("plugins")


def _resolve_qualified_plugin_action(plugin_id: str, action: str) -> str:
    pid = str(plugin_id or "").strip()
    act = str(action or "").strip()
    if not pid:
        raise ValueError("plugin_id is required")
    if act.startswith("plugin:"):
        parts = act.split(":", 2)
        if len(parts) != 3 or parts[1] != pid or not parts[2]:
            raise ValueError(f"Cross-plugin action invocation forbidden: {act!r} for plugin {pid!r}")
        return act
    return qualify_plugin_action_name(pid, act)


def _decode_invoke_payload(req: plugin_pb2.PluginInvokeRequest) -> dict[str, Any]:
    if req.payload_json:
        decoded = json.loads(req.payload_json.decode("utf-8"))
        if not isinstance(decoded, dict):
            raise ValueError("payload_json must decode to a JSON object")
        return decoded
    if req.HasField("payload"):
        obj = json_fallback_to_obj(req.payload, {})
        if not isinstance(obj, dict):
            raise ValueError("payload must be a JSON object")
        return obj
    return {}


@REGISTRY.rpc_method(
    PluginServiceStub,
    "SyncBundle",
    critical=True,
    safe_flag="load_plugins",
    timeout_seconds=120.0,
)
async def sync_bundle(stream: Any) -> None:
    req: plugin_pb2.PluginSyncBundleRequest = await stream.recv_message()
    ctx = get_rpc_context()
    raw: dict[str, Any] = {
        "plugin_id": req.plugin_id,
        "version": req.version,
        "bundle_url": req.bundle_url,
        "sha256": req.sha256,
        "size_bytes": int(req.size_bytes),
        "archive_format": req.archive_format,
        "sync_request_id": req.sync_request_id,
    }
    if req.signature_schema:
        raw["signature_schema"] = req.signature_schema
    if req.signature_scheme:
        raw["signature_scheme"] = req.signature_scheme
    if req.signing_key_id:
        raw["signing_key_id"] = req.signing_key_id
    if req.bundle_signature:
        raw["bundle_signature"] = req.bundle_signature
    if req.signature_issued_at:
        raw["signature_issued_at"] = int(req.signature_issued_at)
    if req.signature_expires_at:
        raw["signature_expires_at"] = int(req.signature_expires_at)

    try:
        from utils.plugin_manager import node_plugin_manager

        parsed = parse_plugin_sync(raw)
        result = await node_plugin_manager.sync_plugin_bundle(
            parsed,
            ctx.outbound,
            ctx.config_getter,
        )
        await stream.send_message(
            plugin_pb2.PluginSyncBundleResponse(
                plugin_id=result.plugin_id,
                version=result.version,
                sha256=result.sha256,
                ok=True,
                changed=bool(result.changed),
                sync_request_id=parsed.sync_request_id,
            )
        )
    except (ValueError, SecurityError, Exception) as exc:
        logger.error(f"节点插件 {req.plugin_id} 同步失败: {exc}")
        await stream.send_message(
            plugin_pb2.PluginSyncBundleResponse(
                plugin_id=req.plugin_id,
                version=req.version,
                sha256=req.sha256,
                ok=False,
                changed=False,
                error=str(exc)[:PLUGIN_ERROR_DETAIL_LIMIT],
                sync_request_id=req.sync_request_id,
            )
        )


@REGISTRY.rpc_method(
    PluginServiceStub,
    "UninstallBundle",
    critical=True,
    safe_flag="load_plugins",
    timeout_seconds=60.0,
)
async def uninstall_bundle(stream: Any) -> None:
    req: plugin_pb2.PluginUninstallBundleRequest = await stream.recv_message()
    try:
        parsed = parse_plugin_uninstall(
            {
                "plugin_id": req.plugin_id,
                "remove_files": bool(req.remove_files),
                "remove_venv": bool(req.remove_venv),
                "uninstall_request_id": req.uninstall_request_id,
            }
        )
        if not parsed.plugin_id:
            raise ValueError("plugin_id is required")
        from utils.plugin_manager import node_plugin_manager

        node_plugin_manager.uninstall_plugin(
            parsed.plugin_id,
            remove_files=parsed.remove_files,
            remove_venv=parsed.remove_venv,
        )
        PLUGIN_ACTION_REGISTRY.unregister_plugin(parsed.plugin_id)
        await stream.send_message(
            plugin_pb2.PluginUninstallBundleResponse(
                plugin_id=parsed.plugin_id,
                ok=True,
                uninstall_request_id=parsed.uninstall_request_id,
            )
        )
    except Exception as exc:
        logger.error(f"节点插件 {req.plugin_id} 卸载失败: {exc}")
        await stream.send_message(
            plugin_pb2.PluginUninstallBundleResponse(
                plugin_id=req.plugin_id,
                ok=False,
                error=str(exc)[:PLUGIN_ERROR_DETAIL_LIMIT],
                uninstall_request_id=req.uninstall_request_id,
            )
        )


async def _invoke_plugin_core(
    plugin_id: str,
    action: str,
    payload: dict[str, Any],
    timeout_seconds: int | float = 0,
) -> tuple[bool, Any, str]:
    qualified = _resolve_qualified_plugin_action(plugin_id, action)
    spec = PLUGIN_ACTION_REGISTRY.resolve(qualified)
    if spec is not None:
        effective_timeout = float(timeout_seconds) if timeout_seconds and timeout_seconds > 0 else spec.timeout_seconds
        res = spec.handler(payload)
        if inspect.isawaitable(res):
            out = await asyncio.wait_for(res, timeout=effective_timeout)
        else:
            out = res
        return True, out, ""

    from utils.plugin_manager import node_plugin_manager

    ok = await node_plugin_manager.handle_action(qualified, payload)
    if not ok:
        return False, None, "节点插件动作被拒绝或执行失败"
    return True, {"ok": True}, ""


@REGISTRY.rpc_method(
    PluginServiceStub,
    "Invoke",
    critical=True,
    safe_flag="load_plugins",
    timeout_seconds=3600.0,
)
async def invoke_plugin(stream: Any) -> None:
    req: plugin_pb2.PluginInvokeRequest = await stream.recv_message()
    try:
        payload = _decode_invoke_payload(req)
        ok, result, err = await _invoke_plugin_core(
            req.plugin_id,
            req.action,
            payload,
            timeout_seconds=req.timeout_seconds,
        )
        result_bytes = (
            json.dumps(result, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
            if result is not None
            else b""
        )
        await stream.send_message(
            plugin_pb2.PluginInvokeResponse(
                plugin_id=req.plugin_id,
                action=req.action,
                request_id=req.request_id,
                ok=ok,
                result_json=result_bytes,
                result=json_fallback_from_obj(result) if result is not None else None,
                error=err,
            )
        )
    except Exception as exc:
        await stream.send_message(
            plugin_pb2.PluginInvokeResponse(
                plugin_id=req.plugin_id,
                action=req.action,
                request_id=req.request_id,
                ok=False,
                error=str(exc)[:PLUGIN_ERROR_DETAIL_LIMIT],
            )
        )


@REGISTRY.rpc_method(
    PluginServiceStub,
    "InvokeStream",
    critical=True,
    safe_flag="load_plugins",
    timeout_seconds=0.0,
)
async def invoke_plugin_stream(stream: Any) -> None:
    async for frame in stream:
        req_id = str(frame.request_id or "")
        pid = str(frame.plugin_id or "")
        action = str(frame.action or "")
        try:
            payload = (
                json.loads(frame.payload_bytes.decode("utf-8"))
                if frame.payload_bytes
                else {}
            )
            if not isinstance(payload, dict):
                raise ValueError("stream frame payload_bytes must be a JSON object")
            ok, result, err = await _invoke_plugin_core(pid, action, payload)
            result_bytes = (
                json.dumps(result, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
                if result is not None
                else b""
            )
            await stream.send_message(
                plugin_pb2.PluginInvokeStreamFrame(
                    plugin_id=pid,
                    action=action,
                    request_id=req_id,
                    frame_type="result" if ok else "error",
                    payload_bytes=result_bytes,
                    end_of_stream=bool(frame.end_of_stream),
                    error=err,
                )
            )
            if frame.end_of_stream:
                break
        except Exception as exc:
            await stream.send_message(
                plugin_pb2.PluginInvokeStreamFrame(
                    plugin_id=pid,
                    action=action,
                    request_id=req_id,
                    frame_type="error",
                    end_of_stream=True,
                    error=str(exc)[:PLUGIN_ERROR_DETAIL_LIMIT],
                )
            )
            break
