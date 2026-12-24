"""Docker 全量 62 方法声明式映射 RPC 处理器（DockerService）。"""
from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from typing import Any, Callable

from google.protobuf import json_format

from node_agent.gen.tenon_proto.tenon.common.v1.common_pb2 import JsonFallback
from node_agent.gen.tenon_proto.tenon.node.v1 import docker_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.docker_grpc import DockerServiceStub
from node_agent.rpc.context import RequestCaptureBridge, RpcNodeContext, get_rpc_context
from node_agent.rpc.proto_helpers import json_fallback_from_obj, json_fallback_to_obj
from node_agent.rpc.registry import RpcModuleRegistry
from node_agent.services.docker import DockerService
from utils.logger import logger

REGISTRY = RpcModuleRegistry("docker")


def _new_docker_service(ctx: RpcNodeContext, bridge: Any) -> DockerService:
    return DockerService(bridge, safe_config_getter=ctx.safe_config, host_config_getter=ctx.config_getter)


def _req_to_payload(req: Any, json_fallback_fields: tuple[str, ...] = ()) -> dict[str, Any]:
    raw = json_format.MessageToDict(req, preserving_proto_field_name=True)
    for field_name in json_fallback_fields:
        if field_name in raw:
            raw.pop(field_name, None)
    if "options" in raw and isinstance(raw["options"], dict):
        opts = raw["options"]
        if "data" in opts and isinstance(opts["data"], dict):
            raw["options"] = opts["data"]
    for key in ("filters", "update", "ports", "volumes", "restart_policy", "config"):
        val = raw.get(key)
        if isinstance(val, dict) and set(val.keys()) <= {"data", "json_bytes"}:
            if val.get("json_bytes"):
                raw[key] = json_fallback_to_obj(
                    JsonFallback(json_bytes=base64.b64decode(val["json_bytes"]))
                    if isinstance(val["json_bytes"], str)
                    else None
                )
            elif "data" in val:
                raw[key] = val["data"]
    return raw


def _docker_result_response(
    request_id: str,
    resource: str,
    operation: str,
    captured: dict[str, Any],
) -> docker_pb2.DockerResultResponse:
    data_payload = captured
    if "ok" not in data_payload:
        nested = captured.get("data")
        if isinstance(nested, dict):
            data_payload = nested
    ok = bool(data_payload.get("ok", False))
    result_body = data_payload.get("data") if "data" in data_payload else data_payload.get("result")
    return docker_pb2.DockerResultResponse(
        request_id=str(data_payload.get("request_id") or request_id),
        resource=str(data_payload.get("resource") or resource),
        operation=str(data_payload.get("operation") or operation),
        ok=ok,
        error=str(data_payload.get("error") or ""),
        data=json_fallback_from_obj(result_body) if result_body is not None else None,
        error_code=str(data_payload.get("error_code") or ""),
        message=str(data_payload.get("message") or ""),
    )


async def _run_docker_op(
    ctx: RpcNodeContext,
    resource: str,
    operation: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    bridge = RequestCaptureBridge()
    service = _new_docker_service(ctx, bridge)
    await service.handle(resource, operation, payload)
    if bridge.messages:
        last = bridge.messages[-1]
        data = last.get("data")
        return data if isinstance(data, dict) else last
    return {"request_id": payload.get("request_id", ""), "ok": False, "error": "empty docker response"}


@dataclass(frozen=True)
class _StdDockerOp:
    rpc_name: str
    resource: str
    operation: str
    timeout_seconds: float
    extra_mapper: Callable[[Any, dict[str, Any]], dict[str, Any]] | None = None


def _map_container_create(req: docker_pb2.DockerContainerCreateRequest, base: dict[str, Any]) -> dict[str, Any]:
    if req.HasField("options"):
        opts = json_fallback_to_obj(req.options, {})
        if isinstance(opts, dict):
            # Keep JsonFallback's decoded (prefer exact JSON bytes) options.
            # MessageToDict's Struct view can otherwise override them later
            # with lossy doubles in the Docker service's option merge.
            base["options"] = opts
            for k, v in opts.items():
                if k not in base:
                    base[k] = v
    if req.HasField("ports"):
        base["ports"] = json_fallback_to_obj(req.ports, {})
    if req.HasField("volumes"):
        base["volumes"] = json_fallback_to_obj(req.volumes, {})
    if req.HasField("restart_policy"):
        base["restart_policy"] = json_fallback_to_obj(req.restart_policy, {})
    if req.mounts:
        base["mounts"] = [
            {"type": m.type, "source": m.source, "target": m.target, "mode": m.mode}
            for m in req.mounts
        ]
    if req.HasField("registry_auth"):
        base["registry_auth"] = {
            "username": req.registry_auth.username,
            "password": req.registry_auth.password,
            "email": req.registry_auth.email,
            "serveraddress": req.registry_auth.serveraddress,
            "registry_url": req.registry_auth.registry_url,
            "is_insecure": bool(req.registry_auth.is_insecure),
        }
    if req.command_str and not req.command:
        base["command"] = req.command_str
    return base


def _map_container_exec(req: docker_pb2.DockerContainerExecRequest, base: dict[str, Any]) -> dict[str, Any]:
    if req.command_str and not req.command:
        base["command"] = req.command_str
    return base


def _map_container_update(req: docker_pb2.DockerContainerUpdateRequest, base: dict[str, Any]) -> dict[str, Any]:
    if req.HasField("update"):
        upd = json_fallback_to_obj(req.update, {})
        if isinstance(upd, dict):
            base.update(upd)
    return base


def _map_image_pull(req: docker_pb2.DockerImagePullRequest, base: dict[str, Any]) -> dict[str, Any]:
    if req.HasField("registry_auth"):
        base["registry_auth"] = {
            "username": req.registry_auth.username,
            "password": req.registry_auth.password,
            "email": req.registry_auth.email,
            "serveraddress": req.registry_auth.serveraddress,
            "registry_url": req.registry_auth.registry_url,
            "is_insecure": bool(req.registry_auth.is_insecure),
        }
    return base


def _map_daemon_config(req: docker_pb2.DockerDaemonConfigRequest, base: dict[str, Any]) -> dict[str, Any]:
    if req.HasField("config"):
        base["config"] = json_fallback_to_obj(req.config, {})
    return base


def _map_network_options(req: Any, base: dict[str, Any]) -> dict[str, Any]:
    if req.HasField("options"):
        opts = json_fallback_to_obj(req.options, {})
        if isinstance(opts, dict):
            base["options"] = opts
    return base


def _map_prune_filters(req: docker_pb2.DockerPruneRequest, base: dict[str, Any]) -> dict[str, Any]:
    if req.HasField("filters"):
        base["filters"] = json_fallback_to_obj(req.filters, {})
    return base


def _map_stats(req: docker_pb2.DockerContainerStatsRequest, base: dict[str, Any]) -> dict[str, Any]:
    if req.HasField("filters"):
        base["filters"] = json_fallback_to_obj(req.filters, {})
    return base


_STANDARD_DOCKER_SPECS: tuple[_StdDockerOp, ...] = (
    # System (3)
    _StdDockerOp("SystemDf", "system", "df", 15.0),
    _StdDockerOp("SystemInfo", "system", "info", 15.0),
    _StdDockerOp("SystemVersion", "system", "version", 15.0),
    # Image (7)
    _StdDockerOp("ImageInspect", "image", "inspect", 15.0),
    _StdDockerOp("ImageHistory", "image", "history", 15.0),
    _StdDockerOp("ImagePull", "image", "pull", 300.0, _map_image_pull),
    _StdDockerOp("ImageBuild", "image", "build", 600.0),
    _StdDockerOp("ImageRemove", "image", "remove", 30.0),
    _StdDockerOp("ImageTag", "image", "tag", 15.0),
    _StdDockerOp("ImagePrune", "image", "prune", 60.0, _map_prune_filters),
    # Container (13)
    _StdDockerOp("ContainerInspect", "container", "inspect", 15.0),
    _StdDockerOp("ContainerStats", "container", "stats", 30.0, _map_stats),
    _StdDockerOp("ContainerCreate", "container", "create", 300.0, _map_container_create),
    _StdDockerOp("ContainerStart", "container", "start", 30.0),
    _StdDockerOp("ContainerStop", "container", "stop", 60.0),
    _StdDockerOp("ContainerRestart", "container", "restart", 60.0),
    _StdDockerOp("ContainerKill", "container", "kill", 15.0),
    _StdDockerOp("ContainerPause", "container", "pause", 15.0),
    _StdDockerOp("ContainerUnpause", "container", "unpause", 15.0),
    _StdDockerOp("ContainerRemove", "container", "remove", 30.0),
    _StdDockerOp("ContainerRename", "container", "rename", 15.0),
    _StdDockerOp("ContainerUpdate", "container", "update", 15.0, _map_container_update),
    _StdDockerOp("ContainerExec", "container", "exec", 120.0, _map_container_exec),
    # Network (6)
    _StdDockerOp("NetworkInspect", "network", "inspect", 15.0),
    _StdDockerOp("NetworkCreate", "network", "create", 15.0, _map_network_options),
    _StdDockerOp("NetworkRemove", "network", "remove", 15.0),
    _StdDockerOp("NetworkConnect", "network", "connect", 15.0, _map_network_options),
    _StdDockerOp("NetworkDisconnect", "network", "disconnect", 15.0),
    _StdDockerOp("NetworkPrune", "network", "prune", 30.0, _map_prune_filters),
    # Volume (4)
    _StdDockerOp("VolumeInspect", "volume", "inspect", 15.0),
    _StdDockerOp("VolumeCreate", "volume", "create", 15.0),
    _StdDockerOp("VolumeRemove", "volume", "remove", 30.0),
    _StdDockerOp("VolumePrune", "volume", "prune", 30.0, _map_prune_filters),
    # Compose (14)
    _StdDockerOp("ComposeList", "compose", "list", 30.0),
    _StdDockerOp("ComposePs", "compose", "ps", 30.0),
    _StdDockerOp("ComposeLogs", "compose", "logs", 30.0),
    _StdDockerOp("ComposeConfig", "compose", "config", 30.0),
    _StdDockerOp("ComposeSave", "compose", "save", 30.0),
    _StdDockerOp("ComposeUp", "compose", "up", 300.0),
    _StdDockerOp("ComposeDown", "compose", "down", 120.0),
    _StdDockerOp("ComposeStart", "compose", "start", 120.0),
    _StdDockerOp("ComposeStop", "compose", "stop", 120.0),
    _StdDockerOp("ComposeRestart", "compose", "restart", 120.0),
    _StdDockerOp("ComposePull", "compose", "pull", 300.0),
    _StdDockerOp("ComposeBuild", "compose", "build", 300.0),
    _StdDockerOp("ComposeRm", "compose", "rm", 60.0),
    _StdDockerOp("ComposeDelete", "compose", "delete", 120.0),
    # Config (5)
    _StdDockerOp("ConfigGet", "config", "get", 15.0),
    _StdDockerOp("ConfigUpdate", "config", "update", 30.0, _map_daemon_config),
    _StdDockerOp("ConfigValidate", "config", "validate", 15.0, _map_daemon_config),
    _StdDockerOp("ConfigReload", "config", "reload", 60.0),
    _StdDockerOp("ConfigRestartService", "config", "restart_service", 60.0),
)


def _register_standard_docker_rpc(spec: _StdDockerOp) -> None:
    @REGISTRY.rpc_method(
        DockerServiceStub,
        spec.rpc_name,
        critical=True,
        safe_flag="docker_manager",
        timeout_seconds=spec.timeout_seconds,
    )
    async def _handler(stream: Any, _spec: _StdDockerOp = spec) -> None:
        req = await stream.recv_message()
        ctx = get_rpc_context()
        payload = _req_to_payload(req)
        if _spec.extra_mapper is not None:
            payload = _spec.extra_mapper(req, payload)
        res = await _run_docker_op(ctx, _spec.resource, _spec.operation, payload)
        await stream.send_message(
            _docker_result_response(
                str(payload.get("request_id") or ""),
                _spec.resource,
                _spec.operation,
                res,
            )
        )

    _handler.__name__ = f"docker_{spec.resource}_{spec.operation}"


for _docker_spec in _STANDARD_DOCKER_SPECS:
    _register_standard_docker_rpc(_docker_spec)


@REGISTRY.rpc_method(
    DockerServiceStub,
    "ImageList",
    critical=True,
    safe_flag="docker_manager",
    timeout_seconds=20.0,
)
async def image_list(stream: Any) -> None:
    req: docker_pb2.DockerImageListRequest = await stream.recv_message()
    ctx = get_rpc_context()
    res = await _run_docker_op(ctx, "image", "list", {"request_id": req.request_id, "all": bool(req.all)})
    ok = bool(res.get("ok", False))
    items = []
    if ok and isinstance(res.get("data"), list):
        for img in res["data"]:
            if not isinstance(img, dict):
                continue
            labels = {str(k): str(v) for k, v in (img.get("labels") or {}).items()} if isinstance(img.get("labels"), dict) else {}
            items.append(
                docker_pb2.DockerImageSummary(
                    id=str(img.get("id") or ""),
                    short_id=str(img.get("short_id") or ""),
                    tags=[str(t) for t in (img.get("tags") or ())],
                    labels=labels,
                    created=str(img.get("created") or ""),
                    size=int(img.get("size") or 0),
                    virtual_size=int(img.get("virtual_size") or 0),
                    architecture=str(img.get("architecture") or ""),
                    os=str(img.get("os") or ""),
                )
            )
    await stream.send_message(
        docker_pb2.DockerImageListResponse(
            request_id=str(res.get("request_id") or req.request_id),
            ok=ok,
            error=str(res.get("error") or ""),
            images=items,
        )
    )


@REGISTRY.rpc_method(
    DockerServiceStub,
    "ContainerList",
    critical=True,
    safe_flag="docker_manager",
    timeout_seconds=20.0,
)
async def container_list(stream: Any) -> None:
    req: docker_pb2.DockerContainerListRequest = await stream.recv_message()
    ctx = get_rpc_context()
    payload: dict[str, Any] = {"request_id": req.request_id, "all": bool(req.all)}
    if req.HasField("filters"):
        payload["filters"] = json_fallback_to_obj(req.filters, {})
    res = await _run_docker_op(ctx, "container", "list", payload)
    ok = bool(res.get("ok", False))
    items = []
    if ok and isinstance(res.get("data"), list):
        for c in res["data"]:
            if not isinstance(c, dict):
                continue
            labels = {str(k): str(v) for k, v in (c.get("labels") or {}).items()} if isinstance(c.get("labels"), dict) else {}
            items.append(
                docker_pb2.DockerContainerSummary(
                    id=str(c.get("id") or ""),
                    short_id=str(c.get("short_id") or ""),
                    name=str(c.get("name") or ""),
                    image=str(c.get("image") or ""),
                    image_id=str(c.get("image_id") or ""),
                    status=str(c.get("status") or ""),
                    labels=labels,
                    created=str(c.get("created") or ""),
                    started_at=str(c.get("started_at") or ""),
                    finished_at=str(c.get("finished_at") or ""),
                    exit_code=int(c.get("exit_code") or 0),
                    restart_count=int(c.get("restart_count") or 0),
                    ports=json_fallback_from_obj(c.get("ports")) if c.get("ports") is not None else None,
                    networks=json_fallback_from_obj(c.get("networks")) if c.get("networks") is not None else None,
                )
            )
    await stream.send_message(
        docker_pb2.DockerContainerListResponse(
            request_id=str(res.get("request_id") or req.request_id),
            ok=ok,
            error=str(res.get("error") or ""),
            containers=items,
        )
    )


@REGISTRY.rpc_method(
    DockerServiceStub,
    "NetworkList",
    critical=True,
    safe_flag="docker_manager",
    timeout_seconds=15.0,
)
async def network_list(stream: Any) -> None:
    req: docker_pb2.DockerNetworkListRequest = await stream.recv_message()
    ctx = get_rpc_context()
    payload: dict[str, Any] = {"request_id": req.request_id}
    if req.HasField("filters"):
        payload["filters"] = json_fallback_to_obj(req.filters, {})
    res = await _run_docker_op(ctx, "network", "list", payload)
    ok = bool(res.get("ok", False))
    items = []
    if ok and isinstance(res.get("data"), list):
        for n in res["data"]:
            if not isinstance(n, dict):
                continue
            labels = {str(k): str(v) for k, v in (n.get("labels") or {}).items()} if isinstance(n.get("labels"), dict) else {}
            items.append(
                docker_pb2.DockerNetworkSummary(
                    id=str(n.get("id") or ""),
                    short_id=str(n.get("short_id") or ""),
                    name=str(n.get("name") or ""),
                    driver=str(n.get("driver") or ""),
                    scope=str(n.get("scope") or ""),
                    containers=json_fallback_from_obj(n.get("containers")) if n.get("containers") is not None else None,
                    labels=labels,
                )
            )
    await stream.send_message(
        docker_pb2.DockerNetworkListResponse(
            request_id=str(res.get("request_id") or req.request_id),
            ok=ok,
            error=str(res.get("error") or ""),
            networks=items,
        )
    )


@REGISTRY.rpc_method(
    DockerServiceStub,
    "VolumeList",
    critical=True,
    safe_flag="docker_manager",
    timeout_seconds=15.0,
)
async def volume_list(stream: Any) -> None:
    req: docker_pb2.DockerVolumeListRequest = await stream.recv_message()
    ctx = get_rpc_context()
    payload: dict[str, Any] = {"request_id": req.request_id}
    if req.HasField("filters"):
        payload["filters"] = json_fallback_to_obj(req.filters, {})
    res = await _run_docker_op(ctx, "volume", "list", payload)
    ok = bool(res.get("ok", False))
    items = []
    if ok and isinstance(res.get("data"), list):
        for v in res["data"]:
            if not isinstance(v, dict):
                continue
            labels = {str(k): str(v2) for k, v2 in (v.get("labels") or {}).items()} if isinstance(v.get("labels"), dict) else {}
            items.append(
                docker_pb2.DockerVolumeSummary(
                    name=str(v.get("name") or ""),
                    driver=str(v.get("driver") or ""),
                    mountpoint=str(v.get("mountpoint") or ""),
                    labels=labels,
                    scope=str(v.get("scope") or ""),
                    created_at=str(v.get("created_at") or ""),
                )
            )
    await stream.send_message(
        docker_pb2.DockerVolumeListResponse(
            request_id=str(res.get("request_id") or req.request_id),
            ok=ok,
            error=str(res.get("error") or ""),
            volumes=items,
        )
    )


@REGISTRY.rpc_method(
    DockerServiceStub,
    "ContainerLogs",
    critical=True,
    safe_flag="docker_manager",
    timeout_seconds=0.0,
)
async def container_logs(stream: Any) -> None:
    req: docker_pb2.DockerContainerLogsRequest = await stream.recv_message()
    ctx = get_rpc_context()
    service = _new_docker_service(ctx, RequestCaptureBridge())
    payload: dict[str, Any] = {
        "request_id": req.request_id,
        "container": req.container,
        "timestamps": bool(req.timestamps),
        "encoding": req.encoding or "utf-8",
    }
    if req.stream:
        payload["stream"] = req.stream
        payload["since_offset"] = int(req.since_offset)
    elif req.stdout_offset or req.stderr_offset:
        payload["stdout_offset"] = int(req.stdout_offset)
        payload["stderr_offset"] = int(req.stderr_offset)
    elif req.follow:
        payload["follow"] = True
        payload["stdout"] = bool(req.stdout) if (req.stdout or req.stderr) else True
        payload["stderr"] = bool(req.stderr) if (req.stdout or req.stderr) else True
        payload["tail"] = int(req.tail or 100)
    else:
        payload["stdout_offset"] = int(req.stdout_offset)
        payload["stderr_offset"] = int(req.stderr_offset)

    if req.follow and not (req.stream or req.stdout_offset or req.stderr_offset):
        def _follow_blocking() -> list[bytes]:
            container = service._get_container(payload)
            return list(
                container.logs(
                    stdout=bool(payload["stdout"]),
                    stderr=bool(payload["stderr"]),
                    tail=payload["tail"],
                    timestamps=bool(req.timestamps),
                    stream=False,
                ).splitlines(keepends=True)
                if isinstance(container.logs(
                    stdout=bool(payload["stdout"]),
                    stderr=bool(payload["stderr"]),
                    tail=payload["tail"],
                    timestamps=bool(req.timestamps),
                    stream=False,
                ), bytes)
                else []
            )

        lines = await asyncio.to_thread(_follow_blocking)
        for chunk in lines:
            await stream.send_message(
                docker_pb2.DockerContainerLogChunk(
                    request_id=req.request_id,
                    stream="stdout",
                    data=chunk,
                    text=chunk.decode("utf-8", errors="replace"),
                    eof=False,
                )
            )
        await stream.send_message(
            docker_pb2.DockerContainerLogChunk(request_id=req.request_id, eof=True)
        )
        return

    res = await _run_docker_op(ctx, "container", "logs", payload)
    if not res.get("ok"):
        raise ValueError(str(res.get("error") or "container logs failed"))
    body = res.get("data")
    if isinstance(body, str):
        raw = base64.b64decode(body) if payload["encoding"] == "base64" else body.encode("utf-8", errors="replace")
        await stream.send_message(
            docker_pb2.DockerContainerLogChunk(
                request_id=req.request_id,
                stream=req.stream or "stdout",
                data=raw,
                text="" if payload["encoding"] == "base64" else body,
                eof=True,
            )
        )
        return
    if isinstance(body, dict):
        if "stdout_base64" in body or "stderr_base64" in body:
            out_b = base64.b64decode(str(body.get("stdout_base64") or ""))
            err_b = base64.b64decode(str(body.get("stderr_base64") or ""))
            await stream.send_message(
                docker_pb2.DockerContainerLogChunk(
                    request_id=req.request_id,
                    stream="stdout",
                    data=out_b,
                    stdout_has_more=bool(body.get("stdout_has_more", False)),
                    stderr_has_more=bool(body.get("stderr_has_more", False)),
                    eof=False,
                )
            )
            await stream.send_message(
                docker_pb2.DockerContainerLogChunk(
                    request_id=req.request_id,
                    stream="stderr",
                    data=err_b,
                    stdout_has_more=bool(body.get("stdout_has_more", False)),
                    stderr_has_more=bool(body.get("stderr_has_more", False)),
                    eof=True,
                )
            )
        else:
            out_t = str(body.get("stdout") or "")
            err_t = str(body.get("stderr") or "")
            await stream.send_message(
                docker_pb2.DockerContainerLogChunk(
                    request_id=req.request_id,
                    stream="stdout",
                    data=out_t.encode("utf-8", errors="replace"),
                    text=out_t,
                    eof=False,
                )
            )
            await stream.send_message(
                docker_pb2.DockerContainerLogChunk(
                    request_id=req.request_id,
                    stream="stderr",
                    data=err_t.encode("utf-8", errors="replace"),
                    text=err_t,
                    eof=True,
                )
            )
        return
    await stream.send_message(docker_pb2.DockerContainerLogChunk(request_id=req.request_id, eof=True))


@REGISTRY.rpc_method(
    DockerServiceStub,
    "StreamEvents",
    critical=True,
    safe_flag="docker_manager",
    timeout_seconds=0.0,
)
async def stream_events(stream: Any) -> None:
    req: docker_pb2.DockerStreamEventsRequest = await stream.recv_message()
    ctx = get_rpc_context()
    service = _new_docker_service(ctx, RequestCaptureBridge())
    filters = json_fallback_to_obj(req.filters, {}) if req.HasField("filters") else None

    if req.window or (req.since and req.until):
        payload: dict[str, Any] = {"request_id": req.request_id}
        if req.since:
            payload["since"] = int(req.since)
        if req.until:
            payload["until"] = int(req.until)
        if req.window:
            payload["window"] = int(req.window)
        if req.limit:
            payload["limit"] = int(req.limit)
        if filters:
            payload["filters"] = filters
        res = await _run_docker_op(ctx, "system", "events", payload)
        if res.get("ok") and isinstance(res.get("data"), list):
            for ev in res["data"]:
                if isinstance(ev, dict):
                    await stream.send_message(
                        docker_pb2.DockerEventFrame(
                            request_id=req.request_id,
                            time=int(ev.get("time") or 0),
                            type=str(ev.get("Type") or ev.get("type") or ""),
                            action=str(ev.get("Action") or ev.get("action") or ""),
                            raw_event=json_fallback_from_obj(ev),
                        )
                    )
        return

    loop = asyncio.get_running_loop()
    ev_queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue(maxsize=256)
    stop_flag = False

    def _pump_events() -> None:
        try:
            client = service._docker_client()
            kwargs: dict[str, Any] = {"decode": True}
            if req.since:
                kwargs["since"] = int(req.since)
            if filters:
                kwargs["filters"] = filters
            gen = client.events(**kwargs)
            count = 0
            for ev in gen:
                if stop_flag:
                    break
                if isinstance(ev, dict):
                    loop.call_soon_threadsafe(ev_queue.put_nowait, ev)
                    count += 1
                    if req.limit and count >= req.limit:
                        break
        except Exception as exc:
            logger.warning(f"Docker events stream ended: {exc}")
        finally:
            loop.call_soon_threadsafe(ev_queue.put_nowait, None)

    pump_fut = loop.run_in_executor(None, _pump_events)
    try:
        while True:
            ev = await ev_queue.get()
            if ev is None:
                break
            await stream.send_message(
                docker_pb2.DockerEventFrame(
                    request_id=req.request_id,
                    time=int(ev.get("time") or 0),
                    type=str(ev.get("Type") or ev.get("type") or ""),
                    action=str(ev.get("Action") or ev.get("action") or ""),
                    raw_event=json_fallback_from_obj(ev),
                )
            )
    finally:
        stop_flag = True
        try:
            await asyncio.wait_for(pump_fut, timeout=2.0)
        except Exception:
            pass


@REGISTRY.rpc_method(
    DockerServiceStub,
    "RegistrySync",
    critical=True,
    safe_flag="docker_manager",
    timeout_seconds=30.0,
)
async def registry_sync(stream: Any) -> None:
    req: docker_pb2.DockerRegistrySyncRequest = await stream.recv_message()
    ctx = get_rpc_context()
    service = _new_docker_service(ctx, RequestCaptureBridge())
    payload = {
        "request_id": req.request_id,
        "accounts": [
            {
                "username": acc.username,
                "password": acc.password,
                "email": acc.email,
                "serveraddress": acc.serveraddress,
                "registry_url": acc.registry_url,
                "is_insecure": bool(acc.is_insecure),
            }
            for acc in req.accounts
        ],
    }
    try:
        result = await asyncio.to_thread(service.registry_sync, payload)
        await stream.send_message(
            docker_pb2.DockerResultResponse(
                request_id=req.request_id,
                resource="registry",
                operation="sync",
                ok=True,
                data=json_fallback_from_obj(result),
            )
        )
    except Exception as exc:
        await stream.send_message(
            docker_pb2.DockerResultResponse(
                request_id=req.request_id,
                resource="registry",
                operation="sync",
                ok=False,
                error=str(exc)[:1024],
            )
        )


@REGISTRY.rpc_method(
    DockerServiceStub,
    "BuilderPrune",
    critical=True,
    safe_flag="docker_manager",
    timeout_seconds=120.0,
)
async def builder_prune(stream: Any) -> None:
    req: docker_pb2.DockerBuilderPruneRequest = await stream.recv_message()
    ctx = get_rpc_context()
    service = _new_docker_service(ctx, RequestCaptureBridge())
    payload = {"request_id": req.request_id, "keep_storage_gb": int(req.keep_storage_gb)}
    try:
        build_result = await asyncio.to_thread(service._execute, "system", "build_prune", payload)
        image_result = await asyncio.to_thread(service._execute, "system", "prune_ephemeral_images", payload)
        await stream.send_message(
            docker_pb2.DockerResultResponse(
                request_id=req.request_id,
                resource="system",
                operation="builder_prune",
                ok=True,
                data=json_fallback_from_obj({"build_cache": build_result, "images": image_result}),
            )
        )
    except Exception as exc:
        await stream.send_message(
            docker_pb2.DockerResultResponse(
                request_id=req.request_id,
                resource="system",
                operation="builder_prune",
                ok=False,
                error_code="docker_builder_prune_failed",
                error=str(exc)[:512],
                message=str(exc)[:512],
            )
        )


@REGISTRY.rpc_method(
    DockerServiceStub,
    "WorkspaceCollect",
    critical=True,
    safe_flag="docker_manager",
    timeout_seconds=300.0,
)
async def workspace_collect(stream: Any) -> None:
    req: docker_pb2.DockerWorkspaceCollectRequest = await stream.recv_message()
    ctx = get_rpc_context()
    payload = {
        "request_id": req.request_id,
        "workspace_id": req.workspace_id,
        "directory": req.directory,
        "files": [
            {
                "index": index,
                "path": f.path,
                "presigned_url": f.presigned_url,
                "headers": {kv.key: kv.value for kv in f.presigned_headers if kv.key},
                "max_size_bytes": int(f.max_size_bytes),
            }
            for index, f in enumerate(req.files)
        ],
    }
    res = await _run_docker_op(ctx, "workspace", "collect", payload)
    await stream.send_message(_docker_result_response(req.request_id, "workspace", "collect", res))


@REGISTRY.rpc_method(
    DockerServiceStub,
    "WorkspaceRemove",
    critical=True,
    safe_flag="docker_manager",
    timeout_seconds=30.0,
)
async def workspace_remove(stream: Any) -> None:
    req: docker_pb2.DockerWorkspaceRemoveRequest = await stream.recv_message()
    ctx = get_rpc_context()
    res = await _run_docker_op(
        ctx,
        "workspace",
        "remove",
        {"request_id": req.request_id, "workspace_id": req.workspace_id},
    )
    await stream.send_message(_docker_result_response(req.request_id, "workspace", "remove", res))
