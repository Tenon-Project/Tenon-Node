"""Docker-specific host-only guarded artifact collection from exact exited container."""
from __future__ import annotations
import hashlib
import os
import re
import stat
from pathlib import Path
from uuid import UUID

from node_agent.plugins.docker_log_follow import DockerLogBinding,DockerLogFollowManager,validate_inspect
from node_agent.plugins.guarded_artifact_collect import prepare_manifest,read_chunk,release_attempt
from node_agent.services.docker import DockerService,_managed_workspace_root
from utils.security import SecurityError

from node_agent.plugins.managed_docker_identity import profile_for_owner

MAX_CHUNK=524288
COMMON={"request_id","job_id","handle_id","project_id","container_id"}
_ATOM=re.compile(r"dispatch-[0-9a-f]{64}\Z")
_HEX64=re.compile(r"[a-f0-9]{64}\Z")
_HEX32=re.compile(r"[a-f0-9]{32}\Z")

def _uuid(value):
    try:
        if type(value) is not str or str(UUID(value))!=value:
            raise ValueError()
    except (TypeError,ValueError,AttributeError):
        raise SecurityError("invalid Docker artifact identity") from None
    return value

def _authorize(runtime,payload,extra):
    runtime._require("runtime.docker.artifacts")
    runtime._require_capability("docker.artifacts.collect")
    profile_for_owner(runtime._plugin_id)
    if not runtime._safe_enabled("docker_manager",False):
        raise SecurityError("Docker artifact collection unavailable")
    if type(payload) is not dict or set(payload)!=COMMON|set(extra):
        raise SecurityError("invalid signed Docker artifact action")
    job,project=_uuid(payload["job_id"]),_uuid(payload["project_id"])
    handle,container,request=payload["handle_id"],payload["container_id"],payload["request_id"]
    if (type(handle) is not str or not _ATOM.fullmatch(handle) or type(container) is not str
            or not _HEX64.fullmatch(container) or type(request) is not str or not 1<=len(request)<=128):
        raise SecurityError("invalid Docker artifact dispatch/container scope")
    return job,project,handle,container

def _private_binding(runtime,job,project,handle,container):
    token=hashlib.sha256((job+"\0"+handle).encode()).hexdigest()
    root=runtime._host_state_dir/"docker_log_follow"
    directory=root/token
    for path in (root,directory):
        info=path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid()
                or stat.S_IMODE(info.st_mode)!=0o700):
            raise SecurityError("unsafe formal Docker artifact binding metadata")
    stored=DockerLogFollowManager._read_private(directory/"binding.json")
    binding=DockerLogBinding(**stored)
    if (binding.job_id,binding.project_id,binding.exec_handle_id,binding.container_id,binding.node_uuid)!=(
            job,project,handle,container,runtime._output_node_uuid()):
        raise SecurityError("Docker artifact scope differs from verified execution")
    return binding

def _service(runtime):
    config=runtime._config_getter() if runtime._config_getter else {}
    safe=config.get("safe") if isinstance(config,dict) else None
    return DockerService(ws=None,safe_config_getter=lambda:safe if isinstance(safe,dict) else {})

def _verified_outputs(runtime,job,project,handle,container):
    binding=_private_binding(runtime,job,project,handle,container)
    service=_service(runtime)
    attrs=service._api().inspect_container(container)
    if validate_inspect(attrs,binding,profile=profile_for_owner(runtime._plugin_id)):
        raise SecurityError("Docker artifact collection requires the exact exited container")
    root=_managed_workspace_root()
    workspace=root/job
    output=workspace/"outputs"
    for directory in (root,workspace,output):
        if directory.resolve(strict=True)!=directory or not stat.S_ISDIR(directory.lstat().st_mode):
            raise SecurityError("Docker managed artifact workspace is not an exact directory")
    expected=str(service._resolve_host_mount_path(output))
    mounts=attrs.get("Mounts")
    if not isinstance(mounts,list):
        raise SecurityError("Docker managed artifact mount missing")
    matches=[m for m in mounts if isinstance(m,dict) and m.get("Destination")=="/workspace/outputs"]
    if (len(matches)!=1 or matches[0].get("Type")!="bind" or matches[0].get("Source")!=expected
            or matches[0].get("RW") is not True):
        raise SecurityError("Docker managed artifact mount identity mismatch")
    return workspace

def _plan_identity(payload):
    attempt=_uuid(payload["artifact_attempt_id"])
    transfer=payload["transfer_id"]
    if type(transfer) is not str or not _HEX32.fullmatch(transfer):
        raise SecurityError("invalid Docker artifact transfer")
    return attempt,transfer

def _convert(result,handle):
    if (not isinstance(result,dict) or result.get("attempt_id")!=handle
            or result.get("attempt_generation")!=1):
        raise SecurityError("Docker artifact helper scope mismatch")
    converted={k:v for k,v in result.items() if k not in ("attempt_id","attempt_generation")}
    return {**converted,"handle_id":handle}

def collect_manifest(runtime_port,payload):
    if type(payload) is dict and set(payload) == {"request_id", "expansion_probe"}:
        runtime_port._require("runtime.docker.artifacts")
        runtime_port._require_capability("docker.artifacts.collect")
        from node_agent.plugins.guarded_artifact_collect import EXPANSION_PROTOCOL, supports_expansion
        profile_for_owner(runtime_port._plugin_id)
        if (runtime_port._safe_enabled("docker_manager", False)
                and type(payload["request_id"]) is str and 1 <= len(payload["request_id"]) <= 128
                and payload["expansion_probe"] == EXPANSION_PROTOCOL):
            if not supports_expansion():
                return {"expansion":EXPANSION_PROTOCOL,"supported":False,"reason":"platform_unsupported"}
            return {"expansion": EXPANSION_PROTOCOL, "supported": True}
        raise SecurityError("invalid Docker artifact capability probe")
    job,project,handle,container=_authorize(runtime_port,payload,{"artifact_attempt_id","transfer_id","files"})
    artifact_attempt,transfer=_plan_identity(payload)
    root=_verified_outputs(runtime_port,job,project,handle,container)
    # next_offset is the Core's durable cursor and does not alter the
    # immutable source manifest. The runner strips it before requesting.
    result=prepare_manifest(runtime_port._host_state_dir,root,job_id=job,attempt_id=handle,
        attempt_generation=1,artifact_attempt_id=artifact_attempt,transfer_id=transfer,directory="outputs",files=payload["files"])
    return _convert(result,handle)

def collect_chunk(runtime_port,payload):
    job,project,handle,container=_authorize(runtime_port,payload,{"artifact_attempt_id","transfer_id","index","offset","length","artifact_envelope_key"})
    artifact_attempt,transfer=_plan_identity(payload)
    # Encryption key is validated and bound by host supervisor. No plaintext
    # response is exposed to plugin worker, generic cache or external URL.
    if type(payload["artifact_envelope_key"]) is not str or not _HEX64.fullmatch(payload["artifact_envelope_key"]):
        raise SecurityError("invalid authenticated artifact envelope public key")
    root=_verified_outputs(runtime_port,job,project,handle,container)
    result=read_chunk(runtime_port._host_state_dir,root,job_id=job,attempt_id=handle,attempt_generation=1,
        artifact_attempt_id=artifact_attempt,transfer_id=transfer,index=payload["index"],offset=payload["offset"],length=payload["length"])
    return _convert(result,handle)

def collect_release(runtime_port,payload):
    from docker.errors import NotFound
    job,project,handle,container=_authorize(runtime_port,payload,{"attempt_generation"})
    generation=payload["attempt_generation"]
    if type(generation) is not int or not 1<=generation<=2**53-1:
        raise SecurityError("invalid Docker input release generation")
    _private_binding(runtime_port,job,project,handle,container)
    try:
        _service(runtime_port)._api().inspect_container(container)
    except NotFound:
        # No container or user file is changed by this method, only exact
        # host-private read-plan metadata after actual resource deletion.
        from node_agent.plugins.guarded_artifact_input import close_bound_attempt
        close_bound_attempt(runtime_port._host_state_dir,profile_for_owner(runtime_port._plugin_id).owner,runtime_port._output_node_uuid(),job,handle,generation)
        release_attempt(runtime_port._host_state_dir,job,handle,1)
        return {"released":True,"job_id":job,"handle_id":handle}
    raise SecurityError("Docker artifact plan release requires exact container deletion")


def abort_guarded_inputs(runtime_port,payload):
    """Close pre-create staging only with positive exact no-admission proof.

    Never delete a prepared workspace or existing container. A caller cannot
    infer absence from an Engine error. The actual formal create path checks
    the durable staging fence again inside the very same admission lock.
    """
    from docker.errors import NotFound
    from node_agent.services.docker import _FORMAL_DOCKER_CREATE_LOCK,_GUARDED_DOCKER_PREPARING
    from node_agent.plugins.guarded_artifact_input import close_attempt
    runtime_port._require("runtime.artifact.guarded_input")
    runtime_port._require_capability("artifact.guarded_input.stage")
    profile=profile_for_owner(runtime_port._plugin_id)
    if not runtime_port._safe_enabled("docker_manager",False):
        raise SecurityError("guarded Docker input abort unavailable")
    if (type(payload) is not dict or set(payload)!={"request_id","node_uuid","job_id","project_id","exec_handle_id","attempt_generation"}
            or type(payload["request_id"]) is not str or not 1<=len(payload["request_id"])<=128
            or type(payload["attempt_generation"]) is not int or not 1<=payload["attempt_generation"]<=2**53-1):
        raise SecurityError("invalid guarded Docker input abort")
    job,project=_uuid(payload["job_id"]),_uuid(payload["project_id"])
    node,handle=_uuid(payload["node_uuid"]),payload["exec_handle_id"]
    if node!=runtime_port._output_node_uuid() or type(handle) is not str or not _ATOM.fullmatch(handle):
        raise SecurityError("invalid guarded Docker input abort scope")
    service=_service(runtime_port)
    with _FORMAL_DOCKER_CREATE_LOCK:
        if job in _GUARDED_DOCKER_PREPARING:
            raise SecurityError("Docker input preparation is still active")
        # Verify labels AND deterministic name, including stopped containers.
        # An unrelated container with the same name blocks the abort without
        # being changed; any other Engine exception also blocks the receipt.
        client=service._docker_client()
        if client.containers.list(all=True,filters={"label":profile.label_filters(job_id=job)}):
            raise SecurityError("Docker workload still exists")
        try:
            client.containers.get(profile.container_name(job))
        except NotFound:
            pass
        else:
            raise SecurityError("Docker deterministic workload name still exists")
        workspace=_managed_workspace_root()/job
        if workspace.exists() or workspace.is_symlink():
            raise SecurityError("Docker workload workspace requires separate verified cleanup")
        close_attempt(runtime_port._host_state_dir,profile.owner,node,job,project,handle,payload["attempt_generation"])
    return {"closed":True,"job_id":job,"exec_handle_id":handle,"attempt_generation":payload["attempt_generation"]}


def launch_probe(runtime_port,payload):
    """Signed read-only exact Engine identity for ambiguous formal launch."""
    from datetime import datetime
    runtime_port._require("runtime.docker.logs")
    runtime_port._require_capability("docker.logs.follow")
    profile=profile_for_owner(runtime_port._plugin_id)
    if not runtime_port._safe_enabled("docker_manager",False):
        raise SecurityError("formal Docker launch probe unavailable")
    if (type(payload) is not dict or set(payload)!={"request_id","job_id","project_id","node_uuid","exec_handle_id","container_id","attempt_generation"}
            or type(payload["request_id"]) is not str or not 1<=len(payload["request_id"])<=128):
        raise SecurityError("invalid formal Docker launch probe")
    job,project,node=(_uuid(payload[k]) for k in ("job_id","project_id","node_uuid"))
    handle,expected=payload["exec_handle_id"],payload["container_id"]
    if (node!=runtime_port._output_node_uuid() or type(handle) is not str or not _ATOM.fullmatch(handle)
            or type(expected) is not str or expected and not _HEX64.fullmatch(expected)
            or type(payload["attempt_generation"]) is not int or not 1<=payload["attempt_generation"]<=2**53-1):
        raise SecurityError("invalid formal Docker launch probe scope")
    attrs=_service(runtime_port)._api().inspect_container(profile.container_name(job))
    container=attrs.get("Id")
    labels=(attrs.get("Config") or {}).get("Labels")
    if (type(container) is not str or not _HEX64.fullmatch(container)
            or expected and expected!=container or attrs.get("Name")!="/"+profile.container_name(job)
            or not profile.matches_execution(labels, job_id=job,project_id=project,
                exec_handle_id=handle,generation=payload["attempt_generation"])):
        raise SecurityError("formal Docker launch probe identity differs")
    state=attrs.get("State")
    if not isinstance(state,dict):
        raise SecurityError("formal Docker launch state unavailable")
    base={"job_id":job,"project_id":project,"node_uuid":node,"exec_handle_id":handle,"container_id":container,"attempt_generation":payload["attempt_generation"]}
    started=state.get("StartedAt")
    if state.get("Status")=="created" and state.get("Running") is False and isinstance(started,str) and started.startswith("0001-"):
        # This is not a start/cancel fence; an in-flight start may still win.
        return {**base,"started":False,"state":"created"}
    binding=DockerLogBinding(job,project,node,handle,container,started)
    validate_inspect(attrs,binding,profile=profile)
    timestamp=int(datetime.fromisoformat(started.replace("Z","+00:00")).timestamp()*1000)
    if timestamp<=0:
        raise SecurityError("formal Docker start timestamp invalid")
    return {**base,"started":True,"state":state["Status"],"started_at_ms":timestamp}
