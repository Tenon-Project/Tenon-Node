import hashlib
import os
import sys
from pathlib import Path
import pytest
from node_agent.plugins.guarded_artifact_input import stage_action,promote_inputs,close_attempt,active_workload_ids,staged_project
from node_agent.plugins.guarded_artifact_input_envelope import CHUNK_BYTES,MAX_ARTIFACT_BYTES,GuardedInputError,request_id,seal_input,transfer_id

O="fixture-input-a";D="fixture-input-b";N="00000000-0000-0000-0000-000000000001";J="00000000-0000-0000-0000-000000000002";P="00000000-0000-0000-0000-000000000003";A="00000000-0000-0000-0000-000000000004";H="dispatch-"+"a"*64
def sha(b):return hashlib.sha256(b).hexdigest()
def bind(raw,**kw):
    return {"node_uuid":N,"job_id":J,"project_id":P,"exec_handle_id":H,"attempt_generation":7,
            "artifact_id":A,"path":"model/checkpoint.bin","size_bytes":len(raw),"sha256":sha(raw),**kw}
def call(root,phase,v,*,owner=None,node=N,meta=None,sealed=None,quota=None,authorize=None):
    if owner is None:owner=O
    payload={**v,"request_id":request_id(owner,v,phase,(meta or {}).get("offset"))}
    if meta is not None:payload.update(meta);payload["sealed_chunk"]=sealed
    return stage_action(root,owner,node,"stage_input_"+phase,payload,quota_check=quota,authorize=authorize or (lambda s,p:None))
def chunk(root,v,raw,offset,key,*,owner=None):
    if owner is None:owner=O
    b=raw[offset:offset+CHUNK_BYTES];m={"offset":offset,"next_offset":offset+len(b),"chunk_sha256":sha(b)}
    enc=seal_input(owner,v,m,b,key)
    return call(root,"chunk",v,owner=owner,meta=m,sealed=enc)
def receipt_ref(v):
    return {"path":v["path"],"size_bytes":v["size_bytes"],"sha256":v["sha256"],"guarded_artifact_id":v["artifact_id"],"transfer_protocol":"guarded_chunk_v1"}
def promote(root,target,v,*,owner=None):
    if owner is None:owner=O
    return promote_inputs(root,owner,N,J,P,v["exec_handle_id"],v["attempt_generation"],target,[receipt_ref(v)])
@pytest.fixture(autouse=True, params=[
    ("fixture-input-a", "fixture-input-b"),
    ("fixture-input-c", "fixture-input-d"),
])
def independent_owner_pair(request, monkeypatch):
    module = sys.modules[__name__]
    monkeypatch.setattr(module, "O", request.param[0])
    monkeypatch.setattr(module, "D", request.param[1])


@pytest.fixture
def host(tmp_path):
    h=tmp_path.resolve()/"host";h.mkdir(mode=0o700);return h

def test_restart_exact_replay_and_atomic_promotion(host,tmp_path):
    raw=b"private-model-canary"+b"x"*(CHUNK_BYTES+37);v=bind(raw);q=[]
    b=call(host,"begin",v,quota=q.append);assert b["next_offset"]==0 and q==[len(raw)]
    assert active_workload_ids(host,O)==(J,)
    with pytest.raises(GuardedInputError):chunk(host,v,raw,CHUNK_BYTES,b["public_key"])
    ack=chunk(host,v,raw,0,b["public_key"]);assert ack["next_offset"]==CHUNK_BYTES
    # Separate receiver invocations reopen same durable key/offset after restart.
    b2=call(host,"begin",v);assert b2["public_key"]==b["public_key"] and b2["next_offset"]==CHUNK_BYTES
    assert chunk(host,v,raw,0,b2["public_key"])==ack
    with pytest.raises(GuardedInputError):call(host,"finish",v)
    dst=tmp_path.resolve()/"workspace"/"inputs"
    with pytest.raises(GuardedInputError):promote(host,dst,v)
    assert not dst.exists()
    chunk(host,v,raw,CHUNK_BYTES,b2["public_key"])
    done=call(host,"finish",v);assert done["ready"] and done["next_offset"]==len(raw)
    assert promote(host,dst,v)==[{"path":v["path"],"size_bytes":len(raw),"sha256":sha(raw)}]
    assert (dst/v["path"]).read_bytes()==raw
    assert promote(host,dst,v)[0]["sha256"]==sha(raw)
    assert staged_project(host,O,N,J,H,7)==P
    close_attempt(host,O,N,J,P,H,7)
    assert active_workload_ids(host,O)==()
    with pytest.raises(GuardedInputError):call(host,"begin",v)
    with pytest.raises(GuardedInputError):chunk(host,v,raw,0,b["public_key"])
    close_attempt(host,O,N,J,P,H,7)
    newer=bind(b"new",exec_handle_id="dispatch-"+"b"*64,attempt_generation=8)
    assert call(host,"begin",newer)["next_offset"]==0

def test_cipher_auth_scope_offset_and_conflicting_replay(host):
    raw=b"secret-model";v=bind(raw);pub=call(host,"begin",v)["public_key"]
    meta={"offset":0,"next_offset":len(raw),"chunk_sha256":sha(raw)}
    enc=seal_input(O,v,meta,raw,pub)
    assert "secret-model" not in str(enc)
    for changed in ({**enc,"ciphertext_b64":enc["ciphertext_b64"][:-4]+"AAAA"},{**enc,"nonce":"00"*12}):
        with pytest.raises(GuardedInputError,match="authentication failed"):call(host,"chunk",v,meta=meta,sealed=changed)
    with pytest.raises(GuardedInputError):call(host,"chunk",v,owner=D,meta=meta,sealed=enc)
    with pytest.raises(GuardedInputError):call(host,"chunk",v,node=P,meta=meta,sealed=enc)
    with pytest.raises(GuardedInputError):call(host,"chunk",{**v,"path":"other.bin"},meta=meta,sealed=enc)
    call(host,"chunk",v,meta=meta,sealed=enc)
    bad=b"b"*len(raw);m={**meta,"chunk_sha256":sha(bad)};e=seal_input(O,v,m,bad,pub)
    with pytest.raises(GuardedInputError,match="conflicting"):call(host,"chunk",v,meta=m,sealed=e)
    assert call(host,"finish",v)["ready"]

def test_full_digest_mismatch_and_zero_byte(host,tmp_path):
    v=bind(b"expected");pub=call(host,"begin",v)["public_key"]
    chunk(host,v,b"corrupt!",0,pub)
    with pytest.raises(GuardedInputError,match="full digest"):call(host,"finish",v)
    z=bind(b"",artifact_id="00000000-0000-0000-0000-000000000005",path="empty")
    assert call(host,"begin",z)["next_offset"]==0
    assert call(host,"finish",z)["ready"]
    target=tmp_path.resolve()/"inputs"
    assert promote(host,target,z)[0]["size_bytes"]==0
    assert (target/"empty").read_bytes()==b""

def test_symlink_hardlink_parent_and_destination_never_follow(host,tmp_path):
    raw=b"safe";v=bind(raw);pub=call(host,"begin",v)["public_key"];chunk(host,v,raw,0,pub);call(host,"finish",v)
    outside=tmp_path.resolve()/"outside";outside.mkdir()
    target=tmp_path.resolve()/"inputs";target.mkdir()
    (target/"model").symlink_to(outside,target_is_directory=True)
    with pytest.raises((GuardedInputError,OSError)):promote(host,target,v)
    assert not (outside/"checkpoint.bin").exists()
    (target/"model").unlink();(target/"model").mkdir()
    outsider=outside/"private";outsider.write_bytes(raw)
    os.link(outsider,target/"model"/"checkpoint.bin")
    with pytest.raises(GuardedInputError):promote(host,target,v)
    assert outsider.read_bytes()==raw
    (target/"model"/"checkpoint.bin").unlink()
    (target/"model"/"checkpoint.bin").write_bytes(b"user-data")
    with pytest.raises(GuardedInputError):promote(host,target,v)
    assert (target/"model"/"checkpoint.bin").read_bytes()==b"user-data"

def test_binding_and_quota_preflight_no_writes(host):
    for kw in ({"path":"../x"},{"path":"/x"},{"path":"a//b"},{"size_bytes":MAX_ARTIFACT_BYTES+1},{"attempt_generation":True},{"node_uuid":"fake"}):
        with pytest.raises(GuardedInputError):call(host,"begin",bind(b"x",**kw))
    with pytest.raises(GuardedInputError):call(host,"begin",bind(b"x"),authorize=lambda *_:(_ for _ in ()).throw(GuardedInputError("refused")))
    assert not (host/"guarded_inputs").exists()
    v=bind(b"one")
    with pytest.raises(GuardedInputError):call(host,"begin",v,quota=lambda _:(_ for _ in ()).throw(GuardedInputError("quota")))
    b=call(host,"begin",v)
    with pytest.raises(GuardedInputError):call(host,"begin",bind(b"two",artifact_id="00000000-0000-0000-0000-000000000005"))
    assert b["next_offset"]==0

def test_real_host_port_exact_prepare_and_restart(tmp_path, monkeypatch):
    import asyncio
    from node_agent.plugins.owner_cache_policy import OwnerCachePolicy
    # The External ancestor is shared on this Mac. The quota and port remain
    # real; only the cache-profile initialization is orthogonal to this test.
    monkeypatch.setattr(OwnerCachePolicy, "initialize", lambda self, *, create: (self.path.mkdir(mode=0o700,parents=True,exist_ok=True) or True))
    from node_agent.plugins.runtime_port import NodePluginRuntimePort
    class Socket: pass
    port=NodePluginRuntimePort(plugin_id=O,websocket=Socket(),root=tmp_path/"root",
        config_getter=lambda:{"server":{"node_uuid":N},"plugin_runtime":{"cache_profiles":{O:{"path":str(tmp_path/"cache")}}}},
        permissions=("runtime.workspace","runtime.artifact.download","runtime.artifact.guarded_input"),
        capabilities=("workspace","cache.managed","artifact.download","artifact.guarded_input.stage"))
    raw=b"actual-private-canary";v=bind(raw)
    def stage(phase, m=None, enc=None):
        payload={**v,"request_id":request_id(O,v,phase,(m or {}).get("offset"))}
        if m:payload.update(m);payload["sealed_chunk"]=enc
        return port.stage_guarded_input("stage_input_"+phase,payload,managed_attempt=True)
    b=stage("begin")
    meta={"offset":0,"next_offset":len(raw),"chunk_sha256":sha(raw)}
    stage("chunk",meta,seal_input(O,v,meta,raw,b["public_key"]))
    assert stage("finish")["ready"]
    assert J in port.active_storage_workload_ids() and J not in port.active_workload_ids()
    refs=[receipt_ref(v)]
    with pytest.raises(Exception,match="signed workspace prepare"):
        asyncio.run(port.download_files(workload_id=J,directory="workspace/inputs",files=refs))
    context={"attempt_id":H,"attempt_generation":7,"project_id":P}
    with pytest.raises(Exception,match="project mismatch"):
        asyncio.run(port.download_files(workload_id=J,directory="workspace/inputs",files=refs,guarded_context={**context,"project_id":N}))
    asyncio.run(port.download_files(workload_id=J,directory="workspace/inputs",files=refs,guarded_context=context))
    p=port._root/"workload"/J/"workspace/inputs"/v["path"]
    assert p.read_bytes()==raw and p.stat().st_mode & 0o222 == 0
    with pytest.raises(Exception,match="staging"):
        port.reload_data_root(tmp_path/"other")

def test_same_generation_retry_requires_closed_exact_proof(host):
    v=bind(b"first",attempt_generation=1)
    call(host,"begin",v,owner=D)
    v2=bind(b"second",attempt_generation=1,exec_handle_id="dispatch-"+"c"*64)
    with pytest.raises(GuardedInputError):
        call(host,"begin",v2,owner=D)
    close_attempt(host,D,N,J,P,H,1)
    call(host,"begin",v2,owner=D)
    with pytest.raises(GuardedInputError):
        call(host,"begin",v,owner=D)

def test_mixed_path_collision_and_neutral_owner(host):
    from node_agent.plugins.guarded_artifact_input import split_input_refs
    from node_agent.plugins.guarded_artifact_input_envelope import valid_owner
    v=bind(b"bytes")
    g=receipt_ref(v)
    l={"path":"model","sha256":sha(b"x"),"size_bytes":1,"presigned_url":"https://example.invalid/x"}
    with pytest.raises(GuardedInputError):split_input_refs([g,l])
    assert split_input_refs([dict(l,path="legacy.txt"),g])[1]==[g]
    assert valid_owner("other-owner") and not valid_owner("../unsafe")
    assert call(host,"begin",v,owner="other-owner")["next_offset"]==0

def test_registered_critical_host_route_never_calls_worker(tmp_path,monkeypatch):
    import asyncio
    from node_agent.plugins.process_runtime import PluginWorkerSupervisor,PluginWorkerPolicy
    from node_agent.protocol.actions import register_plugin_actions,unregister_plugin_actions,needs_signature
    class Port:
        def stage_guarded_input(self,action,payload,*,managed_attempt):
            assert action=="stage_input_begin" and not managed_attempt
            return {"safe":True}
    owner="test-input-owner"
    sup=PluginWorkerSupervisor(plugin_id=owner,plugin_root=tmp_path,manifest={},handler_source="",
        runtime_port=Port(),websocket=object(),policy=PluginWorkerPolicy.from_config(None))
    monkeypatch.setattr(sup,"_schedule_report_flush",lambda:None)
    monkeypatch.setattr(sup,"_request",lambda *_:pytest.fail("worker must not receive transport"))
    action=f"plugin:{owner}:stage_input_begin"
    with pytest.raises(Exception,match="unavailable"):
        asyncio.run(sup.invoke_action(action,{},timeout_seconds=1))
    try:
        register_plugin_actions(owner,[{"name":"stage_input_begin","direction":"panel_to_node","critical":True,"handler":"noop"}])
        assert needs_signature(action)
        assert asyncio.run(sup.invoke_action(action,{},timeout_seconds=1))=={"safe":True}
    finally:unregister_plugin_actions(owner)

def test_worker_cannot_invent_prepare_authority(tmp_path,monkeypatch):
    from node_agent.plugins.process_runtime import PluginWorkerSupervisor,PluginWorkerPolicy
    sup=PluginWorkerSupervisor(plugin_id=O,plugin_root=tmp_path,manifest={},handler_source="",
        runtime_port=object(),websocket=object(),policy=PluginWorkerPolicy.from_config(None))
    errors=[]
    monkeypatch.setattr(sup,"_write_host_error",lambda *v:errors.append(v))
    monkeypatch.setattr(sup,"_run_on_host_loop",lambda *_:pytest.fail("unauthorized worker call reached runtime"))
    refs=[receipt_ref(bind(b"x"))]
    msg={"method":"download_files","call_id":"c","args":[],"kwargs":{"workload_id":J,"directory":"workspace/inputs","files":refs}}
    sup._handle_runtime_call(msg,1)
    assert "signed prepare" in errors[-1][1]
    msg["kwargs"]["guarded_context"]={"attempt_id":H,"attempt_generation":7,"project_id":P}
    sup._handle_runtime_call(msg,1)
    assert "worker cannot supply" in errors[-1][1]

@pytest.mark.parametrize("phase",["finish","promote"])
def test_cancel_fastlane_never_waits_for_long_hash(tmp_path, monkeypatch, phase):
    import asyncio, threading, concurrent.futures
    from node_agent.plugins.runtime_port import NodePluginRuntimePort
    from node_agent.plugins.owner_cache_policy import OwnerCachePolicy
    from node_agent.plugins import guarded_artifact_input as stage_module
    monkeypatch.setattr(OwnerCachePolicy, "initialize", lambda self, *, create: (self.path.mkdir(mode=0o700,parents=True,exist_ok=True) or True))
    port=NodePluginRuntimePort(plugin_id=O,websocket=object(),root=tmp_path/"root",
        config_getter=lambda:{"server":{"node_uuid":N},"plugin_runtime":{"cache_profiles":{O:{"path":str(tmp_path/"cache")}}}},
        permissions=("runtime.workspace","runtime.process","runtime.artifact.download","runtime.artifact.guarded_input"),
        capabilities=("workspace","process.exec","cache.managed","artifact.download","artifact.guarded_input.stage"))
    raw=b"cancellation-during-long-file";v=bind(raw)
    def stage(p, m=None, enc=None):
        payload={**v,"request_id":request_id(O,v,p,(m or {}).get("offset"))}
        if m:payload.update(m);payload["sealed_chunk"]=enc
        return port.stage_guarded_input("stage_input_"+p,payload,managed_attempt=True)
    begin=stage("begin")
    m={"offset":0,"next_offset":len(raw),"chunk_sha256":sha(raw)}
    stage("chunk",m,seal_input(O,v,m,raw,begin["public_key"]))
    if phase=="promote":stage("finish")
    entered=threading.Event();resume=threading.Event()
    verify=stage_module._verify_parts
    def slow(*a,**kw):
        # Promotion has a verification pass and a final copy pass. Pause
        # the latter to emulate a long copy before the atomic rename.
        if phase=="finish" or kw.get("output") is not None:
            entered.set();assert resume.wait(5)
        return verify(*a,**kw)
    monkeypatch.setattr(stage_module,"_verify_parts",slow)
    # No synthetic job-owned processes to terminate on this test-only Node.
    monkeypatch.setattr(port._system_users,"terminate_job_processes",lambda *_a,**_kw: None)
    target=port._root/"workload"/J/"workspace/inputs"
    context={"attempt_id":H,"attempt_generation":7,"project_id":P}
    work=(lambda:stage("finish")) if phase=="finish" else (lambda:asyncio.run(port.download_files(workload_id=J,directory="workspace/inputs",files=[receipt_ref(v)],guarded_context=context)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        outstanding=pool.submit(work)
        assert entered.wait(3)
        cancellation=pool.submit(lambda:asyncio.run(port.cancel_workload_attempt(J,H,7)))
        try:
            # Cancellation must finish while disk IO is still deliberately stopped.
            assert cancellation.result(timeout=1)["stopped"]
        finally:
            resume.set()
        with pytest.raises(Exception,match="attempt is not current"):
            outstanding.result(timeout=3)
    assert not (target/v["path"]).exists()
    with pytest.raises(Exception):
        port.bind_workload_attempt(J,H,7,"launch")
