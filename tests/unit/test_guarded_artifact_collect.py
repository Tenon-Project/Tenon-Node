import base64
import hashlib
import io
import json
import os
import tarfile
import zipfile
import multiprocessing
import time
from pathlib import Path

import pytest

from node_agent.plugins import artifact_chunk_envelope as envelope
from node_agent.plugins import guarded_artifact_collect as collect
from utils.security import SecurityError

NODE="11111111-1111-4111-8111-111111111111"
JOB="22222222-2222-4222-8222-222222222222"
TRACK="33333333-3333-4333-8333-333333333333"
HANDLE="dispatch-"+"a"*64
TRANSFER="b"*32
SECRET="isolated guarded artifact fixture secret 123456789"

def identity():
    return dict(job_id=JOB,attempt_id=HANDLE,attempt_generation=7,artifact_attempt_id=TRACK,transfer_id=TRANSFER)

def test_immutable_manifest_chunks_and_source_changes(tmp_path):
    work=tmp_path/"work"
    output=work/"workspace"/"outputs";output.mkdir(parents=True)
    raw=os.urandom(collect.MAX_CHUNK+11)
    path=output/"checkpoint.bin";path.write_bytes(raw)
    (output/"link").symlink_to(path)
    host=tmp_path/"host";host.mkdir(mode=0o700)
    files=[{"index":0,"path":"checkpoint.bin","max_size_bytes":len(raw)},
           {"index":1,"path":"missing","max_size_bytes":100},
           {"index":2,"path":"link","max_size_bytes":len(raw)}]
    manifest=collect.prepare_manifest(host,work,**identity(),directory="workspace/outputs",files=files)
    assert manifest["files"]==[
        {"index":0,"status":"ready","size_bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()},
        {"index":1,"status":"missing","detail":"未找到声明产物"},
        {"index":2,"status":"failed","detail":"产物不是稳定的工作负载普通文件"}]
    assert collect.prepare_manifest(host,work,**identity(),directory="workspace/outputs",files=files)==manifest
    with pytest.raises(SecurityError):
        collect.prepare_manifest(host,work,**identity(),directory="workspace/outputs",files=files[:1])
    first=collect.read_chunk(host,work,**identity(),index=0,offset=0,length=collect.MAX_CHUNK)
    last=collect.read_chunk(host,work,**identity(),index=0,offset=collect.MAX_CHUNK,length=11)
    assert base64.b64decode(first["body_b64"])+base64.b64decode(last["body_b64"])==raw
    with pytest.raises(SecurityError):
        collect.read_chunk(host,work,**identity(),index=0,offset=0,length=collect.MAX_CHUNK+1)
    path.write_bytes(b"!"*len(raw))
    with pytest.raises(SecurityError):
        collect.read_chunk(host,work,**identity(),index=0,offset=0,length=10)
    collect.release_attempt(host,JOB,HANDLE,7)
    assert path.read_bytes()==b"!"*len(raw)


def test_expanded_files_and_directory_zip(tmp_path):
    work=tmp_path/"work"
    output=work/"workspace"/"outputs"
    nested=output/"weights"/"nested"
    nested.mkdir(parents=True)
    (output/"run_b.pt").write_bytes(b"B")
    (output/"run_a.pt").write_bytes(b"A")
    (nested/"best.pt").write_bytes(b"best"*100)
    (nested/"skip.txt").write_bytes(b"skip")
    (nested/"link.pt").symlink_to(output/"run_a.pt")
    host=tmp_path/"host";host.mkdir(mode=0o700)
    files=[{"index":0,"path":".","mode":"files","pattern_kind":"glob","pattern":"run_*.pt","max_size_bytes":1024},
           {"index":1,"path":"weights","mode":"directory","pattern_kind":"regex","pattern":r".*\.pt","max_size_bytes":1024},
           {"index":2,"path":".","mode":"files","pattern_kind":"regex","pattern":r".*\.csv","max_size_bytes":1024}]
    manifest=collect.prepare_manifest(host,work,**identity(),directory="workspace/outputs",files=files)
    assert manifest["expansion"]==collect.EXPANSION_PROTOCOL
    rows=manifest["files"]
    assert [(r["rule_index"],r["path"],r["status"]) for r in rows]==[
        (0,"run_a.pt","ready"),(0,"run_b.pt","ready"),(1,"weights","ready"),(2,".","missing")]
    for row,expected in zip(rows[:2],[b"A",b"B"],strict=True):
        chunk=collect.read_chunk(host,work,**identity(),index=row["index"],offset=0,length=row["size_bytes"])
        assert base64.b64decode(chunk["body_b64"])==expected
    chunk=collect.read_chunk(host,work,**identity(),index=2,offset=0,length=rows[2]["size_bytes"])
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(chunk["body_b64"]))) as archive:
        assert archive.namelist()==["nested/best.pt"]
        assert archive.read("nested/best.pt")==b"best"*100
    assert collect.prepare_manifest(host,work,**identity(),directory="workspace/outputs",files=files)==manifest
    collect.release_attempt(host,JOB,HANDLE,7)
    assert not list((host/"guarded_artifact_plans").rglob("*.zip"))
    assert (nested/"best.pt").is_file()


def test_expansion_limits_and_filtered_paths(tmp_path):
    from node_agent.plugins.artifact_filter import compile_path_filter
    for pattern in (r"(a+)+$",r"a*a*",r"(a)\1",r"(?=a)",r"(a|aa)+"):
        with pytest.raises(ValueError):compile_path_filter("regex",pattern)
    with pytest.raises(ValueError):compile_path_filter("glob","../*.pt")
    work=tmp_path/"work";output=work/"workspace"/"outputs";output.mkdir(parents=True)
    for i in range(65): (output/f"run_{i:02}.pt").write_bytes(bytes([i]))
    (output/".hidden.pt").write_bytes(b"hidden")
    os.link(output/"run_00.pt",output/"hardlink.pt")  # excluded by link-count check
    (output/"run_65.pt").write_bytes(b"65")
    host=tmp_path/"host";host.mkdir(mode=0o700)
    files=[{"index":0,"path":".","mode":"files","pattern_kind":"glob","pattern":"run_*.pt","max_size_bytes":8192},
           {"index":1,"path":".","mode":"directory","pattern_kind":"regex","pattern":r".*\.pt","max_size_bytes":8192}]
    result=collect.prepare_manifest(host,work,**identity(),directory="workspace/outputs",files=files)["files"]
    assert result[0]["status"]=="failed" and result[0]["detail"]=="匹配文件数量超过上限"
    assert result[1]["status"]=="ready" and result[1]["member_count"]==65
    row=result[1]
    chunk=collect.read_chunk(host,work,**identity(),index=row["index"],offset=0,length=row["size_bytes"])
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(chunk["body_b64"]))) as archive:
        assert len(archive.namelist())==65 and not {".hidden.pt","run_00.pt","hardlink.pt"}&set(archive.namelist())


def test_unsupported_platform_keeps_legacy_single_mode_without_new_locks(tmp_path,monkeypatch):
    work=tmp_path/"work";output=work/"workspace"/"outputs";output.mkdir(parents=True)
    (output/"old.bin").write_bytes(b"legacy")
    host=tmp_path/"host";host.mkdir(mode=0o700)
    monkeypatch.setattr(collect,"supports_expansion",lambda:False)
    monkeypatch.setattr(collect,"private_lock",lambda *_:pytest.fail("legacy must not use unavailable new lock"))
    man=collect.prepare_manifest(host,work,**identity(),directory="workspace/outputs",
        files=[{"index":0,"path":"old.bin","max_size_bytes":1024}])
    assert "expansion" not in man and man["files"][0]["status"]=="ready"
    chunk=collect.read_chunk(host,work,**identity(),index=0,offset=0,length=6)
    assert base64.b64decode(chunk["body_b64"])==b"legacy"
    collect.release_attempt(host,JOB,HANDLE,7)
    assert (output/"old.bin").is_file()
    with pytest.raises(SecurityError,match="host platform"):
        collect.prepare_manifest(host,work,**identity(),directory="workspace/outputs",files=[{
            "index":0,"path":".","mode":"files","pattern_kind":"glob","pattern":"*.bin","max_size_bytes":1024}])


def _parallel_archive(host,work,ident,barrier,result_queue,node_limit):
    from node_agent.plugins import guarded_artifact_archive as archive
    archive.ARCHIVE_LIMIT=5000
    archive.NODE_ARCHIVE_LIMIT=node_limit
    rule={"index":0,"path":".","mode":"directory","pattern_kind":"regex","pattern":"","max_size_bytes":5000}
    try:
        barrier.wait(10)
        result_queue.put(collect.prepare_manifest(Path(host),Path(work),**ident,directory="workspace/outputs",files=[rule]))
    except Exception as exc:
        result_queue.put((type(exc).__name__,str(exc)))


@pytest.mark.parametrize("case",["same_transfer","same_attempt","different_attempts"])
def test_real_multiprocess_archive_budget_and_immutable_publication(tmp_path,case):
    work=tmp_path/"work";output=work/"workspace"/"outputs";output.mkdir(parents=True)
    (output/"opaque.bin").write_bytes(os.urandom(3000))
    host=tmp_path/"host";host.mkdir(mode=0o700)
    one=identity();two=dict(one)
    if case!="same_transfer":two["transfer_id"]="c"*32
    if case=="different_attempts":two["attempt_id"]="dispatch-"+"d"*64
    ctx=multiprocessing.get_context("spawn")
    barrier=ctx.Barrier(2);queue=ctx.Queue()
    node_limit=5000 if case=="different_attempts" else 20000
    children=[ctx.Process(target=_parallel_archive,args=(str(host),str(work),ident,barrier,queue,node_limit)) for ident in (one,two)]
    try:
        for process in children:process.start()
        results=[queue.get(timeout=30) for _ in children]
        for process in children:process.join(10);assert process.exitcode==0
        assert all(type(r) is dict for r in results),results
        rows=[r["files"][0] for r in results]
        if case=="same_transfer":
            assert results[0]==results[1] and rows[0]["status"]=="ready"
        else:
            assert sorted(r["status"] for r in rows)==["failed","ready"]
        archives=list((host/"guarded_artifact_plans").rglob("*.zip"))
        assert len(archives)==1 and sum(p.stat().st_size for p in archives)<5000
        with zipfile.ZipFile(archives[0]) as z:assert z.read("opaque.bin")== (output/"opaque.bin").read_bytes()
        collect.release_attempt(host,JOB,HANDLE,7)
        if case=="different_attempts":collect.release_attempt(host,JOB,two["attempt_id"],7)
        assert not list((host/"guarded_artifact_plans").rglob("*.zip"))
    finally:
        for process in children:
            if process.is_alive():process.terminate();process.join(5)
        queue.close()


@pytest.mark.parametrize("owner", ["fixture-artifacts-a", "fixture-artifacts-b"])
def test_envelope_exact_scope_and_maximum_frame(tmp_path,owner):
    raw = os.urandom(collect.MAX_CHUNK)
    request={**identity(),"request_id":"chunk-1","index":0,"offset":0,"length":len(raw)}
    result={**identity(),"protocol":"guarded_chunk_v1","index":0,"offset":0,"size_bytes":len(raw),
            "chunk_sha256":hashlib.sha256(raw).hexdigest(),"body_b64":base64.b64encode(raw).decode()}
    action=f"plugin:{owner}:collect_chunk"
    public=envelope.host_public_key(NODE,action,request,secret=SECRET)
    sealed=envelope.seal_chunk(NODE,action,request,result,public)
    assert "body_b64" not in sealed and result["body_b64"] not in json.dumps(sealed)
    assert len(json.dumps(sealed).encode())<1024**2
    assert envelope.open_chunk(NODE,action,request,sealed,secrets=[SECRET])==result
    for changed in ({**request,"offset":1},{**request,"attempt_generation":8},
                    {**request,"transfer_id":"c"*32},{**request,"request_id":"chunk-2"}):
        with pytest.raises(envelope.ArtifactEnvelopeError):
            envelope.open_chunk(NODE,action,changed,sealed,secrets=[SECRET])
    with pytest.raises(envelope.ArtifactEnvelopeError):
        envelope.open_chunk(NODE,action,request,{**sealed,"chunk_sha256":"0"*64},secrets=[SECRET])


@pytest.mark.asyncio
@pytest.mark.parametrize("owner", ["fixture-artifacts-a", "fixture-artifacts-b"])
async def test_signed_bundle_host_collect_chunk_never_enters_worker(tmp_path,monkeypatch,owner):
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
    from node_agent.plugins.bundle_installer import NodePluginBundleInstaller
    from node_agent.plugins.bundle_trust import canonical_bundle_signature_payload
    from node_agent.protocol.parsers import parse_plugin_sync
    from node_agent.rpc.handlers.plugins import _invoke_plugin_core
    from utils.plugin_manager import NodePluginManager
    source_stat=Path.stat;outer=set(tmp_path.parents)
    def trusted_stat(path,*args,**kwargs):
        info=source_stat(path,*args,**kwargs)
        if path in outer:
            values=list(info);values[0]&=~0o022;values[4]=0;return os.stat_result(values)
        return info
    monkeypatch.setattr(Path,"stat",trusted_stat)
    private=MLDSA87PrivateKey.from_seed_bytes(bytes(range(32)))
    pubkey=base64.b64encode(private.public_key().public_bytes_raw()).decode()
    handler=(
        "from utils.plugin_manager import NodePluginBase\n"
        "class Fixture(NodePluginBase):\n"
        "    async def prepare(self,payload):\n"
        "        self.runtime.ensure_directory('workload',payload['job_id'],'workspace/outputs')\n"
        "        self.runtime.write_json('workload',payload['job_id'],'runtime.json',{'working_dir':'workspace'})\n"
        "        return {'ok':True}\n"
        "    async def cancel_prepare(self,payload):\n"
        "        raise ValueError('host-only')\n"
        "    async def collect_manifest(self,payload):\n"
        "        raise ValueError('host-only')\n"
        "    async def collect_chunk(self,payload):\n"
        "        raise ValueError('host-only')\n")
    manifest={"id":owner,"name":"Signed guarded artifact fixture","version":"1.0.0",
        "permissions":["node.action","node.action.critical","runtime.workspace","runtime.artifact.upload"],
        "runtime_capabilities":["workspace","cache.managed","artifact.upload"],
        "node_actions":[{"name":name,"direction":"panel_to_node","handler":name,"critical":True,"channel":"command","protocol_version":1}
                        for name in ("prepare","cancel_prepare","collect_manifest","collect_chunk")]}
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode="w:gz") as archive:
        for name,raw in (("plugin.json",json.dumps(manifest).encode()),("handler.py",handler.encode())):
            meta=tarfile.TarInfo(name);meta.size=len(raw);meta.mode=0o644;archive.addfile(meta,io.BytesIO(raw))
    content=buf.getvalue();issued=int(time.time())
    sync={"plugin_id":owner,"version":"1.0.0","bundle_url":"https://objects.invalid/guarded-fixture.tar.gz",
          "sha256":hashlib.sha256(content).hexdigest(),"size_bytes":len(content),"archive_format":"tar.gz",
          "sync_request_id":"b445ac48-69e3-4aa0-8f21-6f666ec0eb99","signature_schema":"tenon.node-plugin-bundle.v2",
          "signature_scheme":"ml-dsa-87","signing_key_id":"test-publisher","bundle_signature":base64.b64encode(bytes(4627)).decode(),
          "signature_issued_at":issued,"signature_expires_at":issued+3600}
    sync["bundle_signature"]=base64.b64encode(private.sign(canonical_bundle_signature_payload(parse_plugin_sync(sync)))).decode()
    manager=NodePluginManager();manager._plugins_dir=str(tmp_path/"plugins")
    cfg={"server":{"node_uuid":NODE},"safe":{"load_plugins":True},"plugin_runtime":{
         "trusted_signing_keys":[f"test-publisher:{pubkey}"],"data_root":str(tmp_path/"data"),
         "worker_require_os_sandbox":os.name!="nt","cache_profiles":{owner:{"path":str(tmp_path/"cache")}}}}
    class Bridge:
        async def websocket_send_json(self,msg): pass
    installer=NodePluginBundleInstaller(plugins_root=Path(manager._plugins_dir),download_bundle=lambda *_:content)
    try:
        await installer.install(parse_plugin_sync(sync),manager=manager,websocket=Bridge(),config_getter=lambda:cfg)
        proxy=manager.get_plugin(owner);assert proxy and proxy.worker_pid
        port=proxy._runtime
        ok,probe,error=await _invoke_plugin_core(owner,f"plugin:{owner}:collect_manifest",
            {"request_id":"expansion-probe","expansion_probe":collect.EXPANSION_PROTOCOL},timeout_seconds=10)
        assert ok and not error and probe=={"expansion":collect.EXPANSION_PROTOCOL,"supported":True}
        with monkeypatch.context() as unavailable:
            unavailable.setattr(collect,"supports_expansion",lambda:False)
            ok,probe,error=await _invoke_plugin_core(owner,f"plugin:{owner}:collect_manifest",
                {"request_id":"platform-probe","expansion_probe":collect.EXPANSION_PROTOCOL},timeout_seconds=10)
            assert ok and not error and probe=={"expansion":collect.EXPANSION_PROTOCOL,"supported":False,"reason":"platform_unsupported"}
        ok,proof,error=await _invoke_plugin_core(owner,f"plugin:{owner}:prepare",
            {"job_id":JOB,"attempt_id":HANDLE,"attempt_generation":7,"request_id":"prepare-1"},timeout_seconds=10)
        assert ok and proof["ok"] and not error
        raw=b"actual-checkpoint-bytes"
        port._resolve("workload",JOB,"workspace/outputs/checkpoint.bin").write_bytes(raw)
        ok,manifest,error=await _invoke_plugin_core(owner,f"plugin:{owner}:collect_manifest",
            {**identity(),"request_id":"manifest-1","directory":"workspace/outputs",
             "files":[{"index":0,"path":"checkpoint.bin","max_size_bytes":1024}]},timeout_seconds=10)
        assert ok and manifest["files"][0]["size_bytes"]==len(raw) and not error
        action=f"plugin:{owner}:collect_chunk"
        request={**identity(),"request_id":"chunk-1","index":0,"offset":0,"length":len(raw)}
        request["artifact_envelope_key"]=envelope.host_public_key(NODE,action,request,secret=SECRET)
        ok,sealed,error=await _invoke_plugin_core(owner,action,request,timeout_seconds=10)
        assert ok and not error and "body_b64" not in sealed
        result=envelope.open_chunk(NODE,action,request,sealed,secrets=[SECRET])
        assert base64.b64decode(result["body_b64"])==raw
        tampered={**request,"attempt_generation":8}
        with pytest.raises(SecurityError,match="exact stopped current workload"):
            await _invoke_plugin_core(owner,action,tampered,timeout_seconds=10)
    finally:
        manager.reset()
