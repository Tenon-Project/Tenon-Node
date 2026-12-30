
import asyncio
import base64
import importlib.util
import os
import sys
from pathlib import Path
import pytest

from node_agent.plugins.runtime_port import NodePluginRuntimePort
from node_agent.plugins.process_runtime import PluginWorkerSupervisor
from node_agent.protocol.actions import register_plugin_actions, unregister_plugin_actions
from utils.security import SecurityError

NODE="11111111-1111-1111-1111-111111111111"
JOB="22222222-2222-2222-2222-222222222222"
A="dispatch-"+"a"*64
B="dispatch-"+"b"*64
SECRET="synthetic Node Panel encryption secret for isolated checks"

def panel_module():
    path=os.environ.get("TENON_TEST_PANEL_ENVELOPE")
    if not path: pytest.skip("exact Panel envelope source required")
    spec=importlib.util.spec_from_file_location("isolated_panel_envelope",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

@pytest.mark.asyncio
@pytest.mark.parametrize("owner", ["fixture-output-a", "fixture-output-b"])
async def test_actual_process_encrypted_host_stream_control_fastlane_and_terminal(tmp_path, monkeypatch, owner):
    output_action=f"plugin:{owner}:output_frame"
    ack_action=f"plugin:{owner}:output_ack"
    panel=panel_module()
    events=[];port=None;supervisor=None;seen=asyncio.Event()
    class Bridge:
        async def websocket_send_json(self,message):
            if message["action"]==output_action:
                encrypted=message["data"]
                assert "bytes_b64" not in encrypted and "overlap_b64" not in encrypted
                raw=panel.open_output(NODE,output_action,encrypted,secrets=[SECRET])
                assert "overlap_b64" not in raw and len(raw["tail_digest"]) == 64
                events.append(raw)
                seen.set()
                seq=raw["seq"]
                proof=await supervisor.invoke_action(ack_action,{"request_id":f"{A}-ack-{seq}",
                    "job_id":JOB,"handle_id":A,"through_seq":seq},timeout_seconds=1)
                assert proof["ack_global_seq"]>=seq
    register_plugin_actions(owner,(
        {"name":"output_frame","direction":"node_to_panel","critical":True,"protocol_version":8,"channel":"command"},
        {"name":"output_ack","direction":"panel_to_node","handler":"ack","critical":True,"protocol_version":8,"channel":"command"},
        {"name":"state_changed","direction":"node_to_panel","critical":True,"protocol_version":9,"channel":"command"},))
    try:
        port=NodePluginRuntimePort(plugin_id=owner,websocket=Bridge(),config_getter=lambda:{"server":{"node_uuid":NODE}},
            permissions=("runtime.process","runtime.workspace"),capabilities=("process.reliable_output","process.managed","workspace"),root=tmp_path/"runtime")
        supervisor=object.__new__(PluginWorkerSupervisor)
        supervisor._plugin_id=owner;supervisor._retiring=False;supervisor._runtime_port=port
        supervisor._schedule_report_flush=lambda:None
        supervisor._request=lambda *_:pytest.fail("ACK blocked on serial worker")
        # Prepare fence represents the already authenticated signed prepare.
        port._attempt_fence.bind(JOB,A,1,action="prepare",active=False)
        port.record_workload_output_request(JOB,A,1,True)
        pub=panel.host_public_key(NODE,output_action,JOB,A,secret=SECRET)
        port.bind_output_envelope(JOB,A,pub)
        with pytest.raises(SecurityError):
            port.bind_output_envelope(JOB,A,panel.host_public_key(NODE,output_action,JOB,A,secret="other test secret abcdef0123456789"))
        with pytest.raises(SecurityError):
            await port._open_process_output(JOB,{"job_id":JOB,"request_id":B,"phase":"launch"},output_action)
        output=await port._open_process_output(JOB,{"job_id":JOB,"request_id":A,"phase":"launch"},output_action)
        # Real subprocess creates original bytes across both pipes in real time.
        process=await asyncio.create_subprocess_exec(sys.executable,"-u","-c",
             "import sys,time;sys.stdout.buffer.write(bytes.fromhex('1b5b33316d66697273740d'));sys.stdout.flush();time.sleep(.5);sys.stderr.buffer.write(bytes.fromhex('6572720a'));sys.stderr.flush();time.sleep(.2);sys.stdout.buffer.write(bytes.fromhex('6c6173741b5b306d0a'));sys.stdout.flush()",
             stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,start_new_session=True)
        monitor=asyncio.create_task(port._monitor_process(workload_id=JOB,process=process,timeout_seconds=10,
                 output_action=output_action,state_action=f"plugin:{owner}:state_changed",event_context={"request_id":A,"job_id":JOB,"phase":"launch"},reliable=output))
        await asyncio.wait_for(seen.wait(),1)
        assert process.returncode is None
        await asyncio.wait_for(monitor,12)
        assert [x["seq"] for x in events]==list(range(len(events)))
        out=b"".join(base64.b64decode(x["bytes_b64"]) for x in events if x["stream"]=="stdout")
        err=b"".join(base64.b64decode(x["bytes_b64"]) for x in events if x["stream"]=="stderr")
        assert out==b"\x1b[31mfirst\rlast\x1b[0m\n" and err==b"err\n"
        result=await port.probe_process(JOB,process.pid)
        assert result["status"]=="completed" and result["logs_incomplete"] is False
        assert result["output_final_seq"]==result["output_ack_seq"]==len(events)-1
        port._attempt_fence.mark_cleaned(JOB,A,1)
        port._attempt_fence.bind(JOB,B,2,action="prepare",active=False)
        # Fully ACKed old attempt accepts an exact duplicate receipt only.
        proof=await port.ack_reliable_output(JOB,A,len(events)-1)
        assert proof["ack_global_seq"]==len(events)-1
        with pytest.raises(SecurityError): await port.ack_reliable_output(JOB,A,len(events))
    finally:
        if port is not None: await port.close()
        unregister_plugin_actions(owner)

@pytest.mark.asyncio
@pytest.mark.parametrize("owner", ["fixture-output-a", "fixture-output-b"])
async def test_mldsa_signed_worker_launch_and_rpc_ack_with_real_pipe(tmp_path, monkeypatch, owner):
    output_action=f"plugin:{owner}:output_frame"
    ack_action=f"plugin:{owner}:output_ack"
    """Actual signed bundle, isolated worker IPC, real child pipes, AEAD, typed RPC ACK.
    The platform account/systemd wrapper alone is replaced in this macOS fixture.
    Existing Linux native isolation security tests cover the actual wrapper.
    """
    import hashlib
    import io
    import json
    import tarfile
    import time
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
    from node_agent.plugins.bundle_installer import NodePluginBundleInstaller
    from node_agent.plugins.bundle_trust import canonical_bundle_signature_payload
    from node_agent.protocol.parsers import parse_plugin_sync
    from node_agent.rpc.handlers.plugins import _invoke_plugin_core
    from utils.plugin_manager import NodePluginManager
    panel=panel_module()
    # Mac External ancestors cannot simulate Linux root ownership; only those
    # preexisting outer directories get fixture stat normalization.
    original_stat=Path.stat
    outer=set(tmp_path.parents)
    def trusted_ancestor(path,*args,**kwargs):
        info=original_stat(path,*args,**kwargs)
        if path in outer:
            values=list(info);values[0]&=~0o022;values[4]=0
            return os.stat_result(values)
        return info
    monkeypatch.setattr(Path,"stat",trusted_ancestor)
    private=MLDSA87PrivateKey.from_seed_bytes(bytes(range(32)))
    pubkey=base64.b64encode(private.public_key().public_bytes_raw()).decode()
    child="import sys,time,pathlib;out=pathlib.Path('outputs');(out/'metrics').mkdir();(out/'run_1.pt').write_bytes(b'one');(out/'run_2.pt').write_bytes(b'two');(out/'metrics'/'results.csv').write_bytes(b'loss,0.1');sys.stdout.buffer.write(bytes.fromhex('1b5b33316d66697273740d'));sys.stdout.flush();time.sleep(.5);sys.stderr.buffer.write(bytes.fromhex('6572720a'));sys.stderr.flush();time.sleep(.2);sys.stdout.buffer.write(bytes.fromhex('6c6173741b5b306d0a'));sys.stdout.flush()"
    handler=(
        "from utils.plugin_manager import NodePluginBase\n"
        "class SignedOutputFixture(NodePluginBase):\n"
        "    async def prepare(self,payload):\n"
        "        self.runtime.ensure_directory('workload',payload['job_id'],'workspace/outputs')\n"
        "        self.runtime.write_json('workload',payload['job_id'],'runtime.json',{'working_dir':'workspace'})\n"
        "        return {'ok':True}\n"
        "    async def launch(self,payload):\n"
        "        return await self.runtime.start_process(workload_id=payload['job_id'],argv=(self.runtime.host_executable('python'),'-u','-c',"+repr(child)+"),cwd='workspace',env={},timeout_seconds=10,output_action='output_frame',state_action='state_changed',event_context={'job_id':payload['job_id'],'request_id':payload['attempt_id'],'phase':'launch'},isolation={'mode':'restricted','env_allowlist':[]},reliable_output=True)\n"
        "    async def cleanup(self,payload):\n"
        "        await self.runtime.cleanup_workload(payload['job_id'])\n"
        "        return {'ok':True,'cleaned':True,'job_id':payload['job_id'],'attempt_id':payload['attempt_id'],'attempt_generation':payload['attempt_generation']}\n"
        "    async def cancel_prepare(self,payload):\n"
        "        raise ValueError('host-only cancellation')\n"
        "    async def output_ack(self,payload):\n"
        "        raise ValueError('ack_action must use host fast lane')\n"
        "    async def collect_manifest(self,payload):\n"
        "        raise ValueError('host-only artifact manifest')\n"
        "    async def collect_chunk(self,payload):\n"
        "        raise ValueError('host-only artifact chunk')\n"
    )
    def action(name,direction,handler=None,version=8):
        item={"name":name,"direction":direction,"critical":True,"channel":"command","protocol_version":version}
        if handler:item["handler"]=handler
        return item
    manifest={"id":owner,"name":"Signed reliable output fixture","version":"1.0.0",
       "permissions":["node.action","node.action.critical","runtime.workspace","runtime.process","runtime.artifact.upload"],
       "runtime_capabilities":["workspace","process.exec","process.managed","process.isolation","cache.managed","process.reliable_output","artifact.upload"],
       "node_actions":[action("prepare","panel_to_node","prepare"),action("launch","panel_to_node","launch"),
           action("cleanup","panel_to_node","cleanup"),action("cancel_prepare","panel_to_node","cancel_prepare"),action("output_ack","panel_to_node","output_ack"),
           action("output_frame","node_to_panel"),action("state_changed","node_to_panel",version=9),
           action("collect_manifest","panel_to_node","collect_manifest"),action("collect_chunk","panel_to_node","collect_chunk")]}
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode="w:gz") as archive:
        for name,raw in (("plugin.json",json.dumps(manifest).encode()),("handler.py",handler.encode())):
            meta=tarfile.TarInfo(name);meta.size=len(raw);meta.mode=0o644;archive.addfile(meta,io.BytesIO(raw))
    bundle=buf.getvalue();issued=int(time.time())
    sync_payload={"plugin_id":owner,"version":"1.0.0","bundle_url":"https://objects.invalid/reliable-fixture.tar.gz",
         "sha256":hashlib.sha256(bundle).hexdigest(),"size_bytes":len(bundle),"archive_format":"tar.gz",
         "sync_request_id":"b445ac48-69e3-4aa0-8f21-6f666ec0eb99","signature_schema":"tenon.node-plugin-bundle.v2",
         "signature_scheme":"ml-dsa-87","signing_key_id":"test-publisher","bundle_signature":base64.b64encode(bytes(4627)).decode(),
         "signature_issued_at":issued,"signature_expires_at":issued+3600}
    sync_payload["bundle_signature"]=base64.b64encode(private.sign(canonical_bundle_signature_payload(parse_plugin_sync(sync_payload)))).decode()
    manager=NodePluginManager();manager._plugins_dir=str(tmp_path/"plugins")
    cfg={"server":{"node_uuid":NODE},"safe":{"load_plugins":True},"plugin_runtime":{
        "trusted_signing_keys":[f"test-publisher:{pubkey}"],"data_root":str(tmp_path/"data"),"worker_require_os_sandbox":os.name!="nt",
        "cache_profiles":{owner:{"path":str(tmp_path/"cache")}}}}
    frames=[];first=asyncio.Event();terminal=asyncio.Event()
    class Bridge:
        async def websocket_send_json(self,msg):
            if msg.get("action")==output_action:
                body=panel.open_output(NODE,output_action,msg["data"],secrets=[SECRET]);frames.append(body);first.set()
                seq=body["seq"]
                ok,proof,error=await _invoke_plugin_core(owner,ack_action,{"request_id":f"{A}-ack-{seq}","job_id":JOB,
                    "handle_id":A,"through_seq":seq},timeout_seconds=3)
                assert ok and proof["ack_global_seq"]>=seq and not error
            elif msg.get("action")==f"plugin:{owner}:state_changed":
                terminal.set()
    bridge=Bridge()
    installer=NodePluginBundleInstaller(plugins_root=Path(manager._plugins_dir),download_bundle=lambda *_:bundle)
    try:
        await installer.install(parse_plugin_sync(sync_payload),manager=manager,websocket=bridge,config_getter=lambda:cfg)
        proxy=manager.get_plugin(owner);assert proxy and proxy.worker_pid
        port=proxy._runtime
        # Only isolation wrapper is fixture-specific, real subprocess creation/pipe monitor remains actual runtime.
        monkeypatch.setattr(port,"_platform_name","linux")
        monkeypatch.setattr(port,"_restricted_argv",lambda argv,*_args:tuple(argv))
        monkeypatch.setattr(port,"_cleanup_workload_user",lambda *_:None)
        monkeypatch.setattr(port._system_users,"release_workload_quota",lambda *_:None)
        monkeypatch.setattr(port._system_users,"terminate_job_processes",lambda *_args,**_kwargs:None)
        payload={"job_id":JOB,"attempt_id":A,"attempt_generation":1,"request_id":A}
        ok,proof,error=await _invoke_plugin_core(owner,f"plugin:{owner}:prepare",payload,timeout_seconds=10)
        assert ok and proof["ok"] and not error
        public=panel.host_public_key(NODE,output_action,JOB,A,secret=SECRET)
        launch={**payload,"request_id":A+"-launch","reliable_output":True,"output_envelope_key":public}
        ok,proof,error=await _invoke_plugin_core(owner,f"plugin:{owner}:launch",launch,timeout_seconds=10)
        assert ok and type(proof["pid"]) is int and not error
        await asyncio.wait_for(first.wait(),3)
        await asyncio.wait_for(terminal.wait(),10)
        for _ in range(80):
            result=await port.probe_process(JOB,proof["pid"])
            if result["status"]!="running":break
            await asyncio.sleep(.05)
        assert result["status"]=="completed" and result["logs_incomplete"] is False
        assert result["output_final_seq"]==result["output_ack_seq"]==len(frames)-1
        assert b"".join(base64.b64decode(x["bytes_b64"]) for x in frames if x["stream"]=="stdout")==b"\x1b[31mfirst\rlast\x1b[0m\n"
        assert b"".join(base64.b64decode(x["bytes_b64"]) for x in frames if x["stream"]=="stderr")==b"err\n"
        from node_agent.plugins import artifact_chunk_envelope as artifact_envelope
        from node_agent.plugins.guarded_artifact_collect import EXPANSION_PROTOCOL
        import zipfile
        identity={"job_id":JOB,"attempt_id":A,"attempt_generation":1,
                  "artifact_attempt_id":"44444444-4444-4444-8444-444444444444","transfer_id":"d"*32}
        ok,man,error=await _invoke_plugin_core(owner,f"plugin:{owner}:collect_manifest",{**identity,
            "request_id":"artifact-manifest","directory":"workspace/outputs","files":[
                {"index":0,"path":".","mode":"files","pattern_kind":"glob","pattern":"run_*.pt","max_size_bytes":4096},
                {"index":1,"path":"metrics","mode":"directory","pattern_kind":"regex","pattern":r".*\.csv","max_size_bytes":4096}]},timeout_seconds=10)
        assert ok and not error and man["expansion"]==EXPANSION_PROTOCOL
        assert [(r["path"],r["status"]) for r in man["files"]]==[("run_1.pt","ready"),("run_2.pt","ready"),("metrics","ready")]
        assert man["files"][2]["member_count"]==1
        contents=[]
        for row in man["files"]:
            chunk_action=f"plugin:{owner}:collect_chunk"
            chunk_request={**identity,"request_id":f"artifact-{row['index']}","index":row["index"],"offset":0,"length":row["size_bytes"]}
            chunk_request["artifact_envelope_key"]=artifact_envelope.host_public_key(NODE,chunk_action,chunk_request,secret=SECRET)
            ok,sealed,error=await _invoke_plugin_core(owner,chunk_action,chunk_request,timeout_seconds=10)
            assert ok and not error and "body_b64" not in sealed
            content=base64.b64decode(artifact_envelope.open_chunk(NODE,chunk_action,chunk_request,sealed,secrets=[SECRET])["body_b64"])
            assert hashlib.sha256(content).hexdigest()==row["sha256"]
            contents.append(content)
        assert contents[:2]==[b"one",b"two"]
        with zipfile.ZipFile(io.BytesIO(contents[2])) as archive:
            assert archive.namelist()==["results.csv"] and archive.read("results.csv")==b"loss,0.1"
        ok,clean,error=await _invoke_plugin_core(owner,f"plugin:{owner}:cleanup",
            {**payload,"request_id":A+"-cleanup"},timeout_seconds=10)
        assert ok and not error and clean["cleaned"] and clean["output_capture_closed"] is True
        assert clean["output_ack_seq"]==clean["output_final_seq"]==len(frames)-1
        # New prepared attempt never launches: signed cleanup returns only a
        # positive durable host no-capture proof, not a guessed final sequence.
        job2="33333333-3333-3333-3333-333333333333"
        before_launch={"job_id":job2,"attempt_id":B,"attempt_generation":2,"request_id":B}
        ok,_,_=await _invoke_plugin_core(owner,f"plugin:{owner}:prepare",before_launch,timeout_seconds=10)
        assert ok
        ok,clean,_=await _invoke_plugin_core(owner,f"plugin:{owner}:cleanup",before_launch,timeout_seconds=10)
        assert ok and clean["output_no_capture"] is True and clean["output_final_seq"]==clean["output_ack_seq"]==-1
        # Unknown historical mode cannot produce no-capture merely from absent journal.
        job3="44444444-4444-4444-4444-444444444444"
        C="dispatch-"+"c"*64
        port._attempt_fence.bind(job3,C,3,action="prepare",active=False)
        port.ensure_directory("workload",job3,"workspace")
        await port.cleanup_workload(job3,())
        assert port.record_workload_attempt_cleanup(job3,C,3)=={}
    finally:
        if manager.get_plugin(owner):
            # The runtime's recovery tasks belong to this event loop. Use
            # the same lifecycle path as the async production bundle handler.
            before = set(asyncio.all_tasks())
            manager.unload_plugin(owner)
            closing = set(asyncio.all_tasks()) - before
            if closing:
                await asyncio.gather(*closing)
        NodePluginManager.reset()

@pytest.mark.asyncio
@pytest.mark.parametrize("owner", ["fixture-output-a", "fixture-output-b"])
async def test_old_closed_encrypted_journal_replay_after_new_attempt(tmp_path, owner):
    output_action=f"plugin:{owner}:output_frame"
    ack_action=f"plugin:{owner}:output_ack"
    panel=panel_module();future=asyncio.Event();raws=[];new_port=None
    class OfflineBridge:
        async def websocket_send_json(self,message): pass
    class OnlineBridge:
        async def websocket_send_json(self,message):
            if message["action"]==output_action:
                data=panel.open_output(NODE,output_action,message["data"],secrets=[SECRET])
                raws.append(data)
                assert data["request_id"]==A
                proof=await new_port.ack_reliable_output(JOB,A,data["seq"])
                assert proof["ack_global_seq"]==0
                future.set()
    register_plugin_actions(owner,({"name":"output_frame","direction":"node_to_panel","critical":True,"protocol_version":8,"channel":"command"},))
    def make(bridge):
        return NodePluginRuntimePort(plugin_id=owner,websocket=bridge,config_getter=lambda:{"server":{"node_uuid":NODE}},
            permissions=("runtime.process","runtime.workspace"),capabilities=("process.reliable_output","workspace"),root=tmp_path/"runtime")
    old=make(OfflineBridge())
    try:
        old._attempt_fence.bind(JOB,A,1,action="prepare",active=False)
        old.record_workload_output_request(JOB,A,1,True)
        old.bind_output_envelope(JOB,A,panel.host_public_key(NODE,output_action,JOB,A,secret=SECRET))
        output=await old._open_process_output(JOB,{"job_id":JOB,"request_id":A,"phase":"launch"},output_action)
        await output.append("stdout",b"old captured bytes")
        receipt=await output.finish_capture(timeout_seconds=.02)
        assert receipt["capture_closed"] and receipt["ack_seq"]==-1
        await old.close()
        old._attempt_fence.mark_cleaned(JOB,A,1)
        old._attempt_fence.bind(JOB,B,2,action="prepare",active=False)
        new_port=make(OnlineBridge())
        await new_port.recover_process_output()
        await asyncio.wait_for(future.wait(),3)
        for _ in range(100):
            if (JOB,A) not in new_port._reliable_outputs:break
            await asyncio.sleep(.02)
        assert raws and base64.b64decode(raws[0]["bytes_b64"])==b"old captured bytes"
        assert (await new_port.ack_reliable_output(JOB,A,0))["ack_global_seq"]==0
        with pytest.raises(SecurityError):await new_port._open_process_output(JOB,{"job_id":JOB,"request_id":A,"phase":"launch"},output_action)
        assert new_port._attempt_fence.read(JOB)[:2]==(B,2)
    finally:
        if new_port is not None:await new_port.close()
        unregister_plugin_actions(owner)
