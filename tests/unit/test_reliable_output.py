import asyncio
import base64
from hashlib import sha256

import pytest

from node_agent.plugins.reliable_output import ReliableProcessOutput, Execution, CHAIN_SEED, chain_step


@pytest.mark.asyncio
async def test_event_driven_send_and_immediate_authenticated_ack(tmp_path):
    seen=[];output=None
    async def emit(action,payload):
        assert action=='plugin:runner:output_frame'
        seen.append(payload)
        await output.acknowledge(payload['seq'])
    output=await ReliableProcessOutput.open(tmp_path/'host',Execution('runner','job','handle'),
        outbound_action='plugin:runner:output_frame',emit=emit,max_unacked=256)
    raw=b'\x1b[31mhello\r'
    await output.append('stdout',raw)
    await output.append('stderr',b'err\n')
    final=await asyncio.wait_for(output.finish_capture(timeout_seconds=2),3)
    assert final['final_seq']==1 and final['ack_seq']==1 and not final['logs_incomplete']
    assert [base64.b64decode(f['bytes_b64']) for f in seen]==[raw,b'err\n']
    assert output.capture_checkpoint()==(2,len(raw),4,chain_step(chain_step(CHAIN_SEED,'stdout',0,raw),'stderr',0,b'err\n'))
    assert await output.cleanup_if_acked()


@pytest.mark.asyncio
async def test_lost_ack_replays_and_full_spool_backpressures(tmp_path):
    seen=[];first_seen=asyncio.Event();second_seen=asyncio.Event();output=None
    async def emit(action,payload):
        seen.append(payload)
        if payload['seq']==0 and len(seen)==1:
            first_seen.set()
            return
        if payload['seq']==0:
            second_seen.set()
            await output.acknowledge(0)
        else:
            await output.acknowledge(payload['seq'])
    output=await ReliableProcessOutput.open(tmp_path/'host',Execution('runner','job','handle'),
        outbound_action='plugin:runner:output_frame',emit=emit,max_unacked=4)
    await output.append('stdout',b'abcd')
    await asyncio.wait_for(first_seen.wait(),1)
    blocked=asyncio.create_task(output.append('stdout',b'ef'))
    await asyncio.sleep(.05)
    assert not blocked.done()
    await asyncio.wait_for(second_seen.wait(),2)
    await asyncio.wait_for(blocked,2)
    final=await output.finish_capture(timeout_seconds=2)
    assert final['ack_seq']==final['final_seq']==1
    assert seen[0]==seen[1] and seen[2]['stream_offset']==4
    assert await output.cleanup_if_acked()


@pytest.mark.asyncio
async def test_timeout_is_explicit_incomplete_and_does_not_destroy_unacked_spool(tmp_path):
    async def emit(action,payload):
        pass
    output=await ReliableProcessOutput.open(tmp_path/'host',Execution('runner','job','handle'),
        outbound_action='plugin:runner:output_frame',emit=emit,max_unacked=32)
    await output.append('stdout',b'partial')
    final=await output.finish_capture(incomplete=True,timeout_seconds=.05)
    assert final['logs_incomplete'] and final['ack_seq']==-1 and final['final_seq']==0
    assert not await output.cleanup_if_acked()
    await output.stop_delivery()
    assert (output.root/'node-output.sqlite3').is_file()


@pytest.mark.asyncio
async def test_resume_replays_persisted_spool_after_runtime_reopen(tmp_path):
    host=tmp_path/'host';identity=Execution('runner','job','handle')
    async def missing_ack(action,payload):pass
    first=await ReliableProcessOutput.open(host,identity,outbound_action='plugin:runner:output_frame',
        emit=missing_ack,max_unacked=64)
    await first.append('stdout',b'a')
    await first.stop_delivery()
    await first._io(first.spool.close_db)
    first._closed_db=True
    seen=[];second=None
    async def emit(action,payload):
        seen.append(payload)
        await second.acknowledge(payload['seq'])
    second=await ReliableProcessOutput.open(host,identity,outbound_action='plugin:runner:output_frame',
        emit=emit,max_unacked=64)
    assert second.capture_checkpoint()[0]==1
    await second.append('stderr',b'b')
    final=await second.finish_capture(timeout_seconds=2)
    assert final['ack_seq']==1 and [f['seq'] for f in seen]==[0,1]
    assert await second.cleanup_if_acked()

@pytest.mark.asyncio
async def test_encrypted_raw_spool_capacity_expiry_late_ack_and_tombstone(tmp_path):
    import os
    from node_agent.plugins.reliable_output import SpoolFull, completed_output_receipt, existing_output_executions
    ident=Execution("runner","job","handle");root=tmp_path/"host"
    reconnect=asyncio.Event();first=asyncio.Event();seen=[];output=None
    async def emit(action,payload):
        seen.append(payload)
        first.set()
        if reconnect.is_set():
            await output.acknowledge(payload["seq"])
    output=await ReliableProcessOutput.open(root,ident,outbound_action="plugin:runner:output_frame",emit=emit,max_unacked=32)
    canary=b"V8_SECRET_RAW_CANARY"
    await output.append("stdout",canary)
    await asyncio.wait_for(first.wait(),1)
    with pytest.raises(SpoolFull):
        await output.append("stderr",b"x"*20,capacity_wait_seconds=.05)
    assert existing_output_executions(root,"runner")== (ident,)
    assert canary not in (output.root/"node-output.sqlite3").read_bytes()
    assert len((output.root/"output.key").read_bytes())==32
    wait=60 if os.environ.get("TENON_TEST_LITERAL_60S")=="1" else .05
    initial=await output.finish_capture(incomplete=True,timeout_seconds=wait)
    assert initial["final_seq"]==0 and initial["ack_seq"]==-1 and initial["capture_incomplete"]
    assert not await output.cleanup_if_acked()
    reconnect.set()
    final=await output.finish_capture(timeout_seconds=10)
    assert final["ack_seq"]==0 and final["capture_incomplete"]
    assert await output.cleanup_if_acked()
    assert completed_output_receipt(root,ident)==0
    assert not output.root.exists()


@pytest.mark.asyncio
async def test_completed_tombstone_recovers_partially_pruned_journal(tmp_path):
    from node_agent.plugins.reliable_output import existing_output_executions, prune_completed_journal
    ident=Execution("runner","job","handle");root=tmp_path/"host"
    output=None
    async def emit(action,payload):
        await output.acknowledge(payload["seq"])
    output=await ReliableProcessOutput.open(root,ident,outbound_action="plugin:runner:output_frame",emit=emit)
    await output.append("stdout",b"x")
    assert (await output.finish_capture(timeout_seconds=2))["ack_seq"]==0
    leaf=output.root
    assert await output.cleanup_if_acked()
    # Simulate crash after SQLite unlink and before the key or dir is removed.
    leaf.mkdir(mode=0o700)
    (leaf/"output.key").touch(mode=0o600)
    assert existing_output_executions(root,"runner")== (ident,)
    assert prune_completed_journal(root,ident)
    assert not leaf.exists()
