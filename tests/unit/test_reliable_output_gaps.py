import asyncio
import base64

import pytest

from node_agent.plugins.reliable_output import Execution, ReliableProcessOutput, GapFrame, ProtocolError

OWNER="example-process"
IDENTITY=Execution(OWNER,"job","handle")
ACTION=f"plugin:{OWNER}:output_frame"


@pytest.mark.asyncio
async def test_full_spool_accumulates_actual_per_stream_gap_and_resumes(tmp_path):
    seen=[]
    output=None
    async def one(_, frame):
        pytest.fail("negotiated gap sender must use batches")
    async def batch(_, frames):
        seen.extend(frames)
        await output.acknowledge(frames[-1]["seq"])
    output=await ReliableProcessOutput.open(tmp_path,IDENTITY,outbound_action=ACTION,emit=one,
        emit_batch=batch,batch_allowed=lambda *_:True,gap_allowed=lambda *_:True,
        capture_gap_enabled=True,max_unacked=4,start_delivery=False)
    assert await output.append_observed("stdout",b"abcd",1000)==0
    assert await output.append_observed("stdout",b"EF",1001) is None
    assert await output.append_observed("stderr",b"xyz",1002) is None
    assert await output.append_observed("stdout",b"G",1003) is None
    assert output.status()["capture_incomplete"] is True
    assert len(output.spool._pending_gaps())==2
    output.start_delivery()
    for _ in range(100):
        if output.status()["ack_seq"]>=2:
            break
        await asyncio.sleep(.02)
    assert output.status()["ack_seq"]==2
    assert await output.append_observed("stdout",b"HI",1004)==3
    final=await output.finish_capture(timeout_seconds=3)
    assert final["final_seq"]==final["ack_seq"]==3 and final["capture_incomplete"]
    assert [p["seq"] for p in seen]==[0,1,2,3]
    assert seen[1]["record_type"]=="gap" and seen[1]["stream"]=="stdout"
    assert seen[1]["stream_offset"]==4 and seen[1]["gap_size"]==3
    assert (seen[1]["observed_from_ms"],seen[1]["observed_to_ms"])==(1001,1003)
    assert seen[2]["record_type"]=="gap" and seen[2]["stream"]=="stderr" and seen[2]["gap_size"]==3
    assert "raw_digest" not in seen[1] and "bytes_b64" not in seen[1]
    assert seen[3]["stream_offset"]==7 and seen[3]["prefix_length"]==0 and base64.b64decode(seen[3]["bytes_b64"])==b"HI"
    assert await output.cleanup_if_acked()


@pytest.mark.asyncio
async def test_pending_gap_restart_finalization_old_host_cannot_skip_then_reauthorize(tmp_path):
    async def bad(*_): pytest.fail("do not send during stopped delivery")
    first=await ReliableProcessOutput.open(tmp_path,IDENTITY,outbound_action=ACTION,emit=bad,
        max_unacked=4,capture_gap_enabled=True,start_delivery=False)
    assert await first.append_observed("stdout",b"abcd",1000)==0
    assert await first.append_observed("stdout",b"XYZ",1001) is None
    await first.close_preserving_journal()
    allowed=False
    seen=[];second=None
    async def legacy(_,frame):
        assert frame.get("record_type") is None
        seen.append(("legacy",frame))
        await second.acknowledge(frame["seq"])
    async def batch(_,frames):
        assert allowed and len(frames)==1 and frames[0]["record_type"]=="gap"
        seen.append(("gap",frames[0]))
        await second.acknowledge(frames[0]["seq"])
    second=await ReliableProcessOutput.open(tmp_path,IDENTITY,outbound_action=ACTION,emit=legacy,
        max_unacked=4,emit_batch=batch,batch_allowed=lambda *_:allowed,
        gap_allowed=lambda *_:allowed,start_delivery=False)
    # Recovery seals metadata before starting sender. Old host sees only prefix.
    final=await second.finish_capture(timeout_seconds=0)
    assert final["final_seq"]==1 and final["capture_incomplete"]
    second.start_delivery()
    await asyncio.sleep(.2)
    assert [x[0] for x in seen]==["legacy"]
    assert second.status()["ack_seq"]==0
    with pytest.raises(ProtocolError):
        await second.acknowledge(1)
    assert not await second.cleanup_if_acked()
    allowed=True
    final=await second.finish_capture(timeout_seconds=3)
    assert final["ack_seq"]==final["final_seq"]==1
    assert [x[0] for x in seen]==["legacy","gap"]
    assert seen[1][1]["gap_size"]==3
    assert await second.cleanup_if_acked()


def test_gap_and_prefix_envelope_requires_explicit_compatible_decoder():
    from tests.unit.test_reliable_output_runtime import panel_module, NODE, JOB, A, SECRET
    from node_agent.plugins.output_envelope import seal_output, OutputEnvelopeError
    panel=panel_module()
    key=panel.host_public_key(NODE,ACTION,JOB,A,secret=SECRET)
    gap={"job_id":JOB,"request_id":A,"phase":"launch","seq":3,"stream":"stdout",
         "stream_offset":7,"record_type":"gap","gap_size":5,"observed_from_ms":1000,"observed_to_ms":1002}
    with pytest.raises(OutputEnvelopeError):
        seal_output(NODE,ACTION,gap,key)
    enc=seal_output(NODE,ACTION,gap,key,allow_gap=True)
    with pytest.raises(panel.OutputEnvelopeError):
        panel.open_output(NODE,ACTION,enc,secrets=[SECRET])
    assert panel.open_output(NODE,ACTION,enc,secrets=[SECRET],allow_gap=True)==gap
    for bad in (dict(gap,gap_size=True),dict(gap,observed_to_ms=999),dict(gap,raw_digest="0"*64)):
        with pytest.raises(OutputEnvelopeError):
            seal_output(NODE,ACTION,bad,key,allow_gap=True)


@pytest.mark.asyncio
async def test_real_child_keeps_draining_when_spool_is_full(tmp_path):
    import sys
    from node_agent.plugins.runtime_port import NodePluginRuntimePort

    sent=[]
    output=None
    async def old(*_): pytest.fail("unexpected legacy frame")
    async def batch(_,frames):
        sent.extend(frames)
        await output.acknowledge(frames[-1]["seq"])
    output=await ReliableProcessOutput.open(tmp_path,IDENTITY,outbound_action=ACTION,emit=old,
        emit_batch=batch,batch_allowed=lambda *_:True,gap_allowed=lambda *_:True,
        capture_gap_enabled=True,max_unacked=8192,start_delivery=False)
    process=await asyncio.create_subprocess_exec(sys.executable,"-u","-c",
        "import sys; sys.stdout.buffer.write(b'A'*524288); sys.stdout.buffer.flush(); sys.stderr.buffer.write(b'B'*262144); sys.stderr.buffer.flush()",
        stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
    # No sender/ACK is running. Pipes must nevertheless drain and child exit.
    await asyncio.wait_for(NodePluginRuntimePort._capture_reliable_process_output(None,process,output),10)
    assert process.returncode==0
    final=await output.finish_capture(timeout_seconds=0)
    assert final["capture_incomplete"] and final["ack_seq"]==-1
    output.start_delivery()
    final=await output.finish_capture(timeout_seconds=5)
    assert final["final_seq"]==final["ack_seq"] and final["capture_incomplete"]
    sizes={"stdout":0,"stderr":0}
    for frame in sent:
        assert frame["stream_offset"]==sizes[frame["stream"]]
        if frame.get("record_type")=="gap":
            sizes[frame["stream"]]+=frame["gap_size"]
            assert frame["observed_from_ms"]<=frame["observed_to_ms"]
        else:
            sizes[frame["stream"]]+=len(base64.b64decode(frame["bytes_b64"]))
    assert sizes=={"stdout":524288,"stderr":262144}
    assert await output.cleanup_if_acked()


@pytest.mark.asyncio
async def test_sqlite_page_cap_reserves_gap_metadata(tmp_path):
    async def none(*_): pass
    output=await ReliableProcessOutput.open(tmp_path,IDENTITY,outbound_action=ACTION,emit=none,
        capture_gap_enabled=True,max_unacked=1024*1024,start_delivery=False)
    # Set the physical page cap to exactly the pages already allocated. A raw
    # frame requiring overflow pages fails even with plenty of logical quota.
    count=output.spool.db.execute("PRAGMA page_count").fetchone()[0]
    output.spool.db.execute(f"PRAGMA max_page_count={count}")
    assert await output.append_observed("stdout",b"x"*8192,1000) is None
    assert output.spool._pending_gaps()==[("stdout",0,8192,1000,1000)]
    final=await output.finish_capture(timeout_seconds=0)
    assert final["capture_incomplete"] and final["final_seq"]==0
    frame=output.spool.replay()[0]
    assert isinstance(frame,GapFrame) and frame.gap_size==8192 and frame.stream_offset==0
    await output.close_preserving_journal()
