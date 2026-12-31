import asyncio

import pytest
from utils.security import SecurityError

from node_agent.plugins.runtime_port import NodePluginRuntimePort
from node_agent.protocol.actions import register_plugin_actions, unregister_plugin_actions
from node_agent.rpc.context import GrpcOutboundBridge
from tests.unit.test_reliable_output_runtime import panel_module, NODE, JOB, A, SECRET


@pytest.mark.asyncio
async def test_signed_batch_grant_is_connection_and_execution_local(tmp_path):
    owner = "example-process"
    bridge = GrpcOutboundBridge(lambda: NODE)
    register_plugin_actions(owner, (
        {"name": "output_batch", "direction": "node_to_panel", "critical": True,
         "protocol_version": 8, "channel": "command"},
    ))
    port = NodePluginRuntimePort(
        plugin_id=owner, websocket=bridge,
        config_getter=lambda: {"server": {"node_uuid": NODE}},
        permissions=("runtime.process", "runtime.workspace"),
        capabilities=("process.reliable_output", "process.managed", "workspace"),
        root=tmp_path,
    )
    try:
        key = panel_module().host_public_key(NODE, f"plugin:{owner}:output_frame", JOB, A, secret=SECRET)
        bridge.set_output_batch_session("first")
        port.bind_output_envelope(JOB, A, key)
        assert not port._output_batch_allowed(JOB, A)
        port.bind_output_envelope(JOB, A, key, batch_protocol=1)
        assert port._output_batch_allowed(JOB, A)
        bridge.set_output_batch_session("second")
        assert not port._output_batch_allowed(JOB, A)
        port.bind_output_envelope(JOB, A, key, batch_protocol=1)
        assert port._output_batch_allowed(JOB, A)
        port.bind_output_envelope(JOB, A, key)
        assert not port._output_batch_allowed(JOB, A)
        with pytest.raises(SecurityError):
            port.bind_output_envelope(JOB, A, key, batch_protocol=True)
        unregister_plugin_actions(owner)
        port.bind_output_envelope(JOB, A, key, batch_protocol=1)
        assert not port._output_batch_allowed(JOB, A)
    finally:
        await port.close()
        unregister_plugin_actions(owner)


@pytest.mark.asyncio
async def test_queued_batch_is_not_forwarded_after_reconnect():
    bridge = GrpcOutboundBridge(lambda: NODE)
    bridge.set_output_batch_session("first")
    await bridge.websocket_send_json({"action": "plugin:example-process:output_batch", "data": {"frames": []}})
    await bridge.websocket_send_json({"action": "plugin:example-process:output_frame", "data": {"frame": "old"}})
    bridge.set_output_batch_session("second")
    assert not bridge.accept_output_batch_event(await bridge.queue.get())
    assert bridge.accept_output_batch_event(await bridge.queue.get())
    await bridge.websocket_send_json({"action": "plugin:example-process:output_batch", "data": {"frames": []}})
    event = await bridge.queue.get()
    assert bridge.accept_output_batch_event(event)
    assert not bridge.accept_output_batch_event(event)

@pytest.mark.asyncio
async def test_batch_ack_loss_and_reconnect_replay_single_frames(tmp_path):
    from node_agent.plugins.reliable_output import Execution, ReliableProcessOutput

    batch_allowed = True
    first_batch = asyncio.Event()
    seen = []
    output = None
    async def emit_batch(action, frames):
        nonlocal batch_allowed
        seen.append(("batch", [frame["seq"] for frame in frames]))
        await output.acknowledge(frames[0]["seq"])
        batch_allowed = False
        first_batch.set()

    async def emit_single(action, frame):
        seen.append(("frame", [frame["seq"]]))
        await output.acknowledge(frame["seq"])

    output = await ReliableProcessOutput.open(
        tmp_path, Execution("example-process", JOB, A),
        outbound_action="plugin:example-process:output_frame",
        emit=emit_single, emit_batch=emit_batch,
        batch_allowed=lambda *_: batch_allowed, start_delivery=False,
    )
    for i in range(8):
        await output.append("stdout", str(i).encode())
    output.start_delivery()
    await asyncio.wait_for(first_batch.wait(), 2)
    final = await output.finish_capture(timeout_seconds=10)
    assert seen == [("batch", list(range(8)))] + [("frame", [i]) for i in range(1, 8)]
    assert final["final_seq"] == final["ack_seq"] == 7
    assert not final["logs_incomplete"]
    assert await output.cleanup_if_acked()


@pytest.mark.asyncio
async def test_probe_reauthorizes_only_durable_existing_gap_binding(tmp_path):
    from node_agent.plugins.process_runtime import PluginWorkerSupervisor
    owner="example-process"
    bridge=GrpcOutboundBridge(lambda:NODE)
    register_plugin_actions(owner,(
        {"name":"output_batch","direction":"node_to_panel","critical":True,"protocol_version":8,"channel":"command"},
        {"name":"probe","direction":"panel_to_node","critical":True,"protocol_version":8,"handler":"probe","channel":"command"},
    ))
    port=NodePluginRuntimePort(plugin_id=owner,websocket=bridge,config_getter=lambda:{"server":{"node_uuid":NODE}},
        permissions=("runtime.process","runtime.workspace"),capabilities=("process.reliable_output","process.managed","workspace"),root=tmp_path)
    supervisor=object.__new__(PluginWorkerSupervisor)
    supervisor._plugin_id=owner;supervisor._retiring=False;supervisor._runtime_port=port
    key=panel_module().host_public_key(NODE,f"plugin:{owner}:output_frame",JOB,A,secret=SECRET)
    def probe(epoch,handle=A,public=key):
        return {"type":"action","action":f"plugin:{owner}:probe",
                "payload":{"job_id":JOB,"handle_id":handle,"request_id":"probe",
                           "output_envelope_key":public,"output_batch_protocol":1,
                           "output_gap_protocol":1,"output_gap_conn_epoch":epoch}}
    try:
        bridge.set_output_batch_session("first",conn_epoch="epoch1")
        port.bind_output_envelope(JOB,A,key,batch_protocol=1,gap_protocol=1)
        assert port._output_gap_allowed(JOB,A)
        bridge.set_output_batch_session("second",conn_epoch="epoch2")
        assert not port._output_gap_allowed(JOB,A)
        with pytest.raises(SecurityError):
            supervisor._bind_workload_action(probe("epoch1"))
        assert not port._output_gap_allowed(JOB,A)
        previous=probe("epoch2","dispatch-"+"b"*64)
        with pytest.raises(FileNotFoundError):
            supervisor._bind_workload_action(previous)
        assert not port._output_key_path(JOB,"dispatch-"+"b"*64).exists()
        bad=panel_module().host_public_key(NODE,f"plugin:{owner}:output_frame",JOB,A,secret="another secret that is longer than 32 chars")
        with pytest.raises(SecurityError):
            supervisor._bind_workload_action(probe("epoch2",public=bad))
        assert not port._output_gap_allowed(JOB,A)
        good=probe("epoch2")
        supervisor._bind_workload_action(good)
        assert port._output_gap_allowed(JOB,A)
        assert good["payload"]=={"job_id":JOB,"handle_id":A,"request_id":"probe"}
        # No workload attempt or process has been started by a probe.
        assert not port.has_workload_attempt(JOB)
    finally:
        await port.close()
        unregister_plugin_actions(owner)
