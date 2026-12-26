"""Defensive unit tests for Node-side P0/P1 training log refactoring."""
from __future__ import annotations

import asyncio
import base64
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from node_agent.plugins import installer_output
from node_agent.plugins.docker_log_follow import (
    DockerFollowIntegrityError,
    DockerLogBinding,
    follow_training_logs,
)
from node_agent.plugins.docker_log_policy import verify_unrotated_metadata
from node_agent.plugins.reliable_output import (
    CHAIN_SEED,
    DurableOutputSpool,
    Execution,
    ReliableProcessOutput,
    chain_step,
)
from node_agent.plugins.runtime_port import NodePluginRuntimePort
from node_agent.protocol.actions import register_plugin_actions, unregister_plugin_actions


NODE = "11111111-1111-1111-1111-111111111111"
JOB = "22222222-2222-2222-2222-222222222222"
PROJECT = "33333333-3333-3333-3333-333333333333"
HANDLE = "dispatch-" + "a" * 64
CID = "b" * 64
OWNER = "training-runner-venv"
ACTION = f"plugin:{OWNER}:output_frame"


def _make_spool_dir(tmp_path: Path) -> Path:
    root = tmp_path / "spool"
    root.mkdir(mode=0o700)
    os.chmod(root, 0o700)
    return root


def test_p0_1_sqlite_durable_full_default_window_and_coalesce(tmp_path):
    root = _make_spool_dir(tmp_path)
    ident = Execution(OWNER, JOB, HANDLE)
    spool = DurableOutputSpool(root, ident, max_unacked=65536)
    try:
        mode = spool.db.execute("PRAGMA journal_mode").fetchone()[0]
        sync = spool.db.execute("PRAGMA synchronous").fetchone()[0]
        assert str(mode).lower() == "delete"
        assert int(sync) == 2  # FULL

        # Coalesce adjacent same-stream small writes in one transaction
        seqs = spool.append_many([
            ("stdout", b"a"),
            ("stdout", b"b"),
            ("stdout", b"c"),
            ("stderr", b"x"),
            ("stderr", b"y"),
        ])
        assert seqs == [0, 1]

        # Add more frames to verify default replay window (8) vs explicit frame_limit=1
        for i in range(10):
            spool.append("stdout", f"line-{i}\n".encode())
        default_window = spool.replay()
        assert len(default_window) == 8
        single_window = spool.replay(frame_limit=1)
        assert len(single_window) == 1 and single_window[0].sequence == 0

        # Mark sent and verify cumulative ACK works alongside monotonic single-frame ACK
        for frame in default_window[:4]:
            spool.mark_transport_sent(frame)
        assert spool.acknowledge(ident, 0) == 0
        assert spool.acknowledge(ident, 3) == 3
        assert spool.status()["ack_seq"] == 3
    finally:
        spool.close_db()


@pytest.mark.asyncio
async def test_p0_1_ordered_delivery_no_retransmit_storm_and_cumulative_ack(tmp_path):
    ident = Execution(OWNER, JOB, HANDLE)
    seen_seqs: list[int] = []
    output_ref: dict[str, ReliableProcessOutput] = {}

    async def emit(action, payload):
        seq = payload["seq"]
        seen_seqs.append(seq)
        # 模拟 Core 顺序提交并立即回 ACK，验证无冗余重传风暴
        await output_ref["out"].acknowledge(seq)

    output = await ReliableProcessOutput.open(
        tmp_path / "host",
        ident,
        outbound_action=ACTION,
        emit=emit,
        max_unacked=65536,
    )
    output_ref["out"] = output
    try:
        for i in range(4):
            await output.append("stdout", f"frame-{i}\n".encode())
        final = await output.finish_capture(timeout_seconds=2.0)
        assert seen_seqs == [0, 1, 2, 3]
        assert final["ack_seq"] == 3 and final["final_seq"] == 3 and not final["logs_incomplete"]
        assert await output.cleanup_if_acked()
    finally:
        if not output._closed_db:
            await output.close_preserving_journal()


@pytest.mark.asyncio
async def test_p0_1_long_spool_full_stops_training_process_incomplete(tmp_path):
    """Long-term unprotected output must fail closed after bounded ACK wait."""
    class SilentBridge:
        async def websocket_send_json(self, message):
            pass

    register_plugin_actions(OWNER, (
        {"name": "output_frame", "direction": "node_to_panel", "critical": True, "protocol_version": 8, "channel": "command"},
        {"name": "state_changed", "direction": "node_to_panel", "critical": True, "protocol_version": 9, "channel": "command"},
    ))
    port = NodePluginRuntimePort(
        plugin_id=OWNER,
        websocket=SilentBridge(),
        config_getter=lambda: {"server": {"node_uuid": NODE}},
        permissions=("runtime.process", "runtime.workspace"),
        capabilities=("process.reliable_output", "process.managed", "workspace"),
        root=tmp_path / "runtime",
    )
    try:
        ident = Execution(OWNER, JOB, HANDLE)
        async def noop_emit(action, payload):
            pass
        # Tiny spool that will immediately overflow on 1KB+ output
        output = await ReliableProcessOutput.open(
            port._host_state_dir,
            ident,
            outbound_action=ACTION,
            emit=noop_emit,
            max_unacked=64,
            overlap_bytes=16,
        )
        # Shrink capacity wait so SpoolFull triggers quickly in test
        orig_append = output.append
        async def fast_append(stream, data):
            return await orig_append(stream, data, capacity_wait_seconds=0.05)
        output.append = fast_append  # type: ignore[assignment]
        port._reliable_outputs[(JOB, HANDLE)] = output

        marker = tmp_path / "completed.txt"
        child_code = (
            "import sys, pathlib, time; "
            "sys.stdout.write('A' * 2048 + '\\n'); sys.stdout.flush(); time.sleep(4); "
            f"pathlib.Path({str(marker)!r}).write_text('done')"
        )
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-u", "-c", child_code,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        await asyncio.wait_for(
            port._monitor_process(
                workload_id=JOB,
                process=process,
                timeout_seconds=10,
                output_action=ACTION,
                state_action=f"plugin:{OWNER}:state_changed",
                event_context={"request_id": HANDLE, "job_id": JOB, "phase": "launch"},
                reliable=output,
            ),
            timeout=10,
        )
        assert process.returncode != 0
        assert not marker.exists()
        probe = await port.probe_process(JOB, process.pid)
        assert probe["status"] == "failed"
        assert probe["exit_code"] == process.returncode
        assert probe["output_capture_incomplete"] is True
        assert probe["logs_incomplete"] is True
    finally:
        await port.close()
        unregister_plugin_actions(OWNER)


@pytest.mark.asyncio
async def test_p1_3_probe_process_dynamically_reflects_late_ack_and_tombstone(tmp_path):
    """probe_process must return updated ack_seq/logs_incomplete after late ACK."""
    class SilentBridge:
        async def websocket_send_json(self, message):
            pass

    register_plugin_actions(OWNER, (
        {"name": "output_frame", "direction": "node_to_panel", "critical": True, "protocol_version": 8, "channel": "command"},
        {"name": "state_changed", "direction": "node_to_panel", "critical": True, "protocol_version": 9, "channel": "command"},
    ))
    port = NodePluginRuntimePort(
        plugin_id=OWNER,
        websocket=SilentBridge(),
        config_getter=lambda: {"server": {"node_uuid": NODE}},
        permissions=("runtime.process", "runtime.workspace"),
        capabilities=("process.reliable_output", "process.managed", "workspace"),
        root=tmp_path / "runtime",
    )
    try:
        ident = Execution(OWNER, JOB, HANDLE)
        sent = asyncio.Event()
        async def capture_emit(action, payload):
            sent.set()

        output = await ReliableProcessOutput.open(
            port._host_state_dir,
            ident,
            outbound_action=ACTION,
            emit=capture_emit,
            max_unacked=4096,
        )
        # Override finish_capture timeout so monitor exits promptly before ACK arrives
        orig_finish = output.finish_capture
        async def quick_finish(*, incomplete=False, timeout_seconds=60):
            return await orig_finish(incomplete=incomplete, timeout_seconds=0.05)
        output.finish_capture = quick_finish  # type: ignore[assignment]
        port._reliable_outputs[(JOB, HANDLE)] = output

        process = await asyncio.create_subprocess_exec(
            sys.executable, "-u", "-c", "print('hello-tail', flush=True)",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        await asyncio.wait_for(
            port._monitor_process(
                workload_id=JOB,
                process=process,
                timeout_seconds=10,
                output_action=ACTION,
                state_action=f"plugin:{OWNER}:state_changed",
                event_context={"request_id": HANDLE, "job_id": JOB, "phase": "launch"},
                reliable=output,
            ),
            timeout=10,
        )
        await asyncio.wait_for(sent.wait(), timeout=2.0)

        # First probe before ACK arrives: logs_incomplete=True, output_ack_seq=-1
        before = await port.probe_process(JOB, process.pid)
        assert before["status"] == "completed"
        assert before["output_final_seq"] == 0
        assert before["output_ack_seq"] == -1
        assert before["logs_incomplete"] is True

        # Late ACK arrives and cleans up the journal into tombstone receipt
        await port.ack_reliable_output(JOB, HANDLE, 0)
        for _ in range(50):
            if (JOB, HANDLE) not in port._reliable_outputs:
                break
            await asyncio.sleep(0.02)

        # Subsequent probe dynamically reflects completed receipt (no stale cache!)
        after = await port.probe_process(JOB, process.pid)
        assert after["status"] == "completed"
        assert after["output_final_seq"] == 0
        assert after["output_ack_seq"] == 0
        assert after["logs_incomplete"] is False
    finally:
        await port.close()
        unregister_plugin_actions(OWNER)


def test_p0_2_docker_log_policy_marks_unreadable_vm_and_rotated_file_unproven(tmp_path):
    binding = DockerLogBinding(
        job_id=JOB,
        project_id=PROJECT,
        node_uuid=NODE,
        exec_handle_id=HANDLE,
        container_id=CID,
        started_at="2026-01-01T00:00:00Z",
    )
    # 1. VM / non-root inaccessible DockerRootDir is explicitly unproven
    vm_root = "/nonexistent-vm-docker-root"
    vm_attrs = {
        "HostConfig": {"LogConfig": {"Type": "json-file", "Config": {"max-size": "32m", "max-file": "2", "compress": "false"}}},
        "LogPath": f"{vm_root}/containers/{CID}/{CID}-json.log",
    }
    api_vm = MagicMock()
    api_vm.info.return_value = {"DockerRootDir": vm_root}
    assert verify_unrotated_metadata(api_vm, vm_attrs, binding) is False

    # 2. Existing .1 retained history cannot prove completeness
    local_root = tmp_path.resolve() / "docker"
    cdir = local_root / "containers" / CID
    cdir.mkdir(parents=True)
    for d in (local_root, local_root / "containers", cdir):
        os.chmod(d, 0o700)
    log_file = cdir / f"{CID}-json.log"
    log_file.write_text('{"log":"live\\n"}\n')
    os.chmod(log_file, 0o600)
    rotated = cdir / f"{CID}-json.log.1"
    rotated.write_text('{"log":"rotated\\n"}\n')
    os.chmod(rotated, 0o600)

    local_attrs = {
        "HostConfig": {"LogConfig": {"Type": "json-file", "Config": {"max-size": "32m", "max-file": "2", "compress": "false"}}},
        "LogPath": str(log_file),
    }
    api_local = MagicMock()
    api_local.info.return_value = {"DockerRootDir": str(local_root)}
    assert verify_unrotated_metadata(api_local, local_attrs, binding) is False
    rotated.unlink()
    assert verify_unrotated_metadata(api_local, local_attrs, binding) is True


@pytest.mark.asyncio
async def test_p0_2_live_follow_clean_eof_skips_redundant_replay_but_reconnect_mismatch_fails_closed():
    binding = DockerLogBinding(
        job_id=JOB,
        project_id=PROJECT,
        node_uuid=NODE,
        exec_handle_id=HANDLE,
        container_id=CID,
        started_at="2026-01-01T00:00:00Z",
    )

    def make_attrs(running: bool) -> dict:
        return {
            "Id": CID,
            "Config": {
                "Labels": {
                    "sm.training.job_id": JOB,
                    "sm.training.project_id": PROJECT,
                    "sm.training.plugin": "training-runner-docker",
                    "sm.training.exec_handle_id": HANDLE,
                },
                "Tty": False,
            },
            "HostConfig": {
                "AutoRemove": False,
                "RestartPolicy": {"Name": "no"},
                "LogConfig": {"Type": "json-file", "Config": {"max-size": "32m", "max-file": "2", "compress": "false"}},
            },
            "RestartCount": 0,
            "State": {"Running": running, "Status": "running" if running else "exited", "StartedAt": "2026-01-01T00:00:00Z", "Restarting": False},
        }

    class FakeSpool:
        def __init__(self):
            self.seq = 0
            self.out = 0
            self.err = 0
            self.chain = CHAIN_SEED

        def capture_checkpoint(self):
            return (self.seq, self.out, self.err, self.chain)

        async def append(self, stream: str, data: bytes) -> int:
            offset = self.out if stream == "stdout" else self.err
            self.chain = chain_step(self.chain, stream, offset, data)
            s = self.seq
            self.seq += 1
            if stream == "stdout":
                self.out += len(data)
            else:
                self.err += len(data)
            return s

    # Case A: clean live follow through rotation to container exit -> no follow=False replay needed
    states = iter([make_attrs(True), make_attrs(False)])
    api = MagicMock()
    api.inspect_container.side_effect = lambda _cid: next(states)
    opened_follows: list[bool] = []
    closed_called = False

    class CleanSource:
        def __init__(self, _api, _binding, follow):
            opened_follows.append(follow)
            self._frames = iter([("stdout", b"chunk-1\n"), ("stdout", b"chunk-2\n")])

        def next_frame(self):
            return next(self._frames, None)

        def close(self):
            pass

        def abort(self):
            pass

    async def on_closed():
        nonlocal closed_called
        closed_called = True

    spool = FakeSpool()
    await follow_training_logs(
        api, binding, spool, chain_seed=CHAIN_SEED, chain_step=chain_step,
        on_capture_closed=on_closed, source_factory=CleanSource, rotation_guard=lambda *_: True,
    )
    assert opened_follows == [True]
    assert closed_called is True
    assert spool.seq == 2

    # Case B: mid-stream disconnect + rotated history shorter than checkpoint -> still raises integrity error
    states_b = iter([make_attrs(True), make_attrs(True), make_attrs(True)])
    api_b = MagicMock()
    api_b.inspect_container.side_effect = lambda _cid: next(states_b)
    attempt = 0

    class BrokenRotatedSource:
        def __init__(self, _api, _binding, follow):
            nonlocal attempt
            attempt += 1
            # First stream emits 2 chunks then drops; reconnect only has rotated tail
            self._frames = iter([("stdout", b"early-1\n"), ("stdout", b"early-2\n")] if attempt == 1 else [("stdout", b"rotated-tail\n")])

        def next_frame(self):
            return next(self._frames, None)

        def close(self):
            pass

        def abort(self):
            pass

    spool_b = FakeSpool()
    with pytest.raises(DockerFollowIntegrityError):
        await follow_training_logs(
            api_b, binding, spool_b, chain_seed=CHAIN_SEED, chain_step=chain_step,
            on_capture_closed=on_closed, source_factory=BrokenRotatedSource, rotation_guard=lambda *_: True,
        )


@pytest.mark.asyncio
async def test_p1_4_installer_output_delivery_failure_does_not_kill_installer(monkeypatch):
    monkeypatch.setattr(installer_output, "_SEND_RETRY_DELAYS", (0.01, 0.01, 0.01, 0.01, 0.01))
    send_attempts = 0
    terminated = False

    async def failing_send(_message):
        nonlocal send_attempts
        send_attempts += 1
        raise ConnectionError("ws disconnected")

    async def terminate(process):
        nonlocal terminated
        terminated = True
        if process.returncode is None:
            process.terminate()
        await process.wait()

    child = await asyncio.create_subprocess_exec(
        sys.executable, "-u", "-c",
        "import sys; print('installing wheel 1', flush=True); "
        "sys.stderr.write('minor warning\\n'); sys.stderr.flush(); "
        "print('successfully installed', flush=True)",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    result = await installer_output.stream_installer(
        child,
        installer="pip",
        action="output",
        context={},
        send=failing_send,
        secret_values=(),
        wheel_names=(),
        timeout_seconds=5,
        terminate=terminate,
    )
    assert send_attempts == 6  # 1 initial + 5 retries
    assert terminated is False
    assert result["exit_code"] == 0
    assert result["timed_out"] is False
    assert result["output_truncated"] is True
    assert "minor warning" in result["stderr_tail"]

@pytest.mark.asyncio
async def test_actual_child_spool_backpressure_recovers_on_authenticated_ack(tmp_path):
    """A small delayed ACK frees capacity without truncating actual child pipes."""
    class SilentBridge:
        async def websocket_send_json(self, message):
            pass
    register_plugin_actions(OWNER, (
        {"name":"output_frame","direction":"node_to_panel","critical":True,"protocol_version":8,"channel":"command"},
        {"name":"state_changed","direction":"node_to_panel","critical":True,"protocol_version":9,"channel":"command"},
    ))
    port = NodePluginRuntimePort(plugin_id=OWNER, websocket=SilentBridge(),
        config_getter=lambda:{"server":{"node_uuid":NODE}},permissions=("runtime.process","runtime.workspace"),
        capabilities=("process.reliable_output","process.managed","workspace"), root=tmp_path/"runtime")
    first = asyncio.Event()
    release = asyncio.Event()
    frames = []
    output_ref = {}
    async def emit(action,payload):
        seq=payload["seq"]
        frames.append((seq,base64.b64decode(payload["bytes_b64"])))
        if seq==0:
            first.set()
            await release.wait()
        await output_ref["output"].acknowledge(seq)
    try:
        ident=Execution(OWNER,JOB,HANDLE)
        output=await ReliableProcessOutput.open(port._host_state_dir,ident,outbound_action=ACTION,
                                                emit=emit,max_unacked=16,overlap_bytes=8)
        output_ref["output"]=output
        port._reliable_outputs[(JOB,HANDLE)]=output
        marker=tmp_path/"complete.txt"
        process=await asyncio.create_subprocess_exec(sys.executable,"-u","-c",
            "import time,pathlib;print('abcdefghij',flush=True);time.sleep(0.1);"
            "print('klmnopqrst',flush=True);time.sleep(0.6);"
            f"pathlib.Path({str(marker)!r}).write_text('done')",
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,start_new_session=True)
        monitor=asyncio.create_task(port._monitor_process(workload_id=JOB,process=process,timeout_seconds=5,
             output_action=ACTION,state_action=f"plugin:{OWNER}:state_changed",
             event_context={"request_id":HANDLE,"job_id":JOB,"phase":"launch"},reliable=output))
        await asyncio.wait_for(first.wait(),2)
        await asyncio.sleep(0.22)
        assert process.returncode is None and not marker.exists()
        assert output.status()["ack_seq"] == -1
        release.set()
        await asyncio.wait_for(monitor,5)
        assert process.returncode==0 and marker.read_text()=="done"
        assert frames==[(0,b"abcdefghij\n"),(1,b"klmnopqrst\n")]
        probe=await port.probe_process(JOB,process.pid)
        assert probe["status"]=="completed" and probe["output_ack_seq"]==probe["output_final_seq"]==1
        assert probe["output_capture_incomplete"] is False and probe["logs_incomplete"] is False
    finally:
        release.set()
        await port.close()
        unregister_plugin_actions(OWNER)
