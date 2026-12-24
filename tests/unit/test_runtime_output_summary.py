from __future__ import annotations
import asyncio
import sys
from types import SimpleNamespace

import pytest
from node_agent.plugins.runtime_port import NodePluginRuntimePort

PREFIXES = ["Processing ", "Installing collected packages:", "Successfully installed ",
            "ERROR:"]


class Sender:
    def __init__(self):
        self.events = []
    async def websocket_send_json(self, message):
        self.events.append(message)


def _projection(tmp_path):
    root = tmp_path / "wheelhouse"
    root.mkdir()
    (root / "torch-2.6.0+cu124-cp312-cp312-linux_x86_64.whl").touch()
    (root / "numpy-2.0.2-cp312-cp312-linux_x86_64.whl").touch()
    (root / "not-a-valid-version.whl").touch()
    fake = SimpleNamespace(_root=root.parent, _require=lambda *_: None, _require_capability=lambda *_: None,
                           _resolve_no_symlink=lambda *_: root)
    return NodePluginRuntimePort._build_output_projection(
        fake, "work", {"relative_path": "wheelhouse", "suffix": ".whl", "prefixes": PREFIXES, "min_components": 5, "allow_empty_prefixes": [3]})


def test_catalog_only_projects_verified_package_tokens(tmp_path):
    projection = _projection(tmp_path)
    parse = NodePluginRuntimePort._project_output_line
    assert parse(b"Processing /tmp/wheelhouse/torch-2.6.0+cu124-cp312-cp312-linux_x86_64.whl", projection) == {
        "kind": 0, "tokens": ["torch-2.6.0+cu124"]}
    assert parse(b"Successfully installed torch-2.6.0+cu124 numpy-2.0.2 UNVERIFIED_SECRET", projection) == {
        "kind": 2, "tokens": ["torch-2.6.0+cu124", "numpy-2.0.2"]}
    assert parse(b"Processing https://private/download?token=SECRET", projection) is None
    assert parse(b"ERROR: TOKEN=SECRET", projection) is None
    assert parse(b"Processing /tmp/SECRET", projection) is None


def test_live_output_projection_handles_split_lines_and_real_exit(tmp_path):
    projection = _projection(tmp_path)
    sender = Sender()
    fake = SimpleNamespace(_websocket=sender, _project_output_line=NodePluginRuntimePort._project_output_line)
    async def exercise():
        script = ("import os,time; os.write(1,b'Proce'); time.sleep(.05); "
                  "os.write(1,b'ssing /tmp/wheelhouse/numpy-2.0.2-cp312-cp312-linux_x86_64.whl\\n'); "
                  "os.write(2,b'ERROR: TOKEN=SECRET\\n'); os.write(1,b'X'*5000+b'\\n'); "
                  "os.write(1,b'Successfully installed numpy-2.0.2\\n');")
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-c", script, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, start_new_session=True)
        return await NodePluginRuntimePort._summarize_process_output(fake, process, "output", {}, 3, projection)
    result = asyncio.run(exercise())
    assert result["exit_code"] == 0 and result["stderr_tail"] == ""
    payload = sender.events[-1]["data"]
    assert payload["finished"] and payload["stdout_bytes"] > 5000
    assert payload["stderr_bytes"] > 0 and payload["skipped_lines"] >= 2
    assert payload["records"] == [
        {"kind": 0, "tokens": ["numpy-2.0.2"]}, {"kind": 2, "tokens": ["numpy-2.0.2"]}]
    assert "SECRET" not in str(sender.events) and "/tmp/" not in str(sender.events)


def test_timeout_reaps_foreground_process_and_reports_actual_status(tmp_path):
    sender = Sender()
    fake = SimpleNamespace(_websocket=sender, _project_output_line=NodePluginRuntimePort._project_output_line)
    async def exercise():
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-c", "import time; time.sleep(60)",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, start_new_session=True)
        result = await NodePluginRuntimePort._summarize_process_output(fake, process, "output", {}, 1)
        assert process.returncode != 0
        return result
    result = asyncio.run(exercise())
    assert result["timed_out"] is True and result["exit_code"] != 0
    assert sender.events[-1]["data"]["timed_out"] is True


def test_projected_activity_is_delivered_before_subprocess_exit(tmp_path):
    projection = _projection(tmp_path)
    async def exercise():
        seen = asyncio.Event()
        sender = Sender()
        original = sender.websocket_send_json
        async def capture(message):
            await original(message)
            if not message["data"]["finished"]:
                seen.set()
        sender.websocket_send_json = capture
        fake = SimpleNamespace(_websocket=sender, _project_output_line=NodePluginRuntimePort._project_output_line)
        command = ("import os,time; os.write(1,b'Processing /tmp/wheelhouse/"
                   "numpy-2.0.2-cp312-cp312-linux_x86_64.whl\\n'*16); time.sleep(1.5)")
        process = await asyncio.create_subprocess_exec(sys.executable, "-c", command,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, start_new_session=True)
        task = asyncio.create_task(NodePluginRuntimePort._summarize_process_output(
            fake, process, "output", {}, 5, projection))
        await asyncio.wait_for(seen.wait(), timeout=1.0)
        assert process.returncode is None
        result = await task
        assert result["exit_code"] == 0
        assert sender.events[0]["data"]["finished"] is False
        assert len(sender.events[0]["data"]["records"]) == 16
        assert sender.events[-1]["data"]["finished"] is True
    asyncio.run(exercise())

def test_projection_rejects_sibling_workload_symlink(tmp_path):
    from utils.security import SecurityError
    root = tmp_path / "owner"
    own = root / "workload" / "job"
    sibling = root / "workload" / "other"
    own.mkdir(parents=True)
    sibling.mkdir()
    (own / "wheelhouse").symlink_to(sibling, target_is_directory=True)
    fake = SimpleNamespace(
        _root=root, _require=lambda *_: None, _require_capability=lambda *_: None,
        _cache_policy=None,
        _validate_relative=NodePluginRuntimePort._validate_relative,
    )
    fake._resolve = lambda *args: NodePluginRuntimePort._resolve(fake, *args)
    fake._resolve_no_symlink = lambda *args: NodePluginRuntimePort._resolve_no_symlink(fake, *args)
    with pytest.raises(SecurityError):
        NodePluginRuntimePort._build_output_projection(
            fake, "job", {"relative_path": "wheelhouse", "suffix": ".whl", "prefixes": PREFIXES,
                          "min_components": 5, "allow_empty_prefixes": [3]})


def test_projection_walk_is_bounded_for_unmatched_files_and_ignores_symlinks(tmp_path):
    root = tmp_path / "wheelhouse"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secretpkg-1.0-cp312-cp312-linux_x86_64.whl").touch()
    (root / "external").symlink_to(outside, target_is_directory=True)
    (root / "linked-1.0-cp312-cp312-linux_x86_64.whl").symlink_to(
        outside / "secretpkg-1.0-cp312-cp312-linux_x86_64.whl")
    nested = root / "safe"
    nested.mkdir()
    (nested / "numpy-2.0.2-cp312-cp312-linux_x86_64.whl").touch()
    fake = SimpleNamespace(_root=root.parent, _require=lambda *_: None, _require_capability=lambda *_: None,
                           _resolve_no_symlink=lambda *_: root)
    spec = {"relative_path": "wheelhouse", "suffix": ".whl", "prefixes": PREFIXES,
            "min_components": 5, "allow_empty_prefixes": [3]}
    _, catalog, _ = NodePluginRuntimePort._build_output_projection(fake, "job", spec)
    assert "numpy" in catalog and "secretpkg" not in catalog and "linked" not in catalog
    for i in range(513):
        (nested / f"{i}.txt").touch()
    with pytest.raises(ValueError, match="traversal limit"):
        NodePluginRuntimePort._build_output_projection(fake, "job", spec)


def test_cancel_during_final_report_never_signals_reaped_process_group(monkeypatch):
    import os
    async def exercise():
        sender = Sender()
        started_final_report = asyncio.Event()
        async def block_final_report(message):
            assert message["data"]["finished"]
            started_final_report.set()
            await asyncio.Future()
        sender.websocket_send_json = block_final_report
        fake = SimpleNamespace(_websocket=sender, _project_output_line=NodePluginRuntimePort._project_output_line)
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-c", "pass", stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, start_new_session=True)
        signals = []
        monkeypatch.setattr(os, "killpg", lambda *args: signals.append(args))
        task = asyncio.create_task(NodePluginRuntimePort._summarize_process_output(
            fake, process, "output", {}, 3))
        await asyncio.wait_for(started_final_report.wait(), timeout=2)
        assert process.returncode == 0
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert signals == []
    asyncio.run(exercise())
