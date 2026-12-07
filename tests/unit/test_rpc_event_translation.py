"""旧服务层 JSON 事件到 AsyncNodeEvent 的映射测试。"""
from __future__ import annotations

from node_agent.rpc.context import GrpcOutboundBridge


def _bridge() -> GrpcOutboundBridge:
    return GrpcOutboundBridge(lambda: "node-unit-1")


def _translate(action: str, data: dict | None = None):
    payload: dict = {"action": action}
    if data is not None:
        payload["data"] = data
    return _bridge()._translate_legacy_payload(payload)


def test_task_process_actions_map_to_task_process_event() -> None:
    expected = {
        "task:process_start": "start",
        "task:process_output": "output",
        "task:process_stop": "stop",
    }
    for action, event_kind in expected.items():
        event = _translate(action, {"uuid": "task-1", "line": "hello", "timestamp": 12.5})
        assert event is not None
        assert event.WhichOneof("event") == "task_process"
        assert event.task_process.event_kind == event_kind
        assert event.task_process.uuid == "task-1"
        assert event.task_process.line == "hello"
        assert event.task_process.timestamp == 12.5


def test_file_bundle_actions_map_to_bundle_events() -> None:
    progress = _translate(
        "file:deploy_bundle_progress",
        {"task_uuid": "task-1", "file": "a.tar", "downloaded": 3, "timestamp": 1.0},
    )
    assert progress is not None
    assert progress.WhichOneof("event") == "deploy_bundle_progress"
    assert progress.deploy_bundle_progress.file == "a.tar"
    assert progress.deploy_bundle_progress.downloaded == 3

    complete = _translate(
        "file:deploy_bundle_complete",
        {"task_uuid": "task-1", "status": "success", "downloaded": 3, "skipped": 1},
    )
    assert complete is not None
    assert complete.WhichOneof("event") == "deploy_bundle_complete"
    assert complete.deploy_bundle_complete.status == "success"
    assert complete.deploy_bundle_complete.skipped == 1


def test_file_download_actions_map_success_flag_and_error() -> None:
    success = _translate(
        "file_download:success",
        {"task_uuid": "task-1", "file_hash": "abc", "save_path": "/tmp/a", "size_bytes": 9},
    )
    assert success is not None
    assert success.WhichOneof("event") == "file_download_result"
    assert success.file_download_result.success is True
    assert success.file_download_result.task == "task-1"
    assert success.file_download_result.file == "abc"

    failure = _translate(
        "file_download:failure",
        {"task_uuid": "task-1", "file_hash": "abc", "error": "disk full"},
    )
    assert failure is not None
    assert failure.WhichOneof("event") == "file_download_result"
    assert failure.file_download_result.success is False
    assert failure.file_download_result.error_content == "disk full"


def test_remote_desktop_actions_map_ready_flag() -> None:
    ready = _translate(
        "remote_desktop:ready",
        {"session_id": "s-1", "protocol": "rdp", "target_host": "10.0.0.1", "target_port": 3389},
    )
    assert ready is not None
    assert ready.WhichOneof("event") == "remote_desktop_status"
    assert ready.remote_desktop_status.ready is True
    assert ready.remote_desktop_status.target_port == 3389

    error = _translate("remote_desktop:error", {"session_id": "s-1", "error": "refused"})
    assert error is not None
    assert error.WhichOneof("event") == "remote_desktop_status"
    assert error.remote_desktop_status.ready is False
    assert error.remote_desktop_status.msg == "refused"


def test_legacy_per_proc_gpu_batch_is_dropped() -> None:
    assert _translate("panel:per_proc_gpu_batch", {"samples": [{"pid": 1}]}) is None


def test_unknown_action_is_dropped_instead_of_node_message_fallback() -> None:
    assert _translate("panel:unknown_action", {"desc": "x"}) is None


def test_explicit_node_message_still_maps() -> None:
    event = _translate("node_message", {"desc": "维护提醒", "level": "warn"})
    assert event is not None
    assert event.WhichOneof("event") == "node_message"
    assert event.node_message.type == "node_message"
    assert event.node_message.desc == "维护提醒"
    assert event.node_message.level == "warn"
