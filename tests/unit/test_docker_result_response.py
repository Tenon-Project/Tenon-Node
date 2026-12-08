"""Docker gRPC 结果投影测试。"""
from __future__ import annotations

from node_agent.rpc.handlers.docker import _docker_result_response


def test_docker_result_response_preserves_success_ok() -> None:
    """服务层成功回包自带 ok/data，不能被内层 data 再次解包丢失 ok。"""
    captured = {
        "request_id": "req-1",
        "resource": "container",
        "operation": "create",
        "ok": True,
        "data": {"id": "container-1", "status": "created"},
    }

    response = _docker_result_response("req-1", "container", "create", captured)

    assert response.ok is True
    assert response.request_id == "req-1"
    assert response.error == ""


def test_docker_result_response_preserves_error_message() -> None:
    """错误回包必须保留 error 文本，不能被空 data 覆盖。"""
    captured = {
        "request_id": "req-2",
        "resource": "container",
        "operation": "create",
        "ok": False,
        "error": "name already in use",
    }

    response = _docker_result_response("req-2", "container", "create", captured)

    assert response.ok is False
    assert response.error == "name already in use"
