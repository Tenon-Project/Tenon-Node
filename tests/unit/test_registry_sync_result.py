from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from node_agent.transport.action_dispatcher import NodeActionDispatcher


@pytest.mark.asyncio
async def test_registry_sync_returns_standard_docker_result_with_request_id():
    websocket_send_json = AsyncMock()
    client = SimpleNamespace(
        services=SimpleNamespace(
            docker_manager=SimpleNamespace(
                registry_sync=lambda payload: {"updated": len(payload["accounts"])},
            ),
        ),
        websocket_send_json=websocket_send_json,
    )

    await NodeActionDispatcher(client).docker_manager_action(
        "docker:registry:sync",
        {"accounts": [{"registry_url": "registry.example.com"}], "request_id": "sync-1"},
    )

    websocket_send_json.assert_awaited_once_with({
        "action": "docker:result",
        "data": {
            "request_id": "sync-1",
            "resource": "registry",
            "operation": "sync",
            "ok": True,
            "result": {"updated": 1},
        },
    })


@pytest.mark.asyncio
async def test_registry_sync_failure_returns_standard_docker_result():
    websocket_send_json = AsyncMock()

    def raise_sync_error(_payload):
        raise RuntimeError("registry sync failed")

    client = SimpleNamespace(
        services=SimpleNamespace(docker_manager=SimpleNamespace(registry_sync=raise_sync_error)),
        websocket_send_json=websocket_send_json,
    )
    dispatcher = NodeActionDispatcher(client)
    dispatcher.verify_if_required = AsyncMock(return_value=True)

    await dispatcher.dispatch_docker(
        "docker:registry:sync",
        {"accounts": [], "request_id": "sync-2"},
        {},
    )

    websocket_send_json.assert_awaited_once_with({
        "action": "docker:result",
        "data": {
            "request_id": "sync-2",
            "resource": "registry",
            "operation": "sync",
            "ok": False,
            "error": "registry sync failed",
        },
    })
