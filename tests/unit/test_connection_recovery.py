import ast
import asyncio
import base64
import json
from pathlib import Path
import sys
import time
from unittest.mock import AsyncMock, Mock, patch

import aiohttp


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from node_agent.transport.multi_channel_client import NodeMultiChannelClient
from node_agent.transport.websocket_client import NodeWebSocketClient
from utils import auth


def _unsigned_access_token(exp: float) -> str:
    def encode(value: dict) -> str:
        raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return f"{encode({'alg': 'none'})}.{encode({'exp': exp})}.signature"


def _new_multi_client() -> NodeMultiChannelClient:
    client = NodeMultiChannelClient.__new__(NodeMultiChannelClient)
    client._config_getter = lambda: {
        "server": {"reconnect_delay": 8, "max_reconnect_delay": 60}
    }
    client._reconnect_delay = {"control": None}
    client._reauth_required = asyncio.Event()
    return client


def test_access_token_expiry_hint_uses_refresh_window() -> None:
    now = time.time()

    assert hasattr(auth, "access_token_expires_soon")
    assert auth.access_token_expires_soon(_unsigned_access_token(now + 299), now=now)
    assert not auth.access_token_expires_soon(_unsigned_access_token(now + 301), now=now)


def test_malformed_access_token_requests_fresh_authentication() -> None:
    assert auth.access_token_expires_soon("not-a-jwt", now=time.time())
    assert auth.access_token_expires_soon("e30._w.signature", now=time.time())


def test_multi_channel_reauthenticates_before_reconnecting_with_expiring_token() -> None:
    client = _new_multi_client()
    client._closing = False
    client._access_token = _unsigned_access_token(time.time() + 60)
    client._terminal_session_id = ""
    client._command_task_uuid = ""
    client._ws = {"control": None}
    client._ws_ready = {"control": asyncio.Event()}
    client._heartbeat_task = None

    class Connection:
        @staticmethod
        def ws_url_for_channel(channel, *, session_id="", task_uuid=""):
            return "ws://example.invalid/ws/node/control"

        @staticmethod
        def ws_headers_for_channel(token, channel):
            return {"Authorization": f"Bearer {token}"}

    class Session:
        calls = 0

        def ws_connect(self, *args, **kwargs):
            self.calls += 1
            raise RuntimeError("stale token reached ws_connect")

    session = Session()
    client._connection = Connection()
    client._session = session

    async def stop_after_failed_attempt(channel):
        client._closing = True

    client._sleep_before_reconnect = stop_after_failed_attempt

    asyncio.run(client._run_channel("control"))

    assert client._reauth_required.is_set()
    assert session.calls == 0


def test_outer_reconnect_backs_off_when_authentication_is_required() -> None:
    client = _new_multi_client()
    client._reauth_required.set()
    calls = []

    async def sleep(channel):
        calls.append(channel)

    client._sleep_before_reconnect = sleep
    asyncio.run(client._sleep_before_outer_reconnect())

    assert calls == ["auth"]


def test_multi_channel_reconnect_delay_has_jitter() -> None:
    client = _new_multi_client()

    with patch("random.uniform", return_value=1.25):
        delay = client._consume_reconnect_delay("control")

    assert delay == 10
    assert client._reconnect_delay["control"] == 16


def test_legacy_reconnect_delay_has_jitter() -> None:
    client = NodeWebSocketClient.__new__(NodeWebSocketClient)
    client._config_getter = lambda: {
        "server": {"reconnect_delay": 8, "max_reconnect_delay": 60}
    }
    client._current_reconnect_delay = None

    with patch("random.uniform", return_value=0.75):
        delay = client._consume_reconnect_delay()

    assert delay == 6
    assert client._current_reconnect_delay == 16


def test_multi_channel_reconnect_sleep_is_defined_once() -> None:
    source = (ROOT / "node_agent" / "transport" / "multi_channel_client.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(source)
    client_class = next(
        node for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "NodeMultiChannelClient"
    )

    definitions = [
        node for node in client_class.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == "_sleep_before_reconnect"
    ]
    assert len(definitions) == 1


def test_proxy_unavailable_resets_channel_to_fast_retry_delay() -> None:
    client = _new_multi_client()
    client._closing = False
    client._access_token = _unsigned_access_token(time.time() + 3600)
    client._terminal_session_id = ""
    client._command_task_uuid = ""
    client._ws = {"control": None}
    client._ws_ready = {"control": asyncio.Event()}
    client._heartbeat_task = None
    client._reconnect_delay["control"] = 40

    class Connection:
        @staticmethod
        def ws_url_for_channel(channel, *, session_id="", task_uuid=""):
            return "ws://panel/ws/node/control"

        @staticmethod
        def ws_headers_for_channel(token, channel):
            return {"Authorization": f"Bearer {token}"}

    class RejectingContext:
        async def __aenter__(self):
            from multidict import CIMultiDict, CIMultiDictProxy
            from yarl import URL

            url = URL("ws://panel/ws/node/control")
            raise aiohttp.WSServerHandshakeError(
                aiohttp.RequestInfo(url, "GET", CIMultiDictProxy(CIMultiDict()), url),
                (),
                status=502,
                message="Bad Gateway",
            )

        async def __aexit__(self, exc_type, exc, traceback):
            return False

    class Session:
        def ws_connect(self, *_args, **_kwargs):
            return RejectingContext()

    observed_delays = []

    async def stop_after_failure(channel):
        observed_delays.append(client._reconnect_delay[channel])
        client._closing = True

    client._connection = Connection()
    client._session = Session()
    client._sleep_before_reconnect = stop_after_failure

    asyncio.run(client._run_channel("control"))

    assert observed_delays == [client._initial_reconnect_delay()]


def test_telemetry_waits_until_control_channel_is_ready() -> None:
    client = _new_multi_client()
    client._closing = False
    client._access_token = _unsigned_access_token(time.time() + 3600)
    client._terminal_session_id = ""
    client._command_task_uuid = ""
    client._ws = {"control": None, "telemetry": None}
    client._ws_ready = {"control": asyncio.Event(), "telemetry": asyncio.Event()}
    client._heartbeat_task = None

    class Connection:
        @staticmethod
        def ws_url_for_channel(channel, *, session_id="", task_uuid=""):
            return "ws://panel/ws/node/telemetry"

        @staticmethod
        def ws_headers_for_channel(token, channel):
            return {"Authorization": f"Bearer {token}"}

    class Session:
        calls = 0

        def ws_connect(self, *_args, **_kwargs):
            self.calls += 1
            raise RuntimeError("stop after control became ready")

    session = Session()
    client._connection = Connection()
    client._session = session

    async def stop_after_attempt(channel):
        client._closing = True

    client._sleep_before_reconnect = stop_after_attempt

    async def exercise():
        task = asyncio.create_task(client._run_channel("telemetry"))
        await asyncio.sleep(0)
        assert session.calls == 0
        client._ws_ready["control"].set()
        await task

    asyncio.run(exercise())

    assert session.calls == 1


def test_pong_acknowledges_control_heartbeat() -> None:
    client = NodeMultiChannelClient.__new__(NodeMultiChannelClient)
    client._heartbeat_ack = asyncio.Event()

    client.acknowledge_heartbeat()

    assert client._heartbeat_ack.is_set()


def test_heartbeat_timeout_closes_control_channel() -> None:
    client = NodeMultiChannelClient.__new__(NodeMultiChannelClient)
    client._closing = False
    client._heartbeat_ack = asyncio.Event()
    client._send_control_heartbeat = AsyncMock()
    client._heartbeat_interval_seconds = lambda: 0.01
    websocket = Mock(closed=False)
    websocket.close = AsyncMock()
    client._ws = {"control": websocket}

    async def heartbeat_timeout(awaitable, timeout):
        awaitable.close()
        raise asyncio.TimeoutError

    with patch("node_agent.transport.multi_channel_client.asyncio.wait_for", side_effect=heartbeat_timeout):
        asyncio.run(client._heartbeat_loop())

    websocket.close.assert_awaited_once_with(code=3501, message=b"heartbeat timeout")


def test_pong_action_acknowledges_heartbeat() -> None:
    from node_agent.transport.action_dispatcher import NodeActionDispatcher

    client = Mock()
    dispatcher = NodeActionDispatcher(client)

    asyncio.run(dispatcher.actions["pong"]({}))

    client.acknowledge_heartbeat.assert_called_once_with()
