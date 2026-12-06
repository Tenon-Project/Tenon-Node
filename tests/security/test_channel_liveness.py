import asyncio
from types import SimpleNamespace

import aiohttp
from aiohttp import web

from node_agent.transport import multi_channel_client as transport


def test_unresponsive_telemetry_socket_reconnects_while_control_stays_ready(monkeypatch):
    async def scenario():
        attempts = []
        received_pings = []
        client = None

        async def endpoint(request):
            ws = web.WebSocketResponse(autoping=False)
            await ws.prepare(request)
            attempts.append(ws)
            if len(attempts) == 2:
                client._closing = True
                await ws.close()
                return ws
            async for message in ws:
                if message.type == aiohttp.WSMsgType.PING:
                    received_pings.append(message)
            return ws

        app = web.Application()
        app.router.add_get('/telemetry', endpoint)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, '127.0.0.1', 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        monkeypatch.setattr(transport, 'CHANNEL_HEARTBEAT_SECONDS', 0.05, raising=False)
        monkeypatch.setattr(transport, 'access_token_expires_soon', lambda _token: False)
        try:
            async with aiohttp.ClientSession() as session:
                client = transport.NodeMultiChannelClient.__new__(transport.NodeMultiChannelClient)
                client._session = session
                client._closing = False
                client._access_token = 'test-token'
                client._ws = {'telemetry': None}
                client._ws_ready = {'control': asyncio.Event(), 'telemetry': asyncio.Event()}
                client._ws_ready['control'].set()
                client._reauth_required = asyncio.Event()
                client._terminal_session_id = ''
                client._command_task_uuid = ''
                client._connection = SimpleNamespace(
                    ws_url_for_channel=lambda *args, **kwargs: f'http://127.0.0.1:{port}/telemetry',
                    ws_headers_for_channel=lambda *args: {},
                )
                reconnect_calls = 0

                async def bounded_sleep(_channel):
                    nonlocal reconnect_calls
                    reconnect_calls += 1
                    await asyncio.sleep(0.01)
                    if reconnect_calls >= 3:
                        client._closing = True

                client._reset_reconnect_backoff = lambda _channel: None
                client._sleep_before_reconnect = bounded_sleep
                await asyncio.wait_for(client._run_channel('telemetry'), timeout=2)
                assert len(attempts) == 2
                assert received_pings
                assert client._ws_ready['control'].is_set()
                assert not client._ws_ready['telemetry'].is_set()
                assert client._ws['telemetry'] is None
                assert not client._reauth_required.is_set()
        finally:
            if client is not None:
                client._closing = True
            await runner.cleanup()

    asyncio.run(scenario())
