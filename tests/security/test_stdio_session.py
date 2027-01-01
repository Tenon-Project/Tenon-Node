import asyncio
import json
import subprocess
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from node_agent.gen.tenon_proto.tenon.node.v1 import stdio_pb2
from node_agent.rpc.handlers.stdio import REGISTRY, run_mcp_session
from node_agent.services.stdio_session import parse_session, run_session


def request(program, timeout=12):
    return stdio_pb2.McpSessionRequest(request_id=str(uuid.uuid4()), timeout_seconds=timeout,
                                        command=["python", "-u", "-c", program], list_tools=True)


def test_signed_docker_policy_and_input_validation():
    endpoint = REGISTRY.export()["/tenon.node.v1.StdioService/RunMcpSession"]
    assert endpoint.critical and endpoint.safe_flag == "docker_manager"
    req = request("pass")
    req.list_tools = False
    with pytest.raises(ValueError):
        parse_session(req)
    req.call.name = "run"
    for data in (b"[]", b"null", b'{"x":NaN}', b"invalid"):
        req.call.arguments_json = data
        with pytest.raises(ValueError):
            parse_session(req)


def test_no_fallback_when_unconfigured(monkeypatch):
    monkeypatch.delenv("TENON_MCP_SANDBOX_IMAGE", raising=False)
    assert asyncio.run(run_session(request("pass"))).error_code == "sandbox_unavailable"


HELLO = """
import json, os
assert os.getuid() == 65534
import socket, errno
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    assert sock.connect_ex(('192.0.2.1', 80)) == errno.ENETUNREACH
hello = json.loads(input())
assert hello['method'] == 'initialize'
print(json.dumps({'jsonrpc':'2.0','id':0,'result':{
    'protocolVersion':hello['params']['protocolVersion'],'capabilities':{'tools':{}}}}))
assert json.loads(input())['method'] == 'notifications/initialized'
"""


@pytest.mark.parametrize("scenario", ["discovery", "call", "timeout", "malformed", "cancel"])
def test_isolated_stdio(monkeypatch, scenario):
    if subprocess.run(["docker", "image", "inspect", "python:3.11-slim"], capture_output=True).returncode:
        pytest.skip("python:3.11-slim required")
    monkeypatch.setenv("TENON_MCP_SANDBOX_IMAGE", "python:3.11-slim")
    programs = {
        "discovery": """
for i in (1,2):
    frame = json.loads(input())
    assert frame['method'] == 'tools/list'
    if i == 2: assert frame['params']['cursor'] == 'more'
    result = {'tools':[{'name':'tool'+str(i),'inputSchema':{'type':'object'}}]}
    if i == 1: result['nextCursor'] = 'more'
    print(json.dumps({'jsonrpc':'2.0','id':i,'result':result}))
""",
        "call": """
frame = json.loads(input())
assert frame['method']=='tools/call'
print(json.dumps({'jsonrpc':'2.0','id':1,'result':{'structuredContent':frame['params']['arguments']}}))
""",
        "timeout": "import time; time.sleep(30)",
        "cancel": "import time; time.sleep(30)",
        "malformed": "input(); print('garbage')",
    }
    req = request(HELLO + programs[scenario], 2 if scenario == "timeout" else 12)
    if scenario == "call":
        req.call.name = "echo"
        req.call.arguments_json = b'{"text":"a & b"}'
    stream = SimpleNamespace(recv_message=AsyncMock(return_value=req), send_message=AsyncMock())
    prefix = uuid.uuid4()
    monkeypatch.setattr(uuid, "uuid4", lambda: prefix)

    async def drive():
        task = asyncio.create_task(run_mcp_session(stream))
        if scenario == "cancel":
            await asyncio.sleep(1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            return
        await task
        result = stream.send_message.await_args.args[0]
        assert result.request_id == req.request_id
        if scenario == "timeout":
            assert result.error_code == "timeout"
        elif scenario == "malformed":
            assert result.error_code == "mcp_protocol_error"
        elif scenario == "call":
            assert json.loads(result.stdout)["result"]["structuredContent"] == {"text": "a & b"}
        else:
            assert [json.loads(line)["id"] for line in result.stdout.splitlines()] == [1, 2]

    asyncio.run(drive())
    left = subprocess.check_output(["docker", "ps", "-aq", "--filter", "name=sm-mcp-" + prefix.hex])
    assert not left.strip()
