from __future__ import annotations

import asyncio
import json
import os
import uuid
from dataclasses import dataclass

from node_agent.gen.tenon_proto.tenon.node.v1 import stdio_pb2

_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
_MAX_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class Session:
    command: tuple[str, ...]
    timeout: int
    method: str
    params: dict


def parse_session(request: stdio_pb2.McpSessionRequest) -> Session:
    if str(uuid.UUID(request.request_id)) != request.request_id or not 1 <= request.timeout_seconds <= 120:
        raise ValueError
    command = tuple(request.command)
    if not 1 <= len(command) <= 32 or any(not part.strip() or len(part) > 4096 or "\x00" in part for part in command):
        raise ValueError
    operation = request.WhichOneof("operation")
    if operation == "list_tools" and request.list_tools:
        return Session(command, request.timeout_seconds, "tools/list", {})
    if operation != "call" or not request.call.name.strip() or len(request.call.name) > 200:
        raise ValueError
    if len(request.call.arguments_json) > 65536:
        raise ValueError
    arguments = json.loads(request.call.arguments_json)
    if not isinstance(arguments, dict):
        raise ValueError
    json.dumps(arguments, allow_nan=False)
    return Session(command, request.timeout_seconds, "tools/call", {"name": request.call.name, "arguments": arguments})


async def exchange(process, session: Session) -> bytes:
    remaining = _MAX_BYTES
    output = bytearray()
    cursors = set()

    async def send(**message):
        process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}, allow_nan=False).encode() + b"\n")
        await process.stdin.drain()

    async def receive(identifier):
        nonlocal remaining
        while True:
            line = await process.stdout.readline()
            remaining -= len(line)
            if not line or remaining < 0:
                raise ValueError
            if not line.strip():
                continue
            message = json.loads(line)
            if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                raise ValueError
            if "method" in message:
                if "id" in message:
                    if message["method"] == "ping":
                        await send(id=message["id"], result={})
                    else:
                        await send(id=message["id"], error={"code": -32601, "message": "Method not found"})
                continue
            if type(message.get("id")) is not int or message["id"] != identifier:
                raise ValueError
            if ("result" in message) == ("error" in message):
                raise ValueError
            if identifier:
                output.extend(line)
            return message

    await send(id=0, method="initialize", params={
        "protocolVersion": _VERSIONS[0], "capabilities": {}, "clientInfo": {"name": "Tenon", "version": "1.0"},
    })
    hello = (await receive(0)).get("result")
    if (not isinstance(hello, dict) or hello.get("protocolVersion") not in _VERSIONS
            or not isinstance(hello.get("capabilities"), dict) or "tools" not in hello["capabilities"]):
        raise ValueError
    await send(method="notifications/initialized")
    params = session.params
    identifier = 1
    while True:
        await send(id=identifier, method=session.method, params=params)
        response = await receive(identifier)
        if session.method == "tools/call" or "error" in response:
            return bytes(output)
        result = response["result"]
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            raise ValueError
        cursor = result.get("nextCursor")
        if cursor is None:
            return bytes(output)
        if not isinstance(cursor, str) or not cursor or cursor in cursors:
            raise ValueError
        cursors.add(cursor)
        params = {"cursor": cursor}
        identifier += 1


async def _remove(name, process):
    if process.stdin:
        process.stdin.close()
    if process.returncode is None:
        try:
            await asyncio.wait_for(process.wait(), 1)
        except asyncio.TimeoutError:
            pass
    if process.returncode is None:
        try:
            process.kill()
        except ProcessLookupError:
            pass
    try:
        while await asyncio.wait_for(process.stdout.read(65536), 3):
            continue
        await asyncio.wait_for(process.wait(), 3)
    except asyncio.TimeoutError:
        pass
    cleanup = await asyncio.create_subprocess_exec(
        "docker", "rm", "-f", name, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        await asyncio.wait_for(cleanup.wait(), 8)
    except asyncio.TimeoutError:
        cleanup.kill()
        await cleanup.wait()
        raise


async def run_session(request: stdio_pb2.McpSessionRequest) -> stdio_pb2.McpSessionResponse:
    response = stdio_pb2.McpSessionResponse(request_id=request.request_id)
    try:
        session = parse_session(request)
    except (ValueError, RecursionError):
        response.error_code = "invalid_request"
        return response
    image = os.environ.get("TENON_MCP_SANDBOX_IMAGE", "").strip()
    if not image or image.startswith("-") or any(ch.isspace() for ch in image):
        response.error_code = "sandbox_unavailable"
        return response
    name = "sm-mcp-" + uuid.uuid4().hex
    try:
        process = await asyncio.create_subprocess_exec(
            "docker", "run", "--name", name, "--rm", "--pull=never", "--network=none", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--user", "65534:65534", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=512m", "--cpus=1",
            "--log-driver=none", "-i", image, *session.command,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            limit=_MAX_BYTES,
        )
        try:
            response.stdout = await asyncio.wait_for(exchange(process, session), timeout=session.timeout)
        finally:
            await asyncio.shield(_remove(name, process))
    except asyncio.TimeoutError:
        response.error_code = "timeout"
    except (ValueError, RecursionError):
        response.error_code = "mcp_protocol_error"
    except OSError:
        response.error_code = "sandbox_unavailable"
    return response
