from __future__ import annotations

from typing import Any

from node_agent.gen.tenon_proto.tenon.node.v1.stdio_grpc import StdioServiceStub
from node_agent.rpc.registry import RpcModuleRegistry
from node_agent.services.stdio_session import run_session

REGISTRY = RpcModuleRegistry("stdio")


@REGISTRY.rpc_method(
    StdioServiceStub, "RunMcpSession", critical=True, safe_flag="docker_manager", timeout_seconds=135.0,
)
async def run_mcp_session(stream: Any) -> None:
    request = await stream.recv_message()
    await stream.send_message(await run_session(request))
