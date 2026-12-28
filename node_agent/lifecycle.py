from __future__ import annotations

import aiohttp

from node_agent.rpc.client_tunnel import NodeGrpcTunnelClient
from node_agent.security.tls import build_artifact_ssl_context
from utils.config import config


async def run_node_agent() -> None:
    """运行基于 grpclib 反向 mTLS HTTP/2 隧道的节点客户端。"""
    runtime_config = config().get_config()
    from node_agent.plugins.identity_policy import initialize_from_host_config
    initialize_from_host_config(runtime_config, config_path="config.toml")
    artifact_ssl = build_artifact_ssl_context(runtime_config)
    connector = aiohttp.TCPConnector(ssl=artifact_ssl) if artifact_ssl is not None else None
    async with aiohttp.ClientSession(
        cookie_jar=aiohttp.CookieJar(),
        connector=connector,
    ) as session:
        client = NodeGrpcTunnelClient(session)
        await client.run_forever()
