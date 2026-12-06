from __future__ import annotations

import aiohttp

from node_agent.transport import NodeWebSocketClient, NodeMultiChannelClient
from node_agent.security.tls import build_panel_ssl_context
from utils.config import config
from utils.logger import logger


async def run_node_agent() -> None:
    """启动节点 Agent。

    多通道模式：尝试先连接多通道路由（ws/node/control 等），
    如果 Panel 不支持多通道路由（连接被拒绝/404），自动回退到旧单连接模式。
    """
    runtime_config = config().get_config()
    ssl_context = build_panel_ssl_context(runtime_config)
    connector = aiohttp.TCPConnector(ssl=ssl_context) if ssl_context is not None else None
    async with aiohttp.ClientSession(
        cookie_jar=aiohttp.CookieJar(),
        connector=connector,
    ) as session:
        # 检查配置是否启用多通道模式（默认启用，可通过 config 禁用）
        use_multi_channel = bool((runtime_config.get("server") or {}).get("multi_channel", True))
        if use_multi_channel:
            client = NodeMultiChannelClient(session)
        else:
            client = NodeWebSocketClient(session)
        await client.run_forever()
