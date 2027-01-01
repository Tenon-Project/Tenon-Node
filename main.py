import sys

if __name__ == "__main__" and sys.argv[1:] == ["--native-workload"]:
    from node_agent.plugins.native_process import main as run_native_workload

    raise SystemExit(run_native_workload())

import asyncio

from node_agent.lifecycle import run_node_agent
from node_agent.storage import initialize_storage
from utils.logger import logger

async def main():
    await run_node_agent()



if __name__ == '__main__':
    logger.info("""
前端：https://github.com/Tenon-Project/Tenon-UI
后端：https://github.com/Tenon-Project/Tenon
节点：https://github.com/Tenon-Project/Tenon-Node
        """)
    initialize_storage()
    asyncio.run(main())
