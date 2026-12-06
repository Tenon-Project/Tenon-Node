"""Worker 线程池/进程池管理"""
from __future__ import annotations
import asyncio
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor
from util.logger import Log

_io_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="node-io")
_cpu_pool = ProcessPoolExecutor(max_workers=2)


async def run_blocking_io(func, *args):
    """在线程池中执行阻塞 IO"""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_io_pool, func, *args)


async def run_cpu_bound(func, *args):
    """在进程池中执行 CPU 密集任务"""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_cpu_pool, func, *args)
