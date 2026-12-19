"""背压控制"""
from __future__ import annotations
import asyncio
from utils.logger import logger


class BackpressureController:
    def __init__(self, max_concurrent: int = 200):
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._dropped = 0

    async def acquire(self):
        if self._semaphore.locked():
            self._dropped += 1
            if self._dropped % 100 == 0:
                logger.warning(f"Backpressure: {self._dropped} requests dropped")
        await self._semaphore.acquire()

    def release(self):
        self._semaphore.release()

    @property
    def dropped(self) -> int:
        return self._dropped
