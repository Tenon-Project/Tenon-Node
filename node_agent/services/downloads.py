"""DownloadService — self-contained file download with SHA-256 verification.

Downloads files from Panel/MinIO using presigned URLs. Supports concurrent
downloads with thread-based queue processing and WebSocket progress reporting.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import time
from pathlib import Path
from queue import Full, Queue
from threading import Lock, Thread
from typing import Any

import aiohttp

from utils.logger import logger
from utils.security import (
    SecurityError,
    ensure_dir,
    safe_join,
    sanitize_filename,
    validate_http_url,
    validate_sha256,
    validate_uuid,
)


MAX_DOWNLOAD_QUEUE_SIZE = 1024
MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024 * 1024


class _DownloadTaskConfig:
    __slots__ = ("task_id", "file_id", "file_name", "save_path", "check_hash", "file_hash")

    def __init__(self, task_id: str, file_id: str, file_name: str | None, save_path: str, check_hash: bool, file_hash: str):
        self.task_id = validate_uuid(task_id, "task_id")
        self.file_id = validate_sha256(file_id, "file_id")
        self.file_name = file_name
        self.save_path = save_path
        self.check_hash = check_hash
        self.file_hash = validate_sha256(file_hash or file_id, "file_hash")


class DownloadService:
    def __init__(
        self,
        ws,
        session: aiohttp.ClientSession,
        download_url: str,
        access_token: str,
        max_concurrent: int = 4,
    ):
        self._ws = ws
        self._closed = False
        self._session = session
        self._url = download_url
        self._access_token = access_token
        self._ws_queue: Queue = Queue()
        self._download_queue: Queue = Queue(maxsize=MAX_DOWNLOAD_QUEUE_SIZE)
        self._max_threads = max_concurrent
        self._active_threads = 0
        self._thread_lock = Lock()
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            try:
                self._loop = asyncio.get_event_loop()
            except RuntimeError:
                self._loop = None
        self._download_thread: Thread | None = None
        self._ws_thread: Thread | None = None

    async def download_file(
        self,
        task_id: str,
        file_id: str,
        save_path: str,
        check_hash: bool = False,
        file_hash: str | None = None,
        file_name: str | None = None,
    ) -> None:
        if self._closed:
            return
        try:
            self._download_queue.put_nowait(
                _DownloadTaskConfig(task_id, file_id, file_name, save_path, check_hash, file_hash)
            )
        except SecurityError as e:
            logger.warning(f"下载任务参数非法: {e}")
            self._enqueue_ws("file_download:failure", {
                "task": str(task_id),
                "file": str(file_id),
                "error_type": "参数错误",
                "error_content": str(e),
            })
            return
        except Full:
            logger.warning("下载队列已满，拒绝新任务")
            self._enqueue_ws("file_download:failure", {
                "task": str(task_id),
                "file": str(file_id),
                "error_type": "队列已满",
                "error_content": "too many queued downloads",
            })
            return
        if self._download_thread is None:
            logger.debug("创建处理任务进程")
            self._download_thread = Thread(target=self._drain_download_queue, daemon=True)
            self._download_thread.start()

    async def add_task(
        self,
        task_id: str,
        file_id: str,
        save_path: str,
        check_hash: bool = False,
        file_hash: str | None = None,
        file_name: str | None = None,
    ) -> None:
        await self.download_file(task_id, file_id, save_path, check_hash, file_hash, file_name)

    def cancel_task(self, task_id: str) -> bool:
        cancelled = False
        with self._download_queue.mutex:
            remaining = []
            while not self._download_queue.empty():
                item = self._download_queue.get_nowait()
                if item and item.task_id != task_id:
                    remaining.append(item)
                else:
                    cancelled = True
            for item in remaining:
                self._download_queue.put_nowait(item)
        return cancelled

    def get_status(self) -> dict[str, Any]:
        return {
            "closed": self._closed,
            "active_downloads": self._active_threads,
            "max_concurrent": self._max_threads,
            "queued": self._download_queue.qsize(),
        }

    async def _get_download_url(self, task: _DownloadTaskConfig) -> tuple[str | None, str | None]:
        headers = {"Authorization": f"Bearer {self._access_token}"}
        params = {"task": task.task_id, "file": task.file_id}
        async with self._session.get(
            self._url,
            params=params,
            headers=headers,
            timeout=aiohttp.ClientTimeout(total=15),
        ) as response:
            try:
                data = await response.json()
            except Exception:
                data = {"status": 0, "msg": await response.text()}
            if response.status != 200 or data.get("status") != 1:
                raise RuntimeError(f"下载授权失败({response.status}): {data.get('msg') or data}")
            payload = data.get("data") or {}
            return payload.get("url") or data.get("url"), payload.get("file_name")

    async def _execute_download(self, task: _DownloadTaskConfig):
        save_dir = ensure_dir(Path(task.save_path).resolve())
        tmp_path: Path | None = None
        try:
            download_url, authorized_file_name = await self._get_download_url(task)
            if not download_url:
                raise RuntimeError("下载授权未返回MinIO URL")
            download_url = validate_http_url(download_url, "download_url", allow_private_network=True)
            async with self._session.get(download_url, timeout=aiohttp.ClientTimeout(total=300)) as response:
                if response.status != 200:
                    self._decrement_threads()
                    return self._enqueue_ws("file_download:failure", {
                        "task": task.task_id,
                        "file": task.file_id,
                        "error_type": "HTTP Status Code不正确",
                        "error_content": f"Status Code: {response.status}",
                    })
                content_length = response.headers.get("Content-Length")
                if content_length:
                    try:
                        declared_size = int(content_length)
                    except ValueError:
                        self._decrement_threads()
                        return self._enqueue_ws("file_download:failure", {
                            "task": task.task_id,
                            "file": task.file_id,
                            "error_type": "响应头非法",
                            "error_content": "invalid Content-Length",
                        })
                    if declared_size > MAX_DOWNLOAD_BYTES:
                        self._decrement_threads()
                        return self._enqueue_ws("file_download:failure", {
                            "task": task.task_id,
                            "file": task.file_id,
                            "error_type": "文件过大",
                            "error_content": f"Content-Length exceeds {MAX_DOWNLOAD_BYTES}",
                        })
                filename = sanitize_filename(task.file_name or authorized_file_name, task.file_id)
                target_path = safe_join(save_dir, filename)
                tmp_path = target_path.with_name(f".{target_path.name}.{task.task_id}.tmp")
                with contextlib.suppress(OSError):
                    tmp_path.unlink()
                sha256 = hashlib.sha256()
                total_bytes = 0
                logger.debug("下载开始")
                with open(tmp_path, "wb") as f:
                    while True:
                        chunk = await response.content.read(8192)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > MAX_DOWNLOAD_BYTES:
                            self._decrement_threads()
                            try:
                                os.remove(tmp_path)
                            except OSError:
                                pass
                            return self._enqueue_ws("file_download:failure", {
                                "task": task.task_id,
                                "file": task.file_id,
                                "error_type": "文件过大",
                                "error_content": f"download exceeds {MAX_DOWNLOAD_BYTES}",
                            })
                        sha256.update(chunk)
                        f.write(chunk)
                sha256_hex = sha256.hexdigest()
                if task.check_hash and str(task.file_hash) != str(sha256_hex):
                    self._decrement_threads()
                    with contextlib.suppress(OSError):
                        tmp_path.unlink()
                    return self._enqueue_ws("file_download:failure", {
                        "task": task.task_id,
                        "file": task.file_id,
                        "error_type": "文件哈希校验失败",
                        "error_content": f"{task.file_hash} != {sha256_hex}",
                    })
                os.replace(tmp_path, target_path)
                tmp_path = None
        except Exception as e:
            logger.error(e)
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    tmp_path.unlink()
            self._decrement_threads()
            return self._enqueue_ws("file_download:failure", {
                "task": task.task_id,
                "file": task.file_id,
                "error_type": "请求错误/未知错误",
                "error_content": str(e),
            })
        self._decrement_threads()
        logger.success(f"文件 {filename} 下载成功")
        self._enqueue_ws("file_download:success", {
            "task": task.task_id,
            "file": task.file_id,
        })

    def _enqueue_ws(self, action: str, payload: dict | None = None):
        if self._closed:
            return
        if payload is None:
            payload = {}
        self._ws_queue.put({"action": action, "data": payload})
        if self._ws_thread is None:
            self._ws_thread = Thread(target=self._drain_ws_queue, daemon=True)
            self._ws_thread.start()

    def _drain_ws_queue(self):
        while True:
            task = self._ws_queue.get()
            if not task:
                break
            if self._closed:
                continue
            try:
                if self._loop is None:
                    logger.error("Send WebSocket Message Error: event loop is unavailable")
                    continue
                asyncio.run_coroutine_threadsafe(
                    self._ws.websocket_send_json(task),
                    self._loop,
                )
            except Exception as err:
                logger.error(f"Send WebSocket Message Error: {err}")
        self._ws_thread = None

    def _drain_download_queue(self):
        while True:
            if self._download_queue.empty():
                break
            if self._closed:
                break
            elif self._active_threads >= self._max_threads:
                time.sleep(0.3)
                continue
            task = self._download_queue.get()
            if not task:
                break
            try:
                asyncio.run_coroutine_threadsafe(
                    self._execute_download(task),
                    self._loop,
                )
                self._increment_threads()
            except Exception as err:
                logger.error(f"Run Download Task Error: {err}")
                self._enqueue_ws("file_download:failure", {
                    "task": task.task_id,
                    "file": task.file_id,
                    "error_type": "请求错误/未知错误（启动任务时）",
                    "error_content": str(err),
                })
        self._download_thread = None

    def _increment_threads(self):
        with self._thread_lock:
            self._active_threads += 1

    def _decrement_threads(self):
        with self._thread_lock:
            self._active_threads = max(0, self._active_threads - 1)

    def close(self) -> None:
        self._closed = True
        with self._download_queue.mutex:
            self._download_queue.queue.clear()
        with self._ws_queue.mutex:
            self._ws_queue.queue.clear()
        self._download_queue.put(None)
        self._ws_queue.put(None)
