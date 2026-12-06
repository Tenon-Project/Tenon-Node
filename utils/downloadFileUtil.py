import asyncio
import hashlib
import os
import os.path
import time
from pathlib import Path
from queue import Queue
from threading import Lock, Thread

import aiohttp
from utils.logger import logger
from utils.security import (
    SecurityError,
    ensure_dir,
    safe_join,
    sanitize_filename,
    validate_sha256,
    validate_uuid,
)


class DownloadTaskConfig:
    """
    下载任务配置
    """
    task_id: str
    file_id: str
    file_name: str | None
    save_path: str
    check_hash: bool
    file_hash: str

    def __init__(self, task_id: str, file_id: str, file_name: str | None, save_path: str, check_hash: bool, file_hash: str):
        self.task_id = validate_uuid(task_id, "task_id")
        self.file_id = validate_sha256(file_id, "file_id")
        self.file_name = file_name
        self.save_path = save_path
        self.check_hash = check_hash
        self.file_hash = validate_sha256(file_hash or file_id, "file_hash")


class DownloadFileUtil:
    __websocket: object
    __websocket_message_queue: Queue
    __session: aiohttp.ClientSession
    __download_queue: Queue
    __max_download_thread: int = 0
    __download_threads: int = 0
    __handle_websocket_thread: Thread | None = None
    __handle_download_start_thread: Thread | None = None
    __thread_lock: Lock
    __url: str
    __access_token: str
    __loop: asyncio.AbstractEventLoop
    __closed: bool = False

    def __init__(self, ws, client_session: aiohttp.ClientSession, url: str, access_token: str,
                 max_download_threads: int = 4):
        """
        :param ws: WebSocket instance
        :param client_session: Aiohttp client session
        :param url: Panel node download authorization API URL
        :param access_token: Node JWT, used only to request scoped MinIO download authorization
        """
        self.__websocket = ws
        self.__closed = False
        self.__session = client_session
        self.__url = url
        self.__access_token = access_token
        self.__websocket_message_queue = Queue()
        self.__download_queue = Queue()
        self.__max_download_thread = max_download_threads
        self.__loop = asyncio.get_event_loop()
        self.__thread_lock = Lock()

    def __del__(self):
        self.__download_queue.queue.clear()
        self.__websocket_message_queue.queue.clear()
        try:
            del self.__handle_download_start_thread
            del self.__handle_websocket_thread
        except AttributeError:
            pass

    async def download_file(self, task_id: str, file_id: str, save_path: str, check_hash: bool = False,
                            file_hash: str = None, file_name: str | None = None):
        """
        下载文件
        :param task_id: 任务标识符
        :param file_id: 文件id
        :param save_path: 保存路径
        :param check_hash: 校验文件哈希
        :param file_hash: 目标文件哈希
        :param file_name: 保存文件名
        """
        if self.__closed:
            return
        try:
            self.__download_queue.put(DownloadTaskConfig(task_id, file_id, file_name, save_path, check_hash, file_hash))
        except SecurityError as e:
            logger.warning(f"下载任务参数非法: {e}")
            return self.__send_websocket_action('file_download:failure', {
                'task': str(task_id),
                'file': str(file_id),
                'error_type': "参数错误",
                'error_content': str(e),
            })
        if self.__handle_download_start_thread is None:
            logger.debug("创建处理任务进程")
            self.__handle_download_start_thread = Thread(
                target=self.__handle_download_queue,
                args=()
            )
            self.__handle_download_start_thread.daemon = True
            self.__handle_download_start_thread.start()

    async def __get_download_url(self, download_task: DownloadTaskConfig) -> tuple[str | None, str | None]:
        headers = {"Authorization": f"Bearer {self.__access_token}"}
        params = {"task": download_task.task_id, "file": download_task.file_id}
        async with self.__session.get(
                self.__url,
                params=params,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=15)
        ) as response:
            try:
                data = await response.json()
            except Exception:
                data = {"status": 0, "msg": await response.text()}
            if response.status != 200 or data.get("status") != 1:
                raise RuntimeError(f"下载授权失败({response.status}): {data.get('msg') or data}")
            payload = data.get("data") or {}
            return payload.get("url") or data.get("url"), payload.get("file_name")

    async def __download(self, download_task: DownloadTaskConfig):
        """
        下载任务实例
        """
        save_dir = ensure_dir(Path(download_task.save_path).resolve())
        try:
            download_url, authorized_file_name = await self.__get_download_url(download_task)
            if not download_url:
                raise RuntimeError("下载授权未返回MinIO URL")
            async with self.__session.get(download_url, timeout=aiohttp.ClientTimeout(total=300)) as response:
                if response.status != 200:
                    self.__decrement_download_threads()
                    return self.__send_websocket_action('file_download:failure', {
                        'task': download_task.task_id,
                        'file': download_task.file_id,
                        'error_type': "HTTP Status Code不正确",
                        'error_content': f"Status Code: {response.status}"
                    })
                filename = sanitize_filename(download_task.file_name or authorized_file_name, download_task.file_id)
                target_path = safe_join(save_dir, filename)
                sha256 = hashlib.sha256()
                logger.debug("下载开始")
                with open(target_path, 'wb') as file:
                    while True:
                        chunk = await response.content.read(8192)
                        sha256.update(chunk)
                        if not chunk:
                            break
                        file.write(chunk)
                sha256 = sha256.hexdigest()
                if download_task.check_hash and str(download_task.file_hash) != str(sha256):
                    self.__decrement_download_threads()
                    return self.__send_websocket_action('file_download:failure', {
                        'task': download_task.task_id,
                        'file': download_task.file_id,
                        'error_type': "文件哈希校验失败",
                        'error_content': f"{download_task.file_hash} != {sha256}"
                    })
        except Exception as e:
            logger.error(e)
            self.__decrement_download_threads()
            return self.__send_websocket_action('file_download:failure', {
                'task': download_task.task_id,
                'file': download_task.file_id,
                'error_type': "请求错误/未知错误",
                'error_content': str(e)
            })
        self.__decrement_download_threads()
        logger.success(f"文件 {filename} 下载成功")
        return self.__send_websocket_action('file_download:success', {
            'task': download_task.task_id,
            'file': download_task.file_id,
        })

    @logger.catch
    def __send_websocket_action(self, action, payload: dict = None):
        """发送websocket action消息"""
        if self.__closed:
            return
        if payload is None:
            payload = {}

        self.__websocket_message_queue.put({'action': action, 'data': payload})
        if self.__handle_websocket_thread is None:
            self.__handle_websocket_thread = Thread(
                target=self.__handle_websocket_queue,
                args=()
            )
            self.__handle_websocket_thread.daemon = True
            self.__handle_websocket_thread.start()

    def __handle_websocket_queue(self):
        """
        处理消息发送队列
        :return:
        """
        while True:
            task = self.__websocket_message_queue.get()
            if not task:
                break
            if self.__closed:
                continue
            try:
                asyncio.run_coroutine_threadsafe(
                    self.__websocket.websocket_send_json(task),
                    self.__loop
                )
            except Exception as err:
                logger.error(f"Send WebSocket Message Error: {err}")
        self.__handle_websocket_thread = None

    def __handle_download_queue(self):
        """
        处理下载队列
        :return:
        """
        while True:
            if self.__download_queue.empty():
                break
            if self.__closed:
                break
            elif self.__download_threads >= self.__max_download_thread:
                time.sleep(0.3)
                continue
            task = self.__download_queue.get()
            if not task:
                break
            try:
                asyncio.run_coroutine_threadsafe(
                    self.__download(task),
                    self.__loop
                )
                self.__increment_download_threads()
            except Exception as err:
                logger.error(f"Run Download Task Error: {err}")
                self.__send_websocket_action('file_download:failure', {
                    'task': task.task_id,
                    'file': task.file_id,
                    'error_type': "请求错误/未知错误（启动任务时）",
                    'error_content': str(err)
                })
        self.__handle_download_start_thread = None

    def __increment_download_threads(self):
        with self.__thread_lock:
            self.__download_threads += 1

    def __decrement_download_threads(self):
        with self.__thread_lock:
            self.__download_threads = max(0, self.__download_threads - 1)

    def close(self):
        self.__closed = True
        with self.__download_queue.mutex:
            self.__download_queue.queue.clear()
        with self.__websocket_message_queue.mutex:
            self.__websocket_message_queue.queue.clear()
        self.__download_queue.put(None)
        self.__websocket_message_queue.put(None)
