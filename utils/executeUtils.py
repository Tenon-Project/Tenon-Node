import asyncio
import hashlib
import locale
import os
import signal
import subprocess
import sys
import time
from threading import Lock, Thread
from queue import Queue

from apscheduler.schedulers.background import BackgroundScheduler
from utils.logger import logger
from utils.security import (
    SecurityError,
    build_command_argv,
    command_is_allowed,
    safe_data_dir,
    safe_join,
    validate_uuid,
)


MAX_CONCURRENT_COMMANDS = 8
MAX_STREAM_BUFFER_BYTES = 2 * 1024 * 1024
MAX_RECORD_FILE_BYTES = 10 * 1024 * 1024
MAX_LOG_LINE_BYTES = 4096


def _terminate_windows_process_tree(process: subprocess.Popen, *, force: bool) -> None:
    """终止 Windows 进程树；优先 psutil，失败时回退到主进程 terminate/kill。"""
    try:
        import psutil

        parent = psutil.Process(process.pid)
        for child in parent.children(recursive=True):
            try:
                if force:
                    child.kill()
                else:
                    child.terminate()
            except (psutil.Error, OSError):
                continue
        if force:
            parent.kill()
        else:
            parent.terminate()
        return
    except Exception:
        pass
    try:
        if force:
            process.kill()
        else:
            process.terminate()
    except (ProcessLookupError, OSError):
        pass


class executeUtils:
    __websocket: object
    __websocket_message_queue: Queue
    __handle_websocket_thread: Thread | None = None
    __loop: asyncio.AbstractEventLoop
    __scheduler: BackgroundScheduler
    __process_list: dict[str: subprocess.Popen] = {}
    __get_process_thread: Thread | None = None
    __data_path: str
    __record_path: str
    __record_fd: dict[str:any] = {}
    __temp_filename: dict[str:str] = {}
    __stderr_buffer: dict[str:list[str]] = {}
    __stdout_buffer: dict[str:list[str]] = {}
    __stderr_bytes: dict[str:int] = {}
    __stdout_bytes: dict[str:int] = {}
    __start_time: dict[str:float] = {}
    __request_id: dict[str:str] = {}
    __lock: Lock
    __closed: bool = False
    __command_policy: dict

    def __init__(self, ws, command_policy: dict | None = None):
        self.__websocket = ws
        self.__closed = False
        self.__scheduler = BackgroundScheduler()
        self.__websocket_message_queue = Queue()
        self.__loop = asyncio.get_running_loop()
        self.__process_list = {}
        self.__record_fd = {}
        self.__temp_filename = {}
        self.__stderr_buffer = {}
        self.__stdout_buffer = {}
        self.__stderr_bytes = {}
        self.__stdout_bytes = {}
        self.__start_time = {}
        self.__request_id = {}
        self.__lock = Lock()
        self.__command_policy = command_policy or {}
        # 初始化执行数据保存路径
        self.__record_path = str(safe_data_dir("shell_execute", create=True))

    def set_command_policy(self, command_policy: dict | None):
        self.__command_policy = command_policy or {}

    def executeShellCommand(self, execute_uuid, execute_path, shell_command, request_id=""):
        """
        执行Shell命令
        :param execute_uuid: 执行器uuid
        :param execute_path: 执行路径
        :param shell_command: 命令
        :param request_id: 请求ID，透传回Panel
        :return:
        """
        try:
            execute_uuid = validate_uuid(execute_uuid, "execute_uuid")
        except SecurityError as e:
            logger.warning(f"拒绝非法命令执行ID: {e}")
            return
        if not isinstance(shell_command, str) or not shell_command.strip():
            logger.warning(f"拒绝空命令: {execute_uuid}")
            return
        allowed, reason = command_is_allowed(
            shell_command,
            self.__command_policy.get("disable_command_list"),
            bool(self.__command_policy.get("strict", True)),
        )
        if not allowed:
            logger.warning(f"拒绝高风险命令: {execute_uuid} {reason}")
            self.__send_websocket_action("execute:stop", {
                'uuid': execute_uuid,
                'code': -126,
                'error': f'command rejected: {reason}',
                'timestamp': time.time(),
                'request_id': request_id,
            })
            return
        try:
            command_argv = build_command_argv(shell_command)
        except SecurityError as e:
            logger.warning(f"拒绝命令执行: {execute_uuid} {e}")
            self.__send_websocket_action("execute:stop", {
                'uuid': execute_uuid,
                'code': -126,
                'error': f'command rejected: {e}',
                'timestamp': time.time(),
                'request_id': request_id,
            })
            return
        with self.__lock:
            if len(self.__process_list) >= MAX_CONCURRENT_COMMANDS:
                logger.warning(f"拒绝命令执行，活动进程过多: {execute_uuid}")
                self.__send_websocket_action("execute:stop", {
                    'uuid': execute_uuid,
                    'code': -127,
                    'error': 'too many active commands',
                    'timestamp': time.time(),
                    'request_id': request_id,
                })
                return
            # 在同一锁内登记 request_id，避免与 __run_shell 的写入产生 TOCTOU
            self.__request_id[execute_uuid] = request_id
        self.__run_shell(shell_command, execute_uuid, execute_path, command_argv)

    @logger.catch
    def __run_shell(self, script, uuid, cwd: str = None, command_argv: list[str] | None = None):
        """
        运行Shell脚本
        """
        if not cwd:
            cwd = str(safe_data_dir("shell_run", create=True))
        else:
            cwd = str(safe_join(cwd, create_dir=True))
        # 初始化任务保存路径
        save_path = safe_join(self.__record_path, uuid, create_dir=True)

        logger.debug(f"run command: {uuid} cwd: {cwd}")

        self.__send_websocket_action('execute:start', {
            'uuid': uuid,
            'timestamp': time.time()
        })

        self.__start_time[uuid] = time.time()
        self.__stdout_buffer[uuid] = []
        self.__stdout_bytes[uuid] = 0
        self.__stderr_bytes[uuid] = 0
        self.__process_list[uuid] = subprocess.Popen(
            command_argv or build_command_argv(script),
            shell=False,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            # 独立进程组，便于中止时整组清理，避免子进程成为孤儿
            start_new_session=True,
        )

        self.__record_fd[uuid] = open(safe_join(save_path, uuid), "w+", encoding='utf-8')
        self.__stderr_buffer[uuid] = []
        record_info = (
            f"[INFO]\n"
            f"uuid: {uuid}\n"
            f"start time: {time.time()}\n"
            f"[INFO]\n"
            f"[COMMAND]\n"
            f"{script}\n"
            f"[COMMAND]\n"
            f"[OUTPUT]\n"
        )
        self.__record_fd[uuid].write(record_info)
        # 如果线程不存在则初始化线程
        if self.__get_process_thread is None:
            self.__get_process_thread = Thread(
                target=self.__get_process_output,
                args=()
            )
            self.__get_process_thread.daemon = True
            self.__get_process_thread.start()

    @logger.catch
    def __get_process_output(self):
        """获取所有进程输出"""
        logger.debug("获取进程输出开始")
        readers: dict[str, tuple[Thread, Thread]] = {}
        while True:
            with self.__lock:
                process_items = list(self.__process_list.items())
            if not process_items:
                break
            for i, process in process_items:
                if i not in readers:
                    stdout_thread = Thread(target=self.__read_process_stream, args=(i, process.stdout, False), daemon=True)
                    stderr_thread = Thread(target=self.__read_process_stream, args=(i, process.stderr, True), daemon=True)
                    stdout_thread.start()
                    stderr_thread.start()
                    readers[i] = (stdout_thread, stderr_thread)
                if process.poll() is not None:
                    stdout_thread, stderr_thread = readers.pop(i)
                    stdout_thread.join(timeout=2)
                    stderr_thread.join(timeout=2)
                    self.__finish_process(i, process)
            time.sleep(0.05)
        logger.debug("获取进程输出结束")
        self.__get_process_thread = None

    def __read_process_stream(self, process_uuid: str, stream, is_stderr: bool):
        encoding = locale.getpreferredencoding()
        try:
            while True:
                raw_line = stream.readline()
                if not raw_line:
                    break
                line = raw_line.decode(encoding, errors="ignore").rstrip("\r\n")
                if not line:
                    continue
                line_bytes = len(line.encode("utf-8", errors="ignore"))
                if is_stderr:
                    self.__append_limited(self.__stderr_buffer, self.__stderr_bytes, process_uuid, line, line_bytes)
                    logger.error(f'[uuid: {process_uuid}]Subprogram error: {self.__truncate_log_line(line)}')
                else:
                    self.__append_limited(self.__stdout_buffer, self.__stdout_bytes, process_uuid, line, line_bytes)
                    logger.debug(f'[uuid: {process_uuid}]Subprogram output: {self.__truncate_log_line(line)}')
                    chunk_payload = {
                        'uuid': process_uuid,
                        'line': line,
                        'stream': 'stdout',
                        'seq': len(self.__stdout_buffer.get(process_uuid, [])),
                        'timestamp': time.time(),
                        'request_id': self.__request_id.get(process_uuid, ''),
                    }
                    self.__send_websocket_action("execute:stdout_chunk", chunk_payload)
                    self.__send_websocket_action("execute:output", {
                        'uuid': process_uuid,
                        'line': line,
                        'timestamp': chunk_payload['timestamp']
                    })
                fd = self.__record_fd.get(process_uuid)
                if fd:
                    try:
                        if fd.tell() < MAX_RECORD_FILE_BYTES:
                            fd.write(f"{line}\n")
                            fd.flush()
                    except Exception:
                        pass
        except Exception as e:
            logger.error(f"读取进程输出失败({process_uuid}): {e}")

    def __append_limited(self, buffer: dict[str, list[str]], sizes: dict[str, int], process_uuid: str, line: str, line_bytes: int):
        current = sizes.get(process_uuid, 0)
        if current >= MAX_STREAM_BUFFER_BYTES:
            return
        remaining = MAX_STREAM_BUFFER_BYTES - current
        if line_bytes > remaining:
            encoded = line.encode("utf-8", errors="ignore")[:remaining]
            line = encoded.decode("utf-8", errors="ignore")
            line_bytes = len(encoded)
        buffer.setdefault(process_uuid, []).append(line)
        sizes[process_uuid] = current + line_bytes

    @staticmethod
    def __truncate_log_line(line: str) -> str:
        encoded = line.encode("utf-8", errors="ignore")
        if len(encoded) <= MAX_LOG_LINE_BYTES:
            return line
        return encoded[:MAX_LOG_LINE_BYTES].decode("utf-8", errors="ignore") + "...[truncated]"

    def __finish_process(self, process_uuid: str, process: subprocess.Popen):
        stderr_text = "\n".join(self.__stderr_buffer.get(process_uuid, []))
        stdout_text = "\n".join(self.__stdout_buffer.get(process_uuid, []))
        start_time = self.__start_time.get(process_uuid, time.time())
        request_id = self.__request_id.get(process_uuid, "")

        duration_ms = int((time.time() - start_time) * 1000)
        stdout_hash = hashlib.sha256(stdout_text.encode()).hexdigest() if stdout_text else ""
        stderr_excerpt = stderr_text[:1024] if stderr_text else ""

        logger.debug(f"[uuid: {process_uuid}]进程结束(code:{process.returncode})")
        self.__send_websocket_action("execute:stop", {
            'uuid': process_uuid,
            'code': process.returncode,
            'error': stderr_text,
            'timestamp': time.time(),
            'duration_ms': duration_ms,
            'stdout_hash': stdout_hash,
            'stderr_excerpt': stderr_excerpt,
            'request_id': request_id,
        })
        end_info = (
            f"[OUTPUT]\n\n"
            f"[END]\n"
            f"end time: {time.time()}\n"
            f"return: {process.returncode}\n"
        )
        if stderr_text:
            end_info += f"error: {stderr_text}\n"
        end_info += f"[END]"

        if sys.platform == 'win32':
            temp_filename = self.__temp_filename.get(process_uuid)
            if temp_filename and os.path.exists(temp_filename):
                os.remove(temp_filename)

        fd = self.__record_fd.get(process_uuid)
        if fd:
            fd.write(end_info)
            fd.close()
        with self.__lock:
            self.__process_list.pop(process_uuid, None)
            self.__record_fd.pop(process_uuid, None)
            self.__temp_filename.pop(process_uuid, None)
            self.__stderr_buffer.pop(process_uuid, None)
            self.__stdout_buffer.pop(process_uuid, None)
            self.__stderr_bytes.pop(process_uuid, None)
            self.__stdout_bytes.pop(process_uuid, None)
            self.__start_time.pop(process_uuid, None)
            self.__request_id.pop(process_uuid, None)

    def abort_command(self, task_uuid: str):
        """
        中止正在运行的Shell进程
        :param task_uuid: 任务UUID
        """
        with self.__lock:
            process = self.__process_list.get(task_uuid)
        if process is None or process.poll() is not None:
            logger.warning(f"中止命令失败: 进程不存在或已结束({task_uuid})")
            return

        logger.info(f"中止Shell进程: {task_uuid}")
        pgid = None
        if sys.platform != 'win32':
            try:
                pgid = os.getpgid(process.pid)
            except (ProcessLookupError, OSError) as e:
                logger.warning(f"获取进程组失败({task_uuid}): {e}")
                pgid = None

        def _terminate_group(sig: int, *, force: bool = False) -> None:
            """向整个进程组发送信号，清理子进程避免孤儿。"""
            if sys.platform == 'win32':
                _terminate_windows_process_tree(process, force=force)
                return
            if pgid is not None:
                try:
                    os.killpg(pgid, sig)
                    return
                except (ProcessLookupError, OSError) as e:
                    logger.warning(f"killpg({sig}) 失败({task_uuid}): {e}")
            # 回退：只杀主进程
            try:
                os.kill(process.pid, sig)
            except (ProcessLookupError, OSError) as e:
                logger.warning(f"kill({sig}) 主进程失败({task_uuid}): {e}")

        _terminate_group(signal.SIGTERM)

        # 等待2秒，如果仍未结束则强制杀死整个进程组
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            logger.warning(f"进程未响应SIGTERM，强制杀死进程组({task_uuid})")
            _terminate_group(getattr(signal, "SIGKILL", signal.SIGTERM), force=True)

        # 发送中止通知
        request_id = self.__request_id.get(task_uuid, "")
        self.__send_websocket_action("execute:stop", {
            'uuid': task_uuid,
            'code': -1,
            'error': '用户中止',
            'timestamp': time.time(),
            'request_id': request_id,
        })

        # 清理资源
        fd = self.__record_fd.get(task_uuid)
        if fd:
            try:
                fd.write("\n[ABORTED] 用户中止\n[END]")
                fd.close()
            except Exception:
                pass
        with self.__lock:
            self.__process_list.pop(task_uuid, None)
            self.__record_fd.pop(task_uuid, None)
            self.__temp_filename.pop(task_uuid, None)
            self.__stderr_buffer.pop(task_uuid, None)
            self.__stdout_buffer.pop(task_uuid, None)
            self.__stderr_bytes.pop(task_uuid, None)
            self.__stdout_bytes.pop(task_uuid, None)
            self.__start_time.pop(task_uuid, None)
            self.__request_id.pop(task_uuid, None)

    @logger.catch
    def __send_websocket_action(self, action, payload: dict = None, force: bool = False):
        if self.__closed and not force:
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
        while True:
            task = self.__websocket_message_queue.get()
            if not task:
                break
            if self.__closed:
                continue
            try:
                asyncio.run_coroutine_threadsafe(
                    self.__websocket.websocket_send_json(task),
                    self.__loop,
                )
            except Exception as err:
                logger.error(f"Send WebSocket Message Error: {err}")
        self.__handle_websocket_thread = None

    def close(self):
        for process_uuid, process in list(self.__process_list.items()):
            if process.poll() is None:
                # 尝试杀整个进程组，避免子进程孤儿
                try:
                    if sys.platform == 'win32':
                        _terminate_windows_process_tree(process, force=True)
                    else:
                        pgid = os.getpgid(process.pid)
                        os.killpg(pgid, signal.SIGKILL)
                except (ProcessLookupError, OSError):
                    try:
                        process.kill()
                    except (ProcessLookupError, OSError):
                        pass
                self.__send_websocket_action("execute:stop", {
                    'uuid': process_uuid,
                    'code': -1,
                    'error': 'node disconnected',
                    'timestamp': time.time(),
                    'interrupted': True,
                }, force=True)
        self.__closed = True
        for fd in self.__record_fd.values():
            try:
                fd.close()
            except Exception:
                pass
        if sys.platform == 'win32':
            for temp_filename in self.__temp_filename.values():
                if os.path.exists(temp_filename):
                    os.remove(temp_filename)
        self.__process_list.clear()
        self.__record_fd.clear()
        self.__temp_filename.clear()
        self.__stderr_buffer.clear()
        self.__stdout_buffer.clear()
        self.__stderr_bytes.clear()
        self.__stdout_bytes.clear()
        self.__start_time.clear()
        self.__request_id.clear()
        self.__websocket_message_queue.put(None)
