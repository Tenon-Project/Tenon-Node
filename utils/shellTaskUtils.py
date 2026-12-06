import locale
import os.path
import asyncio
from queue import Queue

from apscheduler.schedulers.background import BackgroundScheduler
from tzlocal import get_localzone
from threading import Lock, Thread
from datetime import datetime, timezone
from uuid import uuid1

import subprocess
import time
import sys
from utils.logger import logger
from utils.model import Task
from utils.security import (
    SecurityError,
    build_command_argv,
    coerce_int,
    command_is_allowed,
    safe_data_dir,
    safe_join,
    validate_uuid,
)


class shellTaskUtils:
    __websocket: object
    __websocket_message_queue: Queue
    __handle_websocket_thread: Thread | None = None
    __scheduler: BackgroundScheduler
    __process_list: dict[str: subprocess.Popen] = {}
    __process_mark: dict[str:str] = {}
    __get_process_thread: Thread = None
    __data_path: str
    __record_path: str
    __record_fd: dict[str:any] = {}
    __temp_filename: dict[str:str] = {}
    __stderr_buffer: dict[str:list[str]] = {}
    __lock: Lock
    __closed: bool = False
    __command_policy: dict

    def __init__(self, ws, command_policy: dict | None = None):
        """
        初始化节点任务工具
        """
        self.__websocket = ws
        self.__closed = False
        local_tz = get_localzone()
        self.__websocket_message_queue = Queue()
        self.__scheduler = BackgroundScheduler(timezone=local_tz)
        self.__loop = asyncio.get_running_loop()
        self.__process_list = {}
        self.__process_mark = {}
        self.__record_fd = {}
        self.__temp_filename = {}
        self.__stderr_buffer = {}
        self.__lock = Lock()
        self.__command_policy = command_policy or {}
        logger.debug(f"调度器运行时区：{self.__scheduler.timezone}")

    def set_command_policy(self, command_policy: dict | None):
        self.__command_policy = command_policy or {}

    @logger.catch
    def init_task_list(self, task_list):
        """
        初始化节点任务列表

        执行类型:
        指定时间 -> 'date-time'
        周期 -> 'cycle'
        间隔 -> 'interval'

        数据格式 :

        task = {  # 一个任务对象
            "name": "task_name",  # 任务名
            "uuid": "uuid",  # 任务uuid
            "type": "task_type",  # 任务类型
            "exec_path": "/etc/sshd",  # 执行路径
            "shell": "cd xxxxxx",  # Shell脚本
            "time": 10000,  # 在任务类型为date-time时为目标时间戳，其他情况则为从0点开始的秒数
            'week': [1, 2, 3],  # 仅在任务类型为cycle时生效，代表以周为单位的时间
            "count": 5  # 执行次数
        }

        task_start = {  # 任务进程开始时
            'action': 'task:process_start',
            'data': {
                'uuid': "xxxxxxx",  # 任务uuid
                "mark": "xxxxxxx",  # 另一个UUID，用于标记进程
                "timestamp": 10000  # 任务开始时时间搓
            }
        }

        task_output = {  # 任务进程输出时
            'action': 'task:process_output',
            'data': {
                'uuid': "xxxxxxxx",  # 任务uuid
                "mark": "xxxxxxx",  # 另一个UUID，用于标记进程
                'line': "process_output"  # 进程输出
            }
        }

        task_stop = {  # 任务进程停止时
            'action': 'task:process_stop',
            'data': {
                'uuid': "xxxxxxxx",  # 任务uuid
                "mark": "xxxxxxx",  # 另一个UUID，用于标记进程
                'code': 0,  # 进程返回值，用于判断进程是否执行成功
                "timestamp": 10000  # 任务结束时时间搓
            }
        }
        """

        # 初始化任务数据保存路径
        self.__data_path = str(safe_data_dir("tasks", create=True))
        # 初始化录制保存路径
        self.__record_path = str(safe_join(self.__data_path, "record", create_dir=True))
        # 初始化任务集
        task_list = task_list if isinstance(task_list, list) else []
        for task in task_list:
            """
            uuid: str 任务唯一标识符
            exec_type: str 执行类型
            shell: str 执行的命令
            cwd: str 执行器目录
            exec_time: int 运行时间
            exec_cycle: dict 运行周期
            exec_count: 运行次数
            """
            task_uuid = task.get('uuid') if isinstance(task, dict) else None
            logger.info(f"初始化任务: {task_uuid}")
            if not self.__handle_start_task(
                uuid=task_uuid,
                exec_type=task.get('type'),
                shell=task.get('shell'),
                cwd=task.get("exec_path"),
                exec_time=task.get('time'),
                exec_week=task.get('week'),
                exec_count=task.get('exec_count')
            ):
                continue
            if not self.__task_exists(task_uuid):
                Task.create(
                    name=task.get('name'),
                    uuid=task_uuid,
                    max_count=task.get('exec_count') if task.get('exec_count') != 0 else 0
                )
        if self.__scheduler.running:
            logger.debug("任务调度器已启动，跳过重复初始化启动")
        else:
            self.__scheduler.start()

    @logger.catch
    def add_task(self, task):
        """添加任务"""
        task = task if isinstance(task, dict) else {}
        task_uuid = task.get('uuid')
        logger.info(f"添加任务：{task_uuid}")
        if self.__scheduler.get_job(task_uuid):
            logger.warning(f"任务uuid: {task_uuid}已存在")
            return False
        if not self.__handle_start_task(
            uuid=task_uuid,
            exec_type=task.get('type'),
            shell=task.get('shell'),
            cwd=task.get("exec_path"),
            exec_time=task.get('time'),
            exec_week=task.get('week'),
            exec_count=task.get('exec_count')
        ):
            return False
        if not self.__task_exists(task_uuid):
            Task.create(
                name=task.get('name'),
                uuid=task_uuid,
                max_count=task.get('exec_count') if task.get('exec_count') != 0 else 0
            )
        return True

    @logger.catch
    def remove_task(self, task_uuid):
        """使用UUID删除任务"""
        try:
            task_uuid = validate_uuid(task_uuid, "task_uuid")
        except SecurityError as e:
            logger.warning(f"拒绝删除非法任务: {e}")
            return False
        logger.info(f"删除任务：{task_uuid}")
        if not self.__scheduler.get_job(task_uuid):
            logger.warning(f"任务uuid: {task_uuid}不存在")
            return False
        self.__scheduler.remove_job(task_uuid)

    @logger.catch
    def reload_task(self, task):
        """重新载入一个任务"""
        task = task if isinstance(task, dict) else {}
        task_uuid = task.get('uuid')
        logger.info(f"重载任务：{task_uuid}")
        if not self.__scheduler.get_job(task_uuid):
            logger.warning(f"任务uuid: {task_uuid}不存在")
            return False
        self.__scheduler.remove_job(task_uuid)
        if not self.__handle_start_task(
            uuid=task_uuid,
            exec_type=task.get('type'),
            shell=task.get('shell'),
            cwd=task.get("exec_path"),
            exec_time=task.get('time'),
            exec_week=task.get('week'),
            exec_count=task.get('exec_count')
        ):
            return False
        return True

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

        task_model = self.__get_task(uuid)
        if task_model.max_count and task_model.max_count != 0 and task_model.count >= task_model.max_count:
            self.remove_task(uuid)
            return

        # 上一轮子进程仍在运行：跳过本轮触发。
        # 否则新 Popen 会按 uuid 覆盖 __process_list/__process_mark，旧进程
        # 失去跟踪（stop 回传/落审计错乱），且 __record_fd 旧句柄泄漏。
        running = self.__process_list.get(uuid)
        if running is not None and running.poll() is None:
            logger.info(f"task {uuid} 上一轮进程仍在运行，跳过本轮调度触发")
            return

        logger.debug(f"run command: {uuid} cwd: {cwd}")

        process_mark_uuid = str(uuid1())

        self.__send_websocket_action('task:process_start', {
            'uuid': uuid,
            'mark': process_mark_uuid,
            'timestamp': time.time()
        })

        self.__process_list[uuid] = subprocess.Popen(
            command_argv or build_command_argv(script),
            shell=False,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        self.__process_mark[uuid] = process_mark_uuid
        self.__record_fd[uuid] = open(safe_join(save_path, process_mark_uuid), "w+", encoding='utf-8')
        self.__stderr_buffer[uuid] = []
        record_info = (
            f"[INFO]\n"
            f"task uuid: {uuid}\n"
            f"process uuid: {process_mark_uuid}\n"
            f"start time: {time.time()}\n"
            f"[INFO]\n"
            f"[COMMAND]\n"
            f"{script}\n"
            f"[COMMAND]\n"
            f"[OUTPUT]\n"
        )
        self.__record_fd[uuid].write(record_info)
        task_model.count += 1
        task_model.save()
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

    def __read_process_stream(self, task_uuid: str, stream, is_stderr: bool):
        encoding = locale.getpreferredencoding()
        try:
            while True:
                raw_line = stream.readline()
                if not raw_line:
                    break
                line = raw_line.decode(encoding, errors="ignore").rstrip("\r\n")
                if not line:
                    continue
                if is_stderr:
                    self.__stderr_buffer.setdefault(task_uuid, []).append(line)
                    logger.error(f'[uuid: {task_uuid}]Subprogram error: {line}')
                else:
                    logger.debug(f'[uuid: {task_uuid}]Subprogram output: {line}')
                    self.__send_websocket_action("task:process_output", {
                        'uuid': task_uuid,
                        'mark': self.__process_mark.get(task_uuid),
                        'line': line,
                        'timestamp': time.time()
                    })
                fd = self.__record_fd.get(task_uuid)
                if fd:
                    fd.write(f"{line}\n")
                    fd.flush()
        except Exception as e:
            logger.error(f"读取任务输出失败({task_uuid}): {e}")

    def __finish_process(self, task_uuid: str, process: subprocess.Popen):
        stderr_text = "\n".join(self.__stderr_buffer.get(task_uuid, []))
        logger.debug(f"[uuid: {task_uuid}]进程结束(code:{process.returncode})")
        self.__send_websocket_action("task:process_stop", {
            'uuid': task_uuid,
            'mark': self.__process_mark.get(task_uuid),
            'code': process.returncode,
            'error': stderr_text,
            'timestamp': time.time()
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
            temp_filename = self.__temp_filename.get(task_uuid)
            if temp_filename and os.path.exists(temp_filename):
                os.remove(temp_filename)

        fd = self.__record_fd.get(task_uuid)
        if fd:
            fd.write(end_info)
            fd.close()
        with self.__lock:
            self.__process_list.pop(task_uuid, None)
            self.__record_fd.pop(task_uuid, None)
            self.__process_mark.pop(task_uuid, None)
            self.__temp_filename.pop(task_uuid, None)
            self.__stderr_buffer.pop(task_uuid, None)

    @logger.catch
    def __handle_start_task(self, uuid: str, exec_type: str, shell: str, cwd: str = None, exec_time: int = None,
                            exec_week: list[int] = None, exec_count: int = None) -> bool:
        """
        处理启动任务请求
        uuid: str 任务唯一标识符
        exec_type: str 执行类型
        shell: str 执行的命令
        cwd: str 执行器目录
        exec_time: int 运行时间
        exec_week: dict 运行周期(星期)
        exec_count: 运行次数
        """
        try:
            uuid = validate_uuid(uuid, "task_uuid")
        except SecurityError as e:
            logger.warning(f"任务配置失败: {e}")
            return False
        if not exec_type:
            logger.warning(f"任务uuid: {uuid}配置失败(缺少任务类型)")
            return False
        if not isinstance(shell, str) or not shell.strip():
            logger.warning(f"任务uuid: {uuid}配置失败(缺少任务载荷)")
            return False
        allowed, reason = command_is_allowed(
            shell,
            self.__command_policy.get("disable_command_list"),
            bool(self.__command_policy.get("strict", True)),
        )
        if not allowed:
            logger.warning(f"任务uuid: {uuid}配置失败(命令被拒绝: {reason})")
            return False
        try:
            command_argv = build_command_argv(shell)
        except SecurityError as e:
            logger.warning(f"任务uuid: {uuid}配置失败(命令被拒绝: {e})")
            return False
        exec_time = coerce_int(exec_time, 0, minimum=0, maximum=31 * 24 * 3600)
        exec_count = coerce_int(exec_count, 0, minimum=0, maximum=1000000)

        run = self.__run_shell

        match exec_type:
            case "date-time":
                # 指定时间任务
                if exec_time <= 0:
                    logger.warning(f"任务uuid: {uuid}配置失败(缺少执行时间)")
                    return False
                self.__scheduler.add_job(
                    run,
                    args=[shell, uuid, cwd, command_argv],
                    id=uuid,
                    name=uuid,
                    trigger='date',
                    run_date=datetime.fromtimestamp(exec_time, tz=timezone.utc)
                )
                return True
            case "cycle":
                # 周期任务
                if not exec_week:
                    logger.warning(f"任务uuid: {uuid}配置失败(缺少运行配置)")
                    return False
                if exec_time >= 24 * 3600:
                    logger.warning(f"任务uuid: {uuid}配置失败(周期时间无效)")
                    return False
                logger.debug(self.__handle_week(exec_week))
                hours = exec_time // 3600
                minutes = (exec_time % 3600) // 60
                logger.debug(f"hour: {hours} minute: {minutes}")
                self.__scheduler.add_job(
                    run,
                    args=[shell, uuid, cwd, command_argv],
                    id=uuid,
                    name=uuid,
                    trigger='cron',
                    day_of_week=self.__handle_week(exec_week),
                    hour=hours,
                    minute=minutes
                )
                return True
            case "interval":
                if exec_time < 5:
                    logger.warning(f"任务uuid: {uuid}配置失败(间隔过短)")
                    return False
                # 间隔任务
                self.__scheduler.add_job(
                    run,
                    args=[shell, uuid, cwd, command_argv],
                    id=uuid,
                    trigger='interval',
                    seconds=exec_time,
                )
                return True
            case _:
                logger.error(f"未知的任务类型: {exec_type}")
                return False

    @logger.catch
    def __handle_week(self, week_list: list[int]) -> str:
        days_mapping = {
            1: 'mon',
            2: 'tue',
            3: 'wed',
            4: 'thu',
            5: 'fri',
            6: 'sat',
            7: 'sun'
        }
        validated = [days_mapping[day] for day in week_list if day in days_mapping]
        if not validated:
            logger.warning(f"无效的星期配置: {week_list}")
            return 'mon'
        return ','.join(validated)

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

    @logger.catch
    def __get_task(self, uuid):
        query = Task.select().where(Task.uuid == uuid)
        if query.exists():
            return query.get()  # 获取具体的 Task 对象
            # 处理找到的 task 对象
        else:
            logger.warning(f'Task with uuid {uuid} does not exist.')

    @logger.catch
    def __task_exists(self, uuid):
        """任务是否已存在于数据库中"""
        return Task.select().where(Task.uuid == uuid).exists()

    def close(self):
        """关闭工具实例"""
        for job in self.__scheduler.get_jobs():
            logger.debug(f"删除调度器任务实例: {job}")
            job.remove()
        # 删除临时批处理文件
        if sys.platform == 'win32':
            for temp_filename in self.__temp_filename:
                if os.path.exists(temp_filename):
                    os.remove(temp_filename)
        if self.__scheduler.state != 0:
            self.__scheduler.shutdown(wait=False)
        # 停止正在运行的进程
        for task_uuid, process in list(self.__process_list.items()):
            if process.poll() is None:
                process.kill()
                self.__send_websocket_action("task:process_stop", {
                    'uuid': task_uuid,
                    'mark': self.__process_mark.get(task_uuid),
                    'code': -1,
                    'error': 'node disconnected',
                    'timestamp': time.time(),
                    'interrupted': True,
                }, force=True)
        self.__closed = True
        # 关闭文件流
        for fd in self.__record_fd.values():
            fd.close()
        self.__websocket_message_queue.put(None)
        self.__process_list.clear()
        self.__process_mark.clear()
        self.__record_fd.clear()
        self.__temp_filename.clear()
        self.__stderr_buffer.clear()
