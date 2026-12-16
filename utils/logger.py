# import logging
# import os.path
# import sys
# import inspect
# from logging.handlers import TimedRotatingFileHandler
#
# # 添加自定义的日志级别SUCCESS，并设置其颜色为蓝色
# logging.SUCCESS = 15
# logging.addLevelName(logging.SUCCESS, "SUCCESS")
#
# class ColoredFormatter(logging.Formatter):
#     COLORS = {
#         logging.DEBUG: '34',  # Blue
#         logging.INFO: '37',   # White
#         logging.WARNING: '33',  # Yellow
#         logging.ERROR: '31',  # Red
#         logging.CRITICAL: '31',  # Red
#         logging.SUCCESS: '34'  # Blue
#     }
#
#     def __init__(self, fmt=None, datefmt=None, style='%', use_color=True):
#         super().__init__(fmt, datefmt, style)
#         self.use_color = use_color
#
#     def format(self, record):
#         if self.use_color and record.levelno in self.COLORS:
#             log_color = self.COLORS.get(record.levelno)
#             record.msg = f"\033[{log_color}m{record.msg}\033[0m"
#         return super().format(record)
#
# class MyFormatter(logging.Formatter):
#     def format(self, record):
#         if record.levelno == logging.SUCCESS:
#             caller_frame = inspect.currentframe().f_back
#             record.filename = caller_frame.f_globals.get('__file__')
#             record.lineno = caller_frame.f_lineno
#         return super().format(record)
#
# class MyLogger(logging.Logger):
#     def __init__(self, name, level=logging.NOTSET):
#         super().__init__(name, level)
#         self.SUCCESS = logging.SUCCESS
#
# # 创建日志记录器
# logger = MyLogger(__name__)
# logger.setLevel(logging.DEBUG)
#
# # 创建 TimedRotatingFileHandler
# if not os.path.exists("logs"):
#     os.mkdir("logs")
# file_handler = TimedRotatingFileHandler(filename="logs/latest.log", when="midnight", interval=1, backupCount=15)
# file_formatter = MyFormatter("%(asctime)s | %(levelname)s | %(filename)s:%(funcName)s:%(lineno)d - %(message)s")
# file_handler.setFormatter(file_formatter)
#
# # 添加文件 handler 到 logger
# logger.addHandler(file_handler)
#
# # 创建控制台输出的 handler 和 formatter
# console_handler = logging.StreamHandler(sys.stdout)
# console_formatter = ColoredFormatter("%(asctime)s | %(levelname)s | %(filename)s:%(funcName)s:%(lineno)d - %(message)s", use_color=True)
# console_handler.setFormatter(console_formatter)
#
# # 添加控制台 handler 到 logger
# logger.addHandler(console_handler)


import os
import tempfile
import time

from loguru import logger


MAX_LOG_FILE_BYTES = int(os.getenv("TENON_NODE_LOG_MAX_BYTES", str(20 * 1024 * 1024)))
MAX_LOG_TOTAL_BYTES = int(os.getenv("TENON_NODE_LOG_MAX_TOTAL_BYTES", str(200 * 1024 * 1024)))
LOG_RETENTION_DAYS = 30


def _fallback_log_dir() -> str:
    """返回按用户隔离的临时日志目录（Windows 无 ``os.getuid``）。"""
    if os.name == "nt":
        raw_user = os.getenv("USERNAME") or str(os.getpid())
        user_tag = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in raw_user) or str(os.getpid())
    else:
        user_tag = str(os.getuid())
    return os.path.join(tempfile.gettempdir(), f"tenon-node-logs-{user_tag}")


def _log_rotation(message, file) -> bool:
    return file.tell() + len(str(message).encode("utf-8", errors="replace")) > MAX_LOG_FILE_BYTES


def _log_retention(logs: list[str]) -> None:
    cutoff = time.time() - LOG_RETENTION_DAYS * 86400
    remaining: list[tuple[float, int, str]] = []
    for path in logs:
        try:
            st = os.stat(path)
        except OSError:
            continue
        if st.st_mtime < cutoff:
            try:
                os.remove(path)
            except OSError:
                pass
        else:
            remaining.append((st.st_mtime, st.st_size, path))

    remaining.sort(key=lambda item: item[0], reverse=True)
    used_bytes = 0
    for _mtime, size, path in remaining:
        if used_bytes + size > MAX_LOG_TOTAL_BYTES:
            try:
                os.remove(path)
            except OSError:
                pass
        else:
            used_bytes += size


def _configure_file_logger() -> None:
    """配置按日滚动日志；主目录不可写时回退到用户临时目录。"""
    log_dir = os.getenv("TENON_NODE_LOG_DIR", "logs")
    try:
        os.makedirs(log_dir, exist_ok=True)
        logger.add(
            os.path.join(log_dir, f"{time.strftime('%Y-%m-%d', time.localtime())}.log"),
            rotation=_log_rotation,
            retention=_log_retention,
            level="INFO",  # 只记录 INFO 及以上级别的日志
            filter=lambda record: record["level"].name != "DEBUG"  # 不记录 DEBUG 级别的日志
        )
    except OSError as exc:
        # 插件工作进程以低权限用户运行，宿主日志目录通常只对 root 可写。
        # 若直接放弃文件日志，容器 stdout 又被宿主吞掉，故障现场会彻底
        # 丢失（实测 GPU 派发失败时拿不到任何节点侧线索）。这里退到该
        # 进程自己的临时目录，至少把日志留在可访问的位置。
        fallback_dir = _fallback_log_dir()
        try:
            os.makedirs(fallback_dir, exist_ok=True)
            logger.add(
                os.path.join(fallback_dir, f"{time.strftime('%Y-%m-%d', time.localtime())}.log"),
                rotation=_log_rotation,
                retention=_log_retention,
                level="INFO",
                filter=lambda record: record["level"].name != "DEBUG",
            )
            logger.warning(f"节点文件日志不可用（{exc}），已回退到 {fallback_dir}")
        except OSError as fallback_exc:
            logger.warning(
                f"节点文件日志不可用，已回退到控制台日志: {exc}; "
                f"临时目录同样不可用: {fallback_exc}"
            )


if os.getenv("TENON_NODE_DISABLE_FILE_LOG") != "1":
    _configure_file_logger()
