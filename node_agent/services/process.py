"""ProcessService — 进程列表与 kill"""
from __future__ import annotations

import os
import signal
from utils.logger import logger


class ProcessService:
    def get_process_list(self, tree_mode: bool = False) -> list[dict]:
        """获取进程列表"""
        try:
            import psutil
            processes = []
            for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'status', 'username']):
                try:
                    info = proc.info
                    processes.append({
                        "pid": info['pid'],
                        "name": info['name'] or 'unknown',
                        "cpu_percent": round(info['cpu_percent'] or 0, 1),
                        "memory_percent": round(info['memory_percent'] or 0, 1),
                        "status": info['status'],
                        "username": info['username'] or '',
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            return processes
        except Exception as e:
            logger.error(f"Get process list failed: {e}")
            return []

    def kill_process(self, pid: int, tree: bool = False) -> bool:
        """终止进程"""
        try:
            import psutil
            proc = psutil.Process(pid)
            if tree:
                children = proc.children(recursive=True)
                for child in children:
                    try:
                        child.kill()
                    except psutil.NoSuchProcess:
                        pass
            proc.kill()
            logger.info(f"Process {pid} killed (tree={tree})")
            return True
        except psutil.NoSuchProcess:
            logger.warning(f"Process {pid} not found")
            return False
        except psutil.AccessDenied:
            logger.warning(f"Access denied killing process {pid}")
            return False
        except Exception as e:
            logger.error(f"Kill process {pid} failed: {e}")
            return False
