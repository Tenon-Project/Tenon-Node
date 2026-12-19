"""TelemetryService — 节点遥测数据采集"""
from __future__ import annotations

import time
from utils.logger import logger


def _loadavg_values(psutil_module) -> list:
    try:
        return list(psutil_module.getloadavg())
    except (AttributeError, OSError, NotImplementedError):
        return [0, 0, 0]


class TelemetryService:
    def __init__(self, node_uuid: str):
        self._node_uuid = node_uuid

    def collect(self) -> dict:
        """采集系统遥测数据"""
        try:
            import psutil
            cpu_percent = psutil.cpu_percent(interval=0.1)
            memory = psutil.virtual_memory()
            swap = psutil.swap_memory()
            disk_io = psutil.disk_io_counters()
            net_io = psutil.net_io_counters()
            loadavg = _loadavg_values(psutil)

            return {
                "node_uuid": self._node_uuid,
                "timestamp": int(time.time()),
                "cpu_usage": cpu_percent,
                "memory": memory.used,
                "memory_total": memory.total,
                "swap": swap.used,
                "swap_total": swap.total,
                "disk_read_bytes": disk_io.read_bytes if disk_io else 0,
                "disk_write_bytes": disk_io.write_bytes if disk_io else 0,
                "net_sent_bytes": net_io.bytes_sent if net_io else 0,
                "net_recv_bytes": net_io.bytes_recv if net_io else 0,
                "loadavg_1": loadavg[0],
                "loadavg_5": loadavg[1],
                "loadavg_15": loadavg[2],
            }
        except Exception as e:
            logger.error(f"Telemetry collection failed: {e}")
            return {"node_uuid": self._node_uuid, "timestamp": int(time.time()), "error": str(e)}
