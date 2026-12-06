"""漂移探针采集服务"""
from __future__ import annotations

import asyncio
import hashlib
import os
import subprocess
import time

from utils.logger import logger

# 允许的自定义命令白名单
DRIFT_ALLOWED_COMMANDS: dict[str, list[str]] = {
    "nginx_version": ["nginx", "-v"],
    "sysctl_read": ["sysctl", "-n", "{param}"],
    "docker_version": ["docker", "--version"],
    "kernel_version": ["uname", "-r"],
}


class DriftProbeService:
    def __init__(self, client):
        self.client = client

    async def collect(self, run_uuid: str, probes: list[dict], request_id: str = ""):
        """采集探针数据"""
        results = []
        for probe in probes:
            probe_uuid = probe.get("uuid", "")
            probe_type = probe.get("type", "")
            config = probe.get("config", {})

            try:
                value = await self._collect_single(probe_type, config)
            except Exception as e:
                logger.error(f"[DriftProbe] 采集失败 {probe_uuid}: {e}")
                value = f"ERROR: {e}"

            results.append({"probe_uuid": probe_uuid, "value": value, "actual_value": value})

        await self.client.websocket_send_json({
            "action": "drift:probe_result",
            "data": {
                "run_uuid": run_uuid,
                "results": results,
                "request_id": request_id,
                "timestamp": time.time(),
            },
        })

    async def _collect_single(self, probe_type: str, config: dict) -> str:
        if probe_type == "service_status":
            return await self._check_service(config.get("service_name", ""))
        elif probe_type == "file_hash":
            return await asyncio.to_thread(self._hash_file, config.get("path", ""))
        elif probe_type == "package_version":
            return await self._get_package_version(config.get("package", ""))
        elif probe_type == "kernel_param":
            return await self._get_kernel_param(config.get("param", ""))
        elif probe_type == "custom_command":
            return await self._run_custom_command(config.get("command_id", ""), config.get("args", {}))
        else:
            raise ValueError(f"未知探针类型: {probe_type}")

    async def _check_service(self, service_name: str) -> str:
        try:
            result = await asyncio.to_thread(
                subprocess.run,
                ["systemctl", "is-active", service_name],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return result.stdout.strip() or "inactive"
        except Exception:
            return "unknown"

    def _hash_file(self, path: str) -> str:
        if not os.path.isfile(path):
            return "FILE_NOT_FOUND"
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return f"sha256:{h.hexdigest()}"

    async def _get_package_version(self, package: str) -> str:
        try:
            result = await asyncio.to_thread(
                subprocess.run,
                ["dpkg-query", "-W", "-f=${Version}", package],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                result = await asyncio.to_thread(
                    subprocess.run,
                    ["rpm", "-q", "--queryformat", "%{VERSION}-%{RELEASE}", package],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
            return result.stdout.strip() or "not_installed"
        except Exception:
            return "unknown"

    async def _get_kernel_param(self, param: str) -> str:
        try:
            result = await asyncio.to_thread(
                subprocess.run,
                ["sysctl", "-n", param],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return result.stdout.strip()
        except Exception:
            return "unknown"

    async def _run_custom_command(self, command_id: str, args: dict) -> str:
        """执行自定义命令（白名单校验）"""
        if command_id not in DRIFT_ALLOWED_COMMANDS:
            raise ValueError(f"不允许的命令: {command_id}")

        cmd_template = DRIFT_ALLOWED_COMMANDS[command_id]
        cmd = []
        for part in cmd_template:
            if part.startswith("{") and part.endswith("}"):
                key = part[1:-1]
                if key in args:
                    # 安全校验：参数不能包含 shell 元字符
                    val = str(args[key])
                    if any(c in val for c in ">|&;$`()"):
                        raise ValueError(f"参数包含非法字符: {key}")
                    cmd.append(val)
                else:
                    raise ValueError(f"缺少参数: {key}")
            else:
                cmd.append(part)

        result = await asyncio.to_thread(
            subprocess.run,
            cmd,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return (result.stdout + result.stderr).strip()[:4096]
