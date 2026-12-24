from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import aiohttp
from apscheduler.schedulers.asyncio import AsyncIOScheduler

from node_agent.services.downloads import DownloadService
from node_agent.services.deploy_bundle import DeployBundleService
from node_agent.services.docker import DockerService
from node_agent.services.drift_probe import DriftProbeService
from node_agent.services.exec_shell_single import ExecShellSingleService
from node_agent.services.per_proc_gpu import PerProcessGpuService
from node_agent.services.remote_desktop import RemoteDesktopService
from node_agent.services.terminal import TerminalService
from node_agent.services.artifact_upload import ArtifactUploadService
from utils.executeUtils import executeUtils
from utils.fileManager import FileManager
from utils.plugin_manager import node_plugin_manager
from utils.shellTaskUtils import shellTaskUtils
from utils.node import stop_get_process_list

from node_agent.transport.connection_config import NodeConnectionConfig


@dataclass
class NodeRuntimeServices:
    scheduler: AsyncIOScheduler
    tty: TerminalService
    shell_task: shellTaskUtils
    shell_execute: executeUtils
    exec_shell_single: ExecShellSingleService
    artifact_upload: ArtifactUploadService
    download_file: DownloadService
    deploy_bundle: DeployBundleService
    file_manager: FileManager
    docker_manager: DockerService
    drift_probe: DriftProbeService
    remote_desktop: RemoteDesktopService
    per_proc_gpu: PerProcessGpuService

    @classmethod
    def create(
            cls,
            websocket,
            session: aiohttp.ClientSession,
            connection: NodeConnectionConfig,
            access_token: str,
            config_getter: Callable[[], dict],
            command_policy: dict,
    ) -> "NodeRuntimeServices":
        safe_getter = lambda: (config_getter().get("safe") or {})
        return cls(
            scheduler=AsyncIOScheduler(),
            tty=TerminalService(),
            shell_task=shellTaskUtils(websocket, command_policy),
            shell_execute=executeUtils(websocket, command_policy),
            exec_shell_single=ExecShellSingleService(websocket, command_policy),
            artifact_upload=ArtifactUploadService(websocket, session),
            download_file=DownloadService(websocket, session, connection.download_file_url, access_token),
            deploy_bundle=DeployBundleService(websocket, safe_getter),
            file_manager=FileManager(websocket, session, connection.http_base_url, access_token, safe_getter),
            docker_manager=DockerService(websocket, safe_getter, host_config_getter=config_getter),
            drift_probe=DriftProbeService(websocket),
            remote_desktop=RemoteDesktopService(websocket, session),
            per_proc_gpu=PerProcessGpuService(),
        )

    def set_command_policy(self, command_policy: dict) -> None:
        if self.shell_task is not None:
            self.shell_task.set_command_policy(command_policy)
        if self.shell_execute is not None:
            self.shell_execute.set_command_policy(command_policy)
        if self.exec_shell_single is not None:
            self.exec_shell_single.set_command_policy(command_policy)

    async def close(self) -> None:
        await stop_get_process_list()
        if self.scheduler and self.scheduler.state != 0:
            self.scheduler.shutdown(wait=False)
        self.shell_task.close()
        self.shell_execute.close()
        await self.exec_shell_single.close()
        await self.artifact_upload.close()
        self.download_file.close()
        await self.remote_desktop.close()
        await self.per_proc_gpu.close()
        for plugin_id in list(node_plugin_manager.get_all_plugins().keys()):
            node_plugin_manager.unload_plugin(plugin_id)
