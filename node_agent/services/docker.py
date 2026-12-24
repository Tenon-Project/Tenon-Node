"""DockerService — self-contained Docker resource operations.

Supports system, image, container, managed workspace, network, volume, config, and compose
operations via the Docker Python SDK and docker-compose CLI.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import os
import re
import shutil
import stat
import subprocess
import tarfile
import time
import threading
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, localcontext
from pathlib import Path
from typing import Any, Callable, Protocol, Iterator, Sequence

import aiohttp

from node_agent.security.network_policy import validate_trusted_download_url

try:
    import pwd
except ImportError:  # pragma: no cover - Windows 无 pwd
    pwd = None

from utils.logger import logger
from utils.security import (
    SecurityError,
    data_root,
    docker_registry_allowed,
    safe_data_dir,
    validate_docker_bind_mounts,
    validate_docker_isolation_options,
    validate_docker_privileged,
    validate_docker_volume_driver_opts,
)

try:
    import yaml
except Exception:
    yaml = None

try:
    import docker
    from docker.errors import APIError, DockerException, ImageNotFound, NotFound
except Exception:
    docker = None
    APIError = DockerException = ImageNotFound = NotFound = Exception


_READ_OPERATIONS = {"list", "inspect", "history", "stats", "logs", "info", "df", "version", "events", "get", "validate"}
_RESOURCE_FLAGS = {
    "image": "docker_image_manage",
    "container": "docker_container_manage",
    "workspace": "docker_container_manage",
    "network": "docker_network_manage",
    "volume": "docker_volume_manage",
    "config": "docker_config_manage",
    "compose": "docker_compose_manage",
}
_DAEMON_CONFIG_PATH = Path("/etc/docker/daemon.json")


def _docker_auth_config_path() -> Path:
    """返回 Docker 登录配置路径；净化环境缺 HOME 时退回节点数据目录。"""
    try:
        return Path.home() / ".docker" / "config.json"
    except RuntimeError:
        return data_root() / "docker" / "config.json"


_DOCKER_AUTH_CONFIG_PATH = _docker_auth_config_path()
_REGISTRY_SYNC_STATE_FILE = "registry_sync_state.json"
_COMPOSE_BASE_DIR = Path("data/docker_compose")
_COMPOSE_READ_OPERATIONS = {"list", "ps", "logs", "config"}
_COMPOSE_STATUS_COUNT_RE = re.compile(r"([A-Za-z_-]+)\((\d+)\)")
_COMPOSE_PROJECT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_MAX_COMPOSE_CONTENT_BYTES = 512 * 1024
_DOCKER_INT64_MAX = (1 << 63) - 1
_STRUCT_SAFE_INTEGER_MAX = (1 << 53) - 1
_DOCKER_MEMORY_UNITS = {"": 1, "b": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}
_MEMORY_TEXT = re.compile(r"([+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)([bBkKmMgG]?[bB]?)\Z")


@dataclass(frozen=True)
class _ComposeTarget:
    project: str
    working_dir: Path
    compose_file: Path
    config_files: tuple[Path, ...]
    managed: bool
#: 仍占用运行资源、可以采集 stats 的容器状态。paused 仍持有 CPU/内存配额，
#: 与面板的资源占用口径保持一致。
_STATS_SAMPLE_STATUSES = frozenset({"running", "paused"})
#: 本系统构建的临时镜像统一带该标签，裁剪时据此过滤，避免误删运维镜像。
#: 标签必须保持中性：宿主不识别任何具体插件/领域的镜像命名。
EPHEMERAL_IMAGE_LABEL = "sm.ephemeral"
_MAX_CODE_ARCHIVE_BYTES = 10 * 1024 * 1024 * 1024
#: 代码归档解压总量上限（按实际写盘字节累计）。压缩包本身另有
#: ``_MAX_CODE_ARCHIVE_BYTES`` 限制，此处额外约束解压后的膨胀倍数。
MAX_CODE_ARCHIVE_TOTAL_BYTES = _MAX_CODE_ARCHIVE_BYTES * 2
_MAX_DATASET_VERSIONS = 16
# 不设数据集文件数上限：CV 等散图数据集动辄数万个小文件。同时打开的文件
# 句柄由 _DATASET_DOWNLOAD_CONCURRENCY 约束，容量由 Panel 侧存储配额管理。
_MAX_DATASET_BYTES = 100 * 1024 * 1024 * 1024
_DATASET_DOWNLOAD_CONCURRENCY = 8
_DATASET_DOWNLOAD_MAX_RETRIES = 5
_DATASET_DOWNLOAD_CHUNK_BYTES = 1024 * 1024
_MANAGED_WORKSPACE_FIELDS = frozenset({'workspace_id', 'writable_directories'})
_CODE_REF_FIELDS = frozenset({
    'snapshot_id', 'object_key', 'content_hash', 'archive_format',
    'commit_sha', 'presigned_url',
})
_DATASET_REF_REQUIRED_FIELDS = frozenset({'version_id', 'content_hash'})
_DATASET_REF_FIELDS = frozenset({'version_id', 'content_hash', 'files', 'archive_format', 'volumes'})
_DATASET_FILE_FIELDS = frozenset({'path', 'sha256', 'size_bytes', 'presigned_url'})
_DATASET_VOLUME_FIELDS = frozenset({'volume_index', 'object_key_hint', 'size_bytes', 'sha256', 'presigned_url'})


def _managed_workspace_root() -> Path:
    """返回节点本地拥有并可写的通用托管工作区根目录。"""
    return safe_data_dir('managed_workloads', create=True)


def _read_json_object(path: Path, description: str) -> dict[str, Any]:
    """读取 JSON 对象，拒绝以空配置覆盖损坏的 Docker 配置。"""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError as exc:
        raise ValueError(f"{description} JSON 格式无效") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{description} 必须是 JSON 对象")
    return value


def _atomic_write_json(path: Path, value: dict[str, Any], *, mode: int | None = None) -> None:
    """以原子替换方式写入 JSON，避免进程中断留下半个配置文件。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary_path.open("w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            os.chmod(temporary_path, mode)
        elif path.exists():
            os.chmod(temporary_path, path.stat().st_mode & 0o777)
        os.replace(temporary_path, path)
    finally:
        temporary_path.unlink(missing_ok=True)


def _registry_sync_state_path() -> Path:
    return safe_data_dir("docker", create=True) / _REGISTRY_SYNC_STATE_FILE


def _managed_registry_entries(state: dict[str, Any]) -> tuple[set[str], set[str]]:
    def as_string_set(value: object) -> set[str]:
        if not isinstance(value, list):
            return set()
        return {item.strip() for item in value if isinstance(item, str) and item.strip()}

    return (
        as_string_set(state.get("managed_insecure_registries")),
        as_string_set(state.get("managed_auth_keys")),
    )


class _DockerLogStream(Protocol):
    def __iter__(self) -> Iterator[bytes]: ...

    def close(self) -> None: ...


class _DockerLogContainer(Protocol):
    """声明 Docker SDK 容器日志读取所需的最小接口。"""

    def logs(
        self,
        *,
        stdout: bool,
        stderr: bool,
        tail: str | int,
        timestamps: bool,
        stream: bool = False,
        follow: bool = False,
    ) -> bytes | _DockerLogStream:
        """读取容器日志字节。"""


_FORMAL_DOCKER_CREATE_LOCK = threading.Lock()
_GUARDED_DOCKER_PREPARING: set[str] = set()


class DockerService:
    def __init__(self, ws, safe_config_getter: Callable[[], dict] | None = None, *,
                 host_config_getter: Callable[[], dict] | None = None):
        self._ws = ws
        self._safe_config_getter = safe_config_getter
        self._host_config_getter = host_config_getter
        self._client: Any = None

    async def handle(self, resource: str, operation: str, payload: dict) -> None:
        payload = payload if isinstance(payload, dict) else {}
        resource = str(resource or payload.get("resource") or "").strip().lower()
        operation = str(operation or payload.get("operation") or "").strip().lower()
        guarded_preparing = None
        try:
            if not self._safe_enabled("docker_manager", False):
                return await self._send_error(payload, resource, operation, "Docker管理未启用")
            read_op = operation in _READ_OPERATIONS or (
                resource == "compose" and operation in _COMPOSE_READ_OPERATIONS
            )
            if not read_op:
                required_flag = _RESOURCE_FLAGS.get(resource)
                if required_flag and not self._safe_enabled(required_flag, False):
                    return await self._send_error(payload, resource, operation, "该Docker写操作未启用")
            if resource == 'container' and operation == 'create':
                if payload.get("guarded_input_refs"):
                    _root, binding=self._guarded_input_binding(payload)
                    job=binding["job_id"]
                    with _FORMAL_DOCKER_CREATE_LOCK:
                        if job in _GUARDED_DOCKER_PREPARING:
                            raise SecurityError("guarded Docker input preparation already in progress")
                        _GUARDED_DOCKER_PREPARING.add(job)
                        guarded_preparing=job
                self._validate_container_mount_request(payload)
                self._prepare_managed_runtime(payload)
                await self._prepare_managed_code(payload)
                await self._prepare_managed_datasets(payload)
                await self._prepare_managed_input_files(payload)
            if resource == 'workspace' and operation == 'collect':
                result = await self._collect_managed_files(payload)
            else:
                result = await asyncio.to_thread(self._execute, resource, operation, payload)
            await self._send_success(payload, resource, operation, result)
        except Exception as e:
            logger.error(f"Docker管理操作失败: {resource}.{operation}: {e}")
            await self._send_error(payload, resource, operation, str(e))
        finally:
            if guarded_preparing is not None:
                with _FORMAL_DOCKER_CREATE_LOCK:
                    _GUARDED_DOCKER_PREPARING.discard(guarded_preparing)

    def _guarded_input_binding(self,payload):
        from node_agent.plugins.runtime_port import _resolve_data_root
        from node_agent.plugins.docker_log_policy import formal_labels
        binding=payload.get("guarded_input_binding")
        labels=payload.get("labels")
        if (type(binding) is not dict or set(binding)!={"node_uuid","job_id","project_id","exec_handle_id","attempt_generation"}
                or not formal_labels(labels) or self._host_config_getter is None):
            raise SecurityError("guarded Docker input requires exact host dispatch binding")
        config=self._host_config_getter()
        server=config.get("server") if isinstance(config,dict) else None
        node_uuid=server.get("node_uuid") if isinstance(server,dict) else None
        if (type(node_uuid) is not str or str(uuid.UUID(node_uuid))!=node_uuid
                or binding["node_uuid"]!=node_uuid
                or binding["job_id"]!=labels.get("sm.training.job_id")
                or binding["project_id"]!=labels.get("sm.training.project_id")
                or binding["exec_handle_id"]!=labels.get("sm.training.exec_handle_id")
                or self._workspace_id(payload)!=binding["job_id"]
                or type(binding["attempt_generation"]) is not int or not 1<=binding["attempt_generation"]<=2**53-1
                or labels.get("sm.training.attempt_generation")!=str(binding["attempt_generation"])):
            raise SecurityError("guarded Docker input execution differs from managed container")
        mounts=payload.get("mounts")
        if (not isinstance(mounts,list) or len([m for m in mounts if isinstance(m,dict)
                and m.get("target")=="/workspace/inputs" and m.get("source")=="inputs"
                and m.get("type")=="managed_workspace" and m.get("mode")=="ro"])!=1):
            raise SecurityError("guarded Docker input mount must be read-only")
        root=_resolve_data_root(self._host_config_getter).resolve()/".host_state"/"training-runner-docker"
        return root,binding

    async def _prepare_managed_input_files(self, payload: dict[str, object]) -> None:
        files = payload.get('input_file_refs', [])
        guarded = payload.get('guarded_input_refs', [])
        if not files and not guarded:
            if 'guarded_input_binding' in payload:
                raise SecurityError("unexpected guarded Docker input binding")
            return
        from node_agent.services.workload_files import download_workload_files

        target = _managed_workspace_root() / self._workspace_id(payload) / 'inputs'
        if guarded:
            from node_agent.plugins.guarded_artifact_input import split_input_refs,promote_inputs
            if type(files) is not list or type(guarded) is not list:
                raise SecurityError("invalid Docker input lists")
            legacy,selected=split_input_refs(files+guarded)
            if legacy!=files or selected!=guarded:
                raise SecurityError("guarded Docker input descriptors cannot use legacy delivery")
            root,binding=self._guarded_input_binding(payload)
            def quota_check(size):
                # Destination copy consumes space in addition to private staging.
                from node_agent.services.system_storage.data_root import QuotaGuard
                config=self._host_config_getter()
                runtime=config.get("plugin_runtime") or {}
                guard=QuotaGuard(root=root.parent.parent,quota_bytes=int(runtime.get("node_quota_gb") or 0)*1024**3,
                    min_free_percent=int(runtime.get("min_free_percent") or 0))
                free=shutil.disk_usage(target.parent).free
                if not guard.check(size).get("allowed") or free<size+128*1024**2:
                    raise SecurityError("insufficient disk capacity for guarded Docker input")
            await asyncio.to_thread(promote_inputs,root,"training-runner-docker",
                binding["node_uuid"],binding["job_id"],binding["project_id"],binding["exec_handle_id"],
                binding["attempt_generation"],target,selected,quota_check=quota_check)
        if files:
            await download_workload_files(target, files, config_getter=self._safe_config)
        await asyncio.to_thread(self._secure_dataset_tree, target, str(payload.get('user') or ''))

    async def _collect_managed_files(self, payload: dict[str, object]) -> dict:
        from node_agent.services.workload_files import upload_workload_files

        if set(payload) - {'request_id', 'workspace_id', 'directory', 'files'}:
            raise SecurityError('工作区收集请求包含未知字段')
        workspace_id = self._validate_workspace_id(payload.get('workspace_id'))
        directory = self._validate_workspace_id(payload.get('directory'))
        base = _managed_workspace_root() / workspace_id
        if base.is_symlink():
            raise SecurityError('工作区目录非法')
        return {'receipts': await upload_workload_files(base, payload.get('files'), directory=directory,
                                                        config_getter=self._safe_config)}

    async def _prepare_managed_code(self, payload: dict[str, object]) -> None:
        """下载、校验并安全解包受控工作区代码快照。"""
        raw_ref = payload.get('code_repo_ref')
        if raw_ref in (None, {}):
            return
        if not isinstance(raw_ref, dict) or set(raw_ref) - _CODE_REF_FIELDS:
            raise SecurityError('code_repo_ref 包含未知字段或不是对象')
        snapshot_id = self._validate_workspace_id(raw_ref.get('snapshot_id'))
        content_hash = str(raw_ref.get('content_hash') or '').strip().lower()
        archive_format = str(raw_ref.get('archive_format') or '').strip().lower()
        presigned_url = str(raw_ref.get('presigned_url') or '').strip()
        if not presigned_url:
            raise SecurityError('code_repo_ref 缺少 snapshot_id 或 presigned_url')
        if len(content_hash) != 64 or any(char not in '0123456789abcdef' for char in content_hash):
            raise SecurityError('code_repo_ref.content_hash 非法')
        if archive_format not in {'tar.gz', 'zip'}:
            raise SecurityError('code_repo_ref.archive_format 非法')
        workspace_id = self._workspace_id(payload)
        safe_url = validate_trusted_download_url(
            presigned_url,
            field='受控代码下载地址',
            config_getter=self._safe_config,
        )
        workspace_dir = _managed_workspace_root() / workspace_id
        code_dir = workspace_dir / 'code'
        staging_dir = workspace_dir / f'.code-{snapshot_id}-{uuid.uuid4().hex}'
        archive_path = workspace_dir / f'.code-{snapshot_id}.archive'
        await asyncio.to_thread(workspace_dir.mkdir, parents=True, exist_ok=True)
        try:
            await self._download_code_archive(safe_url, archive_path, content_hash)
            await asyncio.to_thread(self._extract_code_archive, archive_path, staging_dir, archive_format)
            await asyncio.to_thread(self._replace_code_dir, staging_dir, code_dir)
        finally:
            await asyncio.to_thread(self._remove_path, archive_path)
            if staging_dir.exists():
                await asyncio.to_thread(self._remove_path, staging_dir)

    async def _prepare_managed_datasets(self, payload: dict[str, object]) -> None:
        """物化声明的数据集文件，并以只读目录提供给训练容器。"""
        raw_refs = payload.get('dataset_version_refs')
        if raw_refs in (None, []):
            return
        if not isinstance(raw_refs, list) or len(raw_refs) > _MAX_DATASET_VERSIONS:
            raise SecurityError('dataset_version_refs 必须是有界数组')
        workspace_id = self._workspace_id(payload)
        workspace_dir = _managed_workspace_root() / workspace_id
        datasets_dir = workspace_dir / 'datasets'
        await asyncio.to_thread(datasets_dir.mkdir, parents=True, exist_ok=True)
        seen_versions: set[str] = set()
        total_files = 0
        total_bytes = 0
        for raw_ref in raw_refs:
            if not isinstance(raw_ref, dict) or set(raw_ref) - _DATASET_REF_FIELDS:
                raise SecurityError('dataset_version_ref 包含未知字段或不是对象')
            version_id = self._validate_workspace_id(raw_ref.get('version_id'))
            if version_id in seen_versions:
                raise SecurityError('dataset version_id 重复')
            seen_versions.add(version_id)
            content_hash = self._validate_sha256(raw_ref.get('content_hash'), 'dataset content_hash')
            raw_files = raw_ref.get('files')
            archive_format = str(raw_ref.get('archive_format') or '').strip()
            raw_volumes = raw_ref.get('volumes')
            if archive_format == 'tar':
                if not isinstance(raw_volumes, list):
                    raise SecurityError('dataset volumes 必须是数组')
                staging_dir = datasets_dir / f'.{version_id}-{uuid.uuid4().hex}'
                await asyncio.to_thread(staging_dir.mkdir, parents=True, exist_ok=False)
                try:
                    total_bytes += await self._materialize_dataset_tar(staging_dir, raw_volumes)
                    await asyncio.to_thread(
                        self._write_dataset_metadata,
                        staging_dir,
                        version_id,
                        content_hash,
                        total_files=sum(1 for _ in staging_dir.rglob('*') if _.is_file()),
                    )
                    await asyncio.to_thread(self._secure_dataset_tree, staging_dir, str(payload.get('user') or ''))
                    target_dir = datasets_dir / version_id
                    if target_dir.exists():
                        await asyncio.to_thread(self._remove_path, target_dir)
                    await asyncio.to_thread(os.replace, staging_dir, target_dir)
                finally:
                    if staging_dir.exists():
                        await asyncio.to_thread(self._remove_path, staging_dir)
                continue
            if not isinstance(raw_files, list):
                raise SecurityError('dataset files 必须是数组')
            staging_dir = datasets_dir / f'.{version_id}-{uuid.uuid4().hex}'
            await asyncio.to_thread(staging_dir.mkdir, parents=True, exist_ok=False)
            seen_paths: set[str] = set()
            downloads: list[tuple[str, Path, str, int]] = []
            try:
                for raw_file in raw_files:
                    total_files += 1
                    if not isinstance(raw_file, dict) or set(raw_file) - _DATASET_FILE_FIELDS:
                        raise SecurityError('dataset file 包含未知字段或不是对象')
                    relative_path = self._validate_dataset_relative_path(raw_file.get('path'))
                    normalized_path = relative_path.as_posix()
                    if normalized_path in seen_paths:
                        raise SecurityError('dataset 文件路径重复')
                    seen_paths.add(normalized_path)
                    size_bytes = raw_file.get('size_bytes')
                    if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
                        raise SecurityError('dataset file.size_bytes 非法')
                    total_bytes += size_bytes
                    if total_bytes > _MAX_DATASET_BYTES:
                        raise SecurityError('dataset 总大小超过上限')
                    expected_hash = self._validate_sha256(raw_file.get('sha256'), 'dataset file.sha256')
                    safe_url = validate_trusted_download_url(
                        str(raw_file.get('presigned_url') or '').strip(),
                        field='数据集下载地址',
                        config_getter=self._safe_config,
                    )
                    downloads.append((safe_url, staging_dir / relative_path, expected_hash, size_bytes))
                await self._download_dataset_files(downloads)
                await asyncio.to_thread(
                    self._write_dataset_metadata,
                    staging_dir,
                    version_id,
                    content_hash,
                    total_files=len(raw_files),
                )
                await asyncio.to_thread(self._secure_dataset_tree, staging_dir, str(payload.get('user') or ''))
                target_dir = datasets_dir / version_id
                if target_dir.exists():
                    await asyncio.to_thread(self._remove_path, target_dir)
                await asyncio.to_thread(os.replace, staging_dir, target_dir)
            finally:
                if staging_dir.exists():
                    await asyncio.to_thread(self._remove_path, staging_dir)

    @staticmethod
    def _validate_sha256(value: object, field: str) -> str:
        digest = str(value or '').strip().lower()
        if len(digest) != 64 or any(char not in '0123456789abcdef' for char in digest):
            raise SecurityError(f'{field} 非法')
        return digest

    @staticmethod
    def _validate_dataset_relative_path(value: object) -> Path:
        text = str(value or '').strip().replace('\\', '/')
        path = Path(text)
        if (
            not text
            or len(text) > 500
            or path.is_absolute()
            or any(part in {'', '.', '..'} for part in path.parts)
        ):
            raise SecurityError('dataset 文件路径非法')
        return path

    async def _materialize_dataset_tar(
        self,
        staging_dir: Path,
        raw_volumes: list[object],
    ) -> int:
        """下载 tar 分卷并安全解包到暂存目录。

        分卷由 Panel 侧打包，节点只做下载与解包。解包必须防路径穿越与符号
        链接逃逸：数据集内容来自用户上传，不能假定成员名可信。

        Args:
            staging_dir: 目标暂存目录。
            raw_volumes: 分卷声明列表。

        Returns:
            累计下载的字节数。

        Raises:
            SecurityError: 分卷声明非法或成员路径越界。
        """
        total = 0
        for raw_volume in raw_volumes:
            if not isinstance(raw_volume, dict) or set(raw_volume) - _DATASET_VOLUME_FIELDS:
                raise SecurityError('dataset volume 包含未知字段或不是对象')
            size_bytes = raw_volume.get('size_bytes')
            if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
                raise SecurityError('dataset volume.size_bytes 非法')
            expected_hash = self._validate_sha256(raw_volume.get('sha256'), 'dataset volume.sha256')
            safe_url = validate_trusted_download_url(
                str(raw_volume.get('presigned_url') or '').strip(),
                field='数据集分卷下载地址',
                config_getter=self._safe_config,
            )
            archive_path = staging_dir / f'.volume-{int(raw_volume.get("volume_index") or 0):05d}.tar'
            await asyncio.to_thread(archive_path.parent.mkdir, parents=True, exist_ok=True)
            await self._download_dataset_file(safe_url, archive_path, expected_hash, size_bytes)
            total += size_bytes
            await asyncio.to_thread(self._extract_dataset_tar, archive_path, staging_dir)
            await asyncio.to_thread(archive_path.unlink, missing_ok=True)
        return total

    @staticmethod
    def _extract_dataset_tar(archive_path: Path, destination: Path) -> None:
        """安全解包数据集 tar 分卷。

        Args:
            archive_path: 分卷路径。
            destination: 解包目标目录。

        Raises:
            SecurityError: 成员路径越界或含链接。
        """
        root = destination.resolve()
        with tarfile.open(archive_path, mode='r:') as archive:
            for member in archive.getmembers():
                if not member.isfile():
                    # 数据集只允许普通文件；符号链接、目录项与设备文件一律拒绝，
                    # 否则可借链接指向宿主任意路径。
                    continue
                text = str(member.name or '').strip().replace('\\', '/')
                target = (destination / text).resolve()
                if not text or text.startswith('/') or root not in target.parents:
                    raise SecurityError(f'数据集分卷成员路径非法: {member.name}')
                target.parent.mkdir(parents=True, exist_ok=True)
                handle = archive.extractfile(member)
                if handle is None:
                    continue
                with target.open('wb') as sink:
                    for block in iter(lambda: handle.read(1024 * 1024), b''):
                        sink.write(block)

    async def _download_dataset_files(
        self,
        downloads: Sequence[tuple[str, Path, str, int]],
    ) -> None:
        """并发下载数据集文件，带重试与断点续传。

        散图数据集有数万个小文件，串行下载会把总耗时拉到不可接受；同时全开
        又会耗尽文件句柄与连接。这里用固定并发池加信号量约束，失败按指数
        退避重试，中断后已完成的文件（.part 落盘且校验通过）直接复用。

        Args:
            downloads: (下载地址, 目标路径, 期望 SHA-256, 期望大小) 列表。

        Raises:
            SecurityError: 任一文件校验失败。
            RuntimeError: 重试耗尽仍失败。
        """
        if not downloads:
            return
        semaphore = asyncio.Semaphore(_DATASET_DOWNLOAD_CONCURRENCY)

        async def _run(item: tuple[str, Path, str, int]) -> None:
            url, target, expected_hash, expected_size = item
            await asyncio.to_thread(target.parent.mkdir, parents=True, exist_ok=True)
            async with semaphore:
                await self._download_dataset_file(url, target, expected_hash, expected_size)

        results = await asyncio.gather(
            *(_run(item) for item in downloads),
            return_exceptions=True,
        )
        failures = [item for item in results if isinstance(item, BaseException)]
        if failures:
            first = failures[0]
            if isinstance(first, SecurityError):
                raise first
            raise RuntimeError(f'数据集文件下载失败: {first}') from first

    async def _download_dataset_file(
        self,
        url: str,
        target: Path,
        expected_hash: str,
        expected_size: int,
    ) -> None:
        """下载单个数据集文件，支持断点续传与自动重试。

        Args:
            url: 预签名下载地址。
            target: 目标文件路径。
            expected_hash: 期望的 SHA-256。
            expected_size: 期望的字节数。

        Raises:
            SecurityError: 大小或摘要与声明不一致。
            RuntimeError: 重试次数耗尽。
        """
        temporary_path = target.with_name(f'.{target.name}.part')
        last_error: BaseException | None = None
        for attempt in range(_DATASET_DOWNLOAD_MAX_RETRIES + 1):
            try:
                await self._download_dataset_attempt(
                    url, temporary_path, expected_hash, expected_size,
                )
                await asyncio.to_thread(os.replace, temporary_path, target)
                return
            except SecurityError:
                # 大小或摘要不符说明内容有问题，重试无意义。
                await asyncio.to_thread(temporary_path.unlink, missing_ok=True)
                raise
            except Exception as exc:  # noqa: BLE001 - 网络类错误统一重试
                last_error = exc
                if attempt >= _DATASET_DOWNLOAD_MAX_RETRIES:
                    break
                await asyncio.sleep(min(2 ** attempt, 30))
        await asyncio.to_thread(temporary_path.unlink, missing_ok=True)
        raise RuntimeError(f'数据集文件下载失败: {last_error}') from last_error

    async def _download_dataset_attempt(
        self,
        url: str,
        temporary_path: Path,
        expected_hash: str,
        expected_size: int,
    ) -> None:
        """执行一次下载尝试，从已有 .part 长度续传。

        Args:
            url: 预签名下载地址。
            temporary_path: 临时文件路径，已存在的部分内容会被续用。
            expected_hash: 期望的 SHA-256。
            expected_size: 期望的字节数。

        Raises:
            SecurityError: 大小或摘要与声明不一致。
            RuntimeError: HTTP 状态非 200/206。
        """
        resume_from = await asyncio.to_thread(
            lambda: temporary_path.stat().st_size if temporary_path.exists() else 0,
        )
        if expected_size and resume_from > expected_size:
            resume_from = 0
            await asyncio.to_thread(temporary_path.unlink, missing_ok=True)
        if expected_size and resume_from == expected_size:
            # 上次已完整落盘但未及重命名：直接校验复用。
            digest = await asyncio.to_thread(self._sha256_file, temporary_path)
            if digest == expected_hash:
                return
            resume_from = 0
            await asyncio.to_thread(temporary_path.unlink, missing_ok=True)

        headers = {'Range': f'bytes={resume_from}-'} if resume_from else {}
        timeout = aiohttp.ClientTimeout(total=1800, connect=20, sock_read=120)
        total_size = resume_from
        digest = hashlib.sha256()
        if resume_from:
            digest = await asyncio.to_thread(self._sha256_prefix, temporary_path, resume_from)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url, headers=headers, allow_redirects=False) as response:
                if response.status not in (200, 206):
                    raise RuntimeError(f'数据集文件下载失败: HTTP {response.status}')
                if resume_from and response.status == 206:
                    mode = 'ab'
                else:
                    # 服务端不支持 Range 时从头写。
                    mode = 'wb'
                    total_size = 0
                    digest = hashlib.sha256()
                with temporary_path.open(mode) as handle:
                    async for chunk in response.content.iter_chunked(_DATASET_DOWNLOAD_CHUNK_BYTES):
                        total_size += len(chunk)
                        if expected_size and total_size > expected_size:
                            raise SecurityError('dataset 文件大小超过声明值')
                        digest.update(chunk)
                        handle.write(chunk)
        if expected_size and total_size != expected_size:
            raise SecurityError('dataset 文件大小与声明不一致')
        if digest.hexdigest() != expected_hash:
            raise SecurityError('dataset 文件 SHA-256 校验失败')

    @staticmethod
    def _sha256_file(path: Path) -> str:
        """计算文件完整摘要。

        Args:
            path: 文件路径。

        Returns:
            十六进制 SHA-256。
        """
        digest = hashlib.sha256()
        with path.open('rb') as handle:
            for block in iter(lambda: handle.read(_DATASET_DOWNLOAD_CHUNK_BYTES), b''):
                digest.update(block)
        return digest.hexdigest()

    @staticmethod
    def _sha256_prefix(path: Path, length: int) -> 'hashlib._Hash':
        """计算文件前 N 字节的摘要，用于续传后拼接。

        Args:
            path: 文件路径。
            length: 需要纳入摘要的前缀长度。

        Returns:
            已完成前缀更新的摘要对象。
        """
        digest = hashlib.sha256()
        remaining = length
        with path.open('rb') as handle:
            while remaining > 0:
                block = handle.read(min(_DATASET_DOWNLOAD_CHUNK_BYTES, remaining))
                if not block:
                    break
                digest.update(block)
                remaining -= len(block)
        return digest

    @staticmethod
    def _write_dataset_metadata(
        directory: Path,
        version_id: str,
        content_hash: str,
        *,
        total_files: int,
    ) -> None:
        _atomic_write_json(directory / '.tenon-dataset.json', {
            'version_id': version_id,
            'content_hash': content_hash,
            'total_files': total_files,
        }, mode=0o440)

    def _secure_dataset_tree(self, directory: Path, user: str) -> None:
        identity = self._local_user_identity(user)
        for path in (directory, *directory.rglob('*')):
            if identity is not None and os.name != 'nt':
                if os.geteuid() == 0 or identity != (os.geteuid(), os.getegid()):
                    os.chown(path, identity[0], identity[1])
            path.chmod(0o550 if path.is_dir() else 0o440)

    def _prepare_managed_runtime(self, payload: dict[str, object]) -> None:
        """按通用工作区契约准备可写目录与非 root 运行身份。"""
        raw_workspace = payload.get('managed_workspace')
        if raw_workspace in (None, {}):
            return
        if not isinstance(raw_workspace, dict) or set(raw_workspace) - _MANAGED_WORKSPACE_FIELDS:
            raise SecurityError('managed_workspace 包含未知字段或不是对象')
        workspace_id = self._workspace_id(payload)
        raw_directories = raw_workspace.get('writable_directories') or []
        if not isinstance(raw_directories, list) or len(raw_directories) > 16:
            raise SecurityError('managed_workspace.writable_directories 非法')
        writable_directories = [
            _managed_workspace_root() / workspace_id
            / self._validate_workspace_relative_path(value, allow_root=True)
            for value in raw_directories
        ]
        for directory in writable_directories:
            directory.mkdir(parents=True, exist_ok=True)
        requested_user = str(payload.get('user') or '').strip()
        identity = self._local_user_identity(requested_user)
        if identity is not None and os.name != 'nt':
            user_id, group_id = identity
            try:
                for directory in writable_directories:
                    os.chown(directory, user_id, group_id)
            except PermissionError:
                current_user_id = os.geteuid()
                current_group_id = os.getegid()
                if current_user_id == 0:
                    raise
                payload['user'] = f'{current_user_id}:{current_group_id}'
        for directory in writable_directories:
            directory.chmod(0o700)

    @staticmethod
    def _local_user_identity(user: str) -> tuple[int, int] | None:
        """把 Docker 用户声明解析为节点本地 UID/GID。"""
        normalized = str(user or '').strip()
        if not normalized or os.name == 'nt':
            return None
        user_part, separator, group_part = normalized.partition(':')
        if user_part.isdigit():
            user_id = int(user_part)
            group_id = int(group_part) if separator and group_part.isdigit() else user_id
            return user_id, group_id
        if pwd is None:
            return None
        try:
            record = pwd.getpwnam(user_part)
        except KeyError:
            return None
        group_id = int(group_part) if separator and group_part.isdigit() else int(record.pw_gid)
        return int(record.pw_uid), group_id

    def _workspace_id(self, payload: dict[str, object]) -> str:
        """从受签名通用工作区契约中读取并校验工作区标识。"""
        raw_workspace = payload.get('managed_workspace')
        if not isinstance(raw_workspace, dict):
            raise SecurityError('代码交付缺少 managed_workspace')
        return self._validate_workspace_id(raw_workspace.get('workspace_id'))

    @staticmethod
    def _validate_workspace_relative_path(value: object, *, allow_root: bool = False) -> Path:
        """校验工作区内相对目录，拒绝绝对路径与路径穿越。

        Args:
            value: 待校验的相对路径。
            allow_root: 允许 ``""`` 表示工作区根目录本身。仅用于把工作区根挂到
                容器 ``/workspace``（镜像自带的该目录归 root，容器以非 root
                运行时无法在其中创建 outputs 等子目录）。

        Returns:
            规范化后的相对路径。

        Raises:
            SecurityError: 路径非法或越界。
        """
        text = str(value or '').strip().replace('\\', '/')
        if not text and allow_root:
            return Path('.')
        path = Path(text)
        if (
            not text
            or len(text) > 128
            or path.is_absolute()
            or any(part in {'', '.', '..'} for part in path.parts)
        ):
            raise SecurityError('managed_workspace 可写目录非法')
        return path

    async def _download_code_archive(self, url: str, target: Path, expected_hash: str) -> None:
        """流式下载代码包并验证大小和 SHA-256。"""
        digest = hashlib.sha256()
        total_size = 0
        temporary_path = target.with_suffix('.part')
        self._remove_path(temporary_path)
        timeout = aiohttp.ClientTimeout(total=600, connect=20, sock_read=60)
        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(url, allow_redirects=False) as response:
                    if response.status != 200:
                        raise RuntimeError(f'代码快照下载失败: HTTP {response.status}')
                    with temporary_path.open('wb') as handle:
                        async for chunk in response.content.iter_chunked(1024 * 1024):
                            total_size += len(chunk)
                            if total_size > _MAX_CODE_ARCHIVE_BYTES:
                                raise SecurityError('代码快照超过 10GiB 上限')
                            digest.update(chunk)
                            handle.write(chunk)
            if digest.hexdigest() != expected_hash:
                raise SecurityError('代码快照 SHA-256 校验失败')
            temporary_path.replace(target)
        finally:
            if temporary_path.exists():
                self._remove_path(temporary_path)

    @staticmethod
    def _extract_code_archive(archive_path: Path, destination: Path, archive_format: str) -> None:
        """拒绝路径穿越、链接、特殊文件与超量解压后解包代码归档。

        解压总量按实际写盘字节数累计限制，不信任归档头部声明的
        ``size``/``file_size``；高压缩比归档在超过上限时立即中止，
        防止 Zip/Tar Bomb 打满节点磁盘。
        """
        DockerService._remove_path(destination)
        destination.mkdir(parents=True, exist_ok=True)
        total_written = 0
        if archive_format == 'tar.gz':
            with tarfile.open(archive_path, 'r:gz') as archive:
                members = archive.getmembers()
                for member in members:
                    DockerService._validate_archive_member(destination, member.name)
                    if not (member.isfile() or member.isdir()):
                        raise SecurityError('代码归档不得包含链接或特殊文件')
                for member in members:
                    target = destination / member.name
                    if member.isdir():
                        target.mkdir(parents=True, exist_ok=True)
                        target.chmod(member.mode & 0o777 or 0o755)
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    source = archive.extractfile(member)
                    if source is None:
                        raise SecurityError('代码归档文件内容缺失')
                    with source, target.open('wb') as output:
                        total_written = DockerService._copy_archive_stream(
                            source, output, total_written
                        )
                    target.chmod(member.mode & 0o777 or 0o644)
            return
        with zipfile.ZipFile(archive_path) as archive:
            entries = archive.infolist()
            for entry in entries:
                DockerService._validate_archive_member(destination, entry.filename)
                mode = (entry.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise SecurityError('代码归档不得包含符号链接')
            for entry in entries:
                target = (destination / str(entry.filename).replace('\\', '/')).resolve()
                if entry.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(entry, 'r') as source, target.open('wb') as output:
                    total_written = DockerService._copy_archive_stream(
                        source, output, total_written
                    )

    @staticmethod
    def _copy_archive_stream(source, output, total_written: int) -> int:
        """流式复制归档成员，并按实际写入字节数强制累计上限。"""
        while True:
            chunk = source.read(1024 * 1024)
            if not chunk:
                return total_written
            total_written += len(chunk)
            if total_written > MAX_CODE_ARCHIVE_TOTAL_BYTES:
                raise SecurityError('代码归档解压总大小超过上限，疑似压缩炸弹')
            output.write(chunk)

    @staticmethod
    def _validate_archive_member(destination: Path, member_name: str) -> None:
        """验证归档成员规范化后仍位于目标目录内。"""
        name = str(member_name or '').replace('\\', '/')
        if not name or name.startswith('/') or '\x00' in name:
            raise SecurityError('代码归档包含非法路径')
        target = (destination / name).resolve()
        if target != destination and destination not in target.parents:
            raise SecurityError('代码归档存在路径穿越')

    @staticmethod
    def _replace_code_dir(staging_dir: Path, code_dir: Path) -> None:
        """通过原子替换将已验证代码目录切换为容器挂载源。"""
        DockerService._remove_path(code_dir)
        staging_dir.replace(code_dir)

    @staticmethod
    def _remove_path(path: Path) -> None:
        """删除受控工作区中的临时文件或目录。"""
        try:
            resolved = path.resolve()
        except OSError as exc:
            raise SecurityError('受控工作区路径无法解析') from exc
        base = _managed_workspace_root().resolve()
        if resolved != base and base not in resolved.parents:
            raise SecurityError('受控工作区路径越界')

        def _restore_cleanup_permissions(target: str) -> None:
            """恢复待删条目及其所在子目录的属主写权限。

            只调整 ``resolved`` 内部的父目录；``resolved`` 自身的父目录属于
            调用方共享空间，绝不能因为删除失败而被收窄权限。
            """
            entry = Path(target)
            if not entry.is_symlink():
                try:
                    if entry.is_dir():
                        os.chmod(entry, stat.S_IRWXU)
                    elif entry.exists():
                        os.chmod(entry, stat.S_IRUSR | stat.S_IWUSR)
                except OSError as exc:
                    logger.warning(f"恢复清理目标权限失败 path={target}: {exc}")
            parent = entry.parent
            if parent == resolved or resolved in parent.parents:
                try:
                    os.chmod(parent, stat.S_IRWXU)
                except OSError as exc:
                    logger.warning(f"恢复清理目录权限失败 path={parent}: {exc}")

        def _retry_writable(func, target, _exc_info):
            """只读数据集树删除失败时恢复权限后重试，失败必须上抛。"""
            _restore_cleanup_permissions(str(target))
            try:
                func(target)
            except OSError as exc:
                logger.warning(f"清理受控工作区失败 path={target}: {exc}")
                raise

        if resolved.is_dir():
            shutil.rmtree(resolved, onerror=_retry_writable)
        elif resolved.exists():
            try:
                resolved.unlink()
            except PermissionError:
                _restore_cleanup_permissions(str(resolved))
                resolved.unlink()

    def _execute(self, resource: str, operation: str, payload: dict):
        dispatch = {
            "system": self._system,
            "image": self._image,
            "container": self._container,
            "workspace": self._workspace,
            "network": self._network,
            "volume": self._volume,
            "config": self._config,
            "compose": self._compose,
        }
        handler = dispatch.get(resource)
        if handler is None:
            raise ValueError("不支持的Docker资源")
        return handler(operation, payload)

    def _docker_client(self):
        if docker is None:
            raise RuntimeError("未安装docker Python SDK，请执行 pip install docker")
        if self._client is None:
            self._client = docker.from_env()
            self._client.ping()
        return self._client

    def _api(self):
        return self._docker_client().api

    def _system(self, operation: str, payload: dict):
        client = self._docker_client()
        if operation == "info":
            return self._json_safe(client.info())
        if operation == "df":
            return self._json_safe(self._api().df())
        if operation == "prune_ephemeral_images":
            return self._prune_ephemeral_images(payload)
        if operation == "version":
            return self._json_safe(client.version())
        if operation == "build_prune":
            # 只裁剪构建缓存，不触碰镜像与容器；保留体积由面板按设置下发。
            keep_gb = self._coerce_int(payload.get("keep_storage_gb"), 20, 0, 4096)
            keep_bytes = keep_gb * 1024 ** 3
            current = self._api().df()
            cache_entries = current.get("BuildCache") or []
            reclaimable = sum(
                int(entry.get("Size") or 0)
                for entry in cache_entries
                if isinstance(entry, dict) and not entry.get("InUse")
            )
            if reclaimable <= keep_bytes:
                return {
                    "pruned": {},
                    "keep_storage_gb": keep_gb,
                    "reclaimable_bytes": reclaimable,
                    "skipped": True,
                }
            # keep_storage 必须真的传给 SDK：只算不传等于没保留量约束，
            # 会把本应保留的近期缓存一并清掉。
            result = self._api().prune_builds(all=False, keep_storage=keep_bytes)
            return {
                "pruned": self._json_safe(result),
                "keep_storage_gb": keep_gb,
                "keep_storage_bytes": keep_bytes,
                "reclaimable_bytes": reclaimable,
                "skipped": False,
            }
        if operation == "events":
            since = payload.get("since") or int(time.time()) - self._coerce_int(payload.get("window"), 300, 1, 86400)
            until = payload.get("until") or int(time.time())
            filters = payload.get("filters") if isinstance(payload.get("filters"), dict) else None
            events = self._api().events(since=since, until=until, filters=filters, decode=True)
            limit = self._coerce_int(payload.get("limit"), 100, 1, 500)
            return [event for _, event in zip(range(limit), events)]
        raise ValueError("不支持的Docker系统操作")

    def _prune_ephemeral_images(self, payload: dict) -> dict:
        """只删除带本系统临时标签且无容器引用的镜像。

        绝不调用 ``client.images.prune()``：那个接口按"未被引用"批量删除，
        会连带删掉运维手动构建或尚未部署的镜像。这里逐条检查标签与容器引用。
        """
        client = self._docker_client()
        removed: list[str] = []
        skipped_in_use = 0
        skipped_unlabeled = 0
        for image in client.images.list():
            labels = image.labels or {}
            if labels.get(EPHEMERAL_IMAGE_LABEL) != "true":
                skipped_unlabeled += 1
                continue
            if image.attrs.get("Containers"):
                skipped_in_use += 1
                continue
            try:
                client.images.remove(image=image.id, force=False, noprune=True)
                removed.append(image.id[:19])
            except Exception as exc:  # noqa: BLE001 - 单镜像失败不影响其余
                skipped_in_use += 1
                logger.warning(f"删除临时镜像失败 {image.id[:19]}: {exc}")
        return {
            "removed": removed,
            "removed_count": len(removed),
            "skipped_in_use": skipped_in_use,
            "skipped_unlabeled": skipped_unlabeled,
            "label": EPHEMERAL_IMAGE_LABEL,
        }

    def _image(self, operation: str, payload: dict):
        client = self._docker_client()
        if operation == "list":
            return [self._image_summary(img) for img in client.images.list(all=self._coerce_bool(payload.get("all"), False))]
        if operation == "inspect":
            return self._json_safe(client.images.get(self._required(payload, "image", "image_id", "id")).attrs)
        if operation == "history":
            return self._json_safe(self._api().history(self._required(payload, "image", "image_id", "id")))
        if operation == "pull":
            repository = self._required(payload, "repository", "image")
            self._validate_image_registry(repository)
            tag = payload.get("tag") or "latest"
            registry_auth = payload.get("registry_auth") if isinstance(payload.get("registry_auth"), dict) else None
            kwargs = {}
            if registry_auth:
                kwargs["auth_config"] = registry_auth
            img = client.images.pull(repository, tag=tag, **kwargs)
            return self._image_summary(img)
        if operation == "build":
            return self._build_image(payload)
        if operation == "remove":
            result = client.images.remove(
                image=self._required(payload, "image", "image_id", "id"),
                force=self._coerce_bool(payload.get("force"), False),
                noprune=self._coerce_bool(payload.get("noprune"), False),
            )
            return self._json_safe(result)
        if operation == "tag":
            img = client.images.get(self._required(payload, "image", "image_id", "id"))
            repository = self._required(payload, "repository")
            tag = payload.get("tag") or "latest"
            return {"tagged": bool(img.tag(repository, tag=tag, force=self._coerce_bool(payload.get("force"), False)))}
        if operation == "prune":
            filters = payload.get("filters") if isinstance(payload.get("filters"), dict) else None
            return self._json_safe(client.images.prune(filters=filters))
        raise ValueError("不支持的Docker镜像操作")

    def _container(self, operation: str, payload: dict):
        client = self._docker_client()
        if operation == "list":
            containers = client.containers.list(
                all=self._coerce_bool(payload.get("all"), True),
                filters=payload.get("filters") if isinstance(payload.get("filters"), dict) else None,
            )
            return [self._container_summary(c) for c in containers]
        if operation == "inspect":
            return self._json_safe(self._get_container(payload).attrs)
        if operation == "stats":
            if self._coerce_bool(payload.get("batch"), False):
                return self._container_stats_batch(client=client, payload=payload)
            return self._json_safe(self._get_container(payload).stats(stream=False))
        if operation == "logs":
            container = self._get_container(payload)
            if any(
                field in payload
                for field in ("stdout_offset", "stderr_offset", "stream", "since_offset")
            ):
                return self._container_log_delta(container, payload)
            return container.logs(
                stdout=self._coerce_bool(payload.get("stdout"), True),
                stderr=self._coerce_bool(payload.get("stderr"), True),
                tail=self._coerce_int(payload.get("tail"), 200, 1, 5000),
                timestamps=self._coerce_bool(payload.get("timestamps"), False),
            ).decode("utf-8", errors="replace")
        if operation == "create":
            self._validate_container_mount_request(payload)
            kwargs = self._container_create_kwargs(payload)
            self._validate_container_safety(
                kwargs,
                has_managed_workspace=isinstance(
                    payload.get("managed_workspace"),
                    dict,
                ),
            )
            self._ensure_container_image(client, kwargs["image"], payload)
            from node_agent.plugins.docker_log_policy import formal_labels, MAX_MANAGED_CONTAINERS, OWNER
            if formal_labels(kwargs.get("labels")):
                # Serialize exact managed formal workload admission. Existing
                # retained containers count against the total bounded budget
                # until their ACKed terminal cleanup removes them.
                with _FORMAL_DOCKER_CREATE_LOCK:
                    if payload.get("guarded_input_refs"):
                        from node_agent.plugins.guarded_artifact_input import staged_project
                        root,binding=self._guarded_input_binding(payload)
                        project=staged_project(root,"training-runner-docker",binding["node_uuid"],
                            binding["job_id"],binding["exec_handle_id"],binding["attempt_generation"])
                        if project!=binding["project_id"]:
                            raise SecurityError("guarded Docker input staging admission changed")
                        # Validate the actual normalized Engine bind mapping,
                        # not just the pre-merge human-facing mounts list.
                        source=str(self._resolve_managed_mount_source(payload,"inputs"))
                        volumes=kwargs.get("volumes")
                        if (not isinstance(volumes,dict) or volumes.get(source)!={"bind":"/workspace/inputs","mode":"ro"}
                                or sum(1 for v in volumes.values() if isinstance(v,dict)
                                       and v.get("bind")=="/workspace/inputs")!=1):
                            raise SecurityError("guarded Docker input final read-only mount mismatch")
                        # Refuse another bind of the same managed directory or
                        # a child at a different target; it would bypass ro.
                        for path,bind in volumes.items():
                            if path==source:continue
                            path=Path(str(path))
                            if path.is_absolute() and Path(source) in path.parents:
                                raise SecurityError("guarded Docker input descendant bind forbidden")
                            if path.is_absolute() and path in Path(source).parents:
                                if path!=Path(source).parent or bind!={"bind":"/workspace","mode":"rw"}:
                                    raise SecurityError("guarded Docker input overlapping mount forbidden")
                    retained = client.containers.list(all=True, filters={"label": [
                        "sm.training.plugin=" + OWNER, "sm.training.exec_handle_id",
                    ]})
                    if len(retained) >= MAX_MANAGED_CONTAINERS:
                        raise SecurityError("managed Docker log/container budget exhausted")
                    container = client.containers.create(**kwargs)
            else:
                container = client.containers.create(**kwargs)
            return self._container_summary(container)
        if operation == "start":
            container = self._get_container(payload)
            container.start()
            container.reload()
            return self._container_summary(container)
        if operation == "stop":
            container = self._get_container(payload)
            container.stop(timeout=self._coerce_int(payload.get("timeout"), 10, 0, 300))
            container.reload()
            return self._container_summary(container)
        if operation == "restart":
            container = self._get_container(payload)
            container.restart(timeout=self._coerce_int(payload.get("timeout"), 10, 0, 300))
            container.reload()
            return self._container_summary(container)
        if operation == "kill":
            container = self._get_container(payload)
            container.kill(signal=payload.get("signal"))
            container.reload()
            return self._container_summary(container)
        if operation == "pause":
            container = self._get_container(payload)
            container.pause()
            container.reload()
            return self._container_summary(container)
        if operation == "unpause":
            container = self._get_container(payload)
            container.unpause()
            container.reload()
            return self._container_summary(container)
        if operation == "remove":
            container = self._get_container(payload)
            container_id = container.id
            container.remove(
                force=self._coerce_bool(payload.get("force"), False),
                v=self._coerce_bool(payload.get("volumes"), False),
            )
            return {"container": container_id, "removed": True}
        if operation == "rename":
            container = self._get_container(payload)
            container.rename(self._required(payload, "name", "new_name"))
            container.reload()
            return self._container_summary(container)
        if operation == "update":
            container = self._get_container(payload)
            update_payload = payload.get("update") if isinstance(payload.get("update"), dict) else {}
            result = container.update(**update_payload)
            container.reload()
            return {"result": self._json_safe(result), "container": self._container_summary(container)}
        if operation == "exec":
            validate_docker_privileged(
                payload.get("privileged"),
                allow_privileged=self._safe_enabled("allow_docker_privileged", False),
            )
            return self._container_exec(payload)
        raise ValueError("不支持的Docker容器操作")

    def _workspace(self, operation: str, payload: dict) -> dict[str, object]:
        """管理 Docker Runner 等调用方创建的受控节点工作区。"""
        if operation != "remove":
            raise ValueError("不支持的Docker工作区操作")
        workspace_id = self._validate_workspace_id(payload.get("workspace_id"))
        workspace_path = _managed_workspace_root() / workspace_id
        if not workspace_path.exists():
            return {
                "workspace_id": workspace_id,
                "removed": False,
                "missing": True,
            }
        self._remove_path(workspace_path)
        return {"workspace_id": workspace_id, "removed": True}

    @staticmethod
    def _validate_workspace_id(value: object) -> str:
        """校验工作区标识，禁止路径穿越与命令控制字符。"""
        workspace_id = str(value or "").strip()
        allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
        if (
            not workspace_id
            or len(workspace_id) > 128
            or workspace_id in {".", ".."}
            or ".." in workspace_id
            or any(character not in allowed for character in workspace_id)
        ):
            raise SecurityError("Docker工作区标识非法")
        return workspace_id

    def _network(self, operation: str, payload: dict):
        client = self._docker_client()
        if operation == "list":
            filters = payload.get("filters") if isinstance(payload.get("filters"), dict) else None
            return [self._network_summary(n) for n in client.networks.list(filters=filters)]
        if operation == "inspect":
            return self._json_safe(self._get_network(payload).attrs)
        if operation == "create":
            kwargs = payload.get("options") if isinstance(payload.get("options"), dict) else {}
            name = self._required(payload, "name", "network")
            network = client.networks.create(name, **kwargs)
            return self._network_summary(network)
        if operation == "remove":
            network = self._get_network(payload)
            network_id = network.id
            network.remove()
            return {"network": network_id, "removed": True}
        if operation == "connect":
            network = self._get_network(payload)
            network.connect(self._required(payload, "container", "container_id"), **self._dict_or_empty(payload.get("options")))
            return {"network": network.id, "connected": True}
        if operation == "disconnect":
            network = self._get_network(payload)
            network.disconnect(
                self._required(payload, "container", "container_id"),
                force=self._coerce_bool(payload.get("force"), False),
            )
            return {"network": network.id, "disconnected": True}
        if operation == "prune":
            filters = payload.get("filters") if isinstance(payload.get("filters"), dict) else None
            return self._json_safe(client.networks.prune(filters=filters))
        raise ValueError("不支持的Docker网络操作")

    def _volume(self, operation: str, payload: dict):
        client = self._docker_client()
        if operation == "list":
            filters = payload.get("filters") if isinstance(payload.get("filters"), dict) else None
            return [self._volume_summary(v) for v in client.volumes.list(filters=filters)]
        if operation == "inspect":
            return self._json_safe(self._get_volume(payload).attrs)
        if operation == "create":
            name = payload.get("name") or payload.get("volume")
            driver = payload.get("driver") or "local"
            driver_opts = payload.get("driver_opts") if isinstance(payload.get("driver_opts"), dict) else None
            validate_docker_volume_driver_opts(
                driver,
                driver_opts,
                allow_host_mounts=self._safe_enabled("allow_docker_host_mounts", False),
            )
            volume = client.volumes.create(
                name=name,
                driver=driver,
                driver_opts=driver_opts,
                labels=payload.get("labels") if isinstance(payload.get("labels"), dict) else None,
            )
            return self._volume_summary(volume)
        if operation == "remove":
            volume = self._get_volume(payload)
            volume_name = volume.name
            volume.remove(force=self._coerce_bool(payload.get("force"), False))
            return {"volume": volume_name, "removed": True}
        if operation == "prune":
            filters = payload.get("filters") if isinstance(payload.get("filters"), dict) else None
            return self._json_safe(client.volumes.prune(filters=filters))
        raise ValueError("不支持的Docker存储卷操作")

    def _config(self, operation: str, payload: dict):
        if operation == "get":
            if not _DAEMON_CONFIG_PATH.exists():
                return {"path": str(_DAEMON_CONFIG_PATH), "exists": False, "content": "{}"}
            return {
                "path": str(_DAEMON_CONFIG_PATH),
                "exists": True,
                "content": _DAEMON_CONFIG_PATH.read_text(encoding="utf-8"),
            }
        if operation == "validate":
            data = self._daemon_config_data(payload)
            return {"valid": True, "config": data}
        if operation == "update":
            if os.name == "nt":
                raise RuntimeError("Windows节点暂不支持修改daemon.json")
            data = self._daemon_config_data(payload)
            _DAEMON_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
            if _DAEMON_CONFIG_PATH.exists():
                backup = _DAEMON_CONFIG_PATH.with_suffix(".json.bak")
                shutil.copy2(_DAEMON_CONFIG_PATH, backup)
            _DAEMON_CONFIG_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            return {"path": str(_DAEMON_CONFIG_PATH), "updated": True, "config": data}
        if operation == "reload":
            return self._run_service_command(["systemctl", "reload", "docker"], "Docker配置重载")
        if operation == "restart_service":
            return self._run_service_command(["systemctl", "restart", "docker"], "Docker服务重启")
        raise ValueError("不支持的Docker配置操作")

    def _compose(self, operation: str, payload: dict):
        if operation == "list":
            return self._compose_list()
        if operation == "save":
            return self._compose_save(payload)

        project_name = self._required(payload, "project", "project_name", "name")
        target = self._resolve_compose_target(project_name)
        cmd_kwargs: dict[str, Any] = (
            {}
            if target.managed
            else {"project": target.project, "config_files": target.config_files}
        )

        if operation == "ps":
            return self._compose_command(target.working_dir, ["ps", "--format", "json"], json_lines=True, **cmd_kwargs)
        if operation == "logs":
            command = ["logs", "--no-color", "--tail", str(self._coerce_int(payload.get("tail"), 200, 1, 5000))]
            service = payload.get("service")
            if service:
                command.append(str(service))
            return self._compose_command(target.working_dir, command, **cmd_kwargs)
        if operation == "config":
            return {
                "project": target.project,
                "managed": target.managed,
                "path": str(target.compose_file),
                "config_files": [str(p) for p in target.config_files],
                "working_dir": str(target.working_dir),
                "content": target.compose_file.read_text(encoding="utf-8", errors="replace"),
                "rendered": self._compose_command(target.working_dir, ["config"], **cmd_kwargs).get("stdout", ""),
            }
        if operation == "up":
            command = ["up", "-d"]
            if self._coerce_bool(payload.get("build"), False):
                command.append("--build")
            return self._compose_command(target.working_dir, command, **cmd_kwargs)
        if operation == "down":
            command = ["down"]
            if self._coerce_bool(payload.get("volumes"), False):
                command.append("--volumes")
            return self._compose_command(target.working_dir, command, **cmd_kwargs)
        if operation in {"start", "stop", "restart", "pull", "build", "rm"}:
            command = [operation]
            if operation == "rm":
                command.extend(["-f", "-s"])
            service = payload.get("service")
            if service:
                command.append(str(service))
            return self._compose_command(target.working_dir, command, **cmd_kwargs)
        if operation == "delete":
            if not target.managed:
                raise ValueError("仅支持删除面板托管的Compose项目")
            if self._coerce_bool(payload.get("down"), False):
                self._compose_command(target.working_dir, ["down", "--remove-orphans"])
            shutil.rmtree(target.working_dir)
            return {"project": target.project, "deleted": True}
        raise ValueError("不支持的Docker Compose操作")

    @staticmethod
    def _validate_compose_project_name(project: object, *, strict_managed: bool = False) -> str:
        name = str(project or "").strip()
        if not name or "\x00" in name or "/" in name or "\\" in name or ".." in name:
            raise ValueError("Compose项目名非法")
        if strict_managed:
            if not name.replace("-", "").replace("_", "").isalnum():
                raise ValueError("Compose项目名只能包含字母、数字、下划线和短横线")
            return name
        if not _COMPOSE_PROJECT_NAME_RE.fullmatch(name):
            raise ValueError("Compose项目名格式非法")
        return name

    @staticmethod
    def _split_compose_config_paths(raw: object) -> list[str]:
        if raw is None:
            return []
        if isinstance(raw, (list, tuple)):
            parts = [str(item).strip() for item in raw]
        else:
            parts = [part.strip() for part in str(raw).split(",")]
        return [part for part in parts if part]

    @classmethod
    def _validate_host_compose_file(cls, raw_path: str) -> Path:
        if not raw_path or "\x00" in raw_path:
            raise ValueError("Compose配置文件路径非法")
        candidate = Path(raw_path)
        if not candidate.is_absolute() or ".." in candidate.parts:
            raise ValueError(f"Compose配置文件路径非法: {raw_path}")
        resolved = candidate.resolve()
        if not resolved.is_file():
            raise ValueError(f"Compose配置文件不存在: {raw_path}")
        return resolved

    @classmethod
    def _existing_host_compose_files(cls, raw: object) -> list[Path]:
        files: list[Path] = []
        seen: set[Path] = set()
        for raw_path in cls._split_compose_config_paths(raw):
            try:
                resolved = cls._validate_host_compose_file(raw_path)
            except (ValueError, OSError):
                continue
            if resolved not in seen:
                seen.add(resolved)
                files.append(resolved)
        return files

    @staticmethod
    def _existing_host_working_dir(raw: object) -> Path | None:
        text = str(raw or "").strip()
        if not text or "\x00" in text:
            return None
        candidate = Path(text)
        if not candidate.is_absolute() or ".." in candidate.parts:
            return None
        try:
            resolved = candidate.resolve()
        except OSError:
            return None
        return resolved if resolved.is_dir() else None

    @staticmethod
    def _parse_compose_status_counts(status: str) -> tuple[int, int]:
        total = 0
        running = 0
        for state, count_str in _COMPOSE_STATUS_COUNT_RE.findall(str(status or "")):
            count = int(count_str)
            total += count
            if state.lower() == "running":
                running += count
        return total, running

    @staticmethod
    def _format_compose_status(container_count: int, running_count: int) -> str:
        if running_count > 0 and running_count == container_count:
            return f"running({running_count})"
        if running_count > 0:
            return f"running({running_count}), exited({container_count - running_count})"
        if container_count > 0:
            return f"exited({container_count})"
        return "stopped"

    @staticmethod
    def _safe_read_compose_file(path: Path | None) -> tuple[str, int]:
        if path is None:
            return "", 0
        try:
            st = path.stat()
            mtime = int(st.st_mtime)
            if st.st_size > _MAX_COMPOSE_CONTENT_BYTES:
                return "", mtime
            return path.read_text(encoding="utf-8", errors="replace"), mtime
        except OSError:
            return "", 0

    def _compose_ls_projects(self) -> dict[str, dict[str, Any]]:
        """通过 `docker compose ls --all --format json` 发现宿主机上的全部 Compose 项目。"""
        if not shutil.which("docker"):
            return {}
        try:
            result = subprocess.run(
                ["docker", "compose", "ls", "--all", "--format", "json"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30,
            )
        except Exception as exc:
            logger.warning(f"执行 docker compose ls 失败: {exc}")
            return {}
        if result.returncode != 0 or not result.stdout.strip():
            return {}
        try:
            entries = self._parse_json_lines(result.stdout)
        except Exception as exc:
            logger.warning(f"解析 docker compose ls 输出失败: {exc}")
            return {}
        discovered: dict[str, dict[str, Any]] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("Name") or entry.get("name") or "").strip()
            if not name:
                continue
            raw_cfg = entry.get("ConfigFiles") if "ConfigFiles" in entry else entry.get("config_files")
            raw_paths = self._split_compose_config_paths(raw_cfg)
            existing_files = self._existing_host_compose_files(raw_paths)
            working_dir = str(existing_files[0].parent) if existing_files else (
                str(Path(raw_paths[0]).parent) if raw_paths and Path(raw_paths[0]).is_absolute() else ""
            )
            discovered[name] = {
                "project": name,
                "status": str(entry.get("Status") or entry.get("status") or "").strip(),
                "raw_config_files": raw_paths,
                "config_files": [str(p) for p in existing_files] or raw_paths,
                "working_dir": working_dir,
            }
        return discovered

    def _compose_label_projects(self) -> dict[str, dict[str, Any]]:
        """通过容器标签 com.docker.compose.* 兜底发现宿主机 Compose 项目与容器状态。"""
        try:
            containers = self._docker_client().containers.list(all=True)
        except Exception as exc:
            logger.debug(f"通过容器标签发现 Compose 项目失败（忽略）: {exc}")
            return {}
        discovered: dict[str, dict[str, Any]] = {}
        for container in containers:
            labels = getattr(container, "labels", None)
            if not isinstance(labels, dict):
                continue
            project = str(labels.get("com.docker.compose.project") or "").strip()
            if not project:
                continue
            info = discovered.get(project)
            if info is None:
                info = {
                    "project": project,
                    "raw_config_files": [],
                    "config_files": [],
                    "working_dir": "",
                    "containers": [],
                }
                discovered[project] = info
            raw_cfg = labels.get("com.docker.compose.project.config_files")
            if raw_cfg and not info["raw_config_files"]:
                raw_paths = self._split_compose_config_paths(raw_cfg)
                existing_files = self._existing_host_compose_files(raw_paths)
                info["raw_config_files"] = raw_paths
                info["config_files"] = [str(p) for p in existing_files] or raw_paths
            raw_workdir = str(labels.get("com.docker.compose.project.working_dir") or "").strip()
            if raw_workdir and not info["working_dir"]:
                info["working_dir"] = raw_workdir
            attrs = getattr(container, "attrs", None)
            config_image = attrs.get("Config", {}).get("Image", "") if isinstance(attrs, dict) else ""
            image_obj = getattr(container, "image", None)
            image_tags = getattr(image_obj, "tags", None) if image_obj is not None else None
            image_name = image_tags[0] if image_tags else config_image
            state = str(getattr(container, "status", "") or "").lower()
            info["containers"].append({
                "ID": str(getattr(container, "short_id", "") or ""),
                "Name": str(getattr(container, "name", "") or ""),
                "Service": str(labels.get("com.docker.compose.service") or ""),
                "State": state,
                "Status": state,
                "Image": str(image_name or ""),
            })
        return discovered

    def _resolve_compose_target(self, project: str) -> _ComposeTarget:
        name = self._validate_compose_project_name(project, strict_managed=False)
        # 1. 优先匹配面板托管目录 data/docker_compose/<project>/compose.yml
        try:
            managed_name = self._validate_compose_project_name(name, strict_managed=True)
            project_dir = self._compose_project_dir(managed_name, create=False)
            compose_file = project_dir / "compose.yml"
            if compose_file.is_file():
                return _ComposeTarget(
                    project=project_dir.name,
                    working_dir=project_dir,
                    compose_file=compose_file,
                    config_files=(compose_file,),
                    managed=True,
                )
        except ValueError:
            pass

        # 2. 回退查询宿主机发现的外部 Compose 项目（docker compose ls + 容器标签）
        ls_projects = self._compose_ls_projects()
        label_projects = self._compose_label_projects()
        ls_entry = ls_projects.get(name)
        label_entry = label_projects.get(name)
        if ls_entry is None and label_entry is None:
            raise ValueError("Compose项目不存在")

        raw_paths: list[str] = []
        if ls_entry and ls_entry.get("raw_config_files"):
            raw_paths = list(ls_entry["raw_config_files"])
        elif label_entry and label_entry.get("raw_config_files"):
            raw_paths = list(label_entry["raw_config_files"])

        if not raw_paths:
            raise ValueError("Compose项目缺少可用的配置文件路径")

        validated_files: list[Path] = []
        for raw_path in raw_paths:
            resolved = self._validate_host_compose_file(raw_path)
            if resolved not in validated_files:
                validated_files.append(resolved)

        raw_workdir = ""
        if label_entry and label_entry.get("working_dir"):
            raw_workdir = str(label_entry["working_dir"])
        elif ls_entry and ls_entry.get("working_dir"):
            raw_workdir = str(ls_entry["working_dir"])
        working_dir = self._existing_host_working_dir(raw_workdir) or validated_files[0].parent

        return _ComposeTarget(
            project=name,
            working_dir=working_dir,
            compose_file=validated_files[0],
            config_files=tuple(validated_files),
            managed=False,
        )

    def _compose_list(self):
        _COMPOSE_BASE_DIR.mkdir(parents=True, exist_ok=True)
        projects_by_name: dict[str, dict[str, Any]] = {}

        # 1. 扫描面板托管的 Compose 项目
        for compose_file in sorted(_COMPOSE_BASE_DIR.glob("*/compose.yml")):
            project_dir = compose_file.parent
            resolved_file = compose_file.resolve()
            resolved_dir = project_dir.resolve()
            item: dict[str, Any] = {
                "project": project_dir.name,
                "managed": True,
                "path": str(compose_file),
                "config_files": [str(resolved_file)],
                "working_dir": str(resolved_dir),
                "updated_at": int(compose_file.stat().st_mtime),
                "content": compose_file.read_text(encoding="utf-8", errors="replace"),
            }
            ps_result = self._compose_command(project_dir, ["ps", "--format", "json"], json_lines=True, check=False)
            containers = ps_result.get("data") or []
            item["containers"] = containers
            item["container_count"] = len(containers)
            item["running_count"] = len([c for c in containers if str(c.get("State", "")).lower() == "running"])
            item["status"] = self._format_compose_status(item["container_count"], item["running_count"])
            projects_by_name[project_dir.name] = item

        # 2. 合并 docker compose ls --all --format json 发现的宿主机项目
        ls_projects = self._compose_ls_projects()
        for name, ls_info in ls_projects.items():
            status = str(ls_info.get("status") or "")
            config_files = list(ls_info.get("config_files") or [])
            working_dir = str(ls_info.get("working_dir") or "")
            existing = projects_by_name.get(name)
            if existing is not None:
                if status:
                    existing["status"] = status
                if not existing.get("config_files") and config_files:
                    existing["config_files"] = config_files
                if not existing.get("working_dir") and working_dir:
                    existing["working_dir"] = working_dir
                if existing["container_count"] == 0 and status:
                    total, running = self._parse_compose_status_counts(status)
                    existing["container_count"] = total
                    existing["running_count"] = running
                continue
            existing_files = self._existing_host_compose_files(ls_info.get("raw_config_files"))
            primary_file = existing_files[0] if existing_files else None
            content, updated_at = self._safe_read_compose_file(primary_file)
            total, running = self._parse_compose_status_counts(status)
            projects_by_name[name] = {
                "project": name,
                "managed": False,
                "path": str(primary_file) if primary_file else (config_files[0] if config_files else ""),
                "config_files": config_files,
                "working_dir": working_dir,
                "status": status or self._format_compose_status(total, running),
                "updated_at": updated_at,
                "content": content,
                "containers": [],
                "container_count": total,
                "running_count": running,
            }

        # 3. 合并容器标签 com.docker.compose.*（补齐 ls 遗漏的已停止/外部项目及容器列表）
        label_projects = self._compose_label_projects()
        for name, label_info in label_projects.items():
            containers = list(label_info.get("containers") or [])
            container_count = len(containers)
            running_count = len([c for c in containers if str(c.get("State", "")).lower() == "running"])
            config_files = list(label_info.get("config_files") or [])
            working_dir = str(label_info.get("working_dir") or "")
            existing = projects_by_name.get(name)
            if existing is not None:
                if not existing.get("containers") and containers:
                    existing["containers"] = containers
                    existing["container_count"] = container_count
                    existing["running_count"] = running_count
                if not existing.get("config_files") and config_files:
                    existing["config_files"] = config_files
                if not existing.get("path") and config_files:
                    existing["path"] = config_files[0]
                if not existing.get("working_dir") and working_dir:
                    existing["working_dir"] = working_dir
                if not existing.get("status"):
                    existing["status"] = self._format_compose_status(
                        existing["container_count"], existing["running_count"],
                    )
                continue
            existing_files = self._existing_host_compose_files(label_info.get("raw_config_files"))
            primary_file = existing_files[0] if existing_files else None
            content, updated_at = self._safe_read_compose_file(primary_file)
            projects_by_name[name] = {
                "project": name,
                "managed": False,
                "path": str(primary_file) if primary_file else (config_files[0] if config_files else ""),
                "config_files": config_files,
                "working_dir": working_dir or (str(primary_file.parent) if primary_file else ""),
                "status": self._format_compose_status(container_count, running_count),
                "updated_at": updated_at,
                "content": content,
                "containers": containers,
                "container_count": container_count,
                "running_count": running_count,
            }

        return sorted(
            projects_by_name.values(),
            key=lambda item: (not bool(item.get("managed")), str(item.get("project") or "")),
        )

    def _compose_save(self, payload: dict):
        if yaml is None:
            raise RuntimeError("未安装PyYAML，无法校验Docker Compose配置，请执行 pip install PyYAML")
        project = self._required(payload, "project", "project_name", "name")
        content = payload.get("content") or payload.get("compose") or payload.get("compose_yaml")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("Compose配置不能为空")
        parsed = yaml.safe_load(content)
        if not isinstance(parsed, dict) or "services" not in parsed:
            raise ValueError("Compose配置必须包含services")
        self._validate_compose_safety(parsed)
        project_dir = self._compose_project_dir(project, create=True)
        compose_file = project_dir / "compose.yml"
        compose_file.write_text(content, encoding="utf-8")
        return {"project": project_dir.name, "path": str(compose_file), "saved": True}

    def _validate_compose_safety(self, compose: dict) -> None:
        services = compose.get("services")
        if not isinstance(services, dict):
            raise ValueError("Compose配置services格式非法")
        allow_privileged = self._safe_enabled("allow_docker_privileged", False)
        allow_host_mounts = self._safe_enabled("allow_docker_host_mounts", False)
        top_volumes = compose.get("volumes") if isinstance(compose.get("volumes"), dict) else {}
        for volume_name, volume in top_volumes.items():
            if not isinstance(volume, dict):
                continue
            validate_docker_volume_driver_opts(
                volume.get("driver") or "local",
                volume.get("driver_opts"),
                allow_host_mounts=allow_host_mounts,
            )
        for name, service in services.items():
            if not isinstance(service, dict):
                raise ValueError(f"Compose服务配置非法: {name}")
            validate_docker_privileged(service.get("privileged"), allow_privileged=allow_privileged)
            validate_docker_isolation_options(service, allow_privileged=allow_privileged)
            validate_docker_bind_mounts(service.get("volumes"), allow_host_mounts=allow_host_mounts)
            image = service.get("image")
            if image:
                self._validate_image_registry(str(image))

    def _compose_project_dir(self, project: str, create: bool = False) -> Path:
        project = self._validate_compose_project_name(project, strict_managed=True)
        base = _COMPOSE_BASE_DIR.resolve()
        project_dir = (base / project).resolve()
        if base != project_dir and base not in project_dir.parents:
            raise ValueError("Compose项目路径非法")
        if create:
            project_dir.mkdir(parents=True, exist_ok=True)
        return project_dir

    def _compose_command(
        self,
        project_dir: Path,
        command: list[str],
        json_lines: bool = False,
        check: bool = True,
        *,
        project: str | None = None,
        config_files: Sequence[Path] | None = None,
    ):
        if not shutil.which("docker"):
            raise RuntimeError("当前系统未安装docker命令")
        cmd = ["docker", "compose"]
        if project:
            cmd.extend(["-p", project])
        for cfg in config_files or ():
            cmd.extend(["-f", str(cfg)])
        cmd.extend(command)
        result = subprocess.run(
            cmd,
            cwd=str(project_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=300,
        )
        data = None
        if json_lines and result.stdout.strip():
            data = self._parse_json_lines(result.stdout)
        output = {
            "command": cmd,
            "exit_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "ok": result.returncode == 0,
        }
        if data is not None:
            output["data"] = data
        if check and result.returncode != 0:
            raise RuntimeError(result.stderr or result.stdout or "docker compose执行失败")
        return output

    def _ensure_container_image(self, client, image: str, payload: dict):
        self._validate_image_registry(image)
        image_missing = False
        try:
            client.images.get(image)
            return None
        except (ImageNotFound, NotFound):
            image_missing = True
        if not image_missing:
            return None
        if not self._coerce_bool(payload.get("pull_missing"), True):
            raise RuntimeError(f"节点本机缺少镜像 {image}，请先拉取镜像或启用自动拉取")
        if not self._safe_enabled("docker_image_manage", False):
            raise RuntimeError("节点本机缺少镜像，自动拉取需要启用 docker_image_manage")
        return self._pull_image_reference(client, image, payload)

    def _pull_image_reference(self, client, image: str, payload: dict):
        repository, tag = self._split_image_reference(image)
        if not repository:
            raise ValueError("镜像名称不能为空")
        self._validate_image_registry(repository)
        registry_auth = payload.get("registry_auth") if isinstance(payload.get("registry_auth"), dict) else None
        if tag:
            client.images.pull(repository, tag=tag, auth_config=registry_auth)
        else:
            client.images.pull(repository, auth_config=registry_auth)
        try:
            return self._image_summary(client.images.get(image))
        except Exception:
            return self._image_summary(client.images.get(image))

    def _container_exec(self, payload: dict):
        command = payload.get("command") or payload.get("cmd")
        if isinstance(command, str):
            command = command.strip()
        if not command:
            raise ValueError("容器执行命令不能为空")
        result = self._get_container(payload).exec_run(
            command,
            stdout=True,
            stderr=True,
            tty=self._coerce_bool(payload.get("tty"), False),
            privileged=self._coerce_bool(payload.get("privileged"), False),
            user=payload.get("user") or "",
            workdir=payload.get("workdir") or None,
            environment=payload.get("environment") if isinstance(payload.get("environment"), dict) else None,
        )
        output = result.output.decode("utf-8", errors="replace") if isinstance(result.output, bytes) else result.output
        return {"exit_code": result.exit_code, "output": output}

    def _container_create_kwargs(self, payload: dict):
        image = self._required(payload, "image")
        self._validate_image_registry(image)
        allowed_keys = {
            "name", "command", "hostname", "user", "detach", "environment", "env",
            "ports", "volumes", "mounts", "network", "working_dir", "entrypoint",
            "labels", "restart_policy", "mem_limit", "memory", "cpu_shares",
            "cpu_limit", "nano_cpus", "gpus", "device_requests", "privileged", "tty",
            "stdin_open", "auto_remove", "cap_drop", "security_opt", "read_only",
            "pids_limit",
        }
        kwargs = {"image": image}
        options = payload.get("options") if isinstance(payload.get("options"), dict) else {}
        merged: dict[str, Any] = {}
        resource_keys = {"memory", "mem_limit", "cpu_limit", "nano_cpus", "cpu_shares", "pids_limit"}
        for key in resource_keys:
            if key in payload and payload[key] is not None and key in options:
                if (options[key] is None
                        or self._docker_create_resource_value(key, payload[key])
                        != self._docker_create_resource_value(key, options[key])):
                    raise ValueError(f"{key} conflicts with an explicit Docker resource value")
        for key in allowed_keys:
            if key in payload:
                merged[key] = payload[key]
            if key in options:
                merged[key] = options[key]
        for first, second in (("memory", "mem_limit"), ("cpu_limit", "nano_cpus")):
            if merged.get(first) is not None and merged.get(second) is not None:
                if self._docker_create_resource_value(first, merged[first]) != self._docker_create_resource_value(second, merged[second]):
                    raise ValueError(f"{first} conflicts with {second}")
        for key, value in merged.items():
            if value is None:
                continue
            if key == "env":
                kwargs.setdefault("environment", self._normalize_environment(value))
            elif key == "environment":
                kwargs[key] = self._normalize_environment(value)
            elif key == "memory":
                kwargs.setdefault("mem_limit", value)
            elif key == "cpu_limit":
                nano_cpus = self._cpu_limit_to_nano_cpus(value)
                if nano_cpus is not None:
                    kwargs.setdefault("nano_cpus", nano_cpus)
            elif key == "gpus":
                device_requests = self._device_requests_from_gpus(value)
                if device_requests:
                    kwargs.setdefault("device_requests", device_requests)
            elif key == "volumes":
                # 普通卷与托管挂载必须合并，不能因集合迭代顺序相互覆盖：
                # Panel 总会携带空 volumes 字段，若它在 mounts 之后处理会清空
                # 已解析的托管工作区绑定。
                if isinstance(value, dict):
                    kwargs["volumes"] = self._merge_volumes(kwargs.get("volumes"), value)
            elif key == "mounts":
                continue
            else:
                kwargs[key] = value
        if merged.get("mounts") is not None:
            volumes = self._mounts_to_volumes(merged["mounts"], payload)
            if volumes:
                kwargs["volumes"] = self._merge_volumes(kwargs.get("volumes"), volumes)
        from node_agent.plugins.docker_log_policy import formal_labels, bounded_log_options
        if formal_labels(kwargs.get("labels")):
            labels = kwargs["labels"]
            if (not isinstance(payload.get("managed_workspace"), dict) or
                    not re.fullmatch(r"dispatch-[0-9a-f]{64}", str(labels.get("sm.training.exec_handle_id",""))) or
                    any(str(uuid.UUID(str(labels.get(k,"")))) != labels.get(k)
                        for k in ("sm.training.job_id","sm.training.project_id"))):
                raise SecurityError("invalid formal managed Docker identity")
            # Node-owned immutable settings: no payload override, no TTY,
            # auto-remove, or restart. Bounded disk use <= 16*64MiB*2.
            if kwargs.get("tty") or kwargs.get("auto_remove"):
                raise SecurityError("TTY/auto-remove incompatible with durable training logs")
            restart = kwargs.get("restart_policy") or {}
            if not isinstance(restart,dict) or restart.get("Name") not in (None,"","no"):
                raise SecurityError("restart incompatible with durable training logs")
            kwargs.update(tty=False,auto_remove=False,restart_policy={"Name":"no"},
                log_config=docker.types.LogConfig(type="json-file",config=bounded_log_options(self._safe_config())))
        self._normalize_container_host_config_numbers(kwargs)
        kwargs.setdefault("detach", True)
        return kwargs

    def _validate_container_mount_request(self, payload: dict) -> None:
        """先拒绝任意宿主挂载，再由节点解析托管工作区相对路径。"""
        allow_host_mounts = self._safe_enabled("allow_docker_host_mounts", False)
        options = payload.get("options") if isinstance(payload.get("options"), dict) else {}
        for source in (payload, options):
            validate_docker_bind_mounts(
                source.get("volumes"),
                allow_host_mounts=allow_host_mounts,
            )
            mounts = source.get("mounts")
            if not isinstance(mounts, (list, tuple)):
                continue
            unmanaged_mounts = [
                item
                for item in mounts
                if not isinstance(item, dict)
                or str(item.get("type") or "bind").strip().lower()
                != "managed_workspace"
            ]
            validate_docker_bind_mounts(
                unmanaged_mounts,
                allow_host_mounts=allow_host_mounts,
            )

    def _validate_container_safety(
        self,
        kwargs: dict,
        *,
        has_managed_workspace: bool = False,
    ) -> None:
        validate_docker_privileged(
            kwargs.get("privileged"),
            allow_privileged=self._safe_enabled("allow_docker_privileged", False),
        )
        validate_docker_bind_mounts(
            kwargs.get("volumes"),
            allow_host_mounts=(
                has_managed_workspace
                or self._safe_enabled("allow_docker_host_mounts", False)
            ),
        )
        validate_docker_isolation_options(
            kwargs,
            allow_privileged=self._safe_enabled("allow_docker_privileged", False),
        )

    @staticmethod
    def _normalize_environment(value: Any) -> Any:
        if isinstance(value, list):
            env: dict[str, str] = {}
            for item in value:
                if not isinstance(item, dict):
                    continue
                key = str(item.get("key") or item.get("name") or "").strip()
                if not key:
                    continue
                env[key] = str(item.get("value") or "")
            return env
        return value

    @staticmethod
    def _docker_integer(value: Any, field: str, *, minimum: int = 0) -> int:
        """Decode known Docker integer fields, not arbitrary nested payload values.

        Proto Struct numbers are IEEE-754 doubles; only exactly representable
        safe integers may be normalized. Typed protobuf int64 values arrive
        as Python ints or canonical decimal strings and retain their range.
        """
        if type(value) is int:
            integer = value
        elif type(value) is float and math.isfinite(value) and value.is_integer() and abs(value) <= _STRUCT_SAFE_INTEGER_MAX:
            integer = int(value)
        elif type(value) is str and len(value) <= 20 and re.fullmatch(r"-?(?:0|[1-9][0-9]*)", value):
            integer = int(value)
        else:
            raise ValueError(f"{field} must be a finite integral Docker resource value")
        if not minimum <= integer <= _DOCKER_INT64_MAX:
            raise ValueError(f"{field} is outside the Docker resource integer range")
        return integer

    @classmethod
    def _docker_memory_bytes(cls, value: Any) -> int:
        if type(value) is not str:
            return cls._docker_integer(value, "mem_limit")
        # Preserve Docker SDK's supported B/K/M/G memory sizes without
        # rounding a fractional byte or routing int64 through a double.
        match = _MEMORY_TEXT.fullmatch(value) if len(value) <= 64 else None
        if match is None:
            raise ValueError("mem_limit must be a finite byte count or Docker memory size")
        digits, suffix = match.groups()
        suffix = suffix.lower()
        if len(suffix) == 2 and suffix.endswith("b"):
            suffix = suffix[:-1]
        if suffix not in _DOCKER_MEMORY_UNITS:
            raise ValueError("mem_limit has an invalid Docker memory unit")
        try:
            with localcontext() as context:
                context.prec = 80
                amount = Decimal(digits)
                result = amount * _DOCKER_MEMORY_UNITS[suffix]
                if (not result.is_finite() or (amount != 0 and result == 0)
                        or result != result.to_integral_value() or not 0 <= result <= _DOCKER_INT64_MAX):
                    raise ValueError("mem_limit must be an integral byte count in the Docker range")
                return int(result)
        except (InvalidOperation, ArithmeticError) as error:
            raise ValueError("mem_limit is invalid") from error

    @classmethod
    def _docker_create_resource_value(cls, key: str, value: Any) -> int:
        if key in {"memory", "mem_limit"}:
            return cls._docker_memory_bytes(value)
        if key == "cpu_limit":
            return cls._cpu_limit_to_nano_cpus(value) or 0
        return cls._docker_integer(value, key, minimum=-1 if key == "pids_limit" else 0)

    @classmethod
    def _normalize_container_host_config_numbers(cls, kwargs: dict) -> None:
        """Normalize only numeric fields supported by this create payload.

        Docker HostConfig.Memory, CpuShares, NanoCpus and PidsLimit are int64;
        DeviceRequest.Count and RestartPolicy.MaximumRetryCount are Go int.
        Preserve all other SDK values and leave engine validation in place.
        """
        if "mem_limit" in kwargs:
            kwargs["mem_limit"] = cls._docker_memory_bytes(kwargs["mem_limit"])
        for field, minimum in (("cpu_shares", 0), ("nano_cpus", 0), ("pids_limit", -1)):
            if field in kwargs:
                kwargs[field] = cls._docker_integer(kwargs[field], field, minimum=minimum)
        restart = kwargs.get("restart_policy")
        if isinstance(restart, dict) and "MaximumRetryCount" in restart:
            kwargs["restart_policy"] = {
                **restart,
                "MaximumRetryCount": cls._docker_integer(restart["MaximumRetryCount"], "restart_policy.MaximumRetryCount"),
            }
        requests = kwargs.get("device_requests")
        if isinstance(requests, list):
            result = []
            for request in requests:
                if isinstance(request, dict) and ("Count" in request or "count" in request):
                    normalized = dict(request)
                    for field in ("Count", "count"):
                        if field in normalized and normalized[field] is not None:
                            normalized[field] = cls._docker_integer(normalized[field], "device_requests.Count", minimum=-1)
                    if ("Count" in normalized and "count" in normalized
                            and normalized["Count"] != normalized["count"]):
                        raise ValueError("device_requests.Count aliases differ")
                    result.append(normalized)
                else:
                    result.append(request)
            kwargs["device_requests"] = result

    @staticmethod
    def _cpu_limit_to_nano_cpus(value: Any) -> int | None:
        if type(value) not in {int, float, str}:
            raise ValueError("cpu_limit must be a finite nonnegative CPU count")
        try:
            if type(value) is str and len(value) > 64:
                raise ValueError("cpu_limit is invalid")
            with localcontext() as context:
                context.prec = 80
                cpus = Decimal(str(value))
                if not cpus.is_finite() or cpus < 0:
                    raise ValueError("cpu_limit must be a finite nonnegative CPU count")
                if cpus == 0:
                    return None
                nano_cpus = cpus * 1_000_000_000
                if not 1 <= nano_cpus <= _DOCKER_INT64_MAX:
                    raise ValueError("cpu_limit is outside the Docker NanoCpus range")
                # Preserve prior CPU-ratio conversion to nanocpus (truncate
                # only sub-nanocpu fractions, never drop a positive limit).
                return int(nano_cpus)
        except (InvalidOperation, ArithmeticError) as error:
            raise ValueError("cpu_limit is invalid") from error

    @staticmethod
    def _device_requests_from_gpus(value: Any) -> list[Any] | None:
        text = str(value or "").strip()
        if not text:
            return None
        device_ids: list[str] | None = None
        if text.lower() != "all":
            if text.startswith("device="):
                text = text[len("device="):]
            device_ids = [part.strip() for part in text.split(",") if part.strip()]
            if not device_ids:
                return None
        if docker is not None:
            return [docker.types.DeviceRequest(
                device_ids=device_ids,
                capabilities=[["gpu"]],
            )]
        request: dict[str, Any] = {"Capabilities": [["gpu"]]}
        if device_ids is not None:
            request["DeviceIDs"] = device_ids
        return [request]

    def _mounts_to_volumes(self, value: Any, payload: dict | None = None) -> dict:
        """将普通卷或节点托管工作区相对挂载转换为 Docker volumes。"""
        if not isinstance(value, (list, tuple)):
            return {}
        volumes: dict[str, dict[str, str]] = {}
        for item in value:
            if not isinstance(item, dict):
                continue
            mount_type = str(item.get("type") or "bind").strip().lower()
            # 托管工作区用空 source 表示工作区根（挂到容器 /workspace）：镜像自带
            # 该目录归 root，容器以非 root 运行时就无法在其中创建 outputs 等子目录。
            # 注意这里要先取原始值再判断，不能用 `a or b` 链——空串会被直接丢掉。
            raw_source = item.get("source", None)
            if raw_source is None:
                raw_source = item.get("src", item.get("host"))
            source = "" if raw_source is None else raw_source
            target = item.get("target") or item.get("destination") or item.get("dst")
            if (not source and mount_type != "managed_workspace") or not target:
                continue
            if mount_type == "managed_workspace":
                source = self._resolve_managed_mount_source(payload or {}, source)
            elif mount_type not in {"bind", "volume"}:
                raise ValueError(f"不支持的Docker挂载类型: {mount_type}")
            volumes[str(source)] = {
                "bind": str(target),
                "mode": str(item.get("mode") or "rw"),
            }
        return volumes

    def _resolve_managed_mount_source(
        self,
        payload: dict[str, object],
        source: object,
    ) -> Path:
        """把受签名相对源解析到当前节点拥有的单个托管工作区。"""
        workspace_id = self._workspace_id(payload)
        raw_workspace = payload.get('managed_workspace')
        if not isinstance(raw_workspace, dict):
            raise SecurityError('托管挂载缺少 managed_workspace')
        raw_directories = raw_workspace.get('writable_directories') or []
        if not isinstance(raw_directories, list):
            raise SecurityError('managed_workspace.writable_directories 非法')
        allowed_sources = {
            self._validate_workspace_relative_path(value, allow_root=True).as_posix()
            for value in raw_directories
        }
        if isinstance(payload.get('code_repo_ref'), dict):
            allowed_sources.add('code')
        if isinstance(payload.get('dataset_version_refs'), list):
            allowed_sources.add('datasets')
        if payload.get('input_file_refs') or payload.get('guarded_input_refs'):
            allowed_sources.add('inputs')
        relative_source = self._validate_workspace_relative_path(source, allow_root=True)
        if relative_source.as_posix() not in allowed_sources:
            raise SecurityError('托管挂载源未在 managed_workspace 中声明')
        workspace_root = (_managed_workspace_root() / workspace_id).resolve()
        resolved = (
            workspace_root
            if relative_source == Path('.')
            else (workspace_root / relative_source).resolve()
        )
        if relative_source != Path('.') and workspace_root not in resolved.parents:
            raise SecurityError('托管挂载源越界')
        if not resolved.exists():
            raise SecurityError('托管挂载源尚未准备完成')
        return self._resolve_host_mount_path(resolved)

    @staticmethod
    def _merge_volumes(current: Any, extra: dict) -> Any:
        if not current:
            return extra
        if isinstance(current, dict):
            merged = dict(current)
            merged.update(extra)
            return merged
        return current

    def _validate_image_registry(self, image: str) -> None:
        ok, reason = docker_registry_allowed(
            image,
            self._safe_config().get("docker_allowed_registries"),
            unrestricted=self._safe_enabled("allow_unrestricted_docker_registries", False),
        )
        if not ok:
            raise SecurityError(reason)

    def _validate_build_context_url(self, context_url: Any) -> str:
        return validate_trusted_download_url(
            context_url,
            field="Docker build context",
            config_getter=self._safe_config,
        )

    @staticmethod
    def _validate_dockerfile_path(dockerfile: Any) -> str:
        value = str(dockerfile or "Dockerfile").strip() or "Dockerfile"
        normalized = value.replace("\\", "/")
        parts = [part for part in normalized.split("/") if part]
        if normalized.startswith("/") or "\x00" in normalized or not parts:
            raise SecurityError("Dockerfile 必须是相对路径")
        if any(part in {".", ".."} for part in parts):
            raise SecurityError("Dockerfile 路径不能包含 . 或 ..")
        return "/".join(parts)

    def _build_image(self, payload: dict):
        context_url = self._validate_build_context_url(self._required(payload, "context_url"))
        dockerfile = self._validate_dockerfile_path(payload.get("dockerfile") or "Dockerfile")
        image_ref = str(payload.get("image") or "").strip()
        if not image_ref:
            repository = self._required(payload, "repository")
            tag = payload.get("tag") or "latest"
            image_ref = f"{repository}:{tag}"
        self._validate_image_registry(image_ref)
        timeout = self._coerce_int(payload.get("timeout"), 3600, 60, 86400)

        build_cmd = ["docker", "build", "-f", dockerfile, "-t", image_ref]
        # 只有调用方显式声明 ephemeral 时才打临时标记。通用构建接口也会被
        # 运维用来产出长期镜像，全部打标会让后续清理误删这些镜像。
        if self._coerce_bool(payload.get("ephemeral"), False):
            build_cmd.extend(["--label", f"{EPHEMERAL_IMAGE_LABEL}=true"])
        build_cmd.append(context_url)
        build_result = self._run_docker_command(build_cmd, timeout, "docker build")
        logs = (build_result.get("stdout", "") + "\n" + build_result.get("stderr", ""))[-8000:]
        digest = ""
        pushed = False
        if self._coerce_bool(payload.get("push"), False):
            self._docker_login(payload.get("registry_login"), timeout)
            push_result = self._run_docker_command(["docker", "push", image_ref], timeout, "docker push")
            pushed = True
            logs = (logs + "\n" + push_result.get("stdout", "") + "\n" + push_result.get("stderr", ""))[-8000:]
            digest = self._parse_repo_digest(push_result.get("stdout", "")) or self._parse_repo_digest(push_result.get("stderr", ""))
        if not digest:
            inspect = self._run_docker_command(
                ["docker", "image", "inspect", image_ref, "--format", "{{json .RepoDigests}}"],
                60,
                "docker image inspect",
            )
            digest = self._parse_repo_digest(inspect.get("stdout", ""))
        return {
            "image": image_ref,
            "repository": payload.get("repository") or image_ref.rsplit(":", 1)[0],
            "tag": payload.get("tag") or image_ref.rsplit(":", 1)[-1],
            "digest": digest,
            "pushed": pushed,
            "logs": logs,
        }

    def _docker_login(self, login: Any, timeout: int) -> None:
        if not isinstance(login, dict):
            return
        server = str(login.get("server") or "").strip()
        username = str(login.get("username") or "").strip()
        password = str(login.get("password") or "")
        if not (server and username and password):
            raise SecurityError("registry_login 参数不完整")
        result = subprocess.run(
            ["docker", "login", server, "-u", username, "--password-stdin"],
            input=password,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=min(timeout, 120),
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr or result.stdout or "docker login failed")

    @staticmethod
    def _run_docker_command(command: list[str], timeout: int, label: str) -> dict:
        if not shutil.which("docker"):
            raise RuntimeError("当前系统未安装 docker CLI")
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError((result.stderr or result.stdout or f"{label} failed")[-4000:])
        return {
            "command": command,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "exit_code": result.returncode,
        }

    @staticmethod
    def _parse_repo_digest(output: str) -> str:
        for line in str(output or "").splitlines():
            if "@sha256:" in line:
                return line.rsplit("@", 1)[-1].strip()
        return ""

    def _daemon_config_data(self, payload: dict):
        raw = payload.get("daemon_json")
        if raw is None:
            raw = payload.get("content")
        if raw is None and isinstance(payload.get("config"), dict):
            return payload.get("config")
        if isinstance(raw, dict):
            return raw
        if not isinstance(raw, str):
            raise ValueError("daemon配置不能为空")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("daemon配置必须为JSON对象")
        return data

    def _run_service_command(self, command: list[str], label: str):
        if os.name == "nt":
            raise RuntimeError(f"Windows节点暂不支持{label}")
        if not shutil.which(command[0]):
            raise RuntimeError("当前系统未安装systemctl")
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
        )
        return {
            "command": command,
            "exit_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "ok": result.returncode == 0,
        }

    def _get_container(self, payload: dict):
        return self._docker_client().containers.get(self._required(payload, "container", "container_id", "id"))

    def _container_log_delta(
        self,
        container: _DockerLogContainer,
        payload: dict[str, object],
    ) -> dict[str, str | bool] | str:
        """按显式字节偏移返回容器日志增量，并保持 stdout/stderr 分流。"""
        has_dual_offsets = "stdout_offset" in payload or "stderr_offset" in payload
        has_single_offset = "stream" in payload or "since_offset" in payload
        if has_dual_offsets and has_single_offset:
            raise ValueError("容器日志偏移契约不能混用")
        timestamps = self._coerce_bool(payload.get("timestamps"), False)
        encoding = payload.get("encoding", "utf-8")
        if encoding not in {"utf-8", "base64"}:
            raise ValueError("日志 encoding 必须是 utf-8/base64")
        if has_single_offset:
            stream = str(payload.get("stream") or "stdout").strip().lower()
            if stream not in {"stdout", "stderr"}:
                raise ValueError("stream 必须是 stdout/stderr")
            offset = self._require_log_offset(payload.get("since_offset", 0), "since_offset")
            if encoding == "base64":
                delta, _more = self._bounded_log_delta(container, stdout=stream == "stdout", offset=offset, timestamps=timestamps)
                return base64.b64encode(delta).decode("ascii")
            raw = container.logs(
                stdout=stream == "stdout",
                stderr=stream == "stderr",
                tail="all",
                timestamps=timestamps,
            )
            delta = self._log_delta_bytes(raw, offset)
            return base64.b64encode(delta).decode("ascii") if encoding == "base64" else delta.decode("utf-8", errors="replace")
        stdout_offset = self._require_log_offset(payload.get("stdout_offset", 0), "stdout_offset")
        stderr_offset = self._require_log_offset(payload.get("stderr_offset", 0), "stderr_offset")
        if encoding == "base64":
            stdout_delta, stdout_more = self._bounded_log_delta(container, stdout=True, offset=stdout_offset, timestamps=timestamps)
            stderr_delta, stderr_more = self._bounded_log_delta(container, stdout=False, offset=stderr_offset, timestamps=timestamps)
            return {
                "stdout_base64": base64.b64encode(stdout_delta).decode("ascii"),
                "stderr_base64": base64.b64encode(stderr_delta).decode("ascii"),
                "stdout_has_more": stdout_more,
                "stderr_has_more": stderr_more,
            }
        stdout_raw = container.logs(
            stdout=True,
            stderr=False,
            tail="all",
            timestamps=timestamps,
        )
        stderr_raw = container.logs(
            stdout=False,
            stderr=True,
            tail="all",
            timestamps=timestamps,
        )
        return {
            "stdout": self._decode_log_delta(stdout_raw, stdout_offset),
            "stderr": self._decode_log_delta(stderr_raw, stderr_offset),
        }

    @staticmethod
    def _bounded_log_delta(container: _DockerLogContainer, *, stdout: bool, offset: int, timestamps: bool) -> tuple[bytes, bool]:
        source = container.logs(stdout=stdout, stderr=not stdout, tail="all", timestamps=timestamps,
            stream=True, follow=False)
        chunks = (source,) if isinstance(source, (bytes, bytearray)) else source
        result = bytearray()
        skipped = 0
        limit = 256 * 1024
        try:
            for chunk in chunks:
                if not isinstance(chunk, (bytes, bytearray)):
                    raise ValueError("Docker 日志流必须返回字节")
                start = max(0, offset - skipped)
                skipped += len(chunk)
                if start < len(chunk):
                    result.extend(chunk[start:start + limit + 1 - len(result)])
                if len(result) > limit:
                    break
        finally:
            if not isinstance(source, (bytes, bytearray)):
                source.close()
        return bytes(result[:limit]), len(result) > limit

    @staticmethod
    def _require_log_offset(value: object, field: str) -> int:
        """解析非负字节偏移，拒绝布尔值、非法文本和负数。"""
        if isinstance(value, bool):
            raise ValueError(f"{field} 必须是非负整数")
        try:
            offset = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{field} 必须是非负整数") from exc
        if offset < 0:
            raise ValueError(f"{field} 必须是非负整数")
        return offset

    @staticmethod
    def _decode_log_delta(value: object, offset: int) -> str:
        """从原始日志字节的指定偏移解码剩余内容。"""
        return DockerService._log_delta_bytes(value, offset).decode("utf-8", errors="replace")

    @staticmethod
    def _log_delta_bytes(value: object, offset: int) -> bytes:
        if isinstance(value, bytes):
            raw = value
        elif isinstance(value, bytearray):
            raw = bytes(value)
        elif value is None:
            raw = b""
        else:
            raw = str(value).encode("utf-8", errors="replace")
        return raw[offset:]

    def _get_network(self, payload: dict):
        return self._docker_client().networks.get(self._required(payload, "network", "network_id", "id", "name"))

    def _get_volume(self, payload: dict):
        return self._docker_client().volumes.get(self._required(payload, "volume", "volume_name", "name"))

    def _image_summary(self, image):
        return {
            "id": image.id,
            "short_id": image.short_id,
            "tags": image.tags,
            "labels": image.labels,
            "created": image.attrs.get("Created"),
            "size": image.attrs.get("Size"),
            "virtual_size": image.attrs.get("VirtualSize"),
            "architecture": image.attrs.get("Architecture"),
            "os": image.attrs.get("Os"),
        }

    def _container_summary(self, container):
        attrs = container.attrs or {}
        state = attrs.get("State") or {}
        return {
            "id": container.id,
            "short_id": container.short_id,
            "name": container.name,
            "image": attrs.get("Config", {}).get("Image"),
            "image_id": attrs.get("Image"),
            "status": container.status,
            "labels": container.labels,
            "created": attrs.get("Created"),
            "started_at": state.get("StartedAt"),
            "finished_at": state.get("FinishedAt"),
            "exit_code": state.get("ExitCode"),
            "restart_count": attrs.get("RestartCount"),
            "ports": attrs.get("NetworkSettings", {}).get("Ports"),
            "networks": attrs.get("NetworkSettings", {}).get("Networks"),
        }

    @staticmethod
    def _container_cpu_percent(stats: dict) -> float | None:
        """按 Docker CLI 口径计算容器 CPU 使用率。

        ``docker stats`` 用两帧差值除以系统 CPU 时间差，再乘以可用核数；
        首帧或守护进程未提供系统时间时无意义，返回 None 而不是 0，
        避免把"未知"显示成"空闲"。
        """
        cpu_stats = stats.get("cpu_stats") or {}
        precpu_stats = stats.get("precpu_stats") or {}
        cpu_usage = cpu_stats.get("cpu_usage") or {}
        pre_cpu_usage = precpu_stats.get("cpu_usage") or {}
        system_cpu = cpu_stats.get("system_cpu_usage")
        pre_system_cpu = precpu_stats.get("system_cpu_usage")
        if not isinstance(system_cpu, (int, float)) or not isinstance(pre_system_cpu, (int, float)):
            return None
        system_delta = system_cpu - pre_system_cpu
        cpu_delta = (cpu_usage.get("total_usage") or 0) - (pre_cpu_usage.get("total_usage") or 0)
        if system_delta <= 0 or cpu_delta < 0:
            return None
        online_cpus = cpu_stats.get("online_cpus") or len(cpu_usage.get("percpu_usage") or []) or 1
        return round(cpu_delta / system_delta * online_cpus * 100.0, 2)

    @staticmethod
    def _container_memory_usage(stats: dict) -> dict[str, int | None]:
        """提取内存用量/上限；cgroup v2 无 inactive_file 时退化为 usage。"""
        memory_stats = stats.get("memory_stats") or {}
        usage = memory_stats.get("usage")
        limit = memory_stats.get("limit")
        cache = (memory_stats.get("stats") or {}).get("inactive_file")
        return {
            "usage": int(usage) - int(cache) if isinstance(usage, int) and isinstance(cache, int) else usage,
            "raw_usage": usage if isinstance(usage, int) else None,
            "limit": limit if isinstance(limit, int) else None,
        }

    @staticmethod
    def _container_network_totals(stats: dict) -> dict[str, int]:
        """汇总各网卡的收/发字节数。"""
        received = 0
        sent = 0
        for interface in (stats.get("networks") or {}).values():
            if not isinstance(interface, dict):
                continue
            received += int(interface.get("rx_bytes") or 0)
            sent += int(interface.get("tx_bytes") or 0)
        return {"rx_bytes": received, "tx_bytes": sent}

    def _container_stats_batch(self, *, client, payload: dict) -> dict:
        """批量采集容器资源占用。

        逐容器 ``stats(stream=False)`` 需要约 1 秒采样窗口，串行采集十来个
        容器就要十几秒；这里用有界线程池并发采样，并限制单次容器数量，
        避免大量容器时把节点 IO 打满。
        """
        containers = client.containers.list(
            all=self._coerce_bool(payload.get("all"), True),
            filters=payload.get("filters") if isinstance(payload.get("filters"), dict) else None,
        )
        if self._coerce_bool(payload.get("running_only"), False):
            # 面板把 paused 也算作"仍占资源"，采样范围要与之一致，否则
            # 暂停中的容器永远取不到数据、界面一直停在占位符上。
            containers = [c for c in containers if c.status in _STATS_SAMPLE_STATUSES]
        limit = self._coerce_int(payload.get("limit"), 200, 1, 500)
        containers = containers[:limit]

        def sample(container) -> dict[str, object] | None:
            if container.status not in _STATS_SAMPLE_STATUSES:
                return None
            try:
                stats = container.stats(stream=False)
            except Exception as exc:
                logger.warning(f"Docker容器统计采样失败 {container.short_id}: {exc}")
                return None
            if not isinstance(stats, dict):
                return None
            memory = self._container_memory_usage(stats)
            network = self._container_network_totals(stats)
            return {
                "id": container.id,
                "cpu_percent": self._container_cpu_percent(stats),
                "memory_usage": memory["usage"],
                "memory_limit": memory["limit"],
                "network_rx_bytes": network["rx_bytes"],
                "network_tx_bytes": network["tx_bytes"],
                "pids": (stats.get("pids_stats") or {}).get("current"),
            }

        workers = min(16, max(1, len(containers)))
        if workers == 1:
            samples = [sample(container) for container in containers]
        else:
            with ThreadPoolExecutor(max_workers=workers) as executor:
                samples = list(executor.map(sample, containers))
        return {
            "sampled_at": int(time.time()),
            "items": [item for item in samples if item],
        }

    def _network_summary(self, network):
        attrs = network.attrs or {}
        return {
            "id": network.id,
            "short_id": network.short_id,
            "name": network.name,
            "driver": attrs.get("Driver"),
            "scope": attrs.get("Scope"),
            "containers": attrs.get("Containers") or {},
            "labels": attrs.get("Labels") or {},
        }

    def _volume_summary(self, volume):
        attrs = volume.attrs or {}
        return {
            "name": volume.name,
            "driver": attrs.get("Driver"),
            "mountpoint": attrs.get("Mountpoint"),
            "labels": attrs.get("Labels") or {},
            "scope": attrs.get("Scope"),
            "created_at": attrs.get("CreatedAt"),
        }

    async def _send_success(self, source_payload: dict, resource: str, operation: str, data: Any):
        await self._ws.websocket_send_json({
            "action": "docker:result",
            "data": {
                "request_id": source_payload.get("request_id"),
                "resource": resource,
                "operation": operation,
                "ok": True,
                "data": self._json_safe(data),
            }
        })

    async def _send_error(self, source_payload: dict, resource: str, operation: str, message: str):
        await self._ws.websocket_send_json({
            "action": "docker:result",
            "data": {
                "request_id": source_payload.get("request_id"),
                "resource": resource,
                "operation": operation,
                "ok": False,
                "error": message,
            }
        })

    def _safe_config(self) -> dict:
        if not self._safe_config_getter:
            return {}
        try:
            return self._safe_config_getter() or {}
        except Exception:
            return {}

    def _safe_enabled(self, key: str, default: bool = False) -> bool:
        return bool(self._safe_config().get(key, default))

    @staticmethod
    def _containerized_node() -> bool:
        return Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()

    def _resolve_host_mount_path(self, path: Path) -> Path:
        """把节点进程视角的数据路径映射为 Docker daemon 可见的宿主路径。

        节点自身运行在容器里并通过 ``docker.sock`` 创建兄弟容器时，``/app/data``
        只是节点容器内的路径，宿主 daemon 不认（表现为 ``mounts denied: The path
        ... is not shared from the host``）。配置 ``host_data_root`` 后，托管工作区
        挂载前把数据根前缀替换成宿主路径；未配置时保持原值，裸机部署行为不变。

        Args:
            path: 节点进程视角的绝对路径。

        Returns:
            Docker daemon 可直接接受的宿主路径。
        """
        raw_host_root = str(self._safe_config().get("host_data_root") or "").strip()
        if not raw_host_root:
            if self._containerized_node():
                raise SecurityError(
                    f"容器化节点无法映射托管挂载 {path}，请在 [safe] 设置 host_data_root "
                    f"为节点数据目录 {data_root()} 对应的宿主机绝对路径"
                )
            return path
        if not Path(raw_host_root).is_absolute() or ".." in Path(raw_host_root).parts:
            raise SecurityError("host_data_root 必须是无路径穿越的宿主机绝对路径")
        container_root = data_root()
        try:
            relative = path.resolve().relative_to(container_root)
        except ValueError:
            return path
        return Path(raw_host_root).joinpath(relative)

    @staticmethod
    def _required(payload: dict, *keys: str) -> Any:
        for key in keys:
            value = payload.get(key)
            if value not in (None, ""):
                return value
        raise ValueError(f"缺少参数: {'/'.join(keys)}")

    @staticmethod
    def _coerce_int(value: Any, default: int, minimum: int | None = None, maximum: int | None = None) -> int:
        try:
            result = int(value)
        except (TypeError, ValueError):
            result = default
        if minimum is not None:
            result = max(minimum, result)
        if maximum is not None:
            result = min(maximum, result)
        return result

    @staticmethod
    def _coerce_bool(value: Any, default: bool = False) -> bool:
        if value is None:
            return default
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return value != 0
        text = str(value).strip().lower()
        if text in {"1", "true", "yes", "on"}:
            return True
        if text in {"0", "false", "no", "off"}:
            return False
        return default

    @staticmethod
    def _dict_or_empty(value: Any) -> dict:
        return value if isinstance(value, dict) else {}

    @staticmethod
    def _json_safe(value: Any):
        try:
            return json.loads(json.dumps(value, default=str))
        except Exception:
            return str(value)

    @staticmethod
    def _split_image_reference(image: str) -> tuple[str, str | None]:
        image = str(image or "").strip()
        if not image:
            return "", None
        repository, separator, digest = image.partition("@")
        if separator:
            return image, None
        last_part = repository.rsplit("/", 1)[-1]
        if ":" in last_part:
            repository, tag = repository.rsplit(":", 1)
            return repository, tag
        return repository, None

    @staticmethod
    def _parse_json_lines(output: str) -> list:
        stripped = output.strip()
        if not stripped:
            return []
        if stripped.startswith("["):
            parsed = json.loads(stripped)
            return parsed if isinstance(parsed, list) else [parsed]
        return [json.loads(line) for line in output.splitlines() if line.strip()]

    def registry_sync(self, payload: dict) -> dict:
        """同步仓库账户到节点的 Docker 配置。

        仅收敛 Panel 已管理的 insecure registry 与认证项，绝不删除
        节点管理员手工维护的 Docker 配置。同步状态中只保存受管 registry
        键名，不保存用户名或密码。
        """
        accounts = payload.get("accounts")
        if not isinstance(accounts, list):
            raise ValueError("accounts 参数必须为列表")
        if not self._safe_enabled("docker_manager", False):
            raise SecurityError("Docker管理未启用")

        insecure_registries: set[str] = set()
        auth_entries: dict[str, dict[str, str]] = {}
        updated_count = 0

        for account in accounts:
            if not isinstance(account, dict):
                continue
            # Panel 端发送 registry_url，兼容旧格式 url
            url = str(account.get("registry_url", "") or account.get("url", "")).strip()
            if not url:
                continue
            username = str(account.get("username", "")).strip()
            password = str(account.get("password", "")).strip()
            # Panel 端发送 is_insecure，兼容旧格式 insecure
            insecure = bool(account.get("is_insecure", False) or account.get("insecure", False))

            if insecure:
                insecure_registries.add(url)

            if username and password:
                auth_key = url
                # Docker Hub 的 auth key 是 https://index.docker.io/v1/
                if url in ("docker.io", "index.docker.io", "registry-1.docker.io"):
                    auth_key = "https://index.docker.io/v1/"
                auth_entries[auth_key] = {
                    "auth": base64.b64encode(f"{username}:{password}".encode()).decode(),
                }

            updated_count += 1

        daemon_config = _read_json_object(_DAEMON_CONFIG_PATH, "Docker daemon 配置")
        auth_config = _read_json_object(_DOCKER_AUTH_CONFIG_PATH, "Docker 认证配置")
        state_path = _registry_sync_state_path()
        state = _read_json_object(state_path, "仓库同步状态")
        previous_insecure, previous_auth_keys = _managed_registry_entries(state)

        current_insecure = daemon_config.get("insecure-registries", [])
        if not isinstance(current_insecure, list) or not all(isinstance(item, str) for item in current_insecure):
            raise ValueError("Docker daemon 配置 insecure-registries 必须是字符串数组")
        next_daemon_config = dict(daemon_config)
        next_daemon_config["insecure-registries"] = sorted(
            (set(current_insecure) - previous_insecure) | insecure_registries
        )

        current_auths = auth_config.get("auths", {})
        if not isinstance(current_auths, dict):
            raise ValueError("Docker 认证配置 auths 必须是对象")
        next_auth_config = dict(auth_config)
        next_auths = {key: value for key, value in current_auths.items() if key not in previous_auth_keys}
        next_auths.update(auth_entries)
        next_auth_config["auths"] = next_auths
        next_state = {
            "managed_insecure_registries": sorted(insecure_registries),
            "managed_auth_keys": sorted(auth_entries),
        }

        daemon_changed = next_daemon_config != daemon_config
        auth_changed = next_auth_config != auth_config
        daemon_written = False
        auth_written = False
        try:
            if daemon_changed:
                _atomic_write_json(_DAEMON_CONFIG_PATH, next_daemon_config)
                daemon_written = True
            if auth_changed:
                _atomic_write_json(_DOCKER_AUTH_CONFIG_PATH, next_auth_config, mode=0o600)
                auth_written = True
            _atomic_write_json(state_path, next_state, mode=0o600)
        except Exception as exc:
            rollback_errors: list[str] = []
            if auth_written:
                try:
                    _atomic_write_json(_DOCKER_AUTH_CONFIG_PATH, auth_config, mode=0o600)
                except Exception as rollback_exc:  # pragma: no cover - defensive filesystem failure
                    rollback_errors.append(f"auths 回滚失败: {rollback_exc}")
            if daemon_written:
                try:
                    _atomic_write_json(_DAEMON_CONFIG_PATH, daemon_config)
                except Exception as rollback_exc:  # pragma: no cover - defensive filesystem failure
                    rollback_errors.append(f"daemon 回滚失败: {rollback_exc}")
            details = f"仓库配置同步失败: {exc}"
            if rollback_errors:
                details = f"{details}; {'; '.join(rollback_errors)}"
            raise RuntimeError(details) from exc

        return {
            "updated_count": updated_count,
            "results": {
                "insecure_registries": "updated" if daemon_changed else "unchanged",
                "auths": "updated" if auth_changed else "unchanged",
            },
        }
