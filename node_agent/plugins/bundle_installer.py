"""Panel 管理节点插件 bundle 的通用下载、校验与原子安装。"""
from __future__ import annotations

import hashlib
import errno
import inspect
import io
import json
import os
import shutil
import tarfile
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol

import aiohttp

from node_agent.protocol.parsers import PluginSyncPayload
from node_agent.plugins.bundle_trust import verify_bundle_signature
from node_agent.security.network_policy import validate_trusted_download_url
from node_agent.security.tls import build_artifact_ssl_context


_MAX_BUNDLE_BYTES = 64 * 1024 * 1024
_MAX_EXTRACTED_BYTES = 256 * 1024 * 1024
_MAX_ARCHIVE_MEMBERS = 4096
_METADATA_FILE = ".panel-bundle.json"
_ARCHIVE_FILE = ".panel-bundle.tar.gz"


class _PluginManagerPort(Protocol):
    """安装器依赖的最小节点插件管理接口。"""

    def unload_plugin(self, plugin_id: str) -> None:
        """卸载当前运行时。"""

    def load_plugin(
        self,
        dir_name: str,
        ws: object = None,
        config: Callable[[], dict[str, object]] | None = None,
        confirm_sandbox_disable: bool = False,
    ) -> object:
        """从节点运行时目录加载插件。"""

    def get_plugin(self, plugin_id: str) -> object | None:
        """返回已加载插件。"""


DownloadBundle = Callable[[str, int], bytes | Awaitable[bytes]]


@dataclass(frozen=True)
class NodePluginInstallResult:
    """节点插件同步结果。"""

    plugin_id: str
    version: str
    sha256: str
    changed: bool


class NodePluginBundleInstaller:
    """以原子替换和失败回滚方式安装 Panel 发布的节点插件。"""

    def __init__(
        self,
        *,
        plugins_root: Path,
        download_bundle: DownloadBundle | None = None,
    ) -> None:
        """初始化运行时目录和可替换下载器。"""
        self._plugins_root_path = plugins_root.absolute()
        if self._plugins_root_path.is_symlink():
            raise ValueError("节点插件运行时根目录不得为符号链接")
        self._plugins_root = self._plugins_root_path.resolve()
        self._download_bundle = download_bundle

    async def install(
        self,
        payload: PluginSyncPayload,
        *,
        manager: _PluginManagerPort,
        websocket: object,
        config_getter: Callable[[], dict[str, object]],
    ) -> NodePluginInstallResult:
        """下载、校验并原子安装一个节点插件 bundle。"""
        verify_bundle_signature(payload, config_getter=config_getter)
        if self._plugins_root_path.is_symlink():
            raise ValueError("节点插件运行时根目录不得为符号链接")
        self._plugins_root.mkdir(parents=True, exist_ok=True)
        target = self._plugins_root / payload.plugin_id
        if target.is_symlink():
            raise ValueError("节点插件目标目录不得为符号链接")
        if self._matches_installed_bundle(target, payload):
            if manager.get_plugin(payload.plugin_id) is None:
                manager.load_plugin(payload.plugin_id, websocket, config_getter)
                if manager.get_plugin(payload.plugin_id) is None:
                    raise RuntimeError(f"节点插件 {payload.plugin_id} 加载失败")
            return NodePluginInstallResult(
                plugin_id=payload.plugin_id,
                version=payload.version,
                sha256=payload.sha256,
                changed=False,
            )

        bundle = await self._read_bundle(payload, config_getter=config_getter)
        staging_root = Path(tempfile.mkdtemp(
            prefix=f".sync-{payload.plugin_id}-",
            dir=str(self._plugins_root),
        ))
        candidate = staging_root / "candidate"
        backup = staging_root / "previous"
        had_previous = target.exists()
        try:
            candidate.mkdir()
            self._extract_bundle(bundle, candidate)
            self._validate_candidate(candidate, payload)
            self._write_metadata(candidate, payload, bundle)

            # Refusal to unload means old runtime/files remain untouched; rollback
            # must not delete an active owner when no replacement has begun.
            manager.unload_plugin(payload.plugin_id)
            backup_ready = False
            try:
                if had_previous:
                    try:
                        os.replace(target, backup)
                    except OSError as exc:
                        if exc.errno != errno.EXDEV:
                            raise
                        shutil.copytree(target, backup, symlinks=True)
                        backup_ready = True
                        shutil.rmtree(target)
                    else:
                        backup_ready = True
                os.replace(candidate, target)
                manager.load_plugin(payload.plugin_id, websocket, config_getter)
                if manager.get_plugin(payload.plugin_id) is None:
                    raise RuntimeError(f"节点插件 {payload.plugin_id} 加载失败")
            except Exception as original:
                # 恢复失败必须保留原始根因：直接 raise 恢复异常会把
                # 「安装失败的真实原因」从错误串里顶掉（掩盖性报错）。
                try:
                    self._restore_previous_runtime(
                        manager=manager,
                        plugin_id=payload.plugin_id,
                        target=target,
                        backup=backup,
                        websocket=websocket,
                        config_getter=config_getter,
                        had_previous=had_previous,
                        backup_ready=backup_ready,
                    )
                except Exception as restore_error:
                    raise RuntimeError(
                        f"节点插件 {payload.plugin_id} 回滚恢复亦失败"
                        f"（原始安装失败: {original}）"
                    ) from original
                raise

            if backup.exists():
                shutil.rmtree(backup)
            return NodePluginInstallResult(
                plugin_id=payload.plugin_id,
                version=payload.version,
                sha256=payload.sha256,
                changed=True,
            )
        finally:
            shutil.rmtree(staging_root, ignore_errors=True)

    async def _read_bundle(
        self,
        payload: PluginSyncPayload,
        *,
        config_getter: Callable[[], dict[str, object]],
    ) -> bytes:
        """读取并校验 bundle 长度与 SHA-256。"""
        if self._download_bundle is None:
            result = self._download_http_bundle(
                payload.bundle_url,
                min(payload.size_bytes, _MAX_BUNDLE_BYTES),
                ssl_context=build_artifact_ssl_context(config_getter() or {}),
                config_getter=config_getter,
            )
        else:
            result = self._download_bundle(
                payload.bundle_url,
                min(payload.size_bytes, _MAX_BUNDLE_BYTES),
            )
        bundle = await result if inspect.isawaitable(result) else result
        if not isinstance(bundle, bytes):
            raise TypeError("节点插件下载器必须返回 bytes")
        if len(bundle) != payload.size_bytes:
            raise ValueError("节点插件 bundle 大小不匹配")
        if hashlib.sha256(bundle).hexdigest() != payload.sha256:
            raise ValueError("节点插件 bundle 哈希不匹配")
        return bundle

    @staticmethod
    async def _download_http_bundle(
        url: str,
        size_limit: int,
        *,
        ssl_context: object = None,
        config_getter: Callable[[], dict[str, object]] | None = None,
    ) -> bytes:
        """流式下载已签名的 Panel bundle，禁止重定向和超限响应。"""
        validated_url = validate_trusted_download_url(
            url,
            field="bundle_url",
            config_getter=config_getter,
        )
        timeout = aiohttp.ClientTimeout(total=300, connect=30, sock_read=60)
        chunks: list[bytes] = []
        received = 0
        connector = aiohttp.TCPConnector(ssl=ssl_context) if ssl_context is not None else None
        async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
            async with session.get(validated_url, allow_redirects=False) as response:
                response.raise_for_status()
                declared_length = response.content_length
                if declared_length is not None and declared_length > size_limit:
                    raise ValueError("节点插件 bundle 响应超出限制")
                async for chunk in response.content.iter_chunked(1024 * 1024):
                    received += len(chunk)
                    if received > size_limit:
                        raise ValueError("节点插件 bundle 下载超出限制")
                    chunks.append(chunk)
        return b"".join(chunks)

    @staticmethod
    def _extract_bundle(bundle: bytes, destination: Path) -> None:
        """逐成员安全解包，拒绝链接、特殊文件、重复路径和 zip-slip。"""
        extracted_bytes = 0
        seen_paths: set[PurePosixPath] = set()
        with tarfile.open(fileobj=io.BytesIO(bundle), mode="r:gz") as archive:
            members = archive.getmembers()
            if len(members) > _MAX_ARCHIVE_MEMBERS:
                raise ValueError("节点插件 bundle 文件数量超出限制")
            for member in members:
                relative = PurePosixPath(member.name)
                if (
                    not member.name
                    or relative.is_absolute()
                    or ".." in relative.parts
                    or relative in seen_paths
                    or relative.as_posix() in {_METADATA_FILE, _ARCHIVE_FILE}
                ):
                    raise ValueError(f"节点插件 bundle 路径非法: {member.name}")
                seen_paths.add(relative)
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    raise ValueError(f"节点插件 bundle 成员类型非法: {member.name}")
                output_path = destination.joinpath(*relative.parts)
                if member.isdir():
                    output_path.mkdir(parents=True, exist_ok=True)
                    output_path.chmod(0o755)
                    continue
                if not member.isfile():
                    raise ValueError(f"节点插件 bundle 成员类型非法: {member.name}")
                extracted_bytes += member.size
                if extracted_bytes > _MAX_EXTRACTED_BYTES:
                    raise ValueError("节点插件 bundle 解压后超出限制")
                source = archive.extractfile(member)
                if source is None:
                    raise ValueError(f"节点插件 bundle 成员不可读: {member.name}")
                output_path.parent.mkdir(parents=True, exist_ok=True)
                with output_path.open("wb") as target_file:
                    shutil.copyfileobj(source, target_file, length=1024 * 1024)
                output_path.chmod(0o644)

    @staticmethod
    def _validate_candidate(candidate: Path, payload: PluginSyncPayload) -> None:
        """确认 bundle manifest 与 Panel owner/version 完全一致。"""
        manifest_path = candidate / "plugin.json"
        handler_path = candidate / "handler.py"
        if not manifest_path.is_file() or not handler_path.is_file():
            raise ValueError("节点插件 bundle 缺少 plugin.json 或 handler.py")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("节点插件 manifest 无法解析") from exc
        if not isinstance(manifest, dict):
            raise ValueError("节点插件 manifest 顶层必须是对象")
        if str(manifest.get("id") or "") != payload.plugin_id:
            raise ValueError("节点插件 manifest owner 不匹配")
        if str(manifest.get("version") or "") != payload.version:
            raise ValueError("节点插件 manifest version 不匹配")

    @staticmethod
    def _write_metadata(candidate: Path, payload: PluginSyncPayload, bundle: bytes) -> None:
        """写入不含预签名 URL 的元数据及原始签名归档。"""
        metadata_path = candidate / _METADATA_FILE
        metadata_path.write_text(json.dumps({
            "plugin_id": payload.plugin_id,
            "version": payload.version,
            "sha256": payload.sha256,
            "size_bytes": payload.size_bytes,
            "archive_format": payload.archive_format,
            "signature_schema": payload.signature_schema,
            "signature_scheme": payload.signature_scheme,
            "signing_key_id": payload.signing_key_id,
            "bundle_signature": payload.bundle_signature,
            "signature_issued_at": payload.signature_issued_at,
            "signature_expires_at": payload.signature_expires_at,
            "sync_request_id": payload.sync_request_id,
        }, sort_keys=True), encoding="utf-8")
        metadata_path.chmod(0o600)
        archive_path = candidate / _ARCHIVE_FILE
        archive_path.write_bytes(bundle)
        archive_path.chmod(0o600)

    @staticmethod
    def _matches_installed_bundle(target: Path, payload: PluginSyncPayload) -> bool:
        """判断当前目录是否已安装同一版本和内容哈希。"""
        metadata_path = target / _METADATA_FILE
        archive_path = target / _ARCHIVE_FILE
        if (
            not metadata_path.is_file()
            or metadata_path.is_symlink()
            or not archive_path.is_file()
            or archive_path.is_symlink()
        ):
            return False
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return False
        if archive_path.stat().st_size != payload.size_bytes:
            return False
        if hashlib.sha256(archive_path.read_bytes()).hexdigest() != payload.sha256:
            return False
        return metadata == {
            "plugin_id": payload.plugin_id,
            "version": payload.version,
            "sha256": payload.sha256,
            "size_bytes": payload.size_bytes,
            "archive_format": payload.archive_format,
            "signature_schema": payload.signature_schema,
            "signature_scheme": payload.signature_scheme,
            "signing_key_id": payload.signing_key_id,
            "bundle_signature": payload.bundle_signature,
            "signature_issued_at": payload.signature_issued_at,
            "signature_expires_at": payload.signature_expires_at,
            "sync_request_id": payload.sync_request_id,
        }

    @staticmethod
    def _restore_previous_runtime(
        *,
        manager: _PluginManagerPort,
        plugin_id: str,
        target: Path,
        backup: Path,
        websocket: object,
        config_getter: Callable[[], dict[str, object]],
        had_previous: bool,
        backup_ready: bool,
    ) -> None:
        """删除失败版本并尽力恢复旧目录与旧运行时。"""
        manager.unload_plugin(plugin_id)
        if target.exists():
            shutil.rmtree(target)
        if not had_previous:
            return
        if not backup_ready:
            if not target.exists():
                raise RuntimeError(f"节点插件 {plugin_id} 回滚备份丢失")
            manager.load_plugin(plugin_id, websocket, config_getter)
            if manager.get_plugin(plugin_id) is None:
                raise RuntimeError(f"节点插件 {plugin_id} 旧版本恢复失败")
            return
        if not backup.exists():
            raise RuntimeError(f"节点插件 {plugin_id} 回滚备份丢失")
        os.replace(backup, target)
        manager.load_plugin(plugin_id, websocket, config_getter)
        if manager.get_plugin(plugin_id) is None:
            raise RuntimeError(f"节点插件 {plugin_id} 旧版本恢复失败")


__all__ = ["NodePluginBundleInstaller", "NodePluginInstallResult"]
