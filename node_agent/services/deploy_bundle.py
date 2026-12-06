"""文件包部署服务 — 处理 Panel 下发的 deploy_bundle 指令"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from urllib.parse import urlparse

import aiohttp

from node_agent.security.network_policy import validate_trusted_download_url
from utils.logger import logger
from utils.security import SecurityError, safe_join

# 允许部署的目标目录白名单
ALLOWED_DEPLOY_DIRS = ["/opt", "/srv", "/home", "/tmp/deploy"]

# 允许的文件权限
ALLOWED_MODES = frozenset({"0644", "0755", "0600", "0700", "0664", "0775"})
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_DEPLOY_FILE_BYTES = 512 * 1024 * 1024
MIN_MANIFEST_FILES = 1
MAX_MANIFEST_FILES = 5000
MAX_MANIFEST_REL_PATH_LENGTH = 1024
MAX_MANIFEST_URL_LENGTH = 4096
MANIFEST_ENTRY_FIELDS = frozenset({"rel_path", "file_hash", "download_url", "mode"})


@dataclass(frozen=True)
class DeployManifestEntry:
    rel_path: str
    file_hash: str
    download_url: str
    mode: str


class DeployBundleService:
    def __init__(
        self,
        client,
        safe_config_getter: Callable[[], Mapping[str, object]] | None = None,
    ):
        self.client = client
        self._safe_config_getter = safe_config_getter
        self._active_tasks: dict[str, bool] = {}  # task_uuid -> cancelled

    async def deploy(
        self,
        task_uuid: str,
        bundle_type: str,
        manifest_url: str,
        manifest_hash: str,
        target_dir: str,
        backup: bool,
        rollback_on_fail: bool,
    ) -> None:
        """执行文件包部署"""
        # 1. 路径安全校验
        if not self._check_target_dir(target_dir):
            await self._send_complete(task_uuid, "failure", f"目标目录不在白名单: {target_dir}")
            return

        # 2. 下载并校验 manifest
        try:
            manifest = await self._download_manifest(manifest_url, manifest_hash)
        except Exception as e:
            logger.error(f"[DeployBundle] 下载清单失败: {e}")
            await self._send_complete(task_uuid, "failure", f"下载清单失败: {e}")
            return
        try:
            manifest_entries = self._parse_manifest_entries(manifest, target_dir)
        except (ValueError, SecurityError) as e:
            logger.warning(f"[DeployBundle] 部署清单校验失败: {e}")
            await self._send_complete(task_uuid, "failure", f"部署清单非法: {e}")
            return

        # 3. 备份（如果需要）
        if backup:
            await self._create_backup(task_uuid, target_dir, manifest_entries)

        # 4. 逐文件下载部署
        downloaded = 0
        skipped = 0
        failed_files: list[str] = []
        for entry in manifest_entries:
            if self._active_tasks.get(task_uuid):
                await self._send_complete(task_uuid, "failure", "用户中止")
                return

            rel_path = entry.rel_path

            try:
                final_path = str(safe_join(target_dir, rel_path))
            except SecurityError:
                logger.warning(f"[DeployBundle] 部署期间路径变为不安全: {rel_path}")
                if rollback_on_fail:
                    await self._rollback(task_uuid, target_dir)
                    await self._send_complete(task_uuid, "failure", f"路径变更已回滚: {rel_path}")
                    return
                failed_files.append(rel_path)
                continue

            # 增量同步：检查本地文件 hash
            if os.path.exists(final_path):
                local_hash = await asyncio.to_thread(self._file_sha256, final_path)
                if local_hash == entry.file_hash:
                    skipped += 1
                    continue

            # 下载文件
            try:
                await self._download_file(
                    entry.download_url,
                    final_path,
                    entry.file_hash,
                    entry.mode,
                )
                downloaded += 1
                await self._send_progress(task_uuid, "file_done", rel_path, downloaded)
            except Exception as e:
                logger.error(f"[DeployBundle] 下载失败 {rel_path}: {e}")
                if rollback_on_fail:
                    await self._rollback(task_uuid, target_dir)
                    await self._send_complete(task_uuid, "failure", f"下载失败已回滚: {rel_path}")
                    return
                failed_files.append(rel_path)

        if failed_files:
            await self._send_complete(
                task_uuid,
                "failure",
                f"{len(failed_files)} 个文件下载失败",
                downloaded=downloaded,
                skipped=skipped,
            )
            return
        await self._send_complete(task_uuid, "success", "", downloaded=downloaded, skipped=skipped)

    def cancel(self, task_uuid: str):
        """取消部署任务"""
        self._active_tasks[task_uuid] = True

    def _check_target_dir(self, target_dir: str) -> bool:
        """路径安全校验"""
        try:
            real = Path(target_dir).expanduser().resolve()
        except Exception:
            return False
        for allowed in ALLOWED_DEPLOY_DIRS:
            allowed_path = Path(allowed).resolve()
            if real == allowed_path or allowed_path in real.parents:
                return True
        return False

    def _check_rel_path(self, rel_path: str) -> bool:
        """相对路径安全校验"""
        if (
            not isinstance(rel_path, str)
            or not rel_path
            or rel_path != rel_path.strip()
            or len(rel_path) > MAX_MANIFEST_REL_PATH_LENGTH
            or "\x00" in rel_path
            or "\\" in rel_path
            or any(ord(char) < 32 for char in rel_path)
            or os.path.isabs(rel_path)
            or PureWindowsPath(rel_path).drive
        ):
            return False
        parts = rel_path.split("/")
        if any(part in {"", ".", ".."} for part in parts):
            return False
        return True

    def _parse_manifest_entries(
        self,
        manifest: object,
        target_dir: str,
    ) -> tuple[DeployManifestEntry, ...]:
        """纯内存解析完整 manifest；任一条目非法即拒绝整份清单。"""
        if not isinstance(manifest, list):
            raise ValueError("清单必须是数组")
        if not MIN_MANIFEST_FILES <= len(manifest) <= MAX_MANIFEST_FILES:
            raise ValueError(
                f"清单文件数必须在 {MIN_MANIFEST_FILES} 到 {MAX_MANIFEST_FILES} 之间"
            )

        parsed_entries: list[DeployManifestEntry] = []
        for index, raw_entry in enumerate(manifest):
            label = f"清单第 {index + 1} 项"
            if not isinstance(raw_entry, dict):
                raise ValueError(f"{label}必须是对象")
            unknown_fields = set(raw_entry) - MANIFEST_ENTRY_FIELDS
            if unknown_fields:
                raise ValueError(f"{label}包含未知字段: {sorted(unknown_fields)}")
            missing_fields = MANIFEST_ENTRY_FIELDS - set(raw_entry)
            if missing_fields:
                raise ValueError(f"{label}缺少必填字段: {sorted(missing_fields)}")

            rel_path = raw_entry["rel_path"]
            if not self._check_rel_path(rel_path):
                raise ValueError(f"{label} rel_path 非法")
            try:
                safe_join(target_dir, rel_path)
            except SecurityError as exc:
                raise ValueError(f"{label} rel_path 越界") from exc

            file_hash = raw_entry["file_hash"]
            if not isinstance(file_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", file_hash):
                raise ValueError(f"{label} file_hash 必须是小写 SHA-256")

            download_url = raw_entry["download_url"]
            if (
                not isinstance(download_url, str)
                or not download_url
                or download_url != download_url.strip()
                or len(download_url) > MAX_MANIFEST_URL_LENGTH
                or any(ord(char) < 32 for char in download_url)
            ):
                raise ValueError(f"{label} download_url 非法")
            try:
                parsed_url = urlparse(download_url)
                parsed_port = parsed_url.port
                if (
                    parsed_url.scheme not in {"http", "https"}
                    or not parsed_url.hostname
                    or parsed_url.username
                    or parsed_url.password
                    or parsed_port == 0
                ):
                    raise ValueError(f"{label} download_url 非法")
            except ValueError as exc:
                raise ValueError(f"{label} download_url 非法") from exc

            mode = raw_entry["mode"]
            if not isinstance(mode, str) or mode not in ALLOWED_MODES:
                raise ValueError(f"{label} mode 非法")

            parsed_entries.append(DeployManifestEntry(
                rel_path=rel_path,
                file_hash=file_hash,
                download_url=download_url,
                mode=mode,
            ))
        return tuple(parsed_entries)

    async def _download_manifest(self, url: str, expected_hash: str) -> object:
        """下载并校验 manifest"""
        url = validate_trusted_download_url(
            url,
            config_getter=self._safe_config_getter,
            field="manifest_url",
        )
        async with aiohttp.ClientSession() as session:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                if resp.status != 200:
                    raise ValueError(f"清单下载失败: HTTP {resp.status}")
                content = await self._read_limited(resp, MAX_MANIFEST_BYTES)
                actual_hash = hashlib.sha256(content).hexdigest()
                if actual_hash != expected_hash:
                    raise ValueError(f"清单 hash 不匹配: {actual_hash} != {expected_hash}")
                return json.loads(content)

    async def _download_file(self, url: str, dest: str, expected_hash: str, mode: str):
        """下载单个文件并校验"""
        url = validate_trusted_download_url(
            url,
            config_getter=self._safe_config_getter,
            field="download_url",
        )
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        async with aiohttp.ClientSession() as session:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=300)) as resp:
                if resp.status != 200:
                    raise ValueError(f"文件下载失败: HTTP {resp.status}")
                content = await self._read_limited(resp, MAX_DEPLOY_FILE_BYTES)
                actual_hash = hashlib.sha256(content).hexdigest()
                if actual_hash != expected_hash:
                    raise ValueError(f"文件 hash 不匹配")
                with open(dest, "wb") as f:
                    f.write(content)
                os.chmod(dest, int(mode, 8))

    async def _read_limited(self, resp: aiohttp.ClientResponse, max_bytes: int) -> bytes:
        content_length = resp.headers.get("Content-Length")
        if content_length:
            try:
                if int(content_length) > max_bytes:
                    raise ValueError(f"响应体过大: {content_length}")
            except ValueError as e:
                raise ValueError(f"响应体大小非法: {content_length}") from e
        chunks = []
        total = 0
        while True:
            chunk = await resp.content.read(8192)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"响应体超过大小限制: {max_bytes}")
            chunks.append(chunk)
        return b"".join(chunks)

    def _file_sha256(self, path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()

    async def _create_backup(
        self,
        task_uuid: str,
        target_dir: str,
        manifest: tuple[DeployManifestEntry, ...],
    ):
        """部署前备份"""
        backup_dir = f"/var/lib/tenon/backups/{task_uuid}"
        os.makedirs(backup_dir, exist_ok=True)
        for entry in manifest:
            rel_path = entry.rel_path
            if not self._check_rel_path(rel_path):
                continue
            try:
                src = str(safe_join(target_dir, rel_path))
                dst = str(safe_join(backup_dir, rel_path))
            except SecurityError:
                continue
            if os.path.exists(src):
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)

    async def _rollback(self, task_uuid: str, target_dir: str):
        """回滚到备份"""
        backup_dir = f"/var/lib/tenon/backups/{task_uuid}"
        if not os.path.exists(backup_dir):
            return
        for root, dirs, files in os.walk(backup_dir):
            for f in files:
                src = os.path.join(root, f)
                rel = os.path.relpath(src, backup_dir)
                if not self._check_rel_path(rel):
                    continue
                try:
                    dst = str(safe_join(target_dir, rel))
                except SecurityError:
                    continue
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)

    async def _send_progress(self, task_uuid, event, file_path="", downloaded=0):
        await self.client.websocket_send_json({
            "action": "file:deploy_bundle_progress",
            "data": {
                "task_uuid": task_uuid,
                "event": event,
                "file": file_path,
                "downloaded": downloaded,
                "timestamp": time.time(),
            },
        })

    async def _send_complete(self, task_uuid, status, error="", downloaded=0, skipped=0):
        await self.client.websocket_send_json({
            "action": "file:deploy_bundle_complete",
            "data": {
                "task_uuid": task_uuid,
                "status": status,
                "error": error,
                "downloaded": downloaded,
                "skipped": skipped,
                "timestamp": time.time(),
            },
        })
