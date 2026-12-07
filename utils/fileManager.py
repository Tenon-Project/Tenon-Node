import base64
import hashlib
import os
import shutil
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin, urlparse

import aiohttp

from utils.logger import logger
from utils.security import (
    SecurityError,
    ensure_dir,
    safe_data_dir,
    safe_join,
    sanitize_filename,
    validate_host_path_not_sensitive,
    validate_http_url,
    validate_sha256,
)

TEXT_READ_LIMIT = 1024 * 1024
DOWNLOAD_CHUNK_SIZE = 1024 * 1024
WRITE_LIMIT = 20 * 1024 * 1024
UPLOAD_LIMIT = 2 * 1024 * 1024 * 1024


class FileManager:
    __websocket: object
    __session: aiohttp.ClientSession
    __download_api_base: str
    __access_token: str
    __safe_config_getter: Callable[[], dict] | None

    def __init__(
            self,
            ws,
            session: aiohttp.ClientSession,
            download_api_base: str,
            access_token: str,
            safe_config_getter: Callable[[], dict] | None = None,
    ):
        self.__websocket = ws
        self.__session = session
        self.__download_api_base = download_api_base.rstrip("/")
        self.__access_token = access_token
        self.__safe_config_getter = safe_config_getter

    def with_transport(self, ws) -> "FileManager":
        """返回共享连接与配置、但使用指定请求级输出通道的副本。"""
        return FileManager(
            ws,
            self.__session,
            self.__download_api_base,
            self.__access_token,
            self.__safe_config_getter,
        )

    async def list_dir(self, payload: dict):
        payload = payload if isinstance(payload, dict) else {}
        show_hidden = bool(payload.get("show_hidden", True))
        try:
            path = self.__resolve_path(payload.get("path"), default_to_root=True)
            if not os.path.exists(path):
                return await self.__send_error(payload, "list", "路径不存在")
            if not os.path.isdir(path):
                return await self.__send_error(payload, "list", "目标不是目录")
            entries = []
            with os.scandir(path) as scanner:
                for entry in scanner:
                    if not show_hidden and entry.name.startswith("."):
                        continue
                    try:
                        stat = entry.stat(follow_symlinks=False)
                        is_dir = entry.is_dir(follow_symlinks=False)
                        is_file = entry.is_file(follow_symlinks=False)
                        entries.append({
                            "name": entry.name,
                            "path": entry.path,
                            "type": "dir" if is_dir else "file" if is_file else "other",
                            "size": stat.st_size,
                            "mode": oct(stat.st_mode & 0o777),
                            "mtime": stat.st_mtime,
                            "is_symlink": entry.is_symlink(),
                            "readable": os.access(entry.path, os.R_OK),
                            "writable": os.access(entry.path, os.W_OK),
                        })
                    except OSError as e:
                        entries.append({
                            "name": entry.name,
                            "path": entry.path,
                            "type": "unknown",
                            "error": str(e),
                        })
            entries.sort(key=lambda item: (item.get("type") != "dir", item.get("name", "").lower()))
            await self.__send_success(payload, "list", {
                "path": path,
                "parent": os.path.dirname(path) if os.path.dirname(path) != path else path,
                "entries": entries,
            })
        except Exception as e:
            logger.error(f"文件列表读取失败: {e}")
            await self.__send_error(payload, "list", str(e))

    async def read_file(self, payload: dict):
        payload = payload if isinstance(payload, dict) else {}
        try:
            if not self.__safe_enabled("file_manager_read", True):
                return await self.__send_error(payload, "read", "文件读取未启用")
            path = self.__resolve_path(payload.get("path"))
            if not path or not os.path.isfile(path):
                return await self.__send_error(payload, "read", "文件不存在")
            size = os.path.getsize(path)
            if size > TEXT_READ_LIMIT:
                return await self.__send_error(payload, "read", "文件超过1MB，请使用终端或文件分发处理")
            with open(path, "rb") as fd:
                raw = fd.read()
            try:
                content = raw.decode("utf-8")
                encoding = "utf-8"
                binary = False
            except UnicodeDecodeError:
                content = base64.b64encode(raw).decode("ascii")
                encoding = "base64"
                binary = True
            await self.__send_success(payload, "read", {
                "path": path,
                "name": os.path.basename(path),
                "size": size,
                "encoding": encoding,
                "binary": binary,
                "content": content,
            })
        except Exception as e:
            logger.error(f"文件读取失败: {e}")
            await self.__send_error(payload, "read", str(e))

    async def write_file(self, payload: dict):
        payload = payload if isinstance(payload, dict) else {}
        content = payload.get("content", "")
        encoding = payload.get("encoding") or "utf-8"
        try:
            if not self.__safe_enabled("file_manager_write", False):
                return await self.__send_error(payload, "write", "文件写入未启用")
            path = self.__resolve_path(payload.get("path"))
            if not path:
                return await self.__send_error(payload, "write", "路径不能为空")
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            if encoding == "base64":
                data = base64.b64decode(content)
            else:
                data = str(content).encode("utf-8")
            if len(data) > WRITE_LIMIT:
                return await self.__send_error(payload, "write", f"写入内容超过{WRITE_LIMIT}字节")
            with open(path, "wb") as fd:
                fd.write(data)
            await self.__send_success(payload, "write", {
                "path": path,
                "size": os.path.getsize(path),
            })
        except Exception as e:
            logger.error(f"文件写入失败: {e}")
            await self.__send_error(payload, "write", str(e))

    async def mkdir(self, payload: dict):
        payload = payload if isinstance(payload, dict) else {}
        try:
            if not self.__safe_enabled("file_manager_write", False):
                return await self.__send_error(payload, "mkdir", "目录创建未启用")
            path = self.__resolve_path(payload.get("path"))
            if not path:
                return await self.__send_error(payload, "mkdir", "路径不能为空")
            os.makedirs(path, exist_ok=bool(payload.get("parents", True)))
            await self.__send_success(payload, "mkdir", {"path": path})
        except Exception as e:
            logger.error(f"目录创建失败: {e}")
            await self.__send_error(payload, "mkdir", str(e))

    async def delete(self, payload: dict):
        payload = payload if isinstance(payload, dict) else {}
        recursive = bool(payload.get("recursive", False))
        try:
            if not self.__safe_enabled("file_manager_delete", False):
                return await self.__send_error(payload, "delete", "文件删除未启用")
            path = self.__resolve_path(payload.get("path"))
            if not path or not os.path.exists(path):
                return await self.__send_error(payload, "delete", "路径不存在")
            if Path(path).resolve() == self.__base_path():
                return await self.__send_error(payload, "delete", "不允许删除文件管理根目录")
            if os.path.isdir(path) and not os.path.islink(path):
                if recursive:
                    shutil.rmtree(path)
                else:
                    os.rmdir(path)
            else:
                os.remove(path)
            await self.__send_success(payload, "delete", {"path": path})
        except Exception as e:
            logger.error(f"删除文件失败: {e}")
            await self.__send_error(payload, "delete", str(e))

    async def rename(self, payload: dict):
        payload = payload if isinstance(payload, dict) else {}
        try:
            if not self.__safe_enabled("file_manager_write", False):
                return await self.__send_error(payload, "rename", "文件重命名未启用")
            source = self.__resolve_path(payload.get("path"))
            target = self.__resolve_path(payload.get("target_path"))
            if not source or not target:
                return await self.__send_error(payload, "rename", "路径不能为空")
            if not os.path.exists(source):
                return await self.__send_error(payload, "rename", "源路径不存在")
            target_parent = os.path.dirname(target)
            if target_parent:
                os.makedirs(target_parent, exist_ok=True)
            os.replace(source, target)
            await self.__send_success(payload, "rename", {
                "path": source,
                "target_path": target,
            })
        except Exception as e:
            logger.error(f"重命名文件失败: {e}")
            await self.__send_error(payload, "rename", str(e))

    async def chmod(self, payload: dict):
        payload = payload if isinstance(payload, dict) else {}
        mode = str(payload.get("mode") or "").strip()
        try:
            if not self.__safe_enabled("file_manager_chmod", False):
                return await self.__send_error(payload, "chmod", "权限修改未启用")
            path = self.__resolve_path(payload.get("path"))
            if not path or not mode:
                return await self.__send_error(payload, "chmod", "路径和权限不能为空")
            if not os.path.exists(path):
                return await self.__send_error(payload, "chmod", "路径不存在")
            if not self.__valid_chmod_mode(mode):
                raise ValueError()
            os.chmod(path, int(mode, 8))
            await self.__send_success(payload, "chmod", {
                "path": path,
                "mode": oct(os.stat(path, follow_symlinks=False).st_mode & 0o777),
            })
        except ValueError:
            await self.__send_error(payload, "chmod", "权限格式不正确，请使用 644 / 755 这样的八进制格式")
        except Exception as e:
            logger.error(f"修改文件权限失败: {e}")
            await self.__send_error(payload, "chmod", str(e))

    async def upload(self, payload: dict):
        payload = payload if isinstance(payload, dict) else {}
        file_name = sanitize_filename(payload.get("file_name"), "upload.bin")
        download_url = payload.get("download_url")
        try:
            if not self.__safe_enabled("file_manager_upload", False):
                return await self.__send_error(payload, "upload", "文件上传未启用")
            target_dir = self.__resolve_path(
                payload.get("target_dir") or payload.get("path"),
                default_to_root=True,
                create_dir=True,
            )
            file_hash = validate_sha256(payload.get("hash"), "hash")
            if not file_hash or not download_url:
                return await self.__send_error(payload, "upload", "上传文件信息不完整")
            target_path = safe_join(target_dir, file_name)
            authorized_url, authorized_name = await self.__get_authorized_download_url(download_url)
            authorized_url = validate_http_url(authorized_url, "download_url", allow_private_network=True)
            if authorized_name:
                target_path = safe_join(target_dir, sanitize_filename(authorized_name, file_name))
            sha256 = hashlib.sha256()
            async with self.__session.get(authorized_url, timeout=aiohttp.ClientTimeout(total=600)) as response:
                if response.status < 200 or response.status >= 300:
                    return await self.__send_error(payload, "upload", f"MinIO下载失败: {response.status}")
                content_length = response.headers.get("Content-Length")
                if content_length:
                    try:
                        declared_size = int(content_length)
                    except ValueError:
                        return await self.__send_error(payload, "upload", "下载响应Content-Length非法")
                    if declared_size > UPLOAD_LIMIT:
                        return await self.__send_error(payload, "upload", f"文件超过{UPLOAD_LIMIT}字节")
                total = 0
                with open(target_path, "wb") as fd:
                    async for chunk in response.content.iter_chunked(DOWNLOAD_CHUNK_SIZE):
                        total += len(chunk)
                        if total > UPLOAD_LIMIT:
                            try:
                                os.remove(target_path)
                            except OSError:
                                pass
                            return await self.__send_error(payload, "upload", f"文件超过{UPLOAD_LIMIT}字节")
                        sha256.update(chunk)
                        fd.write(chunk)
            actual_hash = sha256.hexdigest()
            if actual_hash != file_hash:
                try:
                    os.remove(target_path)
                except OSError:
                    pass
                return await self.__send_error(payload, "upload", f"文件哈希校验失败: {file_hash} != {actual_hash}")
            await self.__send_success(payload, "upload", {
                "path": str(target_path),
                "target_dir": target_dir,
                "size": os.path.getsize(target_path),
            })
        except Exception as e:
            logger.error(f"上传文件写入节点失败: {e}")
            await self.__send_error(payload, "upload", str(e))

    async def __get_authorized_download_url(self, download_url: str) -> tuple[str, str | None]:
        url = download_url
        if download_url.startswith("/"):
            url = urljoin(f"{self.__download_api_base}/", download_url.lstrip("/"))
        base = urlparse(self.__download_api_base)
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or parsed.netloc != base.netloc:
            raise RuntimeError("下载授权地址必须与管理端同源")
        headers = {"Authorization": f"Bearer {self.__access_token}"}
        async with self.__session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=30)) as response:
            try:
                data = await response.json()
            except Exception:
                data = {}
            if response.status != 200 or data.get("status") != 1:
                raise RuntimeError(data.get("msg") or f"下载授权失败: {response.status}")
            payload = data.get("data") or {}
            return payload.get("url") or data.get("url"), payload.get("file_name")

    async def __send_success(self, source_payload: dict, action: str, data: dict):
        await self.__websocket.websocket_send_json({
            "action": "file_manager:result",
            "data": {
                "request_id": source_payload.get("request_id"),
                "action": action,
                "ok": True,
                "data": data,
            }
        })

    async def __send_error(self, source_payload: dict, action: str, message: str):
        await self.__websocket.websocket_send_json({
            "action": "file_manager:result",
            "data": {
                "request_id": source_payload.get("request_id"),
                "action": action,
                "ok": False,
                "error": message,
            }
        })

    def __safe_config(self) -> dict:
        if not self.__safe_config_getter:
            return {}
        try:
            return self.__safe_config_getter() or {}
        except Exception:
            return {}

    def __safe_enabled(self, key: str, default: bool = False) -> bool:
        return bool(self.__safe_config().get(key, default))

    def __base_path(self) -> Path:
        configured = self.__safe_config().get("file_manager_root")
        if self.__safe_enabled("allow_custom_file_manager_root", False) and configured:
            return ensure_dir(Path(str(configured)).expanduser().resolve())
        return safe_data_dir("file_manager", create=True)

    def __resolve_path(
            self,
            path: str | None,
            *,
            default_to_root: bool = False,
            create_dir: bool = False,
    ) -> str:
        base = self.__base_path()
        if not path:
            if default_to_root:
                return str(base)
            return ""
        raw = Path(str(path)).expanduser()
        if raw.is_absolute():
            candidate = raw.resolve()
            if candidate != base and base not in candidate.parents:
                if self.__safe_enabled("allow_file_manager_host_path", False):
                    validate_host_path_not_sensitive(candidate, "文件管理路径")
                    if create_dir:
                        ensure_dir(candidate)
                    return str(candidate)
                raise SecurityError("文件管理路径不在允许根目录内")
        else:
            candidate = safe_join(base, raw)
        if create_dir:
            ensure_dir(candidate)
        return str(candidate)

    @staticmethod
    def __valid_chmod_mode(mode: str) -> bool:
        if not mode or len(mode) not in {3, 4}:
            return False
        if not all(ch in "01234567" for ch in mode):
            return False
        return int(mode, 8) <= 0o777
