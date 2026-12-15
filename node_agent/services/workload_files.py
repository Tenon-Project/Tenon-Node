from __future__ import annotations

import asyncio
import hashlib
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

import aiohttp

from node_agent.security.network_policy import validate_trusted_download_url
from node_agent.security.tls import build_artifact_ssl_context
from utils.security import SecurityError


_CHUNK_SIZE = 1024**2
_MAX_FILE_BYTES = 1024**3
_MAX_FILES = 64
_DIGEST = re.compile(r'[0-9a-f]{64}')
_INVALID_PATH = re.compile(r'[:\\*?\[\]\x00-\x1f\x7f\ud800-\udfff]')


def _path(value: object) -> tuple[str, ...]:
    if type(value) is not str or not 1 <= len(value) <= 500 or _INVALID_PATH.search(value):
        raise SecurityError('工作负载文件相对路径非法')
    parts = tuple(value.split('/'))
    if any(part in {'', '.', '..'} or part != part.strip() or len(part.encode()) > 255 for part in parts):
        raise SecurityError('工作负载文件相对路径非法')
    return parts


def _output_path(value: object) -> tuple[str, ...]:
    if isinstance(value, str) and "*" in value:
        if value.count("*") != 1 or "*" in value.split("/")[-1]:
            raise SecurityError("只允许在单层输出目录中使用一个通配符")
        _path(value.replace("*", "x"))
        return tuple(value.split("/"))
    return _path(value)


def _unique_directory(parent: int, pattern: str) -> str:
    prefix, suffix = pattern.split("*")
    match = None
    with os.scandir(parent) as entries:
        for index, entry in enumerate(entries):
            if index >= 4096:
                raise SecurityError("输出目录条目过多，请指定完整路径")
            name = entry.name
            if name.startswith(".") or len(name) < len(prefix) + len(suffix):
                continue
            if not name.startswith(prefix) or not name.endswith(suffix) or not entry.is_dir(follow_symlinks=False):
                continue
            if match is not None:
                raise SecurityError("输出目录匹配不唯一，请指定完整路径")
            match = name
    if match is None:
        raise FileNotFoundError("未找到匹配的输出目录")
    return match


@contextmanager
def _open_regular_file(root: Path, parts: tuple[str, ...]):
    directories = []
    try:
        directories.append(os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
        for part in parts[:-1]:
            if "*" in part:
                part = _unique_directory(directories[-1], part)
            directories.append(os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directories[-1]))
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directories[-1])
        with os.fdopen(fd, 'rb') as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise SecurityError('只允许上传工作目录内的普通文件')
            yield stream, metadata.st_size
    finally:
        for directory in reversed(directories):
            os.close(directory)


def _list_output_files(root: Path, parts: tuple[str, ...]) -> list[dict]:
    result = []
    seen = 0

    def scan(parent: int, prefix: str, depth: int) -> None:
        nonlocal seen
        with os.scandir(parent) as entries:
            for item in entries:
                seen += 1
                if seen > 4096:
                    raise SecurityError('输出目录条目过多')
                if item.name.startswith('.') or item.is_symlink():
                    continue
                relative = prefix + item.name
                _path(relative)
                if depth < 4 and item.is_dir(follow_symlinks=False):
                    child = os.open(item.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                    try:
                        scan(child, relative + '/', depth + 1)
                    finally:
                        os.close(child)
                elif item.is_file(follow_symlinks=False):
                    metadata = item.stat(follow_symlinks=False)
                    if metadata.st_nlink == 1 and stat.S_ISREG(metadata.st_mode):
                        if len(result) >= _MAX_FILES:
                            raise SecurityError('输出目录文件数超限')
                        result.append({'path': relative, 'size_bytes': metadata.st_size})

    descriptors = []
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        descriptors.append(os.open(root, flags))
        for part in parts:
            descriptors.append(os.open(part, flags, dir_fd=descriptors[-1]))
        scan(descriptors[-1], '', 0)
    except FileNotFoundError:
        return []
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
    return result


def _session(config_getter):
    ssl_context = build_artifact_ssl_context(config_getter() if config_getter else {})
    connector = aiohttp.TCPConnector(ssl=ssl_context) if ssl_context is not None else None
    return aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=480))


def _items(value: object, fields: set[str]) -> list:
    if type(value) is not list or len(value) > _MAX_FILES or any(
        type(item) is not dict or set(item) != fields for item in value
    ):
        raise SecurityError('工作负载文件列表非法')
    return value


async def download_workload_files(root: Path, files: object, *, config_getter=None) -> None:
    entries = _items(files, {'path', 'size_bytes', 'sha256', 'presigned_url'})
    if not entries:
        return
    root.mkdir(mode=0o755, parents=True, exist_ok=True)
    if root.is_symlink() or not root.is_dir():
        raise SecurityError('工作负载输入目录非法')
    seen = set()
    async with _session(config_getter) as session:
        for entry in entries:
            parts = _path(entry['path'])
            size, digest = entry['size_bytes'], entry['sha256']
            if (
                parts in seen or type(size) is not int or not 0 <= size <= _MAX_FILE_BYTES
                or type(digest) is not str or not _DIGEST.fullmatch(digest)
            ):
                raise SecurityError('工作负载输入文件声明非法')
            seen.add(parts)
            target = root.joinpath(*parts)
            for parent in reversed(target.parents):
                if root in parent.parents:
                    parent.mkdir(mode=0o755, exist_ok=True)
                    if parent.is_symlink():
                        raise SecurityError('工作负载输入目录非法')
            url = validate_trusted_download_url(entry['presigned_url'], field='输入文件地址', config_getter=config_getter)
            hasher = hashlib.sha256()
            count = 0
            with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as stream:
                temporary = Path(stream.name)
                try:
                    async with session.get(url, allow_redirects=False) as response:
                        if response.status != 200:
                            raise RuntimeError(f'工作负载文件下载失败 HTTP {response.status}')
                        async for block in response.content.iter_chunked(_CHUNK_SIZE):
                            count += len(block)
                            if count > size:
                                raise SecurityError('工作负载输入大小不匹配')
                            hasher.update(block)
                            stream.write(block)
                    if count != size or hasher.hexdigest() != digest:
                        raise SecurityError('工作负载输入校验失败')
                    stream.flush()
                    os.chmod(temporary, 0o444)
                    os.replace(temporary, target)
                finally:
                    temporary.unlink(missing_ok=True)


async def upload_workload_files(root: Path, files: object, *, directory: str, config_getter=None) -> list[dict]:
    entries = _items(files, {'index', 'path', 'max_size_bytes', 'presigned_url', 'headers'})
    directory_parts = _path(directory)
    if not entries:
        return await asyncio.to_thread(_list_output_files, root, directory_parts)
    receipts = []
    async with _session(config_getter) as session:
        for index, entry in enumerate(entries):
            parts = _output_path(entry['path'])
            limit = entry['max_size_bytes']
            headers = entry['headers']
            if (
                type(entry['index']) is not int or entry['index'] != index
                or type(limit) is not int or not 1 <= limit <= _MAX_FILE_BYTES
                or type(headers) is not dict or any(type(k) is not str or type(v) is not str for k, v in headers.items())
            ):
                raise SecurityError('工作负载输出文件声明非法')
            url = validate_trusted_download_url(entry['presigned_url'], field='输出文件地址', config_getter=config_getter)
            try:
                with _open_regular_file(root, directory_parts + parts) as (stream, size):
                    if size > limit:
                        receipts.append({
                            'index': index,
                            'status': 'failed',
                            'detail': f'文件大小 {size} 超过上限 {limit} 字节',
                        })
                        continue
                    hasher = hashlib.sha256()
                    count = 0

                    async def chunks():
                        nonlocal count
                        while data := await asyncio.to_thread(stream.read, _CHUNK_SIZE):
                            count += len(data)
                            if count > size:
                                raise SecurityError('工作负载输出在上传期间发生变化')
                            hasher.update(data)
                            yield data

                    async with session.put(
                        url, headers={**headers, 'Content-Length': str(size)},
                        data=chunks() if size else b'', allow_redirects=False,
                    ) as response:
                        if not 200 <= response.status < 300 or count != size:
                            raise RuntimeError(f'工作负载文件上传失败 HTTP {response.status}')
                    receipts.append({'index': index, 'status': 'uploaded', 'sha256': hasher.hexdigest(), 'size_bytes': size})
            except FileNotFoundError as exc:
                receipts.append({
                    'index': index,
                    'status': 'missing',
                    'detail': str(exc)[:300] or '文件不存在',
                })
            except (SecurityError, OSError) as exc:
                receipts.append({
                    'index': index,
                    'status': 'failed',
                    'detail': str(exc)[:300] or type(exc).__name__,
                })
    return receipts
