from __future__ import annotations

import asyncio
import errno
import hashlib
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, Iterator

import aiohttp

from node_agent.security.network_policy import validate_trusted_download_url
from node_agent.security.tls import build_artifact_ssl_context
from utils.security import SecurityError


_CHUNK_SIZE = 1024**2
_MAX_FILE_BYTES = 1024**3
_MAX_FILES = 64
_DIGEST = re.compile(r'[0-9a-f]{64}')
_INVALID_PATH = re.compile(r'[:\\*?\[\]\x00-\x1f\x7f\ud800-\udfff]')
#: Windows 保留设备名；这些名字（含扩展名）会被系统解析为设备而不是文件。
_WINDOWS_RESERVED_NAMES = frozenset({
    "con", "prn", "aux", "nul",
    *(f"com{index}" for index in range(1, 10)),
    *(f"lpt{index}" for index in range(1, 10)),
})


def _path(value: object) -> tuple[str, ...]:
    if type(value) is not str or not 1 <= len(value) <= 500 or _INVALID_PATH.search(value):
        raise SecurityError('工作负载文件相对路径非法')
    parts = tuple(value.split('/'))
    if any(part in {'', '.', '..'} or part != part.strip() or len(part.encode()) > 255 for part in parts):
        raise SecurityError('工作负载文件相对路径非法')
    if os.name == "nt":
        for part in parts:
            stem = part.split(".", 1)[0].strip().lower()
            if part.endswith((".", " ")) or stem in _WINDOWS_RESERVED_NAMES:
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


_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def _is_reparse_or_link(metadata: os.stat_result) -> bool:
    """判断 Windows stat 结果是否指向符号链接或重解析点。"""
    attributes = getattr(metadata, "st_file_attributes", 0)
    return stat.S_ISLNK(metadata.st_mode) or bool(attributes & _FILE_ATTRIBUTE_REPARSE_POINT)


def _unique_directory_path(parent: Path, pattern: str) -> str:
    """按通配符在当前父目录下匹配唯一真实子目录（Windows 路径版）。"""
    prefix, suffix = pattern.split("*")
    match = None
    with os.scandir(parent) as entries:
        for index, entry in enumerate(entries):
            if index >= 4096:
                raise SecurityError("输出目录条目过多，请指定完整路径")
            name = entry.name
            if name.startswith(".") or len(name) < len(prefix) + len(suffix):
                continue
            if not name.startswith(prefix) or not name.endswith(suffix):
                continue
            metadata = os.lstat(parent / name)
            if _is_reparse_or_link(metadata) or not stat.S_ISDIR(metadata.st_mode):
                continue
            if match is not None:
                raise SecurityError("输出目录匹配不唯一，请指定完整路径")
            match = name
    if match is None:
        raise FileNotFoundError("未找到匹配的输出目录")
    return match


def _windows_final_path(descriptor: int) -> str | None:
    """读取文件句柄的真实路径（``GetFinalPathNameByHandleW``），失败返回 None。"""
    import ctypes
    from ctypes import wintypes

    import msvcrt

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    handle = wintypes.HANDLE(msvcrt.get_osfhandle(descriptor))
    length = int(kernel32.GetFinalPathNameByHandleW(handle, buffer, len(buffer), 0))
    return _normalize_windows_final_path(buffer.value) if 0 < length < len(buffer) else None


_WINDOWS_FILE_READ_ATTRIBUTES = 0x80
_WINDOWS_FILE_SHARE_READ = 0x1
_WINDOWS_FILE_SHARE_WRITE = 0x2
_WINDOWS_OPEN_EXISTING = 3
_WINDOWS_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_INVALID_HANDLE_VALUE = (-1,)


def _normalize_windows_final_path(final: str) -> str:
    """去掉 ``\\\\?\\`` 设备前缀，返回普通 Win32 路径。"""
    if final.startswith("\\\\?\\UNC\\"):
        return "\\\\" + final[8:]
    if final.startswith("\\\\?\\"):
        return final[4:]
    return final


def _windows_open_directory(path: Path) -> int | None:
    """以不可重命名/删除的共享模式打开目录句柄，用于锁定扫描目标。"""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    handle = kernel32.CreateFileW(
        str(path),
        _WINDOWS_FILE_READ_ATTRIBUTES,
        _WINDOWS_FILE_SHARE_READ | _WINDOWS_FILE_SHARE_WRITE,
        None,
        _WINDOWS_OPEN_EXISTING,
        _WINDOWS_FILE_FLAG_BACKUP_SEMANTICS,
        None,
    )
    raw = int(handle) if handle is not None else 0
    # 无效句柄在 64 位 Python 上是无符号 2^64-1，不能用 -1 比较。
    if raw in (0, 0xFFFFFFFFFFFFFFFF, -1):
        return None
    return raw


def _windows_handle_final_path(handle: int) -> str | None:
    """读取目录句柄的真实路径。"""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    length = int(kernel32.GetFinalPathNameByHandleW(wintypes.HANDLE(handle), buffer, len(buffer), 0))
    return _normalize_windows_final_path(buffer.value) if 0 < length < len(buffer) else None


def _windows_close_handle(handle: int) -> None:
    """关闭 Win32 句柄。"""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle(wintypes.HANDLE(handle))


def _windows_handle_under_root(handle: int, root: Path) -> bool:
    """复核目录句柄的真实路径仍在根目录内。"""
    final = _windows_handle_final_path(handle)
    return bool(final) and _windows_path_under_root(final, root)


def _windows_path_under_root(final: str, root: Path) -> bool:
    """判断真实路径是否位于根目录内（大小写不敏感）。"""
    try:
        root_real = os.path.normcase(os.path.realpath(str(root)))
        final_real = os.path.normcase(os.path.realpath(final))
        return os.path.commonpath([root_real, final_real]) == root_real
    except (OSError, ValueError):
        return False


def _windows_opened_under_root(descriptor: int, root: Path) -> bool:
    """复核已打开句柄的真实路径仍位于根目录内（抵御中间目录 junction 替换）。"""
    final = _windows_final_path(descriptor)
    return bool(final) and _windows_path_under_root(final, root)


@contextmanager
def _open_regular_file_windows(
    root: Path,
    parts: tuple[str, ...],
) -> Iterator[tuple[BinaryIO, int]]:
    """Windows 无 dir_fd/O_NOFOLLOW，用逐级 lstat 复核与句柄真实路径复核替代。"""
    root_metadata = os.lstat(root)
    if _is_reparse_or_link(root_metadata) or not stat.S_ISDIR(root_metadata.st_mode):
        raise SecurityError("工作负载根目录非法")
    current = root
    for part in parts[:-1]:
        if "*" in part:
            part = _unique_directory_path(current, part)
        current = current / part
        metadata = os.lstat(current)
        if _is_reparse_or_link(metadata):
            raise OSError(errno.ELOOP, "路径包含符号链接或重解析点", str(current))
        if not stat.S_ISDIR(metadata.st_mode):
            raise NotADirectoryError(errno.ENOTDIR, "路径不是目录", str(current))
    final = current / parts[-1]
    metadata = os.lstat(final)
    if _is_reparse_or_link(metadata) or not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise SecurityError("只允许上传工作目录内的普通文件")
    descriptor = os.open(final, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino)
            or not _windows_opened_under_root(descriptor, root)
        ):
            raise SecurityError("只允许上传工作目录内的普通文件")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            yield stream, opened.st_size
    finally:
        if descriptor >= 0:
            os.close(descriptor)


@contextmanager
def _open_regular_file(root: Path, parts: tuple[str, ...]):
    if os.name == "nt":
        with _open_regular_file_windows(root, parts) as opened:
            yield opened
        return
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


def _list_output_files_windows(
    root: Path, parts: tuple[str, ...], *, max_depth: int = 4, matches=None, strict_depth: bool = False,
    max_files: int = _MAX_FILES,
) -> list[dict[str, object]]:
    """Windows 版输出目录枚举：逐项 lstat 复核并跳过链接。"""
    result: list[dict[str, object]] = []
    seen = 0
    try:
        root_metadata = os.lstat(root)
    except FileNotFoundError:
        return []
    if _is_reparse_or_link(root_metadata) or not stat.S_ISDIR(root_metadata.st_mode):
        raise NotADirectoryError(errno.ENOTDIR, "输出目录路径非法", str(root))
    current = root
    for part in parts:
        current = current / part
        try:
            metadata = os.lstat(current)
        except FileNotFoundError:
            return []
        if _is_reparse_or_link(metadata):
            raise OSError(errno.ELOOP, "输出目录包含符号链接或重解析点", str(current))
        if not stat.S_ISDIR(metadata.st_mode):
            raise NotADirectoryError(errno.ENOTDIR, "路径不是目录", str(current))

    def scan(parent: Path, prefix: str, depth: int) -> None:
        nonlocal seen
        handle = _windows_open_directory(parent)
        if handle is None:
            raise SecurityError("输出目录句柄打开失败")
        try:
            if not _windows_handle_under_root(handle, root):
                raise SecurityError("输出目录路径越界")
            with os.scandir(parent) as entries:
                for item in entries:
                    seen += 1
                    if seen > 4096:
                        raise SecurityError("输出目录条目过多")
                    if item.name.startswith("."):
                        continue
                    try:
                        metadata = os.lstat(parent / item.name)
                    except FileNotFoundError:
                        # 扫描与 stat 之间条目被删除：按 POSIX 分支口径跳过。
                        continue
                    if _is_reparse_or_link(metadata):
                        continue
                    relative = prefix + item.name
                    _path(relative)
                    if stat.S_ISDIR(metadata.st_mode):
                        if depth < max_depth:
                            scan(parent / item.name, relative + "/", depth + 1)
                        elif strict_depth:
                            raise SecurityError("输出目录深度超限")
                    elif stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1:
                        if matches is not None and not matches(relative):
                            continue
                        if len(result) >= max_files:
                            raise SecurityError("输出目录文件数超限")
                        result.append({"path": relative, "size_bytes": metadata.st_size})
        finally:
            _windows_close_handle(handle)

    scan(current, "", 0)
    return result


def _list_output_files(
    root: Path, parts: tuple[str, ...], *, max_depth: int = 4, matches=None, strict_depth: bool = False,
    max_files: int = _MAX_FILES,
) -> list[dict]:
    if os.name == "nt":
        return _list_output_files_windows(root, parts, max_depth=max_depth, matches=matches, strict_depth=strict_depth,max_files=max_files)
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
                if item.is_dir(follow_symlinks=False):
                    if depth < max_depth:
                        child = os.open(item.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                        try:
                            scan(child, relative + '/', depth + 1)
                        finally:
                            os.close(child)
                    elif strict_depth:
                        raise SecurityError('输出目录深度超限')
                elif item.is_file(follow_symlinks=False):
                    metadata = item.stat(follow_symlinks=False)
                    if metadata.st_nlink == 1 and stat.S_ISREG(metadata.st_mode):
                        if matches is not None and not matches(relative):
                            continue
                        if len(result) >= max_files:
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
    root_metadata = os.lstat(root)
    if _is_reparse_or_link(root_metadata) or not root.is_dir():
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
                    parent_metadata = os.lstat(parent)
                    if _is_reparse_or_link(parent_metadata) or not stat.S_ISDIR(parent_metadata.st_mode):
                        raise SecurityError('工作负载输入目录非法')
            url = validate_trusted_download_url(entry['presigned_url'], field='输入文件地址', config_getter=config_getter)
            hasher = hashlib.sha256()
            count = 0
            temporary: Path | None = None
            try:
                # Windows 不允许替换仍被打开的文件：必须先关闭临时文件再 chmod/replace。
                with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as stream:
                    temporary = Path(stream.name)
                    if os.name == "nt" and not _windows_opened_under_root(stream.fileno(), root):
                        raise SecurityError('工作负载输入目录非法')
                    async with session.get(url, allow_redirects=False) as response:
                        if response.status != 200:
                            raise RuntimeError(f'工作负载文件下载失败 HTTP {response.status}')
                        async for block in response.content.iter_chunked(_CHUNK_SIZE):
                            count += len(block)
                            if count > size:
                                raise SecurityError('工作负载输入大小不匹配')
                            hasher.update(block)
                            stream.write(block)
                    stream.flush()
                if count != size or hasher.hexdigest() != digest:
                    raise SecurityError('工作负载输入校验失败')
                os.chmod(temporary, 0o444)
                os.replace(temporary, target)
                temporary = None
            finally:
                if temporary is not None:
                    try:
                        if os.name == "nt":
                            # Windows 的 0o444 会置只读属性，删除前必须恢复写权限。
                            os.chmod(temporary, 0o600)
                        temporary.unlink(missing_ok=True)
                    except OSError:
                        pass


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
