"""Private compressed snapshots for explicitly declared directory artifacts."""
from __future__ import annotations

import hashlib
import os
import re
import stat
import time
import uuid
import zipfile
from contextlib import contextmanager
from pathlib import Path

from node_agent.services.workload_files import _open_regular_file, _path
from utils.security import SecurityError

ARCHIVE_LIMIT = 1024**3
NODE_ARCHIVE_LIMIT = 4 * ARCHIVE_LIMIT
MAX_ARCHIVE_MEMBERS = 1024
_ARCHIVE_NAME = re.compile(r"[a-f0-9]{32}-[0-9]{1,3}\.zip\Z")
_TEMP_NAME = re.compile(r"\.[a-f0-9]{32}\.zip\Z")
_ATTEMPT_NAME = re.compile(r"[a-f0-9]{64}\Z")


@contextmanager
def private_lock(root: Path, name: str):
    """Stable bounded private file lock shared across host processes.

    Lock files live outside the removable attempt directory; a waiter can never
    accidentally acquire a dead inode after release recreates the directory.
    """
    if not re.fullmatch(r"(?:attempt-[a-f0-9]{2}|archive-budget)\.lock", name):
        raise SecurityError("invalid guarded archive lock")
    directory=root/"_locks"
    directory.mkdir(mode=0o700,exist_ok=True)
    info=directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o700):
        raise SecurityError("unsafe guarded archive lock directory")
    fd=os.open(directory/name,os.O_RDWR|os.O_CREAT|getattr(os,"O_NOFOLLOW",0),0o600)
    try:
        info=os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1
                or stat.S_IMODE(info.st_mode)!=0o600):
            raise SecurityError("unsafe guarded archive lock file")
        if os.name!="posix":
            raise SecurityError("guarded archive host lock unavailable")
        import fcntl
        deadline=time.monotonic()+10
        while True:
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic()>=deadline:
                    raise SecurityError("guarded artifact lock busy") from None
                time.sleep(.05)
        try:
            yield
        finally:
            fcntl.flock(fd,fcntl.LOCK_UN)
    finally:
        os.close(fd)


def identity(stream):
    info = os.fstat(stream.fileno())
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


@contextmanager
def open_archive(path: Path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or not 0 < info.st_size <= ARCHIVE_LIMIT):
            raise SecurityError("unsafe private artifact archive")
        with os.fdopen(os.dup(fd), "rb") as stream:
            yield stream
    finally:
        os.close(fd)


def _digest(stream):
    digest = hashlib.sha256()
    while chunk := stream.read(1024**2):
        digest.update(chunk)
    return digest.hexdigest()


class _BoundedFile:
    def __init__(self, stream, limit):
        self.stream, self.limit = stream, limit

    def write(self, data):
        if self.stream.tell() + len(data) > self.limit:
            raise SecurityError("compressed artifact archive exceeds size limit")
        return self.stream.write(data)

    def tell(self):
        return self.stream.tell()

    def seek(self, offset, whence=0):
        return self.stream.seek(offset, whence)

    def flush(self):
        return self.stream.flush()


def _private_usage(directory: Path) -> int:
    total = 0
    for entry in directory.iterdir():
        if _ARCHIVE_NAME.fullmatch(entry.name) or _TEMP_NAME.fullmatch(entry.name):
            info = entry.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise SecurityError("unsafe private artifact archive entry")
            total += info.st_size
            if total > ARCHIVE_LIMIT:
                raise SecurityError("attempt archive storage limit exceeded")
    return total


def _node_private_usage(root: Path) -> int:
    total=0
    for index,directory in enumerate(root.iterdir()):
        if index>=4096:
            raise SecurityError("node archive attempt limit exceeded")
        if directory.name=="_locks":
            continue
        info=directory.lstat()
        if (not _ATTEMPT_NAME.fullmatch(directory.name) or not stat.S_ISDIR(info.st_mode)
                or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o700):
            raise SecurityError("unsafe guarded archive attempt directory")
        total+=_private_usage(directory)
        if total>NODE_ARCHIVE_LIMIT:
            raise SecurityError("node archive storage limit exceeded")
    return total


def discard_unpublished_archives(directory: Path, transfer: str):
    """Only called with no durable transfer plan while both private locks are held."""
    if not re.fullmatch(r"[a-f0-9]{32}",transfer):
        raise SecurityError("invalid guarded archive transfer")
    for path in directory.iterdir():
        if _TEMP_NAME.fullmatch(path.name) or (path.name.startswith(transfer+"-") and _ARCHIVE_NAME.fullmatch(path.name)):
            cleanup_archive(path)


def make_archive(root: Path, base: tuple[str, ...], entries: list[dict],
                 plan_directory: Path, *, transfer: str, index: int, limit: int):
    """Zip regular files, never following links, with deterministic member names.

    Each archive is privately spooled with a per-attempt and per-archive size
    bound and immutable publication. A retry may reuse only identical bytes.
    """
    if not entries or len(entries) > MAX_ARCHIVE_MEMBERS:
        raise SecurityError("invalid artifact archive entries")
    if sum(item["size_bytes"] for item in entries) > ARCHIVE_LIMIT:
        raise SecurityError("uncompressed artifact archive exceeds size limit")
    target = plan_directory / f"{transfer}-{index}.zip"
    node_remaining=NODE_ARCHIVE_LIMIT-_node_private_usage(plan_directory.parent)
    if node_remaining<=0:
        raise SecurityError("node archive storage limit exceeded")
    limit = min(limit, ARCHIVE_LIMIT - _private_usage(plan_directory),node_remaining)
    if limit <= 0:
        raise SecurityError("attempt archive storage limit exceeded")
    temporary = plan_directory / ("." + uuid.uuid4().hex + ".zip")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as raw:
            with zipfile.ZipFile(_BoundedFile(raw, limit), "w",
                                 compression=zipfile.ZIP_DEFLATED, compresslevel=3) as archive:
                for member in entries:
                    relative = member["path"]
                    parts = _path(relative)
                    with _open_regular_file(root, base + parts) as (source, size):
                        before = identity(source)
                        if size < 0 or size != member["size_bytes"]:
                            raise SecurityError("archive member size changed")
                        info = zipfile.ZipInfo(relative)
                        info.compress_type = zipfile.ZIP_DEFLATED
                        info.create_system = 3
                        info.external_attr = (stat.S_IFREG | 0o644) << 16
                        count = 0
                        with archive.open(info, "w") as dest:
                            while chunk := source.read(1024**2):
                                count += len(chunk)
                                if count > size:
                                    raise SecurityError("archive member grew during collection")
                                dest.write(chunk)
                        if count != size or identity(source) != before:
                            raise SecurityError("archive member changed during collection")
            raw.flush()
            os.fsync(raw.fileno())
        # The stable attempt and node-budget locks cover publication. Rename
        # atomically instead of leaving an orphan two-link inode after a crash.
        with open_archive(temporary) as source:
            size, digest = os.fstat(source.fileno()).st_size, _digest(source)
        try:
            target.lstat()
        except FileNotFoundError:
            os.replace(temporary,target)
        else:
            raise SecurityError("artifact archive changed before plan publication")
        if os.name == "posix":
            directory_fd = os.open(plan_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        with open_archive(target) as verified:
            if os.fstat(verified.fileno()).st_size != size or _digest(verified) != digest:
                raise SecurityError("artifact archive publication changed")
            return size, digest, identity(verified)
    finally:
        temporary.unlink(missing_ok=True)


def cleanup_archive(path: Path) -> bool:
    if not (_ARCHIVE_NAME.fullmatch(path.name) or _TEMP_NAME.fullmatch(path.name)):
        return False
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise SecurityError("unsafe private artifact cleanup")
    path.unlink()
    return True
