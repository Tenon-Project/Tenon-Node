"""只读解析受控 systemd 工作负载的真实 cgroup 内存上限。"""
from __future__ import annotations

import contextlib
import os
import re
import stat
from pathlib import Path


_MANAGED_UNIT_RE = re.compile(r"sm-workload-[0-9a-f]{24}-[0-9a-f]{12}\.service\Z")
_MAX_MEM = 1 << 60
_READ_MAX = 65536


def _directory(parent: int, segment: str) -> int:
    """以目录描述符逐段打开，拒绝 symlink 与目录外路径。"""
    return os.open(segment, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)


def _text(parent: int, name: str) -> str | None:
    """读取有界的内核伪文件，不跟随符号链接。"""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        value = os.read(fd, _READ_MAX + 1)
        return value.decode("utf-8", errors="strict") if len(value) <= _READ_MAX else None
    except (OSError, UnicodeError):
        return None
    finally:
        os.close(fd)


def _finite_limit(value: str | None) -> int | None:
    """过滤 cgroup v2 max 和 v1 无限大哨兵。"""
    if value is None or len(value.strip()) > 19 or not value.strip().isascii() or not value.strip().isdecimal():
        return None
    number = int(value.strip())
    return number if 0 < number < _MAX_MEM else None


def _memberships(content: str, unit: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """仅接受明确匹配本运行时生成 unit 的核内 cgroup 路径。"""
    result = []
    for line in content.splitlines():
        fields = line.split(":", 2)
        if len(fields) != 3:
            continue
        hierarchy, controllers, path = fields
        if not path.startswith("/"):
            continue
        segments = tuple(path[1:].split("/"))
        if any(not part or part in (".", "..") or any(ord(ch) < 32 or ord(ch) == 127 for ch in part) for part in segments):
            continue
        # Node 的受信 systemd-run 使用系统 manager 的默认 system.slice，
        # 不接受任意其他 slice 内由调用者创建的同名单元目录。
        if segments[:2] != ("system.slice", unit) or segments.count(unit) != 1:
            continue
        if hierarchy == "0" and not controllers:
            result.append(("v2", segments))
        elif hierarchy.isdecimal() and "memory" in controllers.split(","):
            result.append(("v1", segments))
    return tuple(result)


def _effective_limit(root: Path, version: str, segments: tuple[str, ...], unit: str) -> int | None:
    """专属 unit 自身存在有限上限时，再与有限祖先/子层上限取最小值。"""
    filename = "memory.max" if version == "v2" else "memory.limit_in_bytes"
    try:
        with contextlib.ExitStack() as cleanup:
            current = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            cleanup.callback(os.close, current)
            if version == "v1":
                current = _directory(current, "memory")
                cleanup.callback(os.close, current)
            limits: list[int] = []
            own_limit = None
            initial = _finite_limit(_text(current, filename))
            if initial is not None:
                limits.append(initial)
            for segment in segments:
                current = _directory(current, segment)
                cleanup.callback(os.close, current)
                limit = _finite_limit(_text(current, filename))
                if limit is not None:
                    limits.append(limit)
                if segment == unit:
                    own_limit = limit
            # 共享祖先上限不是任务规格；unit 自己无限或未知时不伪造任务限额。
            return min(limits) if own_limit is not None else None
    except OSError:
        return None


def read_workload_memory_limit(
    pid: int, unit: str, *, proc_root: Path = Path("/proc"), cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> tuple[bool, int | None]:
    """校验目标 PID 属于指定受控 unit 后读取有效内存上限；无证据则返回 None。"""
    if type(pid) is not int or pid <= 0 or type(unit) is not str or _MANAGED_UNIT_RE.fullmatch(unit) is None or os.name != "posix":
        return False, None
    try:
        with contextlib.ExitStack() as cleanup:
            proc_fd = os.open(proc_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            cleanup.callback(os.close, proc_fd)
            pid_fd = _directory(proc_fd, str(pid))
            cleanup.callback(os.close, pid_fd)
            content = _text(pid_fd, "cgroup")
            if content is None:
                return False, None
        memberships = _memberships(content, unit)
        if not memberships:
            return False, None
        for version, segments in memberships:
            limit = _effective_limit(cgroup_root, version, segments, unit)
            if limit is not None:
                return True, limit
        return True, None
    except OSError:
        return False, None
