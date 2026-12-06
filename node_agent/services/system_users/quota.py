"""受管用户 home 目录的磁盘配额。

分三层：

1. ``ProjectQuotaManager`` —— 优先用 xfs/ext4 project quota 强制目录上限；
2. ``DirectoryUsage`` —— 无法强制时用 ``du`` 等价实现做用量计量；
3. ``QuotaDecision`` —— 把「强制/巡检/不限」三种语义统一成调用方能判读的结果。

设计约束：**``enforce_quota=on`` 但不支持时必须报错，不能静默降级**。静默
降级会让管理员以为配额生效，实际完全没有上限，是本模块最危险的失败模式。
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .contracts import SystemUserError

#: 配额执行模式。
QUOTA_MODE_AUTO = "auto"
QUOTA_MODE_ON = "on"
QUOTA_MODE_OFF = "off"
QUOTA_MODES = frozenset({QUOTA_MODE_AUTO, QUOTA_MODE_ON, QUOTA_MODE_OFF})

#: 单个受管用户 home 允许的最小配额，避免被传成 1MB 这类无意义值。
_MIN_QUOTA_BYTES = 16 * 1024 * 1024
#: project quota 的 ID 分配范围，避开 0/1 这类保留值。
_PROJECT_ID_MIN = 10000
_PROJECT_ID_MAX = 2**31 - 1


@dataclass(frozen=True)
class QuotaCapability:
    """节点上 project quota 的可用性探测结果。"""

    backend: str
    available: bool
    reason: str = ""

    def to_data(self) -> dict[str, object]:
        """序列化为协议载荷。"""
        return {"backend": self.backend, "available": self.available, "reason": self.reason}


@dataclass(frozen=True)
class QuotaDecision:
    """一次配额判定的结果。"""

    enforced: bool
    quota_bytes: int
    used_bytes: int | None
    mode: str
    reason: str = ""

    def to_data(self) -> dict[str, object]:
        """序列化为协议载荷。"""
        return {
            "enforced": self.enforced,
            "quota_bytes": self.quota_bytes,
            "used_bytes": self.used_bytes,
            "mode": self.mode,
            "reason": self.reason,
        }


def _run(argv: tuple[str, ...], timeout: int = 20) -> tuple[int, str, str]:
    """执行固定 argv 命令（无 shell）；不可执行时返回 127。"""
    try:
        completed = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)
    return completed.returncode, completed.stdout, completed.stderr


def tree_size(root: Path) -> int:
    """统计目录树字节数（不跟随符号链接）。

    与 ``system_storage.data_root._tree_size`` 同一语义，但不复用其实现：
    本模块要在任意 owner 之外的路径（``managed_users/<owner>/...``）上工作，
    而数据根回收器只处理 ``<root>/<owner>/<scope>/<resource>`` 四层结构。
    """
    if not root.exists():
        return 0
    total = 0
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        else:
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


class ProjectQuotaManager:
    """project quota 的探测、应用与用量读取。

    只在 Linux 上尝试：xfs 用 ``xfs_quota``，ext4 用 ``setquota``/``repquota``。
    macOS/Windows 一律判定不可用，由上层按模式决定报错还是降级。
    """

    def __init__(self, *, timeout: int = 20) -> None:
        self._timeout = timeout

    # ---- 探测 ----

    def detect(self, path: Path) -> QuotaCapability:
        """探测 ``path`` 所在文件系统能否用 project quota 限目录。"""
        if os.name != "posix" or not platform_is_linux():
            return QuotaCapability("none", False, "仅 Linux 支持 project quota")
        resolved = _existing_ancestor(path)
        if resolved is None:
            return QuotaCapability("none", False, "目标路径不存在")
        filesystem = _filesystem_type(resolved)
        if filesystem == "xfs":
            if shutil.which("xfs_quota") is None:
                return QuotaCapability("xfs", False, "未安装 xfs_quota")
            code, stdout, stderr = _run(
                ("xfs_quota", "-x", "-c", f"path {resolved}", "-c", "show -p"),
                self._timeout,
            )
            if code != 0:
                return QuotaCapability("xfs", False, (stderr or stdout).strip()[:256] or "xfs_quota 探测失败")
            # 只有 mount 选项里带 prjquota/gquota 时 ``show -p`` 才会列出 project。
            if "project" not in (stdout or "").lower() and "prjquota" not in (stdout or "").lower():
                return QuotaCapability("xfs", False, "文件系统未启用 prjquota 挂载选项")
            return QuotaCapability("xfs", True)
        if filesystem in {"ext4", "ext2", "ext3"}:
            if shutil.which("setquota") is None or shutil.which("repquota") is None:
                return QuotaCapability("ext4", False, "未安装 setquota/repquota")
            # ext4 必须在挂载时就带 prjquota；挂在 /proc/mounts 里能查到。
            if not _mount_has_project_quota(resolved):
                return QuotaCapability("ext4", False, "文件系统未启用 prjquota 挂载选项")
            return QuotaCapability("ext4", True)
        return QuotaCapability("none", False, f"文件系统 {filesystem or 'unknown'} 不支持 project quota")

    # ---- 应用 ----

    def apply(self, path: Path, *, project_id: int, quota_bytes: int) -> QuotaCapability:
        """为目录设置 project id 并写入硬上限。"""
        if isinstance(project_id, bool) or not _PROJECT_ID_MIN <= project_id <= _PROJECT_ID_MAX:
            raise SystemUserError("invalid_parameter", "project_id 越界")
        if quota_bytes < 0:
            raise SystemUserError("invalid_parameter", "quota_bytes 不能为负")
        capability = self.detect(path)
        if not capability.available:
            return capability
        if capability.backend == "xfs":
            return self._apply_xfs(path, project_id, quota_bytes)
        return self._apply_ext4(path, project_id, quota_bytes)

    def _apply_xfs(self, path: Path, project_id: int, quota_bytes: int) -> QuotaCapability:
        """xfs：``project -s`` 绑定目录，再 ``limit -p`` 写硬上限。"""
        mount = _mountpoint_of(path)
        if not mount or any(character in str(path) for character in ('"', '\n', '\r', '\\')):
            return QuotaCapability("xfs", False, "无法安全解析配额路径")
        commands = (
            ("xfs_quota", "-x", "-c", f'project -s -p "{path}" {project_id}', mount),
            (
                "xfs_quota", "-x", "-c",
                f"limit -p bhard={quota_bytes} bsoft={quota_bytes} {project_id}", mount,
            ),
        )
        for argv in commands:
            code, stdout, stderr = _run(argv, self._timeout)
            if code != 0:
                return QuotaCapability("xfs", False, (stderr or stdout).strip()[:256] or "xfs_quota 写入失败")
        return QuotaCapability("xfs", True)

    def _apply_ext4(self, path: Path, project_id: int, quota_bytes: int) -> QuotaCapability:
        """ext4：先 ``chattr -p`` 打 project id，再 ``setquota`` 写上限。"""
        chattr = shutil.which("chattr")
        if chattr is None:
            return QuotaCapability("ext4", False, "未安装 chattr")
        code, stdout, stderr = _run((chattr, "-R", "-p", str(project_id), str(path)), self._timeout)
        if code != 0:
            return QuotaCapability("ext4", False, (stderr or stdout).strip()[:256] or "chattr 写入失败")
        code, stdout, stderr = _run((chattr, "-R", "+P", str(path)), self._timeout)
        if code != 0:
            return QuotaCapability("ext4", False, (stderr or stdout).strip()[:256] or "project id 继承设置失败")
        device = _device_of(path)
        if not device:
            return QuotaCapability("ext4", False, "无法解析挂载设备")
        # 同时写块与 inode 的硬上限：只限块数挡不住海量小文件把 inode 吃光。
        code, stdout, stderr = _run(
            (
                "setquota", "-P", str(project_id),
                str(quota_bytes // 1024), str(quota_bytes // 1024), "0", "0",
                device,
            ),
            self._timeout,
        )
        if code != 0:
            return QuotaCapability("ext4", False, (stderr or stdout).strip()[:256] or "setquota 写入失败")
        return QuotaCapability("ext4", True)

    # ---- 用量 ----

    def usage(self, path: Path, *, project_id: int) -> int | None:
        """读取 project 已用字节；不可用时返回 ``None`` 由调用方降级。"""
        capability = self.detect(path)
        if not capability.available:
            return None
        if capability.backend == "xfs":
            code, stdout, _ = _run(
                ("xfs_quota", "-x", "-c", f"report -p -b -h -N {project_id}"),
                self._timeout,
            )
            if code != 0:
                return None
            return _parse_xfs_report(stdout)
        device = _device_of(path)
        if not device:
            return None
        code, stdout, _ = _run(("repquota", "-P", "-b", device), self._timeout)
        if code != 0:
            return None
        return _parse_repquota(stdout, project_id)


def decide(
    *,
    mode: str,
    quota_bytes: int,
    capability: QuotaCapability,
    usage_bytes: int | None,
    action: str,
) -> QuotaDecision:
    """按模式与探测结果给出本次操作的配额判定。

    ``action`` 只用于把错误信息写清楚（``ensure`` / ``create`` / ``update``）。
    """
    normalized = str(mode or QUOTA_MODE_AUTO).strip().lower()
    if normalized not in QUOTA_MODES:
        normalized = QUOTA_MODE_AUTO
    if quota_bytes <= 0:
        return QuotaDecision(False, 0, usage_bytes, normalized, "未设置配额")
    if normalized == QUOTA_MODE_OFF:
        return QuotaDecision(False, quota_bytes, usage_bytes, normalized, "配额执行已关闭，仅统计")
    if capability.available:
        return QuotaDecision(True, quota_bytes, usage_bytes, normalized)
    if normalized == QUOTA_MODE_ON:
        # 强制模式下的静默降级是本模块最危险的失败模式：管理员以为有上限，
        # 实际完全不受限。这里必须 fail-closed。
        raise SystemUserError(
            "quota_unsupported",
            f"节点文件系统不支持 project quota，无法为{action}强制配额: {capability.reason}",
        )
    return QuotaDecision(False, quota_bytes, usage_bytes, normalized, capability.reason or "降级为用量巡检")


def platform_is_linux() -> bool:
    """当前平台是否为 Linux。"""
    return sys.platform.startswith("linux")


def _existing_ancestor(path: Path) -> Path | None:
    """返回 ``path`` 或它最近的已存在祖先。"""
    current = Path(path)
    for _ in range(32):
        if current.exists():
            return current
        parent = current.parent
        if parent == current:
            return None
        current = parent
    return None


def _filesystem_type(path: Path) -> str:
    """读取挂载点文件系统类型；失败返回空串。"""
    stat = _stat_device(path)
    if stat is None:
        return ""
    for line in _read_mounts():
        parts = line.split()
        if len(parts) < 3:
            continue
        if parts[2] in {"proc", "sysfs", "devtmpfs", "tmpfs", "overlay", "cgroup", "cgroup2"}:
            continue
        mount_point = parts[1]
        try:
            if os.stat(mount_point).st_dev == stat:
                return parts[2]
        except OSError:
            continue
    return ""


def _stat_device(path: Path) -> int | None:
    """返回路径所在设备的 st_dev。"""
    try:
        return os.stat(path).st_dev
    except OSError:
        return None


def _read_mounts() -> list[str]:
    """读取 /proc/mounts；不可用时返回空列表。"""
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as handle:
            return handle.readlines()
    except OSError:
        return []


def _mount_has_project_quota(path: Path) -> bool:
    """判断 ``path`` 所在挂载是否带 prjquota/pquota 选项。"""
    stat = _stat_device(path)
    if stat is None:
        return False
    for line in _read_mounts():
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            if os.stat(parts[1]).st_dev != stat:
                continue
        except OSError:
            continue
        options = parts[3].lower()
        return "prjquota" in options or "pquota" in options
    return False


def _device_of(path: Path) -> str:
    """解析路径所在挂载的设备节点。"""
    stat = _stat_device(path)
    if stat is None:
        return ""
    candidates: list[tuple[int, str]] = []
    for line in _read_mounts():
        parts = line.split()
        if len(parts) < 2 or not parts[0].startswith("/dev/"):
            continue
        try:
            device_stat = os.stat(parts[1]).st_dev
        except OSError:
            continue
        if device_stat == stat:
            # 同一设备可能多次挂载（bind mount），取挂载点最长者最精确。
            candidates.append((len(parts[1]), parts[0]))
    if not candidates:
        return ""
    candidates.sort(reverse=True)
    return candidates[0][1]


def _mountpoint_of(path: Path) -> str:
    """查找包含目标目录的最长挂载点。"""
    resolved = path.resolve()
    candidates: list[str] = []
    for line in _read_mounts():
        parts = line.split()
        if len(parts) < 2:
            continue
        mount = parts[1].replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\")
        target = Path(mount)
        if target == resolved or target in resolved.parents:
            candidates.append(mount)
    return max(candidates, key=len, default="")


_XFS_BYTES_RE = re.compile(r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$")


def _parse_xfs_report(stdout: str) -> int | None:
    """从 ``xfs_quota report -p -b`` 输出里取已用块数并换算字节。"""
    for line in (stdout or "").splitlines():
        match = _XFS_BYTES_RE.match(line)
        if match is None:
            continue
        # 列序：id, used, soft, hard, warn, grace（-N 会省略名字列）。
        return int(match.group(2)) * 1024
    return None


def _parse_repquota(stdout: str, project_id: int) -> int | None:
    """从 ``repquota -P -b`` 输出里取指定 project 的已用字节。"""
    for line in (stdout or "").splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[0] != f"#{project_id}" and fields[0] != str(project_id):
            continue
        # 列序：name, block_used, block_soft, block_hard, inode_used, ...
        if len(fields) < 2 or not fields[1].isdigit():
            return None
        return int(fields[1]) * 1024
    return None


__all__ = [
    "ProjectQuotaManager",
    "QUOTA_MODES",
    "QUOTA_MODE_AUTO",
    "QUOTA_MODE_OFF",
    "QUOTA_MODE_ON",
    "QuotaCapability",
    "QuotaDecision",
    "decide",
    "platform_is_linux",
    "tree_size",
]
