"""节点数据根目录的切换、迁移与工作区回收。

三个职责：
1. ``DataRootManager`` —— 切换 plugin_runtime 根目录，可选先把旧数据复制过去；
2. ``WorkspaceReclaimer`` —— 按 scope 的 TTL 与 LRU 回收目录，但永不删除活动进程占用的目录；
3. ``QuotaGuard`` —— 在写入前检查节点配额与最小剩余空间。
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Iterator


_LOGGER = logging.getLogger(__name__)


_SCOPES = ("workload", "cache", "retained")
_SCOPE_TTL_CONFIG = {
    "workload": "workload_ttl_hours",
    "cache": "cache_ttl_hours",
    "retained": "retained_ttl_days",
}
_SCOPE_TTL_SECONDS = {
    "workload": 168 * 3600,
    "cache": 24 * 3600,
    "retained": 30 * 86400,
}

#: 外部方声明"仍在使用"的标记文件名。
LEASE_MARKER_NAME = ".lease"
#: 回收方抢占待删目录的标记文件名。与 ``LEASE_MARKER_NAME`` 一起构成
#: "删除 / 取得租约"的互斥协议。
RECLAIM_MARKER_NAME = ".reclaiming"
#: 写入方声明"正在写这个资源"的标记文件名。
#:
#: 只让写入方**检查** ``.reclaiming`` 是不够的：检查通过之后、落盘之前，
#: 回收方完全可能抢占并开始计量，随后把刚写好的文件连同目录一起删掉
#: （Codex 第 34 轮 34-E1 的可控复现）。写入方必须自己也留一个标记，回收方
#: 在删除前复核它——双方各留痕、互相复核，才构成真正互斥。
WRITING_MARKER_NAME = ".writing"
#: 资源级互斥锁文件名。放在资源目录**的父级**（scope 目录）下，按资源名
#: 拼成 ``.mutex-<资源名>``。
#:
#: 光靠"标记 + 复查"仍有 TOCTOU：写入方检查 ``.reclaiming``（不在）→ GC
#: 认领成功并复核 ``.writing``（也不在）→ 写入方创建 ``.writing`` 并落盘 →
#: GC 删除整个目录。两边各查一次、都通过，数据还是被删（Codex 第 35 轮
#: 35-01 用可控时序复现）。因此把"查对方 + 建自己"整段放进文件锁临界区：
#: 谁先进临界区谁就赢，另一方在锁内一定看得到对方的痕迹。
#:
#: **不能放在资源目录内**：GC 的 ``rmtree`` 会把锁文件一起删掉，之后两个
#: 进程各建一个新 inode 的锁，"同时"进入临界区（实测 inode 151616848 /
#: 151616850）。
RESOURCE_LOCK_NAME = ".mutex"
#: 取资源锁的最大尝试次数。锁文件可能在临界区外被
#: ``release_resource_lock_file`` 删除，拿到锁后发现 inode 已被替换就要
#: 重取（见 ``resource_lock``）。
_RESOURCE_LOCK_ATTEMPTS = 4


class DataRootError(RuntimeError):
    """可安全回传的数据根目录错误。"""

    def __init__(self, code: str, message: str, *, raw_summary: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.raw_summary = raw_summary[:1024]


class _BackupNotStarted(RuntimeError):
    """备份目录已清理、用户条目**一个都没动**（迁移在移动之前就失败了）。

    内部信号：调用方据此判断"目标原样未动，不要清空"，避免把用户的既有
    文件当成本轮写入的内容删掉。
    """


@dataclass(frozen=True)
class ReclaimReport:
    """一次回收扫描的结果，逐项列出删除与跳过原因。"""

    scanned: int
    removed: int
    freed_bytes: int
    skipped_active: int
    skipped_lease: int
    errors: tuple[str, ...]

    def to_data(self) -> dict[str, object]:
        return {
            "scanned": self.scanned,
            "removed": self.removed,
            "freed_bytes": self.freed_bytes,
            "skipped_active": self.skipped_active,
            "skipped_lease": self.skipped_lease,
            "errors": list(self.errors),
        }


#: Windows 绝对路径：``C:\dir`` 或 ``C:/dir``。盘符路径不以 ``/`` 开头，
#: 单靠 ``startswith("/")`` 会把合法的 Windows 数据根判成相对路径。
_WINDOWS_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")


def is_absolute_data_root(text: str) -> bool:
    """判断数据根是否为**可用的**绝对路径。

    接受 POSIX ``/x``（含 ``/mnt`` 这类一级目录）、Windows ``C:\\x`` /
    ``C:/x``、UNC 子目录 ``\\\\server\\share\\dir``。

    拒绝空、相对路径、``/``、``C:``、``C:\\``、``C:/``、``\\\\server\\share``
    ——最后几种指向整个卷或整个共享，把数据根设到那里会让迁移与回收作用于
    整块盘。
    """
    raw = str(text or "").strip()
    if not raw:
        return False
    # 设备命名空间（``\\?\`` 与 ``\\.\``）指向设备对象而不是文件系统路径，
    # 写进去会绕过常规路径语义。必须**显式**拒绝，不能靠段数规则间接拦。
    if raw.startswith("\\\\?\\") or raw.startswith("\\\\.\\"):
        return False
    if raw.startswith("\\\\"):
        # 用**规范化后**的段数判断：``\\server\share\.`` 文本上有 3 段，
        # 规范化后只有 server/share 两段，等于共享根本身。
        # 混合分隔符（``\\server/share``）按 Windows 语义等价归一。
        parts = [
            item for item in raw.replace("/", "\\").split("\\") if item and item != "."
        ]
        return len(parts) >= 3
    if raw.startswith("/"):
        return raw.strip("/") != ""
    match = _WINDOWS_ABS_RE.match(raw)
    if not match:
        return False
    tail = raw[2:].strip("\\/")
    return tail != "" and tail != "."


def _path_shape(text: str) -> str:
    """归类路径形态：``posix`` / ``windows`` / ``unc`` / ``relative``。"""
    raw = str(text or "").strip()
    if raw.startswith("\\\\"):
        return "unc"
    if raw.startswith("/"):
        return "posix"
    if _WINDOWS_ABS_RE.match(raw):
        return "windows"
    return "relative"


def _accepted_shapes() -> frozenset[str]:
    """当前平台接受的路径形态。

    **跨平台路径必须拒绝**：Linux 节点接受 ``C:\\data`` 会把盘符当成相对
    目录名，在节点工作目录下建出一个名为 ``C:`` 的目录，运维完全预期不到
    数据落在哪里。Windows 节点同理不接受 ``/data``。
    """
    if os.name == "posix":
        return frozenset({"posix"})
    return frozenset({"windows", "unc"})


def _is_filesystem_root(text: str) -> bool:
    """判断是否为文件系统根：``/``、``C:\\``、``C:/``、``C:``。

    盘符根剥离 ``:`` 与两种分隔符后必须还有剩余路径段才算合法。
    """
    raw = str(text or "").strip()
    if raw in {"/", "\\"}:
        return True
    if re.fullmatch(r"[A-Za-z]:[\\/]?", raw):
        return True
    return False


def validate_data_root(value: str) -> str:
    """校验数据根目录：必须是绝对路径、无路径穿越、不是文件系统根。"""
    text = str(value or "").strip()
    if not text:
        raise DataRootError("invalid_parameter", "数据根目录不能为空")
    if "\x00" in text or ".." in text:
        raise DataRootError("invalid_parameter", "数据根目录路径非法")
    if not is_absolute_data_root(text):
        # 相对路径在节点工作目录下解析，运维无法预期实际位置，因此拒绝。
        raise DataRootError("invalid_parameter", "数据根目录必须是绝对路径")
    if _is_filesystem_root(text):
        raise DataRootError("invalid_parameter", "数据根目录不能是文件系统根")
    # **必须按规范化后的结果再判一次根**：`/./`、`/mnt/.`、`/tmp//` 这类
    # 别名在文本上不是根，规范化后却是根或等价的同一处位置。只做文本判断
    # 会让迁移/回收作用于整个文件系统。
    normalized = _normalize_path(text)
    if _is_filesystem_root(normalized) or normalized in {"/", "\\"}:
        raise DataRootError("invalid_parameter", "数据根目录不能是文件系统根或其别名")
    shape = _path_shape(text)
    accepted = _accepted_shapes()
    if shape not in accepted:
        raise DataRootError(
            "invalid_parameter",
            f"数据根目录形态与本节点平台不符（本节点接受: {', '.join(sorted(accepted))}）",
        )
    if len(text) > 512:
        raise DataRootError("invalid_parameter", "数据根目录长度超过 512")
    return text.rstrip("/\\")


def _normalize_path(text: str) -> str:
    """规范化路径的冗余段（``.`` 段、重复分隔符），不解析符号链接。"""
    raw = str(text or "").strip()
    if raw.startswith("\\\\"):
        parts = [item for item in raw.split("\\") if item and item != "."]
        return "\\\\" + "\\".join(parts)
    if _WINDOWS_ABS_RE.match(raw):
        drive, _, tail = raw.partition(raw[2])
        parts = [item for item in tail.replace("/", "\\").split("\\") if item and item != "."]
        return drive + "\\" + "\\".join(parts)
    parts = [item for item in raw.split("/") if item and item != "."]
    return "/" + "/".join(parts)


class DataRootManager:
    """管理 plugin_runtime 数据根目录。"""

    def __init__(
        self,
        *,
        current_root: Path,
        copy_tree: Callable[[Path, Path], None] | None = None,
    ) -> None:
        self._current = current_root
        self._copy_tree = copy_tree or _copy_tree
        #: 上一次 ``switch`` 留下的未提交状态（目标根 + 待还原的备份）。
        #: ``switch`` 只负责把数据搬到位；落盘与运行时切换由调用方在
        #: ``commit()`` 里确认。中间任何失败都必须 ``rollback()``，否则目标
        #: 会残留一份字节内容，让同一目标的下一次重试报 target_not_empty。
        self._pending: tuple[Path, Path | None, bool, bool] | None = None
        #: 是否已完成过一次 `switch`（用于区分"没切过"与"切过但已回滚"）。
        self._switched = False

    @property
    def current_root(self) -> Path:
        """当前生效的数据根。"""
        return self._current

    def _abandon_failed_migration(
        self, target: Path, previous_root: str, backup: Path | None, created: bool,
    ) -> None:
        """复制失败后的统一清理：还原目标并**清掉迁移日志**。

        日志必须一并清除：``_restore_backup`` 会把备份内容放回并删除备份
        目录，而日志仍指向那个已消失的备份。下一次 ``switch`` 见到
        ``copying`` 就按"未完成迁移"复原——先清空目标、再读一个不存在的
        备份，用户的既有文件（尤其是零字节文件，``_tree_size`` 为 0 时不会
        被"非空目标"检查挡住）就此永久消失（子代理第 7 轮实测）。

        Args:
            target: 迁移目标目录。
            previous_root: 迁移前的数据根（字符串）。
            backup: 目标既有条目的备份；``None`` 表示目标由本次创建。
            created: 目标目录是否由本次创建。

        Returns:
            bool: True 表示已完全恢复（备份已放回、日志已清）；False 表示
            既有条目只部分还原、备份目录仍保留。**部分失败时不能清日志**：
            日志是 `recover_pending_migration` 找到那份备份的唯一线索，清掉
            之后用户的文件就永久留在孤儿 ``.rollback.*`` 里（Codex 第 36 轮
            BLOCKING-3）。
        """
        if created:
            shutil.rmtree(target, ignore_errors=True)
            _clear_migration_journal(target)
            self._current = Path(previous_root)
            return True
        restored = _restore_backup(target, backup)
        if not restored:
            # 既有条目没放全：备份目录仍在，日志必须留着让下次恢复能续做。
            self._current = Path(previous_root)
            return False
        _clear_migration_journal(target)
        self._current = Path(previous_root)
        return True

    def commit(self) -> None:
        """确认本次切根：丢弃备份，清空未提交状态。

        迁移日志必须同时删除：留着它会让下一次切根误以为有一次未完成的迁移，
        从而把已提交的目标目录删掉/还原（数据丢失）。
        """
        pending = self._pending
        self._pending = None
        if pending is None:
            return
        _, backup, _, _ = pending
        if backup is not None:
            shutil.rmtree(backup, ignore_errors=True)
        _clear_migration_journal(self._current)

    @property
    def committed(self) -> bool:
        """本次 ``switch`` 是否已提交（而非仍处于待确认或已回滚状态）。

        调用方在取消路径上靠它判断"提交线程是否已经完成"——提交完成后不能再
        把根指针退回旧根，否则配置/运行时已是新根、内存却是旧根。
        """
        return self._pending is None and self._switched

    def rollback(self) -> None:
        """撤销未提交的切根：把目标恢复成复制前的样子，根指针回到旧根。

        必须区分三种情况，否则会把用户的数据删掉：

        - 目标**由本次创建** → 整目录删掉；
        - 目标原本存在且做过备份 → 用备份还原（清掉本轮复制的内容）；
        - 目标原本存在但**什么都没写**（未迁移、也没有备份）→ 保持原样。
          此时删目录会直接抹掉用户的既有数据。
        """
        pending = self._pending
        if pending is None:
            return
        self._pending = None
        previous_root, backup, created, migrated = pending
        self._switched = False
        target = self._current
        if target != previous_root:
            restored = True
            if created:
                # 目标由本次创建，整目录删掉即可；残留字节会阻断重试。
                shutil.rmtree(target, ignore_errors=True)
            elif backup is not None:
                # 用户主动取消：目标里除备份外都是本轮复制的内容，可以清。
                restored = _restore_backup(target, backup)
            elif migrated:
                # 目标原本存在但是空目录，我们往里复制了内容：清空即可，
                # 不要删目录本身。
                restored = _restore_backup(target, None)
            # else：既没创建也没写入，保持目标原样。
            # **部分还原失败时保留日志**：备份路径是下次续做的唯一线索
            # （Codex 第 37 轮 BLOCKING-3：原实现不看返回值，清日志后
            # 用户文件永久失联）。
            if restored:
                _clear_migration_journal(target)
            else:
                _LOGGER.error(
                    "回滚时备份只部分还原，保留迁移日志与备份: %s", target,
                )
        self._current = previous_root

    def switch(
        self,
        target: str,
        *,
        migrate_existing: bool,
        expected_paths: tuple[Path, ...] = (),
    ) -> dict[str, object]:
        """切换根目录；``migrate_existing`` 为真时先复制并校验再切换。

        ``expected_paths`` 是调用方关心的既有目录（例如各 scope 目录），
        复制后逐一核对存在与体积，任何不匹配都回滚到旧根。
        """
        validated = validate_data_root(target)
        target_path = Path(validated)
        if target_path == self._current:
            return {"changed": False, "root": validated, "migrated": False}
        # 目标与当前根**实际路径重合**或互为父子时拒绝：符号链接、大小写、
        # 尾部分隔符都可能让 ``target != self._current``，但两者其实是同一处
        # 位置。此时"复制到目标"会变成复制到自身（无限递归或自我覆盖）。
        if _paths_overlap(target_path, self._current):
            raise DataRootError(
                "overlapping_root",
                "目标目录与当前数据根重合或互为父子，无法迁移",
            )
        if target_path.exists() and not target_path.is_dir():
            raise DataRootError("invalid_target", "目标路径已存在且不是目录")
        # 先按日志复原上一次被中断的迁移：它留下的目标内容与备份会让本次
        # 迁移误判 ``target_not_empty``，而用户的既有文件还躺在备份目录里。
        recover_pending_migration(target_path)
        created = not target_path.exists()
        try:
            target_path.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise DataRootError("target_unwritable", "目标目录无法创建", raw_summary=str(exc)) from exc
        if not _is_writable(target_path):
            raise DataRootError("target_unwritable", "目标目录不可写")

        previous_root = str(self._current)
        migrated = False
        copied_bytes = 0
        backup: Path | None = None
        if migrate_existing and self._current.exists():
            # 迁移前必须确认目标不会有内容被覆盖：即便拷贝失败能回滚新写入的
            # 文件，也无法还原被覆盖的既有文件，所以这里直接拒绝非空目标。
            if not created and _tree_size(target_path) > 0:
                raise DataRootError(
                    "target_not_empty",
                    "目标目录已有内容，迁移会覆盖既有文件，请改用空目录",
                )
            # 目标可能是"已存在但只有空文件/空目录"的目录。把既有条目整体
            # 移到同级备份：只记录路径不够——copy2 会覆盖同名文件，回滚时
            # 路径还在但内容已被源根数据污染。备份同时保证复制成功后的
            # 后续失败（持久化/运行时切换）也能把目标还原成原样。
            #
            # **日志必须在备份目录一建立、条目开始移动之前就写下**：否则
            # 进程在 ``_detach_existing`` 中途被 kill 会留下"目标已空、备份
            # 存在、却没有任何日志"的状态——``recover_pending_migration``
            # 找不到那段备份，用户文件永久留在孤儿目录里（Codex 第 36 轮
            # BLOCKING-3）。因此把"创建备份目录后立刻写日志"作为回调交给
            # ``_detach_existing``，它在移动任何条目之前调用。
            def _journal_after_backup_path(backup_path: Path) -> None:
                """备份目录建好后立刻落日志（stage=copying，带备份路径）。"""
                _write_migration_journal(
                    target_path,
                    previous_root=previous_root,
                    backup=backup_path,
                    created=created,
                    copied_bytes=0,
                    stage="copying",
                )

            try:
                backup = (
                    None
                    if created
                    else _detach_existing(
                        target_path, on_backup_ready=_journal_after_backup_path,
                    )
                )
            except _BackupNotStarted as exc:
                # 备份目录已清理、**用户的条目一个都没动**（日志写失败发生在
                # 移动之前）。此时绝不能清空目标——原样保留即可，但要把原始
                # 错误原样抛给调用方（保持 journal_unwritable 等错误码语义）。
                self._current = Path(previous_root)
                original_error = exc.__cause__
                if isinstance(original_error, BaseException):
                    raise original_error
                raise
            except BaseException:
                # 备份阶段失败。**绝不能清空目标**：``_detach_existing`` 在
                # 部分移动失败时会自己把已移动的条目放回并 raise，此时目标里
                # 仍是用户的原有文件；若按 ``backup=None`` 走
                # ``_restore_backup``（=清空目标），会把它们全部删掉
                # （Codex 第 37 轮 BLOCKING-3 实测：原条目全丢）。
                # 这里只清未完成迁移留下的日志（若已写）并复位根指针。
                _clear_migration_journal(target_path)
                self._current = Path(previous_root)
                raise
            try:
                # ``copying`` 日志已由 ``_detach_existing`` 的
                # ``on_backup_ready`` 回调在"备份目录建好、条目移动之前"
                # 落盘（``created=True`` 时无备份，这里补一次空备份日志）。
                # 之后 ``_copy_tree`` 才会往目标里写。
                if created:
                    _write_migration_journal(
                        target_path,
                        previous_root=previous_root,
                        backup=None,
                        created=created,
                        copied_bytes=0,
                        stage="copying",
                    )
                self._copy_tree(self._current, target_path)
                copied_bytes = _tree_size(target_path)
                for expected in expected_paths:
                    relative = _relative_to(expected, self._current)
                    if relative is None:
                        continue
                    if not target_path.joinpath(relative).exists():
                        raise DataRootError("migration_incomplete", f"迁移后缺少目录: {relative}")
            except DataRootError:
                # 迁移失败时清掉本轮写入的目标内容，保持旧根继续生效。
                # 必须清干净——残留文件会让同一目标的下一次重试报
                # target_not_empty，等于永久卡死。
                self._abandon_failed_migration(target_path, previous_root, backup, created)
                raise
            except OSError as exc:
                self._abandon_failed_migration(target_path, previous_root, backup, created)
                raise DataRootError(
                    "migration_failed", "复制既有数据失败", raw_summary=str(exc),
                ) from exc
            migrated = True

        # 复制完成：把阶段推进到 copied。恢复逻辑对 copying / copied 都按
# "未完成迁移"处理（都要复原），分开只是为了诊断与未来扩展。
        if migrated or backup is not None:
            try:
                _write_migration_journal(
                    target_path,
                    previous_root=previous_root,
                    backup=backup,
                    created=created,
                    copied_bytes=copied_bytes,
                    stage="copied" if migrated else "prepared",
                )
            except DataRootError:
                # 复制已完成但阶段推进失败：目标里是我们刚复制的数据、备份还在。
                # 不清理就抛，会留下"目标满内容、备份无主、日志停在 copying"
                # 的组合——下一次 switch 见到 copying 会把目标清空再从备份
                # 还原，虽然能恢复，但那一刻用户的数据在新根里已经可见，
                # 外观上像是"迁移成功后又消失"。统一走放弃路径更可预期。
                self._abandon_failed_migration(target_path, previous_root, backup, created)
                raise
        # 无论是否迁移都登记待确认状态：调用方可能在任何分支上失败（持久化、
        # 运行时切换），`committed` 与 `rollback` 都要能正确判定与还原。
        self._pending = (Path(previous_root), backup, created, migrated)
        self._current = target_path
        self._switched = True
        return {
            "changed": True,
            "root": validated,
            "previous_root": previous_root,
            "migrated": migrated,
            "copied_bytes": copied_bytes,
        }

    def directory_usage(self) -> dict[str, object]:
        """返回根目录各 scope 的体积，供界面展示可回收空间。"""
        scopes: dict[str, object] = {}
        for scope in _SCOPES:
            # 每个 scope 可能分散在多个 owner 目录下，逐个累加而不是只看
            # ``<root>/<scope>``（那里通常为空）。
            dirs = _iter_scope_dirs(self._current, scope)
            total = sum(_tree_size(directory) for directory in dirs)
            scopes[scope] = {
                "paths": [str(directory) for directory in dirs],
                "bytes": total,
            }
        return {"root": str(self._current), "scopes": scopes, "total_bytes": _tree_size(self._current) if self._current.exists() else 0}


def _iter_scope_dirs(root: Path, scope: str) -> tuple[Path, ...]:
    """枚举某个 scope 在**所有 owner** 下的实际目录。

    兼容两种布局：``<root>/<scope>``（旧/平铺）与
    ``<root>/<owner>/<scope>``（插件运行时的真实布局）。只返回真实目录且
    拒绝符号链接，避免回收跟着软链跑到 data_root 之外。
    """
    found: list[Path] = []
    try:
        entries = list(root.iterdir())
    except OSError:
        return ()
    for entry in entries:
        # 用 lstat 判断链接：对未解析的路径 is_symlink() 在某些平台/路径
        # 形态下不可靠，lstat 是确定性判据。
        if _is_link(entry) or not entry.is_dir():
            continue
        # 优先按 owner 布局解析：<entry>/<scope>。只有确认 entry 下没有该
        # scope 子目录时，才把 entry 本身当作平铺 scope 目录。
        candidate = entry / scope
        if not _is_link(candidate) and candidate.is_dir():
            found.append(candidate)
            continue
        if entry.name == scope:
            # 平铺布局：<root>/<scope>，其子目录才是 resource。要求它确实
            # 含资源子目录**或残留的孤儿锁文件**，避免把一个恰好同名的空
            # owner 目录当 scope 删掉；但只剩 ``.mutex-*`` 的 scope 必须被
            # 扫到，否则孤儿锁永远清不掉（MAJOR-4）。
            if _has_resource_children(entry) or _has_orphan_lock_files(entry):
                found.append(entry)
    return tuple(found)


def _has_orphan_lock_files(directory: Path) -> bool:
    """目录里是否只剩（或含有）``.mutex-*`` 锁文件。

    Args:
        directory: 候选 scope 目录。

    Returns:
        bool: 存在至少一个锁文件。
    """
    try:
        return any(
            child.name.startswith(f"{RESOURCE_LOCK_NAME}-")
            for child in directory.iterdir()
        )
    except OSError:
        return False


def _has_resource_children(path: Path) -> bool:
    """目录下是否存在 resource 级子目录。

    名字等于 scope 名的子目录不算 resource：它是 owner 里面嵌的 scope 层，
    若把它当 resource 会导致"owner 名恰好叫 cache"时整个 owner 被当成
    平铺 cache scope 而整体删除。
    """
    try:
        for child in path.iterdir():
            if _is_link(child) or not child.is_dir():
                continue
            if child.name in _SCOPES:
                continue
            return True
    except OSError:
        return False
    return False


def _is_link(path: Path) -> bool:
    """不跟随链接地判断是否为符号链接。"""
    try:
        return os.path.islink(str(path))
    except OSError:
        return True



_MOUNT_ESCAPE = re.compile(rb"\\(040|011|012|134)")


def _workload_attempt_barrier(root: Path, entry: Path) -> str | None:
    """Return why a host-owned execution directory cannot be reclaimed."""
    from node_agent.plugins.workload_attempt_fence import WorkloadAttemptFence
    from utils.security import SecurityError

    try:
        owner, scope, job = entry.relative_to(root).parts
    except ValueError:
        return None  # historical flat/non-owner scope
    if scope != "workload":
        return None
    from node_agent.plugins.managed_docker_identity import protected_workload_owners
    try:
        required = owner in protected_workload_owners()
    except SecurityError:
        return "workload_cleanup_proof_unavailable"
    descriptors: list[int] = []
    try:
        if os.name != "posix":
            return "workload_cleanup_proof_unavailable" if required or (
                root / ".host_state" / owner / "workload_attempts"
            ).exists() else None
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        parent = os.open(root, dir_flags)
        descriptors.append(parent)
        for component in (".host_state", owner, "workload_attempts"):
            try:
                parent = os.open(component, dir_flags, dir_fd=parent)
            except FileNotFoundError:
                return "workload_cleanup_proof_unavailable" if required else None
            descriptors.append(parent)
            info = os.fstat(parent)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o022:
                return "workload_cleanup_proof_unavailable"
        # A host-owned fence directory also establishes managed scope for other
        # owners, while generic plugins with no such directory retain legacy GC.
        key = hashlib.sha256(job.encode()).hexdigest()
        fd = os.open(key, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        descriptors.append(fd)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            return "workload_cleanup_proof_unavailable"
        raw = os.read(fd, 4097)
        if len(raw) > 4096:
            return "workload_cleanup_proof_unavailable"
        value = json.loads(raw)
        required_keys = {"attempt", "generation", "cancelled", "cleaned"}
        if (type(value) is not dict or set(value) - {"output_mode"} != required_keys
                or type(value["cancelled"]) is not bool or type(value["cleaned"]) is not bool
                or value.get("output_mode") not in (None, "none", "legacy", "requested", "admitted")):
            return "workload_cleanup_proof_unavailable"
        WorkloadAttemptFence.identity(job, value["attempt"], value["generation"])
        return None if value["cleaned"] else "workload_cleanup_pending"
    except (OSError, ValueError, UnicodeError, RuntimeError, SecurityError):
        return "workload_cleanup_proof_unavailable"
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _mounted_subtree_barrier(entry: Path) -> str | None:
    """A generic directory reclaimer must never recurse through a mount."""
    try:
        target = entry.resolve(strict=True)
        if sys.platform.startswith("linux"):
            # The mount table includes bind mounts sharing the same device.
            # Decode kernel-escaped mountpoint fields before path comparison.
            with open("/proc/self/mountinfo", "rb") as table:
                lines = table.readlines()
            if not lines:
                return "workload_mount_inventory_unavailable"
            for line in lines:
                left, separator, _right = line.partition(b" - ")
                fields = left.split()
                if not separator or len(fields) < 6:
                    return "workload_mount_inventory_unavailable"
                raw = _MOUNT_ESCAPE.sub(lambda match: bytes((int(match.group(1), 8),)), fields[4])
                mountpoint = Path(os.fsdecode(raw))
                if not mountpoint.is_absolute():
                    return "workload_mount_inventory_unavailable"
                if mountpoint == target or target in mountpoint.parents:
                    return "workload_mounted_subtree"
        else:
            import psutil
            partitions = psutil.disk_partitions(all=True)
            if not partitions:
                return "workload_mount_inventory_unavailable"
            for partition in partitions:
                mountpoint = Path(partition.mountpoint).resolve()
                if mountpoint == target or target in mountpoint.parents:
                    return "workload_mounted_subtree"
            # The native workload quota mount has a fixed child location.
            if os.path.ismount(entry) or os.path.ismount(entry / "workspace"):
                return "workload_mounted_subtree"
        return None
    except (OSError, ValueError, RuntimeError, ImportError):
        return "workload_mount_inventory_unavailable"


class WorkspaceReclaimer:
    """按 TTL / LRU 回收工作区目录。

    三条保护：活动进程占用的 resource 不删；``retained`` 需要显式 lease 释放；
    只处理 ``<root>/<scope>/<resource>`` 两层结构，不递归删除未知层级。
    """

    def __init__(
        self,
        *,
        root: Path,
        active_resources: Callable[[], Iterable[str]],
        leased_resources: Callable[[], Iterable[str]],
        ttl_seconds: dict[str, int] | None = None,
        now: Callable[[], float] = time.time,
    ) -> None:
        self._root = root
        self._active = active_resources
        self._leased = leased_resources
        self._ttl = dict(_SCOPE_TTL_SECONDS)
        if ttl_seconds:
            self._ttl.update(ttl_seconds)
        self._now = now

    def reclaim(self, *, min_free_percent: int = 0) -> ReclaimReport:
        """扫描并删除超期目录；返回逐项统计而不是一个布尔。"""
        active = set(str(item) for item in self._active())
        leased = set(str(item) for item in self._leased())
        current_time = self._now()
        scanned = removed = skipped_active = skipped_lease = 0
        freed = 0
        errors: list[str] = []
        # 先处理全部超期资源，再在确有空间压力时按 scope/LRU 逐项回收。
        # 压力必须重新采样，否则一次低空间扫描会继续删除所有新缓存。
        order = ("cache", "workload", "retained")
        candidates: list[tuple[bool, str, float, Path]] = []
        for scope in order:
            ttl = self._ttl.get(scope, 0)
            # 运行时真实布局是 ``<root>/<owner>/<scope>/<resource>``：scope 在
            # owner 之下，直接 ``<root>/<scope>`` 永远不存在，扫描结果恒为零。
            for scope_dir in _iter_scope_dirs(self._root, scope):
                # 先清孤儿锁文件（资源已删、锁还在）：``release_resource_lock_file``
                # 的 try-lock 拿不到时会放弃，没人重扫就永久泄漏（MAJOR-4）。
                # 放在遍历条目之前，本轮就能顺手收敛。
                try:
                    swept = _sweep_orphan_lock_files(scope_dir)
                except OSError as exc:
                    errors.append(f"{scope_dir}(lock sweep):{exc}")
                    swept = 0
                if swept:
                    _LOGGER.info("清理孤儿资源锁文件 %d 个: %s", swept, scope_dir)
                try:
                    entries = sorted(
                        scope_dir.iterdir(),
                        key=lambda item: item.stat().st_mtime if item.exists() else 0,
                    )
                except OSError as exc:
                    errors.append(f"{scope_dir}:{exc}")
                    continue
                for entry in entries:
                    if not entry.is_dir() or entry.is_symlink():
                        continue
                    scanned += 1
                    resource_id = entry.name
                    if resource_id in active:
                        skipped_active += 1
                        if scope == "workload":
                            reason = _workload_attempt_barrier(self._root, entry)
                            if reason:
                                try:
                                    relevant = ((min_free_percent > 0 and _free_percent(self._root) < min_free_percent)
                                                or current_time - _resource_mtime(entry) >= ttl)
                                except OSError:
                                    relevant = True
                                if relevant:
                                    self._note_barrier(errors, reason)
                        continue
                    # 租约对任何 scope 都生效：带租约的目录意味着有外部方
                    # 声明仍在使用，不能因为 scope 是 workload/cache 就删掉。
                    if resource_id in leased:
                        skipped_lease += 1
                        continue
                    try:
                        age = current_time - _resource_mtime(entry)
                    except OSError:
                        continue
                    candidates.append((age >= ttl, scope, age, entry))
        # expired=True 的资源全部先回收；同一 scope 内跨 owner 按最后活跃时间排序。
        candidates.sort(key=lambda item: (not item[0], order.index(item[1]), -item[2]))
        for _expired_at_scan, scope, _age_at_scan, entry in candidates:
            # 扫描所有 owner 期间目录可能被使用/刷新，重新确认年龄与当前剩余空间。
            try:
                expired = current_time - _resource_mtime(entry) >= self._ttl.get(scope, 0)
            except OSError:
                continue
            if not expired:
                # retained 无论空间压力如何都不能提前删除。
                if scope == "retained" or min_free_percent <= 0:
                    continue
                if _free_percent(self._root) >= min_free_percent:
                    continue
            reason = self._deletion_barrier(scope, entry)
            if reason:
                skipped_lease += 1
                self._note_barrier(errors, reason)
                continue
            # 抢占必须在**计量之前**：``_tree_size`` 会遍历整棵子树
            # （数万文件可达数十秒），计量后再抢占等于把最长的窗口
            # 留给租约方。抢占后立刻复核租约，确认自己真的赢了。
            reclaimed = _claim_for_reclaim(entry)
            if reclaimed is None:
                skipped_lease += 1
                continue
            size = _tree_size(
                entry,
                exclude=frozenset({
                    RECLAIM_MARKER_NAME, WRITING_MARKER_NAME, RESOURCE_LOCK_NAME,
                }),
            )
            if not expired and _free_percent(self._root) >= min_free_percent:
                _release_reclaim_claim(reclaimed, entry)
                continue
            # 删除前的第二次复核**必须与 rmtree 一起在资源锁内**：
            # 只做"锁外复查 → 锁外 rmtree"时，写入方完全可以在复查
            # 之后、rmtree 之前进锁建好 ``.writing`` 并开始落盘，
            # 随后目录被连带删除（Codex 第 36 轮 BLOCKING-2：计量
            # 期间删掉认领标记、写完仍被删）。写入方的
            # "查 .reclaiming + 建 .writing"也在同一把锁内，因此锁内
            # 复查看到的必然是稳定状态。``create=False`` 保证不会把
            # 已消失的目录重建出来。
            try:
                with resource_lock(entry, create=False) as existed:
                    # **先验证认领仍在**：计量期间第三方（写入方的失主
                    # 清理、并发 GC 的接管）可能删掉 .reclaiming——
                    # 认领失效意味着我们不再拥有删除权，此刻可能有
                    # 新写入方刚进场（Codex 第 37 轮 B2 实测：计量中
                    # 认领标记消失、写完仍被删）。放弃并让下一轮
                    # 重新认领。
                    if existed and not (entry / RECLAIM_MARKER_NAME).exists():
                        deleted = False
                        lease_protected = False
                        stale_claim = True
                    elif existed and self._may_delete_locked(entry):
                        reason = self._deletion_barrier(scope, entry)
                        if reason:
                            self._note_barrier(errors, reason)
                            deleted = False
                            lease_protected = True
                            stale_claim = False
                        else:
                            shutil.rmtree(entry)
                            deleted = True
                            lease_protected = False
                            stale_claim = False
                    else:
                        deleted = False
                        # 区分"被租约保护"与"被活写入方保护"，让统计
                        # 与诊断分别落到 skipped_lease / skipped_active。
                        lease_protected = (
                            entry / LEASE_MARKER_NAME
                        ).exists()
                        stale_claim = False
            except OSError as exc:
                _release_reclaim_claim(reclaimed, entry)
                errors.append(f"{entry}:{exc}")
                continue
            if not deleted:
                if not stale_claim:
                    _release_reclaim_claim(reclaimed, entry)
                # stale_claim 时认领标记已被第三方删掉，无可撤销；
                # 下一轮 GC 会重新认领。
                if lease_protected:
                    skipped_lease += 1
                elif existed:
                    skipped_active += 1
                continue
            # 资源已删，它的互斥锁文件也没有意义了。
            release_resource_lock_file(entry)
            removed += 1
            freed += size
        return ReclaimReport(
            scanned=scanned,
            removed=removed,
            freed_bytes=freed,
            skipped_active=skipped_active,
            skipped_lease=skipped_lease,
            errors=tuple(errors[:32]),
        )

    def _deletion_barrier(self, scope: str, entry: Path) -> str | None:
        if scope == "workload":
            reason = _workload_attempt_barrier(self._root, entry)
            if reason:
                return reason
        return _mounted_subtree_barrier(entry)

    @staticmethod
    def _note_barrier(errors: list[str], reason: str) -> None:
        if reason not in errors:
            errors.append(reason)
            _LOGGER.warning("工作区回收保留: %s", reason)

    @staticmethod
    def _may_delete_locked(entry: Path) -> bool:
        """在资源锁内判定是否仍可删除该目录（调用方须已持有资源锁）。

        Args:
            entry: 待删资源目录。

        Returns:
            bool: True 表示此刻既无租约也无活写入方，可以 rmtree。
        """
        if (entry / LEASE_MARKER_NAME).exists():
            return False
        writing = entry / WRITING_MARKER_NAME
        if not writing.exists():
            return True
        if _marker_owner_alive(writing):
            return False
        # 失主标记：与认领阶段同语义，清掉后允许回收（否则目录永远删不掉）。
        _LOGGER.warning("清理失主的在写标记（删除阶段）: %s", writing)
        try:
            writing.unlink()
        except OSError:
            return False
        return True


class QuotaGuard:
    """写入前的配额与剩余空间检查。"""

    def __init__(self, *, root: Path, quota_bytes: int, min_free_percent: int) -> None:
        self._root = root
        self._quota = max(0, int(quota_bytes))
        self._min_free_percent = max(0, min(100, int(min_free_percent)))

    def check(self, additional_bytes: int) -> dict[str, object]:
        """返回是否可以继续写入，以及被拒的原因。"""
        used = _tree_size(self._root) if self._root.exists() else 0
        if self._quota and used + additional_bytes > self._quota:
            return {
                "allowed": False,
                "reason": "quota_exceeded",
                "used_bytes": used,
                "quota_bytes": self._quota,
                "additional_bytes": additional_bytes,
            }
        free = _free_percent(self._root) if self._root.exists() else 100.0
        if free < self._min_free_percent:
            return {
                "allowed": False,
                "reason": "low_disk_space",
                "free_percent": round(free, 2),
                "min_free_percent": self._min_free_percent,
            }
        return {"allowed": True, "used_bytes": used, "quota_bytes": self._quota, "free_percent": round(free, 2)}

    @property
    def has_quota(self) -> bool:
        """是否需要计量逻辑使用量。"""
        return self._quota > 0

    def check_admission(
        self, additional_bytes: int, *, dedicated_bytes: int = 0,
    ) -> dict[str, object]:
        """校验写入准入；不限额时不计量整棵目录的逻辑体积。"""
        if self.has_quota:
            used = _tree_size(self._root) + dedicated_bytes
            if used + additional_bytes > self._quota:
                return {
                    "allowed": False, "reason": "quota_exceeded",
                    "used_bytes": used, "quota_bytes": self._quota,
                    "additional_bytes": additional_bytes,
                }
        try:
            usage = shutil.disk_usage(self._root)
        except OSError:
            return {"allowed": False, "reason": "disk_usage_unavailable"}
        if usage.total <= 0:
            return {"allowed": False, "reason": "disk_usage_unavailable"}
        free = usage.free / usage.total * 100
        if free < self._min_free_percent:
            return {
                "allowed": False, "reason": "low_disk_space",
                "free_percent": round(free, 2),
                "min_free_percent": self._min_free_percent,
            }
        if usage.free < additional_bytes:
            return {
                "allowed": False, "reason": "insufficient_disk_space",
                "available_bytes": usage.free, "additional_bytes": additional_bytes,
            }
        return {"allowed": True, "free_percent": round(free, 2)}


#: 迁移时必须跳过的东西：闸门/锁文件描述的是**旧根**的运行状态，
#: 复制到新根会让新根带着一个"正在切根"的假锁。
_COPY_EXCLUDES = frozenset({".data_root_switch.lock", ".locks"})


def _copy_tree(source: Path, target: Path) -> None:
    """复制目录内容到目标，保留元数据；已存在的同名文件覆盖。"""
    for entry in source.iterdir():
        if entry.name in _COPY_EXCLUDES:
            continue
        destination = target / entry.name
        if entry.is_symlink():
            # 不跟随符号链接，避免把根目录外的数据搬进来。
            continue
        if entry.is_dir():
            # symlinks=True 保留链接而不跟随：默认 False 会把**源根之外**的
            # 目标内容整个复制进来，等于把数据根外的文件泄漏到新根。
            shutil.copytree(
                entry, destination, dirs_exist_ok=True, symlinks=True,
                ignore=shutil.ignore_patterns(*_COPY_EXCLUDES),
            )
        else:
            shutil.copy2(entry, destination)


def _detach_existing(
    target: Path, *, on_backup_ready: Callable[[Path], None] | None = None,
) -> Path | None:
    """把目标目录中既有条目整体移到同级备份目录，回滚时原样放回。

    只记录路径是不够的：``copy2`` 会**覆盖**同名文件，回滚时那些路径还在，
    内容却已经变成源根的数据，等于用新数据污染了用户原有的目标目录。
    备份目录建在目标同级（同一文件系统），移动是原子的。

    目标里没有既有条目时返回 ``None``（无需备份）。**备份做不成时抛错**，
    不能返回 ``None``——调用方会把 ``None`` 当作"没有既有条目"进而清空目标，
    把用户的文件删掉。

    Args:
        target: 迁移目标目录。
        on_backup_ready: 备份目录建好、**任何条目被移动之前**调用的回调，
            参数是备份路径。调用方用它立刻把迁移日志落盘；否则进程在条目
            移动途中被 kill 会留下"目标已空、备份存在、无日志可恢复"的
            状态（Codex 第 36 轮 BLOCKING-3）。

    Returns:
        Path | None: 备份目录；目标原本为空时返回 ``None``。
    """
    try:
        children = list(target.iterdir())
    except OSError as exc:
        raise DataRootError(
            "backup_failed", "无法读取目标目录，不能安全迁移", raw_summary=str(exc),
        ) from exc
    if not children:
        return None
    backup = target.with_name(f".{target.name}.rollback.{os.getpid()}.{time.time_ns()}")
    try:
        backup.mkdir(mode=0o700)
    except OSError as exc:
        raise DataRootError(
            "backup_failed", "无法创建回滚备份目录，不能安全迁移", raw_summary=str(exc),
        ) from exc
    if on_backup_ready is not None:
        # 先落日志再移动条目：日志写不进去就放弃本次迁移（此时还没动用户的
        # 任何文件，最安全）。
        try:
            on_backup_ready(backup)
        except BaseException as exc:
            shutil.rmtree(backup, ignore_errors=True)
            raise _BackupNotStarted(str(exc)) from exc
    moved: list[Path] = []
    for child in children:
        try:
            os.replace(child, backup / child.name)
        except OSError as exc:
            # 部分移动后失败：只把已移动的放回，并保留备份目录本身。
            restored = 0
            for item in reversed(moved):
                try:
                    os.replace(backup / item.name, target / item.name)
                    restored += 1
                except OSError:
                    _LOGGER.error(f"目标条目还原失败，备份保留在 {backup}: {item.name}")
            if restored == len(moved):
                shutil.rmtree(backup, ignore_errors=True)
            raise DataRootError(
                "backup_failed",
                f"移动目标既有条目失败（已还原 {restored}/{len(moved)}）",
                raw_summary=str(exc),
            ) from exc
        moved.append(child)
    return backup


def _empty_directory(target: Path) -> None:
    """清空目录内容但保留目录本身；读不到或删不掉的条目跳过。

    Args:
        target: 要清空的目录（不存在时什么都不做）。
    """
    if not target.exists():
        return
    try:
        children = list(target.iterdir())
    except OSError as exc:
        _LOGGER.error(f"读取目标目录失败，未能清空本轮写入的内容: {target}: {exc}")
        return
    for child in children:
        try:
            if child.is_dir() and not _is_link(child):
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)
        except OSError:
            continue


def _restore_backup(
    target: Path, backup: Path | None, *, prefer_immutable: bool = False,
) -> bool:
    """删除目标中本轮写入的内容，再把备份原样放回。

    ``backup is None`` 表示"原本没有备份"（目标由本次创建，或备份失败），
    此时清空目标即可——调用方在备份失败时已经放弃迁移并还原过既有条目。

    **还原失败时保留备份目录**：备份是用户原有数据的唯一副本，删掉就永久
    丢失。宁可留下一个 `.rollback.*` 目录，也不能让数据消失。

    Args:
        target: 迁移目标目录。
        backup: 备份目录；``None`` 表示无备份。
        prefer_immutable: 为 True 时**不删任何非备份条目**。适用于崩溃恢复
            的重试路径：上一次恢复可能已放回部分条目，它们与"本轮复制的
            残留"无法区分，删任何一条都可能删掉用户文件（Codex 第 37 轮
            BLOCKING-3 实测）。为 False 时（switch 内的失败还原）目标里
            除备份外都是本轮复制的内容，必须清干净，否则下次重试会报
            ``target_not_empty``。

    Returns:
        bool: True 表示全部条目已还原（备份已删）；False 表示仍有余项，
        备份目录保留，调用方必须保留迁移日志以便下次续做。
    """
    if backup is None:
        # 无备份：目标里只有本轮写入的内容，清空即可。
        _empty_directory(target)
        return True
    leftover: list[str] = []
    try:
        backup_children = list(backup.iterdir())
    except OSError as exc:
        _LOGGER.error(f"读取备份目录失败，保留 {backup}: {exc}")
        return False
    if not prefer_immutable:
        # 先清掉目标里"备份中没有"的本轮残留（备份是权威版本）。
        backup_names = {child.name for child in backup_children}
        if target.exists():
            try:
                children = list(target.iterdir())
            except OSError as exc:
                _LOGGER.error(
                    f"读取目标目录失败，未能清空本轮写入的内容: {target}: {exc}",
                )
                children = []
            for child in children:
                if child.name in backup_names:
                    continue
                try:
                    if child.is_dir() and not _is_link(child):
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
                except OSError:
                    continue
    try:
        for child in backup_children:
            try:
                # 目标侧同名条目先清掉，否则 os.replace 目录会 ENOTEMPTY。
                destination = target / child.name
                if destination.exists() or destination.is_symlink():
                    if destination.is_dir() and not _is_link(destination):
                        shutil.rmtree(destination, ignore_errors=True)
                    else:
                        destination.unlink(missing_ok=True)
                os.replace(child, destination)
            except OSError:
                leftover.append(child.name)
        if leftover:
            _LOGGER.error(
                f"备份还原未完成，保留备份目录 {backup}（未还原: {', '.join(leftover[:8])}）"
            )
    except OSError as exc:
        _LOGGER.error(f"读取备份目录失败，保留 {backup}: {exc}")
        return False
    # 只有全部条目都放回去才删除备份目录。
    if not leftover:
        shutil.rmtree(backup, ignore_errors=True)
        return True
    return False


def _paths_overlap(first: Path, second: Path) -> bool:
    """判断两个目录路径是否重合或互为父子（含符号链接解析）。

    解析失败时退回规范化字符串比较——宁可多拒绝一次，也不要在目标等于源
    或源在目标之内时开始复制。
    """
    try:
        left = first.resolve()
        right = second.resolve()
    except OSError:
        left = Path(_normalize_path(str(first)))
        right = Path(_normalize_path(str(second)))
    if left == right:
        return True
    return left in right.parents or right in left.parents


@contextlib.contextmanager
def resource_lock(directory: Path, *, create: bool = True) -> Iterator[bool]:
    """在资源目录的父级取跨进程排他锁（``.mutex-<name>``），保护"查对方 + 建自己"。

    写入方与回收方在**改资源状态之前**都要先拿这把锁：

    * 写入方：锁内检查 ``.reclaiming``（有则让出）→ 创建 ``.writing``；
    * 回收方：锁内创建 ``.reclaiming`` → 复查 ``.writing``（有则撤销认领）。

    两段的"查 + 建"都在同一临界区内，因此不可能双方都判断对方不在场。
    锁是 ``flock``/``LockFileEx`` 语义，进程退出自动释放，不需要失主接管。

    锁文件会被 ``release_resource_lock_file`` 在资源删除后清掉，这带来经典
    的"锁文件被 unlink"竞态：A 已在旧 inode 上持锁，unlink 之后 B 新建同名
    文件拿到**新 inode**，两个进程同时进入临界区。因此拿到锁之后必须复核
    "路径上的 inode 是否仍是我锁住的那个"，不一致就重开重取（最多
    ``_RESOURCE_LOCK_ATTEMPTS`` 次，仍不一致按拿不到锁处理）。

    Args:
        directory: 资源目录。
        create: 为 True 时先创建目录（缺省行为）；为 False 时**不创建**
            目录，也不创建 scope 父级之外的任何东西，并在锁内复核目录
            是否存在——``require_existing`` 的写入方（如 move 的源侧）必须
            用它，否则"检查到入锁之间被 GC 删掉"的目录会被重新 mkdir 出来，
            随后拿空源去覆盖目标（Codex 第 36 轮 BLOCKING-2）。

    Yields:
        bool: 目录是否存在（``create=False`` 时可能是 False；此时设 ````create`
            的调用方必须自行拒绝）。``create=True`` 时恒为 True。
    """
    if create:
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError:
            # 拿不到锁文件（只读盘、权限）时**不给临界区**：调用方按"无法
            # 安全操作"处理，不能在没有互斥的情况下继续。
            raise
    # 锁文件放在**资源目录的父级**（scope 目录）下，按资源名散列：
    # 放进资源目录本身有个致命缺陷——GC 的 rmtree 会把锁一起删掉，之后
    # 两个进程会各建一个新 inode 的锁，互斥彻底失效（实测：删目录后 A/B
    # 各持 inode 151616848 / 151616850 "同时"进入临界区）。父级目录在资源
    # 生命周期内稳定存在，删除资源不会动它。
    lock_path = resource_lock_path(directory)
    for _attempt in range(_RESOURCE_LOCK_ATTEMPTS):
        try:
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            descriptor = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        except OSError:
            raise
        locked = False
        try:
            if fcntl is not None:
                fcntl.flock(descriptor, fcntl.LOCK_EX)
            else:  # pragma: no cover - 仅 Windows
                from .gate import WINDOWS_LOCK_VIOLATION_ERRNO, _win32_lock

                # LockFileEx 带 FAIL_IMMEDIATELY，与 flock(LOCK_EX) 的阻塞语义
                # 不同；这里轮询重试直到拿到锁，避免并发写入方直接抛 OSError。
                while True:
                    try:
                        _win32_lock(descriptor, exclusive=True)
                        break
                    except OSError as exc:
                        if exc.errno != WINDOWS_LOCK_VIOLATION_ERRNO:
                            raise
                        time.sleep(0.01)
            locked = True
            # 复核路径指向的仍是自己锁住的 inode：期间被 unlink 过就重来，
            # 否则我们可能和另一个进程同时处于"临界区"。
            if _same_file_as_path(descriptor, lock_path):
                # ``create=False`` 时在锁内复核目录是否还在：锁外到锁内
                # 之间 GC 可能已经删掉它，调用方必须据此拒绝（不能凭锁外的
                # 旧判断继续，更不能 mkdir 造出来）。
                yield directory.is_dir() if not create else True
                return
        finally:
            if locked:
                try:
                    if fcntl is not None:
                        fcntl.flock(descriptor, fcntl.LOCK_UN)
                    else:  # pragma: no cover - 仅 Windows
                        from .gate import _win32_unlock

                        _win32_unlock(descriptor)
                except OSError as exc:
                    _LOGGER.error("释放资源互斥锁失败: %s", exc)
            try:
                os.close(descriptor)
            except OSError:
                pass
    raise OSError(errno.EAGAIN, f"资源锁在重试后仍被替换: {lock_path}")


def _same_file_as_path(descriptor: int, path: Path) -> bool:
    """判断 fd 与路径当前指向的是否同一个文件（inode + dev）。

    Args:
        descriptor: 已打开的锁文件描述符。
        path: 锁文件路径。

    Returns:
        bool: True 表示路径未被替换。
    """
    try:
        opened = os.fstat(descriptor)
        current = path.stat()
    except OSError:
        return False
    return (opened.st_dev, opened.st_ino) == (current.st_dev, current.st_ino)


try:  # Windows 没有 fcntl，用 msvcrt 做同样的排他锁。
    import fcntl
except ImportError:  # pragma: no cover - 仅 Windows
    fcntl = None  # type: ignore[assignment]


def resource_lock_path(directory: Path) -> Path:
    """返回某个资源目录对应的锁文件路径（在父级 scope 目录下）。

    Args:
        directory: 资源目录。

    Returns:
        Path: ``<scope 目录>/.mutex-<资源名>``。
    """
    return directory.parent / f"{RESOURCE_LOCK_NAME}-{directory.name}"


def release_resource_lock_file(directory: Path) -> None:
    """删除某资源目录的锁文件；资源不存在了，锁也没有存在意义。

    **不能直接 unlink**：删掉路径之后，新来者会用 ``O_CREAT`` 建出一个新
    inode 的锁文件并在新 inode 上取锁——与仍持有旧 inode 的进程"同时"进入
    临界区，互斥彻底失效。因此这里要求：

    1. 先**非阻塞**取到排他锁（拿不到说明有进程正在临界区内，本次放弃；
       孤儿锁由 GC 的 ``_sweep_orphan_lock_files`` 在后续扫描里清）；
    2. 复核路径仍指向自己锁住的 inode（期间被替换就放弃）；
    3. 然后 unlink，再释放并关闭。

    此时还在等的进程拿到的是旧 inode 的锁，它会在 ``resource_lock`` 的
    inode 复核处发现路径已变并重取，不会与后来者重叠。

    Args:
        directory: 资源目录（已删除或即将删除）。

    Returns:
        bool: True 表示锁文件已删除（或本来就不存在）；False 表示本次拿不到
        锁而放弃，留给 GC 重扫。
    """
    lock_path = resource_lock_path(directory)
    try:
        descriptor = os.open(str(lock_path), os.O_RDWR, 0o600)
    except FileNotFoundError:
        # 没有锁文件（从未加锁或已被清）——没有可清的东西。
        return True
    except OSError:
        return False
    # **Windows 必须先关 fd 再 unlink**：CPython 的 os.open 打开的句柄没有
    # FILE_SHARE_DELETE 共享标志，持 fd 期间 unlink 恒失败（PermissionError）
    # ——锁文件永远删不掉（Codex 第 37 轮 MAJOR-4）。先解锁、关闭，再删路径；
    # 此时其他进程仍在旧 inode 上等锁，resource_lock 的 inode 复核会让它们
    # 重取新 inode，与 POSIX 路径的正确性一致。顺序差异不构成新的 unlink
    # 竞态：fd 已关闭，"unlink 后新进程 O_CREAT 建新 inode"时旧 inode 不再
    # 有任何持锁者。
    if fcntl is None:  # pragma: no cover - 仅 Windows
        try:
            _unlock_descriptor(descriptor)
        except OSError:
            pass
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            lock_path.unlink()
            return True
        except FileNotFoundError:
            return True
        except OSError:
            return False
    try:
        if not _try_lock_exclusive(descriptor):
            # 有进程正在临界区内：不能删，交给 GC 下轮重扫。
            return False
        try:
            if _same_file_as_path(descriptor, lock_path):
                try:
                    lock_path.unlink()
                    return True
                except FileNotFoundError:
                    return True
                except OSError:
                    return False
            return False
        finally:
            _unlock_descriptor(descriptor)
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass


def _sweep_orphan_lock_files(scope_dir: Path) -> int:
    """清理 scope 目录里已无对应资源目录的 ``.mutex-*`` 锁文件。

    ``release_resource_lock_file`` 的 try-lock 拿不到时会放弃，若该资源此后
    再没人删除就会永久留下孤儿锁文件（Codex 第 36 轮 MAJOR-4）。GC 每轮扫描
    都会经过每个 scope 目录，顺手把"资源已不存在"的锁文件清掉——这是唯一
    能保证收敛的路径。

    **不创建任何目录**：scope 目录不存在就说明连资源都没有，直接返回。

    Args:
        scope_dir: 某个 owner 下的 scope 目录。

    Returns:
        int: 本次清理掉的锁文件数。
    """
    if not scope_dir.is_dir():
        return 0
    removed = 0
    try:
        entries = list(scope_dir.iterdir())
    except OSError:
        return 0
    for entry in entries:
        name = entry.name
        if not name.startswith(f"{RESOURCE_LOCK_NAME}-"):
            continue
        resource_name = name[len(f"{RESOURCE_LOCK_NAME}-"):]
        if not resource_name:
            continue
        # 资源目录还在 → 锁文件仍有用，绝不能动。
        if (scope_dir / resource_name).exists():
            continue
        # 资源没了：按"资源已删除"清理（内部会复核 inode，抢不到就下轮再见）。
        if release_resource_lock_file(scope_dir / resource_name):
            removed += 1
    return removed


def _try_lock_exclusive(descriptor: int) -> bool:
    """非阻塞地尝试取排他锁；已被别人持有时返回 False。

    Args:
        descriptor: 锁文件描述符。

    Returns:
        bool: True 表示本次成功取到锁。
    """
    try:
        if fcntl is not None:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        from .gate import _win32_lock  # pragma: no cover - 仅 Windows

        # ``_win32_lock`` 用 ``LOCKFILE_FAIL_IMMEDIATELY``，本身即非阻塞。
        _win32_lock(descriptor, exclusive=True)
        return True
    except OSError:
        return False


def _unlock_descriptor(descriptor: int) -> None:
    """释放 ``_try_lock_exclusive`` / ``resource_lock`` 取得的锁。

    Args:
        descriptor: 锁文件描述符。
    """
    try:
        if fcntl is not None:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        else:  # pragma: no cover - 仅 Windows
            from .gate import _win32_unlock

            _win32_unlock(descriptor)
    except OSError as exc:
        _LOGGER.error("释放资源互斥锁失败: %s", exc)


def _resource_mtime(directory: Path) -> float:
    """资源目录的年龄基准，**排除协作标记的影响**。

    默认就是目录自身 mtime（外部也用它表达"最后活跃"，语义不能改）。但
    协作标记会污染它：创建/删除 ``.reclaiming`` / ``.lease`` 都会刷新目录
    mtime，让崩溃残留的标记把目录永久"续命"，TTL 永不超期（实测失主标记
    使目录永久跳过）。任何写标记的外部方（含重复崩溃的回收方）都会触发。

    因此：目录里**存在标记**时不采信目录自身 mtime，改用非标记内容的
    最新 mtime；标记本身的时间不算活跃证据。没有标记时行为完全不变。

    Args:
        directory: 资源目录。

    Returns:
        用于计算年龄的 epoch 秒。
    """
    own_mtime = directory.stat().st_mtime
    markers = {
        LEASE_MARKER_NAME, RECLAIM_MARKER_NAME, WRITING_MARKER_NAME, RESOURCE_LOCK_NAME,
    }
    try:
        children = list(directory.iterdir())
    except OSError:
        return own_mtime
    if not any(child.name in markers for child in children):
        return own_mtime
    candidates: list[float] = []
    for child in children:
        if child.name in markers:
            continue
        try:
            candidates.append(child.stat().st_mtime)
            if child.is_dir() and not child.is_symlink():
                for grandchild in child.iterdir():
                    try:
                        candidates.append(grandchild.stat().st_mtime)
                    except OSError:
                        continue
        except OSError:
            continue
    # 只剩标记（目录里没有任何真实内容）：用标记自身时间判超期，
    # 这样"崩溃很久以前留下的标记"仍能被识别为可回收。
    if not candidates:
        marker_times = []
        for child in children:
            try:
                marker_times.append(child.stat().st_mtime)
            except OSError:
                continue
        return max(marker_times) if marker_times else own_mtime
    return max(candidates)


@contextlib.contextmanager
def _preserve_dir_mtime(directory: Path) -> Iterator[None]:
    """在块内创建/删除协作标记，块结束后把目录 mtime 恢复原值。

    标记不是内容，不该让目录显得"刚刚活跃"。不恢复的话 TTL 判定会被
    标记的创建永久推迟，崩溃残留的标记会让目录再也回收不了。

    Args:
        directory: 标记所在目录。
    """
    try:
        original = directory.stat()
    except OSError:
        yield
        return
    try:
        yield
    finally:
        try:
            os.utime(directory, (original.st_atime, original.st_mtime))
        except OSError:
            pass


def _claim_for_reclaim(directory: Path) -> Path | None:
    """在待删目录内抢占回收权；拿不到或发现租约返回 ``None``。

    与租约方构成互斥协议：

    * 回收方：``O_EXCL`` 创建 ``.reclaiming`` → **再看一次** ``.lease``
      → 都没有才允许 ``rmtree``；
    * 租约方：先看 ``.reclaiming`` 是否存在，再写 ``.lease``。

    两边都以"自己创建成功后立即复核对方标记"收尾，因此不存在两边都认为
    自己赢了的交错。``.reclaiming`` 只活到删除完成，删除会把它一起带走。

    Args:
        directory: 待回收的资源目录。

    Returns:
        抢占成功时返回标记路径（供失败回滚时删除）；否则 ``None``。
    """
    claim = directory / RECLAIM_MARKER_NAME
    # **整段抢占（建 .reclaiming + 复查 .writing/.lease）必须在资源锁内**：
    # 否则会出现"双方各查一次对方都不在场、却都通过"的 TOCTOU——写入方
    # 检查后暂停、GC 认领并复查（不在）、写入方创建标记并落盘、GC 删除目录
    # （Codex 第 35 轮 35-01 的可控复现）。
    try:
        with resource_lock(directory):
            return _claim_for_reclaim_locked(directory, claim)
    except OSError as exc:
        _LOGGER.warning("资源锁不可用，放弃本次回收认领: %s (%s)", directory, exc)
        return None


def _claim_for_reclaim_locked(directory: Path, claim: Path) -> Path | None:
    """在资源锁内完成认领（调用方须已持有 ``resource_lock``）。"""
    # 整个抢占过程都不许改变目录 mtime：标记不是内容，一旦刷新 mtime，
    # TTL 判定就被推迟，目录会因"看起来刚刚活跃"而永远回收不掉。
    with _preserve_dir_mtime(directory):
        try:
            descriptor = os.open(str(claim), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            # 标记已存在：正常情况是另一个回收方正在处理；但持有进程可能
            # 已经崩溃退出，此时标记会永久挡住这个目录（每次都
            # skipped_lease，目录再也回收不了）。判定失主后接管。
            if not _reclaim_claim_is_stale(claim):
                return None
            try:
                claim.unlink()
            except OSError:
                return None
            try:
                descriptor = os.open(str(claim), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except OSError:
                return None
        except OSError:
            return None
        write_failed = False
        try:
            os.write(descriptor, f"pid={os.getpid()}\n".encode())
        except OSError as exc:
            # 写不进 pid 时标记内容是空的：别人判活会读不到 pid 并**按失主
            # 接管**，把还活着的回收方的目录抢走。宁可撤销本次抢占。
            _LOGGER.error("回收标记写入 pid 失败，撤销本次抢占: %s (%s)", claim, exc)
            write_failed = True
        finally:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if write_failed:
            _release_reclaim_claim(claim, directory)
            return None
    # 抢占后的**最后**一次复核：此刻若有 ``.lease``，说明租约方已经赢了
    # （它在我们创建 ``.reclaiming`` 之前就写好了），必须让出。
    if (directory / LEASE_MARKER_NAME).exists():
        _release_reclaim_claim(claim, directory)
        return None
    writing = directory / WRITING_MARKER_NAME
    if writing.exists():
        # 写入方正在落盘 → 让出。但持有者可能已被 kill -9，此时标记会永久
        # 挡住回收（与 .reclaiming 的失主问题相同）。这里必须**判活**：
        # 失主则清掉标记并继续认领，否则删除阶段那段失主清理永远不可达
        # （子代理第 4 轮实测：认领阶段无条件返回 None，后续块是死代码）。
        if _marker_owner_alive(writing):
            _release_reclaim_claim(claim, directory)
            return None
        _LOGGER.warning("清理失主的在写标记（认领阶段）: %s", writing)
        try:
            writing.unlink()
        except OSError:
            _release_reclaim_claim(claim, directory)
            return None
        # 清除后重新走一次租约复核：删标记期间可能有租约方入场。
        if (directory / LEASE_MARKER_NAME).exists():
            _release_reclaim_claim(claim, directory)
            return None
    return claim


def _marker_owner_alive(marker: Path) -> bool:
    """协作标记的持有进程是否仍存活（读不到内容按失主处理）。

    Args:
        marker: 标记文件路径。

    Returns:
        bool: True 表示持有者仍在运行，必须尊重它。
    """
    try:
        raw = marker.read_text(encoding="utf-8")
    except FileNotFoundError:
        return False
    except UnicodeDecodeError:
        # 内容损坏按失主处理：坏标记同样会永久卡住资源；接管有 O_EXCL 兜底。
        return False
    except OSError:
        # 读不到内容无法判活：按存活处理，宁可不回收也不误删。
        return True
    pid_text = ""
    for line in raw.splitlines():
        key, _, value = line.partition("=")
        if key.strip() == "pid":
            pid_text = value.strip()
    return not claim_owner_is_dead(pid_text)


def claim_owner_is_dead(pid_text: str) -> bool:
    """标记里的持有者是否已消失（供各类协作标记共用）。

    读不到 pid 或内容损坏时**按失主处理**：残留的坏标记同样会永久卡住
    资源（目录写不进、也回收不掉）；调用方的接管动作都有 O_EXCL 或
    "删除前二次复核"兜底，误接管不会破坏在用数据。

    **范围校验放在 isdigit 之后**：``isdigit`` 对全角数字（``１２３``）也
    返回 True，而 ``os.kill`` 只接受 0 到系统 PID 上限的 ASCII 数值——
    超长数字直接 ``OverflowError`` 炸掉整次扫描（Codex 第 36 轮 MAJOR-5
    实证）。超界一律按失主处理（接管有兜底），不外抛。

    Args:
        pid_text: 标记文件里 ``pid=`` 后面的内容。

    Returns:
        bool: True 表示可以接管。
    """
    text = str(pid_text or "").strip()
    if not text.isascii() or not text.isdigit():
        # 全角数字/非数字/空串：内容损坏语义，按失主处理。
        return True
    if len(text) > len(str(_PID_MAX)):
        # **长度前置截断**：Python 3.11+ 的 int() 对超长数字串（默认 4300
        # 位）直接抛 ValueError，到不了下面的范围比较（Codex 第 37 轮
        # MAJOR-5 实测 5000 位 ASCII 数字 ValueError）。位数已超上限的
        # 数值必然 > _PID_MAX，按失主处理即可。
        return True
    pid = int(text)
    if pid <= 0 or pid > _PID_MAX:
        # 超出任何平台的 PID 取值范围：不可能有活进程。
        return True
    return not _pid_alive(pid)


#: 保守的 PID 上限（Linux pid_max 最大档 2^22，Windows 是 DWORD，取并集）。
#: 超过它的一定是坏标记；低于它由各平台自己的 kill 判定。
_PID_MAX = 4_194_304


def _pid_alive(pid: int) -> bool:
    """判断进程是否存活；无法判定时按存活处理。

    与 ``gate._pid_alive`` 同一语义：查不出结果不能推断"已死"，否则会在
    真持有者还活着时抢走资源。

    **必须按平台选路而不是按 ``hasattr(os, "kill")``**：CPython 在
    Windows 上一直有 ``os.kill``，但它的 0 信号不是无害探测——pid 参数被
    忽略、实际向同控制台进程组广播 CTRL 事件且不抛异常，任何 pid 都会被
    判活，失主标记在 Windows 永远无法接管，还会给控制台进程组发干扰信号
    （子代理第 10 轮 MAJOR）。Windows 一律走 ``_win32_pid_alive`` 的
    ``OpenProcess`` 纯查询。

    **PID 复用**是这套判活协议的已知局限（跨主机/容器 PID 不同步）：标记
    里只存 PID，进程死后 PID 被新进程复用时会被误判为活。缓解手段是
    ``_marker_owner_alive`` 在判"活"之外叠加启动时间比对；这里只负责最
    朴素的存活探测。
    """
    try:
        if os.name == "nt":  # pragma: no cover - Windows 专用分支
            return _win32_pid_alive(pid)
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except (OSError, OverflowError, ValueError):
        # 无法判定：按存活处理，宁可多等一轮 GC，也不要抢走还活着的持有者。
        return True


def _win32_pid_alive(pid: int) -> bool:
    """Windows 上的进程存活探测（``os.name == "nt"`` 时**无条件**走这里）。

    ``os.kill(pid, 0)`` 在 Windows 上**不是**无害探测：它会向控制台进程
    发送 CTRL_C_EVENT/CTRL_BREAK 语义或直接抛错，绝不能当存活判断用
    （Codex 第 36 轮 MAJOR-5）。这里用 ``ctypes`` 打开进程句柄再关闭，
    纯查询、无副作用。

    Args:
        pid: 进程 ID。

    Returns:
        bool: True 表示进程仍存在。
    """
    if os.name != "nt":  # pragma: no cover - POSIX 不走这条
        return True
    import ctypes

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        # ERROR_INVALID_PARAMETER(87) 表示进程不存在；其余按存活。
        return ctypes.get_last_error() != 87
    try:
        exit_code = ctypes.c_ulong()
        if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
            return exit_code.value == STILL_ACTIVE
        return True
    finally:
        kernel32.CloseHandle(handle)


def _reclaim_claim_is_stale(claim: Path) -> bool:
    """``.reclaiming`` 标记的持有进程是否已消失。

    坏 UTF-8 必须按失主处理而不是外溢：``UnicodeDecodeError`` 是
    ``ValueError`` 子类，不被 ``except OSError`` 覆盖，会直接炸掉整次回收
    扫描（子代理第 5 轮实测：同批其它目录该轮都不再处理）。坏标记本身也会
    让目录永久卡死，接管有"删除前二次复核"兜底。
    """
    try:
        raw = claim.read_text(encoding="utf-8")
    except FileNotFoundError:
        return True
    except UnicodeDecodeError:
        return True
    except OSError:
        return False
    pid_text = ""
    for line in raw.splitlines():
        key, _, value = line.partition("=")
        if key.strip() == "pid":
            pid_text = value.strip()
    return claim_owner_is_dead(pid_text)


def _release_reclaim_claim(claim: Path, directory: Path | None = None) -> None:
    """撤销回收权抢占（删除失败时调用）。

    Args:
        claim: 标记路径。
        directory: 标记所在目录；传入时保护其 mtime 不被删除动作刷新。
    """
    if directory is None:
        try:
            claim.unlink()
        except OSError:
            pass
        return
    with _preserve_dir_mtime(directory):
        try:
            claim.unlink()
        except OSError:
            pass


def _migration_journal_path(target: Path) -> Path:
    """迁移日志路径：放在**目标同级**，不随目标内容一起被搬运。"""
    return target.with_name(f".{target.name}.migration.json")


def _write_migration_journal(
    target: Path, *, previous_root: str, backup: Path | None,
    created: bool, copied_bytes: int, stage: str = "copied",
) -> None:
    """原子写入迁移日志（临时文件 + ``os.replace``）。

    Args:
        target: 迁移目标目录。
        previous_root: 迁移前的数据根。
        backup: 目标既有条目的同级备份（无既有条目时为 ``None``）。
        created: 目标目录是否由本次创建。
        copied_bytes: 已复制的字节数（诊断用）。
        stage: 迁移阶段——``copying``（复制进行中，目标可能只有半成品）、
            ``copied``（复制完成、尚未提交）、``prepared``（仅做了备份与
            空目录准备）。恢复逻辑对三者都按"未完成迁移"处理，分开只为
            诊断与未来扩展。
    """
    payload = {
        "target": str(target),
        "previous_root": previous_root,
        "backup": str(backup) if backup else "",
        "created": bool(created),
        "copied_bytes": int(copied_bytes),
        "stage": str(stage),
        "recorded_at": int(time.time()),
    }
    path = _migration_journal_path(target)
    temporary = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except OSError as exc:
        try:
            temporary.unlink()
        except OSError:
            pass
        # 日志在"第一次改动目标之前"写：写不下去时必须**停止迁移**，
        # 否则一旦在复制途中崩溃，会留下"目标有半成品、既有条目在脱离的
        # 备份里、却没有任何日志"的不可恢复状态（31-07 的根因）。
        raise DataRootError(
            "journal_unwritable",
            "无法写入迁移日志，已放弃本次迁移以避免目标处于不可恢复状态",
            raw_summary=str(exc),
        ) from exc


def mark_migration_applied(target: Path) -> None:
    """把迁移日志标记为"配置已生效"，此后不再复原数据。

    提交序列是：复制 → 写配置 → 切运行时 → ``commit()``（清日志）。进程
    可能停在"配置已写、日志未清"之间，此时**目标就是正在使用的新根**，
    下一次切根若按日志把它当未完成迁移复原，就会把已经写入的新数据整目录
    删掉（或换成旧备份）。因此配置一写成功就立刻改写日志为 ``applied``，
    ``recover_pending_migration`` 见到它只清日志、不动数据。

    **失败必须抛出而不是吞掉**（Codex 第 37 轮前子代理实测）：吞掉后
    actions 层的 ``except (StorageError, OSError)`` 回滚处理器不可达——
    配置继续指向新根、日志却没有 applied 标记，下次恢复对 created=True
    的目录会直接 ``rmtree`` 正在使用的新根。抛出让调用方走统一回滚路径。

    Args:
        target: 迁移目标目录。

    Raises:
        OSError: 日志读不到或写不进去（调用方必须视为切根失败）。
    """
    path = _migration_journal_path(target)
    try:
        raw = path.read_text(encoding="utf-8")
        payload = json.loads(raw)
    except FileNotFoundError:
        # **没有日志是合法的**：``migrate_existing=False`` 的纯切换不产生
        # 迁移日志，此时没有"未完成迁移"需要标记，直接返回。
        return
    except UnicodeDecodeError as exc:
        # UnicodeDecodeError 是 ValueError 子类，不是 OSError——不单独接
        # 住就会绕过下面的处理器直接炸到 actions 层之外（Codex 第 37 轮
        # 附加项实测语义）。日志内容损坏与 JSON 损坏同级：不能继续。
        raise OSError(
            "迁移日志编码损坏，无法标记已生效（继续切根会让恢复逻辑误删新根）",
        ) from exc
    except OSError as exc:
        raise OSError(
            f"读取迁移日志失败，无法标记已生效（继续切根会让恢复逻辑误删新根）: {exc}",
        ) from exc
    except json.JSONDecodeError:
        # 日志损坏：不能继续。此时若切根继续，恢复逻辑会按"未完成迁移"
        # 处理一个正在使用的目录。
        raise OSError(
            "迁移日志内容损坏，无法标记已生效（继续切根会让恢复逻辑误删新根）",
        )
    if not isinstance(payload, dict):
        raise OSError("迁移日志结构异常（非对象），无法标记已生效")
    payload["applied"] = True
    temporary = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    try:
        temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except OSError as exc:
        raise OSError(
            f"标记迁移日志为已生效失败（继续切根会让恢复逻辑误删新根）: {exc}",
        ) from exc


def unmark_migration_applied(target: Path) -> None:
    """撤销"已生效"标记：配置回滚后目标不再是当前根，日志要按未生效处理。

    Args:
        target: 迁移目标目录。
    """
    path = _migration_journal_path(target)
    try:
        raw = path.read_text(encoding="utf-8")
        payload = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(payload, dict) or not payload.get("applied"):
        return
    payload["applied"] = False
    temporary = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    try:
        temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except OSError as exc:
        _LOGGER.error("撤销迁移日志已生效标记失败: %s (%s)", path, exc)


def _clear_migration_journal(target: Path) -> None:
    """删除迁移日志（提交或回滚完成后调用）。

    删除失败必须留痕：日志残留会让下一次切根把已生效的目标当成未完成迁移
    处理（32-01 的同类风险），静默吞掉会让运维完全无从发现。
    """
    try:
        _migration_journal_path(target).unlink()
    except FileNotFoundError:
        return
    except OSError as exc:
        _LOGGER.error(
            "删除迁移日志失败，下次切根可能误判: %s (%s)",
            _migration_journal_path(target), exc,
        )


def recover_pending_migration(target: Path) -> bool:
    """按迁移日志复原一次被**中断且未生效**的迁移；返回是否做过复原。

    进程在"复制完成、尚未提交"之间退出时，目标里留着一份不完整或未确认的
    内容，同级还有本次的备份目录。不做复原的话，下一次迁移会因
    ``target_not_empty`` 永久失败，而备份里的用户文件也无人认领。

    复原语义：目标恢复成迁移前的样子（``created`` 时整目录删除，否则用备份
    换回），旧根保持不变——因为这次迁移从未提交。

    **已生效的迁移绝不能复原**：日志带 ``applied`` 表示配置已经指向这个
    目标、运行时也已切过去，目标里的数据是**当前生效的数据**。此时复原
    等于删掉正在使用的根。只清日志。

    Args:
        target: 迁移目标目录。

    Returns:
        bool: True 表示发现并处理了一次未完成的迁移。
    """
    path = _migration_journal_path(target)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return False
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        _LOGGER.error("迁移日志损坏，无法自动复原: %s", path)
        return False
    if not isinstance(payload, dict):
        return False
    if bool(payload.get("applied")):
        # 配置已生效：目标是当前数据根，只能清日志，绝不能动数据。
        _LOGGER.warning(
            "迁移日志标记为已生效，跳过复原（目标即当前数据根）: %s", target,
        )
        _clear_migration_journal(target)
        return True
    created = bool(payload.get("created"))
    backup_text = str(payload.get("backup") or "")
    backup = Path(backup_text) if backup_text else None
    try:
        if created:
            shutil.rmtree(target, ignore_errors=True)
        else:
            # 恢复路径一律 prefer_immutable：上次恢复可能已放回部分条目，
            # 与"本轮复制残留"无法区分，删任何一条都可能删用户文件。
            if not _restore_backup(target, backup, prefer_immutable=True):
                # **还原未完成就不能清日志**：备份路径是下次续做的唯一线索，
                # 清掉后用户文件永久失联（Codex 第 37 轮 BLOCKING-3）。
                _LOGGER.error(
                    "复原未完成的迁移只部分成功，保留日志与备份供下次续做: %s", target,
                )
                return False
    except OSError as exc:
        _LOGGER.error("复原未完成的迁移失败: %s (%s)", target, exc)
        return False
    _clear_migration_journal(target)
    _LOGGER.warning(
        "已复原未完成的迁移: target=%s previous_root=%s backup=%s",
        target, payload.get("previous_root"), backup_text or "-",
    )
    return True


def _tree_size(path: Path, *, exclude: frozenset[str] = frozenset()) -> int:
    """统计目录体积；读不到的子项跳过而不是整次失败。

    Args:
        path: 目标目录或文件。
        exclude: 要跳过的**文件名**集合。回收前抢下的 ``.reclaiming`` 标记
            由我们自己创建，不计入"回收释放的字节"，否则上报的 freed 会
            比真实释放量多出标记本身的大小。
    """
    if not path.exists():
        return 0
    if path.is_file():
        if path.name in exclude:
            return 0
        try:
            return path.stat().st_size
        except OSError:
            return 0
    total = 0
    for root, _dirs, files in os.walk(path, onerror=lambda _error: None):
        for name in files:
            if name in exclude:
                continue
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                continue
    return total


def _free_percent(path: Path) -> float:
    """计算路径所在分区的剩余空间百分比。"""
    try:
        usage = shutil.disk_usage(path)
    except OSError:
        return 100.0
    if usage.total <= 0:
        return 100.0
    return usage.free / usage.total * 100


def _is_writable(path: Path) -> bool:
    """检查目录可写。"""
    return os.access(path, os.W_OK | os.X_OK)


def _relative_to(path: Path, base: Path) -> str | None:
    """安全计算相对路径；不在 base 下返回 None。"""
    try:
        return str(path.relative_to(base))
    except ValueError:
        return None
