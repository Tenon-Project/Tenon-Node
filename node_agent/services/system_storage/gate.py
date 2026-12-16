"""节点级数据目录写入门禁、共享租约与切换回执。

切换 ``plugin_runtime.data_root`` 时必须保证四件事：

1. **不再有新准入**：切根开始后不能有新的工作负载目录被创建；
2. **在途写入排空**：已准入的写入要继续完成，超时则整次切换放弃；
3. **可恢复**：若切换失败或进程中途退出，闸门不会永久卡住写入；
4. **可对账**：切根结果按 request_id 持久化，断线或面板重启后能收敛。

锁与回执都放在**权威 config.toml 所在安装目录**的 ``data/`` 下，不跟随
数据根——否则切根本身会把锁搬走，跨进程可见性就断了。
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from enum import Enum
from pathlib import Path

try:  # Windows 没有 fcntl，用 msvcrt 做同样的共享/排他锁。
    import fcntl
except ImportError:  # pragma: no cover - 仅 Windows
    fcntl = None  # type: ignore[assignment]
    import msvcrt


_LOGGER = logging.getLogger(__name__)

#: Win32 ``ERROR_LOCK_VIOLATION``：``LockFileEx`` 目标区间已被他人占用。
WINDOWS_LOCK_VIOLATION_ERRNO = 33


#: 固定锁文件名。放在安装目录的 ``data/`` 下，与数据根解耦。
_SWITCH_LOCK_FILENAME = ".storage_switch.lock"
#: 回执文件名。按 request_id 持久化，供断线/重启后对账。
_RECEIPT_FILENAME = "storage_switch_receipts"
#: 回执保留条数上限（旧的先丢）。
_RECEIPT_LIMIT = 16
#: 排空默认时长（秒）；可由节点配置覆盖。
DEFAULT_DRAIN_TIMEOUT_SECONDS = 30
#: 排空轮询间隔（秒）。休眠不得超过剩余预算，否则短预算会被这个间隔拖长。
DRAIN_POLL_INTERVAL_SECONDS = 2.0

#: 标记存活多久后才允许判定为崩溃残留（秒）。覆盖"写完标记正要抢锁"的窗口。
_MARKER_GRACE_SECONDS = 5.0
#: 接管残留令牌时等串行锁的默认上限（秒）。只在调用方没给截止时刻时生效。
_TAKEOVER_MUTEX_WAIT_SECONDS = 1.0
#: ``tasklist`` 查活单次超时（秒）。调用方有截止时刻时取更小者。
_TIMEOUT_TASKLIST_SECONDS = 10.0
#: 本进程当前持有的排他租约 request_id（flock 是进程级语义，需要进程内记账
#: 才能在"同进程再次切根"时立即拒绝而不是自锁）。
_EXCLUSIVE_HOLDER: str | None = None
#: 本进程当前持有的共享租约数量。
_SHARED_COUNT = 0


class StorageSwitchBusy(RuntimeError):
    """已有数据目录切换在进行中，或仍有在途写入。"""


class ReclaimOutcome(str, Enum):
    """残留标记清理的结果。

    四种结果必须分开：只返回布尔值时"标记已换人（不该删）"、"删除失败（没删
    掉）"、"令牌被占（轮不到我）"与"清理成功（可以放行）"会被压成同一个值，
    调用方无法判断下一步，只能二选一——两种错法都出现过：拿失败当成功放行
    写入，或拿换人当成功继续后续步骤。
    """

    #: 确实删除了观察到的那个残留标记，写入可以放行。
    RECLAIMED = "reclaimed"
    #: 标记已被别的切根换掉、或持有者其实还活着：不动它，按"正在切换"拒绝。
    STILL_HELD = "still_held"
    #: 拿到了协调权但删除动作失败（权限/只读/IO 故障）：标记仍在，拒绝写入。
    DELETE_FAILED = "delete_failed"
    #: 拿不到协调锁（有别的切根正在发布/接管/删除）：拒绝写入。
    BUSY = "busy"


def _install_dir() -> Path:
    """权威 config.toml 所在目录（节点安装根）。

    优先环境变量 ``TENON_NODE_ROOT``（测试与容器可显式指定），
    否则取当前工作目录——节点进程以安装目录为 cwd 启动。
    """
    configured = os.environ.get("TENON_NODE_ROOT", "").strip()
    if configured:
        return Path(configured)
    return Path.cwd()


def lock_path() -> Path:
    """固定切换锁路径（与数据根无关）。"""
    return _install_dir() / "data" / _SWITCH_LOCK_FILENAME


def receipt_path() -> Path:
    """旧接口：返回回执**目录**（逐 ID 独立文件）。

    保留函数名以兼容既有调用点；新代码应使用 ``read_receipt`` /
    ``list_receipts``。
    """
    return _install_dir() / "data" / _RECEIPT_FILENAME


def _lock_descriptor(
    mode: str, *, timeout_seconds: float = 5.0, deadline: float | None = None,
    immediate: bool = False,
) -> int:
    """打开锁文件并按模式加锁，返回描述符。

    ``mode`` 是 ``exclusive``（切换）或 ``shared``（写入）。

    ``deadline`` 是 ``time.monotonic()`` 口径的**绝对截止时刻**。传入它时
    优先于 ``timeout_seconds``：切根要把"抢排他锁"和"排空活动负载"算进
    同一份预算，否则两段各自计满一次超时，实际等待翻倍。

    ``immediate=True`` 表示**只尝试一次**，拿不到就立刻抛 ``StorageSwitchBusy``
    （用于清理崩溃残留标记这类"拿不到就换别的路径"的场景）。

    常规调用**至少尝试一次**：``timeout_seconds=0`` 的语义是"不等，但允许
    一次非阻塞尝试"，而不是"连试都不试"。这两者必须区分——把零预算当成
    立即放弃会让所有默认调用（``wait_seconds=0``）在锁空闲时也失败。

    用**非阻塞尝试 + 短睡眠重试**而不是阻塞式 ``flock``：阻塞调用在测试或
    状态异常时会永久挂住线程，而这里需要能在有限时间内回报"拿不到锁"。
    """
    path = lock_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
    # ``zero_budget`` 表示调用方**没有**给等待预算（``timeout_seconds<=0``
    # 且未传 deadline）：语义是"试一次，不成就放弃"。有预算时截止时刻对
    # 首轮也生效——否则过期请求仍能拿到锁并写入标记，deadline 形同虚设。
    zero_budget = deadline is None and timeout_seconds <= 0
    if deadline is None:
        deadline = time.monotonic() + max(0.0, timeout_seconds)
    exclusive = mode == "exclusive"
    attempt = 0
    while True:
        if attempt > 0 or not zero_budget:
            if immediate or time.monotonic() > deadline:
                os.close(descriptor)
                raise StorageSwitchBusy("无法获取存储切换锁（超时）")
        attempt += 1
        try:
            if fcntl is not None:
                operation = (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB
                fcntl.flock(descriptor, operation)
            else:  # pragma: no cover - 仅 Windows
                _win32_lock(descriptor, exclusive=exclusive)
            return descriptor
        except OSError:
            if time.monotonic() >= deadline:
                os.close(descriptor)
                raise StorageSwitchBusy("无法获取存储切换锁（超时）")
            time.sleep(0.02)


def _win32_lock(descriptor: int, *, exclusive: bool) -> None:
    """Windows 上用 ``LockFileEx`` 实现真正的共享/排他锁。

    ``msvcrt.locking`` 只有排他锁，两种模式实际等价——"多个写入可并发"的
    语义会退化成串行。这里通过 ctypes 直接调 Win32 API：
    ``LOCKFILE_EXCLUSIVE_LOCK`` 置位为排他，清零为共享。

    不是 Windows 或调用失败时抛 ``OSError``，由调用方按"拿不到锁"处理。
    """
    if os.name != "nt":  # pragma: no cover - POSIX 走 flock
        raise OSError("LockFileEx 仅在 Windows 可用")
    import ctypes
    from ctypes import wintypes

    lockfile_exclusive_lock = 0x00000002
    lockfile_fail_immediately = 0x00000001

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = wintypes.HANDLE(msvcrt.get_osfhandle(descriptor))
    flags = lockfile_fail_immediately | (lockfile_exclusive_lock if exclusive else 0)
    overlapped = _win32_overlapped()
    # 锁整个文件（0 字节区间表示直到文件末尾）。
    if not kernel32.LockFileEx(handle, flags, 0, _WIN32_LOCK_BYTES, _WIN32_LOCK_BYTES, ctypes.byref(overlapped)):
        error = ctypes.get_last_error()
        if error == WINDOWS_LOCK_VIOLATION_ERRNO:
            raise OSError(error, "锁被占用")
        raise OSError(error, f"LockFileEx 失败（{error}）")


def _win32_unlock(descriptor: int) -> None:
    """解除 ``_win32_lock`` 加的锁。

    必须传**与加锁同一个区间**的 ``OVERLAPPED``：``UnlockFileEx`` 解锁的是
    ``(Offset, OffsetHigh, nNumberOfBytesToUnlockLow/High)`` 描述的那段字节，
    传空指针属于无效参数。返回值也必须检查——失败时锁仍被持有，静默吞掉
    会让这把锁随进程泄漏。
    """
    if os.name != "nt":  # pragma: no cover - POSIX 走 flock
        raise OSError("UnlockFileEx 仅在 Windows 可用")
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = wintypes.HANDLE(msvcrt.get_osfhandle(descriptor))
    overlapped = _win32_overlapped()
    if not kernel32.UnlockFileEx(
        handle, 0, _WIN32_LOCK_BYTES, _WIN32_LOCK_BYTES, ctypes.byref(overlapped),
    ):
        error = ctypes.get_last_error()
        raise OSError(error, f"UnlockFileEx 失败（{error}）")


#: 锁区间字节数。加锁与解锁**必须使用同一个值**，否则解锁的不是同一段。
_WIN32_LOCK_BYTES = 0xFFFFFFFF


def _win32_overlapped() -> object:
    """构造 ``OVERLAPPED`` 结构（仅 Windows 使用）。

    结构在调用时定义而不是模块级：POSIX 上不导入 ctypes，模块级定义会让
    没有 ctypes 的极简环境在 import 阶段失败。
    """
    import ctypes
    from ctypes import wintypes

    class _Overlapped(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    return _Overlapped()


def _unlock_descriptor(descriptor: int) -> None:
    """释放并关闭锁描述符。"""
    try:
        if fcntl is not None:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        else:  # pragma: no cover - 仅 Windows
            try:
                _win32_unlock(descriptor)
            except OSError as exc:
                # 解锁失败必须留痕：锁仍被持有，后续切根会一直拿不到。
                _LOGGER.error("释放存储切换锁失败: %s", exc)
    finally:
        os.close(descriptor)


def _switching_now() -> bool:
    """当前是否有切根在进行（本进程记账或标记文件）。"""
    if _EXCLUSIVE_HOLDER is not None:
        return True
    from .switch_marker import read_switch_marker

    return bool(read_switch_marker(_install_dir()))


def reclaim_stale_marker() -> ReclaimOutcome:
    """尝试清理崩溃残留的切换标记，返回四态结论。

    **不能用排空锁协调**：新切根的正常路径是"先写标记，再去抢排空锁"
    （见 :func:`acquire_switch` 的第 1/2 步）。因此回收方即使持有排空锁，
    也挡不住发布方在"最后一次身份读取 → ``unlink()``"之间用 ``os.replace``
    换掉标记——排空锁此刻正被回收方持有，发布方根本不需要它就能写标记。
    实测后果是新标记被删、``refuse_when_switching`` 随后放行写入，新切根
    的"先关新准入"被完全绕过。

    正确的协调物是**所有权令牌**（``_acquire_path_token``）：发布方与回收方
    都要先拿到它才能动标记，而它是 ``os.link`` 的原子"目标不存在才成功"。
    于是"发布 / 接管 / 删除"三者串行化在同一个令牌上，排空锁只负责排空语义。

    顺序：观察身份 → 抢令牌（原子、可识别崩溃残留）→ 锁内重读核对 →
    删除并用返回值判断真删掉了。

    Returns:
        ReclaimOutcome: 四态结论，调用方据此决定放行还是拒绝写入。
    """
    from .switch_marker import read_switch_marker

    observed = read_switch_marker(_install_dir())
    owner_pid = str(observed.get("owner_pid") or "")
    observed_id = str(observed.get("request_id") or "")
    if not owner_pid.isdigit() or _pid_alive(int(owner_pid)):
        return ReclaimOutcome.STILL_HELD
    if _marker_age_seconds() <= _MARKER_GRACE_SECONDS:
        # 持有者可能正在"写完标记正要抢锁"的窗口里，不能判死。
        return ReclaimOutcome.STILL_HELD
    # 与发布互斥：抢不到所有权令牌说明此刻正有别的切根在发布/接管/删除。
    # 回收路径本身没有切根预算，用固定的短期上限：回收是"拿不到就换别的
    # 路径"的场景，不该阻塞写入方过久。
    reclaim_deadline = time.monotonic() + _TAKEOVER_MUTEX_WAIT_SECONDS
    token = _acquire_owner_token(
        f"reclaim:{observed_id or 'unknown'}", deadline=reclaim_deadline,
    )
    if token is None:
        return ReclaimOutcome.BUSY
    try:
        # 令牌内重读：期间可能已有新切根写入自己的标记（它现在做不到——
        # 令牌在我们手上——但上一个观察与此刻仍可能不同，必须核对）。
        current = read_switch_marker(_install_dir())
        if str(current.get("request_id") or "") != observed_id:
            return ReclaimOutcome.STILL_HELD
        if str(current.get("owner_pid") or "") != owner_pid:
            return ReclaimOutcome.STILL_HELD
        from .switch_marker import clear_switch_marker

        if not clear_switch_marker(_install_dir(), request_id=observed_id or None):
            _LOGGER.error(
                "清理残留切换标记失败（标记仍在）: request_id=%s", observed_id,
            )
            return ReclaimOutcome.DELETE_FAILED
        return ReclaimOutcome.RECLAIMED
    finally:
        _release_owner_token(token)


class WriteLease:
    """一次写入的准入租约。

    语义：持有期间闸门**不会**开始切换（切换要拿排他锁）；切换进行中时
    获取租约立即失败。用法::

        with WriteLease():
            ...落盘...

    切换方用 :func:`acquire_switch` 拿排他锁；它必须等到所有共享租约释放
    ——这正是"先关新准入再有界排空"的实现方式。
    """

    def __init__(self, *, blocking: bool = False) -> None:
        self._descriptor: int | None = None
        self._blocking = blocking

    def __enter__(self) -> "WriteLease":
        self.acquire()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.release()

    def acquire(self) -> None:
        """获取共享租约；非阻塞模式下拿不到即抛 ``StorageSwitchBusy``。"""
        global _SHARED_COUNT
        if self._descriptor is not None:
            return
        # degraded 优先于切换标记：三方不一致时**所有**写入路径都必须停，
        # 包括插件子进程（它们走租约而不是 refuse_when_switching）。
        from .switch_marker import read_degraded_marker

        degraded = read_degraded_marker(_install_dir())
        if degraded:
            raise StorageSwitchBusy(
                f"节点存储处于降级状态（{degraded.get('reason', 'unknown')}），"
                "已暂停写入；请运维核对数据目录一致性后恢复"
            )
        if not self._blocking and _switching_now():
            # 只有**持有者已死**才清残留标记，且清理必须与标记发布互斥：
            # 走所有权令牌而不是排空锁（发布方写标记时并不持有排空锁）。
            # 只有 RECLAIMED 才放行；其余三态——换人、删除失败、令牌忙——
            # 一律按"正在切换"拒绝，绝不猜测。
            if reclaim_stale_marker() is not ReclaimOutcome.RECLAIMED:
                from .switch_marker import read_switch_marker

                marker = read_switch_marker(_install_dir())
                raise StorageSwitchBusy(
                    f"数据目录正在切换（request_id={marker.get('request_id', 'unknown')}），"
                    "暂时不能写入工作区"
                )
        self._descriptor = _lock_descriptor("shared")
        _SHARED_COUNT += 1

    def release(self) -> None:
        """释放租约；未持有时为空操作。"""
        global _SHARED_COUNT
        descriptor = self._descriptor
        self._descriptor = None
        if descriptor is not None:
            _unlock_descriptor(descriptor)
            _SHARED_COUNT = max(0, _SHARED_COUNT - 1)


class SwitchLease:
    """一次切根的排他租约。"""

    def __init__(self, *, request_id: str) -> None:
        self._descriptor: int | None = None
        #: 挂接的所有权令牌 fd（与排他锁同生命周期）。
        self._token: int | None = None
        self._request_id = request_id

    def __enter__(self) -> "SwitchLease":
        self.acquire()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.release()

    def acquire(
        self, *, timeout_seconds: float = 5.0, deadline: float | None = None,
    ) -> None:
        """获取排他租约；超时（仍有在途写入）即抛 ``StorageSwitchBusy``。

        ``timeout_seconds`` 由调用方按"排空等待时长"传入：等不到就放弃本次
        切根，而不是永久挂住或误报成功。``deadline`` 让等待与后续排空共享
        同一份预算。
        """
        if self._descriptor is not None:
            return
        self._descriptor = _lock_descriptor(
            "exclusive", timeout_seconds=timeout_seconds, deadline=deadline,
        )

    def attach_token(self, descriptor: int) -> None:
        """挂接所有权令牌：``release()`` 时一并释放。

        令牌与排他锁必须同生命周期——只持锁不持令牌时，另一个切根可以抢到
        令牌并覆盖正在使用的标记。
        """
        self._token = descriptor

    def release(self) -> None:
        descriptor = self._descriptor
        self._descriptor = None
        if descriptor is not None:
            _unlock_descriptor(descriptor)
        token = self._token
        self._token = None
        if token is not None:
            _release_owner_token(token)


def acquire_switch(
    data_root: Path, *, request_id: str, blocking: bool = False,
    wait_seconds: float = 0.0, deadline: float | None = None,
) -> SwitchLease | None:
    """抢占切根排他租约并写入切换标记。

    顺序是**先关新准入、再等排空**（与"先抢锁再排空"相反）：

    1. 写切换标记 —— 此刻起任何新的 ``WriteLease`` 都会看到标记并拒绝；
    2. 再去拿排他锁 —— 已准入的在途写入释放共享租约后即可拿到。

    反过来先抢锁的话，拿不到时会直接返回失败，切根根本没开始，而写入照常
    准入——等于"切根从未发生"。这正是"切根等待期间新写入仍能准入"的成因。

    ``blocking=False`` 且 ``wait_seconds<=0`` 时，若此刻仍有共享持有者，
    返回 ``None`` 并清除标记（放弃本次切根）。

    ``deadline`` 是绝对截止时刻（``time.monotonic()`` 口径）：调用方用它把
    "抢锁"和随后的"排空"合到同一份预算里。
    """
    global _EXCLUSIVE_HOLDER
    if _EXCLUSIVE_HOLDER is not None:
        # 本进程已持有排他租约：再拿一次会因 flock 进程级语义而自锁。
        return None
    # 第 0 步：用**原子 CAS 所有权令牌**抢占"谁有权写标记"。
    # 直接"读标记 → 写标记"存在竞态窗口；令牌用 ``os.link`` 原子发布，
    # 内核保证只有一个进程能创建成功。
    #
    # 令牌阶段也必须吃同一份预算：接管残留令牌要等串行锁、还要查持有进程
    # 是否活着（Windows 上是一次 ``tasklist``），这些都不该突破切根截止
    # 时间——否则调用方以为预算还够就继续排空与复制。
    token = _acquire_owner_token(request_id, deadline=deadline)
    if token is None:
        return None
    # 许可成功前令牌必须一直持有：中途交还的瞬间，另一个切根可以抢到令牌、
    # 覆盖标记并开始它自己的排空，而我们随后又以"失败"退出——标记却已经
    # 属于别人了，先持锁者的标记也被冲掉。
    released = False
    try:
        from .switch_marker import clear_switch_marker, write_switch_marker

        # 第 1 步：已拥有令牌，写标记关新准入。
        #
        # 发布前再核对一次预算：令牌阶段（等串行锁 + 查活）可能刚好把预算
        # 用完，此时再写标记就等于"在截止时刻之后才开始切根"——调用方随后
        # 的排空必然失败，却已经关掉了新准入，多制造一次无谓的中断。
        if deadline is not None and time.monotonic() > deadline:
            return None
        try:
            write_switch_marker(_install_dir(), request_id=request_id)
        except OSError:
            return None
        # 第 2 步：等在途写入释放排他锁（有界）。
        lease = SwitchLease(request_id=request_id)
        timeout = wait_seconds if (blocking or wait_seconds > 0) else 0.0
        try:
            lease.acquire(timeout_seconds=timeout, deadline=deadline)
        except (OSError, StorageSwitchBusy):
            # 失败要撤销**自己的**标记，否则残留标记会让写入永久被拒。
            # 撤销失败不能静默：标记留在盘上会一直挡住写入，必须可诊断。
            if not clear_switch_marker(_install_dir(), request_id=request_id):
                _LOGGER.error(
                    "放弃切根时未能撤销自己的切换标记: request_id=%s", request_id,
                )
            return None
        # 令牌必须与 lease 同生命周期：拿到锁就交还令牌，另一个切根会立刻
        # 抢到令牌并覆盖**我们正在使用的**标记。挂到 lease 上，由
        # `release()` 一并释放。
        lease.attach_token(token)
        released = True
        _EXCLUSIVE_HOLDER = request_id
        return lease
    finally:
        if not released:
            _release_owner_token(token)


def _owner_token_path() -> Path:
    """切换所有权令牌路径（与锁、标记同目录）。"""
    return _install_dir() / "data" / ".storage_switch_owner"


def _acquire_owner_token(request_id: str, *, deadline: float | None = None) -> int | None:
    """原子创建所有权令牌（``os.link`` 发布，见 ``_acquire_path_token``）。

    返回已打开的 fd；已存在（有别的切根在抢）则返回 ``None``。
    进程崩溃时令牌会残留——由 ``_is_token_stale`` 判定并接管。

    ``deadline`` 是 ``time.monotonic()`` 口径的绝对截止时刻，贯穿到等串行锁
    与查活判定；不传时用默认 1 秒接管预算（回收等无切根预算的场景）。
    """
    return _acquire_path_token(_owner_token_path(), request_id, deadline=deadline)


def _acquire_path_token(
    path: Path, request_id: str, *, deadline: float | None = None,
) -> int | None:
    """原子抢占令牌：先写满内容的临时文件，再用 ``os.link`` 发布。

    不用 ``O_CREAT|O_EXCL`` 直接创建正式文件：创建成功到 ``os.write`` 完成
    之间文件是**空的**，另一进程此时读到空内容会判成"持有者已消失"并抢占。

    ``os.link`` 是原子的"目标不存在才成功"，且被链接的文件内容已经写完，
    观察者任何时候读到都是完整内容。

    **接管残留令牌必须串行化**：``os.link`` 只保证"目标不存在时成功一次"，
    不保证"替换掉的正是我刚才判定为残留的那个 inode"。两个回收者都通过
    ``_is_token_stale`` 后交错执行 ``replace`` + ``link``，会各拿到一个 fd、
    inode 不同，而正式令牌只属于后一个——前一个拿着已经不在路径上的令牌继续
    工作，释放时还会按路径删掉对方的令牌。因此接管段用独立文件的排他锁
    串行化，并在锁内**重新判定**残留身份。

    ``deadline`` 约束接管整段（等串行锁 + 两次查活）：查活在 Windows 上是
    一次 ``tasklist`` 子进程，单次就可能吃掉数百毫秒，不能让它脱离切根预算。
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.tmp.{os.getpid()}.{time.time_ns()}")
    try:
        descriptor = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError:
        return None
    try:
        os.write(descriptor, f"request_id={request_id}\npid={os.getpid()}\n".encode())
        os.fsync(descriptor)
    except OSError:
        os.close(descriptor)
        try:
            temporary.unlink()
        except OSError:
            pass
        return None
    try:
        os.link(str(temporary), str(path))
    except FileExistsError:
        # 目标已存在：可能仍在用，也可能是崩溃残留。
        if not _is_token_stale(path, deadline=deadline):
            _discard_token_attempt(descriptor, temporary)
            return None
        mutex = _takeover_mutex(path, deadline=deadline)
        if mutex is None:
            _discard_token_attempt(descriptor, temporary)
            return None
        try:
            # 串行区内重新判定：上一个接管者可能刚发布了**活**令牌，
            # 此时再接管就是把正在使用的令牌搬走。
            if not _is_token_stale(path, deadline=deadline):
                _discard_token_attempt(descriptor, temporary)
                return None
            # 归档名带 PID 与纳秒：两个回收者的归档互不覆盖，失败方不会
            # 删掉胜出方留下的证据。
            stale_path = path.with_name(
                f"{path.name}.stale.{os.getpid()}.{time.time_ns()}"
            )
            try:
                os.replace(str(path), str(stale_path))
            except OSError:
                _discard_token_attempt(descriptor, temporary)
                return None
            try:
                os.link(str(temporary), str(path))
            except OSError:
                # 路径被搬空的瞬间可能有第三方（不需要接管锁的正常发布方）
                # 抢先 link 成功；此时令牌属于对方，我们不能覆盖。
                _discard_token_attempt(descriptor, temporary)
                try:
                    stale_path.unlink()
                except OSError:
                    pass
                return None
            # 最终身份确认：路径上必须就是我们的 inode。
            if not _path_points_at(path, descriptor):
                _discard_token_attempt(descriptor, temporary)
                try:
                    stale_path.unlink()
                except OSError:
                    pass
                return None
            # 接管成功：旧令牌归档只用于确认身份，保留它会让文件无限累积。
            try:
                stale_path.unlink()
            except OSError:
                pass
        finally:
            _release_takeover_mutex(mutex)
    except OSError:
        _discard_token_attempt(descriptor, temporary)
        return None
    # 正式文件已发布：临时名不再需要，但 fd 仍指向同一 inode，可继续持有。
    try:
        temporary.unlink()
    except OSError:
        pass
    return descriptor


def _discard_token_attempt(descriptor: int, temporary: Path) -> None:
    """放弃一次令牌抢注：关闭 fd 并删掉临时文件。"""
    try:
        os.close(descriptor)
    except OSError:
        pass
    try:
        temporary.unlink()
    except OSError:
        pass


def _path_points_at(path: Path, descriptor: int) -> bool:
    """路径当前是否指向该 fd 的 inode。

    取不到 inode（平台不支持、文件已消失）时返回 ``False``：无法确认归属
    就不能声称持有令牌。
    """
    try:
        owned = os.fstat(descriptor).st_ino
        current = os.stat(str(path)).st_ino
    except OSError:
        return False
    if not owned or not current:
        return False
    return owned == current


def _takeover_mutex(path: Path, *, deadline: float | None = None) -> int | None:
    """接管残留令牌的串行化锁，返回描述符；拿不到返回 ``None``。

    用**独立文件的 ``flock`` / ``LockFileEx``** 而不是再建一个令牌文件：内核
    在进程退出时自动释放，崩溃不会留下需要二次判定的残留物。锁文件本身
    可以长期存在（没有锁就是没有竞争）。

    ``deadline`` 是调用方的绝对截止时刻：等待不得超过它。没传时用 1 秒
    默认值（回收等无切根预算的场景）。
    """
    mutex = path.with_name(f"{path.name}.takeover")
    try:
        mutex.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(str(mutex), os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        return None
    if deadline is None:
        deadline = time.monotonic() + _TAKEOVER_MUTEX_WAIT_SECONDS
    while True:
        try:
            if fcntl is not None:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:  # pragma: no cover - 仅 Windows
                _win32_lock(descriptor, exclusive=True)
            return descriptor
        except OSError:
            if time.monotonic() >= deadline:
                os.close(descriptor)
                return None
            time.sleep(0.01)


def _release_takeover_mutex(descriptor: int) -> None:
    """释放接管串行化锁（关闭即解锁；显式 unlock 让 POSIX 语义明确）。"""
    try:
        if fcntl is not None:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        else:  # pragma: no cover - 仅 Windows
            try:
                _win32_unlock(descriptor)
            except OSError as exc:
                _LOGGER.error("释放令牌接管锁失败: %s", exc)
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass


def _release_owner_token(descriptor: int) -> None:
    """释放所有权令牌：只删除**自己持有的那个 inode**。"""
    _release_path_token(descriptor, _owner_token_path())


def _release_path_token(descriptor: int, path: Path) -> None:
    """关闭 fd 并仅在路径仍指向该 inode 时删除令牌文件。

    按路径直接 ``unlink`` 会删掉别人的令牌：接管后我们的 inode 已不在路径
    上，此时删除等于把胜出方的锁凭空打开。因此先比 inode，一致才删。
    """
    owned: int | None = None
    try:
        owned = os.fstat(descriptor).st_ino
    except OSError:
        owned = None
    try:
        os.close(descriptor)
    except OSError:
        pass
    if not owned:
        # 取不到 inode：无法证明路径上是自己的令牌，宁可不删（残留会被
        # 后续接管流程按"持有者已退出"回收）。
        return
    try:
        current = os.stat(str(path)).st_ino
    except OSError:
        return
    if not current or current != owned:
        return
    try:
        path.unlink()
    except OSError:
        pass


def _pid_alive(pid: int, *, deadline: float | None = None) -> bool:
    """判断进程是否存活；**无法判定时一律按存活处理**。

    Windows 上 ``os.kill`` 走 ``TerminateProcess``，信号 0 会被解释成控制台
    事件，既不是无害探测也判断不了存活，因此改用只读 ``tasklist``。
    查询本身失败（命令缺失、超时、非零退出、输出不含该 PID）都不能推出
    "进程已死"——那会在真持有者还活着时把锁抢走。

    ``deadline`` 是调用方的绝对截止时刻：``tasklist`` 的超时必须收在剩余
    预算内。查活偏保守（查不出就按存活）不会造成误删，所以预算不足时直接
    按存活返回，比突破切根截止时间更安全。
    """
    if os.name != "posix":
        import subprocess

        timeout = _TIMEOUT_TASKLIST_SECONDS
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return True
            timeout = min(timeout, remaining)
        try:
            result = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError):
            return True
        if result.returncode != 0:
            return True
        output = result.stdout or ""
        if "No tasks" in output or "没有运行" in output:
            return False
        return re.search(rf"\b{pid}\b", output) is not None
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _is_token_stale(path: Path, *, deadline: float | None = None) -> bool:
    """令牌是否可被接管（持有进程已消失）。

    查活本身可能很贵（Windows 是 ``tasklist`` 子进程；系统负载也会拉长任何
    探测）。有 ``deadline`` 时**查活在独立线程里跑并按剩余预算限时**：
    线程不可取消，超时后我们立刻按"仍持仓"返回，让线程自行结束——
    这比让切根突破截止时间安全得多（查活偏保守不会造成误删）。

    Args:
        path: 令牌文件路径。
        deadline: 绝对截止时刻；查活整段不得越界。
    """
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return True
    pid_text = ""
    for line in raw.splitlines():
        key, _, value = line.partition("=")
        if key.strip() == "pid":
            pid_text = value.strip()
    if not pid_text.isdigit():
        return True
    remaining = None if deadline is None else deadline - time.monotonic()
    if remaining is not None and remaining <= 0:
        # 预算已尽：不启动探测（探测开始就无法中途取消）。
        return False
    if remaining is None:
        return not _pid_alive(int(pid_text), deadline=deadline)
    # 限时探测：把 alive 结果放进可读容器，超时即按"仍存活"处理。
    outcome: list[bool] = []
    done = threading.Event()

    def _probe() -> None:
        try:
            outcome.append(_pid_alive(int(pid_text), deadline=deadline))
        finally:
            done.set()

    thread = threading.Thread(target=_probe, name="storage-token-probe", daemon=True)
    thread.start()
    if not done.wait(timeout=remaining):
        _LOGGER.warning(
            "令牌查活超过剩余预算（%.3fs），按持有中处理: pid=%s", remaining, pid_text,
        )
        return False
    return not (outcome[0] if outcome else True)


def release_switch(data_root: Path, *, request_id: str | None) -> None:
    """释放切换标记与排他租约。"""
    from .switch_marker import clear_switch_marker

    global _EXCLUSIVE_HOLDER
    if not clear_switch_marker(_install_dir(), request_id=request_id):
        # 释放时删不掉标记会让写入被永久拒绝；留痕供运维定位权限/只读问题。
        _LOGGER.error("释放切根时未能清除切换标记: request_id=%s", request_id)
    if request_id is None or _EXCLUSIVE_HOLDER == request_id:
        _EXCLUSIVE_HOLDER = None


def _marker_age_seconds() -> float:
    """切换标记的年龄（秒）；读不到返回 ``inf``。"""
    try:
        from .switch_marker import marker_path

        return max(0.0, time.time() - marker_path(_install_dir()).stat().st_mtime)
    except OSError:
        return float("inf")


def read_switch_marker_of(data_root: Path) -> dict[str, str]:
    """读取切换标记内容（安装目录级，参数仅为调用方语义清晰）。"""
    from .switch_marker import read_switch_marker

    return read_switch_marker(_install_dir())


def _receipt_dir() -> Path:
    """回执目录：每个 request_id 一个独立文件。

    单文件 ``read-modify-write`` 在两个切根进程并发写会互相覆盖（实测只留
    一个 ID）。逐 ID 独立文件天然无覆盖，代价是文件数增长——由
    ``_prune_receipts()`` 按数量上限清理最旧的。
    """
    return _install_dir() / "data" / "storage_switch_receipts"


def _receipt_file(request_id: str) -> Path:
    """某个 request_id 的回执文件路径（文件名做安全转义）。"""
    safe = re.sub(r"[^A-Za-z0-9_.:-]", "_", request_id)[:96]
    return _receipt_dir() / f"{safe}.json"


def _prune_receipts() -> None:
    """只保留最近 ``_RECEIPT_LIMIT`` 条回执（按 mtime）。"""
    directory = _receipt_dir()
    try:
        files = sorted(directory.glob("*.json"), key=lambda item: item.stat().st_mtime)
    except OSError:
        return
    for stale in files[: max(0, len(files) - _RECEIPT_LIMIT)]:
        try:
            stale.unlink()
        except OSError:
            continue


#: 回执写锁的等待上限（秒）。抢不到时重试而不是直接丢——丢掉的若是
#: **成功**回执，面板对账会永远挂在"未确认"，比多等一会儿更糟。
_RECEIPT_LOCK_WAIT_SECONDS = 2.0
_RECEIPT_LOCK_RETRY_INTERVAL = 0.02

#: 进程内回执写串行锁。文件令牌只能识别**跨进程**竞争：同一进程里两个线程
#: 写同一 ID 时，双方 pid 相同、令牌都判"持有者还活着"，只能互等到超时。
#: 进程内先过这把锁，再抢文件令牌，两层合起来才覆盖两种并发。
_RECEIPT_LOCK = threading.Lock()


def record_receipt(receipt: dict[str, object]) -> None:
    """按 request_id 记录一次切根结果（同 ID 原子覆盖）。

    **成功是终态**：已有成功回执时，迟到的失败回执不覆盖。否则一次成功的
    切根会被随后的忙碌/超时噪音改写成失败，面板对账就永远收敛不到正确结论。

    写锁短暂争用**不能**静默丢弃回执：成功回执丢了就再也补不回来。因此
    抢不到锁时在有限窗口内重试；仍抢不到才留错误日志（可诊断，不假装成功）。
    """
    request_id = str(receipt.get("request_id") or "").strip()
    if not request_id:
        return
    # 先过进程内锁：同进程多线程写同 ID 靠文件令牌无法区分（pid 相同）。
    if not _RECEIPT_LOCK.acquire(timeout=_RECEIPT_LOCK_WAIT_SECONDS):
        _LOGGER.error(
            "存储切换回执写入被进程内锁占用，已放弃: request_id=%s ok=%s",
            request_id, receipt.get("ok"),
        )
        return
    try:
        _write_receipt_locked(receipt, request_id=request_id)
    finally:
        _RECEIPT_LOCK.release()


def _write_receipt_locked(receipt: dict[str, object], *, request_id: str) -> None:
    """在进程内锁内完成跨进程加锁与落盘。

    Args:
        receipt: 待写入的回执内容。
        request_id: 已校验非空的请求标识。
    """
    lock_path = _receipt_file(request_id).with_suffix(".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + _RECEIPT_LOCK_WAIT_SECONDS
    descriptor = _acquire_path_token(lock_path, request_id)
    while descriptor is None and time.monotonic() < deadline:
        time.sleep(_RECEIPT_LOCK_RETRY_INTERVAL)
        descriptor = _acquire_path_token(lock_path, request_id)
    if descriptor is None:
        _LOGGER.error(
            "存储切换回执写入被锁占用，已放弃: request_id=%s ok=%s",
            request_id, receipt.get("ok"),
        )
        return
    try:
        previous = read_receipt(request_id)
        if previous is not None and previous.get("ok") and not receipt.get("ok"):
            return
        directory = _receipt_dir()
        directory.mkdir(parents=True, exist_ok=True)
        path = _receipt_file(request_id)
        temporary = path.with_name(path.name + f".tmp.{os.getpid()}")
        payload = {**receipt, "recorded_at": int(time.time())}
        try:
            temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            os.chmod(temporary, 0o600)
            os.replace(temporary, path)
        except OSError:
            try:
                temporary.unlink()
            except OSError:
                pass
            raise
        _prune_receipts()
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            lock_path.unlink()
        except OSError:
            pass


def _read_legacy_receipts() -> list[dict[str, object]]:
    """读取上一版单文件回执（``storage_switch_receipts.json``）。

    只读兼容层：升级后旧部署的历史回执仍能被对账查到。不迁移、不删除，
    避免在节点启动路径上做写操作。
    """
    legacy = _install_dir() / "data" / "storage_switch_receipts.json"
    try:
        raw = legacy.read_text(encoding="utf-8")
    except OSError:
        return []
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, list):
        return []
    return [item for item in payload if isinstance(item, dict)]


def read_receipt(request_id: str) -> dict[str, object] | None:
    """按 request_id 读取回执；不存在返回 ``None``。"""
    for candidate in (_receipt_file(request_id),):
        try:
            raw = candidate.read_text(encoding="utf-8")
        except OSError:
            continue
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            return payload
    # 新格式里没有：回退到旧单文件（升级兼容）。
    for item in reversed(_read_legacy_receipts()):
        if str(item.get("request_id") or "") == request_id:
            return item
    return None


def list_receipts() -> list[dict[str, object]]:
    """列出全部回执（按记录时间升序），供面板重连后对账。

    包含旧单文件里的历史条目：升级后第一次对账也要能看到升级前的回执。
    """
    directory = _receipt_dir()
    try:
        files = sorted(directory.glob("*.json"), key=lambda item: item.stat().st_mtime)
    except OSError:
        files = []
    result: list[dict[str, object]] = []
    for path in files:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict):
            result.append(payload)
    # 旧单文件的历史条目放在**前面**：它们时间上更早，而调用方会取尾部
    # 作为"最近的回执"。追加在后会让旧记录挤掉真正最新的条目。
    known = {str(item.get("request_id") or "") for item in result}
    legacy: list[dict[str, object]] = []
    for item in _read_legacy_receipts():
        if str(item.get("request_id") or "") not in known:
            legacy.append(item)
    result = legacy + result
    # 截断必须保留最新的（尾部）。
    if len(result) > _RECEIPT_LIMIT:
        result = result[-_RECEIPT_LIMIT:]
    return result
