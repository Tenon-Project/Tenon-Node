"""兼容层：把旧的闸门 API 转发到 ``gate`` / ``switch_marker``。

历史实现把闸门文件放在**各数据根**下（``<data_root>/.data_root_switch.lock``），
切根本身会把锁搬走；且自有 ``try_acquire``/``release`` 只支持排他。现在的
正式实现是安装目录下固定位置的共享/排他锁（见 ``gate``），本模块保留旧
函数签名以兼容既有调用点与测试，内部全部转发。
"""
from __future__ import annotations

from pathlib import Path

from .gate import (
    StorageSwitchBusy,
    SwitchLease,
    WriteLease,
    acquire_switch,
    read_receipt,
    release_switch,
)
from .switch_marker import read_switch_marker


#: 旧名保留：部分调用点仍引用它判断"是否可接管"。
_LEASE_TTL_SECONDS = 30 * 60


def gate_path(data_root: Path) -> Path:
    """旧接口：返回切换标记路径。

    新实现的标记与数据根解耦，参数仅为兼容而保留。
    """
    from .switch_marker import marker_path

    from .gate import _install_dir

    return marker_path(_install_dir())


def read_gate(data_root: Path) -> dict[str, str]:
    """旧接口：读取切换标记内容。"""
    from .gate import _install_dir

    return read_switch_marker(_install_dir())


def try_acquire(
    data_root: Path, *, request_id: str, wait_seconds: float = 0.0,
    deadline: float | None = None,
) -> bool:
    """抢占切根排他租约：先关新准入，再等在途写入释放。

    返回 ``True`` 表示已持有（调用方随后必须 ``release``）。
    ``wait_seconds`` 是排空等待上限：超时即放弃本次切根并清除标记。
    ``deadline`` 是绝对截止时刻，用于与后续排空共享同一份预算。
    """
    lease = acquire_switch(
        data_root, request_id=request_id, blocking=False,
        wait_seconds=wait_seconds, deadline=deadline,
    )
    if lease is None:
        return False
    _HELD[request_id] = lease
    return True


#: 按 request_id 暂存已持有的排他租约。
_HELD: dict[str, SwitchLease] = {}


def release(data_root: Path, *, request_id: str | None) -> None:
    """旧接口：释放切换标记与排他租约。"""
    release_switch(data_root, request_id=request_id)
    if request_id:
        lease = _HELD.pop(request_id, None)
        if lease is not None:
            lease.release()


def refuse_when_switching(data_root: Path) -> None:
    """写入前检查：有切根在进行时抛 ``StorageSwitchBusy``。

    **标记文件单独不可信**：进程崩溃后标记会残留，只看它会让节点永久拒绝
    所有写入。但也**不能**用排空锁判断"是否真在切根"——切根的正常顺序是
    "先写标记、再抢排空锁"，发布方写标记时并不持有排空锁（见
    ``acquire_switch``）。判据是"持有者进程已死 + 标记够老"，清理动作走
    所有权令牌与发布互斥。

    回收结论是四态：只有 ``RECLAIMED`` 才放行；换人、删除失败、令牌忙
    一律继续拒绝，绝不猜测。
    """
    from .gate import ReclaimOutcome, _install_dir, reclaim_stale_marker
    from .switch_marker import read_degraded_marker

    # degraded 优先于一切：三方不一致时暂停写入，避免数据落到错误根。
    # 读路径不经过本函数，因此诊断仍可用。
    degraded = read_degraded_marker(_install_dir())
    if degraded:
        raise StorageSwitchBusy(
            f"节点存储处于降级状态（{degraded.get('reason', 'unknown')}），"
            "已暂停写入；请运维核对数据目录一致性后恢复"
        )

    marker = read_switch_marker(_install_dir())
    if not marker:
        return
    # 残留标记的清理必须与标记发布互斥，且删除结果必须被检查。
    if reclaim_stale_marker() is ReclaimOutcome.RECLAIMED:
        return
    raise StorageSwitchBusy(
        f"数据目录正在切换（request_id={marker.get('request_id', 'unknown')}），"
        "暂时不能写入工作区"
    )


def write_lease(*, blocking: bool = False) -> WriteLease:
    """构造一次写入租约，供落盘入口使用。"""
    return WriteLease(blocking=blocking)


def record_switch_receipt(
    request_id: str, *, ok: bool, root: str, error_code: str = "", message: str = "",
    cancelled_after_commit: bool = False,
) -> None:
    """记录一次切根结果，供断线/重启后按 request_id 对账。"""
    from .gate import record_receipt

    record_receipt({
        "request_id": request_id,
        "ok": ok,
        "root": root,
        "error_code": error_code,
        "message": message,
        "cancelled_after_commit": cancelled_after_commit,
    })


def receipt_for(request_id: str) -> dict[str, object] | None:
    """读取某次切根的回执。"""
    return read_receipt(request_id)
