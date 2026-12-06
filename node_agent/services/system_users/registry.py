"""受管用户注册表的串行写访问层。

节点 SQLite 的既有约定是「进程内串行写」，本模块用一个进程级锁把
「读-改-写」整段临界区串起来，避免并发 ``ensure`` 在唯一约束上报错后
互相覆盖 ``active_refs``。
"""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
from pathlib import Path
from typing import Callable, Iterator, ParamSpec, TypeVar

from peewee import DatabaseError, IntegrityError, fn

from utils.model import ManagedUserRecord

#: 进程级写锁。节点是单进程 Agent，线程锁足以覆盖全部写路径；
#: 跨进程并发由 SQLite 自身的文件锁兜底。
_WRITE_LOCK = threading.RLock()
_LIFECYCLE_DEPTH: ContextVar[int] = ContextVar("system_user_lifecycle_depth", default=0)
_P = ParamSpec("_P")
_T = TypeVar("_T")


@contextmanager
def lifecycle_lock() -> Iterator[None]:
    """在数据库事务之外串行化账户与目录的跨进程生命周期。"""
    from node_agent.services.system_storage.data_root import resource_lock

    with _WRITE_LOCK:
        depth = _LIFECYCLE_DEPTH.get()
        token = _LIFECYCLE_DEPTH.set(depth + 1)
        try:
            database_path = str(ManagedUserRecord._meta.database.database)
            if depth or database_path == ":memory:":
                yield
            else:
                path = Path(database_path).absolute()
                with resource_lock(path.with_name(path.name + ".users")):
                    yield
        finally:
            _LIFECYCLE_DEPTH.reset(token)


def serialized(function: Callable[_P, _T]) -> Callable[_P, _T]:
    """使账户使用与回收共享同一生命周期边界。"""
    @wraps(function)
    def wrapped(*args: _P.args, **kwargs: _P.kwargs) -> _T:
        """持有生命周期锁后调用服务。"""
        with lifecycle_lock():
            return function(*args, **kwargs)

    return wrapped


class RegistryError(RuntimeError):
    """注册表层的可安全回报错误。"""


@contextmanager
def write_transaction() -> Iterator[None]:
    """进入注册表写临界区并开启事务。"""
    with _WRITE_LOCK:
        with ManagedUserRecord._meta.database.atomic():
            yield


def split_tags(raw: str | None) -> tuple[str, ...]:
    """把逗号分隔的标签列还原为元组。"""
    if not raw:
        return ()
    return tuple(item for item in (part.strip() for part in raw.split(",")) if item)


def join_groups(raw: tuple[str, ...] | list[str]) -> str:
    """把组元组序列化为逗号分隔列。"""
    return ",".join(item for item in raw if item)


def split_groups(raw: str | None) -> tuple[str, ...]:
    """把逗号分隔的组列还原为元组。"""
    return split_tags(raw)


def get_by_username(username: str) -> ManagedUserRecord | None:
    """按用户名读取注册表记录。"""
    return ManagedUserRecord.get_or_none(ManagedUserRecord.username == username)


def get_by_owner_key(
    owner_plugin_id: str,
    external_key: str,
) -> ManagedUserRecord | None:
    """按 (owner, external_key) 读取注册表记录。"""
    return ManagedUserRecord.get_or_none(
        (ManagedUserRecord.owner_plugin_id == owner_plugin_id)
        & (ManagedUserRecord.external_key == external_key)
    )


def list_records(
    *,
    owner_plugin_id: str | None = None,
    statuses: tuple[str, ...] = (),
) -> list[ManagedUserRecord]:
    """按 owner 与状态筛选注册表记录。"""
    query = ManagedUserRecord.select()
    if owner_plugin_id is not None:
        query = query.where(ManagedUserRecord.owner_plugin_id == owner_plugin_id)
    if statuses:
        query = query.where(ManagedUserRecord.status.in_(statuses))
    return list(query.order_by(ManagedUserRecord.created_at))


def all_usernames() -> frozenset[str]:
    """返回注册表内全部用户名，用于「是否受管」判定。"""
    return frozenset(
        row.username
        for row in ManagedUserRecord.select(ManagedUserRecord.username)
    )


def create_record(**fields: object) -> ManagedUserRecord:
    """创建一条注册表记录。

    唯一约束冲突（并发 ensure 同一 external_key）转成 ``IntegrityError``
    由调用方按「已存在即复用」处理，本层不吞异常。
    """
    return ManagedUserRecord.create(**fields)


def save_record(record: ManagedUserRecord, *, only: tuple[str, ...] = ()) -> None:
    """保存记录；``only`` 为空时全字段落盘。"""
    if only:
        record.save(only=list(only))
    else:
        record.save()


def delete_record(record: ManagedUserRecord) -> None:
    """删除注册表记录。"""
    record.delete_instance()


def touch_active(record: ManagedUserRecord, *, at: float | None = None) -> None:
    """刷新最后活跃时间。"""
    record.last_active_at = float(at if at is not None else time.time())
    record.save(only=[ManagedUserRecord.last_active_at])


def increment_refs(record: ManagedUserRecord, ref: str, *, at: float | None = None) -> bool:
    """增加引用计数。

    引用键保存在 ``refs`` 列里，重复 ``ref`` 不重复自增——Redis 侧的重放与
    Panel 的幂等重试都会重复投递同一个 job_id，不在这里去重会让计数单调
    增长，GC 永远等不到 ``refs==0``。

    返回 ``True`` 表示本次确实自增。
    """
    holding = set(split_tags(record.refs))
    if ref and ref in holding:
        touch_active(record, at=at)
        return False
    if ref:
        holding.add(ref)
        record.refs = join_groups(tuple(sorted(holding)))
    record.active_refs = len(holding) if ref else int(record.active_refs or 0) + 1
    record.last_active_at = float(at if at is not None else time.time())
    if record.status == "idle":
        record.status = "active"
    record.save(only=[
        ManagedUserRecord.refs,
        ManagedUserRecord.active_refs,
        ManagedUserRecord.last_active_at,
        ManagedUserRecord.status,
    ])
    return True


def decrement_refs(record: ManagedUserRecord, ref: str = "", *, at: float | None = None) -> int:
    """减少引用计数并返回剩余值；不在持有集合内的 ref 不重复递减。"""
    holding = set(split_tags(record.refs))
    if ref:
        if ref not in holding:
            return int(record.active_refs or 0)
        holding.discard(ref)
        record.refs = join_groups(tuple(sorted(holding)))
        record.active_refs = len(holding)
    else:
        record.active_refs = max(0, int(record.active_refs or 0) - 1)
    record.last_active_at = float(at if at is not None else time.time())
    if record.active_refs == 0 and record.status == "active":
        record.status = "idle"
    record.save(only=[
        ManagedUserRecord.refs,
        ManagedUserRecord.active_refs,
        ManagedUserRecord.last_active_at,
        ManagedUserRecord.status,
    ])
    return record.active_refs


def count_records() -> int:
    """注册表记录总数。"""
    return int(ManagedUserRecord.select(fn.COUNT(ManagedUserRecord.id)).scalar() or 0)


__all__ = [
    "DatabaseError",
    "IntegrityError",
    "RegistryError",
    "all_usernames",
    "count_records",
    "create_record",
    "decrement_refs",
    "delete_record",
    "get_by_owner_key",
    "get_by_username",
    "increment_refs",
    "join_groups",
    "list_records",
    "save_record",
    "split_groups",
    "split_tags",
    "touch_active",
    "write_transaction",
]
