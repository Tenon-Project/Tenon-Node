"""受管用户的周期回收与启动恢复。

GC 与回收器都只调用 ``SystemUserService`` 的公开方法，不直接拼命令；
周期执行由节点既有 ``AsyncIOScheduler`` 驱动，本模块只提供可测试的
``run_once`` 入口。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from utils.logger import logger

from .service import SystemUserService


@dataclass(frozen=True)
class GcReport:
    """一次 GC 的结果摘要。"""

    reclaimed: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    error: str = ""

    def to_data(self) -> dict[str, object]:
        """序列化为日志/协议载荷。"""
        return {
            "reclaimed": list(self.reclaimed),
            "skipped": list(self.skipped),
            "error": self.error,
        }


class UserGarbageCollector:
    """按 tag 策略回收孤儿与空闲临时用户。"""

    def __init__(
        self,
        service: SystemUserService,
        *,
        active_workloads: Callable[[], tuple[str, ...]] | None = None,
    ) -> None:
        """绑定服务与活动工作负载读取器。"""
        self._service = service
        self._active = active_workloads or (lambda: ())

    def run_once(self) -> GcReport:
        """执行一轮 GC，异常统一收敛为报告而不是抛出。"""
        try:
            active = tuple(str(item) for item in self._active())
            outcome = self._service.collect_garbage(active_workloads=active)
        except Exception as exc:  # noqa: BLE001 - 周期任务不能因单轮异常退出
            logger.error(f"受管用户 GC 失败: {exc}")
            return GcReport(error=str(exc)[:512])
        reclaimed = tuple(str(item) for item in outcome.get("reclaimed", ()))
        skipped = tuple(str(item) for item in outcome.get("skipped", ()))
        if reclaimed:
            logger.info(f"受管用户 GC 回收 {len(reclaimed)} 个账户: {', '.join(reclaimed[:10])}")
        return GcReport(reclaimed=reclaimed, skipped=skipped)

    def reconcile_on_start(self) -> dict[str, object]:
        """节点启动时对齐注册表与系统账户；失败只记录不阻断启动。"""
        try:
            return self._service.reconcile()
        except Exception as exc:  # noqa: BLE001 - 恢复扫描失败不应阻止节点上线
            logger.error(f"受管用户启动恢复扫描失败: {exc}")
            return {"orphaned_records": (), "adopted_accounts": (), "error": str(exc)[:512]}


__all__ = ["GcReport", "UserGarbageCollector"]
