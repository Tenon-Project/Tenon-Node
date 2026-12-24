"""把存储能力适配成节点协议 action。

这一层负责三件事：把 payload 解析成闭集请求、按 tier 校验 safe_flag、
把治理参数（TTL/配额）从节点配置读出来。它不判断用户权限——那是 Panel 的职责。
"""
from __future__ import annotations

import asyncio
import logging
import shutil
import threading
import time
from pathlib import Path
from typing import Callable, Mapping

from .contracts import StorageError, StorageOperation
from .credentials import CredentialStore
from .data_root import (
    DataRootError,
    DataRootManager,
    QuotaGuard,
    WorkspaceReclaimer,
    validate_data_root,
)
from .gate import DEFAULT_DRAIN_TIMEOUT_SECONDS, DRAIN_POLL_INTERVAL_SECONDS, _install_dir
from .manager import StorageManagementService, build_backend


_LOGGER = logging.getLogger(__name__)

# 每个 tier 需要的 safe_flag；破坏性操作额外要求 storage_destructive。
_TIER_SAFE_FLAGS: dict[str, tuple[str, ...]] = {
    "a_read": ("storage_inventory",),
    "b_reversible": ("storage_manage",),
    "c_destructive": ("storage_manage", "storage_destructive"),
}


def required_safe_flags(tier: str) -> tuple[str, ...]:
    """返回某个 tier 必须开启的全部 safe_flag。"""
    return _TIER_SAFE_FLAGS.get(tier, (*("storage_manage",),))


#: 进程内已构造的 ``StorageActions`` 实例。
#:
#: 插件管理器在加载插件时必须把运行时登记到**调度器那份**实例上：切根后的
#: 运行时重载读的是这张表。若双方各持一份，切根只会刷新其中一半，另一半
#: 插件继续写旧根。用模块级注册表让两侧拿到同一组实例。
_ACTION_INSTANCES: list["StorageActions"] = []


def active_action_instances() -> tuple["StorageActions", ...]:
    """返回当前进程内活跃的存储动作实例。"""
    return tuple(_ACTION_INSTANCES)


def register_action_instance(actions: "StorageActions") -> None:
    """登记一个存储动作实例，供插件管理器反查。"""
    if actions not in _ACTION_INSTANCES:
        _ACTION_INSTANCES.append(actions)


def unregister_action_instance(actions: "StorageActions") -> None:
    """注销存储动作实例（测试与进程退出时使用）。"""
    if actions in _ACTION_INSTANCES:
        _ACTION_INSTANCES.remove(actions)


def register_runtime_everywhere(runtime: object) -> int:
    """把一个插件运行时登记到所有活跃的存储动作实例。

    返回成功登记的数量；0 表示当前进程还没有存储动作实例（例如纯面板
    测试），此时不报错——插件加载不应因此失败。
    """
    registered = 0
    for actions in tuple(_ACTION_INSTANCES):
        try:
            actions.register_runtime(runtime)
            registered += 1
        except Exception as exc:  # noqa: BLE001 - 登记失败不阻塞插件加载
            _LOGGER.warning(f"运行时登记失败: {type(exc).__name__}: {exc}")
    return registered


def unregister_runtime_everywhere(runtime: object) -> None:
    """把一个插件运行时从所有活跃存储动作实例注销。"""
    for actions in tuple(_ACTION_INSTANCES):
        try:
            actions.unregister_runtime(runtime)
        except Exception as exc:  # noqa: BLE001 - 注销失败只记录
            _LOGGER.warning(f"运行时注销失败: {type(exc).__name__}: {exc}")


class StorageActions:
    """节点侧存储 action 的实现集合。"""

    def __init__(
        self,
        *,
        config_getter: Callable[[], Mapping[str, object]],
        run: Callable[[tuple[str, ...], int], tuple[int, str, str]] | None = None,
        data_root: Path | None = None,
        active_resources: Callable[[], tuple[str, ...]] | None = None,
        leased_resources: Callable[[], tuple[str, ...]] | None = None,
        persist_config: Callable[[str, str, object], None] | None = None,
    ) -> None:
        self._config_getter = config_getter
        self._run = run or _default_run
        self._data_root = data_root
        self._active_resources = active_resources or (lambda: ())
        # 默认从 retained scope 的 .lease 标记读取，而不是恒返回空——空集
        # 会让所有留存产物被视为可回收。
        self._leased_resources = leased_resources or self._leases_in_retained
        self._persist_config = persist_config
        # 切根准入闸门：非空表示正在切根，此时拒绝新的工作负载写入。
        self._write_gate: dict[str, str] = {}
        #: 保护 ``_write_gate`` 的进程内互斥，必须在构造时建立——懒初始化会在
        #: 两个线程同时首次进入时各建一把锁，闸门不再是原子的。
        self._write_gate_lock = threading.Lock()
        # 已构造的运行时实例（用于切根后重载根目录）。
        self._runtime_registry: list[object] = []
        # 各实例切根前的原始根，供刷新失败时回滚。
        self._runtime_original_roots: dict[int, Path] = {}
        #: 状态不一致且 degraded 标记写失败时置位：本次切根的闸门**不释放**，
        #: 保持禁写直到运维介入（否则没有任何东西阻止数据落到错误的根）。
        self._keep_gate_on_inconsistency = False
        register_action_instance(self)

    # ------------------------------------------------------------ 能力

    def capabilities(self) -> dict[str, object]:
        """探测当前平台的存储能力。"""
        service = self._service()
        data = service.capabilities_data()
        config = self._config_getter()
        reasons = list(data.get("reasons") or [])
        if not bool(config.get("storage_inventory", True)):
            reasons.append("storage_inventory_disabled")
        if not bool(config.get("storage_manage", False)):
            reasons.append("storage_manage_disabled")
            data["device_operations"] = [
                item for item in data.get("device_operations", []) if item in {"inventory", "health"}
            ]
            data["network_operations"] = []
            data["raid_operations"] = []
        if not bool(config.get("storage_destructive", False)):
            reasons.append("storage_destructive_disabled")
            data["device_operations"] = [
                item for item in data.get("device_operations", [])
                if item not in {"create_partition", "delete_partition", "format_device"}
            ]
            data["raid_operations"] = [
                item for item in data.get("raid_operations", [])
                if item not in {"create_raid", "destroy_raid", "create_zpool", "destroy_zpool"}
            ]
        data["reasons"] = reasons
        # 创建类阵列操作**暂停宣告**：影响面预览与审批链未完整交付，
        # 面板据此隐藏入口，节点也不应接受这类请求。
        data["raid_operations"] = [
            item for item in data.get("raid_operations", [])
            if item not in {"create_raid", "create_zpool"}
        ]
        reasons.append("raid_create_disabled")
        return data

    # ------------------------------------------------------------ 只读采集

    async def collect_inventory(self, payload: object) -> dict[str, object]:
        """采集设备、挂载、网络存储、RAID，并附带健康样本。

        健康采样与资产采集在同一次调用里完成：否则面板拿到的设备清单没有
        温度/寿命，趋势曲线也永远没有数据源。
        """
        operation = StorageOperation.parse(payload)
        if operation.operation != "inventory":
            raise StorageError("invalid_parameter", "该 action 只接受 inventory 操作")
        result = await asyncio.to_thread(self._service().execute, operation, read_only=True)
        data = result.to_data()
        if not result.ok:
            return data
        # ``to_data()["data"]`` 就是 ``_dispatch`` 的返回（devices/mounts/...）。
        # 必须就地补齐 health_samples，不能再嵌一层 data——那会让 Panel 拿到
        # ``data.data.devices``，闭集校验直接判定 devices 不是数组。
        inventory = data.get("data")
        if not isinstance(inventory, dict):
            return data
        data["data"] = await asyncio.to_thread(self._collect_health_samples, inventory)
        # 附带当前活动工作负载：面板据此拒绝"节点上还有任务在跑"时的切根，
        # 否则切根会留下写到一半的旧目录数据。
        data["data"]["active_workloads"] = list(self._active_resources())
        return data

    def _collect_health_samples(self, inventory: dict[str, object]) -> dict[str, object]:
        """在采集结果上补齐健康样本；单个设备失败不影响整体结果。"""
        devices = inventory.get("devices") if isinstance(inventory, dict) else None
        if not isinstance(devices, list):
            return inventory
        paths = tuple(
            str(device.get("device_path") or "")
            for device in devices
            if isinstance(device, dict) and device.get("device_path")
        )
        if not paths:
            return inventory
        try:
            samples, warnings = self._backend_health(paths)
        except StorageError as exc:
            inventory.setdefault("warnings", [])
            if isinstance(inventory["warnings"], list):
                inventory["warnings"].append(f"health_collect_failed:{exc.code}")
            return inventory
        by_path = {
            str(device.get("device_path") or ""): str(device.get("fingerprint") or "")
            for device in devices
            if isinstance(device, dict)
        }
        enriched: list[dict[str, object]] = []
        for sample in samples:
            path = str(sample.get("device_path") or "")
            fingerprint = by_path.get(path, "")
            if not fingerprint:
                continue
            enriched.append({**sample, "device_fingerprint": fingerprint})
        inventory["health_samples"] = enriched
        if warnings and isinstance(inventory.get("warnings"), list):
            inventory["warnings"].extend(str(item) for item in warnings[:16])
        return inventory

    def _backend_health(self, paths: tuple[str, ...]) -> tuple[list[dict[str, object]], list[str]]:
        """向平台后端请求健康采样。"""
        from .manager import build_backend

        backend = build_backend(run=self._run)
        return backend.collect_health(paths)

    # ------------------------------------------------------------ 受控写操作

    async def execute_operation(self, payload: object) -> dict[str, object]:
        """执行受控操作；先按 tier 检查 safe_flag，再交给服务层。"""
        try:
            operation = StorageOperation.parse(payload)
        except StorageError as exc:
            request_id = str(payload.get("request_id") or "") if isinstance(payload, dict) else ""
            return {
                "request_id": request_id,
                "ok": False,
                "tier": "",
                "error_code": exc.code,
                "message": exc.message,
            }
        config = self._config_getter()
        missing = [flag for flag in required_safe_flags(operation.tier) if not bool(config.get(flag, False))]
        if missing:
            return {
                "request_id": operation.request_id,
                "ok": False,
                "tier": operation.tier,
                "error_code": "permission_denied",
                "message": f"节点未启用存储能力: {', '.join(missing)}",
            }
        result = await asyncio.to_thread(self._service().execute, operation, read_only=operation.tier == "a_read")
        return result.to_data()

    # ------------------------------------------------------------ 数据根目录

    async def set_data_root(self, payload: object) -> dict[str, object]:
        """切换节点数据根目录，可选迁移既有数据。

        切换成功后必须写回 ``config.toml``：只改内存里的 manager 会让节点
        重启后回到旧根，而插件运行时仍按旧根创建目录，表现为"迁移成功但
        数据写到了老地方"。
        """
        from .contracts import bounded_bool, bounded_text, strict_dict
        # 回执函数必须在 try 之外导入：payload 非法时 strict_dict 会先抛，
        # 若导入语句在 try 内，except 分支引用它会 UnboundLocalError。
        from .switch_gate import record_switch_receipt

        request_id = ""
        root: Path | None = None
        try:
            data = strict_dict(payload, frozenset({"request_id", "data_root", "migrate_existing", "expected_scopes"}), "storage_config")
            request_id = bounded_text(data.get("request_id"), "request_id", limit=64)
            target = bounded_text(data.get("data_root"), "data_root", limit=512)
            migrate = bounded_bool(data.get("migrate_existing"), "migrate_existing", default=False)
            scopes = data.get("expected_scopes")
            expected: tuple[Path, ...] = ()
            root = self._resolve_data_root()
            if isinstance(scopes, list):
                # 用真实布局展开：每个 scope 可能分布在多个 owner 目录下，
                # 直接拼 <root>/<scope> 在 owner 布局下不存在，会让迁移恒失败。
                from .data_root import _iter_scope_dirs

                collected: list[Path] = []
                for scope in scopes[:8]:
                    name = str(scope)
                    if name in {"workload", "cache", "retained"}:
                        collected.extend(_iter_scope_dirs(root, name))
                expected = tuple(collected)
            from .switch_gate import release as release_gate

            manager = DataRootManager(current_root=root)
            # 同根短路必须排在**排空与抢闸之前**：目标就是当前根时没有任何
            # 要做的改动，此时让"节点有活动负载"或"另一个切换在进行"把一次
            # 幂等重投拒掉，会让调用方以为请求失败。
            if str(Path(validate_data_root(target))) == str(root):
                # 同根也要写回执：否则面板按 request_id 对账时查不到，
                # 会把它一直挂在"未确认"。
                record_switch_receipt(
                    request_id, ok=True, root=str(root),
                )
                return {
                    "request_id": request_id,
                    "ok": True,
                    "data": {"changed": False, "root": str(root), "migrated": False},
                }
            # 抢切根排他租约：它与写入方的共享租约互斥，因此"有在途写入"时
            # 拿不到（这正是"先关新准入"）。租约与标记都在安装目录下，
            # 不随数据根迁移。
            #
            # 抢锁与随后的活动排空共用**同一份**预算：两段各自计满一次超时
            # 会让一次切根最长等掉两倍配置时长。
            budget = float(self._drain_timeout_seconds())
            deadline = time.monotonic() + budget
            acquired = await self._acquire_switch_interruptibly(
                root, request_id, deadline=deadline,
            )
            if not acquired:
                raise StorageError(
                    "STORAGE_SWITCHING",
                    "已有数据目录切换在进行中，或在途写入未能在等待时间内结束，请稍后重试",
                )
            committed = False
            result: dict[str, object] = {}
            try:
                # 活动排空：等正在写的工作负载退出。超时就不再开始复制——
                # 带着活动写入做迁移只会得到半份数据，且中途无法可靠回滚。
                drained = await self._drain_active_workloads(deadline=deadline)
                if not drained:
                    raise StorageError(
                        "NODE_BUSY",
                        "节点上仍有活动工作负载，已取消迁移；请等其结束后重试",
                    )
                # 复制跑在线程里，线程无法被取消。用 shield 隔离后，取消必须
                # 等到线程真正结束才继续——否则 finally 会提前释放闸门，让新
                # 写入与仍在进行的复制交错。
                result = await self._run_copy_interruptibly(
                    manager, target, migrate=migrate, expected=expected,
                )
                if not result.get("changed"):
                    # 目标就是当前根：没有要做的改动，按成功返回。若把它当作
                    # 未提交，下面的 `if not committed` 分支会报"切换未完成"，
                    # 让一个完全合法的幂等重投显示为失败。
                    return {"request_id": request_id, "ok": True, "data": result}
                # 落盘、运行时切换、提交是一个整体：任何一步失败或被取消，
                # 都必须把目标目录还原、配置回滚。这里把三步**合并成一个
                # 同步步骤**跑在线程里——若拆成多个 await，取消会落在两步
                # 之间，后台线程随后把新根写进配置，而 finally 已经回滚并
                # 释放了闸门，结果是"配置指向已删除的新根"。
                try:
                    await self._commit_switch(
                        manager, root, str(result["root"]), request_id=request_id,
                    )
                except asyncio.CancelledError:
                    # 取消可能落在"线程已完成提交"之后：此时配置、运行时、
                    # 目标目录都已切到新根，只有 `committed` 标志还没置位。
                    # 若 finally 再把内存根退回旧根，就出现"回执说失败、
                    # 实际已是新根"的分裂状态。以线程真实结果为准。
                    if manager.committed:
                        committed = True
                    raise
                committed = True
            finally:
                # 未提交就撤销，但必须按**落盘真实状态**决定：
                # 如果配置反写本身失败了，磁盘上配置仍可能指向新根；此时删掉
                # 新目标会让节点重启后指向一个已不存在的目录。宁可留下新目标
                # （它只是一份复制品），也不能让配置与磁盘不一致。
                if not committed:
                    self._data_root = root
                    if self._config_points_at(root):
                        manager.rollback()
                    else:
                        _LOGGER.error(
                            "配置仍指向新根，保留目标目录以避免配置指向已删除目录"
                        )
                # 闸门在内存/配置/运行时/目标目录全部确定后释放。
                # **例外**：状态不一致且 degraded 标记写失败时保持禁写——
                # 此时没有任何东西能阻止数据落到错误的根。
                if not self._keep_gate_on_inconsistency:
                    release_gate(root, request_id=request_id)
            if not committed:
                # 提交线程报了失败但我们没拿到它的返回值：不能让调用方以为成功。
                response = {
                    "request_id": request_id,
                    "ok": False,
                    "error_code": "storage_config_failed",
                    "message": "数据目录切换未完成，已回滚到原目录",
                }
                record_switch_receipt(
                    request_id, ok=False, root=str(root),
                    error_code="storage_config_failed", message=response["message"],
                )
                return response
            response = {"request_id": request_id, "ok": True, "data": result}
            # 成功也要落回执：面板可能已断线，靠它按 request_id 对账。
            record_switch_receipt(
                request_id, ok=True, root=str(result.get("root") or ""),
            )
            return response
        except (StorageError, DataRootError) as exc:
            request_id = str(payload.get("request_id") or "") if isinstance(payload, dict) else ""
            record_switch_receipt(
                request_id, ok=False, root=str(root or ""),
                error_code=exc.code, message=exc.message,
            )
            return {"request_id": request_id, "ok": False, "error_code": exc.code, "message": exc.message}
        except OSError as exc:
            request_id = str(payload.get("request_id") or "") if isinstance(payload, dict) else ""
            record_switch_receipt(
                request_id, ok=False, root=str(root or ""),
                error_code="storage_config_failed", message=str(exc)[:512],
            )
            return {"request_id": request_id, "ok": False, "error_code": "storage_config_failed", "message": str(exc)[:512]}

    async def _acquire_switch_interruptibly(
        self, root: Path, request_id: str, *, deadline: float,
    ) -> bool:
        """在线程里抢排他租约，并保证取消时不会遗留锁。

        ``try_acquire`` 内部是"非阻塞尝试 + ``time.sleep``"的同步循环，放在
        事件循环上会卡住整个节点，因此只能丢进线程。但线程**无法被打断**：
        取消到达后它可能仍在轮询，并在截止时刻前**真的拿到排他锁**。若此时
        直接 unwind，这把锁没有任何人释放，节点会永久拒绝一切写入。

        所以取消路径必须等线程给出结论；它若抢到锁，就当场交还。
        """
        from .switch_gate import release as release_gate
        from .switch_gate import try_acquire

        remaining = max(0.0, deadline - time.monotonic())
        task = asyncio.ensure_future(
            asyncio.to_thread(
                try_acquire, root, request_id=request_id,
                wait_seconds=remaining, deadline=deadline,
            )
        )
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            while not task.done():
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError:
                    continue
                except Exception:  # noqa: BLE001 - 线程异常由下方判定
                    break
            gained = False
            if task.done() and not task.cancelled():
                try:
                    gained = bool(task.result())
                except Exception:  # noqa: BLE001 - 抢锁异常等价于未持有
                    gained = False
            if gained:
                release_gate(root, request_id=request_id)
            raise

    async def _run_copy_interruptibly(
        self,
        manager: DataRootManager,
        target: str,
        *,
        migrate: bool,
        expected: tuple[Path, ...],
    ) -> dict[str, object]:
        """在线程里执行迁移，并保证取消不会早于线程真正结束。

        ``asyncio.to_thread`` 返回的协程被取消时立即抛出，而线程仍在复制。
        若此时外层 ``finally`` 释放闸门，新写入就会与仍在进行的复制交错，
        新根拿到半份数据。这里用 ``shield`` 挡住取消，等线程收尾（线程内
        ``switch`` 自己会回滚）后再把取消向后传递。
        """
        task = asyncio.ensure_future(
            asyncio.to_thread(
                manager.switch, target, migrate_existing=migrate, expected_paths=expected,
            )
        )
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            # 线程无法打断。这里不能 `await task`：任务已被取消，任何 await
            # 都会被立刻再次打断，于是闸门在复制仍在进行时就被释放。
            # 用 shield + 循环等它真正结束（线程内 switch 自己会回滚半成品）。
            while not task.done():
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError:
                    # 取消信号重复投递：继续等线程收尾，绝不提前放行。
                    continue
                except (DataRootError, OSError):
                    break
            raise

    async def _commit_switch(
        self, manager: DataRootManager, previous_root: Path, new_root: str, *,
        request_id: str = "",
    ) -> None:
        """在一个线程里完成"写配置 → 切运行时 → 提交"。

        三步之间不能有可取消的 ``await``：取消落在中间时后台线程会继续把新根
        写进配置，而外层的 ``finally`` 已经回滚并释放闸门，节点重启后会指向
        一个已被删除的目录。中途任何失败都在同一个线程内回滚配置与运行时，
        保证线程结束时状态一致。
        """
        task = asyncio.ensure_future(
            asyncio.to_thread(self._apply_and_commit, manager, previous_root, new_root),
        )
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            # 线程改不了配置的事实已经发生，必须等它把三步都做完再放行取消。
            while not task.done():
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError:
                    continue
                except (StorageError, OSError):
                    break
            # **提交成功也要记下结果**：调用方在取消路径上靠 manager.committed
            # 判定真实状态，若线程已提交就必须保留这个事实并产出可见回执，
            # 否则外部只看到"请求被取消"，而节点其实已经切到新根。
            if task.done() and task.exception() is None:
                self._last_switch_receipt = {
                    "request_id": request_id or None,
                    "ok": True,
                    "cancelled_after_commit": True,
                    "root": new_root,
                }
                # 取消路径同样要落盘持久回执：否则面板按 request_id 对账时
                # 查不到，会一直把它挂在"未确认"。
                if request_id:
                    from .switch_gate import record_switch_receipt

                    try:
                        record_switch_receipt(
                            request_id, ok=True, root=new_root,
                            cancelled_after_commit=True,
                        )
                    except OSError as exc:
                        _LOGGER.error(f"记录取消后提交的回执失败: {exc}")
            raise

    def _apply_and_commit(
        self, manager: DataRootManager, previous_root: Path, new_root: str,
    ) -> None:
        """同步完成配置写入、运行时切换与提交；失败时反向回滚。

        写配置前先记下 ``data_root_previous``：写配置后闸门要同时盯住新旧两侧
        ——旧根此时可能仍在被复制或清理，只盯新根会让旧根完全失去保护。
        """
        self._remember_previous_root(str(previous_root))
        # **标记必须先于配置写入**（Codex 第 37 轮附加：配置到标记之间有
        # 进程崩溃窗口——配置已指向新根、日志还是"未完成迁移"，此刻崩溃，
        # 重启后的恢复会把正在使用的新根整目录删掉/换回旧备份）。
        # 标记先行没有副作用：此刻配置仍是旧根、运行时也未切换，若随后
        # _persist_data_root 失败回滚，unmark 即可撤销；而"配置已写、
        # 崩溃在标记之前"这个危险窗口就不存在了。
        from .data_root import mark_migration_applied, unmark_migration_applied

        try:
            mark_migration_applied(Path(new_root))
        except OSError as exc:
            _LOGGER.error(f"标记迁移日志已生效失败，放弃本次切根: {exc}")
            raise
        try:
            self._persist_data_root(new_root)
        except (StorageError, OSError):
            # 新根没写进去：撤销 applied 标记，避免日志与配置不一致；同时
            # 清掉刚写的提示，避免闸门一直盯着旧根。
            try:
                unmark_migration_applied(Path(new_root))
            except OSError:
                _LOGGER.warning(
                    "撤销迁移日志 applied 标记失败（配置未写、下次恢复会按"
                    "未完成迁移复原目标——目标此刻还没有新数据，安全）",
                )
            try:
                self._remember_previous_root("")
            except OSError:
                _LOGGER.warning("清空 data_root_previous 失败，闸门将多覆盖一个旧根")
            raise
        self._data_root = Path(new_root)
        try:
            self._reload_runtime_roots()
        except (StorageError, OSError) as exc:
            rollback_ok = self._rollback_persisted_root(str(previous_root))
            # 运行时已由 _reload_runtime_roots 内部回滚到原根。
            if not rollback_ok:
                # 配置回滚失败：磁盘上配置仍指向新根，而运行时已退回旧根。
                # 此时如果直接开闸放行写入，数据会落到旧根而配置说是新根——
                # 重启后新根是空的。必须把运行时**再切回新根**，让两者一致；
                # 目标目录也会被外层保留（`_config_points_at` 判假）。
                self._data_root = Path(new_root)
                try:
                    self._reload_runtime_roots()
                except (StorageError, OSError) as switch_exc:
                    _LOGGER.error(
                        "配置回滚失败且运行时无法切回新根，节点处于不一致状态: "
                        f"{type(switch_exc).__name__}: {switch_exc}"
                    )
                    # 三方无法一致时写**持久 degraded 标记**：暂停受影响写入，
                    # 但保留读与诊断能力。运维核对一致后可通过
                    # ``clear_degraded()`` 恢复。
                    try:
                        from .switch_marker import write_degraded_marker

                        write_degraded_marker(
                            _install_dir(),
                            reason="data_root_inconsistent",
                            detail=str(switch_exc)[:512],
                        )
                    except OSError as mark_exc:
                        # 与 RUNTIME_RELOAD_FAILED 那一路一致：标记写不进时
                        # 必须保持闸门禁写，否则会在无任何保护的情况下开闸。
                        self._keep_gate_on_inconsistency = True
                        _LOGGER.error(f"写入 degraded 标记失败: {mark_exc}")
            raise StorageError(
                "RUNTIME_RELOAD_FAILED",
                f"运行时数据根切换失败，已回滚：{exc}",
            ) from exc
        manager.commit()
        # 提交完成后旧根不再参与写入，清掉提示，避免闸门继续盯着无关目录。
        # 这里失败不影响正确性（多覆盖一个根只是更保守），只记录。
        try:
            self._remember_previous_root("")
        except OSError as exc:
            _LOGGER.warning(f"清空 data_root_previous 失败，闸门将多覆盖一个旧根: {exc}")

    def _remember_previous_root(self, root: str) -> None:
        """记录/清除上一个数据根，供闸门在切换窗口内同时覆盖两侧。

        写失败**不能静默继续**：`data_root_previous` 缺失意味着窗口期旧根
        完全没有写保护，这正是闸门要防的场景。抛错让整次切根在改动目标
        目录之前就失败。
        """
        persist = self._persist_config
        if persist is None:
            return
        persist("plugin_runtime", "data_root_previous", root)

    def _config_points_at(self, expected_root: Path) -> bool:
        """配置文件当前记录的数据根是否等于 ``expected_root``。

        回滚前的安全判据：只有配置确实回到旧根，才能删除新目标；否则磁盘上
        配置与目录会分裂（配置指向一个已被删除的路径）。

        ``_config_getter`` 返回的是**扁平** dict（见 ``action_dispatcher
        ._storage_config``：``{"data_root": ...}``），不是原始 config.toml
        结构。两种形态都接受，避免本判据因取值路径不符而恒为"读不到"。
        """
        try:
            config = self._config_getter() or {}
        except Exception:  # noqa: BLE001 - 配置不可读时不删目标，偏向保留数据
            return False
        if not isinstance(config, dict):
            return False
        configured = str(config.get("data_root") or "").strip()
        if not configured:
            runtime = config.get("plugin_runtime")
            if isinstance(runtime, dict):
                configured = str(runtime.get("data_root") or "").strip()
        if not configured:
            # 真的读不到当前根：保守选择是**不删**新目标，否则可能删掉配置
            # 正在指向的目录。
            return False
        try:
            return str(Path(configured).resolve()) == str(Path(expected_root).resolve())
        except OSError:
            return configured == str(expected_root)

    def _persist_data_root(self, root: str) -> None:
        """把数据根写回节点配置文件；失败时抛出以让上层回滚内存状态。"""
        persist = self._persist_config
        if persist is None:
            raise StorageError(
                "storage_config_unsupported",
                "节点未提供配置持久化入口，无法切换数据目录",
            )
        persist("plugin_runtime", "data_root", root)

    async def put_credential(self, payload: object) -> dict[str, object]:
        """把网络存储凭据写入节点本地加密文件，只返回引用 ID。

        明文只在这一次调用中存在：面板把密码发来，本方法加密落盘后立即丢弃，
        回执里不包含任何密码片段。
        """
        from .contracts import bounded_text, optional_text, strict_dict

        try:
            data = strict_dict(
                payload,
                frozenset({"request_id", "kind", "username", "password", "domain"}),
                "storage_credential",
            )
            request_id = bounded_text(data.get("request_id"), "request_id", limit=64)
            kind = bounded_text(data.get("kind"), "kind", limit=16)
            username = optional_text(data.get("username"), "username", limit=256)
            domain = optional_text(data.get("domain"), "domain", limit=256)
            password = data.get("password")
            if not isinstance(password, str) or not password:
                raise StorageError("invalid_parameter", "password 必须是非空字符串")
            # 凭据文件落在数据根下：切根期间写入会落到即将被替换的根。
            self._require_current_write_allowed()
            config = self._config_getter()
            token = str(config.get("node_token") or "")
            if not token:
                raise StorageError("credential_unavailable", "节点缺少本地令牌，无法加密存储凭据")
            path_text = str(config.get("storage_credential_path") or "").strip()
            path = Path(path_text) if path_text else self._resolve_data_root() / "storage_credentials.enc"
            store = CredentialStore(path=path, node_token=token)

            def _store_credential() -> str:
                # 租约覆盖整个落盘过程（含加密与原子替换），切根必须等它结束。
                from .gate import WriteLease

                with WriteLease():
                    return store.put(
                        kind=kind, username=username, password=password, domain=domain,
                    )

            reference = await asyncio.to_thread(_store_credential)
            return {"request_id": request_id, "ok": True, "credential_ref": reference}
        except StorageError as exc:
            request_id = str(payload.get("request_id") or "") if isinstance(payload, dict) else ""
            return {"request_id": request_id, "ok": False, "error_code": exc.code, "message": exc.message}

    # ------------------------------------------------------------ 空间治理

    async def reclaim(self, payload: object) -> dict[str, object]:
        """按 TTL/LRU 回收工作区；由调度或面板触发的单次扫描。

        活动资源与 lease 必须在**扫描时**求值：把它们固定在构造参数里会让
        GC 永远看到一份旧快照，正在跑的任务目录因此可能被判超期。
        """
        config = self._config_getter()
        root = self._resolve_data_root()
        # 回收会删除目录：切根期间绝不能跑，否则可能与迁移的复制过程交错，
        # 删除的条目既不在新根也不在旧根。
        self._require_current_write_allowed()
        ttl = {
            "workload": int(config.get("workload_ttl_hours", 168)) * 3600,
            "cache": int(config.get("cache_ttl_hours", 24)) * 3600,
            "retained": int(config.get("retained_ttl_days", 30)) * 86400,
        }
        reclaimer = WorkspaceReclaimer(
            root=root,
            active_resources=self._active_resources,
            leased_resources=self._leased_resources,
            ttl_seconds=ttl,
        )
        min_free = int(config.get("min_free_percent", 10))
        from .gate import WriteLease

        def _run_reclaim() -> dict[str, object]:
            # 回收全程持有共享租约：切根必须等扫完，否则删到一半开始复制会
            # 得到一份既缺文件又与新根不一致的结果。
            with WriteLease():
                result = reclaimer.reclaim(min_free_percent=min_free).to_data()
                from node_agent.plugins.owner_cache_policy import configured_profiles, reclaim as reclaim_cache
                try:
                    reports = [reclaim_cache(profile, min_free_percent=min_free) for profile in configured_profiles(config, root).values()]
                except (OSError, ValueError, RuntimeError) as exc:
                    errors = list(result.get("errors", ()))
                    errors.append(f"managed cache: {type(exc).__name__}")
                    result["errors"] = errors[:32]
                else:
                    for key in ("scanned", "removed", "freed_bytes", "skipped_lease"):
                        result[key] = int(result.get(key, 0)) + sum(int(report[key]) for report in reports)
                return result

        return await asyncio.to_thread(_run_reclaim)

    def quota_check(self, additional_bytes: int) -> dict[str, object]:
        """供写入路径调用的配额检查。"""
        config = self._config_getter()
        root = self._resolve_data_root()
        from node_agent.plugins.owner_cache_policy import configured_profiles, managed_bytes
        dedicated = sum(managed_bytes(profile) for profile in configured_profiles(config, root).values())
        guard = QuotaGuard(
            root=root,
            quota_bytes=int(config.get("node_quota_gb", 0)) * 1024**3,
            min_free_percent=int(config.get("min_free_percent", 10)),
        )
        decision = guard.check(additional_bytes + dedicated)
        if "used_bytes" in decision:
            decision["used_bytes"] = int(decision["used_bytes"]) + dedicated
        if "additional_bytes" in decision:
            decision["additional_bytes"] = additional_bytes
        return decision

    def _leases_in_retained(self) -> tuple[str, ...]:
        """读取各 scope 下带 ``.lease`` 标记的资源，作为不可回收集合。

        必须走 owner 布局枚举：``<root>/retained`` 在真实布局下不存在，
        恒返回空集等于所有租约目录都可被删。
        """
        from .data_root import LEASE_MARKER_NAME, _iter_scope_dirs

        root = self._resolve_data_root()
        leases: list[str] = []
        for scope in ("workload", "cache", "retained"):
            for scope_dir in _iter_scope_dirs(root, scope):
                try:
                    children = list(scope_dir.iterdir())
                except OSError:
                    continue
                for entry in children:
                    try:
                        if entry.is_dir() and (entry / LEASE_MARKER_NAME).exists():
                            leases.append(entry.name)
                    except OSError:
                        continue
        return tuple(dict.fromkeys(leases))

    def usage(self) -> dict[str, object]:
        """返回数据根目录各 scope 的体积。"""
        manager = DataRootManager(current_root=self._resolve_data_root())
        data = manager.directory_usage()
        config = self._config_getter()
        data["quota_bytes"] = int(config.get("node_quota_gb", 0)) * 1024**3
        from node_agent.plugins.owner_cache_policy import configured_profiles, managed_bytes
        try:
            for policy in configured_profiles(config, self._resolve_data_root()).values():
                if policy.initialize(create=False):
                    size = managed_bytes(policy)
                    scope = data["scopes"]["cache"]
                    scope["paths"].append(str(policy.path))
                    scope["bytes"] += size
                    data["total_bytes"] += size
        except (OSError, ValueError, RuntimeError):
            # Invalid optional path must not obscure general storage information.
            pass
        try:
            usage = shutil.disk_usage(self._resolve_data_root())
            data["disk_total_bytes"] = usage.total
            data["disk_free_bytes"] = usage.free
        except OSError:
            data["disk_total_bytes"] = None
            data["disk_free_bytes"] = None
        return data

    # ------------------------------------------------------------ 内部

    async def _drain_active_workloads(self, *, deadline: float) -> bool:
        """等待正在写的工作负载结束。

        闸门只拦新写入；已在跑的进程仍持有旧根下的句柄。

        整个循环——启动前、每次探测、休眠间隔、末次判定——都必须受
        ``deadline`` 约束：

        * 固定 2 秒休眠会让一次 1 秒预算的调用实测跑到 2 秒以上；
        * 探测本身是阻塞调用（``psutil.process_iter`` 遍历进程表 + 读句柄），
          一个耗时 1.9 秒的探测即使循环其余部分都受控，仍会把总时长推到
          1.9 秒——所以探测必须包在 ``asyncio.wait_for`` 里按**剩余预算**
          计时，超时即按"仍有活动"放弃；
        * 首次探测前也要先查预算：过期请求不应再启动一次阻塞探测。

        Args:
            deadline: ``time.monotonic()`` 口径的绝对截止时刻。与抢锁阶段
                共享同一份预算，避免两段各自计满一次超时。

        Returns:
            bool: True 表示已排空（可以安全迁移）；False 表示超时仍有活动，
            调用方必须放弃迁移而不是带着活动写入继续。
        """

        def _has_active() -> bool:
            """同步探测活动负载（`psutil.process_iter` 是阻塞调用）。"""
            return bool(self._active_resources())

        def _remaining() -> float:
            return max(0.0, deadline - time.monotonic())

        while True:
            remaining = _remaining()
            if remaining <= 0:
                # 预算已用尽：不再启动探测。探测一旦开始就无法中途取消
                # （线程无法被打断），只能靠调用方在启动前拦住。
                return False
            # 探测必须在线程里跑：`psutil.process_iter` 遍历进程表 + 读
            # cwd/句柄是同步 IO，放在事件循环上会把整个节点卡住（实测
            # 0.15s 的定时器被推迟到 1.03s）。
            #
            # 同时必须按**剩余预算**限时：线程本身不可取消，``wait_for``
            # 超时后协程立即返回，线程在后台自行结束——否则一次慢探测会
            # 让排空突破截止时刻，调用方以为还来得及就继续复制。
            try:
                active = await asyncio.wait_for(
                    asyncio.to_thread(_has_active), timeout=remaining,
                )
            except (asyncio.TimeoutError, TimeoutError):
                return False
            if not active:
                return True
            remaining = _remaining()
            if remaining <= 0:
                # 预算用尽：最后一次结论就是"仍有活动"，不再重复探测——
                # 那会突破截止时刻，让调用方以为排空花了更久。
                return False
            # 休眠不得超过剩余预算，否则 1 秒预算也会睡满 2 秒。
            await asyncio.sleep(min(DRAIN_POLL_INTERVAL_SECONDS, remaining))
            if _remaining() <= 0:
                return False

    def _try_open_write_gate(self, request_id: str) -> bool:
        """原子打开切根闸门；已有其他切根在进行时返回 False。"""
        with self._write_gate_lock:
            if self._write_gate:
                return False
            self._write_gate["switching"] = request_id
            return True

    def _close_write_gate(self, request_id: str) -> None:
        """关闭闸门；只关闭自己打开的那次。"""
        if self._write_gate.get("switching") == request_id:
            self._write_gate.pop("switching", None)

    def refuse_if_switching(self) -> None:
        """切根进行中时拒绝新的工作负载写入。

        由调用方（工作负载启动/下载路径）在写盘前调用；抛错而不是排队，
        因为排队会让调用方在切根结束前一直持有连接。
        """
        if self._write_gate:
            raise StorageError(
                "STORAGE_SWITCHING",
                "数据目录正在切换，暂时不能启动新的工作负载",
            )

    def register_runtime(self, runtime: object) -> None:
        """登记一个运行时实例，切根后统一刷新其根目录。"""
        if runtime not in self._runtime_registry:
            self._runtime_registry.append(runtime)

    def unregister_runtime(self, runtime: object) -> None:
        """注销运行时实例（插件卸载时调用）。

        不注销会让注册表无限增长：已卸载插件的实例仍被切根刷新，且
        ``active_workload_ids`` 会把**已停止插件**的历史工作负载算成活动的，
        让活动排空永久超时而无法切根。
        """
        if runtime in self._runtime_registry:
            self._runtime_registry.remove(runtime)
        self._runtime_original_roots.pop(id(runtime), None)

    def registered_runtimes(self) -> tuple[object, ...]:
        """返回当前登记的运行时实例，供活动排空读取在跑工作负载。"""
        return tuple(self._runtime_registry)

    def _runtime_root_of(self, runtime: object) -> Path | None:
        """读取运行时的当前 owner 根；不是预期类型时返回 ``None``。"""
        from node_agent.plugins.runtime_port import NodePluginRuntimePort

        if not isinstance(runtime, NodePluginRuntimePort):
            return None
        return runtime.data_root_of()

    def _runtime_owner_id(self, runtime: object) -> str:
        """读取运行时的插件 owner 标识；不是预期类型时返回空串。"""
        from node_agent.plugins.runtime_port import NodePluginRuntimePort

        if not isinstance(runtime, NodePluginRuntimePort):
            return ""
        return runtime.owner_id()

    def _rollback_runtime_roots(self) -> int:
        """把已改写的运行时根退回原根，保证重试面对一致状态。"""
        from node_agent.plugins.runtime_port import NodePluginRuntimePort

        original = self._runtime_original_roots
        rolled_back = 0
        for runtime in list(self._runtime_registry):
            original_root = original.get(id(runtime))
            if original_root is None:
                continue
            if not isinstance(runtime, NodePluginRuntimePort):
                continue
            try:
                runtime.reload_data_root(original_root)
                rolled_back += 1
            except Exception as exc:  # noqa: BLE001 - 回滚失败只记录
                _LOGGER.error(f"运行时根目录回滚失败: {type(exc).__name__}: {exc}")
        return rolled_back

    def _reload_runtime_roots(self) -> None:
        """把新根应用到所有已登记的运行时实例。

        只做能安全刷新的部分：更新 root 属性；无法安全刷新的实例交由调用方
        判定是否需要重启对应子进程（本方法不杀进程）。
        """
        from node_agent.plugins.runtime_port import NodePluginRuntimePort

        new_root = self._resolve_data_root()
        failures: list[str] = []
        reloaded = 0
        for runtime in list(self._runtime_registry):
            if not isinstance(runtime, NodePluginRuntimePort):
                failures.append(f"{type(runtime).__name__}: 不是可刷新的运行时")
                continue
            # **每次切根都重新取快照**：只记首次会让第二次切根失败时退到
            # 第一轮的根（例如从 /first/plug1 退回到 /old/plug1），与本次
            # 实际起点不符。存的必须是 owner 根——``reload_data_root`` 的入参
            # 语义是 owner 根，存 data_root 会让回滚整体少一层。
            self._runtime_original_roots[id(runtime)] = runtime.owner_root()
            # reload_data_root 的入参是 owner 根（<data_root>/<plugin_id>），
            # 不是 data_root；传错会让写入路径整体少/多一层。
            owner_id = runtime.owner_id()
            if not owner_id:
                failures.append(f"{type(runtime).__name__}: 缺少 owner 标识")
                continue
            try:
                runtime.reload_data_root(Path(new_root) / owner_id)
                reloaded += 1
            except Exception as exc:  # noqa: BLE001
                failures.append(f"{type(runtime).__name__}: {exc}")
        if failures:
            # 有运行时没能切到新根就绝不能报成功：否则面板认为已切换，
            # 而该插件仍在写旧根，两边状态永久不一致。
            #
            # 同时把已成功切换的实例**回滚**到原根：否则下一次重试时它们会被
            # 视为"已经在新根"，实际仍是旧根的实例混在里面，重试会假成功。
            rolled_back = self._rollback_runtime_roots()
            # 有实例回滚失败 = 部分运行时停在旧根、部分停在新根，节点处于
            # 不一致状态。必须持久 degraded 拦住后续写入，等运维核对。
            if rolled_back < len(self._runtime_original_roots):
                try:
                    from .switch_marker import write_degraded_marker

                    write_degraded_marker(
                        _install_dir(),
                        reason="runtime_rollback_incomplete",
                        detail=f"已回滚 {rolled_back} 个实例，仍有失败",
                    )
                except OSError as mark_exc:
                    # 写不进 degraded 就没有任何东西拦住后续写入——此时必须
                    # 让整次切根彻底失败，**并且保持闸门不放行**。
                    self._keep_gate_on_inconsistency = True
                    raise StorageError(
                        "DEGRADED_MARKER_FAILED",
                        f"节点状态不一致且无法写入降级标记: {mark_exc}",
                    ) from mark_exc
            raise StorageError(
                "RUNTIME_RELOAD_FAILED",
                f"{len(failures)} 个运行时未能切换到新根（已回滚 {rolled_back} 个）: "
                f"{'; '.join(failures)[:448]}",
            )
        if self._runtime_registry:
            _LOGGER.info(f"数据目录切换完成，已重载 {reloaded}/{len(self._runtime_registry)} 个运行时")

    def _rollback_persisted_root(self, previous_root: str) -> bool:
        """把已写入的新根回滚到旧根；返回是否真正回滚成功。

        回滚成功后必须把迁移日志的 ``applied`` 撤掉：配置已回到旧根，目标
        不再是生效根，日志要重新按"未生效"处理，下一次切根才能正常复原
        备份与目标。
        """
        try:
            self._persist_data_root(previous_root)
        except StorageError as exc:
            _LOGGER.error(f"数据根配置回滚失败，重启后可能仍指向新根: {exc.message}")
            return False
        except OSError as exc:
            _LOGGER.error(f"数据根配置回滚失败，重启后可能仍指向新根: {exc}")
            return False
        try:
            from .data_root import unmark_migration_applied

            unmark_migration_applied(Path(previous_root))
            unmark_migration_applied(self._data_root)
        except OSError as exc:
            _LOGGER.warning(f"撤销迁移日志已生效标记失败: {exc}")
        return True

    def _require_current_write_allowed(self) -> None:
        """节点侧写入前的准入检查：切根进行中则拒绝。

        凭据写入与工作区回收都会落盘到数据根，必须与插件写入共用同一把闸门。
        检查的是**安装目录级**的切换标记与锁，与数据根无关——切根会把数据根
        换掉，绑在数据根上的检查在切根后就看错了地方。
        """
        from .switch_gate import StorageSwitchBusy, refuse_when_switching

        try:
            refuse_when_switching(self._resolve_data_root())
        except StorageSwitchBusy as exc:
            raise StorageError("SWITCHING", str(exc)) from exc

    def _drain_timeout_seconds(self) -> int:
        """排空等待时长；由 ``plugin_runtime.storage_drain_timeout_seconds`` 配置。

        有界（1–300 秒）：无界等待会让一次切根永久挂住，过短又必然失败。
        超时只放弃本次切换，**不杀任何现有写入**。
        """
        config = self._config_getter()
        raw = config.get("storage_drain_timeout_seconds")
        if isinstance(raw, bool) or not isinstance(raw, (int, str)):
            return DEFAULT_DRAIN_TIMEOUT_SECONDS
        try:
            value = int(raw)
        except (TypeError, ValueError):
            return DEFAULT_DRAIN_TIMEOUT_SECONDS
        return max(1, min(300, value))

    def _resolve_data_root(self) -> Path:
        """读取当前数据根，缺省为进程工作目录下的 data/plugin_runtime。"""
        if self._data_root is not None:
            return self._data_root
        config = self._config_getter()
        configured = str(config.get("data_root") or "").strip()
        if configured:
            return Path(configured)
        return Path.cwd() / "data" / "plugin_runtime"

    def _service(self) -> StorageManagementService:
        """按当前配置装配服务（含加密凭据存储）。"""
        config = self._config_getter()
        token = str(config.get("node_token") or "")
        credential_path_text = str(config.get("storage_credential_path") or "").strip()
        credential_path = Path(credential_path_text) if credential_path_text else self._resolve_data_root() / "storage_credentials.enc"
        service = StorageManagementService(
            backend=build_backend(run=self._run),
            credential_store=CredentialStore(path=credential_path, node_token=token) if token else None,
        )
        return service


def _default_run(argv: tuple[str, ...], timeout: int) -> tuple[int, str, str]:
    """默认子进程执行器：固定 argv、无 shell、超时。"""
    import subprocess

    try:
        completed = subprocess.run(
            argv, check=False, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)
    return completed.returncode, completed.stdout[:65536], completed.stderr[:8192]
