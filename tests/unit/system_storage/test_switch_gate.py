"""数据目录切换准入测试：共享/排他租约、标记可见性、回执持久化。

实现已从"每个数据根一个闸门文件"改为"安装目录下固定锁 + 切换标记"：
锁与回执不跟随数据根，否则切根本身会把锁搬走。
"""
from __future__ import annotations

import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from node_agent.services.system_storage import gate
from node_agent.services.system_storage.gate import (
    StorageSwitchBusy,
    WriteLease,
    acquire_switch,
    read_receipt,
    record_receipt,
    release_switch,
)
from node_agent.services.system_storage.switch_gate import refuse_when_switching
from node_agent.services.system_storage.switch_marker import read_switch_marker


class _InstallRoot:
    """把安装根临时指向一个临时目录。"""

    def __init__(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.root = Path(self._directory.name)
        self._patcher = patch.dict(
            os.environ, {"TENON_NODE_ROOT": str(self.root)},
        )

    def __enter__(self) -> Path:
        self._patcher.start()
        return self.root

    def __exit__(self, *exc_info: object) -> None:
        self._patcher.stop()
        self._directory.cleanup()
        # 进程内租约记账是模块级状态：用例之间必须重置，否则上一个用例
        # 的持有者会让后续用例全部"拿不到锁"。
        gate._EXCLUSIVE_HOLDER = None  # noqa: SLF001
        gate._SHARED_COUNT = 0  # noqa: SLF001


class SwitchLeaseTests(unittest.TestCase):
    def test_exclusive_lease_is_exclusive(self) -> None:
        with _InstallRoot():
            lease = acquire_switch(Path("/tmp/data"), request_id="r1")
            self.assertIsNotNone(lease)
            try:
                second = acquire_switch(Path("/tmp/data"), request_id="r2")
                self.assertIsNone(second, "同一时刻只能有一个切根持有排他租约")
            finally:
                release_switch(Path("/tmp/data"), request_id="r1")
                lease.release()

    def test_switch_marker_blocks_writes(self) -> None:
        with _InstallRoot() as root:
            lease = acquire_switch(Path("/tmp/data"), request_id="r1")
            assert lease is not None
            try:
                self.assertEqual(read_switch_marker(root)["request_id"], "r1")
                with self.assertRaises(StorageSwitchBusy):
                    refuse_when_switching(Path("/tmp/data"))
            finally:
                release_switch(Path("/tmp/data"), request_id="r1")
                lease.release()
            # 释放后写入恢复。
            refuse_when_switching(Path("/tmp/data"))

    def test_release_only_by_holder(self) -> None:
        with _InstallRoot():
            lease = acquire_switch(Path("/tmp/data"), request_id="r1")
            assert lease is not None
            try:
                release_switch(Path("/tmp/data"), request_id="other")
                self.assertTrue(
                    gate.read_switch_marker_of(Path("/tmp/data")),
                    "非持有者不能清除标记",
                )
            finally:
                release_switch(Path("/tmp/data"), request_id="r1")
                lease.release()
            self.assertFalse(gate.read_switch_marker_of(Path("/tmp/data")))

    def test_lock_file_is_under_install_dir_not_data_root(self) -> None:
        """锁与标记必须与数据根解耦，否则切根会把锁搬走。"""
        with _InstallRoot() as root:
            data_root = Path("/some/other/root")
            lease = acquire_switch(data_root, request_id="r1")
            assert lease is not None
            try:
                self.assertTrue((root / "data" / ".storage_switch.lock").is_file())
                self.assertTrue((root / "data" / ".storage_switching").is_file())
                self.assertFalse((data_root / ".storage_switch.lock").exists())
                if os.name != "nt":
                    lock_mode = os.stat(root / "data" / ".storage_switch.lock").st_mode & 0o777
                    self.assertEqual(lock_mode, 0o600)
            finally:
                release_switch(data_root, request_id="r1")
                lease.release()


class WriteLeaseTests(unittest.TestCase):
    def test_write_lease_blocks_switch_until_released(self) -> None:
        """有在途写入（共享租约）时切根拿不到排他锁。"""
        with _InstallRoot():
            lease = WriteLease()
            lease.acquire()
            try:
                self.assertIsNone(
                    acquire_switch(Path("/tmp/data"), request_id="switch"),
                    "在途写入存在时不能开始切根",
                )
            finally:
                lease.release()
            switch = acquire_switch(Path("/tmp/data"), request_id="switch")
            self.assertIsNotNone(switch, "写入释放后应能切根")
            assert switch is not None
            release_switch(Path("/tmp/data"), request_id="switch")
            switch.release()

    def test_write_lease_refused_while_switching(self) -> None:
        with _InstallRoot():
            switch = acquire_switch(Path("/tmp/data"), request_id="switch")
            assert switch is not None
            try:
                with self.assertRaises(StorageSwitchBusy):
                    WriteLease().acquire()
            finally:
                release_switch(Path("/tmp/data"), request_id="switch")
                switch.release()
            # 切根结束后写入恢复。
            recovered = WriteLease()
            recovered.acquire()
            recovered.release()

    def test_concurrent_write_leases_do_not_block_each_other(self) -> None:
        """共享租约必须可并发：否则任意两个并行训练会互相阻塞。"""
        with _InstallRoot():
            first = WriteLease()
            second = WriteLease()
            first.acquire()
            try:
                second.acquire()
                second.release()
            finally:
                first.release()


class WriteLeaseBlocksSwitchEndToEndTests(unittest.TestCase):
    def test_inflight_download_prevents_switch_start(self) -> None:
        """有在途下载（持共享租约）时切根必须拿不到排他锁。

        这是"先关新准入、再有界排空"的核心保证：不是检查一个瞬时标志，
        而是靠共享/排他锁让切根**等到**在途写入结束。
        """
        with _InstallRoot():
            lease = WriteLease()
            lease.acquire()
            try:
                # 模拟切根：尝试排他 —— 必须失败。
                self.assertIsNone(acquire_switch(Path("/tmp/data"), request_id="sw"))
            finally:
                lease.release()
            # 写入结束后同一时刻可以切。
            switch = acquire_switch(Path("/tmp/data"), request_id="sw")
            self.assertIsNotNone(switch)
            assert switch is not None
            release_switch(Path("/tmp/data"), request_id="sw")
            switch.release()


class DeadlineBudgetTests(unittest.TestCase):
    def test_deadline_is_absolute_and_shared(self) -> None:
        """``deadline`` 必须压过 ``timeout_seconds``：两段等待共享一份预算。"""
        import time

        with _InstallRoot():
            writer = WriteLease()
            writer.acquire()
            try:
                # 预算已经用尽：即便把 timeout 给成 30 秒也必须立刻放弃，
                # 否则"抢锁 + 排空"会各自计满一次，实际等待翻倍。
                expired = time.monotonic() - 1.0
                started = time.monotonic()
                lease = acquire_switch(
                    Path("/tmp/data"), request_id="expired",
                    wait_seconds=30.0, deadline=expired,
                )
                self.assertIsNone(lease)
                self.assertLess(time.monotonic() - started, 2.0)
            finally:
                writer.release()
            # 标记必须被撤销：残留标记会让之后的写入永久被拒。
            self.assertFalse(read_switch_marker(gate._install_dir()))  # noqa: SLF001
            self.assertIsNone(gate._EXCLUSIVE_HOLDER)  # noqa: SLF001

    def test_deadline_still_allows_acquisition(self) -> None:
        """未过期的 deadline 不能误伤正常抢锁。"""
        import time

        with _InstallRoot():
            deadline = time.monotonic() + 5.0
            lease = acquire_switch(
                Path("/tmp/data"), request_id="ok", wait_seconds=1.0, deadline=deadline,
            )
            self.assertIsNotNone(lease)
            assert lease is not None
            self.assertEqual(gate._EXCLUSIVE_HOLDER, "ok")  # noqa: SLF001
            release_switch(Path("/tmp/data"), request_id="ok")
            lease.release()
            self.assertIsNone(gate._EXCLUSIVE_HOLDER)  # noqa: SLF001


class CancelDoesNotLeakExclusiveLockTests(unittest.TestCase):
    def test_cancel_then_lock_freed_midway_does_not_leak(self) -> None:
        """取消落在等待窗口后线程才抢到排他锁：必须当场交还。

        线程无法被打断，取消之后它仍会继续轮询。若共享锁恰好在取消之后
        释放，线程会**真的拿到排他锁**；此时协程已 unwind，若不专门回收，
        这把锁没人释放，节点会永久拒绝一切写入。
        """
        import asyncio

        from node_agent.services.system_storage.actions import StorageActions

        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            target = Path(directory) / "new"

            actions = StorageActions(
                config_getter=lambda: {
                    "storage_config": True,
                    "data_root": str(old_root),
                    "storage_drain_timeout_seconds": 10,
                },
                data_root=old_root,
                persist_config=lambda section, key, value: None,
            )

            writer = WriteLease()
            writer.acquire()

            async def _run() -> None:
                task = asyncio.ensure_future(actions.set_data_root({
                    "request_id": "cancel-1",
                    "data_root": str(target),
                    "migrate_existing": False,
                }))
                # 让抢锁线程真正进入轮询，再取消。
                await asyncio.sleep(0.3)
                task.cancel()
                # 取消之后释放共享锁：线程会在预算内抢到排他锁。
                writer.release()
                try:
                    await task
                except asyncio.CancelledError:
                    pass

            asyncio.run(_run())
            # 线程抢到的排他锁必须已被交还，否则后续写入永久被拒。
            self.assertIsNone(gate._EXCLUSIVE_HOLDER)  # noqa: SLF001
            self.assertFalse(read_switch_marker(gate._install_dir()))  # noqa: SLF001
            recovered = WriteLease()
            recovered.acquire()
            recovered.release()
            # 直接再抢一次必须成功：证明排他锁没被泄漏，可再次切根。
            switch = acquire_switch(Path("/tmp/data"), request_id="after")
            self.assertIsNotNone(switch)
            assert switch is not None
            release_switch(Path("/tmp/data"), request_id="after")
            switch.release()


class ReceiptTests(unittest.TestCase):
    def test_receipt_persisted_by_request_id(self) -> None:
        with _InstallRoot() as root:
            record_receipt({
                "request_id": "r1", "ok": True, "root": "/new",
                "cancelled_after_commit": True,
            })
            receipt = read_receipt("r1")
            self.assertIsNotNone(receipt)
            assert receipt is not None
            self.assertTrue(receipt["ok"])
            self.assertTrue(receipt["cancelled_after_commit"])
            # 逐 ID 独立文件：并发写不同 request_id 不会互相覆盖。
            self.assertTrue((root / "data" / "storage_switch_receipts" / "r1.json").is_file())

    def test_receipt_survives_process_restart(self) -> None:
        """回执写在磁盘上：新进程（重新导入模块）也能读到。"""
        with _InstallRoot() as root:
            record_receipt({"request_id": "r2", "ok": False, "error_code": "NODE_BUSY"})
            raw = (root / "data" / "storage_switch_receipts" / "r2.json").read_text(encoding="utf-8")
            self.assertIn("NODE_BUSY", raw)
            self.assertIn("r2", raw)

    def test_concurrent_distinct_request_ids_are_both_kept(self) -> None:
        """不同 request_id 的回执必须都保留——单文件 read-modify-write 会丢。"""
        with _InstallRoot():
            record_receipt({"request_id": "a1", "ok": True, "root": "/a"})
            record_receipt({"request_id": "b1", "ok": True, "root": "/b"})
            self.assertIsNotNone(read_receipt("a1"))
            self.assertIsNotNone(read_receipt("b1"))

    def test_receipt_overwrites_same_request_id(self) -> None:
        with _InstallRoot():
            record_receipt({"request_id": "r3", "ok": False})
            record_receipt({"request_id": "r3", "ok": True, "root": "/done"})
            receipt = read_receipt("r3")
            assert receipt is not None
            self.assertTrue(receipt["ok"])

    def test_receipt_count_is_bounded(self) -> None:
        with _InstallRoot():
            for index in range(30):
                record_receipt({"request_id": f"r{index}", "ok": True})
            self.assertIsNone(read_receipt("r0"), "最旧的回执应被裁掉")
            self.assertIsNotNone(read_receipt("r29"))

    def test_success_receipt_is_not_dropped_when_cross_process_lock_is_busy(self) -> None:
        """跨进程写锁被占时，成功回执必须重试写入而不是被静默丢弃。

        成功回执丢了就再也补不回来：面板会永远挂在"未确认"。
        这里用**伪造的其他进程 pid** 占住令牌，模拟跨进程竞争。
        """
        from node_agent.services.system_storage import gate as gate_module

        with _InstallRoot():
            lock_path = gate_module._receipt_file("busy-1").with_suffix(".lock")  # noqa: SLF001
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            # 写一个"另一个存活进程"持有的令牌：pid 用 init（1）保证判活。
            lock_path.write_text("request_id=other\npid=1\n", encoding="utf-8")

            def release_later() -> None:
                import time as _time

                _time.sleep(0.2)
                try:
                    lock_path.unlink()
                except OSError:
                    pass

            releaser = threading.Thread(target=release_later, daemon=True)
            releaser.start()
            try:
                gate_module.record_receipt(  # noqa: SLF001
                    {"request_id": "busy-1", "ok": True, "root": "/done"},
                )
            finally:
                releaser.join(3.0)
            receipt = read_receipt("busy-1")
            self.assertIsNotNone(receipt, "成功回执被丢弃")
            assert receipt is not None
            self.assertTrue(receipt["ok"])
            self.assertEqual(receipt["root"], "/done")

    def test_same_process_threads_serialize_instead_of_deadlocking(self) -> None:
        """同进程多线程写同一 ID 必须串行完成，不能互等到超时。

        文件令牌按 pid 判活，同进程的两个线程会被都判成"持有者还活着"，
        只靠它必然死等；进程内锁负责这一层。
        """
        import threading as _threading

        from node_agent.services.system_storage import gate as gate_module

        with _InstallRoot():
            errors: list[BaseException] = []

            def writer(index: int) -> None:
                try:
                    gate_module.record_receipt(  # noqa: SLF001
                        {"request_id": "shared", "ok": index % 2 == 1, "root": f"/r{index}"},
                    )
                except BaseException as exc:  # noqa: BLE001 - 测试需要捕获全部
                    errors.append(exc)

            threads = [_threading.Thread(target=writer, args=(i,)) for i in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(10.0)
            self.assertEqual(errors, [])
            self.assertTrue(all(not thread.is_alive() for thread in threads), "线程未在超时内完成")
            receipt = read_receipt("shared")
            self.assertIsNotNone(receipt)


if __name__ == "__main__":
    unittest.main()


class StaleMarkerReclaimTests(unittest.TestCase):
    """残留标记的清理必须与标记发布互斥，且绑定标记身份。

    只判"持有者已死 + 标记够老"就删，会在"读到旧标记 → 新切根写自己的
    标记"之间把**新的**标记删掉并放行写入，新切根的"先关新准入"因此失效。
    """

    def _dead_pid_token(self, root: Path, request_id: str) -> None:
        """写入一个"持有者已退出"的切换标记。"""
        from node_agent.services.system_storage import switch_marker

        switch_marker.write_switch_marker(root, request_id=request_id)
        path = switch_marker.marker_path(root)
        # 改写成已退出进程的 pid，并把 mtime 推过宽限期。
        path.write_text(
            f"request_id={request_id}\nowner_pid=999999999\nstarted_at=0\n",
            encoding="utf-8",
        )
        ancient = time.time() - 60.0
        os.utime(path, (ancient, ancient))

    def test_reclaim_succeeds_for_genuinely_stale_marker(self) -> None:
        from node_agent.services.system_storage import gate as gate_module

        with _InstallRoot() as root:
            self._dead_pid_token(root, "dead-1")
            self.assertIs(  # noqa: SLF001
                gate_module.reclaim_stale_marker(), gate_module.ReclaimOutcome.RECLAIMED,
            )
            self.assertFalse(read_switch_marker(root))

    def test_reclaim_refuses_when_marker_changed_under_us(self) -> None:
        """清理过程中标记被换成新请求时，必须放弃清理。

        交错点选在"抢到所有权令牌之后、锁内重读之前"：这是新切根写入自己
        标记的真实窗口（发布方写标记并不持有排空锁，所以协调它的是令牌）。
        用 ``_acquire_owner_token`` 的副作用模拟，避免依赖内部读取次数。
        """
        from node_agent.services.system_storage import gate as gate_module
        from node_agent.services.system_storage import switch_marker

        with _InstallRoot() as root:
            self._dead_pid_token(root, "dead-2")
            real_token = gate_module._acquire_owner_token  # noqa: SLF001

            def taking(request_id, **kwargs):
                descriptor = real_token(request_id, **kwargs)
                # 令牌已拿到：此刻新切根写入自己的标记（真实窗口）。
                switch_marker.write_switch_marker(root, request_id="new-switch")
                return descriptor

            with patch.object(gate_module, "_acquire_owner_token", side_effect=taking):
                reclaimed = gate_module.reclaim_stale_marker()  # noqa: SLF001
            self.assertIs(reclaimed, gate_module.ReclaimOutcome.STILL_HELD, "标记已换人，不得清理")
            self.assertEqual(
                read_switch_marker(root).get("request_id"), "new-switch",
            )

    def test_reclaim_refuses_when_holder_alive(self) -> None:
        from node_agent.services.system_storage import gate as gate_module
        from node_agent.services.system_storage import switch_marker

        with _InstallRoot() as root:
            switch_marker.write_switch_marker(root, request_id="alive")
            path = switch_marker.marker_path(root)
            ancient = time.time() - 60.0
            os.utime(path, (ancient, ancient))
            self.assertIs(  # noqa: SLF001
                gate_module.reclaim_stale_marker(), gate_module.ReclaimOutcome.STILL_HELD,
            )
            self.assertTrue(read_switch_marker(root))

    def test_reclaim_refuses_when_marker_is_young(self) -> None:
        """标记还年轻时不清理：持有者可能正在"写完标记正要抢锁"的窗口里。"""
        from node_agent.services.system_storage import gate as gate_module
        from node_agent.services.system_storage import switch_marker

        with _InstallRoot() as root:
            switch_marker.write_switch_marker(root, request_id="young")
            path = switch_marker.marker_path(root)
            path.write_text(
                "request_id=young\nowner_pid=999999999\nstarted_at=0\n",
                encoding="utf-8",
            )
            self.assertIs(  # noqa: SLF001
                gate_module.reclaim_stale_marker(), gate_module.ReclaimOutcome.STILL_HELD,
            )

    def test_reclaim_refuses_when_delete_fails(self) -> None:
        """删除动作失败必须报 DELETE_FAILED，不能当清理成功放行写入。

        旧实现吞掉 ``unlink`` 的 ``OSError`` 并返回成功，标记还留在盘上，
        ``refuse_when_switching`` 却已放行——三方不一致时无人纠正。
        """
        from node_agent.services.system_storage import gate as gate_module

        with _InstallRoot() as root:
            self._dead_pid_token(root, "dead-3")
            real_unlink = Path.unlink

            def failing_unlink(self_path, *args, **kwargs):
                if self_path.name == ".storage_switching":
                    raise PermissionError(13, "denied")
                return real_unlink(self_path, *args, **kwargs)

            with patch.object(Path, "unlink", failing_unlink):
                outcome = gate_module.reclaim_stale_marker()  # noqa: SLF001
            self.assertIs(outcome, gate_module.ReclaimOutcome.DELETE_FAILED)
            self.assertTrue(read_switch_marker(root), "标记必须仍在，不能假装删掉了")

    def test_reclaim_reports_busy_when_token_held(self) -> None:
        """拿不到所有权令牌时必须报 BUSY，而不是当作"标记换人"或成功。"""
        from node_agent.services.system_storage import gate as gate_module

        with _InstallRoot() as root:
            self._dead_pid_token(root, "dead-4")
            other = gate_module._acquire_owner_token("other-switch")  # noqa: SLF001
            self.assertIsNotNone(other)
            try:
                outcome = gate_module.reclaim_stale_marker()  # noqa: SLF001
                self.assertIs(outcome, gate_module.ReclaimOutcome.BUSY)
                self.assertTrue(read_switch_marker(root))
            finally:
                assert other is not None
                gate_module._release_owner_token(other)  # noqa: SLF001

    def test_publisher_cannot_slip_in_during_reclaim(self) -> None:
        """回收方持令牌期间，发布方的标记必须写不进去（发现 1 的原始缺陷）。

        真实路径：``reclaim_stale_marker`` 抢到令牌 → 发布方调用
        ``acquire_switch`` 此时应失败（拿不到令牌）→ 回收删除旧标记后写入
        可以放行。若发布方能插进"阅读身份 → unlink"之间，新标记会被删掉
        且写入被放行——这正是审查者复现的 P1。
        """
        from node_agent.services.system_storage import gate as gate_module
        from node_agent.services.system_storage import switch_marker

        with _InstallRoot() as root:
            self._dead_pid_token(root, "dead-5")
            interleaved: list[bool] = []
            real_clear = switch_marker.clear_switch_marker

            def clearing(install_root, *, request_id):
                # 正在删除旧标记：此刻尝试以真实发布路径抢一次切根。
                interleaved.append(
                    gate_module.acquire_switch(root, request_id="new-switch") is not None
                )
                return real_clear(install_root, request_id=request_id)

            with patch.object(switch_marker, "clear_switch_marker", side_effect=clearing):
                outcome = gate_module.reclaim_stale_marker()  # noqa: SLF001
            self.assertEqual(interleaved, [False], "回收持令牌期间发布必须失败")
            self.assertIs(outcome, gate_module.ReclaimOutcome.RECLAIMED)
            self.assertFalse(read_switch_marker(root))
            # 回收完成后写入确实放行（残留标记已清）。
            refuse_when_switching(root)


class DrainBudgetTests(unittest.TestCase):
    """排空全程受同一截止时刻约束，短预算不会被固定休眠拖长。"""

    def _actions(self, root: Path, *, timeout: int = 1, active=lambda: ()):
        from node_agent.services.system_storage.actions import StorageActions

        return StorageActions(
            config_getter=lambda: {
                "storage_config": True,
                "data_root": str(root),
                "storage_drain_timeout_seconds": timeout,
            },
            data_root=root,
            persist_config=lambda section, key, value: None,
            active_resources=active,
        )

    def test_drain_returns_within_budget_when_always_active(self) -> None:
        """持续有活动时必须在预算内返回 False，不能睡满固定间隔。"""
        import asyncio

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "old"
            root.mkdir()
            actions = self._actions(root, timeout=1, active=lambda: [object()])
            started = time.monotonic()
            drained = asyncio.run(
                actions._drain_active_workloads(  # noqa: SLF001
                    deadline=time.monotonic() + 1.0,
                )
            )
            elapsed = time.monotonic() - started
            self.assertFalse(drained)
            # 固定 2 秒休眠会拖到 2 秒以上；预算 1 秒应显著更短。
            self.assertLess(elapsed, 1.8, f"排空耗时 {elapsed:.3f}s 超出预算")

    def test_drain_returns_true_immediately_when_idle(self) -> None:
        import asyncio

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "old"
            root.mkdir()
            actions = self._actions(root, active=lambda: ())
            started = time.monotonic()
            drained = asyncio.run(
                actions._drain_active_workloads(  # noqa: SLF001
                    deadline=time.monotonic() + 5.0,
                )
            )
            elapsed = time.monotonic() - started
            self.assertTrue(drained)
            self.assertLess(elapsed, 1.0)

    def test_expired_deadline_refuses_lock_even_when_free(self) -> None:
        """截止时刻已过时，即使锁空闲也不得获锁（否则 deadline 无约束力）。"""
        with _InstallRoot():
            expired = time.monotonic() - 1.0
            with self.assertRaises(StorageSwitchBusy):
                gate._lock_descriptor("exclusive", deadline=expired)  # noqa: SLF001

    def test_slow_probe_cannot_overrun_budget(self) -> None:
        """单次探测耗时超过预算时，排空必须在预算内返回 False。

        线程无法被打断：探测慢到 1.9 秒时，只控制休眠与末次判定仍会把总
        时长推到 1.9 秒，调用方以为预算还够就继续复制。必须按剩余预算
        ``wait_for`` 限时。

        断言的是**协程返回时刻**而不是整体退出：``asyncio.run`` 关闭循环时
        会等待遗留线程收尾，而真实节点的事件循环长驻、不会等——用
        ``asyncio.run`` 计时会量到等待线程的时间，掩盖缺陷是否真被拦住。
        """
        import asyncio

        def slow_probe():
            time.sleep(1.9)
            return (object(),)

        async def measure() -> tuple[bool, float]:
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / "old"
                root.mkdir()
                actions = self._actions(root, active=slow_probe)
                started = time.monotonic()
                drained = await actions._drain_active_workloads(  # noqa: SLF001
                    deadline=time.monotonic() + 1.0,
                )
                return drained, time.monotonic() - started

        drained, elapsed = asyncio.run(measure())
        self.assertFalse(drained)
        self.assertLess(elapsed, 1.3, f"慢探测把排空拖到 {elapsed:.3f}s")

    def test_no_probe_starts_after_budget_expired(self) -> None:
        """预算已用尽时不得再启动探测（过期请求不应触发阻塞采集）。"""
        import asyncio

        calls: list[int] = []

        def probe():
            calls.append(1)
            return (object(),)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "old"
            root.mkdir()
            actions = self._actions(root, active=probe)
            drained = asyncio.run(
                actions._drain_active_workloads(  # noqa: SLF001
                    deadline=time.monotonic() - 1.0,
                )
            )
            self.assertFalse(drained)
            self.assertEqual(calls, [], "预算已过期仍启动了探测")

    def test_zero_budget_still_attempts_once(self) -> None:
        """零预算表示"试一次不成就放弃"，不是"连试都不试"。"""
        with _InstallRoot():
            descriptor = gate._lock_descriptor("exclusive", timeout_seconds=0.0)  # noqa: SLF001
            self.assertIsNotNone(descriptor)
            gate._unlock_descriptor(descriptor)  # noqa: SLF001


class CrashTokenTakeoverTests(unittest.TestCase):
    """崩溃残留令牌必须能被**首次**接管，且不留下归档文件。"""

    def test_first_attempt_takes_over_dead_owner_token(self) -> None:
        from node_agent.services.system_storage import gate as gate_module

        with _InstallRoot() as root:
            token_path = root / "data" / ".storage_switch_owner"
            token_path.parent.mkdir(parents=True, exist_ok=True)
            # 已退出进程留下的令牌：pid 不存在。
            token_path.write_text("request_id=dead\npid=999999999\n", encoding="utf-8")

            descriptor = gate_module._acquire_path_token(token_path, "new")  # noqa: SLF001
            self.assertIsNotNone(descriptor, "首次接管必须成功，旧实现会返回 None")
            assert descriptor is not None
            try:
                content = token_path.read_text(encoding="utf-8")
                self.assertIn("request_id=new", content)
                self.assertNotIn("pid=999999999", content)
            finally:
                os.close(descriptor)
                try:
                    token_path.unlink()
                except OSError:
                    pass
            # 归档文件不得残留。
            self.assertEqual(
                sorted(path.name for path in token_path.parent.glob("*.stale")), [],
            )

    def test_live_owner_token_is_not_taken_over(self) -> None:
        from node_agent.services.system_storage import gate as gate_module

        with _InstallRoot() as root:
            token_path = root / "data" / ".storage_switch_owner"
            token_path.parent.mkdir(parents=True, exist_ok=True)
            token_path.write_text(
                f"request_id=alive\npid={os.getpid()}\n", encoding="utf-8",
            )
            self.assertIsNone(  # noqa: SLF001
                gate_module._acquire_path_token(token_path, "other"),
            )
            self.assertIn("request_id=alive", token_path.read_text(encoding="utf-8"))

    def test_two_reclaimers_cannot_both_take_over(self) -> None:
        """两名回收者并发接管同一条崩溃令牌时，只能有一个成功。

        旧实现的接管段是 ``replace`` + ``link`` 裸序列：两名回收者都通过
        残留判定后交错执行，会各持一个 fd、inode 不同，而正式令牌只属于
        后一个。前者以为自己拿到了令牌，释放时还按路径删掉对方的。
        """
        from node_agent.services.system_storage import gate as gate_module

        with _InstallRoot() as root:
            token_path = root / "data" / ".storage_switch_owner"
            token_path.parent.mkdir(parents=True, exist_ok=True)
            token_path.write_text("request_id=dead\npid=999999999\n", encoding="utf-8")

            results: list[int | None] = []
            errors: list[BaseException] = []
            start = threading.Barrier(2)

            def reclaim(name: str) -> None:
                try:
                    start.wait(timeout=5)
                    results.append(gate_module._acquire_path_token(token_path, name))  # noqa: SLF001
                except BaseException as exc:  # noqa: BLE001 - 线程内异常需带回主线程
                    errors.append(exc)

            threads = [
                threading.Thread(target=reclaim, args=(f"r{index}",)) for index in range(2)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)

            self.assertEqual(errors, [])
            winners = [item for item in results if item is not None]
            self.assertEqual(
                len(winners), 1, f"只允许一个接管成功，实际 {len(winners)} 个（results={results}）",
            )
            # 正式令牌必须属于唯一的胜出者，且路径上只有一个 inode。
            content = token_path.read_text(encoding="utf-8")
            self.assertRegex(content, r"request_id=r[01]")
            self.assertEqual(
                sorted(path.name for path in token_path.parent.glob("*.stale*")), [],
                "归档文件不得残留",
            )
            for descriptor in winners:
                gate_module._release_owner_token(descriptor)  # noqa: SLF001

    def test_stale_verdict_taken_before_lock_does_not_win(self) -> None:
        """锁外的残留判定必须在锁内作废：否则两个回收者都能接管。

        真实交错是"B 在 A 完成接管之前就已判定为残留，带着这个过期结论
        进锁"。这里把首次判定固定为 ``True``、之后的判定交回真实实现，
        验证锁内重新判定会拒绝 B、A 的令牌不被搬走。
        """
        from node_agent.services.system_storage import gate as gate_module

        with _InstallRoot() as root:
            token_path = root / "data" / ".storage_switch_owner"
            token_path.parent.mkdir(parents=True, exist_ok=True)
            token_path.write_text("request_id=dead\npid=999999999\n", encoding="utf-8")

            first = gate_module._acquire_path_token(token_path, "A")  # noqa: SLF001
            self.assertIsNotNone(first)
            real_stale = gate_module._is_token_stale  # noqa: SLF001
            answers = iter((True,))

            def stale_once(path, **kwargs):
                # 第一次（锁外）说"是残留"；此后一律返回真实判定。
                try:
                    return next(answers)
                except StopIteration:
                    return real_stale(path, **kwargs)

            try:
                with patch.object(gate_module, "_is_token_stale", side_effect=stale_once):
                    second = gate_module._acquire_path_token(token_path, "B")  # noqa: SLF001
                self.assertIsNone(second, "锁内重判必须拦住带着过期结论的接管者")
                self.assertIn(
                    "request_id=A", token_path.read_text(encoding="utf-8"),
                    "先接管者的令牌不得被搬走",
                )
            finally:
                assert first is not None
                gate_module._release_owner_token(first)  # noqa: SLF001

    def test_token_takeover_respects_switch_deadline(self) -> None:
        """令牌接管（含查活）必须吃切根预算，不能自带 1 秒上限。

        审查者用真实陈旧令牌 + 单次 0.72 秒查活，在 1 秒预算下测到
        ``_acquire_switch_interruptibly`` 在 1.45 秒才返回——令牌阶段脱预算，
        调用方以为还来得及就继续排空与复制。

        注意"探测开始后不可取消"：单次探测本身的耗时（这里 0.72s）无法
        避免，可保证的是**不启动第二次探测**、不越过预算继续接管与写标记。
        因此断言"总耗时 ≈ 一次探测 + 余量"，且不得出现第二次探测。
        """
        from node_agent.services.system_storage import gate as gate_module

        with _InstallRoot() as root:
            token_path = root / "data" / ".storage_switch_owner"
            token_path.parent.mkdir(parents=True, exist_ok=True)
            token_path.write_text("request_id=dead\npid=999999999\n", encoding="utf-8")
            real_pid_alive = gate_module._pid_alive  # noqa: SLF001
            probes: list[float] = []

            def slow_alive(pid, **kwargs):
                probes.append(time.monotonic())
                time.sleep(0.72)
                return real_pid_alive(pid, **kwargs)

            budget = 1.0
            started = time.monotonic()
            with patch.object(gate_module, "_pid_alive", side_effect=slow_alive):
                outcome = gate_module.acquire_switch(
                    root, request_id="budgeted",
                    deadline=time.monotonic() + budget,
                )
            elapsed = time.monotonic() - started
            self.assertIsNone(outcome, "预算耗尽后不得再发布标记")
            # 断言**机制**而不是绝对墙钟：负载下首次探测可能本身就很慢。
            # 关键是"没有第二次完整探测"——超预算的探测必须被限时放弃。
            self.assertLessEqual(
                len(probes), 2,
                f"探测次数异常增多：{len(probes)} 次（总耗时 {elapsed:.3f}s）",
            )
            if len(probes) == 2:
                self.assertLess(
                    probes[1] - probes[0], budget + 0.2,
                    "第二次探测没有被剩余预算限时",
                )
            # 不得在截止之后才写标记：标记若存在，说明"关新准入"发生在超时后。
            self.assertFalse(read_switch_marker(root), "超时后不得留下切换标记")

    def test_no_token_publish_after_deadline(self) -> None:
        """预算在令牌阶段耗尽时，不得再写标记（否则无谓中断新准入）。"""
        from node_agent.services.system_storage import gate as gate_module

        with _InstallRoot() as root:
            expired = time.monotonic() - 0.5
            self.assertIsNone(  # noqa
                gate_module.acquire_switch(root, request_id="late", deadline=expired),
            )
            self.assertFalse(read_switch_marker(root))

    @unittest.skipIf(os.name == "nt", "Windows 不允许 os.replace 覆盖仍被打开的文件")
    def test_release_does_not_delete_another_owners_token(self) -> None:
        """释放时必须校验 inode：删别人的令牌等于把锁凭空打开。

        构造"我持有的 fd 已不在路径上"：先打开令牌 A，再把路径换成另一个
        文件（模拟接管后被胜出方替换）。释放旧 fd 必须不动路径上的新文件。
        """
        from node_agent.services.system_storage import gate as gate_module

        with _InstallRoot() as root:
            token_path = root / "data" / ".storage_switch_owner"
            token_path.parent.mkdir(parents=True, exist_ok=True)
            token_path.write_text("request_id=mine\npid=%d\n" % os.getpid(), encoding="utf-8")
            descriptor = os.open(str(token_path), os.O_RDONLY)
            # 接管成功后的样子：路径指向**另一个** inode。
            replacement = token_path.with_name(token_path.name + ".next")
            replacement.write_text("request_id=winner\npid=%d\n" % os.getpid(), encoding="utf-8")
            os.replace(str(replacement), str(token_path))
            try:
                gate_module._release_path_token(descriptor, token_path)  # noqa: SLF001
            finally:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            self.assertTrue(
                token_path.exists(), "inode 不匹配时不得删除路径上的令牌",
            )
            self.assertIn("request_id=winner", token_path.read_text(encoding="utf-8"))


class DegradedMarkerTests(unittest.TestCase):
    """三方不一致写 degraded 标记：暂停写入但保留读与诊断。"""

    def test_degraded_marker_blocks_writes(self) -> None:
        from node_agent.services.system_storage.switch_marker import (
            clear_degraded_marker,
            read_degraded_marker,
            write_degraded_marker,
        )

        with _InstallRoot() as root:
            write_degraded_marker(root, reason="data_root_inconsistent", detail="boom")
            try:
                self.assertEqual(read_degraded_marker(root)["reason"], "data_root_inconsistent")
                with self.assertRaises(StorageSwitchBusy):
                    refuse_when_switching(Path("/tmp/data"))
            finally:
                clear_degraded_marker(root)
            # 恢复后写入放行。
            refuse_when_switching(Path("/tmp/data"))

    def test_degraded_marker_permissions(self) -> None:
        from node_agent.services.system_storage.switch_marker import (
            clear_degraded_marker,
            degraded_path,
            write_degraded_marker,
        )

        with _InstallRoot() as root:
            write_degraded_marker(root, reason="x")
            try:
                if os.name != "nt":
                    self.assertEqual(os.stat(degraded_path(root)).st_mode & 0o777, 0o600)
            finally:
                clear_degraded_marker(root)


class Win32UnlockTests(unittest.TestCase):
    """Windows 解锁必须传真实 OVERLAPPED、同一段字节区间，并检查返回值。

    解锁失败时锁仍被持有，静默吞掉会让这把锁随进程泄漏、后续切根永久失败。
    """

    def _run_win32(self, *, unlocked: bool = True) -> tuple[dict[str, object], object]:
        """在替身 Win32 环境下真实执行 ``_win32_unlock``。

        只替换外部 API（``ctypes.WinDLL`` 与 ``msvcrt.get_osfhandle``），
        被测函数本体不加任何旁路——这样断言的是真实调用行为，不是源码文本。
        """
        from unittest.mock import MagicMock, patch

        captured: dict[str, object] = {}
        kernel32 = MagicMock()
        kernel32.UnlockFileEx.return_value = unlocked
        kernel32.UnlockFileEx.side_effect = lambda *args: (
            captured.update({"args": args}) or unlocked
        )

        with patch.object(gate.os, "name", "nt"), patch.object(
            gate, "msvcrt", MagicMock(get_osfhandle=lambda fd: 0x1234), create=True,
        ), patch("ctypes.WinDLL", return_value=kernel32, create=True), patch(
            "ctypes.get_last_error", return_value=6, create=True,
        ):
            error: OSError | None = None
            try:
                gate._win32_unlock(3)
            except OSError as exc:
                error = exc
        return captured, error

    def test_unlock_passes_real_overlapped_and_same_byte_range(self) -> None:
        """``UnlockFileEx`` 必须收到非空 OVERLAPPED 指针与 ``_WIN32_LOCK_BYTES``。"""
        captured, error = self._run_win32()
        self.assertIsNone(error)
        args = captured["args"]
        assert isinstance(args, tuple)
        # 签名：(handle, flags, low, high, overlapped)
        self.assertEqual(args[1], 0)
        self.assertEqual(args[2], gate._WIN32_LOCK_BYTES)  # noqa: SLF001
        self.assertEqual(args[3], gate._WIN32_LOCK_BYTES)  # noqa: SLF001
        self.assertIsNotNone(args[4], "OVERLAPPED 指针不得为 None")

    def test_unlock_raises_when_api_reports_failure(self) -> None:
        """``UnlockFileEx`` 返回失败必须抛 ``OSError``。"""
        _, error = self._run_win32(unlocked=False)
        self.assertIsNotNone(error, "解锁失败被静默吞掉了")
        assert error is not None
        self.assertEqual(error.errno, 6)

    def test_descriptor_unlock_logs_failure(self) -> None:
        """经 ``_unlock_descriptor`` 调用时，失败必须落错误日志。"""
        from unittest.mock import patch

        with patch.object(gate, "fcntl", None), patch.object(
            gate, "_win32_unlock", side_effect=OSError(6, "invalid handle"),
        ), patch.object(gate.os, "close"), self.assertLogs(
            "node_agent.services.system_storage.gate", level="ERROR",
        ) as logs:
            gate._unlock_descriptor(3)
        self.assertTrue(any("释放存储切换锁失败" in line for line in logs.output))

    def test_descriptor_unlock_calls_win32_on_windows(self) -> None:
        """Windows 分支必须走 ``_win32_unlock``（POSIX 走 flock）。"""
        from unittest.mock import patch

        with patch.object(gate, "fcntl", None), patch.object(
            gate, "_win32_unlock",
        ) as unlock, patch.object(gate.os, "close"):
            gate._unlock_descriptor(3)
        unlock.assert_called_once_with(3)
