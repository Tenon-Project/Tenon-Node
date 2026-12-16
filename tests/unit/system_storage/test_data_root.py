"""数据根目录切换、配额与工作区回收测试。"""
from __future__ import annotations

import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from node_agent.services.system_storage.data_root import (
    DataRootError,
    DataRootManager,
    QuotaGuard,
    WorkspaceReclaimer,
    validate_data_root,
)


def _make_tree(root: Path, scope: str, resource: str, *, files: int = 1, size: int = 1024) -> Path:
    """造一个 ``<root>/<scope>/<resource>`` 目录并写入若干字节。"""
    directory = root / scope / resource
    directory.mkdir(parents=True, exist_ok=True)
    for index in range(files):
        (directory / f"file{index}.bin").write_bytes(b"x" * size)
    return directory


class ValidateDataRootTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "POSIX 绝对路径语义")
    def test_absolute_path_accepted_and_trailing_slash_trimmed(self) -> None:
        self.assertEqual(validate_data_root("/data/sm-runtime/"), "/data/sm-runtime")

    def test_relative_and_root_rejected(self) -> None:
        for value in ("", "data/plugin_runtime", "/", "/data/../etc", "/data/\x00x"):
            with self.subTest(value=value):
                with self.assertRaises(DataRootError):
                    validate_data_root(value)

    def test_windows_drive_path_accepted_on_windows_only(self) -> None:
        """盘符路径只在该节点是 Windows 时接受；POSIX 节点必须拒绝。

        跨平台路径在 Linux 上会被当成相对名，在节点工作目录下建出一个名为
        ``C:`` 的目录，运维完全预期不到数据落在哪里。
        """
        if os.name == "posix":
            for value in ("D:\\sm\\runtime", "D:/sm/runtime"):
                with self.subTest(value=value):
                    with self.assertRaises(DataRootError):
                        validate_data_root(value)
        else:  # pragma: no cover - 仅 Windows
            self.assertEqual(validate_data_root("D:\\sm\\runtime"), "D:\\sm\\runtime")

    def test_unc_path_requires_subdirectory(self) -> None:
        """UNC 共享根本身被拒；带子目录的 UNC 在 POSIX 上同样被拒。"""
        with self.assertRaises(DataRootError):
            validate_data_root("\\\\server\\share")
        if os.name != "posix":  # pragma: no cover - 仅 Windows
            self.assertEqual(
                validate_data_root("\\\\server\\share\\rt"), "\\\\server\\share\\rt",
            )

    def test_windows_drive_root_rejected(self) -> None:
        for value in ("C:\\", "C:/", "c:"):
            with self.subTest(value=value):
                with self.assertRaises(DataRootError):
                    validate_data_root(value)

    def test_root_aliases_rejected_after_normalization(self) -> None:
        """``/./`` 这类别名文本上不是根，规范化后就是根。"""
        for value in ("/./", "//", "/.", "/.//."):
            with self.subTest(value=value):
                with self.assertRaises(DataRootError):
                    validate_data_root(value)

    @unittest.skipIf(os.name == "nt", "POSIX 绝对路径语义")
    def test_normal_subdirectory_still_accepted(self) -> None:
        """正常子目录不能被误伤：``/mnt/data``、``/mnt`` 都应通过。"""
        self.assertEqual(validate_data_root("/mnt/data"), "/mnt/data")
        self.assertEqual(validate_data_root("/mnt"), "/mnt")

    def test_unc_share_root_alias_rejected(self) -> None:
        """``\\\\server\\share\\.`` 文本上 3 段，规范化后等于共享根。"""
        for value in ("\\\\server\\share", "\\\\server\\share\\.", "\\\\server\\share\\\\"):
            with self.subTest(value=value):
                with self.assertRaises(DataRootError):
                    validate_data_root(value)

    def test_overlapping_target_rejected(self) -> None:
        """目标与当前根重合或互为父子时拒绝，避免复制到自身。"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            root.mkdir()
            manager = DataRootManager(current_root=root)
            for target in (root / "nested", root.parent):
                with self.subTest(target=str(target)):
                    with self.assertRaises(DataRootError) as ctx:
                        manager.switch(str(target), migrate_existing=True)
                    self.assertEqual(ctx.exception.code, "overlapping_root")

    def test_overlong_path_rejected(self) -> None:
        with self.assertRaises(DataRootError):
            validate_data_root("/" + "a" * 600)


class DataRootSwitchTests(unittest.TestCase):
    def test_switch_without_migration_keeps_old_data(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            _make_tree(old_root, "cache", "res1")
            manager = DataRootManager(current_root=old_root)
            result = manager.switch(str(Path(directory) / "new"), migrate_existing=False)
            self.assertTrue(result["changed"])
            self.assertFalse(result["migrated"])
            self.assertTrue((old_root / "cache" / "res1").exists())
            self.assertTrue((Path(directory) / "new").is_dir())

    def test_switch_with_migration_copies_data_and_verifies_scopes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            workload = _make_tree(old_root, "workload", "job1", files=3)
            manager = DataRootManager(current_root=old_root)
            target = Path(directory) / "new"
            result = manager.switch(
                str(target),
                migrate_existing=True,
                expected_paths=(workload,),
            )
            self.assertTrue(result["migrated"])
            self.assertGreater(result["copied_bytes"], 0)
            self.assertTrue((target / "workload" / "job1" / "file0.bin").exists())

    def test_migration_failure_removes_partial_target(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            _make_tree(old_root, "workload", "job1")
            target = Path(directory) / "new"

            def failing_copy(source: Path, destination: Path) -> None:
                raise OSError("disk full")

            manager = DataRootManager(current_root=old_root, copy_tree=failing_copy)
            with self.assertRaises(DataRootError) as ctx:
                manager.switch(str(target), migrate_existing=True)
            self.assertEqual(ctx.exception.code, "migration_failed")
            self.assertFalse(target.exists())
            self.assertEqual(manager.current_root, old_root)

    def test_rollback_keeps_targets_preexisting_empty_entries(self) -> None:
        """回滚只删本轮复制的条目，不能删目标原本就有的空文件与空目录。"""
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            _make_tree(old_root, "workload", "job1")
            target = Path(directory) / "new"
            target.mkdir()
            (target / "keep-empty").mkdir()
            (target / "keep.txt").write_bytes(b"")

            def partial_copy(source: Path, destination: Path) -> None:
                # 先写一条"本轮新增"的内容，再失败：模拟复制到一半中断。
                (destination / "copied").mkdir()
                (destination / "copied" / "file.bin").write_bytes(b"x" * 16)
                raise OSError("disk full")

            manager = DataRootManager(current_root=old_root, copy_tree=partial_copy)
            with self.assertRaises(DataRootError):
                manager.switch(str(target), migrate_existing=True)
            self.assertTrue((target / "keep-empty").is_dir())
            self.assertTrue((target / "keep.txt").exists())
            self.assertFalse((target / "copied").exists())

    def test_retry_after_failure_succeeds_on_same_target(self) -> None:
        """失败残留不得让同一目标的下一次重试报 target_not_empty。"""
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            _make_tree(old_root, "workload", "job1")
            target = Path(directory) / "new"
            target.mkdir()

            calls = {"count": 0}

            def flaky_copy(source: Path, destination: Path) -> None:
                calls["count"] += 1
                if calls["count"] == 1:
                    (destination / "partial.bin").write_bytes(b"y" * 4096)
                    raise OSError("disk full")
                shutil.copytree(source, destination, dirs_exist_ok=True, symlinks=True)

            manager = DataRootManager(current_root=old_root, copy_tree=flaky_copy)
            with self.assertRaises(DataRootError):
                manager.switch(str(target), migrate_existing=True)
            result = manager.switch(str(target), migrate_existing=True)
            self.assertTrue(result["changed"])
            self.assertTrue((target / "workload" / "job1").is_dir())

    def test_rollback_restores_overwritten_file_content(self) -> None:
        """回滚必须还原被覆盖同名文件的**内容**，不只是保留路径。

        只记路径的做法会让 ``copy2`` 覆盖目标原有文件后回滚时"路径还在、
        内容已被源根污染"，等于用新数据改写了用户原本的目录。
        """
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            (old_root / "same.txt").write_bytes(b"source-content")
            target = Path(directory) / "new"
            target.mkdir()
            (target / "same.txt").write_bytes(b"")

            def failing_copy(source: Path, destination: Path) -> None:
                (destination / "same.txt").write_bytes(b"source-content")
                raise OSError("disk full")

            manager = DataRootManager(current_root=old_root, copy_tree=failing_copy)
            with self.assertRaises(DataRootError):
                manager.switch(str(target), migrate_existing=True)
            self.assertEqual((target / "same.txt").read_bytes(), b"")

    def test_uncommitted_switch_can_be_rolled_back(self) -> None:
        """复制成功后不 commit，rollback 必须清空目标，让重试不被残留阻断。"""
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            _make_tree(old_root, "workload", "job1")
            target = Path(directory) / "new"
            target.mkdir()

            manager = DataRootManager(current_root=old_root)
            manager.switch(str(target), migrate_existing=True)
            self.assertTrue(manager.current_root == target)
            self.assertTrue((target / "workload" / "job1").exists())

            manager.rollback()
            self.assertEqual(manager.current_root, old_root)
            self.assertFalse(target.exists() and any(target.iterdir()))

            # 回滚后同一目标可再次迁移。
            result = manager.switch(str(target), migrate_existing=True)
            self.assertTrue(result["changed"])
            self.assertTrue((target / "workload" / "job1").exists())

    def test_commit_keeps_target_content(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            _make_tree(old_root, "workload", "job1")
            target = Path(directory) / "new"
            manager = DataRootManager(current_root=old_root)
            manager.switch(str(target), migrate_existing=True)
            manager.commit()
            self.assertEqual(manager.current_root, target)
            self.assertTrue((target / "workload" / "job1").exists())
            manager.rollback()  # commit 之后 rollback 应是空操作
            self.assertEqual(manager.current_root, target)
            self.assertTrue((target / "workload" / "job1").exists())

    def test_committed_flag_reflects_real_state(self) -> None:
        """``committed`` 必须反映真实提交状态，供取消路径判定。"""
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            target = Path(directory) / "new"
            manager = DataRootManager(current_root=old_root)
            self.assertFalse(manager.committed)
            manager.switch(str(target), migrate_existing=False)
            self.assertFalse(manager.committed)  # 已切换但未确认
            manager.commit()
            self.assertTrue(manager.committed)
            # 回滚之后不能再报已提交。
            manager2 = DataRootManager(current_root=old_root)
            manager2.switch(str(Path(directory) / "n2"), migrate_existing=False)
            manager2.rollback()
            self.assertFalse(manager2.committed)

    def test_backup_kept_when_restore_fails(self) -> None:
        """还原失败时必须保留备份目录：那是用户原有数据的唯一副本。"""
        from unittest.mock import patch

        from node_agent.services.system_storage.data_root import _restore_backup

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "new"
            target.mkdir()
            (target / "copied.bin").write_bytes(b"x" * 32)
            backup = Path(directory) / ".new.rollback.test"
            backup.mkdir()
            (backup / "precious.txt").write_bytes(b"user data")

            # 让 os.replace 在还原备份条目时失败。
            real_replace = os.replace

            def failing_replace(src, dst):
                if Path(src).parent == backup:
                    raise OSError("cross-device")
                return real_replace(src, dst)

            with patch("node_agent.services.system_storage.data_root.os.replace", side_effect=failing_replace):
                _restore_backup(target, backup)

            self.assertTrue(backup.is_dir(), "备份目录必须在还原失败时保留")
            self.assertTrue((backup / "precious.txt").exists())

    def test_uncommitted_non_migrating_switch_keeps_target_intact(self) -> None:
        """不迁移的切根被回滚时，预先存在的目标目录**不能**被删。

        这是数据丢失级回归：``backup`` 为 None 曾被一律当成"目标由本次创建"
        而整目录 rmtree，把用户的既有数据抹掉。
        """
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            target = Path(directory) / "new"
            target.mkdir()
            (target / "user-data.txt").write_bytes(b"precious")

            manager = DataRootManager(current_root=old_root)
            manager.switch(str(target), migrate_existing=False)
            manager.rollback()

            self.assertTrue(target.is_dir(), "目标目录不能消失")
            self.assertTrue((target / "user-data.txt").exists(), "既有数据不能丢失")
            self.assertEqual(manager.current_root, old_root)

    def test_uncommitted_migrating_switch_clears_only_copied_content(self) -> None:
        """迁移到的空目录回滚后变回空目录，不能整目录删掉。"""
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            _make_tree(old_root, "workload", "job1")
            target = Path(directory) / "new"
            target.mkdir()

            manager = DataRootManager(current_root=old_root)
            manager.switch(str(target), migrate_existing=True)
            manager.rollback()

            self.assertTrue(target.is_dir(), "预先存在的目标目录必须保留")
            self.assertEqual(list(target.iterdir()), [], "本轮复制的内容必须清空")
            self.assertEqual(manager.current_root, old_root)

    def test_same_root_switch_reports_success(self) -> None:
        """目标等于当前根的幂等重投必须成功，不能报"切换未完成"。"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            root.mkdir()
            manager = DataRootManager(current_root=root)
            result = manager.switch(str(root), migrate_existing=False)
            self.assertFalse(result["changed"])
            # switch 未发生，committed 应为假——但调用方据 changed 判定成功。
            self.assertFalse(manager.committed)

    def test_missing_expected_scope_aborts_migration(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            manager = DataRootManager(current_root=old_root, copy_tree=lambda src, dst: None)
            missing = old_root / "workload" / "ghost"
            with self.assertRaises(DataRootError) as ctx:
                manager.switch(str(Path(directory) / "new"), migrate_existing=True, expected_paths=(missing,))
            self.assertEqual(ctx.exception.code, "migration_incomplete")

    def test_switch_to_same_root_is_noop(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            root.mkdir()
            manager = DataRootManager(current_root=root)
            result = manager.switch(str(root), migrate_existing=False)
            self.assertFalse(result["changed"])

    def test_target_that_is_a_file_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            root.mkdir()
            blocker = Path(directory) / "blocker"
            blocker.write_text("x", encoding="utf-8")
            manager = DataRootManager(current_root=root)
            with self.assertRaises(DataRootError) as ctx:
                manager.switch(str(blocker), migrate_existing=False)
            self.assertEqual(ctx.exception.code, "invalid_target")


class ReclaimerTests(unittest.TestCase):
    def _aged(self, path: Path, seconds: float) -> None:
        """把目录 mtime 回拨到指定秒数之前。"""
        when = time.time() - seconds
        os.utime(path, (when, when))

    def test_expired_workload_removed_and_freed_bytes_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expired = _make_tree(root, "workload", "old-job", files=2, size=2048)
            self._aged(expired, 2 * 86400)
            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            report = reclaimer.reclaim()
            self.assertEqual(report.removed, 1)
            self.assertEqual(report.freed_bytes, 4096)
            self.assertFalse(expired.exists())

    def test_fresh_directory_kept(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fresh = _make_tree(root, "workload", "new-job")
            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            report = reclaimer.reclaim()
            self.assertEqual(report.removed, 0)
            self.assertTrue(fresh.exists())

    def test_active_resource_never_removed_even_when_expired(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            running = _make_tree(root, "workload", "running-job")
            self._aged(running, 10 * 86400)
            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: ("running-job",),
                leased_resources=lambda: (),
                ttl_seconds={"workload": 1},
            )
            report = reclaimer.reclaim()
            self.assertEqual(report.removed, 0)
            self.assertEqual(report.skipped_active, 1)
            self.assertTrue(running.exists())

    def test_retained_requires_lease_release(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leased = _make_tree(root, "retained", "artifact")
            self._aged(leased, 100 * 86400)
            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: ("artifact",),
                ttl_seconds={"retained": 1},
            )
            report = reclaimer.reclaim()
            self.assertEqual(report.removed, 0)
            self.assertEqual(report.skipped_lease, 1)
            self.assertTrue(leased.exists())

    def test_symlink_inside_scope_is_not_followed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            outside = Path(directory) / "outside"
            outside.mkdir()
            (outside / "keep.txt").write_text("keep", encoding="utf-8")
            scope = root / "cache"
            scope.mkdir()
            link = scope / "link"
            link.symlink_to(outside)
            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),
                ttl_seconds={"cache": 0},
            )
            reclaimer.reclaim()
            self.assertTrue((outside / "keep.txt").exists())

    def test_cache_reclaimed_before_retained_under_pressure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache = _make_tree(root, "cache", "c1")
            retained = _make_tree(root, "retained", "r1")
            self._aged(cache, 2 * 86400)
            self._aged(retained, 2 * 86400)
            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),
                ttl_seconds={"cache": 3600, "retained": 30 * 86400},
            )
            report = reclaimer.reclaim(min_free_percent=99)
            self.assertFalse(cache.exists())
            self.assertTrue(retained.exists())
            self.assertEqual(report.removed, 1)


class QuotaGuardTests(unittest.TestCase):
    def test_quota_exceeded_rejects_write(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _make_tree(root, "workload", "job", files=2, size=4096)
            guard = QuotaGuard(root=root, quota_bytes=1000, min_free_percent=0)
            decision = guard.check(0)
            self.assertFalse(decision["allowed"])
            self.assertEqual(decision["reason"], "quota_exceeded")

    def test_within_quota_allows_write(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _make_tree(root, "workload", "job", files=1, size=16)
            guard = QuotaGuard(root=root, quota_bytes=10 * 1024 * 1024, min_free_percent=0)
            decision = guard.check(0)
            self.assertTrue(decision["allowed"])

    def test_zero_quota_means_unlimited(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _make_tree(root, "workload", "job", files=1, size=16)
            guard = QuotaGuard(root=root, quota_bytes=0, min_free_percent=0)
            self.assertTrue(guard.check(10 * 1024 * 1024 * 1024)["allowed"])

    def test_low_disk_space_rejects_write(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            guard = QuotaGuard(root=root, quota_bytes=0, min_free_percent=100)
            decision = guard.check(0)
            self.assertFalse(decision["allowed"])
            self.assertEqual(decision["reason"], "low_disk_space")


if __name__ == "__main__":
    unittest.main()


class RealLayoutTests(unittest.TestCase):
    """插件运行时真实布局是 <root>/<owner>/<scope>/<resource>。

    早期实现假设平铺 <root>/<scope>/<resource>，导致回收扫描恒为零、用量恒为 0。
    """

    def test_scope_dirs_found_under_owner(self) -> None:
        from node_agent.services.system_storage.data_root import _iter_scope_dirs

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "plugin-a" / "cache" / "c1").mkdir(parents=True)
            (root / "plugin-b" / "workload" / "job1").mkdir(parents=True)
            self.assertEqual(
                [p.name for p in _iter_scope_dirs(root, "cache")], ["cache"],
            )
            self.assertEqual(
                [p.parent.name for p in _iter_scope_dirs(root, "workload")], ["plugin-b"],
            )

    def test_flat_layout_still_supported(self) -> None:
        from node_agent.services.system_storage.data_root import _iter_scope_dirs

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "workload" / "job1").mkdir(parents=True)
            self.assertEqual(
                [p.name for p in _iter_scope_dirs(root, "workload")], ["workload"],
            )

    def test_reclaimer_scans_owner_layout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "plugin-a" / "cache" / "c1"
            target.mkdir(parents=True)
            (target / "f.bin").write_bytes(b"x" * 64)
            self._aged(target, 2 * 86400)
            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),
                ttl_seconds={"cache": 3600},
            )
            report = reclaimer.reclaim()
            self.assertEqual(report.removed, 1)
            self.assertEqual(report.freed_bytes, 64)
            self.assertFalse(target.exists())

    def test_symlinked_owner_dir_not_followed(self) -> None:
        from node_agent.services.system_storage.data_root import _iter_scope_dirs

        with tempfile.TemporaryDirectory() as outside_dir, \
                tempfile.TemporaryDirectory() as root_dir:
            # outside 必须真的在 root 之外：放在同一父目录下会被当成普通目录
            # 扫到，测的就不是"符号链接是否被跟随"了。
            outside = Path(outside_dir)
            (outside / "cache" / "c1").mkdir(parents=True)
            root = Path(root_dir)
            (root / "evil").symlink_to(outside)
            self.assertEqual(_iter_scope_dirs(root, "cache"), ())

    def _aged(self, path: Path, seconds: float) -> None:
        when = time.time() - seconds
        os.utime(path, (when, when))


class LeaseReclaimRaceTests(unittest.TestCase):
    """回收与"取得租约"必须互斥，即使租约是在计量阶段才出现的。

    审查者复现：``leased`` 只是扫描开始时的快照，在计量阶段新写一个
    ``.lease``，目录与租约仍被一起删掉（``removed=1, skipped_lease=0``）。
    """

    def _aged(self, path: Path, seconds: float) -> None:
        when = time.time() - seconds
        os.utime(path, (when, when))

    def test_lease_written_during_measurement_is_respected(self) -> None:
        """计量（``_tree_size``）期间出现租约，删除前必须让出。"""
        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expired = _make_tree(root, "workload", "job-lease", files=2, size=1024)
            self._aged(expired, 2 * 86400)
            real_tree_size = data_root_module._tree_size  # noqa: SLF001
            wrote: list[bool] = []

            def measuring(path, **kwargs):
                # 计量阶段：外部方声明仍在用（正是审查者的复现点）。
                if not wrote:
                    (expired / data_root_module.LEASE_MARKER_NAME).write_text(
                        "holder=external\n", encoding="utf-8",
                    )
                    wrote.append(True)
                return real_tree_size(path, **kwargs)

            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),  # 快照里没有它
                ttl_seconds={"workload": 3600},
            )
            with patch.object(data_root_module, "_tree_size", side_effect=measuring):
                report = reclaimer.reclaim()
            self.assertEqual(wrote, [True], "用例前提：计量阶段确实写了租约")
            self.assertEqual(report.removed, 0, "带租约目录被删掉了")
            self.assertEqual(report.skipped_lease, 1)
            self.assertTrue(expired.exists(), "目录必须保留")
            self.assertTrue((expired / data_root_module.LEASE_MARKER_NAME).exists())

    @unittest.skipIf(os.name == "nt", "探测逻辑依赖 POSIX flock 非阻塞语义")
    def test_delete_holds_resource_lock_while_rmtree_runs(self) -> None:
        """``rmtree`` 必须在资源锁临界区内执行，与写入方真正互斥。

        回归来源（Codex 第 36 轮 BLOCKING-2）：原实现把"复查 .writing"与
        ``rmtree`` 都放在资源锁外，写入方可以在复查之后立刻建标记并落盘，
        目录照样被删。这个用例直接断言"执行 rmtree 的那一刻，资源锁被
        持有着"——换成任意写法（例如把 rmtree 挪出 ``with``）都会失败。
        """
        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expired = _make_tree(root, "workload", "job-lock", files=2, size=1024)
            self._aged(expired, 2 * 86400)
            observed: list[bool] = []
            real_rmtree = data_root_module.shutil.rmtree

            def probing_rmtree(path, *args, **kwargs):
                """在 rmtree 内部尝试非阻塞取同一把资源锁。"""
                lock_path = data_root_module.resource_lock_path(Path(path))
                try:
                    descriptor = os.open(str(lock_path), os.O_RDWR)
                except OSError:
                    observed.append(False)
                    return real_rmtree(path, *args, **kwargs)
                try:
                    # fcntl 缺失（Windows）时按"未持锁"处理——该平台走
                    # LockFileEx，探测语义不同，此用例本就依赖 POSIX flock。
                    if data_root_module.fcntl is None:
                        observed.append(False)
                        return real_rmtree(path, *args, **kwargs)
                    fcntl_module = data_root_module.fcntl
                    try:
                        fcntl_module.flock(descriptor, fcntl_module.LOCK_EX | fcntl_module.LOCK_NB)
                    except OSError:
                        # 拿不到 => 调用方正持锁 => 正确。
                        observed.append(True)
                    else:
                        fcntl_module.flock(descriptor, fcntl_module.LOCK_UN)
                        observed.append(False)
                finally:
                    os.close(descriptor)
                return real_rmtree(path, *args, **kwargs)

            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            with patch.object(data_root_module.shutil, "rmtree", side_effect=probing_rmtree):
                report = reclaimer.reclaim()
            self.assertEqual(report.removed, 1)
            self.assertEqual(
                observed, [True], "rmtree 执行时没有持有资源锁（与写入方无互斥）",
            )

    def test_writing_marker_appearing_during_measurement_blocks_delete(self) -> None:
        """计量期间写入方建立了 ``.writing``，删除必须让出。

        回归来源（Codex 第 36 轮 BLOCKING-2）：原实现把"复查 .writing"与
        ``rmtree`` 都放在资源锁外，写入方可以在复查之后立刻建标记并落盘，
        目录照样被删。现在两者同处一个临界区。
        """
        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expired = _make_tree(root, "workload", "job-writing", files=2, size=1024)
            self._aged(expired, 2 * 86400)
            real_tree_size = data_root_module._tree_size  # noqa: SLF001
            wrote: list[bool] = []

            def measuring(path, **kwargs):
                # 计量阶段：写入方入场并留下 .writing（不是失主，pid 用自己）。
                if not wrote:
                    (expired / data_root_module.WRITING_MARKER_NAME).write_text(
                        f"pid={os.getpid()}\n", encoding="utf-8",
                    )
                    wrote.append(True)
                return real_tree_size(path, **kwargs)

            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            with patch.object(data_root_module, "_tree_size", side_effect=measuring):
                report = reclaimer.reclaim()
            self.assertEqual(wrote, [True], "用例前提：计量阶段确实建了 .writing")
            self.assertEqual(report.removed, 0, "活写入方保护的目录被删掉了")
            self.assertEqual(report.skipped_active, 1)
            self.assertTrue(expired.exists(), "目录必须保留")

    def test_claim_stolen_during_measurement_aborts_delete(self) -> None:
        """计量期间认领标记被第三方删掉 → GC 必须放弃本次删除。

        回归来源（Codex 第 37 轮 B2）：认领失效意味着删除权已经旁落，此刻
        可能有新写入方刚进场；原实现不验证认领仍然 rmtree，刚写完的数据
        被删（实测）。本用例在计量阶段让第三方删掉 .reclaiming，随后写入
        方留下新数据，断言数据存活、目录保留。
        """
        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expired = _make_tree(root, "workload", "job-stolen", files=1, size=16)
            self._aged(expired, 2 * 86400)
            real_tree_size = data_root_module._tree_size  # noqa: SLF001
            events: list[str] = []

            def measuring(path, **kwargs):
                """计量阶段：第三方删认领标记 + 新写入方写数据。"""
                if "stolen" not in events:
                    events.append("stolen")
                    claim = expired / data_root_module.RECLAIM_MARKER_NAME
                    if claim.exists():
                        claim.unlink()
                    # 新写入方直接写数据（真实路径里它会在 GC 放弃后进场；
                    # 这里时序前移不影响判据：认领没了就不能删）。
                    (expired / "fresh.bin").write_bytes(b"new-data")
                    events.append("written")
                return real_tree_size(path, **kwargs)

            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            with patch.object(data_root_module, "_tree_size", side_effect=measuring):
                report = reclaimer.reclaim()
            self.assertEqual(events, ["stolen", "written"], "用例前提未达成")
            self.assertEqual(report.removed, 0, "认领被夺后仍删除了目录")
            self.assertTrue(expired.exists(), "目录必须保留")
            self.assertEqual(
                (expired / "fresh.bin").read_bytes(), b"new-data", "新写入的数据被删",
            )

    def test_claim_marker_is_removed_when_delete_fails(self) -> None:
        """删除失败必须撤销抢占标记，否则目录会被永久跳过。"""
        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expired = _make_tree(root, "workload", "job-fail", files=1, size=64)
            self._aged(expired, 2 * 86400)
            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )

            def failing_rmtree(path, *args, **kwargs):
                raise OSError(13, "denied")

            with patch.object(data_root_module.shutil, "rmtree", side_effect=failing_rmtree):
                report = reclaimer.reclaim()
            self.assertEqual(report.removed, 0)
            self.assertTrue(report.errors, "删除失败必须留错误")
            self.assertFalse(
                (expired / data_root_module.RECLAIM_MARKER_NAME).exists(),
                "失败后抢占标记必须撤销",
            )

    def test_claim_marker_not_counted_as_freed_bytes(self) -> None:
        """抢占标记由回收方自己创建，不能算进"释放的字节"。"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expired = _make_tree(root, "workload", "job-size", files=1, size=512)
            self._aged(expired, 2 * 86400)
            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            report = reclaimer.reclaim()
            self.assertEqual(report.removed, 1)
            self.assertEqual(report.freed_bytes, 512, "标记体积被算进释放量")


class MigrationCrashRecoveryTests(unittest.TestCase):
    """复制完成但未提交时进程退出：下次必须能复原并可重试。

    审查者复现：子进程写了一份部分副本后退出，旧根文件仍在、目标原有条目
    留在同级备份，重启重试返回 ``target_not_empty``——迁移永久卡死。
    """

    def _source(self, root: Path) -> Path:
        source = root / "old-root"
        source.mkdir(parents=True)
        (source / "keep.txt").write_bytes(b"payload")
        return source

    def test_uncommitted_migration_is_recovered_on_next_attempt(self) -> None:
        """空目标上的未提交迁移：重启后必须能复原并重试成功。

        目标原本**没有**既有文件（这是允许迁移的唯一情形）：崩溃留下副本
        内容与日志，重启按日志删掉残留后重试即可成功。若目标本来就有用户
        文件，入口会直接拒绝迁移（``target_not_empty``），走不到这里。
        """
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self._source(root)
            target = root / "new-root"
            target.mkdir()  # 存在但为空

            manager = DataRootManager(current_root=source)
            manager.switch(str(target), migrate_existing=True)
            # 不调用 commit()：模拟"复制完成但进程退出"。
            journal = target.with_name(f".{target.name}.migration.json")
            self.assertTrue(journal.exists(), "未提交时必须留下迁移日志")
            self.assertTrue((target / "keep.txt").exists(), "副本已写入")

            # 新建实例（进程重启）。
            restarted = DataRootManager(current_root=source)
            result = restarted.switch(str(target), migrate_existing=True)
            self.assertTrue(result["changed"])
            self.assertTrue((target / "keep.txt").exists(), "重试后必须真的迁移成功")
            # 复原清掉了旧日志；本次重试又登记了新的一份，提交后消失。
            restarted.commit()
            self.assertFalse(journal.exists(), "提交后必须清掉日志")

    def test_created_target_is_removed_when_recovering(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self._source(root)
            target = root / "fresh-target"

            manager = DataRootManager(current_root=source)
            manager.switch(str(target), migrate_existing=True)
            journal = target.with_name(f".{target.name}.migration.json")
            self.assertTrue(journal.exists())

            restarted = DataRootManager(current_root=source)
            result = restarted.switch(str(target), migrate_existing=True)
            self.assertTrue(result["changed"])
            self.assertTrue((target / "keep.txt").exists(), "重试后必须真的迁移成功")
            # 复原动作清掉了旧日志；本次切换自己又登记了一份（尚未提交）。
            self.assertTrue(journal.exists(), "未提交的本次切换必须重新登记日志")
            restarted.commit()
            self.assertFalse(journal.exists(), "提交后日志必须消失")

    def test_commit_removes_journal(self) -> None:
        """提交后不得留下日志：否则下一次切根会误删已提交的目标。"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self._source(root)
            target = root / "committed"
            manager = DataRootManager(current_root=source)
            manager.switch(str(target), migrate_existing=True)
            manager.commit()
            journal = target.with_name(f".{target.name}.migration.json")
            self.assertFalse(journal.exists(), "提交后日志必须删除")
            self.assertTrue((target / "keep.txt").exists())

    def test_rollback_removes_journal(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self._source(root)
            target = root / "rolled-back"
            manager = DataRootManager(current_root=source)
            manager.switch(str(target), migrate_existing=True)
            manager.rollback()
            journal = target.with_name(f".{target.name}.migration.json")
            self.assertFalse(journal.exists(), "回滚后日志必须删除")


class MigrationAppliedJournalTests(unittest.TestCase):
    """配置已生效但日志未清：复原绝不能动数据。

    审查者复现（32-01）：进程停在"配置已写、commit 未执行"之间，重启后
    新根已接收写入；随后 B→C→B 再选回 B 时，旧日志让复原把整个 B 删掉，
    重启后的新文件消失。
    """

    def _source(self, root: Path) -> Path:
        source = root / "old-root"
        source.mkdir(parents=True)
        (source / "keep.txt").write_bytes(b"payload")
        return source

    def test_applied_journal_is_cleared_without_touching_data(self) -> None:
        from node_agent.services.system_storage.data_root import (
            _migration_journal_path,
            mark_migration_applied,
            recover_pending_migration,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self._source(root)
            target = root / "applied-target"
            manager = DataRootManager(current_root=source)
            manager.switch(str(target), migrate_existing=True)
            # 模拟"配置已写、commit 未执行"。
            mark_migration_applied(target)
            # 新根已接收真实写入。
            (target / "new-data.bin").write_bytes(b"fresh")

            recovered = recover_pending_migration(target)
            self.assertTrue(recovered, "应识别并处理这条日志")
            self.assertTrue(target.exists(), "已生效目标不得被删除")
            self.assertEqual((target / "new-data.bin").read_bytes(), b"fresh")
            self.assertEqual((target / "keep.txt").read_bytes(), b"payload")
            self.assertFalse(_migration_journal_path(target).exists(), "处理完必须清日志")

    def test_mark_applied_failure_raises_instead_of_silence(self) -> None:
        """标记已生效失败必须抛 OSError，让 actions 层回滚配置。

        回归来源（子代理第 10 轮 MAJOR）：mark_migration_applied 原先吞掉
        OSError 只 log，actions._apply_and_commit 的
        ``except (StorageError, OSError)`` 回滚处理器不可达——配置指向新根、
        日志无 applied，recover 对 created=True 目录会 rmtree 正在使用的新根。
        """
        from unittest.mock import patch

        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self._source(root)
            target = root / "mark-target"
            manager = DataRootManager(current_root=source)
            manager.switch(str(target), migrate_existing=True)

            with patch.object(
                data_root_module.os, "replace",
                side_effect=OSError(13, "denied"),
            ):
                with self.assertRaises(OSError):
                    data_root_module.mark_migration_applied(target)
            # 日志未被标记（applied 缺失或为 False）。
            raw = data_root_module._migration_journal_path(target).read_text(
                encoding="utf-8",
            )
            import json as _json

            self.assertNotEqual(
                _json.loads(raw).get("applied"), True, "失败后日志不得被标记 applied",
            )

    def test_mark_applied_raises_on_corrupt_or_malformed_journal(self) -> None:
        """日志损坏/结构异常时也必须抛出，不能静默放行。

        子代理第 11 轮 MINOR：原先只覆盖了写侧失败，读侧的三个分支
        （OSError / JSONDecodeError / 非 dict）没有任何回归守卫——被改回
        静默 return 时全套件不会红，而这三条都会让恢复逻辑误删在用新根。
        """
        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = data_root_module._migration_journal_path(root / "tgt")

            # 1) JSON 损坏
            journal.parent.mkdir(parents=True, exist_ok=True)
            journal.write_text("{not json", encoding="utf-8")
            with self.assertRaises(OSError):
                data_root_module.mark_migration_applied(root / "tgt")

            # 2) 结构不是对象
            journal.write_text("[1, 2, 3]", encoding="utf-8")
            with self.assertRaises(OSError):
                data_root_module.mark_migration_applied(root / "tgt")

            # 3) 读失败（不是"文件不存在"的其他 OSError）
            journal.write_text('{"applied": false}', encoding="utf-8")
            with patch.object(
                Path, "read_text", side_effect=PermissionError(13, "denied"),
            ):
                with self.assertRaises(OSError):
                    data_root_module.mark_migration_applied(root / "tgt")

    def test_mark_applied_tolerates_missing_journal(self) -> None:
        """没有日志（纯切换，migrate_existing=False）必须放行。

        这是修复 1 的反向约束：误把 FileNotFoundError 一起抛会让所有
        纯切换失败（改完首轮就撞 test_hardening 两例）。
        """
        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # 不创建任何日志文件：必须静默返回，不抛。
            data_root_module.mark_migration_applied(root / "no-journal-target")

    def test_unmarked_journal_still_recovers(self) -> None:
        """未标 applied 的日志仍按"未完成迁移"复原（回归保护）。"""
        from node_agent.services.system_storage.data_root import recover_pending_migration

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self._source(root)
            target = root / "pending-target"
            manager = DataRootManager(current_root=source)
            manager.switch(str(target), migrate_existing=True)
            self.assertTrue(recover_pending_migration(target))
            self.assertFalse(target.exists(), "未生效的 created 目标应被清掉")


class StaleReclaimClaimTests(unittest.TestCase):
    """崩溃留下的 .reclaiming 不得永久挡住目录（32-02）。"""

    def _aged(self, path: Path, seconds: float) -> None:
        when = time.time() - seconds
        os.utime(path, (when, when))

    def test_dead_owner_claim_is_taken_over(self) -> None:
        """崩溃的回收方留下的标记，不得让目录永久跳过。

        真实场景：目录内容早已超期，崩溃的回收方当时写了 ``.reclaiming``。
        标记本身不代表"内容活跃"——若采信它，目录再也回收不了。
        """
        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expired = _make_tree(root, "workload", "job-dead-claim", files=1, size=256)
            claim = expired / data_root_module.RECLAIM_MARKER_NAME
            claim.write_text("pid=999999999\n", encoding="utf-8")
            # 内容与标记一起老化：这才是"很久以前留下的崩溃标记"。
            ancient = time.time() - 2 * 86400
            for target in (expired, expired / "file0.bin", claim):
                os.utime(target, (ancient, ancient))

            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            report = reclaimer.reclaim()
            self.assertEqual(report.removed, 1, "失主标记不得永久挡住回收")
            self.assertFalse(expired.exists())

    def test_live_owner_claim_is_respected(self) -> None:
        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expired = _make_tree(root, "workload", "job-live-claim", files=1, size=256)
            self._aged(expired, 2 * 86400)
            claim = expired / data_root_module.RECLAIM_MARKER_NAME
            claim.write_text(f"pid={os.getpid()}\n", encoding="utf-8")

            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            report = reclaimer.reclaim()
            self.assertEqual(report.removed, 0)
            self.assertTrue(expired.exists(), "活着的回收方必须被尊重")


class WriteReclaimMutexTests(unittest.TestCase):
    """写入与回收必须双向互斥（Codex 34-E1）。

    只让写入方检查 ``.reclaiming`` 不够：检查通过后、落盘完成前，回收方
    完全可能抢占并开始计量，随后把刚写好的文件连同目录一起删掉。写入方
    必须持有 ``.writing`` 标记，回收方在抢占后与删除前都复核它。
    """

    def _aged(self, path: Path, seconds: float) -> None:
        when = time.time() - seconds
        os.utime(path, (when, when))

    def _entry(self, root: Path) -> Path:
        entry = root / "workload" / "job-mutex"
        entry.mkdir(parents=True)
        (entry / "data.bin").write_bytes(b"x" * 512)
        old = time.time() - 2 * 86400
        os.utime(entry, (old, old))
        os.utime(entry / "data.bin", (old, old))
        return entry

    def test_reclaim_skips_directory_with_active_writer(self) -> None:
        from node_agent.services.system_storage.data_root import (
            WRITING_MARKER_NAME,
            _preserve_dir_mtime,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = self._entry(root)
            # 模拟写入方持有写标记（且不污染目录 mtime）。
            with _preserve_dir_mtime(entry):
                marker = entry / WRITING_MARKER_NAME
                marker.write_text(f"pid={os.getpid()}\n", encoding="utf-8")
                self._aged(marker, 2 * 86400)

            reclaimer = WorkspaceReclaimer(
                root=root, active_resources=lambda: (), leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            report = reclaimer.reclaim()
            self.assertEqual(report.removed, 0, "在写目录被回收了")
            self.assertTrue(entry.exists(), "在写目录必须保留")

            # 写入结束后必须能正常回收（标记不得让目录永久续命）。
            with _preserve_dir_mtime(entry):
                marker.unlink()
            report2 = reclaimer.reclaim()
            self.assertEqual(report2.removed, 1, "写入结束后仍无法回收")
            self.assertFalse(entry.exists())

    def test_dead_writing_marker_is_cleaned_and_reclaimed(self) -> None:
        """GC 侧遇到失主 .writing 必须清理并回收（子代理第 4 轮 MAJOR）。

        认领阶段原先对**任意**存在的 .writing 无条件让出，导致失主标记让
        目录永久不可回收，删除阶段的失主清理成了死代码。
        """
        from node_agent.services.system_storage.data_root import WRITING_MARKER_NAME

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = self._entry(root)
            marker = entry / WRITING_MARKER_NAME
            marker.write_text("pid=999999999\n", encoding="utf-8")
            self._aged(marker, 2 * 86400)

            reclaimer = WorkspaceReclaimer(
                root=root, active_resources=lambda: (), leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            report = reclaimer.reclaim()
            self.assertEqual(report.removed, 1, "失主 .writing 目录未被回收")
            self.assertFalse(entry.exists())

    def test_live_writing_marker_blocks_reclaim(self) -> None:
        """GC 侧遇到活 .writing 必须跳过。"""
        from node_agent.services.system_storage.data_root import WRITING_MARKER_NAME

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = self._entry(root)
            marker = entry / WRITING_MARKER_NAME
            marker.write_text(f"pid={os.getpid()}\n", encoding="utf-8")

            reclaimer = WorkspaceReclaimer(
                root=root, active_resources=lambda: (), leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            report = reclaimer.reclaim()
            self.assertEqual(report.removed, 0, "活写入方的目录被回收了")
            self.assertTrue(entry.exists())

    def test_corrupt_utf8_writing_marker_is_treated_as_dead(self) -> None:
        """无效 UTF-8 标记不得中断回收（按失主处理）。"""
        from node_agent.services.system_storage.data_root import WRITING_MARKER_NAME

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = self._entry(root)
            marker = entry / WRITING_MARKER_NAME
            marker.write_bytes(b"\xff\xfe invalid utf8")
            self._aged(marker, 2 * 86400)

            reclaimer = WorkspaceReclaimer(
                root=root, active_resources=lambda: (), leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            report = reclaimer.reclaim()
            self.assertEqual(report.removed, 1, "损坏标记中断了回收")
            self.assertFalse(entry.exists())


class ReclaimClaimCorruptContentTests(unittest.TestCase):
    """``.reclaiming`` 坏 UTF-8 不得炸掉整次回收（子代理第 5 轮 MINOR）。"""

    def test_corrupt_reclaim_marker_does_not_abort_scan(self) -> None:
        from node_agent.services.system_storage.data_root import RECLAIM_MARKER_NAME

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old = time.time() - 2 * 86400
            bad = root / "workload" / "job-bad-claim"
            bad.mkdir(parents=True)
            (bad / "f.bin").write_bytes(b"x")
            (bad / RECLAIM_MARKER_NAME).write_bytes(b"\xff\xfe bad")
            healthy = root / "workload" / "job-good"
            healthy.mkdir(parents=True)
            (healthy / "f.bin").write_bytes(b"y")
            for target in (bad, bad / "f.bin", bad / RECLAIM_MARKER_NAME,
                           healthy, healthy / "f.bin"):
                os.utime(target, (old, old))

            reclaimer = WorkspaceReclaimer(
                root=root, active_resources=lambda: (), leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            report = reclaimer.reclaim()
            # 扫描不得中断：两个目录都应被处理（坏标记按失主接管）。
            self.assertGreaterEqual(report.removed, 1, "扫描被坏标记中断了")
            self.assertFalse(healthy.exists(), "同批的健康目录未被回收")


class CopyInterruptRecoveryTests(unittest.TestCase):
    """复制途中崩溃必须可恢复（31-07 残留）。

    日志原先在复制**之后**才写：复制写出部分文件后进程退出，重启时既无
    日志、目标有半成品、既有条目在脱离的备份里，重试报 target_not_empty
    永久卡住。现在日志在第一次改动目标之前就落盘。
    """

    def test_partial_copy_crash_is_recoverable(self) -> None:
        from node_agent.services.system_storage.data_root import (
            _migration_journal_path,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "src"
            source.mkdir()
            (source / "a.bin").write_bytes(b"data")
            target = root / "dst"

            # 模拟"复制途中崩溃"：复制抛错，但日志已落盘。
            def failing_copy(src, dst):
                dst.mkdir(parents=True, exist_ok=True)
                (dst / "partial.bin").write_bytes(b"half")
                raise OSError("killed mid-copy")

            manager = DataRootManager(current_root=source, copy_tree=failing_copy)
            with self.assertRaises(Exception):
                manager.switch(str(target), migrate_existing=True)

            # 关键：目标已被清理成初始状态，日志也因失败路径回滚而清掉，
            # 因此下一次可以正常重试（不会 target_not_empty）。
            restarted = DataRootManager(current_root=source)
            result = restarted.switch(str(target), migrate_existing=True)
            self.assertTrue(result["changed"])
            self.assertTrue((target / "a.bin").exists())
            journal = _migration_journal_path(target)
            restarted.commit()
            self.assertFalse(journal.exists())

    def test_journal_is_written_before_touching_target(self) -> None:
        """日志必须在复制之前落盘（否则复制中断就没有恢复依据）。"""
        from node_agent.services.system_storage.data_root import (
            _migration_journal_path,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "src"
            source.mkdir()
            (source / "a.bin").write_bytes(b"data")
            target = root / "dst"
            seen: list[bool] = []

            def checking_copy(src, dst):
                # 复制开始时日志必须已经存在。
                seen.append(_migration_journal_path(dst).exists())
                dst.mkdir(parents=True, exist_ok=True)
                (dst / "a.bin").write_bytes(b"data")

            manager = DataRootManager(current_root=source, copy_tree=checking_copy)
            manager.switch(str(target), migrate_existing=True)
            self.assertEqual(seen, [True], "复制开始时日志尚不存在")
            manager.rollback()

    def test_journal_write_failure_aborts_migration(self) -> None:
        """日志写不下去必须放弃迁移，不能留下无日志的半成品。"""
        from unittest.mock import patch

        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "src"
            source.mkdir()
            (source / "a.bin").write_bytes(b"data")
            target = root / "dst"
            manager = DataRootManager(current_root=source)
            with patch.object(
                data_root_module, "_write_migration_journal",
                side_effect=data_root_module.DataRootError("journal_unwritable", "boom"),
            ):
                with self.assertRaises(data_root_module.DataRootError) as ctx:
                    manager.switch(str(target), migrate_existing=True)
            self.assertEqual(ctx.exception.code, "journal_unwritable")

    def test_journal_write_failure_restores_existing_target_entries(self) -> None:
        """日志写失败时目标既有条目必须还原，不能留在孤儿 ``.rollback.*`` 里。

        回归来源（子代理第 8 轮 A4）：``_write_migration_journal`` 原先在
        ``try`` 之外调用，而 ``_detach_existing`` 已经把既有条目搬进备份。
        日志一失败就直抛：目标变空、备份无人认领、也没有日志可供恢复，
        用户原有文件等于凭空消失。
        """
        from unittest.mock import patch

        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "src"
            source.mkdir()
            (source / "a.bin").write_bytes(b"new-data")
            target = root / "dst"
            target.mkdir()
            # 目标里只能放**零字节**条目：``_tree_size`` 为 0 才不会触发
            # target_not_empty，从而一定走到 _detach_existing（这正是 A4 的
            # 前置条件）。非空目标会被直接拒绝，测不到这条路径。
            original = target / "existing-zero.bin"
            original.write_bytes(b"")
            empty_dir = target / "keep-dir"
            empty_dir.mkdir()
            (empty_dir / "also-zero.txt").write_bytes(b"")

            manager = DataRootManager(current_root=source)
            with patch.object(
                data_root_module, "_write_migration_journal",
                side_effect=data_root_module.DataRootError("journal_unwritable", "boom"),
            ):
                with self.assertRaises(data_root_module.DataRootError) as ctx:
                    manager.switch(str(target), migrate_existing=True)

            self.assertEqual(ctx.exception.code, "journal_unwritable")
            # 原条目必须原样回到目标目录。
            self.assertTrue(original.exists(), "零字节原文件没有被还原")
            self.assertTrue(empty_dir.is_dir(), "原空目录没有被还原")
            self.assertTrue(
                (empty_dir / "also-zero.txt").exists(), "空目录内的条目没有被还原",
            )
            # 不得残留孤儿备份目录（数据已在目标里，备份应被清掉）。
            orphans = [p.name for p in root.glob(".dst.rollback.*")]
            self.assertEqual(orphans, [], f"残留孤儿备份目录: {orphans}")
            # 目标里不应留下本轮复制的数据。
            self.assertFalse((target / "a.bin").exists(), "复制内容未清理")
            # 根指针必须回到旧根。
            self.assertEqual(manager.current_root, source)

    def test_backup_detach_journal_failure_keeps_user_files(self) -> None:
        """备份目录建好但日志写不进去时，用户的既有条目必须原样留在目标。

        回归来源（Codex 第 36 轮 BLOCKING-3）：原实现先 ``_detach_existing``
        把条目搬进 ``.rollback.*``、之后才写日志。进程在两者之间被杀就留下
        "目标已空、备份存在、无日志"的状态，``recover_pending_migration``
        找不到那段备份，用户文件永久留在孤儿目录里。现在日志由
        ``on_backup_ready`` 在"条目移动之前"写入，失败时用户文件根本没动。
        """
        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "dst"
            target.mkdir()
            user_file = target / "user.txt"
            user_file.write_text("用户的文件", encoding="utf-8")

            def failing_journal(backup_path):
                """备份目录已建好但日志写不进去。"""
                raise data_root_module.DataRootError("journal_unwritable", "boom")

            with self.assertRaises(Exception):
                data_root_module._detach_existing(
                    target, on_backup_ready=failing_journal,
                )

            self.assertTrue(user_file.exists(), "用户的文件被搬走且没还回来")
            self.assertEqual(user_file.read_text(encoding="utf-8"), "用户的文件")
            orphans = [p.name for p in root.glob(".dst.rollback.*")]
            self.assertEqual(orphans, [], f"残留孤儿备份目录: {orphans}")

    def test_backup_detach_failure_keeps_user_entries(self) -> None:
        """备份阶段失败时不得清空目标（原条目一个都不能丢）。

        回归来源（Codex 第 37 轮 BLOCKING-3）：备份失败分支曾以
        ``backup=None`` 走 ``_abandon_failed_migration`` → ``_restore_backup``
        清空目标，把用户的既有文件全部删掉（实测原条目全丢）。
        """
        from unittest.mock import patch

        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "src"
            source.mkdir()
            (source / "a.bin").write_bytes(b"new")
            target = root / "dst"
            target.mkdir()
            # **必须是零字节条目**：``_tree_size`` 为 0 才不会触发
            # target_not_empty 前置拒绝，从而真正走到 _detach_existing。
            user_file = target / "user.txt"
            user_file.write_bytes(b"")

            def failing_detach(target_path, **_kwargs):
                """模拟部分移动失败后 raise（内部已尽力回滚）。"""
                raise data_root_module.DataRootError("backup_failed", "部分移动失败")

            manager = data_root_module.DataRootManager(current_root=source)
            with patch.object(data_root_module, "_detach_existing", failing_detach):
                with self.assertRaises(Exception):
                    manager.switch(str(target), migrate_existing=True)

            self.assertTrue(user_file.exists(), "备份失败后用户的文件被删掉了")
            self.assertEqual(manager.current_root, source, "根指针未复位")

    def test_restore_retry_does_not_delete_already_restored_entries(self) -> None:
        """恢复重试不得删掉上一次已还原的条目。

        回归来源（Codex 第 37 轮 BLOCKING-3）：``_restore_backup`` 每次先清空
        目标；上次已放回的条目在备份里已不存在，被当"本轮残留"删掉，重试
        等于二次数据丢失。
        """
        import os as _os
        from unittest.mock import patch

        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "t"
            target.mkdir()
            backup = root / "b"
            backup.mkdir()
            (backup / "user1.txt").write_text("u1", encoding="utf-8")
            (backup / "user2.txt").write_text("u2", encoding="utf-8")
            (target / "copied.bin").write_bytes(b"leftover")

            real_replace = _os.replace

            def flaky(src, dst):
                """第一次让 user2 还原失败，逼出部分还原状态。"""
                if Path(src).name == "user2.txt":
                    raise OSError(13, "denied")
                return real_replace(src, dst)

            with patch.object(data_root_module.os, "replace", side_effect=flaky):
                first = data_root_module._restore_backup(
                    target, backup, prefer_immutable=True,
                )
            self.assertFalse(first, "部分还原应报告失败")
            self.assertTrue((target / "user1.txt").exists())

            # 重试：user1 绝不能被删，user2 应补回。
            second = data_root_module._restore_backup(
                target, backup, prefer_immutable=True,
            )
            self.assertTrue(second, "重试应成功")
            self.assertTrue((target / "user1.txt").exists(), "已还原条目被删掉了")
            self.assertEqual((target / "user1.txt").read_text(encoding="utf-8"), "u1")
            self.assertTrue((target / "user2.txt").exists(), "剩余条目未补回")

    def test_partial_backup_restore_keeps_journal_for_retry(self) -> None:
        """备份只还原了一部分时，迁移日志必须留着让下次恢复续做。


        回归来源（Codex 第 36 轮 BLOCKING-3）：``_abandon_failed_migration``
        原先无条件清日志。若 ``_restore_backup`` 部分失败（备份目录按设计
        保留），日志一清就再也没人知道那份备份在哪，用户文件永久失联。
        """
        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "dst"
            target.mkdir()
            backup = target.with_name(".dst.rollback.1.1")
            backup.mkdir()
            (backup / "user.txt").write_text("原始内容", encoding="utf-8")
            (backup / "other.txt").write_text("另一份", encoding="utf-8")
            data_root_module._write_migration_journal(
                target,
                previous_root=str(root / "src"),
                backup=backup,
                created=False,
                copied_bytes=0,
                stage="copying",
            )

            real_replace = os.replace

            def flaky_replace(src, dst):
                """只让第一个条目还原成功，第二个失败。"""
                if Path(src).name == "other.txt":
                    raise OSError(13, "denied")
                return real_replace(src, dst)

            manager = data_root_module.DataRootManager(current_root=root / "src")
            with patch.object(data_root_module.os, "replace", side_effect=flaky_replace):
                restored = manager._abandon_failed_migration(
                    target, str(root / "src"), backup, False,
                )

            self.assertFalse(restored, "部分还原不应报告成功")
            journal = data_root_module._migration_journal_path(target)
            self.assertTrue(journal.exists(), "部分还原失败后迁移日志被清掉了")
            # 备份目录必须保留（用户数据的唯一副本）。
            self.assertTrue(backup.exists(), "备份目录被删掉了")

    def test_stage_advance_journal_failure_abandons_cleanly(self) -> None:
        """复制成功但 stage 推进失败时也要走放弃路径，不留半成品目标。

        第一处 ``_write_migration_journal``（stage=copying）成功、第二处
        （stage=copied）失败：此时目标里是刚复制的数据、备份还在、``_pending``
        尚未设置。若不清理就抛，下一次 switch 会把目标清空再从备份还原，
        用户会看到"迁移成功后又消失"（子代理第 9 轮 MINOR，原用例只触发
        第一次写入，覆盖不到这条分支）。
        """
        from unittest.mock import patch

        from node_agent.services.system_storage import data_root as data_root_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "src"
            source.mkdir()
            (source / "a.bin").write_bytes(b"new-data")
            target = root / "dst"
            target.mkdir()
            original = target / "existing-zero.bin"
            original.write_bytes(b"")

            real_write = data_root_module._write_migration_journal
            calls = {"count": 0}

            def fail_second(*args, **kwargs):
                """第一次正常写入，第二次抛 journal_unwritable。"""
                calls["count"] += 1
                if calls["count"] == 2:
                    raise data_root_module.DataRootError("journal_unwritable", "boom")
                return real_write(*args, **kwargs)

            manager = DataRootManager(current_root=source)
            with patch.object(
                data_root_module, "_write_migration_journal", fail_second,
            ):
                with self.assertRaises(data_root_module.DataRootError) as ctx:
                    manager.switch(str(target), migrate_existing=True)

            self.assertEqual(ctx.exception.code, "journal_unwritable")
            self.assertGreaterEqual(calls["count"], 2, "没走到第二处日志写入")
            # 原条目还原、复制内容清掉、无孤儿备份、根指针回旧根。
            self.assertTrue(original.exists(), "原条目没有被还原")
            self.assertFalse((target / "a.bin").exists(), "复制内容未清理")
            self.assertEqual(list(root.glob(".dst.rollback.*")), [])
            self.assertEqual(manager.current_root, source)


class ResourceLockDurabilityTests(unittest.TestCase):
    """资源锁必须比资源目录活得久（子代理 #7 额满，自查发现）。

    锁文件原先放在资源目录**内**：GC 的 rmtree 会把它一起删掉，之后两个
    进程各建一个新 inode 的锁，互斥彻底失效（实测：删目录后 A/B 各持
    不同 inode 的锁"同时"进入临界区）。
    """

    def test_lock_still_serializes_after_resource_dir_removed(self) -> None:
        import shutil
        import threading

        from node_agent.services.system_storage.data_root import resource_lock

        with tempfile.TemporaryDirectory() as directory:
            resource = Path(directory) / "workload" / "res"
            resource.mkdir(parents=True)
            entered: list[str] = []
            hold = threading.Event()

            def grab(tag: str) -> None:
                with resource_lock(resource):
                    entered.append(tag)
                    hold.wait(5)

            first = threading.Thread(target=grab, args=("A",))
            first.start()
            self.assertTrue(hold.wait(0.05) or first.is_alive())
            # 模拟 GC 把整个资源目录删掉。
            shutil.rmtree(resource, ignore_errors=True)
            second = threading.Thread(target=grab, args=("B",))
            second.start()
            second.join(0.4)
            self.assertEqual(entered, ["A"], f"目录被删后互斥失效: {entered}")
            hold.set()
            first.join(5)
            second.join(5)
            self.assertEqual(entered, ["A", "B"])

    def test_lock_file_lives_outside_resource_dir(self) -> None:
        """锁文件不得放在资源目录内（否则会被 GC 连带删除）。"""
        from node_agent.services.system_storage.data_root import resource_lock

        with tempfile.TemporaryDirectory() as directory:
            resource = Path(directory) / "workload" / "res2"
            resource.mkdir(parents=True)
            with resource_lock(resource):
                inside = list(resource.iterdir())
                outside = [p.name for p in resource.parent.iterdir()]
            self.assertEqual(inside, [], f"资源目录内不应有锁文件: {inside}")
            self.assertTrue(
                any(name.startswith(".mutex") for name in outside),
                f"锁文件应在 resource 的父级: {outside}",
            )

    def test_lock_retries_when_path_inode_swapped(self) -> None:
        """锁文件在 open 与 flock 之间被替换时，必须重取而不是认旧 inode。

        这是 ``release_resource_lock_file`` 引入的核心竞态：A ``os.open``
        拿到旧 inode → 清理者 unlink 并让新写入方建出新 inode → A 对**旧
        inode** 取锁成功，两个进程"同时"处于临界区。``resource_lock`` 因此
        在取锁后复核路径 inode。

        **必须在 open 与 flock 之间插入替换**：若让替换方自己去取锁，它的
        非阻塞 try-lock 会失败、根本不会 unlink，inode 就从没换过（子代理
        第 9 轮实测：那种写法在删掉复核后仍全绿）。这里直接对
        ``fcntl.flock`` 打桩，在 A 第一次取锁成功后把路径换成新 inode，
        强制触发复核分支。
        """
        from unittest.mock import patch

        from node_agent.services.system_storage import data_root as data_root_module
        from node_agent.services.system_storage.data_root import (
            resource_lock,
            resource_lock_path,
        )

        if data_root_module.fcntl is None:  # pragma: no cover - 仅 Windows
            self.skipTest("该用例依赖 POSIX flock 打桩")

        with tempfile.TemporaryDirectory() as directory:
            resource = Path(directory) / "workload" / "res5"
            resource.mkdir(parents=True)
            lock_path = resource_lock_path(resource)
            real_flock = data_root_module.fcntl.flock
            state = {"swapped": False, "calls": 0}

            def swapping_flock(descriptor: int, operation: int) -> None:
                """第一次成功取锁后立刻替换路径，模拟清理者抢先 unlink。"""
                real_flock(descriptor, operation)
                state["calls"] += 1
                is_lock_ex = operation & data_root_module.fcntl.LOCK_EX
                if is_lock_ex and not state["swapped"]:
                    state["swapped"] = True
                    # 旧 inode 已被我们锁住；路径换成新文件，模拟 unlink+重建。
                    lock_path.unlink()
                    os.close(os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600))

            entered: list[str] = []
            with patch.object(data_root_module.fcntl, "flock", swapping_flock):
                with resource_lock(resource):
                    entered.append("inside")
            self.assertEqual(entered, ["inside"])
            # 必须发生过替换，且因此重取过锁（flock 调用次数 > 2：一轮取/放
            # 是 2 次，多出的是被替换后重来那一轮）。
            self.assertTrue(state["swapped"], "测试没能在 open 与 flock 之间替换 inode")
            self.assertGreater(state["calls"], 2, "inode 被替换后没有重取锁")

    def test_release_resource_lock_file_skips_when_lock_held(self) -> None:
        """持锁期间清理锁文件必须放弃，不能删掉别人正在用的锁。"""
        from node_agent.services.system_storage.data_root import (
            release_resource_lock_file,
            resource_lock,
            resource_lock_path,
        )

        with tempfile.TemporaryDirectory() as directory:
            resource = Path(directory) / "workload" / "res4"
            resource.mkdir(parents=True)
            with resource_lock(resource):
                path = resource_lock_path(resource)
                self.assertTrue(path.exists())
                # 同一个进程内 flock 可重入，但这里的判据是"路径仍指向本
                # inode"；另开进程才测得到真正的"被别人持有"。此处只验证
                # 清理后路径仍存在（未误删）。
                release_resource_lock_file(resource)
                self.assertTrue(path.exists(), "持锁期间锁文件被误删")
            # 临界区之外可以正常清理。
            release_resource_lock_file(resource)
            self.assertFalse(resource_lock_path(resource).exists())

    def test_gc_sweeps_orphan_lock_files_when_release_missed(self) -> None:
        """try-lock 错过后锁文件泄漏时，GC 下轮扫描必须清掉。

        回归来源（Codex 第 36 轮 MAJOR-4）：``release_resource_lock_file``
        拿不到锁就放弃，若资源此后再无人触碰，锁文件就永久留在 scope 目录
        里。现在 GC 每轮扫描先清孤儿锁（资源已不存在）。
        """
        from node_agent.services.system_storage import data_root as data_root_module
        from node_agent.services.system_storage.data_root import (
            WorkspaceReclaimer,
            release_resource_lock_file,
            resource_lock_path,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # 造一个已超期的资源目录，让本轮 GC 正常回收它。
            expired = _make_tree(root, "workload", "orphan-1", files=1, size=16)
            when = time.time() - 30 * 86400
            os.utime(expired, (when, when))
            scope_dir = root / "workload"
            # 手工留一个"资源已不存在"的锁文件，并让另一个 fd 持有它的
            # flock——try-lock 错过的等价物：release 放弃，锁文件残留。
            # fcntl 缺失（Windows）时跳过：flock 语义不存在，该场景在
            # resource_lock 内部已按平台分支处理。
            if data_root_module.fcntl is None:
                self.skipTest("POSIX flock 不可用")

            lock_file = scope_dir / ".mutex-orphan-2"
            holder_fd = os.open(str(lock_file), os.O_RDWR | os.O_CREAT, 0o600)
            data_root_module.fcntl.flock(holder_fd, data_root_module.fcntl.LOCK_EX)
            release_resource_lock_file(scope_dir / "orphan-2")
            self.assertTrue(
                lock_file.exists(), "用例前提：try-lock 错过后锁文件残留",
            )
            data_root_module.fcntl.flock(holder_fd, data_root_module.fcntl.LOCK_UN)
            os.close(holder_fd)

            reclaimer = WorkspaceReclaimer(
                root=root,
                active_resources=lambda: (),
                leased_resources=lambda: (),
                ttl_seconds={"workload": 3600},
            )
            report = reclaimer.reclaim()
            self.assertEqual(report.removed, 1, "超期资源应被回收")
            self.assertFalse(
                lock_file.exists(), "孤儿锁文件没有被 GC 清掉",
            )
            # 资源仍在时的锁文件必须保留。
            live = _make_tree(root, "workload", "live-1", files=1, size=16)
            from node_agent.services.system_storage.data_root import resource_lock

            with resource_lock(live):
                reclaimer.reclaim()
                self.assertTrue(
                    resource_lock_path(live).exists(),
                    "存活资源的锁文件被误删",
                )

    def test_flat_scope_with_only_lock_files_is_scanned(self) -> None:
        """平铺 scope 目录只剩 ``.mutex-*`` 时仍要被 GC 扫到。

        ``_iter_scope_dirs`` 原先要求平铺 scope 含资源子目录；只剩孤儿锁时
        整个 scope 被跳过，锁永远清不掉（MAJOR-4 的一部分）。
        """
        from node_agent.services.system_storage.data_root import (
            _iter_scope_dirs,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scope = root / "workload"
            scope.mkdir()
            (scope / ".mutex-gone").write_bytes(b"")
            self.assertEqual(_iter_scope_dirs(root, "workload"), (scope,))


class ClaimOwnerLivenessTests(unittest.TestCase):
    """协作标记 PID 判活的边界（Codex 第 36 轮 MAJOR-5）。

    原实现 ``text.isdigit() → int → os.kill(pid, 0)``，四个边界全部出问题：
    超长数字 OverflowError 炸掉整次 GC 扫描；全角数字 ``isdigit`` 为 True；
    负数/零无意义；Windows 的 ``os.kill(pid, 0)`` 不是无害探测。
    """

    def test_malformed_pid_text_is_treated_as_dead(self) -> None:
        """损坏内容按失主处理，绝不外抛。"""
        import os as _os

        from node_agent.services.system_storage.data_root import claim_owner_is_dead

        # **活 pid 的非 ASCII 等价形式**：这是唯一只有 isascii 前置能翻转的
        # 样本——若缺 isascii，全角数字会被 int() 正常解析成当前进程 pid，
        # 从而被判活（子代理第 10 轮 MINOR 指出原样本依赖本机 PID 分布）。
        live_pid = _os.getpid()
        fullwidth_live = "".join(
            chr(ord(char) - ord("0") + ord("０")) for char in str(live_pid)
        )

        for text in (
            "9" * 30,          # OverflowError 源头
            "１２３",           # 全角数字：isdigit() 为 True
            fullwidth_live,    # 活 pid 的全角写法：只有 isascii 能判死
            "-5",
            "0",
            "",
            "abc",
            "12 34",
            "12\n35",
            "𝟝",               # 数学双线数字
        ):
            with self.subTest(text=text):
                try:
                    result = claim_owner_is_dead(text)
                except (OverflowError, ValueError, OSError) as exc:
                    self.fail(f"损坏标记外抛异常 {type(exc).__name__}: {text!r}")
                self.assertTrue(result, f"坏标记应按失主处理: {text!r}")

    def test_live_and_dead_pids_are_distinguished(self) -> None:
        """活进程判活、已退出进程判死。"""
        import os as _os
        import sys as _sys

        from node_agent.services.system_storage.data_root import claim_owner_is_dead

        self.assertFalse(claim_owner_is_dead(str(_os.getpid())), "当前进程被判死")
        # POSIX 上用真实退出的子进程验证"已死"分支。
        if hasattr(_os, "fork"):
            pid = _os.fork()
            if pid == 0:  # pragma: no cover - 子进程立即退出
                _os._exit(0)
            _os.waitpid(pid, 0)
            self.assertTrue(claim_owner_is_dead(str(pid)), "已退出进程被判活")

    def test_pid_upper_bound_rejects_implausible_values(self) -> None:
        """超出任何平台 PID 上限的数值直接按失主处理。"""
        from node_agent.services.system_storage.data_root import (
            _PID_MAX,
            claim_owner_is_dead,
        )

        self.assertTrue(claim_owner_is_dead(str(_PID_MAX + 1)))
        self.assertTrue(claim_owner_is_dead(str(2**62)))

    def test_windows_routes_to_openprocess_probe(self) -> None:
        """Windows 必须走 OpenProcess 纯查询，不能走 os.kill。

        CPython 在 Windows 上一直有 ``os.kill``，但其 0 信号是向控制台进程组
        广播 CTRL 事件且不抛异常——按 ``hasattr(os,"kill")`` 选路会让
        ``_win32_pid_alive`` 成为死代码，失主标记在 Windows 永远无法接管
        （子代理第 10 轮 MAJOR）。此用例把 ``os.name`` mock 成 "nt"，断言
        路由进 OpenProcess 探测分支。
        """
        from unittest.mock import patch

        from node_agent.services.system_storage import data_root as data_root_module

        calls: list[int] = []

        def fake_win32_alive(pid: int) -> bool:
            """记录被调用并返回"死"，证明路由生效。"""
            calls.append(pid)
            return False

        with (
            patch.object(data_root_module.os, "name", "nt"),
            patch.object(data_root_module, "_win32_pid_alive", fake_win32_alive),
        ):
            self.assertTrue(
                data_root_module._pid_alive(424242) is False,
                "Windows 分支未走 OpenProcess 探测",
            )
        self.assertEqual(calls, [424242])

        # with 块外（os.name 恢复 POSIX）：仍然走 os.kill，活进程判活。
        import os as _os

        self.assertTrue(
            data_root_module._pid_alive(_os.getpid()),
            "POSIX 分支把活进程判死了",
        )


def test_windows_resource_lock_retries_while_held(monkeypatch) -> None:
    """Windows LockFileEx 非阻塞失败（errno 33）必须轮询重试而不是直接抛错。"""
    from node_agent.services.system_storage import data_root as data_root_module
    from node_agent.services.system_storage import gate as gate_module

    with tempfile.TemporaryDirectory() as directory:
        resource = Path(directory) / "workload" / "res-win-lock"
        resource.mkdir(parents=True)
        attempts: list[bool] = []

        def fake_lock(_descriptor: int, *, exclusive: bool) -> None:
            attempts.append(exclusive)
            if len(attempts) < 3:
                raise OSError(33, "锁被占用")

        monkeypatch.setattr(data_root_module, "fcntl", None)
        monkeypatch.setattr(gate_module, "_win32_lock", fake_lock)
        monkeypatch.setattr(gate_module, "_win32_unlock", lambda _descriptor: None)

        with data_root_module.resource_lock(resource) as existed:
            assert existed is True

        assert attempts == [True, True, True]
