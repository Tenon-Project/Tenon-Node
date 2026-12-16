"""存储管理的安全加固测试：目标歧义、系统盘保护、迁移回滚、持久化。"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from node_agent.services.system_storage.contracts import StorageError
from node_agent.services.system_storage.data_root import DataRootError, DataRootManager
from node_agent.services.system_storage.manager import (
    StorageManagementService,
    _require_safe_target,
)


class _FakeBackend:
    """按预设设备清单返回采集结果的替身后端。"""

    platform_name = "linux"

    def __init__(self, devices: list[dict[str, object]]) -> None:
        self._devices = devices

    def capabilities(self) -> object:
        raise NotImplementedError

    def collect_devices(self) -> tuple[list[dict[str, object]], list[str]]:
        return self._devices, []

    def collect_mounts(self) -> list[dict[str, object]]:
        return []

    def collect_network_mounts(self) -> list[dict[str, object]]:
        return []

    def collect_raids(self) -> list[dict[str, object]]:
        return []

    def collect_health(self, paths: tuple[str, ...]) -> tuple[list[dict[str, object]], list[str]]:
        return [], []


def _device(fingerprint: str, path: str, **overrides) -> dict[str, object]:
    base: dict[str, object] = {
        "fingerprint": fingerprint,
        "device_path": path,
        "writable": True,
        "mount_point": "",
        "partitions": [],
        "is_boot": False,
        "is_system": False,
        "is_read_only": False,
    }
    base.update(overrides)
    return base


def _operation(name: str, payload: dict[str, object]):
    """构造一个节点侧存储操作 DTO。"""
    from node_agent.services.system_storage.contracts import StorageOperation

    return StorageOperation(
        request_id=f"req-{name}",
        operation=name,
        tier="c_destructive",
        payload=payload,
    )


class AmbiguousDeviceTests(unittest.TestCase):
    def test_duplicate_fingerprint_rejected_instead_of_picking_first(self) -> None:
        service = StorageManagementService(backend=_FakeBackend([
            _device("same" * 8, "/dev/sdb"),
            _device("same" * 8, "/dev/sdc"),
        ]))
        with self.assertRaises(StorageError) as ctx:
            service._resolve_fingerprint("same" * 8)
        self.assertEqual(ctx.exception.code, "device_ambiguous")

    def test_unique_fingerprint_resolves(self) -> None:
        service = StorageManagementService(backend=_FakeBackend([
            _device("uniq" * 8, "/dev/sdb"),
        ]))
        self.assertEqual(service._resolve_fingerprint("uniq" * 8), "/dev/sdb")

    def test_missing_fingerprint_rejected(self) -> None:
        service = StorageManagementService(backend=_FakeBackend([_device("a" * 32, "/dev/sdb")]))
        with self.assertRaises(StorageError) as ctx:
            service._resolve_fingerprint("b" * 32)
        self.assertEqual(ctx.exception.code, "device_not_found")

    def test_volatile_device_not_accepted_as_write_target(self) -> None:
        service = StorageManagementService(backend=_FakeBackend([
            _device("c" * 32, "/dev/loop0", writable=False),
        ]))
        with self.assertRaises(StorageError) as ctx:
            service._resolve_fingerprint("c" * 32)
        self.assertEqual(ctx.exception.code, "device_not_writable")


class SafeTargetTests(unittest.TestCase):
    def test_boot_or_system_disk_rejected(self) -> None:
        with self.assertRaises(StorageError) as ctx:
            _require_safe_target(_device("d" * 32, "/dev/sda", is_system=True))
        self.assertEqual(ctx.exception.code, "device_in_use")

    def test_root_mount_rejected(self) -> None:
        with self.assertRaises(StorageError) as ctx:
            _require_safe_target(_device("e" * 32, "/dev/sda", mount_point="/"))
        self.assertEqual(ctx.exception.code, "device_in_use")

    def test_partition_on_protected_mount_rejected(self) -> None:
        device = _device("f" * 32, "/dev/sdb", partitions=[{"mount_point": "/var/lib/data"}])
        with self.assertRaises(StorageError) as ctx:
            _require_safe_target(device)
        self.assertEqual(ctx.exception.code, "device_in_use")

    def test_read_only_device_rejected(self) -> None:
        with self.assertRaises(StorageError) as ctx:
            _require_safe_target(_device("g" * 32, "/dev/sdb", is_read_only=True))
        self.assertEqual(ctx.exception.code, "device_read_only")

    def test_plain_data_disk_allowed(self) -> None:
        _require_safe_target(_device("h" * 32, "/dev/sdb", mount_point="/mnt/data"))

    def test_destructive_resolution_checks_safe_target(self) -> None:
        service = StorageManagementService(backend=_FakeBackend([
            _device("i" * 32, "/dev/sda", is_boot=True),
        ]))
        with self.assertRaises(StorageError) as ctx:
            service._resolve_fingerprint("i" * 32, destructive=True)
        self.assertEqual(ctx.exception.code, "device_in_use")


class RaidMemberTests(unittest.TestCase):
    """阵列成员识别必须覆盖各后端标识形式，否则成员盘会被当成空闲盘。"""

    def test_windows_serial_numbers_are_treated_as_members(self) -> None:
        class _Backend:
            platform_name = "windows"

            def collect_raids(self):
                return [{
                    "kind": "storage_spaces",
                    "name": "Pool1",
                    "unique_id": "1111",
                    "members": ["SN-A", "SN-B"],
                }]

        service = StorageManagementService(backend=_Backend())
        members = service._existing_raid_members()  # noqa: SLF001
        self.assertEqual(members, {"SN-A", "SN-B"})

    def test_macos_disk_paths_are_treated_as_members(self) -> None:
        class _Backend:
            platform_name = "macos"

            def collect_raids(self):
                return [{
                    "kind": "appleraid",
                    "name": "MacRAID",
                    "members": ["/dev/disk2", "/dev/disk3"],
                }]

        service = StorageManagementService(backend=_Backend())
        members = service._existing_raid_members()  # noqa: SLF001
        self.assertEqual(members, {"/dev/disk2", "/dev/disk3"})

    def test_probe_failure_refuses_rather_than_returning_empty(self) -> None:
        class _Backend:
            platform_name = "linux"

            def collect_raids(self):
                raise StorageError("raid_probe_failed", "boom")

        service = StorageManagementService(backend=_Backend())
        with self.assertRaises(StorageError) as ctx:
            service._existing_raid_members()  # noqa: SLF001
        self.assertEqual(ctx.exception.code, "raid_probe_failed")

    def test_known_serial_is_not_treated_as_unresolved(self) -> None:
        """已知成员序列号是稳定标识，不能被当成"待解析设备"。"""

        class _Backend:
            platform_name = "windows"

        service = StorageManagementService(backend=_Backend())
        self.assertEqual(service._canonical_member("SN-A"), "SN-A")  # noqa: SLF001
        self.assertTrue(  # noqa: SLF001
            service._canonical_member("disk3").startswith("__UNRESOLVED__")
        )

    def test_posix_bare_device_name_matches_prefixed_form(self) -> None:
        """``sdb`` 与 ``/dev/sdb`` 必须归一到同一个标识。

        mdadm/ZFS 的部分输出只给裸名；不补前缀时它与设备清单里的
        ``/dev/sdb`` 永不相等，池内成员盘会被当成空闲盘重新分区。
        """

        class _Backend:
            platform_name = "linux"

        service = StorageManagementService(backend=_Backend())
        self.assertEqual(  # noqa: SLF001
            service._canonical_member("sdb"), service._canonical_member("/dev/sdb"),
        )
        self.assertEqual(  # noqa: SLF001
            service._canonical_member("md0"), service._canonical_member("/dev/md0"),
        )

    def test_bare_member_blocks_destructive_use_of_that_device(self) -> None:
        """清单里给裸名时，破坏性操作仍必须识别为"已被占用"。

        成员清单保留后端原样（审计需要原值），归一发生在比较侧；这里验证
        裸名成员与带前缀的设备判定为同一个标识。
        """

        class _Backend:
            platform_name = "linux"

            def collect_raids(self):
                return [{"kind": "mdadm", "name": "md0", "members": ["sdb1"]}]

        service = StorageManagementService(backend=_Backend())
        members = service._existing_raid_members()  # noqa: SLF001
        self.assertEqual(members, {"sdb1"})
        occupied = {service._canonical_member(item) for item in members}  # noqa: SLF001
        self.assertIn(service._canonical_member("/dev/sdb1"), occupied)  # noqa: SLF001

    def test_destroy_prefers_frozen_stable_target(self) -> None:
        """审批冻结的稳定标识必须命中当前清单，否则拒绝。"""

        class _Backend:
            platform_name = "linux"

            def __init__(self) -> None:
                self.destroyed: list[str] = []

            def collect_raids(self):
                return [
                    {"kind": "mdadm", "name": "md0", "unique_id": "UUID-A"},
                    {"kind": "mdadm", "name": "other", "unique_id": "UUID-B"},
                ]

            def destroy_raid(self, *, name: str):
                self.destroyed.append(name)
                return {"name": name}

        backend = _Backend()
        service = StorageManagementService(backend=backend)
        service.execute(
            _operation("destroy_raid", {
                "name": "renamed",
                "resolved_unique_id": "UUID-A",
                "confirmation": "MD0000",
            }),
            read_only=False,
        )
        # 稳定 ID 用于**确认是同一对象**，执行时仍要转成后端需要的标识：
        # Linux 的 destroy_raid 内部会拼 /dev/mdX，所以这里应是阵列名 md0。
        self.assertEqual(backend.destroyed, ["md0"])

    def test_destroy_rejects_when_frozen_target_vanished(self) -> None:
        class _Backend:
            platform_name = "linux"

            def collect_raids(self):
                return [{"kind": "mdadm", "name": "md0", "unique_id": "UUID-B"}]

            def destroy_raid(self, *, name: str):
                raise AssertionError("不应执行")

        service = StorageManagementService(backend=_Backend())
        result = service.execute(
            _operation("destroy_raid", {
                "name": "md0",
                "resolved_unique_id": "UUID-A",
                "confirmation": "MD0000",
            }),
            read_only=False,
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.error_code, "TARGET_CHANGED")


class MigrationRegressionTests(unittest.TestCase):
    def test_non_empty_target_rejected_when_migrating(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            (old_root / "cache").mkdir()
            (old_root / "cache" / "f.bin").write_bytes(b"x" * 8)
            target = Path(directory) / "new"
            target.mkdir()
            (target / "existing.txt").write_text("keep", encoding="utf-8")
            manager = DataRootManager(current_root=old_root)
            with self.assertRaises(DataRootError) as ctx:
                manager.switch(str(target), migrate_existing=True)
            self.assertEqual(ctx.exception.code, "target_not_empty")
            # 既有目标内容不能被动过。
            self.assertTrue((target / "existing.txt").exists())
            self.assertEqual(manager.current_root, old_root)

    def test_previous_root_reported_correctly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            target = Path(directory) / "new"
            manager = DataRootManager(current_root=old_root)
            result = manager.switch(str(target), migrate_existing=False)
            self.assertEqual(result["previous_root"], str(old_root))
            self.assertEqual(result["root"], str(target))

    def test_failed_migration_keeps_old_root_active(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            (old_root / "cache").mkdir()
            target = Path(directory) / "new"

            def boom(source: Path, destination: Path) -> None:
                raise OSError("disk full")

            manager = DataRootManager(current_root=old_root, copy_tree=boom)
            with self.assertRaises(DataRootError):
                manager.switch(str(target), migrate_existing=True)
            self.assertEqual(manager.current_root, old_root)
            self.assertFalse(target.exists())


class DataRootPersistenceTests(unittest.TestCase):
    def test_switch_persists_through_injected_writer(self) -> None:
        from node_agent.services.system_storage.actions import StorageActions
        import asyncio

        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            written: list[tuple[str, str, object]] = []
            actions = StorageActions(
                config_getter=lambda: {"storage_config": True, "data_root": str(old_root)},
                data_root=old_root,
                persist_config=lambda section, key, value: written.append((section, key, value)),
            )
            target = Path(directory) / "new"
            result = asyncio.run(actions.set_data_root({
                "request_id": "cfg-1",
                "data_root": str(target),
                "migrate_existing": False,
            }))
            self.assertTrue(result["ok"])
            # 依次写入：上一个根（供闸门在窗口内覆盖两侧）→ 新根 → 清空上一个根。
            self.assertEqual(
                written,
                [
                    ("plugin_runtime", "data_root_previous", str(old_root)),
                    ("plugin_runtime", "data_root", str(target)),
                    ("plugin_runtime", "data_root_previous", ""),
                ],
            )

    def test_mark_applied_failure_blocks_config_write(self) -> None:
        """标记已生效失败时，配置绝不能写入（崩溃窗口消除的守卫）。

        回归来源（Codex 第 37 轮附加）：标记原先在写配置**之后**，进程在
        两者之间崩溃会留下"配置指新根、日志未 applied"的状态，重启后恢复
        逻辑把正在使用的新根整目录删掉。标记先行后，标记失败必须发生在
        任何配置写入之前。
        """
        from unittest.mock import patch

        from node_agent.services.system_storage.actions import StorageActions
        from node_agent.services.system_storage import data_root as data_root_module
        import asyncio

        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            written: list[tuple[str, str, object]] = []
            actions = StorageActions(
                config_getter=lambda: {"storage_config": True, "data_root": str(old_root)},
                data_root=old_root,
                persist_config=lambda section, key, value: written.append((section, key, value)),
            )
            target = Path(directory) / "new"

            def failing_mark(target_path):
                raise OSError("标记写不进去")

            with patch.object(
                data_root_module, "mark_migration_applied", failing_mark,
            ):
                result = asyncio.run(actions.set_data_root({
                    "request_id": "cfg-mark",
                    "data_root": str(target),
                    "migrate_existing": False,
                }))
            self.assertFalse(result["ok"], "标记失败却返回成功")
            # 配置（data_root 本体）绝不能写进去；data_root_previous 可以
            # 出现（它在标记之后、写配置之前），但新根值不能落盘。
            data_root_writes = [v for s, k, v in written if k == "data_root"]
            self.assertEqual(data_root_writes, [], "标记失败后新根配置仍被写入")

    def test_missing_writer_fails_instead_of_pretending_success(self) -> None:
        from node_agent.services.system_storage.actions import StorageActions
        import asyncio

        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            actions = StorageActions(
                config_getter=lambda: {"storage_config": True},
                data_root=old_root,
            )
            result = asyncio.run(actions.set_data_root({
                "request_id": "cfg-2",
                "data_root": str(Path(directory) / "new"),
                "migrate_existing": False,
            }))
            self.assertFalse(result["ok"])
            self.assertEqual(result["error_code"], "storage_config_unsupported")


class RuntimeDataRootTests(unittest.TestCase):
    def test_switch_to_current_root_short_circuits_before_drain(self) -> None:
        """目标等于当前根时必须直接成功，不能被活动负载/抢闸挡住。

        同根判断若排在排空之后，「节点有活动任务」会让一次完全合法的幂等
        重投返回 NODE_BUSY。
        """
        import asyncio

        from node_agent.services.system_storage.actions import StorageActions

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "old"
            root.mkdir()
            written: list[str] = []
            actions = StorageActions(
                config_getter=lambda: {"storage_config": True, "data_root": str(root)},
                data_root=root,
                persist_config=lambda section, key, value: written.append(str(value)),
                # 恒有活动负载：如果同根判断排在排空之后，这里会触发 NODE_BUSY。
                active_resources=lambda: ("job-busy",),
            )
            result = asyncio.run(actions.set_data_root({
                "request_id": "cfg-same",
                "data_root": str(root),
                "migrate_existing": False,
            }))
            self.assertTrue(result["ok"], result)
            self.assertFalse(result["data"]["changed"])
            self.assertEqual(written, [])

    def test_absolute_data_root_is_used(self) -> None:
        from node_agent.plugins.runtime_port import _resolve_data_root

        configured = "/srv/data/rt" if os.name == "posix" else "D:\\srv\\data\\rt"
        resolved = _resolve_data_root(lambda: {"plugin_runtime": {"data_root": configured}})
        self.assertEqual(str(resolved), configured)

    def test_relative_data_root_falls_back_to_default(self) -> None:
        from node_agent.plugins.runtime_port import _resolve_data_root

        resolved = _resolve_data_root(lambda: {"plugin_runtime": {"data_root": "relative/path"}})
        self.assertEqual(Path(resolved).parts[-2:], ("data", "plugin_runtime"))

    def test_missing_config_falls_back_to_default(self) -> None:
        from node_agent.plugins.runtime_port import _resolve_data_root

        resolved = _resolve_data_root(lambda: {})
        self.assertEqual(Path(resolved).parts[-2:], ("data", "plugin_runtime"))

    def _actions(self, old_root: Path, *, persist, runtimes=()):
        """构造注入持久化入口的存储动作实例。"""
        from node_agent.services.system_storage.actions import StorageActions

        actions = StorageActions(
            config_getter=lambda: {"storage_config": True, "data_root": str(old_root)},
            data_root=old_root,
            persist_config=persist,
        )
        for runtime in runtimes:
            actions.register_runtime(runtime)
        return actions

    def test_persist_failure_restores_target_and_root(self) -> None:
        """持久化失败：目标目录不能残留字节，否则重试恒报 target_not_empty。"""
        import asyncio

        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            (old_root / "workload").mkdir()
            (old_root / "workload" / "job1").mkdir()
            (old_root / "workload" / "job1" / "f.bin").write_bytes(b"x" * 32)
            target = Path(directory) / "new"

            def failing_persist(section: str, key: str, value: object) -> None:
                raise OSError("disk full")

            actions = self._actions(old_root, persist=failing_persist)
            first = asyncio.run(actions.set_data_root({
                "request_id": "cfg-1",
                "data_root": str(target),
                "migrate_existing": True,
            }))
            self.assertFalse(first["ok"])
            self.assertEqual(actions._resolve_data_root(), old_root)  # noqa: SLF001
            self.assertFalse(target.exists() and any(target.iterdir()))

            # 同一目标重试必须能成功，且闸门已释放。
            written: list[str] = []
            actions2 = self._actions(
                old_root, persist=lambda section, key, value: written.append(str(value)),
            )
            second = asyncio.run(actions2.set_data_root({
                "request_id": "cfg-2",
                "data_root": str(target),
                "migrate_existing": True,
            }))
            self.assertTrue(second["ok"], second)
            # 成功路径：记上一个根 → 写新根 → 清空上一个根。
            self.assertEqual(written, [str(old_root), str(target), ""])
            self.assertTrue((target / "workload" / "job1" / "f.bin").exists())

    def test_runtime_reload_failure_rolls_back_persisted_root(self) -> None:
        """运行时切换失败：配置必须回滚到旧根。"""
        import asyncio

        from node_agent.plugins.runtime_port import NodePluginRuntimePort

        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            target = Path(directory) / "new"
            written: list[str] = []

            class _BrokenPort(NodePluginRuntimePort):
                """真实运行时的子类，只在切根时失败。"""

                def reload_data_root(self, new_root: Path) -> None:
                    raise OSError("cannot switch")

            actions = self._actions(
                old_root, persist=lambda section, key, value: written.append(str(value)),
            )
            actions.register_runtime(_BrokenPort(
                plugin_id="boom",
                websocket=None,
                config_getter=lambda: {"plugin_runtime": {"data_root": str(old_root)}},
                permissions=("runtime.workspace",),
                capabilities=("workspace",),
            ))
            result = asyncio.run(actions.set_data_root({
                "request_id": "cfg-3",
                "data_root": str(target),
                "migrate_existing": False,
            }))
            self.assertFalse(result["ok"])
            self.assertEqual(result["error_code"], "RUNTIME_RELOAD_FAILED")
            # 写上一个根 → 写新根 → 回滚时写回旧根（并清掉上一个根标记）。
            self.assertEqual(written[0], str(old_root))
            self.assertEqual(written[1], str(target))
            self.assertIn(str(old_root), written[2:])
            self.assertEqual(actions._resolve_data_root(), old_root)  # noqa: SLF001

    def test_successful_switch_commits_and_keeps_content(self) -> None:
        import asyncio

        with tempfile.TemporaryDirectory() as directory:
            old_root = Path(directory) / "old"
            old_root.mkdir()
            (old_root / "workload").mkdir()
            (old_root / "workload" / "job1").mkdir()
            (old_root / "workload" / "job1" / "f.bin").write_bytes(b"y" * 16)
            target = Path(directory) / "new"
            written: list[str] = []
            actions = self._actions(
                old_root, persist=lambda section, key, value: written.append(str(value)),
            )
            result = asyncio.run(actions.set_data_root({
                "request_id": "cfg-4",
                "data_root": str(target),
                "migrate_existing": True,
            }))
            self.assertTrue(result["ok"], result)
            self.assertTrue((target / "workload" / "job1" / "f.bin").exists())
            self.assertEqual(actions._resolve_data_root(), target)  # noqa: SLF001


if __name__ == "__main__":
    unittest.main()


class RecurringDefectPatternTests(unittest.TestCase):
    """把这几轮反复出现的缺陷模式固化成断言，避免再靠外部审查发现。

    每条对应对手审查实际抓到的回归，修好后必须长期保持。
    """

    def test_all_write_apis_check_reclaim_marker(self) -> None:
        """所有落盘 API 都必须参与单资源互斥。

        31-01 曾只修了 ``write_json``；34-E1 又发现**只检查一次**不够——
        检查通过后 GC 抢占就能删掉刚写的文件。现在要求每个落盘 API 都进入
        ``_resource_write_guard``（内部先拒已被回收的目录，再持有
        ``.writing`` 标记直到落盘结束），且 GC 侧在抢占后与删除前都复核它。
        """
        from pathlib import Path

        base = Path(__file__).resolve().parents[3]
        source = (base / "node_agent/plugins/runtime_port.py").read_text(encoding="utf-8")
        gc_source = (
            base / "node_agent/services/system_storage/data_root.py"
        ).read_text(encoding="utf-8")

        offenders = []
        for name in ("write_json", "extract_tar", "extract_zip", "remove", "move"):
            marker = f"def {name}("
            if marker not in source:
                offenders.append(f"{name}:missing")
                continue
            body = source.split(marker, 1)[1][:2000]
            if "_write_allowed" not in body:
                continue
            if "_resource_write_guard" not in body:
                offenders.append(name)
        self.assertEqual(offenders, [], f"这些落盘 API 未进入写标记保护: {offenders}")

        # 写入方留痕还不够：GC 必须在抢占后与删除前都复核 .writing。
        self.assertIn("WRITING_MARKER_NAME", gc_source)
        reclaim = gc_source.split("def _claim_for_reclaim(", 1)[1][:2600]
        self.assertIn("WRITING_MARKER_NAME", reclaim, "回收方抢占后未复核在写标记")
        delete_block = gc_source.split("size = _tree_size(", 1)[1][:1400]
        self.assertIn("WRITING_MARKER_NAME", delete_block, "删除前未复核在写标记")

    def test_reclaim_marker_owner_pid_is_written_or_claim_released(self) -> None:
        """标记写 pid 失败必须撤销抢占，否则别人会误判失主接管活标记。"""
        from pathlib import Path

        module = Path(__file__).resolve().parents[3] / "node_agent/services/system_storage/data_root.py"
        source = module.read_text(encoding="utf-8")
        body = source.split("def _claim_for_reclaim(", 1)[1][:2600]
        self.assertIn("write_failed", body)
        self.assertIn("_release_reclaim_claim(claim, directory)", body)

    def test_clear_journal_failure_is_logged_not_swallowed(self) -> None:
        """清日志失败必须留痕：残留日志会让下次切根误判（32-01 同类）。"""
        from pathlib import Path

        module = Path(__file__).resolve().parents[3] / "node_agent/services/system_storage/data_root.py"
        source = module.read_text(encoding="utf-8")
        body = source.split("def _clear_migration_journal(", 1)[1][:900]
        self.assertIn("_LOGGER.error", body, "清日志失败被静默吞掉")
