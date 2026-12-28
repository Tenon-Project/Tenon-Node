"""受管用户注册表与服务的单元测试。

使用临时 SQLite 与假的 ``useradd``/``userdel`` 执行器，不触碰真实系统账户。
"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from node_agent.services.system_users import contracts as C
from node_agent.services.system_users import registry as R
from node_agent.services.system_users.service import ServiceConfig, SystemUserService


class RecordingBackend:
    """记录语义调用并默认成功的平台后端替身。"""

    provides_passwd = True

    def __init__(self, *, fail: dict[str, str] | None = None) -> None:
        """``fail``：方法名 → 失败原文。"""
        self.calls: list[tuple[str, ...]] = []
        self.fail = fail or {}

    def _record(self, method: str, **kwargs: object) -> object:
        """记录一次语义调用。"""
        from node_agent.services.system_users.backends import CommandOutcome

        self.calls.append((method, *(f"{k}={v}" for k, v in kwargs.items())))
        if method in self.fail:
            return CommandOutcome.failure(self.fail[method])
        return CommandOutcome(ok=True)

    def available(self, which: object) -> bool:
        """替身永远可用。"""
        return True

    def create_user(self, **kwargs: object) -> object:
        """记录创建。"""
        return self._record("create", **kwargs)

    def modify_shell(self, username: str, shell: str) -> object:
        """记录改 shell。"""
        return self._record("modify_shell", username=username, shell=shell)

    def set_groups(self, username: str, groups: tuple[str, ...], *, append: bool) -> object:
        """记录组调整。"""
        return self._record("set_groups", username=username, groups=groups, append=append)

    def set_locked(self, username: str, *, locked: bool, restore_shell: str = "") -> object:
        """记录锁定。"""
        return self._record(
            "set_locked", username=username, locked=locked, restore_shell=restore_shell,
        )

    def delete_user(self, username: str) -> object:
        """记录删除。"""
        return self._record("delete", username=username)

    def kill_user_processes(self, username: str) -> None:
        """记录杀进程。"""
        self.calls.append(("kill", username))

    def kill_owned_job_processes(self, username: str, *, owner_plugin_id: str, workload_id: str) -> None:
        """记录 Linux 精确任务终止（不能退化为泛 UID 或用户杀进程）。"""
        self.calls.append(("kill_owned_job", username, owner_plugin_id, workload_id))

    def account_exists(self, username: str) -> bool:
        """替身不管理真实账户。"""
        return False

    def missing_account_marker(self, raw: str) -> bool:
        """替身不产生缺失语义。"""
        return "does not exist" in raw.lower()


class _CommandRecorder:
    """记录用户管理命令调用，并模拟成功。"""

    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.fail_on: set[str] = set()

    def __call__(self, argv: tuple[str, ...], *args: object, **kwargs: object) -> None:
        del args, kwargs
        self.calls.append(argv)
        if argv[0] in self.fail_on:
            raise C.SystemUserError("operation_failed", f"{argv[0]} failed")


@pytest.fixture
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """把注册表指向临时 SQLite 并建表。"""
    from peewee import SqliteDatabase

    from utils import model as model_module

    database = SqliteDatabase(str(tmp_path / "test.db"))
    monkeypatch.setattr(model_module.ManagedUserRecord._meta, "database", database, raising=False)
    database.bind([model_module.ManagedUserRecord], bind_refs=False, bind_backrefs=False)
    database.connect(reuse_if_open=True)
    database.create_tables([model_module.ManagedUserRecord], safe=True)
    try:
        yield database
    finally:
        database.drop_tables([model_module.ManagedUserRecord], safe=True)
        database.close()


@pytest.fixture
def service(tmp_path: Path, isolated_db) -> SystemUserService:
    """构建指向临时目录的服务实例。"""
    return SystemUserService(
        config=ServiceConfig(enforce_quota="off"),
        data_root=tmp_path / "plugin_runtime",
    )


class TestRegistry:
    """注册表串行写与唯一约束。"""

    def test_create_and_lookup(self, isolated_db) -> None:
        """写入后可按用户名与 owner key 双向查回。"""
        with R.write_transaction():
            R.create_record(
                username="smu-abc", uid=1500, gid=1500, group_name="smu-abc",
                tags="temp:platform", owner_plugin_id="owner-a",
                external_key="key-1", kind="platform", created_at=time.time(),
            )
        assert R.get_by_username("smu-abc") is not None
        assert R.get_by_owner_key("owner-a", "key-1") is not None
        assert R.get_by_owner_key("owner-b", "key-1") is None

    def test_username_unique(self, isolated_db) -> None:
        """重复用户名必须撞唯一约束。"""
        with R.write_transaction():
            R.create_record(username="dup", uid=1500, gid=1500, group_name="dup", created_at=0.0)
        with pytest.raises(Exception):
            with R.write_transaction():
                R.create_record(username="dup", uid=1501, gid=1501, group_name="dup", created_at=0.0)

    def test_owner_key_unique(self, isolated_db) -> None:
        """同一 owner 下重复 external_key 必须撞唯一约束。"""
        with R.write_transaction():
            R.create_record(
                username="smu-a", uid=1500, gid=1500, group_name="smu-a",
                owner_plugin_id="owner", external_key="k", created_at=0.0,
            )
        with pytest.raises(Exception):
            with R.write_transaction():
                R.create_record(
                    username="smu-b", uid=1501, gid=1501, group_name="smu-b",
                    owner_plugin_id="owner", external_key="k", created_at=0.0,
                )

    def test_increment_refs_dedupes(self, isolated_db) -> None:
        """同一 ref 重复自增只算一次。"""
        with R.write_transaction():
            record = R.create_record(username="smu-a", uid=1500, gid=1500, group_name="smu-a", created_at=0.0)
        assert R.increment_refs(record, "job-1") is True
        assert R.increment_refs(record, "job-1") is False
        assert record.active_refs == 1
        assert R.increment_refs(record, "job-2") is True
        assert record.active_refs == 2

    def test_decrement_refs_ignores_unknown(self, isolated_db) -> None:
        """释放未持有的 ref 不递减，避免重复 release 导致计数漂移。"""
        with R.write_transaction():
            record = R.create_record(username="smu-a", uid=1500, gid=1500, group_name="smu-a", created_at=0.0)
        R.increment_refs(record, "job-1")
        assert R.decrement_refs(record, "job-missing") == 1
        assert R.decrement_refs(record, "job-1") == 0
        assert record.status == "idle"

    def test_status_transition_back_to_active(self, isolated_db) -> None:
        """重新获取引用时 idle 回到 active。"""
        with R.write_transaction():
            record = R.create_record(
                username="smu-a", uid=1500, gid=1500, group_name="smu-a",
                status="idle", created_at=0.0,
            )
        R.increment_refs(record, "job-1")
        assert record.status == "active"


class TestHomePath:
    """受管 home 根的路径派生与越界防护。"""

    def test_home_root_is_owner_scoped(self, service: SystemUserService) -> None:
        """不同 owner 的 home 根必须互相不包含。"""
        first = service.home_root("owner-a")
        second = service.home_root("owner-b")
        assert first != second
        assert second not in first.parents

    def test_home_root_rejects_traversal(self, service: SystemUserService) -> None:
        """owner 中的 .. 必须拒绝。"""
        with pytest.raises(C.SystemUserError):
            service.home_root("../escape")

    def test_admin_home_uses_panel_bucket(self, service: SystemUserService) -> None:
        """管理员用户落在 _panel 桶内。"""
        assert "_panel" in str(service.home_root(""))


class TestEnsureRelease:
    """临时用户的幂等 ensure / release 语义（用假命令执行器）。"""

    def test_ensure_requires_owner(self, service: SystemUserService) -> None:
        """owner 非法必须拒绝。"""
        with pytest.raises(C.SystemUserError):
            service.ensure_temporary_user(owner_plugin_id="../evil", external_key="k1")

    def test_ensure_requires_valid_key(self, service: SystemUserService) -> None:
        """external_key 含路径片段必须拒绝。"""
        for key in ("..", "a/../b", ""):
            with pytest.raises(C.SystemUserError):
                service.ensure_temporary_user(owner_plugin_id="owner", external_key=key)

    def test_release_missing_is_idempotent(self, service: SystemUserService) -> None:
        """释放不存在的用户返回未释放而不是报错。"""
        result = service.release_temporary_user(owner_plugin_id="owner", external_key="missing")
        assert result["released"] is False
        assert result["active_refs"] == 0

    def test_cleanup_missing_is_not_found(self, service: SystemUserService) -> None:
        """清理不存在的用户返回 not_found。"""
        result = service.cleanup_temporary_user(owner_plugin_id="owner", external_key="missing")
        assert result["status"] == "not_found"

    def test_list_is_owner_scoped(self, service: SystemUserService, isolated_db) -> None:
        """列表只能看到本 owner 的临时用户。"""
        with R.write_transaction():
            R.create_record(
                username="smu-x", uid=1500, gid=1500, group_name="smu-x",
                tags="temp:platform", owner_plugin_id="owner-a",
                external_key="k1", kind="platform", home_path="/tmp/x", created_at=0.0,
            )
            R.create_record(
                username="smu-y", uid=1501, gid=1501, group_name="smu-y",
                tags="temp:platform", owner_plugin_id="owner-b",
                external_key="k1", kind="platform", home_path="/tmp/y", created_at=0.0,
            )
        rows = service.list_temporary_users(owner_plugin_id="owner-a")
        assert [row["username"] for row in rows] == ["smu-x"]

    def test_cleanup_rejects_non_temporary(self, service: SystemUserService, isolated_db) -> None:
        """插件面不能清理非 temp:* 用户。"""
        with R.write_transaction():
            R.create_record(
                username="general-a", uid=1600, gid=1600, group_name="general-a",
                tags="service", owner_plugin_id="owner-a",
                external_key="k2", kind="general", home_path="/tmp/g", created_at=0.0,
            )
        with pytest.raises(C.SystemUserError) as excinfo:
            service.cleanup_temporary_user(owner_plugin_id="owner-a", external_key="k2")
        assert excinfo.value.code == "permission_denied"

    def test_cleanup_blocks_on_active_refs(self, service: SystemUserService, isolated_db) -> None:
        """引用未释放且非 force 时必须拒绝清理。"""
        with R.write_transaction():
            R.create_record(
                username="smu-z", uid=1500, gid=1500, group_name="smu-z",
                tags="temp:platform", owner_plugin_id="owner-a",
                external_key="k3", kind="platform", home_path="/tmp/z",
                active_refs=2, refs="job-1,job-2", created_at=0.0,
            )
        with pytest.raises(C.SystemUserError) as excinfo:
            service.cleanup_temporary_user(owner_plugin_id="owner-a", external_key="k3")
        assert excinfo.value.code == "conflict"

    def test_cross_owner_isolation(self, service: SystemUserService, isolated_db) -> None:
        """跨 owner 的 ensure 不会复用他人记录。"""
        with R.write_transaction():
            R.create_record(
                username="smu-shared", uid=1500, gid=1500, group_name="smu-shared",
                tags="temp:platform", owner_plugin_id="owner-a",
                external_key="same-key", kind="platform", home_path="/tmp/s", created_at=0.0,
            )
        # owner-b 用同一个 external_key 不能命中 owner-a 的记录。
        assert R.get_by_owner_key("owner-b", "same-key") is None


class TestManageGuards:
    """管理面保护规则在服务层生效。"""

    def test_update_rejects_unmanaged_user(self, service: SystemUserService) -> None:
        """修改未登记用户必须拒绝（不碰系统原有账户）。"""
        result = service.update_user("req-1", C.UserUpdateSpec(username="daemon", shell="/bin/sh"))
        assert result.ok is False
        assert result.error_code == "permission_denied"

    def test_delete_rejects_unmanaged_user(self, service: SystemUserService) -> None:
        """删除未登记用户必须拒绝。"""
        result = service.delete_user("req-2", C.UserDeleteSpec(username="root", remove_home=True))
        assert result.ok is False
        assert result.error_code == "permission_denied"

    def test_create_rejects_reserved_prefix(self, service: SystemUserService) -> None:
        """管理员不能占用系统保留前缀。"""
        result = service.create_user("req-3", C.UserCreateSpec(username="smu-forged", shell="/usr/sbin/nologin"))
        assert result.ok is False
        assert result.error_code == "invalid_parameter"

    def test_create_rejects_privileged_group(self, service: SystemUserService, monkeypatch) -> None:
        """创建时附加提权组必须拒绝。"""
        monkeypatch.setattr(
            "node_agent.services.system_users.service._group_exists",
            lambda _name: True,
        )
        result = service.create_user(
            "req-4",
            C.UserCreateSpec(username="alice", shell="/usr/sbin/nologin", extra_groups=("sudo",)),
        )
        assert result.ok is False
        assert result.error_code == "permission_denied"

    def test_create_rejects_bad_shell(self, service: SystemUserService) -> None:
        """shell 白名单外的取值必须拒绝。"""
        result = service.create_user(
            "req-5",
            C.UserCreateSpec(username="alice", shell="/tmp/evil"),
        )
        assert result.ok is False
        assert result.error_code == "invalid_parameter"

    def test_cleanup_reports_per_username(self, service: SystemUserService) -> None:
        """批量清理逐条返回，未知用户标 not_found。"""
        result = service.cleanup_users("req-6", ("nobody-known",), force=False)
        assert result.operation == "cleanup"
        assert result.results[0]["status"] == "not_found"
        assert result.ok is True


class TestGarbageCollection:
    """GC 的宽限期与活动负载保护。"""

    def test_grace_period_skips_recent(self, service: SystemUserService, isolated_db) -> None:
        """宽限期内的临时用户不回收。"""
        now = time.time()
        with R.write_transaction():
            R.create_record(
                username="smu-recent", uid=1500, gid=1500, group_name="smu-recent",
                tags="temp:platform", owner_plugin_id="owner", external_key="k",
                kind="platform", home_path="/tmp/recent", status="idle",
                last_active_at=now, created_at=now,
            )
        report = service.collect_garbage()
        assert "smu-recent" not in report["reclaimed"]

    def test_active_workload_skips_recent(self, service: SystemUserService, isolated_db) -> None:
        """正在运行的任务对应的 job 用户必须跳过。"""
        now = time.time()
        with R.write_transaction():
            R.create_record(
                username="sm-work-abc", uid=1500, gid=1500, group_name="sm-work-abc",
                tags="temp:job", owner_plugin_id=None, external_key="job:live-job",
                kind="job", home_path=None, status="idle",
                last_active_at=now - 100 * 3600, created_at=now - 100 * 3600,
            )
        report = service.collect_garbage(active_workloads=("live-job",))
        assert "sm-work-abc" in report["skipped"]
        assert "sm-work-abc" not in report["reclaimed"]

    def test_non_temporary_is_never_collected(self, service: SystemUserService, isolated_db) -> None:
        """非 temp:* 用户不参与 GC。"""
        past = time.time() - 1000 * 3600
        with R.write_transaction():
            R.create_record(
                username="service-a", uid=1500, gid=1500, group_name="service-a",
                tags="service", kind="general", home_path="/tmp/svc",
                status="idle", last_active_at=past, created_at=past,
            )
        report = service.collect_garbage()
        assert "service-a" not in report["reclaimed"]


class TestQuotaConfig:
    """配额模式在服务层的失败语义。"""

    def test_enforce_on_raises_when_unsupported(self, tmp_path: Path, isolated_db) -> None:
        """on 模式遇到不支持的文件系统必须报错。"""
        service = SystemUserService(
            config=ServiceConfig(enforce_quota="on"),
            data_root=tmp_path / "plugin_runtime",
        )

        class _Unsupported:
            def detect(self, _path):  # noqa: ANN001
                from node_agent.services.system_users.quota import QuotaCapability

                return QuotaCapability("none", False, "无 prjquota")

        service._quota = _Unsupported()  # type: ignore[assignment]
        service._volumes.available = lambda: False
        with pytest.raises(C.SystemUserError) as excinfo:
            service._apply_quota(tmp_path / "home", 10 * 1024 * 1024, action="创建")
        assert excinfo.value.code == "quota_unsupported"

    def test_auto_degrades_without_raising(self, tmp_path: Path, isolated_db) -> None:
        """auto 模式降级为巡检且不抛错。"""
        service = SystemUserService(
            config=ServiceConfig(enforce_quota="auto"),
            data_root=tmp_path / "plugin_runtime",
        )

        class _Unsupported:
            def detect(self, _path):  # noqa: ANN001
                from node_agent.services.system_users.quota import QuotaCapability

                return QuotaCapability("none", False, "无 prjquota")

        service._quota = _Unsupported()  # type: ignore[assignment]
        service._volumes.available = lambda: False
        decision = service._apply_quota(tmp_path / "home", 10 * 1024 * 1024, action="创建")
        assert decision.enforced is False
        # 无 project quota 且容量卷不可用时，reason 取平台可行动原因：
        # Linux 在缺 CAP_SYS_ADMIN 时报告卷挂载限制，其他平台保留探测原因。
        assert decision.reason


class TestRealArgv:
    """成功路径下的平台命令语义必须与预期一致。

    只测「非法输入被拒绝」不足以证明白名单真的生效：拒绝可能发生在更早的
    某一步，而合法输入仍可能带着未校验的值进后端。这里注入 RecordingBackend
    直接断言语义调用参数。
    """

    def _install_recorder(self, service: SystemUserService, monkeypatch: pytest.MonkeyPatch) -> RecordingBackend:
        """把后端替换为记录器。"""
        recorder = RecordingBackend()
        monkeypatch.setattr(service, "_backend", lambda: recorder)
        monkeypatch.setattr(
            type(service), "_backend_or_raise",
            lambda self, action: recorder,
        )
        return recorder

    def test_create_builds_allowlisted_argv(
        self,
        service: SystemUserService,
        isolated_db,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """合法创建只把校验过的用户名、shell 与组放进 argv。"""
        recorder = self._install_recorder(service, monkeypatch)
        monkeypatch.setattr(
            "node_agent.services.system_users.service._group_exists",
            lambda name: name == "video",
        )
        # ``_ensure_not_taken`` 在创建前查询同名用户，必须返回 None；
        # ``_create_account`` 在后端成功后才查，此时返回新账户。
        created: list[str] = []
        original_entry = __import__(
            "node_agent.services.system_users.service", fromlist=["_passwd_entry"]
        )._passwd_entry

        def _entry_after_create(name):  # noqa: ANN001
            return _FakePasswd(1500, f"/home/{name}") if name in created else (
                original_entry(name) if False else None
            )

        monkeypatch.setattr(
            "node_agent.services.system_users.service._passwd_entry",
            _entry_after_create,
        )
        original_create = SystemUserService._create_account

        def _record_create(self, **kwargs):  # noqa: ANN001
            created.append(kwargs["username"])
            return original_create(self, **kwargs)

        monkeypatch.setattr(SystemUserService, "_create_account", _record_create)
        result = service.create_user(
            "req-argv",
            C.UserCreateSpec(
                username="alice",
                shell="/bin/bash",
                extra_groups=("video",),
                tags=("service",),
                note="note",
            ),
        )
        assert result.ok is True, result.message
        create_calls = [call for call in recorder.calls if call[0] == "create"]
        assert len(create_calls) == 1
        call = create_calls[0]
        assert any(item == "username=alice" for item in call)
        assert any(item == "shell=/bin/bash" for item in call)
        assert any("video" in item for item in call)

    def test_temporary_user_argv_uses_nologin(
        self,
        service: SystemUserService,
        isolated_db,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        """临时用户必须以 nologin 创建，且 home 落在受管根内。"""
        recorder = self._install_recorder(service, monkeypatch)
        monkeypatch.setattr(
            "node_agent.services.system_users.service._passwd_entry",
            lambda name: _FakePasswd(1500, f"/home/{name}") if name.startswith("smu-") and any(call[0] == "create" for call in recorder.calls) else None,
        )
        info = service.ensure_temporary_user(
            owner_plugin_id="owner-a",
            external_key="panel-user-1",
            acquire_ref="job-1",
        )
        assert info["username"].startswith("smu-")
        assert info["home_path"].startswith(str(service.home_root("owner-a")))
        create_calls = [call for call in recorder.calls if call[0] == "create"]
        assert len(create_calls) == 1, recorder.calls
        assert any("shell=/usr/sbin/nologin" in item for item in create_calls[0]), recorder.calls
        assert any(f"username={info['username']}" in item for item in create_calls[0]), recorder.calls


class TestGcReclaim:
    """GC 成功回收路径。"""

    def test_reclaims_expired_temporary_user(
        self,
        service: SystemUserService,
        isolated_db,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """超期且无引用的临时用户被删除记录并清目录。"""
        monkeypatch.setattr(
            SystemUserService, "_backend_or_raise", lambda self, action: RecordingBackend(),
        )
        monkeypatch.setattr(SystemUserService, "_backend", lambda self: RecordingBackend())
        monkeypatch.setattr(service, "_kill_user_processes", lambda _name: None)
        home = service.home_root("owner") / "k" / "home"
        home.mkdir(parents=True)
        (home / "cache.bin").write_bytes(b"x" * 32)
        past = time.time() - 1000 * 3600
        with R.write_transaction():
            R.create_record(
                username="smu-expired", uid=1500, gid=1500, group_name="smu-expired",
                tags="temp:platform", owner_plugin_id="owner", external_key="k",
                kind="platform", home_path=str(home), status="idle",
                last_active_at=past, created_at=past,
            )
        report = service.collect_garbage()
        assert "smu-expired" in report["reclaimed"]
        assert R.get_by_username("smu-expired") is None
        assert not home.exists()

    def test_job_user_reclaimed_when_workload_gone(
        self,
        service: SystemUserService,
        isolated_db,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """任务结束且超过宽限期后，job 用户被回收。"""
        monkeypatch.setattr(
            SystemUserService, "_backend_or_raise", lambda self, action: RecordingBackend(),
        )
        monkeypatch.setattr(SystemUserService, "_backend", lambda self: RecordingBackend())
        monkeypatch.setattr(service, "_kill_user_processes", lambda _name: None)
        past = time.time() - 1000 * 3600
        with R.write_transaction():
            R.create_record(
                username="sm-work-gone", uid=1500, gid=1500, group_name="sm-work-gone",
                tags="temp:job", owner_plugin_id=None, external_key="job:finished",
                kind="job", home_path=None, status="idle",
                last_active_at=past, created_at=past,
            )
        report = service.collect_garbage(active_workloads=())
        assert "sm-work-gone" in report["reclaimed"]
        assert R.get_by_username("sm-work-gone") is None


class _FakePasswd:
    """最小 passwd 条目替身。"""

    def __init__(self, uid: int, home: str) -> None:
        self.pw_name = "fake"
        self.pw_uid = uid
        self.pw_gid = uid
        self.pw_dir = home
        self.pw_shell = "/usr/sbin/nologin"
