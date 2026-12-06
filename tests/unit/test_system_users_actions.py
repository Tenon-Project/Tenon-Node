"""``node:system_user_*`` 协议处理的端到端测试（临时 SQLite + 假账户命令）。"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from node_agent.services.system_users import contracts as C
from node_agent.services.system_users import registry as R
from node_agent.services.system_users.actions import handle_manage, handle_query
from node_agent.services.system_users.service import SystemUserService as ServiceUserServiceImpl
# RecordingBackend 内联于本文件末尾（pytest importlib 模式下无包结构可共享）



@pytest.fixture
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """把注册表指向临时 SQLite。"""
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
def config_getter(tmp_path: Path):
    """返回指向临时数据根的配置读取器。"""
    def getter() -> dict[str, object]:
        return {
            "plugin_runtime": {"data_root": str(tmp_path / "plugin_runtime")},
            "user_management": {"enforce_quota": "off"},
        }

    return getter


def _make_service(config_getter) -> object:
    """构建指向临时数据根的服务实例（跨仓互认测试用）。"""
    from node_agent.services.system_users.service import ServiceConfig, SystemUserService

    raw: dict[str, object] = {}
    try:
        config = config_getter() or {}
        section = config.get("user_management")
        raw = section if isinstance(section, dict) else {}
    except Exception:  # noqa: BLE001
        raw = {}
    return SystemUserService(config=ServiceConfig.from_config(raw))


class TestQueryAction:
    """只读查询回执的字段完整性。"""

    def test_query_returns_managed_users(self, isolated_db, config_getter) -> None:
        """注册表内用户以 managed 来源返回。"""
        with R.write_transaction():
            R.create_record(
                username="smu-abc", uid=1500, gid=1500, group_name="smu-abc",
                tags="temp:platform", owner_plugin_id="owner",
                external_key="k", kind="platform", home_path="/tmp/x",
                quota_bytes=1024, created_at=time.time(),
            )
        result = handle_query(
            {"request_id": "req-1", "source": "managed"}, config_getter=config_getter,
        )
        assert result.ok is True
        assert result.total == 1
        assert result.users[0]["username"] == "smu-abc"
        assert result.users[0]["source"] == "managed"

    def test_query_rejects_unknown_field(self, isolated_db, config_getter) -> None:
        """未知字段必须回执 invalid_parameter，而不是抛异常。"""
        result = handle_query(
            {"request_id": "req-1", "bogus": True}, config_getter=config_getter,
        )
        assert result.ok is False
        assert result.error_code == "invalid_parameter"

    def test_query_pagination_slices(self, isolated_db, config_getter) -> None:
        """分页只返回请求页的切片，total 仍是全量。"""
        now = time.time()
        with R.write_transaction():
            for index in range(5):
                R.create_record(
                    username=f"smu-{index}", uid=1500 + index, gid=1500 + index,
                    group_name=f"smu-{index}", tags="temp:platform",
                    owner_plugin_id="owner", external_key=f"k{index}",
                    kind="platform", home_path=f"/tmp/{index}", created_at=now + index,
                )
        result = handle_query(
            {"request_id": "req-1", "source": "managed", "page": 2, "page_size": 2},
            config_getter=config_getter,
        )
        assert result.total == 5
        assert len(result.users) == 2


class TestManageAction:
    """写操作回执的错误码透传。"""

    def test_manage_rejects_bad_operation(self, isolated_db, config_getter) -> None:
        """operation 闭集之外必须回执错误。"""
        result = handle_manage(
            {"request_id": "r1", "operation": "nuke"}, config_getter=config_getter,
        )
        assert result.ok is False
        assert result.error_code == "invalid_parameter"

    def test_manage_delete_unknown_is_rejected(self, isolated_db, config_getter) -> None:
        """删除未登记用户回执 permission_denied。"""
        result = handle_manage(
            {
                "request_id": "r1",
                "operation": "delete",
                "delete": {"username": "root", "remove_home": True},
            },
            config_getter=config_getter,
        )
        assert result.ok is False
        assert result.error_code == "permission_denied"

    def test_manage_cleanup_returns_per_item(self, isolated_db, config_getter) -> None:
        """批量清理回执逐条结果。"""
        result = handle_manage(
            {
                "request_id": "r1",
                "operation": "cleanup",
                "cleanup": {"usernames": ["ghost-a", "ghost-b"], "force": False},
            },
            config_getter=config_getter,
        )
        assert result.operation == "cleanup"
        assert len(result.results) == 2
        assert {item["status"] for item in result.results} == {"not_found"}

    def test_manage_config_error_does_not_raise(self, isolated_db) -> None:
        """配置读取器抛错时仍要回执，不能让 Panel 等超时。"""
        def broken() -> dict[str, object]:
            raise RuntimeError("config unavailable")

        result = handle_manage(
            {
                "request_id": "r1",
                "operation": "delete",
                "delete": {"username": "nobody-x"},
            },
            config_getter=broken,
        )
        assert result.ok is False
        assert result.error_code in {"permission_denied", "operation_failed"}


class TestCrossRecognition:
    """Panel 形状载荷 → 节点回执的跨仓互认（回归防线）。

    Panel 与节点各自的 DTO 单测都绿并不能证明两端互认——曾因此让整条
    update 链路断链（spec 缺 username）仍全绿。这里用 Panel 实际组装的
    payload 形状直接打节点入口。
    """

    def test_panel_update_shape_reaches_node_success(
        self, isolated_db, config_getter, monkeypatch
    ) -> None:
        """Panel 组装的 update spec（含 username + 被改字段）在节点侧成功。"""
        monkeypatch.setattr(
            "node_agent.services.system_users.service._passwd_entry",
            lambda _name: _PanelFakePasswd(1500, "/home/alice"),
        )
        with R.write_transaction():
            R.create_record(
                username="alice", uid=1500, gid=1500, group_name="alice",
                tags="service", kind="general", created_at=0.0,
            )
        # handle_manage 每次调用都经 _service_from_config 重建服务实例，
        # 拦截必须在类级别打补丁，让重建出来的实例也走记录器。
        recorder = RecordingBackend()
        monkeypatch.setattr(ServiceUserServiceImpl, "_backend", lambda self: recorder, raising=False)
        calls = recorder.calls
        # Panel 端 api/system_users.update_user 实际下发的形状：
        # {"username": ..., "locked": True}（只含被改字段 + username）。
        result = handle_manage(
            {
                "request_id": "r-cross",
                "operation": "update",
                "update": {"username": "alice", "locked": True},
            },
            config_getter=config_getter,
        )
        assert result.ok is True, result.message
        assert any(call[0] == "set_locked" for call in calls), calls

    def test_panel_create_shape_reaches_node_success(
        self, isolated_db, config_getter, monkeypatch
    ) -> None:
        """Panel 组装的 create spec（闭集字段）在节点侧成功并落注册表。"""
        monkeypatch.setattr(
            "node_agent.services.system_users.service._group_exists",
            lambda _name: False,
        )
        # _ensure_not_taken 在创建前查询同名用户，必须返回 None；
        # _create_account 在 useradd 之后才查，此时返回新账户。
        created: list[str] = []
        monkeypatch.setattr(
            "node_agent.services.system_users.service._passwd_entry",
            lambda name: _PanelFakePasswd(1600, f"/data/x/{name}") if name in created else None,
        )
        recorder = RecordingBackend()
        monkeypatch.setattr(ServiceUserServiceImpl, "_backend", lambda self: recorder, raising=False)
        original_create = ServiceUserServiceImpl._create_account

        def _record_create(self, **kwargs):  # noqa: ANN001
            created.append(kwargs["username"])
            return original_create(self, **kwargs)

        monkeypatch.setattr(ServiceUserServiceImpl, "_create_account", _record_create)
        result = handle_manage(
            {
                "request_id": "r-cross-create",
                "operation": "create",
                "create": {
                    "username": "bobcross",
                    "shell": "/bin/bash",
                    "extra_groups": [],
                    "tags": [],
                    "create_home": False,
                    "note": "",
                },
            },
            config_getter=config_getter,
        )
        assert result.ok is True, result.message
        assert R.get_by_username("bobcross") is not None


class _PanelFakePasswd:
    """跨仓互认测试用的最小 passwd 替身。"""

    def __init__(self, uid: int, home: str) -> None:
        self.pw_name = "fake"
        self.pw_uid = uid
        self.pw_gid = uid
        self.pw_dir = home
        self.pw_shell = "/bin/bash"


class RecordingBackend:
    """记录语义调用并默认成功的平台后端替身（见 tests/unit 用法）。"""

    provides_passwd = True

    def __init__(self, *, fail: dict[str, str] | None = None) -> None:
        """``fail``：方法名 → 失败原文。"""
        self.calls: list[tuple[str, ...]] = []
        self.fail = fail or {}

    def _record(self, method: str, **kwargs: object) -> object:
        """记录一次语义调用并按 ``fail`` 决定成败。"""
        self.calls.append((method, *(f"{k}={v}" for k, v in kwargs.items())))
        from node_agent.services.system_users.backends import CommandOutcome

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

    def account_exists(self, username: str) -> bool:
        """替身不管理真实账户。"""
        return False

    def missing_account_marker(self, raw: str) -> bool:
        """替身不产生缺失语义。"""
        return "does not exist" in raw.lower()
