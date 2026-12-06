"""受管用户管理的安全边界测试。

覆盖提权、IDOR、伪造标识、路径穿越与配额绕过；全部为发布阻断项。
"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from node_agent.plugins.runtime_capabilities import (
    get_runtime_capability_catalog,
    validate_runtime_capabilities,
)
from node_agent.services.system_users import contracts as C
from node_agent.services.system_users import guards as G
from node_agent.services.system_users import registry as R
from node_agent.services.system_users.service import ServiceConfig, SystemUserService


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
def service(tmp_path: Path, isolated_db) -> SystemUserService:
    """构建指向临时目录的服务实例。"""
    return SystemUserService(
        config=ServiceConfig(enforce_quota="off"),
        data_root=tmp_path / "plugin_runtime",
    )


class TestCapabilityGate:
    """新能力的权限门槛。"""

    def test_capability_requires_explicit_permission(self) -> None:
        """user.managed 是 critical 能力，通配权限不得代替精确授权。"""
        with pytest.raises(PermissionError):
            validate_runtime_capabilities(("user.managed",), ("runtime.*",))
        with pytest.raises(PermissionError):
            validate_runtime_capabilities(("user.managed",), ("*",))
        assert validate_runtime_capabilities(("user.managed",), ("runtime.user.managed",)) == ("user.managed",)

    def test_capability_catalog_declares_operations(self) -> None:
        """能力目录必须声明 owner 隔离的四个操作。"""
        spec = get_runtime_capability_catalog()["user.managed"]
        assert spec.permission == "runtime.user.managed"
        assert spec.risk_level == "critical"
        assert set(spec.operations) == {"ensure", "release", "list", "cleanup"}


class TestOwnerIdor:
    """跨 owner 越权访问。"""

    def test_cleanup_cannot_touch_other_owner(self, service: SystemUserService) -> None:
        """owner-b 无法清理 owner-a 的用户。"""
        with R.write_transaction():
            R.create_record(
                username="smu-a", uid=1500, gid=1500, group_name="smu-a",
                tags="temp:platform", owner_plugin_id="owner-a",
                external_key="k1", kind="platform", home_path="/tmp/a", created_at=0.0,
            )
        result = service.cleanup_temporary_user(owner_plugin_id="owner-b", external_key="k1")
        assert result["status"] == "not_found"
        assert R.get_by_username("smu-a") is not None

    def test_release_cannot_touch_other_owner(self, service: SystemUserService) -> None:
        """owner-b 释放 owner-a 的引用是无效操作。"""
        with R.write_transaction():
            R.create_record(
                username="smu-a", uid=1500, gid=1500, group_name="smu-a",
                tags="temp:platform", owner_plugin_id="owner-a",
                external_key="k1", kind="platform", active_refs=1, refs="job-1",
                home_path="/tmp/a", created_at=0.0,
            )
        result = service.release_temporary_user(owner_plugin_id="owner-b", external_key="k1", ref="job-1")
        assert result["released"] is False
        record = R.get_by_username("smu-a")
        assert record is not None and record.active_refs == 1


class TestForgedIdentifiers:
    """伪造标识与路径穿越。"""

    @pytest.mark.parametrize(
        "key",
        ["../etc", "a/../../b", ".", "..", "", "x" * 200, "bad key", "bad\\key"],
    )
    def test_external_key_rejected(self, service: SystemUserService, key: str) -> None:
        """任何路径片段或非法字符都必须拒绝。"""
        with pytest.raises(C.SystemUserError):
            service.ensure_temporary_user(owner_plugin_id="owner", external_key=key)

    @pytest.mark.parametrize("owner", ["../evil", "a/b", "", "..", "x" * 70])
    def test_owner_rejected(self, service: SystemUserService, owner: str) -> None:
        """非法 owner 必须拒绝，避免 home 根逃逸。"""
        with pytest.raises(C.SystemUserError):
            service.ensure_temporary_user(owner_plugin_id=owner, external_key="k")

    def test_reference_rejects_injection(self, service: SystemUserService) -> None:
        """ref 中的 shell 元字符必须拒绝。"""
        with pytest.raises(C.SystemUserError):
            service.ensure_temporary_user(
                owner_plugin_id="owner", external_key="k1", acquire_ref="job;rm -rf /",
            )

    def test_unknown_protocol_fields_rejected(self) -> None:
        """协议层拒绝未知字段，避免自由字典注入。"""
        with pytest.raises(C.SystemUserError):
            C.UserManageRequest.from_data({
                "request_id": "r1", "operation": "delete",
                "delete": {"username": "alice", "remove_home": True, "uid": 0},
            })


class TestHomeDeletionSafety:
    """删除 home 的越界防护。"""

    def test_refuses_path_outside_managed_root(self, service: SystemUserService, tmp_path: Path) -> None:
        """注册表被篡改成 /etc 之类的路径时拒绝删除。"""
        outside = tmp_path / "outside"
        outside.mkdir()
        with R.write_transaction():
            record = R.create_record(
                username="smu-evil", uid=1500, gid=1500, group_name="smu-evil",
                tags="temp:platform", owner_plugin_id="owner",
                external_key="k", kind="platform", home_path=str(outside), created_at=0.0,
            )
        with pytest.raises(C.SystemUserError) as excinfo:
            service._remove_home(Path(record.home_path), record)
        assert excinfo.value.code == "permission_denied"
        assert outside.exists()

    def test_refuses_root(self, service: SystemUserService, isolated_db) -> None:
        """home 指向根目录时必须拒绝。"""
        with R.write_transaction():
            record = R.create_record(
                username="smu-root", uid=1500, gid=1500, group_name="smu-root",
                tags="temp:platform", owner_plugin_id="owner",
                external_key="k", kind="platform", home_path="/", created_at=0.0,
            )
        with pytest.raises(C.SystemUserError):
            service._remove_home(Path("/"), record)

    def test_symlink_home_cannot_escape(self, service: SystemUserService, tmp_path: Path) -> None:
        """home 是符号链接时按真实路径判定，不能借链接删到根外。"""
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "victim.txt").write_text("keep")
        owner_root = service.home_root("owner")
        owner_root.mkdir(parents=True, exist_ok=True)
        link = owner_root / "linked-home"
        link.symlink_to(outside)
        with R.write_transaction():
            record = R.create_record(
                username="smu-link", uid=1500, gid=1500, group_name="smu-link",
                tags="temp:platform", owner_plugin_id="owner",
                external_key="linked-home", kind="platform",
                home_path=str(link), created_at=0.0,
            )
        with pytest.raises(C.SystemUserError) as excinfo:
            service._remove_home(link, record)
        assert excinfo.value.code == "permission_denied"
        assert (outside / "victim.txt").exists()

    def test_prefix_sibling_directory_not_treated_as_inside(self, service: SystemUserService, tmp_path: Path) -> None:
        """``managed_users-evil`` 这类同前缀兄弟目录不算受管根内。"""
        sibling = tmp_path / "plugin_runtime" / "managed_users-evil"
        sibling.mkdir(parents=True)
        with R.write_transaction():
            record = R.create_record(
                username="smu-sib", uid=1500, gid=1500, group_name="smu-sib",
                tags="temp:platform", owner_plugin_id="owner",
                external_key="k", kind="platform", home_path=str(sibling), created_at=0.0,
            )
        with pytest.raises(C.SystemUserError):
            service._remove_home(sibling, record)
        assert sibling.exists()


class TestEscalation:
    """提权路径阻断。"""

    def test_update_cannot_add_privileged_group(self, service: SystemUserService, isolated_db, monkeypatch) -> None:
        """修改附加组时提权组必须拒绝。"""
        monkeypatch.setattr(
            "node_agent.services.system_users.service._group_exists",
            lambda _name: True,
        )
        monkeypatch.setattr(
            "node_agent.services.system_users.service._passwd_entry",
            lambda _name: _FakePasswd(1500, "/home/x"),
        )
        with R.write_transaction():
            R.create_record(
                username="alice", uid=1500, gid=1500, group_name="alice",
                tags="service", kind="general", home_path="/tmp/alice", created_at=0.0,
            )
        result = service.update_user(
            "req",
            C.UserUpdateSpec(username="alice", extra_groups=("wheel",)),
        )
        assert result.ok is False
        assert result.error_code == "permission_denied"

    def test_create_rejects_uid_low_account_management(self, service: SystemUserService, isolated_db, monkeypatch) -> None:
        """UID 低于边界的系统账户禁止任何写操作。"""
        monkeypatch.setattr(
            "node_agent.services.system_users.service._passwd_entry",
            lambda _name: _FakePasswd(100, "/var/lib/x"),
        )
        with R.write_transaction():
            R.create_record(
                username="sysacct", uid=100, gid=100, group_name="sysacct",
                tags="service", kind="general", created_at=0.0,
            )
        result = service.update_user("req", C.UserUpdateSpec(username="sysacct", locked=True))
        assert result.ok is False
        assert result.error_code == "permission_denied"

    def test_delete_of_unmanaged_system_account_blocked(self, service: SystemUserService) -> None:
        """删除系统原有账户必须拒绝，即便调用方是管理员。"""
        for name in ("root", "daemon", "systemd-network"):
            result = service.delete_user("req", C.UserDeleteSpec(username=name, remove_home=True))
            assert result.ok is False
            assert result.error_code == "permission_denied"


class TestQuotaFailClosed:
    """配额在 on 模式下必须 fail-closed。"""

    def test_enforce_on_rejects_creation_when_unsupported(self, tmp_path: Path, isolated_db) -> None:
        """on + 不支持 → 拒绝创建，而不是静默放行。"""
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
            service._apply_quota(tmp_path / "home", 16 * 1024 * 1024, action="创建临时用户")
        assert excinfo.value.code == "quota_unsupported"


class _FakePasswd:
    """最小 passwd 条目替身。"""

    def __init__(self, uid: int, home: str) -> None:
        self.pw_name = "fake"
        self.pw_uid = uid
        self.pw_gid = uid
        self.pw_dir = home
        self.pw_shell = "/usr/sbin/nologin"
