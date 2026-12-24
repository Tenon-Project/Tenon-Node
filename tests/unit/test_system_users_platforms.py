"""平台矩阵测试：Linux / macOS / Windows 三后端的语义分发。

平台命令差异收敛在 ``backends``；本文件锁定：

1. **平台族判定**：linux/macos/windows/unknown 四分支正确路由；
2. **后端语义**：三后端对同一组语义调用（create/modify/delete/lock/groups）
   产出各自平台正确的命令（Linux argv、macOS dscl、Windows net）；
3. **提权错误标准化**：macOS ``eDSPermissionError`` 与 Windows
   ``System error 5`` 统一转 ``elevated_required``；
4. **能力守卫**：unknown 平台报 ``unsupported``，三平台不拦；
5. **macOS 本机只读实测**：``dscl`` 枚举真实系统用户（门控：darwin 才跑）。

Windows 命令在 POSIX CI 上无法执行——后端把「组装 argv」与「执行」分离，
``run`` 可替换，argv 组装是纯函数行为，POSIX 上完全可测。
"""
from __future__ import annotations

from pathlib import Path
import hashlib
from types import SimpleNamespace

import pytest

from node_agent.services.system_users import backends as B
from node_agent.services.system_users import contracts as C
from node_agent.services.system_users import registry
from node_agent.services.system_users.guards import (
    GuardPolicy,
    validate_group_name,
    validate_username,
)
from node_agent.services.system_users.service import ServiceConfig, SystemUserService
from utils.model import ManagedUserRecord




@pytest.fixture
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """把注册表指向临时 SQLite 并建表。"""
    from peewee import SqliteDatabase

    from utils import model as model_module

    database = SqliteDatabase(str(tmp_path / "registry.db"))
    monkeypatch.setattr(model_module.ManagedUserRecord._meta, "database", database, raising=False)
    database.bind([model_module.ManagedUserRecord], bind_refs=False, bind_backrefs=False)
    database.connect(reuse_if_open=True)
    database.create_tables([model_module.ManagedUserRecord], safe=True)
    try:
        yield database
    finally:
        database.drop_tables([model_module.ManagedUserRecord], safe=True)
        database.close()

class ArgvRecorder:
    """记录后端组装出的 argv（不执行）。"""

    def __init__(self) -> None:
        self.argvs: list[tuple[str, ...]] = []

    def run(self, argv: tuple[str, ...], *, timeout: int = 20) -> B.CommandOutcome:
        """只记录不执行。"""
        del timeout
        self.argvs.append(tuple(argv))
        if argv[:2] == ("net", "localgroup") and len(argv) == 3 and argv[2] != "Users":
            return B.CommandOutcome.failure("The specified local group does not exist.")
        return B.CommandOutcome(ok=True)


def _patch_run(monkeypatch: pytest.MonkeyPatch, backend: B.PlatformBackend) -> ArgvRecorder:
    """把后端的 ``run`` 替换为记录器（argv 组装可测、执行跳过）。"""
    recorder = ArgvRecorder()
    monkeypatch.setattr(backend, "run", recorder.run)
    return recorder


@pytest.mark.parametrize("message,success", [
    ("System error 1378 has occurred.", True),
    ("发生系统错误 1378。", True),
    ("System error 5 has occurred.", False),
])
def test_windows_group_membership_replay(monkeypatch, message, success) -> None:
    backend = B.WindowsBackend()
    monkeypatch.setattr(backend, "run", lambda argv: B.CommandOutcome.failure(message))
    assert backend.set_groups("sm-work-test", ("smu-platform",), append=True).ok is success


class TestPlatformFamily:
    """平台族判定。"""

    def test_current_platform_maps(self) -> None:
        """当前平台（macOS/Linux/Windows）必须落到已知族。"""
        assert B.platform_family() in {"linux", "macos", "windows"}

    def test_unknown_platform_has_no_backend(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """unknown 平台无后端，入口报 unsupported。"""
        monkeypatch.setattr(B, "platform_family", lambda: "unknown")
        with pytest.raises(C.SystemUserError) as excinfo:
            B.require_backend("create")
        assert excinfo.value.code == "unsupported"

    def test_three_platforms_have_backends(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """三平台都能拿到后端（入口不拦）。"""
        for family in ("linux", "macos", "windows"):
            monkeypatch.setattr(B, "platform_family", lambda f=family: f)
            assert B.require_backend("create") is not None


class TestLinuxBackendSemantics:
    """Linux 后端的 argv 组装。"""

    def test_create_argv_matches_allowlist(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """useradd 参数与白名单一致（原 argv 测试的平台化等价物）。"""
        backend = B.LinuxBackend()
        recorder = _patch_run(monkeypatch, backend)
        backend.create_user(
            username="alice",
            shell="/bin/bash",
            comment="Managed by Tenon",
            home="/data/h",
            create_home=True,
            system=False,
            extra_groups=("video",),
        )
        argv = recorder.argvs[0]
        assert argv[0] == "useradd"
        assert argv[-1] == "alice"
        assert "--shell" in argv and "/bin/bash" in argv
        assert "--groups" in argv and "video" in argv
        for item in argv:
            assert ";" not in item and "|" not in item and ".." not in item

    def test_system_user_flags(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """任务用户保持 --system --no-create-home 契约。"""
        backend = B.LinuxBackend()
        recorder = _patch_run(monkeypatch, backend)
        monkeypatch.setattr(B.pwd, "getpwall", lambda: [SimpleNamespace(pw_uid=20000), SimpleNamespace(pw_uid=20001)])
        monkeypatch.setattr(B, "_linux_process_uids", lambda: {996, 20002})
        backend.create_user(
            username="sm-work-x", shell="/usr/sbin/nologin", comment="job",
            home=None, create_home=False, system=True, extra_groups=(),
        )
        argv = recorder.argvs[0]
        assert "--system" in argv and "--no-create-home" in argv
        assert argv[argv.index("--uid") + 1] == "20003"

    def test_generic_linux_uid_collision_refuses_kill_or_delete(self, monkeypatch):
        backend = B.LinuxBackend()
        recorder = _patch_run(monkeypatch, backend)
        monkeypatch.setattr(B.pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=996))
        monkeypatch.setattr(B, "_linux_process_uids", lambda: {996})
        with pytest.raises(C.SystemUserError, match="不能按 UID"):
            backend.kill_user_processes("sm-work-test")
        assert not backend.delete_user("sm-work-test").ok
        assert recorder.argvs == []

    def test_owned_job_cleanup_stops_only_verified_exact_unit(self, monkeypatch):
        backend = B.LinuxBackend()
        owner, job = "owner-a", "job-a"
        username = "sm-work-" + hashlib.sha256(job.encode()).hexdigest()[:12]
        key = hashlib.sha256(f"{owner}:{job}".encode()).hexdigest()[:24]
        unit = f"sm-workload-{key}-abcdef012345.service"
        other = "docker-a2d7377b987db694.scope"
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            if argv[1] == "list-units":
                return B.CommandOutcome(True, f"{unit} loaded active running job\n{other} loaded active running dbus")
            if argv[1] == "show":
                return B.CommandOutcome(True, f"Id={unit}\nUser={username}\nControlGroup=/system.slice/{unit}\nActiveState=active\nLoadState=loaded")
            return B.CommandOutcome(True)
        monkeypatch.setattr(backend, "run", run)
        backend.kill_owned_job_processes(username, owner_plugin_id=owner, workload_id=job)
        assert ("systemctl", "stop", "--", unit) in calls
        assert not any(other in command for command in calls)
        assert not any("pkill" in command for command in calls)

    @pytest.mark.parametrize("wrong", ["User", "ControlGroup"])
    def test_owned_job_cleanup_rejects_wrong_unit_metadata(self, monkeypatch, wrong):
        backend = B.LinuxBackend()
        owner, job = "owner-a", "job-a"
        username = "sm-work-" + hashlib.sha256(job.encode()).hexdigest()[:12]
        key = hashlib.sha256(f"{owner}:{job}".encode()).hexdigest()[:24]
        unit = f"sm-workload-{key}-abcdef012345.service"
        calls = []
        fields = {"Id":unit,"User":username,"ControlGroup":f"/system.slice/{unit}","ActiveState":"active","LoadState":"loaded"}
        fields[wrong] = "unrelated-dbus"
        def run(argv, **kwargs):
            calls.append(argv)
            if argv[1] == "list-units":
                return B.CommandOutcome(True, unit)
            if argv[1] == "show":
                return B.CommandOutcome(True, "\n".join(f"{k}={v}" for k,v in fields.items()))
            raise AssertionError("must not stop unverified unit")
        monkeypatch.setattr(backend, "run", run)
        with pytest.raises(C.SystemUserError, match="归属"):
            backend.kill_owned_job_processes(username, owner_plugin_id=owner, workload_id=job)
        assert not any(command[1] == "stop" for command in calls)


class TestMacOSBackendSemantics:
    """dscl 后端的 argv 组装与提权标准化。"""

    def test_create_builds_dscl_steps(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """创建 = 逐条 dscl + 组 + 建目录。"""
        backend = B.MacOSBackend()
        recorder = _patch_run(monkeypatch, backend)
        backend.create_user(
            username="alice", shell="/bin/bash", comment="managed",
            home="/Users/alice", create_home=True, system=False,
            extra_groups=("staff",),
        )
        joined = [" ".join(argv) for argv in recorder.argvs]
        assert any("/Users/alice" in item and "UserShell" in item for item in joined)
        assert any("PrimaryGroupID" in item for item in joined)
        assert any("dseditgroup" in item for item in joined)
        assert any("mkdir" in item for item in joined)
        assert any("IsHidden 1" in item for item in joined)
        # UID 必须分配在保护阈值（默认 1000）之上，否则建号后无法修改/删除。
        assert any(argv[-2:] == ("UniqueID", "1000") for argv in recorder.argvs)

    def test_uid_allocation_respects_floor(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """已用 UID 1000/1001 时从 1002 起分配；501 不再使用。"""
        backend = B.MacOSBackend()
        calls: list[tuple[str, ...]] = []

        def fake_run(argv: tuple[str, ...], *, timeout: int = 20) -> B.CommandOutcome:
            del timeout
            calls.append(tuple(argv))
            if argv[:3] == ("dscl", ".", "-list"):
                return B.CommandOutcome(ok=True, raw="alice 501\nbob 1000\ncarol 1001\n")
            return B.CommandOutcome(ok=True)

        monkeypatch.setattr(backend, "run", fake_run)
        backend.create_user(
            username="dave", shell="/bin/bash", comment="x", home=None,
            create_home=False, system=False, extra_groups=(), uid_min=1000,
        )
        assigned = [argv[-1] for argv in calls if "-create" in argv and "UniqueID" in argv]
        assert assigned == ["1002"]

    def test_lock_switches_shell_to_false(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """macOS 锁定 = UserShell → /usr/bin/false。"""
        backend = B.MacOSBackend()
        recorder = _patch_run(monkeypatch, backend)
        backend.set_locked("alice", locked=True)
        assert recorder.argvs[0][-2:] == ("UserShell", "/usr/bin/false")
        backend.set_locked("alice", locked=False)
        assert recorder.argvs[1][-1] == "/bin/bash"

    def test_unlock_restores_recorded_shell(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """解锁必须还原注册表记录的 shell，不能硬编码 /bin/bash。"""
        backend = B.MacOSBackend()
        recorder = _patch_run(monkeypatch, backend)
        backend.set_locked("alice", locked=False, restore_shell="/usr/sbin/nologin")
        assert recorder.argvs[0][-1] == "/usr/sbin/nologin"

    def test_permission_error_becomes_elevated_required(self) -> None:
        """eDSPermissionError 统一转 elevated_required（Panel 可行动提示）。

        走 modify_shell 单步路径：create 会先做 UniqueID 枚举，stub 全失败
        会先撞上「无法分配 UniqueID」。"""
        backend = B.MacOSBackend()
        backend.run = lambda argv, timeout=20: backend._classify(B.CommandOutcome.failure("eDSPermissionError"))  # type: ignore[method-assign]
        outcome = backend.modify_shell("alice", "/bin/bash")
        assert not outcome.ok
        assert outcome.raw.startswith("elevated_required")


    @pytest.mark.parametrize("stage", ["RealName", "UniqueID", "extra_group", "mkdir", "chown"])
    @pytest.mark.parametrize("existing_group", [False, True])
    def test_create_failure_compensates_only_new_resources(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, stage: str, existing_group: bool,
    ) -> None:
        """各建号阶段失败均回滚，同时保留创建前存在的组与目录。"""
        backend = B.MacOSBackend()
        calls: list[tuple[str, ...]] = []
        monkeypatch.setattr(backend, "_next_uid", lambda minimum: 1500)
        monkeypatch.setattr(backend, "group_exists", lambda name: existing_group)
        monkeypatch.setattr(backend, "ensure_private_group", lambda name, minimum: B.CommandOutcome(ok=True, raw="1500"))

        def run(argv: tuple[str, ...], *, timeout: int = 20) -> B.CommandOutcome:
            """仅注入指定创建阶段故障，补偿命令正常完成。"""
            del timeout
            calls.append(argv)
            failed = (
                (stage in {"RealName", "UniqueID"} and "-create" in argv and stage in argv)
                or (stage == "extra_group" and argv[0] == "dseditgroup" and "-a" in argv)
                or (stage == "mkdir" and argv[0] == "/bin/mkdir")
                or (stage == "chown" and argv[0] == "/usr/sbin/chown")
            )
            return B.CommandOutcome.failure("original creation failure") if failed else B.CommandOutcome(ok=True)

        monkeypatch.setattr(backend, "run", run)
        home = tmp_path / "home"
        home.mkdir()
        (home / "keep.txt").write_text("existing data")
        outcome = backend.create_user(
            username="rollback-user", shell="/bin/bash", comment="managed",
            home=str(home), create_home=True, system=False, extra_groups=("video",),
        )
        assert not outcome.ok
        assert outcome.raw == "original creation failure"
        assert not outcome.recovery_required
        assert ("dscl", ".", "-delete", "/Users/rollback-user") in calls
        group_deleted = ("dscl", ".", "-delete", "/Groups/rollback-user") in calls
        assert group_deleted is not existing_group
        assert (home / "keep.txt").read_text() == "existing data"
        assert not any(argv[0] == "/bin/rmdir" for argv in calls)

    def test_partial_private_group_creation_is_compensated(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """组已写入 GID 但成员写入失败时，删除本次半建组。"""
        backend = B.MacOSBackend()
        calls: list[tuple[str, ...]] = []

        def missing_group(name: str) -> None:
            """本用例没有已有组。"""
            raise KeyError(name)

        def run(argv: tuple[str, ...], *, timeout: int = 20) -> B.CommandOutcome:
            """成员字段写入失败，删除成功。"""
            del timeout
            calls.append(argv)
            if "GroupMembership" in argv:
                return B.CommandOutcome.failure("membership write failed")
            return B.CommandOutcome(ok=True)

        from types import SimpleNamespace

        monkeypatch.setattr(B, "grp", SimpleNamespace(getgrnam=missing_group))
        monkeypatch.setattr(backend, "run", run)
        outcome = backend.ensure_private_group("partial-group")
        assert not outcome.ok and not outcome.recovery_required
        assert calls[-1] == ("dscl", ".", "-delete", "/Groups/partial-group")

    def test_failed_compensation_preserves_original_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """回滚失败不能覆盖最初的建号错误，并明确要求恢复登记。"""
        backend = B.MacOSBackend()
        monkeypatch.setattr(backend, "_next_uid", lambda minimum: 1500)
        monkeypatch.setattr(backend, "group_exists", lambda name: False)
        monkeypatch.setattr(backend, "ensure_private_group", lambda name, minimum: B.CommandOutcome(ok=True, raw="1500"))

        def run(argv: tuple[str, ...], *, timeout: int = 20) -> B.CommandOutcome:
            """创建和回滚分别返回不同错误。"""
            del timeout
            return B.CommandOutcome.failure("rollback denied" if "-delete" in argv else "creation denied")

        monkeypatch.setattr(backend, "run", run)
        outcome = backend.create_user(username="rollback-user", shell="/bin/bash", comment="", home=None, create_home=False, system=False, extra_groups=())
        assert outcome.raw.startswith("creation denied")
        assert "rollback denied" in outcome.raw
        assert outcome.recovery_required


class TestWindowsBackendSemantics:
    """net user 系后端的 argv 组装（argv 组装在 POSIX 上可测）。"""

    def test_create_builds_net_user(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """创建 = net user <name> <password> /add /comment: + homedir + localgroup。"""
        backend = B.WindowsBackend()
        recorder = _patch_run(monkeypatch, backend)
        home = tmp_path / "h"
        backend.create_user(
            username="trainer01", shell="cmd", comment="managed user",
            home=str(home), create_home=True, system=False,
            extra_groups=("users",),
        )
        argvs = [tuple(argv) for argv in recorder.argvs]
        create = next(argv for argv in argvs if argv[:2] == ("net", "user") and "/add" in argv)
        assert create[:3] == ("net", "user", "trainer01")
        # 密码是位置参数：Microsoft Learn 的 /add 语法要求 {<Password> | *}。
        assert not create[3].startswith("/") and len(create[3]) >= 12
        assert "/add" in create and "/passwordreq:yes" in create
        assert any(item.startswith("/comment:") for item in create)
        assert any(item.startswith("/homedir:") for item in create)
        assert not any(item == "/y" for item in create)
        assert home.is_dir()
        assert any("localgroup" in argv and "users" in argv for argv in argvs)

    def test_group_exists_uses_net_localgroup(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """组存在性 = net localgroup <name>（存在返回 0）。"""
        backend = B.WindowsBackend()
        recorder = _patch_run(monkeypatch, backend)
        assert backend.group_exists("Users") is True
        assert recorder.argvs[0] == ("net", "localgroup", "Users")

    def test_account_exists_raises_on_access_denied(self) -> None:
        """无法查询账户时不能返回「存在」——必须抛 elevated_required。"""
        backend = B.WindowsBackend()
        backend.run = lambda argv, timeout=20: backend._classify(  # type: ignore[method-assign]
            B.CommandOutcome.failure("System error 5 has occurred. Access is denied.")
        )
        with pytest.raises(C.SystemUserError) as excinfo:
            backend.account_exists("trainer01")
        assert excinfo.value.code == "elevated_required"

    def test_lock_uses_active_flag(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """锁定 = /active:no。"""
        backend = B.WindowsBackend()
        recorder = _patch_run(monkeypatch, backend)
        backend.set_locked("trainer01", locked=True)
        backend.set_locked("trainer01", locked=False)
        assert recorder.argvs[0][-1] == "/active:no"
        assert recorder.argvs[1][-1] == "/active:yes"

    def test_private_group_has_distinct_name_and_home_access(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        """Windows 账户与私有组不能同名，平台 home 只额外授权该组。"""
        backend = B.WindowsBackend()
        recorder = _patch_run(monkeypatch, backend)
        name = "smu-platform"
        group = backend.private_group_name(name)
        assert group != name and group.startswith("smu-")
        outcome = backend.create_user(
            username=name, shell="", comment="managed", home=None,
            create_home=False, system=False, extra_groups=(),
        )
        assert outcome.ok
        assert ("net", "localgroup", group, "/add") in recorder.argvs
        assert ("net", "localgroup", group, name, "/add") in recorder.argvs
        assert backend.harden_home(tmp_path, name, group_name=group).ok
        assert f"{group}:(OI)(CI)M" in recorder.argvs[-1]
        assert not backend.harden_home(tmp_path, name, group_name="Users").ok

    def test_existing_private_group_is_not_taken_or_deleted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """已有同名派生组不被接管，也不触发账户创建。"""
        backend = B.WindowsBackend()
        recorder = _patch_run(monkeypatch, backend)
        monkeypatch.setattr(backend, "group_exists", lambda name: True)
        outcome = backend.create_user(
            username="trainer01", shell="", comment="", home=None,
            create_home=False, system=False, extra_groups=(),
        )
        assert not outcome.ok
        assert recorder.argvs == []

    @pytest.mark.parametrize("stage", ["create_group", "private_member", "extra_member"])
    def test_creation_failure_rolls_back_account_group_and_new_home(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, stage: str,
    ) -> None:
        """建组或加成员失败后清理本次账户、私有组和空 home。"""
        backend = B.WindowsBackend()
        group = backend.private_group_name("trainer01")
        calls: list[tuple[str, ...]] = []

        def run(argv: tuple[str, ...], *, timeout: int = 20) -> B.CommandOutcome:
            """查询返回缺失，其余仅指定创建阶段失败。"""
            del timeout
            calls.append(argv)
            if argv == ("net", "localgroup", group):
                return B.CommandOutcome.failure("group does not exist")
            failed = (
                (stage == "create_group" and argv == ("net", "localgroup", group, "/add"))
                or (stage == "private_member" and argv == ("net", "localgroup", group, "trainer01", "/add"))
                or (stage == "extra_member" and argv == ("net", "localgroup", "Users", "trainer01", "/add"))
            )
            return B.CommandOutcome.failure("membership failure") if failed else B.CommandOutcome(ok=True)

        monkeypatch.setattr(backend, "run", run)
        home = tmp_path / "home"
        outcome = backend.create_user(username="trainer01", shell="", comment="", home=str(home), create_home=True, system=False, extra_groups=("Users",))
        assert not outcome.ok and not outcome.recovery_required
        assert ("net", "user", "trainer01", "/delete") in calls
        assert (("net", "localgroup", group, "/delete") in calls) is (stage != "create_group")
        assert not home.exists()

    def test_delete_only_removes_explicitly_owned_private_group(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """旧记录没有组归属时不推断删除外部组。"""
        backend = B.WindowsBackend()
        recorder = _patch_run(monkeypatch, backend)
        assert backend.delete_user("trainer01").ok
        assert recorder.argvs == [("net", "user", "trainer01", "/delete")]
        recorder.argvs.clear()
        group = backend.private_group_name("trainer01")
        assert backend.delete_user("trainer01", group_name=group).ok
        assert recorder.argvs == [("net", "user", "trainer01", "/delete"), ("net", "localgroup", group, "/delete")]
        recorder.argvs.clear()
        assert not backend.delete_user("trainer01", group_name="Users").ok
        assert recorder.argvs == []

    def test_access_denied_becomes_elevated_required(self) -> None:
        """System error 5 统一转 elevated_required。"""
        backend = B.WindowsBackend()
        backend.run = lambda argv, timeout=20: backend._classify(B.CommandOutcome.failure("System error 5 has occurred."))  # type: ignore[method-assign]
        outcome = backend.delete_user("trainer01")
        assert outcome.raw.startswith("elevated_required")


class TestServiceDispatch:
    """service 层按平台分发（不再一刀切 unsupported）。"""

    def test_create_dispatches_on_all_three(self, tmp_path: Path, isolated_db, monkeypatch: pytest.MonkeyPatch) -> None:
        """三平台的 create 入口都能走通（各自产出平台命令）。"""
        import uuid

        username = f"pdisp{uuid.uuid4().hex[:8]}"
        spec = C.UserCreateSpec(username=username, shell="/bin/bash")
        for family in ("linux", "macos", "windows"):
            # 每个平台族清一次注册表：上一轮的记录会让下一轮撞「用户已存在」。
            isolated_db.drop_tables([ManagedUserRecord], safe=True)
            isolated_db.create_tables([ManagedUserRecord], safe=True)
            service = SystemUserService(
                config=ServiceConfig(enforce_quota="off"),
                data_root=tmp_path / f"plugin_runtime_{family}",
            )
            backend = B._BACKENDS[family]
            recorder = _patch_run(monkeypatch, backend)
            monkeypatch.setattr(B, "platform_family", lambda f=family: f)
            monkeypatch.setattr(service, "_backend", lambda: backend)
            created: list[str] = []
            original_create = backend.create_user

            def _record_backend_create(**kwargs: object) -> B.CommandOutcome:
                created.append(str(kwargs["username"]))
                return original_create(**kwargs)  # type: ignore[arg-type]

            monkeypatch.setattr(backend, "create_user", _record_backend_create)
            monkeypatch.setattr(
                "node_agent.services.system_users.service._passwd_entry",
                lambda name: _PlatformFakePasswd(1500) if name in created else None,
            )
            monkeypatch.setattr(
                "node_agent.services.system_users.service._group_exists",
                lambda name: name != username,
            )
            # Windows 无 pwd 视图，存在性探测走 net user；未创建时必须为 False。
            monkeypatch.setattr(backend, "account_exists", lambda name: name in created)
            result = service.create_user(f"r-{family}", spec)
            assert result.ok is True, f"{family}: {result.message}"
            assert recorder.argvs, f"{family}: 没有产出任何平台命令"

    def test_uid_floor_comes_from_guard_policy(
        self, tmp_path: Path, isolated_db, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """macOS UID 分配下限必须来自节点保护阈值（自定义 1500 时生效）。"""
        monkeypatch.setattr(B, "platform_family", lambda: "macos")
        backend = B._BACKENDS["macos"]
        captured: dict[str, object] = {}
        created = {"done": False}

        def fake_create(**kwargs: object) -> B.CommandOutcome:
            captured.update(kwargs)
            created["done"] = True
            return B.CommandOutcome(ok=True)

        monkeypatch.setattr(backend, "create_user", fake_create)
        monkeypatch.setattr(
            "node_agent.services.system_users.service._passwd_entry",
            lambda name: _PlatformFakePasswd(1500) if created["done"] else None,
        )
        monkeypatch.setattr(
            "node_agent.services.system_users.service._group_exists", lambda name: False,
        )
        service = SystemUserService(
            config=ServiceConfig(
                enforce_quota="off", guard=GuardPolicy(reserved_uid_min=1500),
            ),
            data_root=tmp_path / "plugin_runtime_floor",
        )
        result = service.create_user(
            "r", C.UserCreateSpec(username="floor01", shell="/bin/bash"),
        )
        assert result.ok is True, result.message
        assert captured["uid_min"] == 1500

    def test_unknown_platform_reports_unsupported(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """unknown 平台的 service 入口仍报 unsupported（fail-closed 保留）。"""
        service = SystemUserService(
            config=ServiceConfig(enforce_quota="off"),
            data_root=tmp_path / "plugin_runtime_unknown",
        )
        monkeypatch.setattr(B, "platform_family", lambda: "unknown")
        result = service.create_user("r", C.UserCreateSpec(username="alice", shell="/bin/bash"))
        assert result.ok is False
        assert result.error_code == "unsupported"


class TestWindowsGuards:
    """Windows 本地账户/组的命名规则（对照 Microsoft Learn 的 net user 约束）。"""

    def test_username_length_limit_and_reserved_names(self) -> None:
        """20 字符上限 + con/nul/com1 等保留设备名。"""
        policy = GuardPolicy()
        assert validate_username("a" * 20, policy, platform="windows") == "a" * 20
        with pytest.raises(C.SystemUserError):
            validate_username("a" * 21, policy, platform="windows")
        assert validate_username("con", policy, platform="linux") == "con"
        with pytest.raises(C.SystemUserError):
            validate_username("con", policy, platform="windows")

    def test_group_name_rules(self) -> None:
        """Windows 组名允许大写/空格；提权组大小写不敏感拒绝。"""
        policy = GuardPolicy()
        assert validate_group_name("Users", policy, platform="windows") == "Users"
        assert validate_group_name(
            "Performance Log Users", policy, platform="windows",
        ) == "Performance Log Users"
        for blocked in ("Administrators", "administrators", "Backup Operators", "Remote Desktop Users"):
            with pytest.raises(C.SystemUserError):
                validate_group_name(blocked, policy, platform="windows")
        with pytest.raises(C.SystemUserError):
            validate_group_name("Users", policy, platform="linux")


class TestWindowsServicePath:
    """Windows 真路径：无 pwd/grp 时创建/列表/修改/删除仍完整工作。"""

    def test_full_lifecycle_without_passwd_module(
        self, tmp_path: Path, isolated_db, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """不 monkeypatch ``_passwd_entry``，验证 service 自身的 Windows 分支。"""
        monkeypatch.setattr(B, "platform_family", lambda: "windows")
        backend = B._BACKENDS["windows"]
        recorder = _patch_run(monkeypatch, backend)
        monkeypatch.setattr(backend, "account_exists", lambda name: False)
        monkeypatch.setattr(
            "node_agent.services.system_users.service._group_exists",
            lambda name: name == "Users",
        )
        service = SystemUserService(
            config=ServiceConfig(enforce_quota="off"),
            data_root=tmp_path / "plugin_runtime_windows",
        )
        result = service.create_user(
            "r", C.UserCreateSpec(username="trainer01", shell="/bin/bash"),
        )
        assert result.ok is True, result.message
        record = registry.get_by_username("trainer01")
        assert record is not None
        assert (record.uid, record.gid) == (0, 0)
        assert record.group_name == backend.private_group_name("trainer01")
        home = Path(str(record.home_path))
        assert home.is_dir()
        # 列表不能把 Windows 受管用户误标 orphan。
        listed = service.list_users(C.UserQuery.from_data({"request_id": "q", "source": "managed"}))
        assert listed.ok is True
        assert [row["status"] for row in listed.users] == ["active"]
        # 修改：组（Windows 名）+ 锁定。
        updated = service.update_user(
            "u",
            C.UserUpdateSpec.from_data({
                "username": "trainer01", "extra_groups": ["Users"], "locked": True,
            }),
        )
        assert updated.ok is True, updated.message
        assert any("/active:no" in argv for argv in recorder.argvs)
        assert any(
            "localgroup" in argv and "Users" in argv for argv in recorder.argvs
        )
        # 受管 home 必须用 icacls 切断继承（不能沿用父目录 ACL）。
        assert any(
            argv[0] == "icacls" and "/inheritance:r" in argv
            for argv in recorder.argvs
        )
        # reconcile 在无枚举平台跳过，不能把记录标 orphan。
        assert service.reconcile()["skipped"] is True
        assert registry.get_by_username("trainer01").status == "active"
        # 删除：系统账户删除照样下发，home 与注册表一起清。
        deleted = service.delete_user(
            "d", C.UserDeleteSpec.from_data({"username": "trainer01", "remove_home": True}),
        )
        assert deleted.ok is True, deleted.message
        assert registry.get_by_username("trainer01") is None
        assert not home.exists()
        assert any("/delete" in argv for argv in recorder.argvs)


class _PlatformFakePasswd:
    """分平台测试的最小 passwd 替身。"""

    def __init__(self, uid: int) -> None:
        self.pw_name = "alice"
        self.pw_uid = uid
        self.pw_gid = uid
        self.pw_dir = "/home/alice"
        self.pw_shell = "/bin/bash"


@pytest.mark.skipif(B.platform_family() != "macos", reason="dscl 只在 macOS 存在")
class TestMacOSLiveReadOnly:
    """macOS 本机只读实测（真实 dscl，无提权需求）。"""

    def test_enumerates_real_system_users(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """dscl 枚举真实系统用户 ≥ 10 个（macOS 系统账户远多于此）。"""
        from peewee import SqliteDatabase

        from utils import model as model_module

        database = SqliteDatabase(str(tmp_path / "test.db"))
        monkeypatch.setattr(model_module.ManagedUserRecord._meta, "database", database, raising=False)
        database.bind([model_module.ManagedUserRecord], bind_refs=False, bind_backrefs=False)
        database.connect(reuse_if_open=True)
        database.create_tables([model_module.ManagedUserRecord], safe=True)
        service = SystemUserService(
            config=ServiceConfig(enforce_quota="off"),
            data_root=tmp_path / "plugin_runtime",
        )
        result = service.list_users(C.UserQuery.from_data({"request_id": "r", "source": "system"}))
        assert result.ok is True
        assert result.total >= 10

    def test_macos_backend_available(self) -> None:
        """macOS 上 dscl 后端必须可用。"""
        assert B.MacOSBackend().available(lambda name: "/usr/bin/" + name)
