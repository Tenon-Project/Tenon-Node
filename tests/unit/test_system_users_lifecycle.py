"""账户回收互斥、创建补偿与任务磁盘边界回归。"""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from node_agent.services.system_users import registry as R
from node_agent.services.system_users.contracts import SystemUserError
from node_agent.services.system_users.quota import QuotaCapability
from tests.unit.test_system_users_service import RecordingBackend, isolated_db, service


def _idle(service, *, age: int = 1000) -> object:
    """建立可回收的临时目录及记录。"""
    home = service.home_root("owner-a") / "user-a" / "home"
    home.mkdir(parents=True)
    (home / "checkpoint").write_text("retained data")
    return R.create_record(username="smu-abc", kind="platform", tags="temp:platform", owner_plugin_id="owner-a", external_key="user-a", home_path=str(home), uid=1500, gid=1500, status="idle", last_active_at=time.time() - age * 3600)


@pytest.mark.skipif(os.name != "posix", reason="依赖 POSIX pwd/grp 与 LinuxBackend 语义")
def test_restore_missing_platform_account(service, isolated_db, monkeypatch):
    import grp
    import pwd
    from types import SimpleNamespace
    from node_agent.services.system_users import service as users

    record = _idle(service)
    record.username = users.PLATFORM_USER_PREFIX + users._hash12("owner-a:user-a")
    record.status = "orphan"
    record.active_refs = 1
    record.save()
    calls = []
    backend = users.backend_mod.LinuxBackend()
    monkeypatch.setattr(service, "_backend", lambda: backend)
    monkeypatch.setattr(service, "_account_has_processes", lambda row: False)
    monkeypatch.setattr(service, "_prepare_home", lambda *a, **kw: None)
    def missing(_):
        raise KeyError
    monkeypatch.setattr(pwd, "getpwuid", missing)
    monkeypatch.setattr(grp, "getgrgid", missing)
    monkeypatch.setattr(users, "_passwd_entry", lambda name: SimpleNamespace(
        pw_uid=1500, pw_gid=1500, pw_dir=record.home_path) if "useradd" in calls else None)
    def run(argv):
        calls.append(argv[0])
        return users.backend_mod.CommandOutcome(ok=True)
    monkeypatch.setattr(backend, "run", run)
    args = dict(owner_plugin_id="owner-a", external_key="user-a", acquire_ref="job-a")
    with pytest.raises(SystemUserError):
        service.ensure_temporary_user(**args)
    assert not calls
    record.active_refs = 0
    record.save()
    service.ensure_temporary_user(**args)
    service.ensure_temporary_user(**args)
    assert calls == ["groupadd", "useradd"]
    assert R.get_by_username(record.username).active_refs == 1
    assert (Path(record.home_path) / "checkpoint").read_text() == "retained data"


def test_gc_rereads_after_a_new_reference(service, isolated_db, monkeypatch) -> None:
    """快照之后获得引用的账户不能被旧快照回收。"""
    record = _idle(service)
    backend = RecordingBackend()
    monkeypatch.setattr(service, "_backend", lambda: backend)
    read = R.list_records

    def acquire_after_snapshot(**kwargs):
        records = read(**kwargs)
        service.ensure_temporary_user(owner_plugin_id="owner-a", external_key="user-a", acquire_ref="live-job")
        return records

    monkeypatch.setattr(R, "list_records", acquire_after_snapshot)
    result = service.collect_garbage()
    assert result["reclaimed"] == ()
    assert R.get_by_username(record.username).active_refs == 1
    assert (Path(record.home_path) / "checkpoint").read_text() == "retained data"
    assert not any(call[0] == "delete" for call in backend.calls)


def test_acquire_is_rejected_after_gc_claim(service, isolated_db, monkeypatch) -> None:
    """删除开始后同线程重入也必须拒绝获取引用。"""
    record = _idle(service)
    backend = RecordingBackend()
    monkeypatch.setattr(service, "_backend", lambda: backend)
    delete = backend.delete_user

    def delete_with_acquire(username):
        with pytest.raises(SystemUserError, match="恢复或回收"):
            service.ensure_temporary_user(owner_plugin_id="owner-a", external_key="user-a", acquire_ref="live-job")
        return delete(username)

    monkeypatch.setattr(backend, "delete_user", delete_with_acquire)
    assert service.collect_garbage()["reclaimed"] == (record.username,)
    assert R.get_by_username(record.username) is None
    assert not Path(record.home_path).exists()


def test_gc_retries_failed_deletion(service, isolated_db, monkeypatch) -> None:
    """删除失败保留恢复状态，下一轮成功后才移除记录与目录。"""
    record = _idle(service)
    backend = RecordingBackend(fail={"delete": "access denied"})
    monkeypatch.setattr(service, "_backend", lambda: backend)
    assert service.collect_garbage()["skipped"] == (record.username,)
    assert R.get_by_username(record.username).status == "deleting"
    assert Path(record.home_path).exists()
    backend.fail.clear()
    assert service.collect_garbage()["reclaimed"] == (record.username,)
    assert R.get_by_username(record.username) is None


def test_quota_apply_failure_rolls_back_account(service, isolated_db, monkeypatch) -> None:
    """建号后的配额失败不能留下影子账户与目录。"""
    backend = RecordingBackend()
    backend.provides_passwd = False
    monkeypatch.setattr(service, "_backend", lambda: backend)
    monkeypatch.setattr(service, "_prepare_home", lambda home, *args, **kwargs: home.mkdir(parents=True, exist_ok=True))

    def fail_quota(*args, **kwargs):
        raise SystemUserError("operation_failed", "quota failed")

    monkeypatch.setattr(service, "_apply_quota", fail_quota)
    with pytest.raises(SystemUserError, match="quota failed"):
        service.ensure_temporary_user(owner_plugin_id="owner-a", external_key="user-a", acquire_ref="job-a")
    assert sum(call[0] == "create" for call in backend.calls) == 1
    assert sum(call[0] == "delete" for call in backend.calls) == 1
    assert R.count_records() == 0
    assert not (service.home_root("owner-a") / "user-a" / "home").exists()


def test_failed_compensation_remains_registered(service, isolated_db, monkeypatch) -> None:
    """无法撤销的账户保留归属，禁止重用并允许显式清理。"""
    backend = RecordingBackend(fail={"delete": "busy"})
    backend.provides_passwd = False
    monkeypatch.setattr(service, "_backend", lambda: backend)
    monkeypatch.setattr(service, "_prepare_home", lambda home, *args, **kwargs: home.mkdir(parents=True, exist_ok=True))
    monkeypatch.setattr(service, "_apply_quota", lambda *a, **k: (_ for _ in ()).throw(SystemUserError("operation_failed", "quota failed")))
    with pytest.raises(SystemUserError):
        service.ensure_temporary_user(owner_plugin_id="owner-a", external_key="user-a")
    record = R.get_by_owner_key("owner-a", "user-a")
    assert record.status == "orphan"
    with pytest.raises(SystemUserError, match="恢复或回收"):
        service.ensure_temporary_user(owner_plugin_id="owner-a", external_key="user-a")
    backend.fail.clear()
    assert service.cleanup_temporary_user(owner_plugin_id="owner-a", external_key="user-a")["status"] == "cleaned"


@pytest.mark.skipif(os.name != "posix", reason="依赖 /proc/self/status CapEff 探测 Linux 挂载能力")
def test_missing_mount_capability_only_blocks_volume_fallback(service, isolated_db, monkeypatch):
    workspace = service._data_root / "owner-a" / "workload" / "job-b" / "workspace"
    workspace.mkdir(parents=True)
    service._volumes.platform = "linux"
    original = Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda path, **kw:
                        "CapEff:\ta80425fb" if str(path) == "/proc/self/status" else original(path, **kw))
    monkeypatch.setattr(service._volumes, "apply", lambda *args: pytest.fail("unexpected volume creation"))
    monkeypatch.setattr(service._quota, "apply", lambda *a, **k: QuotaCapability("none", False))
    with pytest.raises(SystemUserError, match="CAP_SYS_ADMIN"):
        service.enforce_workload_quota(workspace, quota_bytes=128 * 1024**2)
    monkeypatch.setattr(service._quota, "apply", lambda *a, **k: QuotaCapability("xfs", True))
    assert service.enforce_workload_quota(workspace, quota_bytes=128 * 1024**2)["enforced"]


def test_workload_quota_is_applied_and_not_downgraded(service, isolated_db, monkeypatch) -> None:
    """任务配额明确传到执行器，不受临时用户off策略影响。"""
    workspace = service._data_root / "owner-a" / "workload" / "job-a" / "workspace"
    workspace.mkdir(parents=True)
    calls = []
    monkeypatch.setattr(service._quota, "apply", lambda path, **kwargs: (calls.append((path, kwargs)) or QuotaCapability("ext4", True)))
    assert service.enforce_workload_quota(workspace, quota_bytes=128 * 1024 * 1024)["enforced"] is True
    assert calls[0][1]["quota_bytes"] == 128 * 1024 * 1024
    monkeypatch.setattr(service._quota, "apply", lambda *a, **k: QuotaCapability("none", False))
    monkeypatch.setattr(service._volumes, "available", lambda: False)
    with pytest.raises(SystemUserError) as error:
        service.enforce_workload_quota(workspace, quota_bytes=128 * 1024 * 1024)
    assert error.value.code == "quota_unsupported"
