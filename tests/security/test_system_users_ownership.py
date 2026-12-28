"""任务账户与平台私有组的 owner、最终用户及资源归属边界。"""
from __future__ import annotations

import hashlib
import os
import time

import pytest

from node_agent.services.system_users import registry as R
from node_agent.services.system_users.contracts import SystemUserError
from tests.unit.test_system_users_service import RecordingBackend, isolated_db, service


@pytest.fixture
def owner_service(service, isolated_db, monkeypatch):
    """使用临时数据库和命令记录器，不更改宿主账户。"""
    backend = RecordingBackend()
    backend.provides_passwd = False
    monkeypatch.setattr(service, "_backend", lambda: backend)
    monkeypatch.setattr("node_agent.services.system_users.service._passwd_entry", lambda name: None)
    monkeypatch.setattr("node_agent.services.system_users.service._group_exists", lambda name: name.startswith("smu-platform"))
    return service, backend


def _platform(owner: str, key: str, group: str, ref: str) -> R.ManagedUserRecord:
    """登记一个被指定任务占用的平台私有组。"""
    return R.create_record(
        username=group, group_name=group, kind="platform", tags="temp:platform",
        owner_plugin_id=owner, external_key=key, status="active", uid=1500, gid=1500,
        active_refs=1, refs=ref,
    )


def _job(owner: str, workload_id: str) -> R.ManagedUserRecord:
    """登记任务账户，并保留可核对的原始工作负载身份。"""
    name = "sm-work-" + hashlib.sha256(workload_id.encode()).hexdigest()[:12]
    return R.create_record(
        username=name, group_name=name, kind="job", tags="temp:job",
        owner_plugin_id=owner, external_key="job:" + workload_id,
        status="active", uid=1500, gid=1500,
    )


@pytest.mark.parametrize("foreign_owner", ["owner-b", "owner-a"])
def test_forged_platform_group_is_rejected(owner_service, foreign_owner: str) -> None:
    """其他插件或同插件其他用户的私有组都不能注入当前任务。"""
    service, backend = owner_service
    _platform(foreign_owner, "other-panel-user", "smu-platform-victim", "victim-job")
    with pytest.raises(SystemUserError) as error:
        service.ensure_job_user("attacker-job", owner_plugin_id="owner-a", platform_group="smu-platform-victim")
    assert error.value.code == "permission_denied"
    assert backend.calls == []
    assert R.count_records() == 1


def test_owned_platform_group_requires_current_workload_reference(owner_service) -> None:
    """owner和当前工作负载引用均匹配时才允许加入平台私有组。"""
    service, backend = owner_service
    _platform("owner-a", "current-panel-user", "smu-platform-current", "current-job")
    name = service.ensure_job_user("current-job", owner_plugin_id="owner-a", platform_group="smu-platform-current")
    record = R.get_by_username(name)
    assert record.owner_plugin_id == "owner-a"
    assert record.external_key == "job:current-job"
    assert any("groups=('smu-platform-current',)" in call or "extra_groups=('smu-platform-current',)" in call for call in backend.calls)


def test_linux_runner_termination_uses_verified_job_cgroup_not_uid(owner_service, monkeypatch) -> None:
    service, backend = owner_service
    job = _job("owner-a", "current-job")
    monkeypatch.setattr("node_agent.services.system_users.service.backend_mod.platform_family", lambda: "linux")
    calls = []
    monkeypatch.setattr(backend, "kill_owned_job_processes",
                        lambda username, **kwargs: calls.append((username, kwargs)), raising=False)
    monkeypatch.setattr(backend, "kill_user_processes", lambda username: pytest.fail("unsafe UID-wide kill"))
    service.terminate_job_processes("current-job", owner_plugin_id="owner-a")
    assert calls == [(job.username, {"owner_plugin_id":"owner-a","workload_id":"current-job"})]
    with pytest.raises(SystemUserError):
        service.terminate_job_processes("current-job", owner_plugin_id="other-owner")
    assert len(calls) == 1


def test_platform_home_must_match_registered_owner_group_and_workload(owner_service, tmp_path) -> None:
    service, _ = owner_service
    first = _platform("owner-a", "first-panel-user", "smu-platform-first", "current-job")
    second = _platform("owner-a", "second-panel-user", "smu-platform-second", "other-job")
    root = service.home_root("owner-a")
    first_home = root / "first/home"
    second_home = root / "second/home"
    first_home.mkdir(parents=True)
    second_home.mkdir(parents=True)
    first.home_path = str(first_home); first.save()
    second.home_path = str(second_home); second.save()
    service.validate_platform_home("smu-platform-first", first_home, owner_plugin_id="owner-a", workload_id="current-job")
    for home, group, binding in (
        (second_home, "smu-platform-first", "current-job"),
        (second_home, "smu-platform-second", "current-job"),
        (first_home, "smu-platform-first", "other-job"),
    ):
        with pytest.raises(SystemUserError) as error:
            service.validate_platform_home(group, home, owner_plugin_id="owner-a", workload_id=binding)
        assert error.value.code == "permission_denied"


def test_job_creation_registers_group_without_adding_membership_twice(owner_service) -> None:
    service, backend = owner_service
    _platform("owner-a", "panel-user-a", "smu-platform-current", "current-job")
    name = service.ensure_job_user("current-job", owner_plugin_id="owner-a", platform_group="smu-platform-current")
    assert R.split_groups(R.get_by_username(name).extra_groups) == ("smu-platform-current",)
    assert not any(call[0] == "set_groups" for call in backend.calls)
    service.ensure_job_user("current-job", owner_plugin_id="owner-a", platform_group="smu-platform-current")
    assert not any(call[0] == "set_groups" for call in backend.calls)


def test_existing_job_cannot_switch_platform_identity(owner_service) -> None:
    service, backend = owner_service
    _platform("owner-a", "panel-user-a", "smu-platform-first", "current-job")
    _platform("owner-a", "panel-user-b", "smu-platform-second", "current-job")
    service.ensure_job_user("current-job", owner_plugin_id="owner-a", platform_group="smu-platform-first")
    before = len(backend.calls)
    with pytest.raises(SystemUserError, match="其他平台用户"):
        service.ensure_job_user("current-job", owner_plugin_id="owner-a", platform_group="smu-platform-second")
    assert len(backend.calls) == before


@pytest.mark.parametrize("job_first", [False, True])
def test_cleanup_interruption_keeps_job_identity_until_reference_recovered(owner_service, monkeypatch, job_first) -> None:
    service, backend = owner_service
    monkeypatch.setattr("node_agent.services.system_users.backends.platform_family", lambda: "linux")
    if job_first:
        job = _job("owner-a", "interrupted-job")
    platform = _platform("owner-a", "panel-user-a", "smu-platform-current", "interrupted-job")
    if not job_first:
        job = _job("owner-a", "interrupted-job")
    monkeypatch.setattr(service, "_account_has_processes", lambda record: False)
    service.cleanup_job_user("interrupted-job", owner_plugin_id="owner-a")
    assert ("kill_owned_job", job.username, "owner-a", "interrupted-job") in backend.calls
    assert ("kill", job.username) not in backend.calls
    assert R.get_by_username(job.username).status == "orphan"
    for record in (job, platform):
        record = R.get_by_username(record.username)
        record.created_at = record.last_active_at = time.time() - 1000 * 3600
        record.save()
    service.collect_garbage()
    service.collect_garbage()
    assert R.get_by_username(job.username) is None
    remaining = R.get_by_username(platform.username)
    assert remaining is None or (remaining.active_refs == 0 and not remaining.refs)


def test_same_job_id_cannot_be_reused_by_another_owner(owner_service) -> None:
    """猜中其他插件工作负载ID不能收编其账户或追加平台组。"""
    service, backend = owner_service
    original = _job("owner-b", "shared-job-id")
    with pytest.raises(SystemUserError) as error:
        service.ensure_job_user("shared-job-id", owner_plugin_id="owner-a")
    assert error.value.code == "permission_denied"
    assert R.get_by_username(original.username).owner_plugin_id == "owner-b"
    assert backend.calls == []


@pytest.mark.parametrize("operation", ["cleanup", "terminate"])
def test_cross_owner_job_control_is_rejected(owner_service, operation: str) -> None:
    """终止和清理都必须核验账户属于调用插件。"""
    service, backend = owner_service
    original = _job("owner-b", "victim-job")
    with pytest.raises(SystemUserError) as error:
        if operation == "cleanup":
            service.cleanup_job_user("victim-job", owner_plugin_id="owner-a")
        else:
            service.terminate_job_processes("victim-job", owner_plugin_id="owner-a")
    assert error.value.code == "permission_denied"
    assert R.get_by_username(original.username) is not None
    assert backend.calls == []


@pytest.mark.parametrize("operation", ["cleanup", "terminate"])
def test_unregistered_job_does_not_trigger_account_commands(owner_service, operation: str) -> None:
    """缺少宿主登记的工作负载不得按猜测的用户名执行命令。"""
    service, backend = owner_service
    if operation == "cleanup":
        service.cleanup_job_user("unknown-job", owner_plugin_id="owner-a")
    else:
        service.terminate_job_processes("unknown-job", owner_plugin_id="owner-a")
    assert backend.calls == []


@pytest.mark.parametrize("active_workload,live_process", [(False, False), (True, False), (False, True)])
def test_gc_reconciles_active_job_records_after_restart(
    owner_service, monkeypatch: pytest.MonkeyPatch, active_workload: bool, live_process: bool,
) -> None:
    """重启丢失内存登记后，只回收超期且没有真实进程的任务账户。"""
    service, backend = owner_service
    record = _job("owner-a", "restart-job")
    record.created_at = record.last_active_at = time.time() - 1000 * 3600
    record.save()
    monkeypatch.setattr(service, "_account_has_processes", lambda username: live_process)
    result = service.collect_garbage(active_workloads=("restart-job",) if active_workload else ())
    if active_workload or live_process:
        assert result["reclaimed"] == ()
        assert R.get_by_username(record.username) is not None
        assert not any(call[0] == "delete" for call in backend.calls)
    else:
        assert result["reclaimed"] == (record.username,)
        assert R.get_by_username(record.username) is None
        count = len(backend.calls)
        assert service.collect_garbage()["reclaimed"] == ()
        assert len(backend.calls) == count


@pytest.mark.parametrize("known_job,live_process,active_workload", [
    (True, False, False), (True, True, False), (True, False, True), (False, False, False),
])
def test_gc_only_releases_proven_stale_job_references(
    owner_service, monkeypatch: pytest.MonkeyPatch,
    known_job: bool, live_process: bool, active_workload: bool,
) -> None:
    """有活跃进程或未知用途的引用不能被猜测失效并回收平台目录。"""
    service, backend = owner_service
    platform = _platform("owner-a", "panel-user-a", "smu-platform-current", "restart-job")
    platform.created_at = platform.last_active_at = time.time() - 1000 * 3600
    platform.save()
    job = _job("owner-a", "restart-job") if known_job else None
    if job is not None:
        job.created_at = job.last_active_at = platform.last_active_at
        job.save()
    monkeypatch.setattr(service, "_account_has_processes", lambda username: live_process)
    result = service.collect_garbage(active_workloads=("restart-job",) if active_workload else ())
    remaining = R.get_by_username(platform.username)
    if not known_job or live_process or active_workload:
        assert remaining is not None
        assert remaining.active_refs == 1 and remaining.refs == "restart-job"
        assert platform.username not in result["reclaimed"]
        assert not any(call[0] == "delete" for call in backend.calls)
    else:
        assert remaining is None or (remaining.active_refs == 0 and remaining.refs == "")
        assert job.username in result["reclaimed"]
        if remaining is not None:
            remaining.last_active_at = time.time() - 1000 * 3600
            remaining.save()
            assert platform.username in service.collect_garbage()["reclaimed"]
        assert R.get_by_username(platform.username) is None


@pytest.mark.parametrize("owner", ["fixture-account-a", "fixture-account-b"])
def test_gc_retains_exact_durable_pending_account_after_full_ack_and_restart(owner_service, monkeypatch, tmp_path, owner):
    from types import SimpleNamespace
    from node_agent.rpc.handlers.storage import build_context_storage_actions, _active_workload_ids
    from node_agent.plugins.workload_attempt_fence import WorkloadAttemptFence
    from node_agent.plugins.workload_quiescence import write_receipt

    service, backend = owner_service
    pending = _job(owner, "pending-old")
    unrelated = _job(owner, "no-workspace")
    for record in (pending, unrelated):
        record.created_at = record.last_active_at = time.time() - 1000 * 3600
        record.save()
    root = tmp_path / "runtime"
    workspace = root / owner / "workload" / "pending-old"
    workspace.mkdir(parents=True)
    f = WorkloadAttemptFence(root / ".host_state" / owner / "workload_attempts")
    handle = "dispatch-"+"a"*64
    f.bind("pending-old",handle,1,action="prepare",active=False)
    write_receipt(f.root,{"version":1,"workload_id":"pending-old","exec_handle_id":handle,"attempt_id":handle,
        "generation":1,"pid":1,"finished_at":int(time.time()),"status":"completed","exit_code":0,
        "output_final_seq":1,"output_capture_incomplete":False},1)
    past=time.time()-86400*10
    os.utime(workspace,(past,past))
    # Host process observations are deliberately empty after restart; a reused PID
    # does not prove or invalidate the persisted owner/attempt binding.
    monkeypatch.setattr(service, "_account_has_processes", lambda _username: False)
    ctx=SimpleNamespace(config_getter=lambda:{"plugin_runtime":{"data_root":str(root)}})
    actions=build_context_storage_actions(ctx)
    report=service.collect_garbage(active_workloads=_active_workload_ids(ctx,actions))
    assert pending.username not in report["reclaimed"] and R.get_by_username(pending.username) is not None
    assert unrelated.username in report["reclaimed"]
    f.mark_cleaned("pending-old",handle,1)
    report=service.collect_garbage(active_workloads=_active_workload_ids(ctx,actions))
    assert pending.username in report["reclaimed"] and R.get_by_username(pending.username) is None
