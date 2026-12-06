"""隔离容器内验证跨用户访问、跨任务缓存与磁盘硬上限。"""
from __future__ import annotations

import errno
import asyncio
import os
import shutil
import subprocess
from pathlib import Path

from node_agent.storage import initialize_storage
from node_agent.plugins.runtime_port import NodePluginRuntimePort
from node_agent.services.system_users.service import ServiceConfig, SystemUserService


def run_as(username: str, code: str) -> subprocess.CompletedProcess[str]:
    """通过真实降权边界执行固定测试程序。"""
    return subprocess.run(("setpriv", "--reuid", username, "--regid", username, "--init-groups", "--", "python", "-c", code), text=True, capture_output=True, timeout=30, umask=0o007)


def main() -> None:
    """只在一次性容器中创建账户和挂载有界测试卷。"""
    assert os.environ.get("TENON_ACCEPTANCE_CONTAINER") == "1"
    initialize_storage()
    root = Path("/data/runtime")
    service = SystemUserService(config=ServiceConfig(enforce_quota="auto"), data_root=root)
    class Websocket:
        async def websocket_send_json(self, payload):
            pass

    port = NodePluginRuntimePort(
        plugin_id="owner", websocket=Websocket(), config_getter=lambda: {},
        permissions=("runtime.workspace",), capabilities=("workspace",), root=root,
    )
    port._system_user_service = service
    users = {}
    try:
        for owner in ("a", "b"):
            users[owner] = service.ensure_temporary_user(owner_plugin_id="owner", external_key=f"panel-user-{owner}", quota_bytes=64 * 1024**2, acquire_ref=f"{owner}-1")
        service.ensure_temporary_user(owner_plugin_id="owner", external_key="panel-user-a", quota_bytes=64 * 1024**2, acquire_ref="a-2")
        a1 = service.ensure_job_user("a-1", platform_group=users["a"]["group_name"], owner_plugin_id="owner")
        a2 = service.ensure_job_user("a-2", platform_group=users["a"]["group_name"], owner_plugin_id="owner")
        b1 = service.ensure_job_user("b-1", platform_group=users["b"]["group_name"], owner_plugin_id="owner")
        home = Path(users["a"]["home_path"])
        first = run_as(a1, f"from pathlib import Path; p=Path({str(home)!r})/'.cache'; p.mkdir(); (p/'first').write_text('cache')")
        assert first.returncode == 0, first.stderr
        second = run_as(a2, f"from pathlib import Path; p=Path({str(home)!r})/'.cache'; assert (p/'first').read_text()=='cache'; (p/'second').write_text('reused')")
        assert second.returncode == 0, second.stderr
        denied = run_as(b1, f"from pathlib import Path; print((Path({str(home)!r})/'.cache'/'first').read_text())")
        assert denied.returncode != 0 and "PermissionError" in denied.stderr
        denied_write = run_as(b1, f"from pathlib import Path; (Path({str(home)!r})/'foreign').write_text('invalid')")
        assert denied_write.returncode != 0 and not (home / "foreign").exists()
        workspace = root / "owner" / "workload" / "a-1" / "workspace"
        workspace.mkdir(parents=True)
        (workspace / "checkpoint").write_text("before quota")
        assert service.enforce_workload_quota(workspace, quota_bytes=32 * 1024**2)["enforced"]
        assert (workspace / "checkpoint").read_text() == "before quota"
        port._protect_workload_directories("a-1", workspace, a1)
        for foreign in (a2, b1):
            denied = run_as(foreign, f"from pathlib import Path; print(Path({str(workspace / 'checkpoint')!r}).read_text())")
            assert denied.returncode != 0 and "PermissionError" in denied.stderr
        outputs = workspace / "outputs"
        outputs.mkdir()
        (outputs / "model.bin").write_bytes(b"trained-model")
        shutil.chown(outputs, user=a1, group=a1)
        full = run_as(a1, f"import errno,os; p={str(workspace / 'large')!r}; hit=False\ntry:\n with open(p,'wb',buffering=0) as f:\n  for _ in range(128): f.write(b'x'*(1024*1024)); os.fsync(f.fileno())\nexcept OSError as e: hit=e.errno==errno.ENOSPC\nassert hit, 'disk limit not enforced'")
        assert full.returncode == 0, full.stderr
        asyncio.run(port.cleanup_workload("a-1", ("workspace/outputs",)))
        retained = root / "owner/retained/a-1/workspace/outputs/model.bin"
        assert retained.read_bytes() == b"trained-model"
        for foreign in (a2, b1):
            denied = run_as(foreign, f"from pathlib import Path; print(Path({str(retained)!r}).read_bytes())")
            assert denied.returncode != 0 and "PermissionError" in denied.stderr
        assert not os.path.ismount(workspace)
        for job in ("a-1", "a-2", "b-1"):
            service.cleanup_job_user(job, owner_plugin_id="owner")
        assert (home / ".cache" / "first").read_text() == "cache"
        service.release_temporary_user(owner_plugin_id="owner", external_key="panel-user-a", ref="a-1")
        service.release_temporary_user(owner_plugin_id="owner", external_key="panel-user-a", ref="a-1")
        service.release_temporary_user(owner_plugin_id="owner", external_key="panel-user-a", ref="a-2")
        assert service.list_temporary_users(owner_plugin_id="owner")[0]["active_refs"] == 0
        asyncio.run(port.close())
        print("SYSTEM-USERS-ACCEPTANCE-PASSED: cross-user/workspace/retained deny, cross-job cache, quota ENOSPC, artifact retention, cleanup and idempotency")
    finally:
        for job in ("a-1", "a-2", "b-1"):
            service.cleanup_job_user(job, owner_plugin_id="owner")
        for owner in ("a", "b"):
            service.cleanup_temporary_user(owner_plugin_id="owner", external_key=f"panel-user-{owner}", force=True)


if __name__ == "__main__":
    main()
