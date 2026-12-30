"""节点插件通用运行时 Port 测试。"""
from __future__ import annotations

import asyncio
import contextlib
import io
import os
import shutil
import sys
import tarfile
import time
import types
from pathlib import Path

import pytest
from tests.unit.test_system_users_service import isolated_db

from node_agent.plugins.runtime_port import NodePluginRuntimePort, _TrackedProcess, _WorkloadCPUSample
from node_agent.plugins.runtime_capabilities import (
    get_runtime_capability_catalog,
    validate_runtime_capabilities,
)
from node_agent.protocol.actions import register_plugin_actions, unregister_plugin_actions
from utils.security import SecurityError


class _Websocket:
    """记录插件运行时回传消息。"""

    def __init__(self) -> None:
        self.messages: list[dict[str, object]] = []

    async def websocket_send_json(self, payload: dict[str, object]) -> None:
        """记录一条 WebSocket 消息。"""
        self.messages.append(payload)


@pytest.fixture
def runtime_port(tmp_path: Path):
    """创建 owner 隔离的通用运行时 Port。"""
    websocket = _Websocket()
    register_plugin_actions("sample-runtime", ({
        "name": "output",
        "direction": "node_to_panel",
        "protocol_version": 2,
        "channel": "command",
    },))
    port = NodePluginRuntimePort(
        plugin_id="sample-runtime",
        websocket=websocket,
        config_getter=lambda: {"safe": {"trusted_download_hosts": ""}},
        permissions=(
            "runtime.workspace",
            "runtime.process",
            "runtime.artifact.download",
        ),
        capabilities=(
            "workspace",
            "artifact.download",
            "archive.extract",
            "process.exec",
            "process.managed",
            "process.isolation",
        ),
        root=tmp_path,
    )
    try:
        yield port, websocket
    finally:
        asyncio.run(port.close())
        unregister_plugin_actions("sample-runtime")


def test_offline_downloads_require_exact_manifest_and_ledger(runtime_port, monkeypatch):
    import hashlib
    from node_agent.plugins.runtime_port import _installer

    port, _ = runtime_port
    root = port._resolve("workload", "job-1", "")
    root.mkdir(parents=True, exist_ok=True)
    requirements = root / "requirements.txt"
    requirements.write_bytes(b"demo==1\n")
    port._artifact_ledger.record_file(requirements, hashlib.sha256(requirements.read_bytes()).hexdigest())
    name = "demo-1-py3-none-any.whl"
    digest = hashlib.sha256(b"wheel").hexdigest()
    manifest = hashlib.sha256(f"{name}:{digest}:5\n".encode()).hexdigest()
    directory = root / manifest
    directory.mkdir()
    wheel = directory / name
    wheel.write_bytes(b"wheel")
    links = ("--find-links", str(directory))
    monkeypatch.setattr(_installer, "validate_wheel_dependencies", lambda path: None)
    with pytest.raises(SecurityError):
        port._validate_offline_package_sources(str(requirements), links, "job-1")
    port._artifact_ledger.record_file(wheel, digest)
    port._validate_offline_package_sources(str(requirements), links, "job-1", manifest)
    with pytest.raises(SecurityError):
        port._validate_offline_package_sources(str(requirements), links, "job-1", "0" * 64)
    wheel.write_bytes(b"other")
    with pytest.raises(SecurityError):
        port._validate_offline_package_sources(str(requirements), links, "job-1")


def test_versioned_host_python_restricts_executables(runtime_port, monkeypatch):
    port, _ = runtime_port
    native = f"python{sys.version_info.major}.{sys.version_info.minor}"
    assert port.host_executable(native) == sys.executable
    assert port.host_executable("python") == sys.executable

    other = "python3.12" if native != "python3.12" else "python3.11"
    target = Path("/usr/bin") / other
    local = Path("/usr/local/bin") / other
    monkeypatch.setattr(
        NodePluginRuntimePort, "_trusted_system_python",
        staticmethod(lambda candidate: candidate == target),
    )
    assert port.host_executable(other) == str(target)
    port._validate_process_executable(str(target))
    with pytest.raises(PermissionError):
        port._validate_process_executable(str(local))
    for unsupported in ("bash", "/usr/bin/python3.12", "python3.12 -V"):
        with pytest.raises(PermissionError):
            port.host_executable(unsupported)
    monkeypatch.setattr(
        NodePluginRuntimePort, "_trusted_system_python", staticmethod(lambda p: False)
    )
    with pytest.raises(FileNotFoundError, match="未安装受信任"):
        port.host_executable(other)


def test_host_python_policy_rejects_untrusted_path(tmp_path):
    executable = tmp_path / "python3.12"
    executable.write_text("#!/bin/sh")
    executable.chmod(0o755)
    assert not NodePluginRuntimePort._trusted_system_python(executable)
    assert not NodePluginRuntimePort._trusted_system_python(Path("/usr/bin/ls"))


def test_existing_mount_is_not_recreated(runtime_port, monkeypatch):
    port, _ = runtime_port
    target = port.ensure_directory("workload", "job-1", "workspace")
    mkdir = Path.mkdir

    def guarded(path, *args, **kwargs):
        if str(path) == target:
            raise OSError(16, "busy")
        return mkdir(path, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", guarded)
    assert port.ensure_directory("workload", "job-1", "workspace") == target


def test_workspace_operations_are_owner_scoped(runtime_port) -> None:
    """工作区读写必须锁定到当前插件 owner 根目录。"""
    port, _websocket = runtime_port
    port.ensure_directory("workload", "job-1", "workspace")
    port.write_json("workload", "job-1", "workspace/state.json", {"status": "ready"})

    assert port.exists("workload", "job-1", "workspace/state.json") is True
    assert port.read_json("workload", "job-1", "workspace/state.json") == {"status": "ready"}
    assert "sample-runtime" in port.resolve_path("workload", "job-1", "workspace")


def test_workspace_text_atomic_read_write_and_permissions(runtime_port) -> None:
    """write_text / read_text 应原子替换 UTF-8 文本、精确设置权限位且无临时文件残留。"""
    import os
    import stat

    port, _websocket = runtime_port
    port.write_text("workload", "job-text", "conf/sample.conf", "driver = sample-driver\n# 中文注释\n")
    target = Path(port.resolve_path("workload", "job-text", "conf/sample.conf"))
    assert port.read_text("workload", "job-text", "conf/sample.conf") == "driver = sample-driver\n# 中文注释\n"
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o640

    for mode in (0o600, 0o640, 0o644):
        port.write_text("workload", "job-text", "conf/sample.conf", f"mode={oct(mode)}\n", mode=mode)
        assert port.read_text("workload", "job-text", "conf/sample.conf") == f"mode={oct(mode)}\n"
        if os.name == "posix":
            assert stat.S_IMODE(target.stat().st_mode) == mode

    # 恰好 1 MiB (1048576 字节) 应允许写入与读取
    exact_limit = "a" * (1024 * 1024)
    port.write_text("workload", "job-text", "conf/exact.txt", exact_limit, mode=0o600)
    assert port.read_text("workload", "job-text", "conf/exact.txt") == exact_limit

    residues = [p.name for p in target.parent.iterdir() if p.name.startswith(".") and p.name.endswith(".tmp")]
    assert residues == []


def test_workspace_rejects_path_escape(runtime_port) -> None:
    """插件运行时路径不得逃逸 owner 根目录。"""
    port, _websocket = runtime_port
    with pytest.raises(SecurityError):
        port.resolve_path("workload", "job-1", "../outside")


@pytest.mark.parametrize("value", ["C:foo", "C:/foo", "/foo", "\\foo", "sub/C:foo"])
def test_validate_relative_rejects_windows_drive_and_root_relative(value: str) -> None:
    """盘符相对/根相对路径在 Windows 拼接后会跳出 owner 根，必须拒绝。"""
    with pytest.raises(SecurityError):
        NodePluginRuntimePort._validate_relative(value)


def test_validate_relative_normalizes_to_posix() -> None:
    """合法相对路径统一以 ``/`` 分隔返回，跨平台输出稳定。"""
    assert NodePluginRuntimePort._validate_relative("a/b/c.txt") == "a/b/c.txt"


def test_archive_link_target_cannot_escape_owner_workspace(runtime_port) -> None:
    """即使显式允许链接，链接目标也不得逃逸解包根目录。"""
    port, _websocket = runtime_port
    archive_path = Path(port.resolve_path("workload", "job-1", "bundle.tar"))
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "w") as archive:
        info = tarfile.TarInfo("link")
        info.type = tarfile.SYMTYPE
        info.linkname = "../../outside"
        archive.addfile(info, io.BytesIO())

    with pytest.raises(SecurityError, match="链接目标"):
        port.extract_tar(
            source_scope="workload",
            source_id="job-1",
            source_relative="bundle.tar",
            target_scope="workload",
            target_id="job-1",
            target_relative="extracted",
            allow_links=True,
        )


def test_process_output_uses_declared_plugin_action(runtime_port) -> None:
    """通用进程 Port 只能通过插件声明的回传 action 输出。"""
    port, websocket = runtime_port

    result = asyncio.run(port.run_process(
        workload_id="job-1",
        argv=(sys.executable, "-c", "print('runtime-ok')"),
        cwd="workspace",
        env={},
        timeout_seconds=10,
        output_action="output",
        output_context={"request_id": "request-1"},
    ))

    assert result["exit_code"] == 0
    assert any(message["action"] == "plugin:sample-runtime:output" for message in websocket.messages)


def test_process_rejects_undeclared_output_action(runtime_port) -> None:
    """未声明回传 action 时必须 fail closed。"""
    port, _websocket = runtime_port
    with pytest.raises(PermissionError, match="未声明"):
        asyncio.run(port.run_process(
            workload_id="job-1",
            argv=(sys.executable, "-c", "print('blocked')"),
            cwd="workspace",
            env={},
            timeout_seconds=10,
            output_action="unexpected",
            output_context={},
        ))


@pytest.mark.skipif(os.name == "nt", reason="Linux setpriv 降权路径")
def test_restricted_process_grants_workdir_to_isolated_user(runtime_port, monkeypatch) -> None:
    """降权启动前仅把当前 workload 工作目录交给独立用户。"""
    port, _websocket = runtime_port
    workdir = Path(port.ensure_directory("workload", "job-1", "workspace"))
    ownership_changes: list[tuple[int, str, str]] = []

    monkeypatch.setattr(port, "_ensure_workload_user", lambda _base, _workload, **_kw: "sm-work-test")
    quota_calls: list[tuple[Path, int]] = []
    monkeypatch.setattr(
        port._system_users, "enforce_workload_quota",
        lambda path, *, quota_bytes: quota_calls.append((path, quota_bytes)),
    )
    monkeypatch.setattr(
        shutil,
        "which",
        lambda command: "/usr/bin/setpriv" if command == "setpriv" else None,
    )
    monkeypatch.setattr(
        shutil,
        "chown",
        lambda path, user, group: ownership_changes.append((os.fstat(path).st_ino, user, group)),
    )

    argv = port._restricted_argv(
        (sys.executable, "train.py"),
        {
            "mode": "restricted",
            "run_as_user": "runner",
            "cpu_limit_percent": 100,
            "memory_limit_mb": 512,
            "pids_limit": 64,
            "disk_limit_mb": 1024,
            "allow_insecure_fallback": True,
        },
        workdir,
        "job-1",
    )

    assert argv[0] == "setpriv"
    assert "--reset-env" not in argv
    assert ownership_changes == [
        (workdir.parent.stat().st_ino, "sm-work-test", "sm-work-test"),
        (workdir.stat().st_ino, "sm-work-test", "sm-work-test"),
    ]
    assert workdir.stat().st_mode & 0o777 == 0o700
    assert workdir.parent.stat().st_mode & 0o777 == 0o700
    assert quota_calls == [(workdir, 1024 * 1024**2)]

    process_env = port._restricted_env(
        {"HOME": str(workdir), "TMPDIR": str(workdir), "UNDECLARED_SECRET": "hidden"},
        {"env_allowlist": ["HOME", "TMPDIR"]},
    )
    assert process_env["HOME"] == str(workdir)
    assert process_env["TMPDIR"] == str(workdir)
    assert "UNDECLARED_SECRET" not in process_env


class _ExitedProcess:
    """模拟已退出但仍有终端记录的后台进程。"""

    pid = 987654321
    returncode = 7

    stdout = stderr = None

    async def wait(self):
        return self.returncode


def test_output_is_visible_before_process_exit(runtime_port):
    port, websocket = runtime_port

    async def exercise():
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-u", "-c", "import sys;print('ready');sys.stdin.readline();print('done',file=sys.stderr)",
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        task = asyncio.create_task(port._monitor_process(
            workload_id="job-1", process=process, timeout_seconds=15,
            output_action="output", state_action="state", event_context={"request_id": "test"},
        ))
        try:
            for _ in range(200):
                if websocket.messages:
                    break
                await asyncio.sleep(.02)
            assert not task.done()
            assert websocket.messages[0]["data"]["stream"] == "stdout"
        finally:
            process.stdin.close()
            await task
        assert websocket.messages[-2]["data"]["stream"] == "stderr"
        assert websocket.messages[-1]["data"]["exit_code"] == 0

    asyncio.run(exercise())


def test_probe_preserves_terminal_exit_code_after_monitor_finishes(runtime_port) -> None:
    """后台监控移除活动进程后，probe 仍须返回真实非零退出码。"""
    port, _websocket = runtime_port

    async def exercise():
        await port._monitor_process(
            workload_id="job-1",
            process=_ExitedProcess(),
            timeout_seconds=10,
            output_action="plugin:sample-runtime:output",
            state_action="plugin:sample-runtime:state_changed",
            event_context={"request_id": "request-1", "job_id": "job-1"},
        )
        return await port.probe_process("job-1", _ExitedProcess.pid)

    observed = asyncio.run(exercise())
    assert type(observed['finished_at']) is float and observed['finished_at'] > 0
    assert {key: value for key, value in observed.items() if key != 'finished_at'} == {
        "pid": _ExitedProcess.pid,
        "status": "failed",
        "exit_code": 7,
        # 终态进程不再采样资源，字段保留但为空，稳定调用方解析。
        "cpu_usage_pct": None,
        "memory_used_bytes": None,
        "memory_limit_bytes": None,
    }


def test_probe_reports_workload_cgroup_resource_fields(runtime_port, monkeypatch) -> None:
    """Only an attributed workload cgroup can supply aggregate usage."""
    port, _websocket = runtime_port
    unit = "sm-workload-" + "a" * 24 + "-" + "b" * 12 + ".service"
    snapshot = {"identity": (1, 2, unit), "cpu_seconds": 2.0,
                "memory_used_bytes": 268_435_456, "memory_limit_bytes": 1_073_741_824,
                "disk_read_bytes": 33, "disk_write_bytes": 44, "network_rx_bytes": None, "network_tx_bytes": None}
    monkeypatch.setattr("node_agent.plugins.runtime_port.read_workload_cgroup_resources", lambda pid, name: dict(snapshot) if name == unit else None)
    port._processes[int(_ExitedProcess.pid)] = _TrackedProcess(
        workload_id="job-resource", systemd_unit=unit,
        process=types.SimpleNamespace(pid=_ExitedProcess.pid, returncode=None),
        monitor_task=types.SimpleNamespace(cancel=lambda: None, done=lambda: False),
    )
    first = asyncio.run(port.probe_process("job-resource", _ExitedProcess.pid))
    assert first["cpu_usage_pct"] is None
    assert first["resource_scope"] == "cgroup"
    assert first["memory_used_bytes"] == 268_435_456
    assert first["memory_limit_bytes"] == 1_073_741_824
    assert first["disk_write_bytes"] == 44 and first["network_rx_bytes"] is None
    first_sample = port._process_cpu_samples[int(_ExitedProcess.pid)]
    baseline_at = time.monotonic() - 2.0
    cpu_base = first_sample.cpu_seconds - 1.0
    port._process_cpu_samples[int(_ExitedProcess.pid)] = _WorkloadCPUSample(
        first_sample.identity, cpu_base, baseline_at, cpu_base, baseline_at,
    )
    second = asyncio.run(port.probe_process("job-resource", _ExitedProcess.pid))
    assert second["cpu_usage_pct"] == pytest.approx(50.0, rel=0.2)
    # PID reuse with a different unit inode never creates a false CPU delta.
    snapshot["identity"] = (1, 3, unit)
    assert asyncio.run(port.probe_process("job-resource", _ExitedProcess.pid))["cpu_usage_pct"] is None


def test_probe_untracked_missing_process_reports_lost(runtime_port, monkeypatch) -> None:
    """E147：节点重启后内存态丢失且进程不存在时，probe 必须报 lost 而非 completed。"""
    port, _websocket = runtime_port
    monkeypatch.setattr(port, "_pid_is_running", lambda _pid: False)

    result = asyncio.run(port.probe_process("job-lost", 987654321))
    assert result["status"] == "lost"
    assert result["exit_code"] is None


def test_probe_rejects_foreign_workload_before_resource_sampling(runtime_port) -> None:
    """非 owner 工作负载必须在采样资源前被拒绝，避免越权探测。"""
    port, _websocket = runtime_port
    port._processes[int(_ExitedProcess.pid)] = _TrackedProcess(
        workload_id="owner-job",
        process=types.SimpleNamespace(pid=_ExitedProcess.pid, returncode=None),
        monitor_task=types.SimpleNamespace(cancel=lambda: None),
    )

    with pytest.raises(PermissionError):
        asyncio.run(port.probe_process("other-job", _ExitedProcess.pid))
    # 拒绝路径不得留下采样基准。
    assert int(_ExitedProcess.pid) not in port._process_cpu_samples


def test_process_resource_sampling_survives_missing_psutil(runtime_port, monkeypatch) -> None:
    """psutil 缺失时必须降级为空字段，而不是抛异常破坏 probe。"""
    port, _websocket = runtime_port
    monkeypatch.setitem(sys.modules, "psutil", None)

    sampled = port._sample_process_resources(12345)
    assert sampled == {
        "cpu_usage_pct": None,
        "memory_used_bytes": None,
        "memory_limit_bytes": None,
    }


def test_cleanup_respects_resource_mutex_against_reclaimer(runtime_port) -> None:
    """清理工作负载时必须持有资源写标记，GC 抢到后不得再落盘。

    回归来源（子代理第 8 轮 MAJOR）：``cleanup_workload`` 是唯一没有进
    ``_resource_write_guard`` 的落盘路径。GC 认领工作区后进入计量，清理把
    产物搬走并把工作区删掉，GC 再 rmtree 残留；更糟的是 retained 侧被回收，
    刚搬进去的产物立刻消失。
    """
    port, _websocket = runtime_port
    port.ensure_directory("workload", "job-guard", "artifacts")
    port.write_text("workload", "job-guard", "artifacts/best.pt", "weights")

    # 模拟 GC 已认领工作区：清理必须拒绝落盘，且不得删掉目录。
    workload_root = Path(port.resolve_path("workload", "job-guard", ""))
    reclaim_marker = workload_root / ".reclaiming"
    reclaim_marker.write_text("pid=999999999\n", encoding="utf-8")
    try:
        with pytest.raises(Exception) as excinfo:
            asyncio.run(port.cleanup_workload("job-guard", ("artifacts",)))
        message = str(excinfo.value).upper()
        assert "RECLAIM" in message or "回收" in str(excinfo.value)
        # 目录与产物都必须原样保留，交给 GC 处理。
        assert workload_root.exists()
        assert (workload_root / "artifacts" / "best.pt").exists()
    finally:
        reclaim_marker.unlink(missing_ok=True)


def test_cleanup_removes_resource_lock_file(runtime_port, isolated_db) -> None:
    """清理后资源锁文件不得永久残留。"""
    port, _websocket = runtime_port
    port.ensure_directory("workload", "job-lock", "artifacts")
    port.write_text("workload", "job-lock", "artifacts/a.bin", "x")
    asyncio.run(port.cleanup_workload("job-lock", ("artifacts",)))

    workload_root = Path(port.resolve_path("workload", "job-lock", ""))
    assert not workload_root.exists()
    lock_file = workload_root.parent / f".mutex-{workload_root.name}"
    assert not lock_file.exists(), f"清理后残留锁文件: {lock_file}"


def test_cleanup_respects_retained_side_reclaim(runtime_port) -> None:
    """retained 侧被 GC 认领时清理必须让出，不得把刚搬进去的产物删掉。

    ``cleanup_workload`` 现在两侧都进资源互斥，但只护 workload 一侧时本用例
    仍会通过（子代理第 9 轮 MINOR）。这里只在 retained 目录里放
    ``.reclaiming``，工作区本身干净，验证第二条 guard 真的生效。
    """
    port, _websocket = runtime_port
    port.ensure_directory("workload", "job-retain", "artifacts")
    port.write_text("workload", "job-retain", "artifacts/best.pt", "weights")
    retained_root = Path(port.resolve_path("retained", "job-retain", ""))
    retained_root.mkdir(parents=True, exist_ok=True)
    reclaim_marker = retained_root / ".reclaiming"
    reclaim_marker.write_text("pid=999999999\n", encoding="utf-8")
    try:
        with pytest.raises(Exception) as excinfo:
            asyncio.run(port.cleanup_workload("job-retain", ("artifacts",)))
        assert "RECLAIM" in str(excinfo.value).upper() or "回收" in str(excinfo.value)
        # 工作区产物必须原样保留，没有被搬到待删的 retained 目录。
        workload_root = Path(port.resolve_path("workload", "job-retain", ""))
        assert (workload_root / "artifacts" / "best.pt").exists()
    finally:
        reclaim_marker.unlink(missing_ok=True)


def test_move_source_deleted_before_lock_is_not_recreated(runtime_port) -> None:
    """move 的源在"检查存在"与"入锁"之间被 GC 删掉时，不得被 mkdir 重建。

    回归来源（Codex 第 36 轮 BLOCKING-2）：``require_existing`` 的
    ``is_dir()`` 判定在锁外，而 guard 原先无条件 ``mkdir(exist_ok=True)``；
    GC 在两者之间删掉目录后，mkdir 会造出一个空目录，move 随后把空源
    ``os.replace`` 到目标——目标里的真实内容被空目录替换。
    """
    import shutil as _shutil

    from node_agent.services.system_storage import data_root as data_root_module

    port, _websocket = runtime_port
    port.ensure_directory("workload", "job-race", "art")
    port.write_text("workload", "job-race", "art/a.bin", "important")
    source_root = Path(port.resolve_path("workload", "job-race", ""))
    target_root = Path(port.resolve_path("cache", "job-race", ""))
    target_root.mkdir(parents=True, exist_ok=True)
    (target_root / "keep.bin").write_text("must-survive", encoding="utf-8")

    real_lock = data_root_module.resource_lock

    def deleting_lock(directory, **kwargs):
        """取锁之前把源资源目录整个删掉，模拟 GC 抢先回收。"""
        if Path(directory) == source_root:
            _shutil.rmtree(source_root, ignore_errors=True)
        return real_lock(directory, **kwargs)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(data_root_module, "resource_lock", deleting_lock)
        with pytest.raises(Exception):
            # **整根移动**才走 rmtree(target) + os.replace 的组合：
            # 目标里已有内容会被 rmtree 清掉，空源随后占位 —— 数据丢失。
            port.move("workload", "job-race", "", "cache", "job-race", "")

    assert (
        target_root / "keep.bin"
    ).read_text(encoding="utf-8") == "must-survive", "目标既有内容被空源覆盖"
    assert not source_root.exists(), "被 GC 删掉的源被 mkdir 重建了"


def test_move_whole_resource_root_does_not_leak_writing_marker(runtime_port) -> None:
    """整资源根移动后目标不得残留 ``.writing``/``.reclaiming``。

    回归来源（Codex 第 36 轮 BLOCKING）：``_move_locked`` 的 ``os.replace``
    会把源目录内的 ``.writing`` 一起搬到目标，而目标侧 guard 按 inode 释放
    时找不到自己那份，于是目标永久停在"正在写入"、后续所有写入报
    RESOURCE_BEING_WRITTEN（实证 ``cache/w4/.writing`` 残留）。
    """
    port, _websocket = runtime_port
    port.ensure_directory("workload", "job-move", "art")
    port.write_text("workload", "job-move", "art/a.bin", "x")

    port.move("workload", "job-move", "", "cache", "job-move", "")

    source_root = Path(port.resolve_path("workload", "job-move", ""))
    target_root = Path(port.resolve_path("cache", "job-move", ""))
    assert not source_root.exists()
    assert (target_root / "art" / "a.bin").read_text() == "x"
    leaked = [p.name for p in target_root.iterdir() if p.name in (".writing", ".reclaiming")]
    assert leaked == [], f"整根移动后目标残留协作标记: {leaked}"
    # 目标必须还能正常写入（标记残留会让这里抛 RESOURCE_BEING_WRITTEN）。
    port.write_text("cache", "job-move", "art/b.bin", "y")


def test_remove_resource_root_succeeds_and_releases_lock(runtime_port) -> None:
    """``remove`` 整根删除不得因未定义符号失败，且锁文件随之清理。

    回归来源（Codex 第 36 轮 BLOCKING）：``remove()`` 里调
    ``release_resource_lock_file`` 却没有导入，实际调用抛 ``NameError``。
    当时没有任何用例走"删掉整个资源根"这条路径，所以全量仍全绿。
    """
    port, _websocket = runtime_port
    port.ensure_directory("workload", "job-rm", "art")
    port.write_text("workload", "job-rm", "art/a.bin", "x")

    # 必须不抛 NameError。
    port.remove("workload", "job-rm")

    root = Path(port.resolve_path("workload", "job-rm", ""))
    assert not root.exists()
    assert not (root.parent / f".mutex-{root.name}").exists(), "删除后锁文件残留"


def test_cleanup_drops_cpu_sample_baseline(runtime_port) -> None:
    """清理工作负载时必须丢弃 CPU 差分基准，防止 PID 复用污染。"""
    port, _websocket = runtime_port
    pid = 424242
    port._process_cpu_samples[pid] = _WorkloadCPUSample((1, 2, "unit"), 1.0, time.monotonic(), 1.0, time.monotonic())

    class _FakeProcess:
        pid = 424242
        returncode = 0

        async def wait(self):
            return 0

        def terminate(self):
            return None

        def kill(self):
            return None

    async def exercise():
        port._processes[pid] = _TrackedProcess(
            workload_id="job-cleanup",
            process=_FakeProcess(),
            monitor_task=types.SimpleNamespace(cancel=lambda: None),
        )
        with contextlib.suppress(Exception):
            await port.cleanup_workload("job-cleanup")

    asyncio.run(exercise())
    assert pid not in port._process_cpu_samples


def test_runtime_capability_catalog_covers_neutral_primitives() -> None:
    """能力目录应覆盖常见插件工作负载，不绑定具体业务插件。"""
    catalog = get_runtime_capability_catalog()
    assert {
        "workspace",
        "artifact.download",
        "artifact.upload",
        "archive.extract",
        "process.exec",
        "process.managed",
        "process.isolation",
        "device.enumerate",
        "device.access",
        "service.managed",
        "system.power",
    }.issubset(catalog)
    assert catalog["device.enumerate"].permission == "runtime.device.read"
    assert {"read_text", "write_text"}.issubset(catalog["workspace"].operations)
    assert catalog["device.access"].permission == "runtime.device.access"
    assert catalog["service.managed"].permission == "runtime.service"
    assert catalog["system.power"].permission == "runtime.system.power"
    assert {"shutdown", "cancel", "status", "send_wol"}.issubset(catalog["system.power"].operations)
    assert catalog["device.access"].risk_level == "critical"
    assert catalog["service.managed"].risk_level == "critical"
    assert catalog["system.power"].risk_level == "critical"


def test_runtime_capability_requires_matching_permission() -> None:
    """声明能力但未获对应权限时必须拒绝加载。"""
    with pytest.raises(PermissionError, match="runtime.process"):
        validate_runtime_capabilities(("process.managed",), ("runtime.workspace",))


def test_runtime_operation_requires_declared_capability(tmp_path: Path) -> None:
    """仅有底层权限但未声明能力时仍不得调用运行时。"""
    port = NodePluginRuntimePort(
        plugin_id="sample-runtime",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.process",),
        capabilities=(),
        root=tmp_path,
    )
    try:
        with pytest.raises(PermissionError, match="process.exec"):
            asyncio.run(port.run_process(
                workload_id="job-1",
                argv=(sys.executable, "-c", "print('blocked')"),
                cwd="workspace",
                env={},
                timeout_seconds=10,
                output_action="output",
                output_context={},
            ))
    finally:
        asyncio.run(port.close())


def test_all_write_paths_are_blocked_by_switch_gate(tmp_path: Path) -> None:
    """切根闸门必须拦住所有写路径，而不只是 ensure_directory。

    迁移只复制一份快照；若 ``write_json``/``download``/``move``/``remove``
    仍能落盘到旧根，那些数据不会进入新根，表现为"切根成功但结果丢了"。
    """

    class _Blocked(RuntimeError):
        pass

    def gate() -> None:
        raise _Blocked("switching")

    port = NodePluginRuntimePort(
        plugin_id="sample-runtime",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.workspace", "runtime.artifact.download"),
        capabilities=("workspace", "artifact.download"),
        root=tmp_path,
        write_gate=gate,
    )
    try:
        with pytest.raises(_Blocked):
            port.ensure_directory("workload", "job-1")
        with pytest.raises(_Blocked):
            port.write_json("workload", "job-1", "state.json", {"a": 1})
        with pytest.raises(_Blocked):
            port.write_text("workload", "job-1", "state.txt", "blocked")
        with pytest.raises(_Blocked):
            port.remove("workload", "job-1")
        with pytest.raises(_Blocked):
            port.move("workload", "job-1", "a", "workload", "job-1", "b")
        with pytest.raises(_Blocked):
            asyncio.run(port.download(
                scope="workload",
                resource_id="job-1",
                relative_path="artifact.bin",
                url="http://127.0.0.1:1/x",
                sha256="0" * 64,
            ))
    finally:
        asyncio.run(port.close())

    # 闸门关闭后写入恢复正常。
    port2 = NodePluginRuntimePort(
        plugin_id="sample-runtime",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.workspace",),
        capabilities=("workspace",),
        root=tmp_path,
    )
    try:
        created = port2.ensure_directory("workload", "job-1")
        assert Path(created).is_dir()
        port2.write_json("workload", "job-1", "state.json", {"a": 1})
        assert (Path(created) / "state.json").exists()
    finally:
        asyncio.run(port2.close())


def test_register_runtime_everywhere_reaches_active_instances() -> None:
    """插件管理器登记的运行时必须出现在切根重载表里。

    注册表为空时 ``_reload_runtime_roots`` 是空操作却报成功，正是
    "面板显示已切根、插件继续写旧根"的成因。
    """
    from node_agent.services.system_storage.actions import (
        StorageActions,
        active_action_instances,
        register_runtime_everywhere,
        unregister_action_instance,
    )

    actions = StorageActions(config_getter=lambda: {})
    assert actions in active_action_instances()
    try:
        sentinel = object()
        assert register_runtime_everywhere(sentinel) >= 1
        assert sentinel in actions._runtime_registry  # noqa: SLF001 - 断言登记结果
    finally:
        unregister_action_instance(actions)
    assert actions not in active_action_instances()


def test_write_rejected_while_resource_is_being_reclaimed(runtime_port) -> None:
    port, _websocket = runtime_port
    port.ensure_directory("workload", "job-reclaim", "workspace")
    marker = port._root / "workload" / "job-reclaim" / ".reclaiming"
    marker.write_text(f"pid={__import__('os').getpid()}\n", encoding="utf-8")
    try:
        with pytest.raises(Exception) as ctx:
            port.write_json("workload", "job-reclaim", "state.json", {"a": 1})
        assert "RESOURCE_BEING_RECLAIMED" in str(getattr(ctx.value, "code", ""))
        with pytest.raises(Exception) as ctx_text:
            port.write_text("workload", "job-reclaim", "state.txt", "blocked")
        assert "RESOURCE_BEING_RECLAIMED" in str(getattr(ctx_text.value, "code", ""))
    finally:
        marker.unlink(missing_ok=True)
    # 标记移除后必须恢复正常写入。
    port.write_json("workload", "job-reclaim", "state.json", {"a": 2})
    assert port.read_json("workload", "job-reclaim", "state.json")["a"] == 2
    port.write_text("workload", "job-reclaim", "state.txt", "ok")
    assert port.read_text("workload", "job-reclaim", "state.txt") == "ok"


def test_remove_rejected_while_resource_is_being_reclaimed(runtime_port) -> None:
    port, _websocket = runtime_port
    port.ensure_directory("workload", "job-reclaim-del", "workspace")
    marker = port._root / "workload" / "job-reclaim-del" / ".reclaiming"
    marker.write_text(f"pid={__import__('os').getpid()}\n", encoding="utf-8")
    try:
        with pytest.raises(Exception):
            port.remove("workload", "job-reclaim-del", "workspace")
    finally:
        marker.unlink(missing_ok=True)
    assert (port._root / "workload" / "job-reclaim-del").exists()


def test_extract_rejected_while_target_is_being_reclaimed(runtime_port, tmp_path: Path) -> None:
    port, _websocket = runtime_port
    port.ensure_directory("workload", "job-reclaim-zip", "workspace")
    # 造一个最小 zip 源。
    archive_path = port._root / "cache" / "job-reclaim-zip" / "src.zip"
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    import zipfile

    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("a.txt", "x")
    marker = port._root / "workload" / "job-reclaim-zip" / ".reclaiming"
    marker.write_text(f"pid={__import__('os').getpid()}\n", encoding="utf-8")
    try:
        with pytest.raises(Exception):
            port.extract_zip(
                source_scope="cache", source_id="job-reclaim-zip", source_relative="src.zip",
                target_scope="workload", target_id="job-reclaim-zip", target_relative="out",
            )
    finally:
        marker.unlink(missing_ok=True)


@contextlib.contextmanager
def tempfile_scoped_port(port, side: str):
    """在指定 job 目录放一个 .reclaiming 标记，退出时清理。"""
    import os as _os

    job = port._root / "workload" / f"job-move-{side}"
    job.mkdir(parents=True, exist_ok=True)
    marker = job / ".reclaiming"
    marker.write_text(f"pid={_os.getpid()}\n", encoding="utf-8")
    try:
        yield marker, marker.unlink
    finally:
        marker.unlink(missing_ok=True)


def test_move_rejected_on_either_side_being_reclaimed(runtime_port) -> None:
    """``move`` 的两端都要参与回收互斥（verifier 指出原来只测了单侧）。

    源在回收目录里会被中途删掉；目标在回收目录里会被随目录一起清掉。
    """
    port, _websocket = runtime_port
    # 源必须真实存在：move 的源侧要求存在（35-03），否则会先报
    # RESOURCE_NOT_FOUND 而不是回收互斥。
    port.write_json("workload", "job-move-src", "a", {"v": 1})
    for side in ("source", "target"):
        with tempfile_scoped_port(port, side) as (marker, undo):
            try:
                if side == "source":
                    port.move(
                        "workload", f"job-move-{side}", "a",
                        "workload", f"job-move-{side}-t", "b",
                    )
                else:
                    port.move(
                        "workload", "job-move-src", "a",
                        "workload", f"job-move-{side}", "b",
                    )
            except Exception as exc:  # noqa: BLE001 - 断言 code
                assert "RESOURCE_BEING_RECLAIMED" in str(getattr(exc, "code", "")), exc
            else:
                raise AssertionError(f"{side} 侧未被回收互斥拒绝")
            finally:
                undo()


def test_writing_marker_of_dead_owner_is_taken_over(runtime_port) -> None:
    """.writing 的失主残留必须能接管（与 .reclaiming 对称）。

    不接管的话，持有者被 kill -9 后该资源目录**永远**写不进、也回收不掉。
    """
    port, _websocket = runtime_port
    job = port._root / "workload" / "job-stale-writing"
    job.mkdir(parents=True, exist_ok=True)
    marker = job / ".writing"
    marker.write_text("pid=999999999\n", encoding="utf-8")

    # 失主标记：必须能接管并正常写入。
    port.write_json("workload", "job-stale-writing", "state.json", {"ok": True})
    assert port.read_json("workload", "job-stale-writing", "state.json")["ok"] is True
    # 写入完成后标记必须已清理。
    assert not marker.exists(), "写标记未在退出时清理"


def test_writing_marker_of_live_owner_is_respected(runtime_port) -> None:
    """活着的写入方标记必须尊重，不能抢占。"""
    import os as _os

    port, _websocket = runtime_port
    job = port._root / "workload" / "job-live-writing"
    job.mkdir(parents=True, exist_ok=True)
    marker = job / ".writing"
    marker.write_text(f"pid={_os.getpid()}\n", encoding="utf-8")
    try:
        with pytest.raises(Exception) as ctx:
            port.write_json("workload", "job-live-writing", "state.json", {"x": 1})
        assert "RESOURCE_BEING_WRITTEN" in str(getattr(ctx.value, "code", ""))
    finally:
        marker.unlink(missing_ok=True)


def test_extract_zip_leaves_no_staging_residue(runtime_port, tmp_path: Path) -> None:
    """解包后资源目录不得残留 tmpXXXX 暂存空壳（子代理第 3 轮 MINOR）。"""
    import zipfile

    port, _websocket = runtime_port
    source_dir = port._root / "cache" / "job-zip-residue"
    source_dir.mkdir(parents=True, exist_ok=True)
    archive_path = source_dir / "src.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("a.txt", "x")

    port.extract_zip(
        source_scope="cache", source_id="job-zip-residue", source_relative="src.zip",
        target_scope="workload", target_id="job-zip-residue", target_relative="out",
    )
    target_parent = port._root / "workload" / "job-zip-residue"
    residues = [p.name for p in target_parent.iterdir() if p.name.startswith("tmp")]
    assert residues == [], f"残留暂存目录: {residues}"
    assert (target_parent / "out" / "a.txt").read_text(encoding="utf-8") == "x"


def test_corrupt_utf8_writing_marker_is_taken_over(runtime_port) -> None:
    """坏 UTF-8 的 .writing 必须按失主接管，不能让目录永远写不进。

    ``UnicodeDecodeError`` 是 ValueError 子类，不被 ``except OSError`` 覆盖；
    不处理会外溢成写入失败，资源永久不可用（子代理第 5 轮指出的覆盖缺口）。
    """
    port, _websocket = runtime_port
    job = port._root / "workload" / "job-bad-utf8"
    job.mkdir(parents=True, exist_ok=True)
    marker = job / ".writing"
    marker.write_bytes(b"\xff\xfe invalid")

    port.write_json("workload", "job-bad-utf8", "state.json", {"ok": True})
    assert port.read_json("workload", "job-bad-utf8", "state.json")["ok"] is True
    assert not marker.exists(), "接管后退出时应清理标记"


def test_write_rejects_out_of_scope_before_creating_dirs(runtime_port) -> None:
    """越界 scope 必须在**创建任何目录之前**被拒（35-02）。

    原先 guard 先手工拼路径 mkdir，再走 _resolve 校验——越界输入会先把
    目录建出来才报错，留下一棵不该存在的树。
    """
    port, _websocket = runtime_port
    outside = port._root.parent / "escape-target"
    with pytest.raises(ValueError):
        port.write_json(str(outside.parent), outside.name, "d.json", {"v": 1})
    assert not outside.is_dir(), "越界目录被创建了"


def test_move_of_missing_source_keeps_target_intact(runtime_port) -> None:
    """源不存在时不得报成功，更不得删掉原目标（35-03）。"""
    port, _websocket = runtime_port
    port.write_json("cache", "keep-target", "d.json", {"keep": True})
    target_dir = port._root / "cache" / "keep-target"

    with pytest.raises(Exception) as ctx:
        port.move("cache", "absent-source", "", "cache", "keep-target", "")
    assert getattr(ctx.value, "code", "") == "RESOURCE_NOT_FOUND"
    assert (target_dir / "d.json").read_text(encoding="utf-8") == '{"keep": true}'


def test_second_writer_is_refused_and_marker_not_stolen(runtime_port) -> None:
    """两写方不得同时进入；先退出者不得删后进者的标记（35-04）。"""
    import threading

    port, _websocket = runtime_port
    port.write_json("cache", "contended", "d.json", {"old": True})
    marker = port._root / "cache" / "contended" / ".writing"

    entered: list[str] = []
    denied: list[str] = []
    release = threading.Event()
    a_inside = threading.Event()

    def hold(tag: str) -> None:
        try:
            with port._resource_write_guard("cache", "contended"):
                entered.append(tag)
                if tag == "A":
                    a_inside.set()
                release.wait(5)
        except Exception as exc:  # noqa: BLE001 - 记录 code
            denied.append(str(getattr(exc, "code", type(exc).__name__)))

    first = threading.Thread(target=hold, args=("A",))
    first.start()
    # 等 A 真的进入临界区再启动 B：否则 B 可能先抢到，测试语义就不成立了。
    assert a_inside.wait(5), "A 未进入临界区"
    second = threading.Thread(target=hold, args=("B",))
    second.start()
    second.join(1.5)
    assert entered == ["A"], f"两方同时进入了: {entered}"
    assert denied and denied[0] == "RESOURCE_BEING_WRITTEN", denied
    release.set()
    first.join(5)
    assert not marker.exists(), "退出后标记未清理"


def _create_mock_linux_devices(base: Path) -> tuple[Path, Path]:
    """构造模拟 Linux /dev 与 /sys 目录树供设备枚举与授权单元测试使用。"""
    dev_root = base / "dev"
    sys_root = base / "sys"
    (dev_root / "serial" / "by-id").mkdir(parents=True)
    (sys_root / "bus" / "usb" / "devices" / "1-2").mkdir(parents=True)
    (sys_root / "class" / "tty" / "ttyUSB0").mkdir(parents=True)
    (sys_root / "class" / "tty" / "ttyS0").mkdir(parents=True)

    (dev_root / "ttyS0").write_text("", encoding="utf-8")
    (dev_root / "ttyUSB0").write_text("", encoding="utf-8")
    (dev_root / "ttyACM0").write_text("", encoding="utf-8")
    (dev_root / "serial" / "by-id" / "usb-SampleVendor_Device_SER123-if00-port0").symlink_to(
        dev_root / "ttyUSB0"
    )

    usb_dir = sys_root / "bus" / "usb" / "devices" / "1-2"
    (usb_dir / "idVendor").write_text("0764\n", encoding="utf-8")
    (usb_dir / "idProduct").write_text("0501\n", encoding="utf-8")
    (usb_dir / "serial").write_text("SER123\n", encoding="utf-8")
    (usb_dir / "manufacturer").write_text("SampleVendor\n", encoding="utf-8")
    (usb_dir / "product").write_text("SampleDevice\n", encoding="utf-8")
    (usb_dir / "busnum").write_text("1\n", encoding="utf-8")
    (usb_dir / "devnum").write_text("4\n", encoding="utf-8")

    # 模拟接口目录不应被当成独立 USB 设备
    iface_dir = sys_root / "bus" / "usb" / "devices" / "1-2:1.0"
    iface_dir.mkdir(parents=True)
    (sys_root / "class" / "tty" / "ttyUSB0" / "device").symlink_to(iface_dir)
    # 让 ttyUSB0/device 的父链可达 usb_dir
    (iface_dir / "idVendor").write_text("0764\n", encoding="utf-8")
    (iface_dir / "idProduct").write_text("0501\n", encoding="utf-8")
    (iface_dir / "serial").write_text("SER123\n", encoding="utf-8")
    (iface_dir / "manufacturer").write_text("SampleVendor\n", encoding="utf-8")
    (iface_dir / "product").write_text("SampleDevice\n", encoding="utf-8")
    (iface_dir / "busnum").write_text("1\n", encoding="utf-8")
    (iface_dir / "devnum").write_text("4\n", encoding="utf-8")
    return dev_root, sys_root


@pytest.mark.skipif(os.name == "nt", reason="Linux sysfs 设备名与 udev 规则语义")
def test_device_enumerate_returns_frozen_dataclass_and_by_id_mapping(tmp_path: Path) -> None:
    """device.enumerate 应返回冻结 dataclass 并正确解析串口 by-id 与 USB sysfs 属性。"""
    from dataclasses import FrozenInstanceError
    from node_agent.plugins.runtime_contracts import DeviceEnumerationResult

    dev_root, sys_root = _create_mock_linux_devices(tmp_path)
    port = NodePluginRuntimePort(
        plugin_id="sample-runtime",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.device.read",),
        capabilities=("device.enumerate",),
        root=tmp_path / "runtime",
        dev_root=dev_root,
        sysfs_root=sys_root,
        platform_name="linux",
    )
    try:
        result = asyncio.run(port.enumerate_devices())
        assert isinstance(result, DeviceEnumerationResult)
        assert result.supported is True
        assert result.platform == "linux"
        serial_by_name = {item.name: item for item in result.serial_devices}
        assert {"ttyS0", "ttyUSB0", "ttyACM0"}.issubset(serial_by_name)
        usb_tty = serial_by_name["ttyUSB0"]
        assert usb_tty.vendor_id == "0764"
        assert usb_tty.product_id == "0501"
        assert usb_tty.serial == "SER123"
        assert any("by-id/usb-SampleVendor_Device_SER123-if00-port0" in p for p in usb_tty.by_id_paths)
        assert len(result.usb_devices) == 2  # 1-2 和 1-2:1.0 都带 idVendor/idProduct 的场景
        usb = next(item for item in result.usb_devices if item.sysfs_path.endswith("1-2"))
        assert usb.vendor_id == "0764"
        assert usb.product_id == "0501"
        assert usb.busnum == 1 and usb.devnum == 4
        assert usb.path.endswith("/dev/bus/usb/001/004")
        with pytest.raises(FrozenInstanceError):
            result.supported = False  # type: ignore[misc]
    finally:
        asyncio.run(port.close())


def test_device_enumerate_returns_unsupported_on_non_linux(tmp_path: Path) -> None:
    """Windows/macOS 等非 Linux 平台必须返回空列表且明确标记不支持。"""
    for plat in ("win32", "darwin"):
        port = NodePluginRuntimePort(
            plugin_id="sample-runtime",
            websocket=_Websocket(),
            config_getter=lambda: {},
            permissions=("runtime.device.read",),
            capabilities=("device.enumerate",),
            root=tmp_path / f"runtime-{plat}",
            platform_name=plat,
        )
        try:
            result = asyncio.run(port.enumerate_devices())
            assert result.supported is False
            assert result.serial_devices == ()
            assert result.usb_devices == ()
            assert plat in result.reason
        finally:
            asyncio.run(port.close())


@pytest.mark.skipif(os.name == "nt", reason="Linux sysfs 设备名与 udev 规则语义")
def test_device_access_grant_reload_and_revoke(tmp_path: Path) -> None:
    """device.access 应原子写入 owner 前缀 udev 规则、重载并支持按 owner 回收。"""
    from node_agent.plugins.device_runtime import CommandOutcome

    dev_root, sys_root = _create_mock_linux_devices(tmp_path)
    rules_dir = tmp_path / "udev_rules"
    commands: list[tuple[str, ...]] = []

    async def fake_runner(argv: tuple[str, ...]) -> CommandOutcome:
        commands.append(argv)
        return CommandOutcome(returncode=0, stdout="", stderr="")

    port = NodePluginRuntimePort(
        plugin_id="sample-runtime",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.device.read", "runtime.device.access"),
        capabilities=("device.enumerate", "device.access"),
        root=tmp_path / "runtime",
        dev_root=dev_root,
        sysfs_root=sys_root,
        udev_rules_dir=rules_dir,
        platform_name="linux",
        euid_getter=lambda: 0,
        privileged_runner=fake_runner,
        account_resolver=lambda u, g: (u == "nut", g == "nut"),
    )
    try:
        granted = asyncio.run(port.grant_device_access(
            vendor_id="0764",
            product_id="0501",
            serial="SER123",
        ))
        rule_path = Path(str(granted["rule_path"]))
        assert rule_path.name.startswith("90-sm-sample-runtime-")
        assert rule_path.is_file()
        rule_text = rule_path.read_text(encoding="utf-8")
        assert 'OWNER="nut", GROUP="nut", MODE="0660"' in rule_text
        assert 'ATTR{idVendor}=="0764"' in rule_text
        assert any("udevadm" in cmd[0] and "control" in cmd for cmd in commands)
        assert len(asyncio.run(port.list_device_access())) == 1

        # 幂等重复授权不应新建第二条规则
        granted_again = asyncio.run(port.grant_device_access(
            vendor_id="0764",
            product_id="0501",
            serial="SER123",
        ))
        assert granted_again["rule_id"] == granted["rule_id"]

        revoked = asyncio.run(port.revoke_device_access(str(granted["rule_id"])))
        assert revoked["revoked"] is True
        assert not rule_path.exists()
        assert asyncio.run(port.list_device_access()) == []
    finally:
        asyncio.run(port.close())


@pytest.mark.skipif(os.name == "nt", reason="Linux sysfs 设备名与 udev 规则语义")
def test_device_access_auto_creates_nut_account_only_when_configured(tmp_path: Path) -> None:
    """nut 账号缺失时，仅在配置允许时创建系统账号，否则返回明确错误。"""
    from node_agent.plugins.device_runtime import CommandOutcome

    dev_root, sys_root = _create_mock_linux_devices(tmp_path)
    rules_dir = tmp_path / "udev_rules"
    commands: list[tuple[str, ...]] = []

    async def fake_runner(argv: tuple[str, ...]) -> CommandOutcome:
        commands.append(argv)
        return CommandOutcome(returncode=0, stdout="", stderr="")

    port_disabled = NodePluginRuntimePort(
        plugin_id="sample-runtime",
        websocket=_Websocket(),
        config_getter=lambda: {"plugin_runtime": {"device_access_auto_create_user": False}},
        permissions=("runtime.device.access",),
        capabilities=("device.access",),
        root=tmp_path / "rt1",
        dev_root=dev_root,
        sysfs_root=sys_root,
        udev_rules_dir=rules_dir,
        platform_name="linux",
        euid_getter=lambda: 0,
        privileged_runner=fake_runner,
        account_resolver=lambda _u, _g: (False, False),
    )
    try:
        with pytest.raises(RuntimeError, match="device_access_auto_create_user"):
            asyncio.run(port_disabled.grant_device_access(vendor_id="0764", product_id="0501"))
        assert commands == []
    finally:
        asyncio.run(port_disabled.close())

    port_enabled = NodePluginRuntimePort(
        plugin_id="sample-runtime",
        websocket=_Websocket(),
        config_getter=lambda: {"plugin_runtime": {"device_access_auto_create_user": True}},
        permissions=("runtime.device.access",),
        capabilities=("device.access",),
        root=tmp_path / "rt2",
        dev_root=dev_root,
        sysfs_root=sys_root,
        udev_rules_dir=rules_dir,
        platform_name="linux",
        euid_getter=lambda: 0,
        privileged_runner=fake_runner,
        account_resolver=lambda _u, _g: (False, False),
    )
    try:
        granted = asyncio.run(port_enabled.grant_device_access(vendor_id="0764", product_id="0501"))
        assert granted["status"] == "active"
        assert any("groupadd" in cmd[0] for cmd in commands)
        assert any("useradd" in cmd[0] for cmd in commands)
    finally:
        asyncio.run(port_enabled.close())


class _FakeDownloadContent:
    """模拟 aiohttp 流式响应体。"""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._offset = 0

    async def read(self, size: int) -> bytes:
        if self._offset >= len(self._payload):
            return b""
        chunk = self._payload[self._offset:self._offset + size]
        self._offset += len(chunk)
        return chunk


class _FakeDownloadResponse:
    """模拟 aiohttp 响应上下文管理器。"""

    def __init__(self, payload: bytes) -> None:
        self.status = 200
        self.content = _FakeDownloadContent(payload)

    async def __aenter__(self) -> "_FakeDownloadResponse":
        return self

    async def __aexit__(self, *_exc: object) -> None:
        return None


class _FakeDownloadSession:
    """按 URL 返回内存制品的轻量 ClientSession。"""

    def __init__(self, mapping: dict[str, bytes]) -> None:
        self._mapping = mapping

    def get(self, url: str) -> _FakeDownloadResponse:
        return _FakeDownloadResponse(self._mapping[url])


@pytest.mark.skipif(os.name == "nt", reason="POSIX shebang 可执行制品；Windows 不识别")
def test_service_managed_backoff_restart_and_takeover(tmp_path: Path) -> None:
    """service.managed 应验证制品哈希、指数退避重启并支持 Agent 重启后接管。"""
    import hashlib

    crash_script = f"#!{sys.executable}\nimport sys\nsys.exit(2)\n".encode("utf-8")
    crash_sha = hashlib.sha256(crash_script).hexdigest()

    sleep_script = f"#!{sys.executable}\nimport time\ntime.sleep(30)\n".encode("utf-8")
    sleep_sha = hashlib.sha256(sleep_script).hexdigest()

    url1 = "http://127.0.0.1/crasher"
    url2 = "http://127.0.0.1/daemon"
    fake_session = _FakeDownloadSession({url1: crash_script, url2: sleep_script})

    cfg = {
        "safe": {
            "trusted_download_hosts": "127.0.0.1",
            "allow_insecure_trusted_download_http": True,
        },
        "plugin_runtime": {
            "service_allowed_users": ["nut"],
        },
    }

    async def scenario() -> None:
        port = NodePluginRuntimePort(
            plugin_id="sample-runtime",
            websocket=_Websocket(),
            config_getter=lambda: cfg,
            permissions=("runtime.workspace", "runtime.artifact.download", "runtime.service"),
            capabilities=("workspace", "artifact.download", "service.managed"),
            root=tmp_path,
            session=fake_session,  # type: ignore[arg-type]
            euid_getter=lambda: 1000,
        )
        try:
            res1 = await port.download(
                scope="cache", resource_id="pkg-crash", relative_path="bin/crasher",
                url=url1, sha256=crash_sha,
            )
            Path(str(res1["path"])).chmod(0o755)

            started = await port.start_managed_service(
                service_id="crash-svc",
                scope="cache",
                resource_id="pkg-crash",
                argv=(str(res1["path"]),),
                env={},
                env_allowlist=(),
                restart_policy="on_failure",
                max_restarts=2,
                backoff_initial_seconds=0.05,
                backoff_max_seconds=0.2,
                backoff_multiplier=2.0,
            )
            assert started["status"] == "running"
            # 等待 2 次退避重启失败到达上限。全量跑时机器负载会让 3 次
            # 子进程崩溃显著变慢，固定 2 秒余量不足以覆盖（实测单独跑必过、
            # 全量偶发失败）。放宽到 10 秒并保持"条件满足即退出"。
            #
            # 中间态必须整体忽略（不只 "running"）：probe 的
            # ``status=="running" and not running → stopped`` 判定在进程刚
            # 崩溃、状态尚未推进时会瞬时返回 "stopped"，随后 monitor 才把它
            # 写成 "failed"。以"终态 failed"为唯一退出条件、且失败前最后
            # 一次采样必须是 failed（而不是"轮询超时后恰好停在 stopped"）。
            deadline = time.monotonic() + 10.0
            probed = await port.probe_managed_service("crash-svc")
            while probed["status"] != "failed":
                if time.monotonic() > deadline:
                    raise AssertionError(
                        f"崩溃服务未在 10 秒内到达 failed 终态: {probed}",
                    )
                await asyncio.sleep(0.05)
                probed = await port.probe_managed_service("crash-svc")
            assert probed["status"] == "failed"
            assert probed["restart_count"] == 2

            # 启动长驻服务并在新的 RuntimePort 实例上接管
            res2 = await port.download(
                scope="cache", resource_id="pkg-sleep", relative_path="bin/daemon",
                url=url2, sha256=sleep_sha,
            )
            Path(str(res2["path"])).chmod(0o755)

            daemon_start = await port.start_managed_service(
                service_id="daemon-svc",
                scope="cache",
                resource_id="pkg-sleep",
                argv=(str(res2["path"]),),
                env={"NUT_CONFPATH": "/tmp/conf", "IGNORED_SECRET": "x"},
                env_allowlist=("NUT_CONFPATH",),
            )
            daemon_pid = int(daemon_start["pid"])
            await port.close(stop_managed_services=False)

            port2 = NodePluginRuntimePort(
                plugin_id="sample-runtime",
                websocket=_Websocket(),
                config_getter=lambda: cfg,
                permissions=("runtime.workspace", "runtime.artifact.download", "runtime.service"),
                capabilities=("workspace", "artifact.download", "service.managed"),
                root=tmp_path,
                euid_getter=lambda: 1000,
            )
            try:
                recovered = await port2.recover_managed_services()
                assert any(
                    item["service_id"] == "daemon-svc"
                    and item["action"] == "taken_over"
                    and item["pid"] == daemon_pid
                    for item in recovered
                )
                probe2 = await port2.probe_managed_service("daemon-svc")
                assert probe2["running"] is True
                assert probe2["pid"] == daemon_pid
                stopped = await port2.stop_managed_service("daemon-svc")
                assert stopped["status"] == "stopped"
                assert stopped["signalled"] is True
            finally:
                await port2.close()
        finally:
            await port.close()

    asyncio.run(scenario())


def test_system_power_delayed_shutdown_and_cancel(tmp_path: Path) -> None:
    """system.power 应支持延时关机调度、取消与立即执行。"""
    executed: list[str] = []

    async def fake_exec(op: str) -> None:
        executed.append(op)

    async def scenario() -> None:
        port = NodePluginRuntimePort(
            plugin_id="sample-runtime",
            websocket=_Websocket(),
            config_getter=lambda: {},
            permissions=("runtime.system.power",),
            capabilities=("system.power",),
            root=tmp_path,
            power_executor=fake_exec,
        )
        try:
            scheduled = await port.shutdown_system(
                idempotency_key="power-event-1",
                delay_seconds=30,
                reason="battery low",
            )
            assert scheduled["status"] == "scheduled"
            assert executed == []
            cancelled = await port.cancel_system_shutdown(idempotency_key="power-event-1")
            assert cancelled["cancelled"] is True
            assert cancelled["status"] == "cancelled"
            assert executed == []

            immediate = await port.shutdown_system(
                idempotency_key="power-event-2",
                delay_seconds=0,
                reason="battery critical",
            )
            assert immediate["status"] == "completed"
            assert executed == ["shutdown"]
            status = await port.get_system_power_status()
            assert status["active"]["idempotency_key"] == "power-event-2"
        finally:
            await port.close()

    asyncio.run(scenario())


@pytest.mark.skipif(os.name == "nt", reason="Linux sysfs 设备枚举")
def test_worker_process_remote_port_returns_frozen_device_dataclass(tmp_path: Path) -> None:
    """隔离工作进程通过 _RemoteRuntimePort 调用 enumerate_devices 应收到冻结 dataclass。"""
    import base64
    import hashlib
    import io
    import json
    import zipfile
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
    from node_agent.plugins.bundle_installer import NodePluginBundleInstaller
    from node_agent.plugins.bundle_trust import canonical_bundle_signature_payload
    from node_agent.protocol.parsers import parse_plugin_sync
    from utils.plugin_manager import NodePluginManager

    del zipfile
    private_key = MLDSA87PrivateKey.from_seed_bytes(bytes(range(32)))
    public_key = base64.b64encode(private_key.public_key().public_bytes_raw()).decode("ascii")
    handler = (
        "from utils.plugin_manager import NodePluginBase\n"
        "class DeviceEnumPlugin(NodePluginBase):\n"
        "    async def handle_scan(self, payload: dict):\n"
        "        inv = await self.runtime.enumerate_devices()\n"
        "        await self.send_to_server('scan_result', {\n"
        "            'supported': inv.supported,\n"
        "            'serial_count': len(inv.serial_devices),\n"
        "            'usb_count': len(inv.usb_devices),\n"
        "        })\n"
        "        return {'supported': inv.supported}\n"
    )
    manifest = json.dumps({
        "id": "device-enum-sample",
        "name": "Device Enum Sample",
        "version": "1.0.0",
        "permissions": ["node.action", "node.action.critical", "runtime.device.read"],
        "runtime_capabilities": ["device.enumerate"],
        "node_actions": [
            {
                "name": "scan",
                "handler": "handle_scan",
                "direction": "panel_to_node",
                "critical": True,
                "channel": "command",
                "timeout_seconds": 10,
            },
            {
                "name": "scan_result",
                "direction": "node_to_panel",
                "critical": True,
                "channel": "command",
            },
        ],
    }).encode("utf-8")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        for fname, raw in (("plugin.json", manifest), ("handler.py", handler.encode("utf-8"))):
            info = tarfile.TarInfo(fname)
            info.size = len(raw)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(raw))
    bundle = buf.getvalue()
    issued_at = int(time.time())
    sync_payload = {
        "plugin_id": "device-enum-sample",
        "version": "1.0.0",
        "bundle_url": "https://objects.invalid/device-enum.tar.gz",
        "sha256": hashlib.sha256(bundle).hexdigest(),
        "size_bytes": len(bundle),
        "archive_format": "tar.gz",
        "sync_request_id": "a445ac48-69e3-4aa0-8f21-6f666ec0eb99",
        "signature_schema": "tenon.node-plugin-bundle.v2",
        "signature_scheme": "ml-dsa-87",
        "signing_key_id": "test-publisher",
        "bundle_signature": base64.b64encode(bytes(4627)).decode("ascii"),
        "signature_issued_at": issued_at,
        "signature_expires_at": issued_at + 3600,
    }
    parsed = parse_plugin_sync(sync_payload)
    sync_payload["bundle_signature"] = base64.b64encode(
        private_key.sign(canonical_bundle_signature_payload(parsed))
    ).decode("ascii")

    ws = _Websocket()
    cfg = {
        "safe": {"load_plugins": True},
        "plugin_runtime": {
            "trusted_signing_keys": [f"test-publisher:{public_key}"],
            "data_root": str(tmp_path / "data"),
            "worker_require_os_sandbox": os.name != "nt",
        },
    }
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda _u, _l: bundle,
    )
    try:
        asyncio.run(installer.install(
            parse_plugin_sync(sync_payload),
            manager=manager,
            websocket=ws,
            config_getter=lambda: cfg,
        ))
        assert asyncio.run(manager.handle_action("plugin:device-enum-sample:scan", {})) is True
        results = [m for m in ws.messages if m.get("action") == "plugin:device-enum-sample:scan_result"]
        assert len(results) == 1
        assert results[0]["data"]["supported"] == sys.platform.startswith("linux")
    finally:
        manager.unload_plugin("device-enum-sample")
        NodePluginManager.reset()


def test_download_rejected_while_resource_is_being_reclaimed(runtime_port, tmp_path: Path) -> None:
    """下载路径必须参与资源互斥（子代理 #7 BLOCKING N1）。

    原先 download / download_files 只有共享写租约——它与 GC 的租约互不
    排斥。GC 认领后进入计量、下载完成写入、rmtree 把文件一起删掉（实测
    download OK 后目录被删，DATA LOST）；低空间路径还会绕过 TTL。
    """
    import asyncio

    port, _websocket = runtime_port
    job = port._root / "workload" / "job-dl-reclaim"
    job.mkdir(parents=True, exist_ok=True)
    marker = job / ".reclaiming"
    marker.write_text(f"pid={__import__('os').getpid()}\n", encoding="utf-8")
    try:
        with pytest.raises(Exception) as ctx:
            asyncio.run(port.download(
                scope="workload", resource_id="job-dl-reclaim", relative_path="a.bin",
                url="http://127.0.0.1:1/never", sha256="0" * 64, max_bytes=1024,
            ))
        assert "RESOURCE_BEING_RECLAIMED" in str(getattr(ctx.value, "code", ""))
    finally:
        marker.unlink(missing_ok=True)


def test_download_files_rejected_while_resource_is_being_reclaimed(runtime_port) -> None:
    """批量下载同样必须参与互斥。"""
    import asyncio

    port, _websocket = runtime_port
    job = port._root / "workload" / "job-dlf-reclaim"
    job.mkdir(parents=True, exist_ok=True)
    marker = job / ".reclaiming"
    marker.write_text(f"pid={__import__('os').getpid()}\n", encoding="utf-8")
    try:
        with pytest.raises(Exception) as ctx:
            asyncio.run(port.download_files(
                workload_id="job-dlf-reclaim", directory="in", files=[],
            ))
        assert "RESOURCE_BEING_RECLAIMED" in str(getattr(ctx.value, "code", ""))
    finally:
        marker.unlink(missing_ok=True)


def test_download_default_limit_matches_panel_artifact_contract() -> None:
    """默认下载上限必须与 Panel 制品契约对齐（4 GiB）。

    E93 第三层根因：2.7 GiB 的大 wheelhouse 是 Panel 授权签发的合法制品
    （plugin_sdk PLUGIN_TEMP_DOWNLOAD_MAX_BYTES = 4 GiB）；Node 侧默认上限
    旧值为 2 GiB，导致 Panel 能签发但 Node 拒绝下载的制品区间（2–4 GiB）
    出现。此处钉住常量，防止两侧契约再次漂移。
    """
    from node_agent.plugins.runtime_port import _DEFAULT_MAX_DOWNLOAD_BYTES

    assert _DEFAULT_MAX_DOWNLOAD_BYTES == 4 * 1024 * 1024 * 1024


def test_download_default_limit_path(tmp_path: Path) -> None:
    """默认上限路径端到端：不传 max_bytes 时按 4 GiB 默认放行正常制品。

    用 fake session + 真实流式计数覆盖 download 的默认参数路径（此前该路径
    因 2 GiB 默认值在 2.7 GiB wheelhouse 上误拒）。显式超限分支由
    max_bytes 小值模拟边界，验证 ``total > max_bytes`` 判定与报错。
    """
    import hashlib

    artifact = b"wheelhouse" * (1024 * 1024)  # 8 MiB，远小于默认上限
    sha = hashlib.sha256(artifact).hexdigest()
    url = "http://127.0.0.1/wh.tar"
    url_big = "http://127.0.0.1/big"
    cfg = {
        "safe": {
            "trusted_download_hosts": "127.0.0.1",
            "allow_insecure_trusted_download_http": True,
        },
    }

    async def scenario() -> None:
        port = NodePluginRuntimePort(
            plugin_id="sample-runtime",
            websocket=_Websocket(),
            config_getter=lambda: cfg,
            permissions=("runtime.workspace", "runtime.artifact.download"),
            capabilities=("workspace", "artifact.download"),
            root=tmp_path,
            session=_FakeDownloadSession({url: artifact, url_big: artifact}),  # type: ignore[arg-type]
            euid_getter=lambda: 1000,
        )
        try:
            res = await port.download(
                scope="workload", resource_id="job-dl-limit",
                relative_path="wh.tar", url=url, sha256=sha,
            )
            assert res["size_bytes"] == len(artifact)
            with pytest.raises(RuntimeError, match="制品超过大小限制"):
                await port.download(
                    scope="workload", resource_id="job-dl-limit",
                    relative_path="big.bin",
                    url=url_big, sha256=sha, max_bytes=16,
                )
        finally:
            await port.close()

    asyncio.run(scenario())


@pytest.mark.skipif(os.name == "nt", reason="Linux sysfs 设备枚举")
def test_remote_runtime_port_rpc_roundtrip(tmp_path: Path) -> None:
    """_RemoteRuntimePort 与 PluginWorkerSupervisor._invoke_runtime 应对新能力完成 JSON-RPC 往返。"""
    import json
    from node_agent.plugins.device_runtime import CommandOutcome
    from node_agent.plugins.process_runtime import PluginWorkerPolicy, PluginWorkerSupervisor
    from node_agent.plugins.runtime_contracts import DeviceEnumerationResult
    from node_agent.plugins.worker_process import _RemoteRuntimePort

    dev_root, sys_root = _create_mock_linux_devices(tmp_path)
    rules_dir = tmp_path / "rules"
    executed: list[str] = []

    async def fake_runner(_argv: tuple[str, ...]) -> CommandOutcome:
        return CommandOutcome(returncode=0, stdout="", stderr="")

    async def fake_power(op: str) -> None:
        executed.append(op)

    host_port = NodePluginRuntimePort(
        plugin_id="rpc-sample",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=(
            "runtime.workspace",
            "runtime.device.read",
            "runtime.device.access",
            "runtime.service",
            "runtime.system.power",
        ),
        capabilities=(
            "workspace",
            "device.enumerate",
            "device.access",
            "service.managed",
            "system.power",
        ),
        root=tmp_path / "runtime",
        dev_root=dev_root,
        sysfs_root=sys_root,
        udev_rules_dir=rules_dir,
        platform_name="linux",
        euid_getter=lambda: 0,
        privileged_runner=fake_runner,
        account_resolver=lambda u, g: (u == "nut", g == "nut"),
        power_executor=fake_power,
    )
    supervisor = PluginWorkerSupervisor(
        plugin_id="rpc-sample",
        plugin_root=tmp_path,
        manifest={"id": "rpc-sample", "version": "1.0.0"},
        handler_source="",
        runtime_port=host_port,
        websocket=_Websocket(),
        policy=PluginWorkerPolicy.from_config(lambda: {}),
    )

    class _LoopbackProtocol:
        def host_call(self, message_type: str, payload: dict[str, object]) -> object:
            import concurrent.futures

            assert message_type == "runtime_call"
            method = str(payload["method"])
            args = list(payload["args"])  # type: ignore[arg-type]
            kwargs = dict(payload["kwargs"])  # type: ignore[arg-type]

            def _run_in_host_thread() -> object:
                return asyncio.run(supervisor._invoke_runtime(method, args, kwargs))

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                raw = pool.submit(_run_in_host_thread).result(timeout=10)
            return json.loads(json.dumps(raw))

    remote = _RemoteRuntimePort(_LoopbackProtocol())  # type: ignore[arg-type]
    try:
        inv = asyncio.run(remote.enumerate_devices())
        assert isinstance(inv, DeviceEnumerationResult)
        assert inv.supported is True
        assert any(d.name == "ttyUSB0" for d in inv.serial_devices)

        granted = asyncio.run(remote.grant_device_access(vendor_id="0764", product_id="0501"))
        assert len(asyncio.run(remote.list_device_access())) == 1
        assert asyncio.run(remote.revoke_device_access(str(granted["rule_id"])))["revoked"] is True

        assert asyncio.run(remote.list_managed_services()) == []
        assert asyncio.run(remote.recover_managed_services()) == []

        pwr = asyncio.run(remote.shutdown_system(idempotency_key="rpc-pwr-1", delay_seconds=0))
        assert pwr["status"] == "completed"
        assert executed == ["shutdown"]
        assert asyncio.run(remote.get_system_power_status())["active"]["idempotency_key"] == "rpc-pwr-1"

        remote.write_text("workload", "rpc-job", "conf/users.txt", "admin\nsecret\n", mode=0o600)
        assert remote.read_text("workload", "rpc-job", "conf/users.txt") == "admin\nsecret\n"
        import os
        import stat
        written_path = Path(remote.resolve_path("workload", "rpc-job", "conf/users.txt"))
        if os.name == "posix":
            assert stat.S_IMODE(written_path.stat().st_mode) == 0o600
        with pytest.raises(ValueError):
            remote.write_text("workload", "rpc-job", "conf/bad.conf", "x", mode=0o755)
        with pytest.raises(ValueError):
            remote.write_text("workload", "rpc-job", "conf/big.conf", "a" * (1024 * 1024 + 1))
    finally:
        asyncio.run(host_port.close())


@pytest.mark.skipif(os.name == "nt", reason="Windows 无节点插件 OS 沙箱，插件运行时按设计不可用")
def test_worker_process_remote_port_text_ipc_e2e(tmp_path: Path) -> None:
    """真实隔离 Worker 进程经 stdin/stdout JSON-RPC 调用 _RemoteRuntimePort.write_text/read_text。"""
    import base64
    import hashlib
    import io
    import json
    import os
    import stat
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
    from node_agent.plugins.bundle_installer import NodePluginBundleInstaller
    from node_agent.plugins.bundle_trust import canonical_bundle_signature_payload
    from node_agent.protocol.parsers import parse_plugin_sync
    from utils.plugin_manager import NodePluginManager

    private_key = MLDSA87PrivateKey.from_seed_bytes(bytes(range(32)))
    public_key = base64.b64encode(private_key.public_key().public_bytes_raw()).decode("ascii")
    handler = (
        "from utils.plugin_manager import NodePluginBase\n"
        "class WorkspaceTextPlugin(NodePluginBase):\n"
        "    async def handle_sync_conf(self, payload: dict):\n"
        "        self.runtime.write_text('retained', 'cfg', 'sample.conf', payload['text'], mode=0o600)\n"
        "        loaded = self.runtime.read_text('retained', 'cfg', 'sample.conf')\n"
        "        await self.send_to_server('conf_synced', {'content': loaded})\n"
        "        return {'content': loaded}\n"
    )
    manifest = json.dumps({
        "id": "workspace-text-sample",
        "name": "Workspace Text Sample",
        "version": "1.0.0",
        "permissions": ["node.action", "node.action.critical", "runtime.workspace"],
        "runtime_capabilities": ["workspace"],
        "node_actions": [
            {
                "name": "sync_conf",
                "handler": "handle_sync_conf",
                "direction": "panel_to_node",
                "critical": True,
                "channel": "command",
                "timeout_seconds": 10,
            },
            {
                "name": "conf_synced",
                "direction": "node_to_panel",
                "critical": True,
                "channel": "command",
            },
        ],
    }).encode("utf-8")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        for fname, raw in (("plugin.json", manifest), ("handler.py", handler.encode("utf-8"))):
            info = tarfile.TarInfo(fname)
            info.size = len(raw)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(raw))
    bundle = buf.getvalue()
    issued_at = int(time.time())
    sync_payload = {
        "plugin_id": "workspace-text-sample",
        "version": "1.0.0",
        "bundle_url": "https://objects.invalid/workspace-text.tar.gz",
        "sha256": hashlib.sha256(bundle).hexdigest(),
        "size_bytes": len(bundle),
        "archive_format": "tar.gz",
        "sync_request_id": "b445ac48-69e3-4aa0-8f21-6f666ec0eb99",
        "signature_schema": "tenon.node-plugin-bundle.v2",
        "signature_scheme": "ml-dsa-87",
        "signing_key_id": "test-publisher",
        "bundle_signature": base64.b64encode(bytes(4627)).decode("ascii"),
        "signature_issued_at": issued_at,
        "signature_expires_at": issued_at + 3600,
    }
    parsed = parse_plugin_sync(sync_payload)
    sync_payload["bundle_signature"] = base64.b64encode(
        private_key.sign(canonical_bundle_signature_payload(parsed))
    ).decode("ascii")

    ws = _Websocket()
    cfg = {
        "safe": {"load_plugins": True},
        "plugin_runtime": {
            "trusted_signing_keys": [f"test-publisher:{public_key}"],
            "data_root": str(tmp_path / "data"),
            "worker_require_os_sandbox": os.name != "nt",
        },
    }
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda _u, _l: bundle,
    )
    try:
        asyncio.run(installer.install(
            parse_plugin_sync(sync_payload),
            manager=manager,
            websocket=ws,
            config_getter=lambda: cfg,
        ))
        expected = "[unit1]\n\tdriver = sample-driver\n"
        assert asyncio.run(manager.handle_action("plugin:workspace-text-sample:sync_conf", {
            "text": expected,
        })) is True
        results = [m for m in ws.messages if m.get("action") == "plugin:workspace-text-sample:conf_synced"]
        assert len(results) == 1
        assert results[0]["data"]["content"] == expected
        written = tmp_path / "data" / "workspace-text-sample" / "retained" / "cfg" / "sample.conf"
        assert written.read_text(encoding="utf-8") == expected
        if os.name == "posix":
            assert stat.S_IMODE(written.stat().st_mode) == 0o600
    finally:
        manager.unload_plugin("workspace-text-sample")
        NodePluginManager.reset()


def test_system_power_send_wol_magic_packet_via_socket_factory_and_sender(tmp_path: Path) -> None:
    """SystemPowerRuntime 与 NodePluginRuntimePort 应构造 102 字节 WoL 魔术包并启用 SO_BROADCAST。"""
    import socket as _socket

    from node_agent.plugins.power_runtime import SystemPowerController, SystemPowerRuntime

    assert SystemPowerRuntime is SystemPowerController

    socket_calls: list[dict[str, object]] = []

    class _FakeSocket:
        def __init__(self) -> None:
            self.options: list[tuple[int, int, int]] = []
            self.sent_packets: list[tuple[bytes, tuple[str, int]]] = []
            self.closed = False

        def setsockopt(self, level: int, optname: int, value: int) -> None:
            self.options.append((level, optname, value))

        def settimeout(self, timeout):
            self.timeout = timeout

        def bind(self, address):
            self.bound = address

        def sendto(self, data: bytes, address: tuple[str, int]) -> int:
            self.sent_packets.append((data, address))
            return len(data)

        def close(self) -> None:
            self.closed = True

    def _socket_factory() -> _FakeSocket:
        sock = _FakeSocket()
        socket_calls.append({"sock": sock})
        return sock

    port = NodePluginRuntimePort(
        plugin_id="wol-runtime",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.system.power",),
        capabilities=("system.power",),
        root=tmp_path / "rt-sock",
        wol_socket_factory=_socket_factory,
    )
    try:
        res_default = asyncio.run(port.send_wol_magic_packet(mac_address="aa:bb:cc:dd:ee:ff"))
        expected_packet = b"\xff" * 6 + bytes.fromhex("aabbccddeeff") * 16
        assert len(expected_packet) == 102
        assert res_default == {
            "ok": True,
            "mac_address": "AA:BB:CC:DD:EE:FF",
            "broadcast_address": "255.255.255.255",
            "port": 9,
            "bytes_sent": 102,
        }
        fake_sock = socket_calls[0]["sock"]
        assert isinstance(fake_sock, _FakeSocket)
        assert (_socket.SOL_SOCKET, _socket.SO_BROADCAST, 1) in fake_sock.options
        assert fake_sock.sent_packets == [(expected_packet, ("255.255.255.255", 9))]
        assert fake_sock.closed is True

        res_port7 = asyncio.run(port.send_wol_magic_packet(
            mac_address="11-22-33-44-55-66",
            broadcast_address="192.168.10.255",
            port=7,
            interface_ip="192.168.10.2",
        ))
        assert res_port7 == {
            "ok": True,
            "mac_address": "11:22:33:44:55:66",
            "broadcast_address": "192.168.10.255",
            "port": 7,
            "bytes_sent": 102,
        }
        fake_sock2 = socket_calls[1]["sock"]
        assert fake_sock2.bound == ("192.168.10.2", 0)
        assert isinstance(fake_sock2, _FakeSocket)
        assert fake_sock2.sent_packets == [
            (b"\xff" * 6 + bytes.fromhex("112233445566") * 16, ("192.168.10.255", 7))
        ]
        assert fake_sock2.closed is True
    finally:
        asyncio.run(port.close())

    # 也支持异步 wol_sender 注入
    sender_calls: list[tuple[bytes, str, int]] = []

    async def _fake_sender(packet: bytes, address: str, port_num: int) -> int:
        sender_calls.append((packet, address, port_num))
        return len(packet)

    runtime_obj = SystemPowerRuntime(
        plugin_id="wol-sender",
        host_state_dir=tmp_path / "state",
        config_getter=lambda: {},
        wol_sender=_fake_sender,
    )
    try:
        res_sender = asyncio.run(runtime_obj.send_wol_magic_packet(
            mac_address="00-11-22-33-44-55",
            broadcast_address="10.0.0.255",
            port=9,
        ))
        assert res_sender["bytes_sent"] == 102
        assert sender_calls == [
            (b"\xff" * 6 + bytes.fromhex("001122334455") * 16, "10.0.0.255", 9)
        ]
    finally:
        asyncio.run(runtime_obj.close())


def test_remote_runtime_port_send_wol_rpc_roundtrip(tmp_path: Path) -> None:
    """_RemoteRuntimePort 与 PluginWorkerSupervisor._invoke_runtime 应完成 send_wol_magic_packet 往返。"""
    import json

    from node_agent.plugins.process_runtime import PluginWorkerPolicy, PluginWorkerSupervisor
    from node_agent.plugins.worker_process import _RemoteRuntimePort

    recorded: list[tuple[bytes, str, int]] = []

    def _fake_sender(packet: bytes, address: str, port_num: int) -> int:
        recorded.append((packet, address, port_num))
        return len(packet)

    host_port = NodePluginRuntimePort(
        plugin_id="rpc-wol-sample",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.system.power",),
        capabilities=("system.power",),
        root=tmp_path / "runtime",
        wol_sender=_fake_sender,
    )
    supervisor = PluginWorkerSupervisor(
        plugin_id="rpc-wol-sample",
        plugin_root=tmp_path,
        manifest={"id": "rpc-wol-sample", "version": "1.0.0"},
        handler_source="",
        runtime_port=host_port,
        websocket=_Websocket(),
        policy=PluginWorkerPolicy.from_config(lambda: {}),
    )

    class _LoopbackProtocol:
        def host_call(self, message_type: str, payload: dict[str, object]) -> object:
            import concurrent.futures

            assert message_type == "runtime_call"
            method = str(payload["method"])
            args = list(payload["args"])  # type: ignore[arg-type]
            kwargs = dict(payload["kwargs"])  # type: ignore[arg-type]

            def _run_in_host_thread() -> object:
                return asyncio.run(supervisor._invoke_runtime(method, args, kwargs))

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                raw = pool.submit(_run_in_host_thread).result(timeout=10)
            return json.loads(json.dumps(raw))

    remote = _RemoteRuntimePort(_LoopbackProtocol())  # type: ignore[arg-type]
    try:
        res = asyncio.run(remote.send_wol_magic_packet(
            mac_address="aa-bb-cc-dd-ee-01",
            broadcast_address="192.168.1.255",
            port=7,
        ))
        assert res == {
            "ok": True,
            "mac_address": "AA:BB:CC:DD:EE:01",
            "broadcast_address": "192.168.1.255",
            "port": 7,
            "bytes_sent": 102,
        }
        assert recorded == [
            (b"\xff" * 6 + bytes.fromhex("aabbccddee01") * 16, "192.168.1.255", 7)
        ]
    finally:
        asyncio.run(host_port.close())


def test_windows_worker_policy_forces_os_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows 无 OS 沙箱实现：配置关掉也必须被运行时强制改回 true。"""
    from node_agent.plugins import process_runtime

    monkeypatch.setattr(process_runtime.sys, "platform", "win32")
    policy = process_runtime.PluginWorkerPolicy.from_config(
        lambda: {"plugin_runtime": {"worker_require_os_sandbox": False}},
    )

    assert policy.require_os_sandbox is True
    assert policy.child_payload()["require_os_sandbox"] is True

def test_duplicate_cpu_probe_preserves_recent_measured_interval_and_fences_resets(runtime_port, monkeypatch):
    port, _websocket = runtime_port
    unit = "sm-workload-" + "a"*24 + "-" + "b"*12 + ".service"
    snapshot = {"identity": (1, 2, unit), "cpu_seconds": 2.0,
                "memory_used_bytes": 32, "memory_limit_bytes": 256,
                "disk_read_bytes": 0, "disk_write_bytes": 0,
                "network_rx_bytes": None, "network_tx_bytes": None}
    clock = [100.0]
    with monkeypatch.context() as m:
        m.setattr("node_agent.plugins.runtime_port.read_workload_cgroup_resources", lambda pid, name: dict(snapshot) if name == unit else None)
        m.setattr("node_agent.plugins.runtime_port.time", types.SimpleNamespace(monotonic=lambda: clock[0]))
        get = lambda pid=41: port._sample_process_resources(pid, unit)["cpu_usage_pct"]
        assert get() is None
        clock[0] = 100.5
        snapshot["cpu_seconds"] = 2.6
        assert get() is None
        clock[0] = 102.0
        snapshot["cpu_seconds"] = 4.5
        assert get() == pytest.approx(125.0)
        previous = port._process_cpu_samples[41]
        assert previous.observed_at == 102.0 and previous.window_started_at == 100.0
        clock[0] = 102.1
        snapshot["cpu_seconds"] = 4.62
        assert get() == pytest.approx(125.0)
        duplicate = port._process_cpu_samples[41]
        assert duplicate.observed_at == previous.observed_at and duplicate.window_started_at == previous.window_started_at
        assert duplicate.last_seen_cpu_seconds == 4.62
        assert get(42) is None
        clock[0] = 102.2
        snapshot["cpu_seconds"] = 4.61
        assert get() is None  # counter rollback even relative to subsecond duplicate
        clock[0] = 104.0
        snapshot["cpu_seconds"] = 8.21
        assert get() == pytest.approx(200.0)
        clock[0] = 105.0
        snapshot["cpu_seconds"] = 9.21
        assert get() == pytest.approx(100.0)  # new real measurement, not stale 200%
        clock[0] = 170.0
        snapshot["cpu_seconds"] = 40.0
        assert get() is None  # no rate from an expired baseline
        snapshot["identity"] = (1, 3, unit)
        clock[0] = 171.0
        assert get() is None
        snapshot["cpu_seconds"] = None
        assert get() is None and 41 not in port._process_cpu_samples
        snapshot["cpu_seconds"] = 41.0
        assert get() is None
        clock[0] = 172.5
        snapshot["cpu_seconds"] = 42.5
        assert get() == pytest.approx(100.0)
        clock[0] = 172.4
        assert get() is None  # clock regression cannot retain recent rate
