"""受信原生启动器的协议、启动顺序与进程归属回归。"""
from __future__ import annotations

import asyncio
import ctypes
import io
import json
import os
import subprocess
import shutil
import sys
import tempfile
import types
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest

from node_agent.plugins import native_process as native
from node_agent.plugins.runtime_port import NodePluginRuntimePort
from utils.security import SecurityError


def _request(tmp_path: Path) -> dict[str, object]:
    """生成内部合法启动请求。"""
    return {
        "username": "sm-work-aaaaaaaaaaaa", "argv": [sys.executable, "train.py"],
        "cwd": str(tmp_path), "env": {"HOME": str(tmp_path)},
        "cpu_percent": 100, "memory_bytes": 512 * 1024**2, "pids_limit": 64,
    }


@pytest.mark.parametrize("changes", [
    {"username": "Administrator"}, {"username": "root"}, {"cpu_percent": True},
    {"memory_bytes": 1}, {"pids_limit": "64"}, {"env": {"BAD=NAME": "value"}},
    {"argv": ["python\0.exe"]}, {"arbitrary": "payload"},
])
def test_native_request_rejects_privileged_accounts_and_malformed_limits(tmp_path: Path, changes: dict[str, object]) -> None:
    """启动器拒绝非任务账户、布尔限额与未知字段。"""
    with pytest.raises(ValueError):
        native.LaunchRequest.from_data({**_request(tmp_path), **changes})


def test_windows_assigns_limits_before_resuming_and_clears_password(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """挂 Job 失败时不运行线程，口令不进入命令行且内存被清零。"""
    events: list[str] = []
    password_buffer: list[object] = []

    def operation(name: str, result: int = 1):
        """构造可声明 ctypes 签名的 WinAPI 替身。"""
        def call(*args: object) -> int:
            events.append(name)
            if name == "CreateProcessAsUserW":
                process = args[-1]._obj
                process.pid, process.process, process.thread = 1234, 21, 22
                assert "Aa1!" not in args[2].value
            elif name == "LogonUserW":
                password_buffer.append(args[2])
                args[-1]._obj.value = 23
            elif name == "LsaOpenPolicy":
                args[-1]._obj.value = 24
            elif name == "GetExitCodeProcess":
                args[-1]._obj.value = 0
            return result
        return call

    kernel = types.SimpleNamespace(**{
        name: operation(name, result) for name, result in (
            ("CreateJobObjectW", 20), ("SetInformationJobObject", 1),
            ("AssignProcessToJobObject", 1), ("CloseHandle", 1), ("GetStdHandle", 25),
            ("SetHandleInformation", 1), ("ResumeThread", 1), ("WaitForSingleObject", 0),
            ("GetExitCodeProcess", 1), ("TerminateProcess", 1),
        )
    })
    advapi = types.SimpleNamespace(**{
        name: operation(name, result) for name, result in (
            ("LogonUserW", 1), ("CreateProcessAsUserW", 1), ("LookupAccountNameW", 1),
            ("LsaOpenPolicy", 0), ("LsaAddAccountRights", 0), ("LsaClose", 0),
        )
    })
    netapi = types.SimpleNamespace(NetUserSetInfo=operation("NetUserSetInfo", 0))
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kwargs: {"kernel32": kernel, "advapi32": advapi, "netapi32": netapi}[name], raising=False)
    ready: list[int] = []
    monkeypatch.setattr(native, "_ready", lambda pid: ready.append(pid))
    assert native._run_windows(native.LaunchRequest.from_data(_request(tmp_path))) == 0
    assert ready == [1234]
    assert events.index("SetInformationJobObject") < events.index("CreateProcessAsUserW")
    assert events.index("AssignProcessToJobObject") < events.index("ResumeThread")
    assert password_buffer[0].value == ""
    assert events.count("CloseHandle") == 4

    events.clear()
    kernel.AssignProcessToJobObject = operation("AssignProcessToJobObject", 0)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 5, raising=False)
    with pytest.raises(OSError):
        native._run_windows(native.LaunchRequest.from_data(_request(tmp_path)))
    assert "ResumeThread" not in events
    assert "TerminateProcess" in events


def _port(tmp_path: Path) -> NodePluginRuntimePort:
    """构造不触达账户或进程的运行时。"""
    return NodePluginRuntimePort(
        plugin_id="native-owner", websocket=object(), config_getter=lambda: {},
        permissions=("runtime.workspace", "runtime.process"),
        capabilities=("workspace", "process.managed", "process.isolation"), root=tmp_path,
    )


@pytest.mark.parametrize("frame,success", [(b"SM_PROCESS_READY:9876\n", True), (b"SM_PROCESS_FAILED\n", False), (b"SM_PROCESS_READY:0\n", False)])
@pytest.mark.parametrize("frozen", [False, True])
def test_native_launcher_waits_for_real_pid_and_cleans_start_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, frame: bytes, success: bool, frozen: bool) -> None:
    """真实子进程握手成功前不能返回 running，失败时清除账户进程。"""
    port = _port(tmp_path)
    username = port._workload_username("job-1")
    monkeypatch.setattr(port, "_prepare_native_workload", lambda *args: username)
    process = types.SimpleNamespace(
        pid=4321, stdin=types.SimpleNamespace(write=Mock(), drain=AsyncMock(), close=Mock()),
        stderr=types.SimpleNamespace(readline=AsyncMock(return_value=frame)),
    )
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=process))
    monkeypatch.setattr(sys, "frozen", frozen, raising=False)
    terminated = AsyncMock()
    monkeypatch.setattr(port, "_terminate_process", terminated)
    killed = Mock()
    monkeypatch.setattr(port._system_users, "terminate_job_processes", killed)
    isolation = {"cpu_limit_percent": 100, "memory_limit_mb": 512, "pids_limit": 64}

    async def run() -> None:
        """执行握手并核对实际进程归属。"""
        try:
            if success:
                actual, pid = await port._start_native_process((sys.executable,), isolation, tmp_path, "job-1", (), {})
                assert actual is process and pid == 9876
                terminated.assert_not_called()
                payload = json.loads(process.stdin.write.call_args.args[0])
                assert payload["username"] == username
                arguments = asyncio.create_subprocess_exec.await_args.args
                assert arguments[1] == ("--native-workload" if frozen else "-I")
            else:
                with pytest.raises(Exception, match="native"):
                    await port._start_native_process((sys.executable,), isolation, tmp_path, "job-1", (), {})
                terminated.assert_awaited_once_with(process)
                killed.assert_called_once_with("job-1", owner_plugin_id="native-owner")
        finally:
            await port.close()
    asyncio.run(run())


def test_runtime_user_service_uses_actual_root_after_reload(tmp_path: Path) -> None:
    """注入数据根和切根后，账户与配额服务不能继续使用旧目录。"""
    port = _port(tmp_path / "one")
    first = port._system_users
    assert first.home_root("native-owner").is_relative_to(tmp_path / "one")
    port.reload_data_root(tmp_path / "two" / "native-owner")
    assert port._system_users is not first
    assert port._system_users.home_root("native-owner").is_relative_to(tmp_path / "two")
    asyncio.run(port.close())


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS 账户级资源限制实现")
def test_macos_memory_limit_kills_whole_task_account(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """内存超限终止独占 UID 的全部成员，包含脱离原进程树的成员。"""
    import pwd
    import resource
    import psutil

    request = native.LaunchRequest.from_data(_request(tmp_path))
    monkeypatch.setattr(pwd, "getpwnam", lambda name: types.SimpleNamespace(pw_uid=1500, pw_gid=1500))
    monkeypatch.setattr(native.os, "geteuid", lambda: 0)
    monkeypatch.setattr(native.os, "getgrouplist", lambda name, gid: [1500, 1501])
    masks: list[int] = []
    monkeypatch.setattr(native.os, "umask", lambda mode: masks.append(mode))
    limits: list[tuple[int, tuple[int, int]]] = []
    monkeypatch.setattr(resource, "setrlimit", lambda key, values: limits.append((key, values)))
    monkeypatch.setattr(native.signal, "signal", lambda *args: None)
    child = types.SimpleNamespace(
        pid=1001, poll=lambda: None, wait=lambda: 0,
        stdout=io.BytesIO(), stderr=io.BytesIO(), communicate=lambda: (b"out", b"err"),
    )
    startup: list[dict[str, object]] = []

    def start(argv: tuple[str, ...], **kwargs: object):
        """观察降权参数并执行已被替换的资源设置。"""
        startup.append(kwargs)
        kwargs["preexec_fn"]()
        return child

    monkeypatch.setattr(native.subprocess, "Popen", start)
    killed: list[int] = []

    def member(pid: int, uid: int, memory: int):
        """构造账户级资源视图。"""
        return types.SimpleNamespace(
            pid=pid, uids=lambda: types.SimpleNamespace(real=uid), create_time=lambda: 1.0,
            cpu_times=lambda: types.SimpleNamespace(user=0, system=0),
            memory_info=lambda: types.SimpleNamespace(rss=memory), kill=lambda: killed.append(pid),
        )
    monkeypatch.setattr(psutil, "process_iter", lambda *args: [member(1001, 1500, request.memory_bytes), member(1002, 1500, 1), member(9999, 1600, 1)])
    monkeypatch.setattr(native.selectors, "DefaultSelector", lambda: types.SimpleNamespace(register=lambda *args: None, close=lambda: None))
    monkeypatch.setattr(native, "_ready", lambda pid: None)
    monkeypatch.setattr(native.sys, "stdout", types.SimpleNamespace(buffer=io.BytesIO()))
    monkeypatch.setattr(native.sys, "stderr", types.SimpleNamespace(buffer=io.BytesIO()))
    assert native._run_macos(request) == 137
    assert killed == [1001, 1002]
    assert startup[0]["user"] == 1500 and startup[0]["group"] == 1500
    assert startup[0]["extra_groups"] == [1500, 1501]
    assert (resource.RLIMIT_NPROC, (64, 64)) in limits
    assert masks == [0o007]


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS 账户级资源限制实现")
def test_macos_rejects_privileged_identity_before_spawning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """账户查询异常指向 root 时不得执行用户命令。"""
    import pwd

    monkeypatch.setattr(pwd, "getpwnam", lambda name: types.SimpleNamespace(pw_uid=0, pw_gid=0))
    monkeypatch.setattr(native.os, "geteuid", lambda: 0)
    spawn = Mock()
    monkeypatch.setattr(native.subprocess, "Popen", spawn)
    with pytest.raises(PermissionError):
        native._run_macos(native.LaunchRequest.from_data(_request(tmp_path)))
    spawn.assert_not_called()


@pytest.mark.parametrize("entrypoint", [("main.py",), ("-m", "node_agent")])
def test_internal_launcher_entry_does_not_start_node_or_initialize_storage(entrypoint: tuple[str, ...]) -> None:
    """内部执行入口直接拒绝畸形输入，不进入节点初始化。"""
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        (sys.executable, *entrypoint, "--native-workload"), cwd=root,
        input=b'{}\n', capture_output=True, timeout=10,
    )
    assert result.returncode == 126
    assert result.stdout == b""
    assert result.stderr.rstrip(b"\r\n") == b"SM_PROCESS_FAILED:invalid_parameter:0"


def test_native_monitor_reports_real_pid_and_cleans_escaped_processes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """启动器退出后仍按独占账户清理，并以真实 PID 回传与保存终态。"""
    port = _port(tmp_path)
    port._websocket = types.SimpleNamespace(websocket_send_json=AsyncMock())
    process = types.SimpleNamespace(pid=4321, returncode=0, stdout=None, stderr=None, wait=AsyncMock(return_value=0))
    terminate_account = Mock()
    monkeypatch.setattr(port._system_users, "terminate_job_processes", terminate_account)

    async def run() -> None:
        """完成一次原生进程的终态投影。"""
        await port._monitor_process(
            workload_id="job-1", process=process, timeout_seconds=1,
            output_action="output", state_action="state", event_context={},
            process_id=9876, native=True,
        )
        assert port._terminal_processes[9876].exit_code == 0
        assert 4321 not in port._terminal_processes
        terminate_account.assert_called_once_with("job-1", owner_plugin_id="native-owner")
        assert port._websocket.websocket_send_json.await_args.args[0]["data"]["pid"] == 9876
        await port.close()
    asyncio.run(run())


def test_timeout_probe_retains_timeout_even_when_launcher_exits_zero(tmp_path, monkeypatch):
    port = _port(tmp_path)
    port._websocket = types.SimpleNamespace(websocket_send_json=AsyncMock())

    class Process:
        pid = 987654321
        returncode = None

        stdout = stderr = None

        async def wait(self):
            if self.returncode is None:
                await asyncio.sleep(60)
            return self.returncode

    async def terminate(process):
        process.returncode = 0

    monkeypatch.setattr(port, "_terminate_process", terminate)

    async def scenario():
        await port._monitor_process(
            workload_id="job-1", process=Process(), timeout_seconds=0.01,
            output_action="output", state_action="state", event_context={},
        )
        result = await port.probe_process("job-1", Process.pid)
        assert result["status"] == "timeout"
        assert result["exit_code"] == 0
        assert port._websocket.websocket_send_json.await_args.args[0]["data"]["status"] == "timeout"
        await port.close()

    asyncio.run(scenario())


def test_probe_waits_for_monitor_before_publishing_terminal_state(tmp_path):
    from node_agent.plugins.runtime_port import _TrackedProcess

    port = _port(tmp_path)

    async def scenario():
        pending = asyncio.create_task(asyncio.sleep(60))
        process = types.SimpleNamespace(pid=987654321, returncode=0)
        port._processes[process.pid] = _TrackedProcess("job-1", process, pending)
        result = await port.probe_process("job-1", process.pid)
        assert result["status"] == "running"
        assert result["exit_code"] is None
        pending.cancel()
        await port.close()

    asyncio.run(scenario())


def test_cleanup_retains_artifacts_before_releasing_bounded_volume(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """卸载删除配额卷之前必须实际移出需要保留的文件。"""
    port = _port(tmp_path)
    workspace = Path(port.ensure_directory("workload", "job-1", "workspace/artifacts"))
    (workspace / "result.bin").write_bytes(b"trained-model")
    retained = port.owner_root() / "retained/job-1/workspace/artifacts/result.bin"
    released: list[Path] = []

    def release(root: Path) -> None:
        """模拟卸载后清空镜像数据，验证保留文件已移出卷。"""
        assert retained.read_bytes() == b"trained-model"
        retained_root = port.owner_root() / "retained/job-1"
        if os.name == "posix":
            assert retained_root.stat().st_mode & 0o777 == 0o700
            assert retained_root.stat().st_uid == os.geteuid()
        released.append(root)
        shutil.rmtree(root / "workspace")

    monkeypatch.setattr(port._system_users, "release_workload_quota", release)
    monkeypatch.setattr(port, "_cleanup_workload_user", lambda workload_id: None)

    async def run() -> None:
        """完成清理后再次核对文件内容。"""
        result = await port.cleanup_workload("job-1", ("workspace/artifacts",))
        assert result["retained_paths"] == ("workspace/artifacts",)
        assert retained.read_bytes() == b"trained-model"
        assert released == [port.owner_root() / "workload/job-1"]
        assert not (port.owner_root() / "workload/job-1").exists()
        await port.close()
    asyncio.run(run())


@pytest.mark.skipif(os.name != "posix", reason="POSIX 目录句柄保护实现")
def test_workload_directory_protection_refuses_linked_workdir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    port = _port(tmp_path)
    root = Path(port.ensure_directory("workload", "job-1", ""))
    external = tmp_path / "external"
    external.mkdir(mode=0o755)
    (root / "workspace").symlink_to(external, target_is_directory=True)
    monkeypatch.setattr(shutil, "chown", lambda *args, **kwargs: None)
    with pytest.raises(OSError):
        port._protect_workload_directories("job-1", root / "workspace", "sm-work-test")
    assert external.stat().st_mode & 0o777 == 0o755
    asyncio.run(port.close())


@pytest.mark.skipif(os.name != "posix", reason="systemd 仅在 Linux/POSIX 运行")
def test_systemd_argv_uses_service_execution_properties(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """执行沙箱属性只能用于 service，不能放在外部进程 scope 上。"""
    port = _port(tmp_path)
    directory = Path(port.ensure_directory("workload", "job-1", "workspace"))
    monkeypatch.setattr(port, "_ensure_workload_user", lambda *args, **kwargs: port._workload_username("job-1"))
    monkeypatch.setattr(port._system_users, "enforce_workload_quota", lambda *args, **kwargs: {"quota_enforced": True})
    monkeypatch.setattr(shutil, "which", lambda command: "/usr/bin/systemd-run" if command == "systemd-run" else None)
    monkeypatch.setattr(shutil, "chown", lambda *args, **kwargs: None)
    isolation = {
        "mode": "restricted", "run_as_user": "runner", "cpu_limit_percent": 100,
        "memory_limit_mb": 512, "disk_limit_mb": 1024, "pids_limit": 64,
    }
    arguments = port._restricted_argv((sys.executable, "train.py"), isolation, directory, "job-1")
    assert "--scope" not in arguments
    assert {"--pipe", "--wait", "--collect", "--service-type=exec"} <= set(arguments)
    assert "--property=UMask=0007" in arguments
    assert "--property=KillMode=control-group" in arguments
    assert f"--gid={port._workload_username('job-1')}" in arguments
    asyncio.run(port.close())


@pytest.mark.skipif(os.name != "posix", reason="systemd 仅在 Linux/POSIX 运行")
def test_systemd_start_uses_pid_handshake_and_private_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """环境值通过私有请求传递，service 的终止目标与真实训练 PID 一同登记。"""
    port = _port(tmp_path)
    port._platform_name = "linux"
    directory = Path(port.ensure_directory("workload", "job-1", "workspace"))
    monkeypatch.setattr(port, "_outbound_action", lambda short_name: short_name)
    monkeypatch.setattr(port, "_restricted_argv", lambda *args: ("systemd-run", "--pipe", "--wait", "--collect", "--service-type=exec", "--", sys.executable))
    process = types.SimpleNamespace(pid=4321, returncode=0)
    start = AsyncMock(return_value=(process, 9876))
    monkeypatch.setattr(port, "_start_launcher", start)
    monkeypatch.setattr(port, "_monitor_process", AsyncMock())
    monkeypatch.setattr(port, "_control_systemd", AsyncMock())
    monkeypatch.setattr(port, "_terminate_process", AsyncMock())
    monkeypatch.setattr(port._system_users, "terminate_job_processes", Mock())
    home = port._system_users.home_root("native-owner") / "panel-user-1/home"
    home.mkdir(parents=True)
    validate_home = Mock()
    monkeypatch.setattr(port._system_users, "validate_platform_home", validate_home)
    isolation = {
        "mode": "restricted", "run_as_user": "runner", "cpu_limit_percent": 100,
        "memory_limit_mb": 512, "disk_limit_mb": 1024, "pids_limit": 64,
        "env_allowlist": ["HOME", "TOKEN"], "platform_group": "smu-private",
    }

    async def run() -> None:
        """检查请求及清理阶段的 unit 归属。"""
        result = await port.start_process(
            workload_id="job-1", argv=(sys.executable,), cwd="workspace",
            env={"HOME": str(home), "TOKEN": "private-environment-value", "UNAPPROVED": "filtered-value"},
            timeout_seconds=10, output_action="output", state_action="state", event_context={},
            isolation=isolation,
        )
        assert result["pid"] == 9876
        command, request, workload_id = start.await_args.args
        assert workload_id == "job-1"
        assert not any("private-environment-value" in argument for argument in command)
        assert not any(argument.startswith("--setenv") for argument in command)
        assert start.await_args.kwargs.get("env") is None
        assert request.env["TOKEN"] == "private-environment-value"
        assert request.env["HOME"] == str(home)
        assert "UNAPPROVED" not in request.env
        paths = [argument for argument in command if argument.startswith("--property=ReadWritePaths=")]
        assert len(paths) == 1 and str(directory) in paths[0] and str(home) in paths[0]
        assert f'--property=TemporaryFileSystem="{port.data_root_of()}":ro,mode=0711' in command
        assert f'--property=BindPaths="{directory}" "{home}"' in command
        validate_home.assert_called_once_with("smu-private", home, owner_plugin_id="native-owner", workload_id="job-1")
        unit = start.await_args.kwargs["systemd_unit"]
        assert port._processes[9876].systemd_unit == unit
        await port.close()
        port._control_systemd.assert_awaited_once_with(unit)
    asyncio.run(run())


@pytest.mark.skipif(os.name != "posix", reason="Linux systemd mount namespace")
def test_systemd_namespace_masks_private_data_and_binds_only_current_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    node = tmp_path / "node"
    runtime = node / "data" / "plugin_runtime"
    runtime.mkdir(parents=True)
    monkeypatch.chdir(node)
    port = _port(runtime)
    workspace = Path(port.ensure_directory("workload", "job-1", "workspace"))
    other = Path(port.ensure_directory("workload", "job-other", "workspace"))
    cache = Path(port.ensure_directory("cache", "env123", ""))
    python = cache / "bin/python"
    python.parent.mkdir()
    python.touch()
    home = port._system_users.home_root("native-owner") / "panel-user-1/home"
    home.mkdir(parents=True)
    from node_agent.services.system_users import SystemUserError
    def validate_home(group, candidate, *, owner_plugin_id, workload_id):
        if group != "smu-private" or candidate != home or owner_plugin_id != "native-owner" or workload_id != "job-1":
            raise SystemUserError("permission_denied", "wrong registered platform HOME")
    monkeypatch.setattr(port._system_users, "validate_platform_home", validate_home)
    args = port._systemd_data_namespace_args(str(python), "job-1", workspace, (workspace, home), platform_group="smu-private")
    assert args == (
        f'--property=TemporaryFileSystem="{node / "data"}":ro,mode=0711',
        f'--property=BindPaths="{workspace}" "{home}"',
        f'--property=BindReadOnlyPaths="{cache}"',
    )
    assert str(other) not in " ".join(args)
    with pytest.raises(SecurityError):
        port._systemd_data_namespace_args(str(python), "job-1", other, (other,))
    with pytest.raises(SecurityError):
        port._systemd_data_namespace_args(str(python), "job-1", workspace, (workspace, other), platform_group="smu-private")
    other_home = port._system_users.home_root("native-owner") / "panel-user-2/home"
    other_home.mkdir(parents=True)
    with pytest.raises(SecurityError, match="wrong registered"):
        port._systemd_data_namespace_args(str(python), "job-1", workspace, (workspace, other_home), platform_group="smu-private")
    nested = workspace / "subdir"
    nested.mkdir()
    nested_args = port._systemd_data_namespace_args(str(python), "job-1", nested, (nested,))
    assert f'--property=BindPaths="{nested}"' in nested_args
    assert f'--property=BindReadOnlyPaths="{workspace}" "{cache}"' in nested_args
    malicious = workspace / "%n"
    malicious.mkdir()
    with pytest.raises(SecurityError, match="namespace path"):
        port._systemd_data_namespace_args(str(python), "job-1", malicious, (malicious,))
    link = port.owner_root() / "cache" / "linked"
    link.symlink_to(cache, target_is_directory=True)
    with pytest.raises(SecurityError):
        port._systemd_data_namespace_args(str(link / "bin/python"), "job-1", workspace, (workspace,))
    asyncio.run(port.close())


@pytest.mark.skipif(os.name != "posix", reason="Linux systemd mount namespace")
def test_managed_cache_namespace_masks_private_parent_without_host_permission_change(monkeypatch):
    from node_agent.plugins import owner_cache_policy

    # Private test ancestor only; the parent can be traversed, but the cache
    # parent's own 0700 is the actual Linux production configuration.
    base = Path(tempfile.mkdtemp(prefix="tenon-cache-namespace-", dir=Path("/tmp").resolve())).resolve()
    try:
        base.chmod(0o755)
        node = base / "node"
        runtime = node / "data" / "plugin_runtime"
        runtime.mkdir(parents=True, mode=0o755)
        monkeypatch.chdir(node)
        private = base / "tenon-managed-cache"
        private.mkdir(mode=0o700)
        scope = private / "venv"
        policy = owner_cache_policy.OwnerCachePolicy.from_config("native-owner", {"path": str(scope)}, runtime)
        port = _port(runtime)
        port._cache_policy = policy
        try:
            owner_cache_policy.lease(policy, "ready-env", "job-1")
            owner_cache_policy.lease(policy, "other-env", "job-other")
            executable = scope / "ready-env/bin/python"
            executable.parent.mkdir(mode=0o755)
            executable.touch(mode=0o755)
            (scope / "ready-env").chmod(0o755)
            workspace = Path(port.ensure_directory("workload", "job-1", "workspace"))
            args = port._systemd_data_namespace_args(str(executable), "job-1", workspace, (workspace,))
            assert args[0] == f'--property=TemporaryFileSystem="{node / "data"}":ro,mode=0711 "{private}":ro,mode=0711'
            assert args[-1] == f'--property=BindReadOnlyPaths="{scope / "ready-env"}"'
            assert str(scope / "other-env") not in " ".join(args)
            assert private.stat().st_mode & 0o777 == 0o700
            assert scope.stat().st_mode & 0o777 == 0o700
            with pytest.raises(SecurityError, match="not leased"):
                port._systemd_cache_bind_root(str(executable), "job-other")
            owner_cache_policy.release(policy, "ready-env", "job-1")
            with pytest.raises(SecurityError, match="not leased"):
                port._systemd_cache_bind_root(str(executable), "job-1")
        finally:
            asyncio.run(port.close())
    finally:
        monkeypatch.chdir(base.parent)
        shutil.rmtree(base)


def test_systemd_control_rejects_unowned_units(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """只允许向本启动器的派生 unit 发送受限信号。"""
    spawn = AsyncMock()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)

    async def run() -> None:
        """拒绝伪造 unit 及未知信号，不能创建控制进程。"""
        with pytest.raises(Exception, match="unit"):
            await NodePluginRuntimePort._control_systemd("sshd.service")
        with pytest.raises(Exception, match="signal"):
            await NodePluginRuntimePort._control_systemd("sm-workload-" + "a" * 24 + "-" + "b" * 12 + ".service", "SIGUSR1")
        spawn.assert_not_called()
    asyncio.run(run())
