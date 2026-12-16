"""节点插件新增运行时能力安全边界测试。

覆盖：
- 任意路径设备拒绝
- udev 规则仅授给 nut（禁止 root/nobody/wheel/过宽权限/无特权 fail-closed）
- 跨 owner 回收拒绝
- 未校验与被篡改二进制拒绝
- shell 注入、危险环境变量与特权 run_as_user 拒绝
- PID 复用防误杀与恢复拒绝
- 关机幂等、取消与禁止任意命令
- 无权限与未声明能力插件拒绝（含通配符不得绕过关键能力）
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

from node_agent.plugins.device_runtime import CommandOutcome
from node_agent.plugins.runtime_capabilities import validate_runtime_capabilities
from node_agent.plugins.runtime_port import NodePluginRuntimePort
from utils.security import SecurityError


class _Websocket:
    def __init__(self) -> None:
        self.messages: list[dict[str, object]] = []

    async def websocket_send_json(self, payload: dict[str, object]) -> None:
        self.messages.append(payload)


def _mock_devices(base: Path) -> tuple[Path, Path]:
    dev_root = base / "dev"
    sys_root = base / "sys"
    (dev_root / "serial" / "by-id").mkdir(parents=True)
    (sys_root / "bus" / "usb" / "devices" / "1-1").mkdir(parents=True)
    (sys_root / "class" / "tty" / "ttyUSB0").mkdir(parents=True)

    (dev_root / "ttyUSB0").write_text("", encoding="utf-8")
    (dev_root / "sda").write_text("", encoding="utf-8")
    (dev_root / "serial" / "by-id" / "usb-Vendor_Dev_S1-if00-port0").symlink_to(
        dev_root / "ttyUSB0"
    )
    usb_dir = sys_root / "bus" / "usb" / "devices" / "1-1"
    (usb_dir / "idVendor").write_text("0764\n", encoding="utf-8")
    (usb_dir / "idProduct").write_text("0501\n", encoding="utf-8")
    (usb_dir / "serial").write_text("S1\n", encoding="utf-8")
    (usb_dir / "manufacturer").write_text("Vendor\n", encoding="utf-8")
    (usb_dir / "product").write_text("Device\n", encoding="utf-8")
    (usb_dir / "busnum").write_text("1\n", encoding="utf-8")
    (usb_dir / "devnum").write_text("2\n", encoding="utf-8")
    (sys_root / "class" / "tty" / "ttyUSB0" / "device").symlink_to(usb_dir)
    return dev_root, sys_root


def _make_device_port(
    tmp_path: Path,
    *,
    plugin_id: str = "owner-a",
    dev_root: Path,
    sys_root: Path,
    rules_dir: Path,
    euid: int = 0,
    runner=None,
) -> NodePluginRuntimePort:
    async def ok_runner(_argv: tuple[str, ...]) -> CommandOutcome:
        return CommandOutcome(returncode=0, stdout="", stderr="")

    return NodePluginRuntimePort(
        plugin_id=plugin_id,
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.device.read", "runtime.device.access"),
        capabilities=("device.enumerate", "device.access"),
        root=tmp_path / "runtime",
        dev_root=dev_root,
        sysfs_root=sys_root,
        udev_rules_dir=rules_dir,
        platform_name="linux",
        euid_getter=lambda: euid,
        privileged_runner=runner or ok_runner,
        account_resolver=lambda u, g: (u == "nut", g == "nut"),
    )


@pytest.mark.skipif(os.name == "nt", reason="Linux sysfs by-id 路径语义")
def test_device_access_rejects_arbitrary_paths_and_unenumerated_devices(tmp_path: Path) -> None:
    """device.access 必须拒绝任意路径、非枚举设备及 udev 规则注入字符。"""
    dev_root, sys_root = _mock_devices(tmp_path)
    rules_dir = tmp_path / "rules"
    port = _make_device_port(tmp_path, dev_root=dev_root, sys_root=sys_root, rules_dir=rules_dir)
    try:
        for bad_path in (
            "/etc/passwd",
            str(dev_root / "sda"),
            str(dev_root / "ttyUSB0"),
            f"{dev_root}/serial/by-id/../../sda",
        ):
            with pytest.raises(SecurityError):
                asyncio.run(port.grant_device_access(by_id_path=bad_path))

        with pytest.raises(LookupError):
            asyncio.run(port.grant_device_access(by_id_path=f"{dev_root}/serial/by-id/missing-device"))

        with pytest.raises(LookupError):
            asyncio.run(port.grant_device_access(vendor_id="dead", product_id="beef"))

        with pytest.raises(SecurityError):
            asyncio.run(port.grant_device_access(
                vendor_id="0764",
                product_id="0501",
                serial='S1", RUN+="/bin/sh',
            ))
    finally:
        asyncio.run(port.close())


def test_device_access_restricts_rules_to_nut_and_fails_closed_without_privilege(tmp_path: Path) -> None:
    """udev 规则只允许授予 nut 用户/组，且缺少 root/sudo -n 权限时必须 fail closed。"""
    dev_root, sys_root = _mock_devices(tmp_path)
    rules_dir = tmp_path / "rules"
    port = _make_device_port(tmp_path, dev_root=dev_root, sys_root=sys_root, rules_dir=rules_dir)
    try:
        for bad_user, bad_group in (
            ("root", "nut"),
            ("nut", "root"),
            ("nobody", "nobody"),
            ("nut", "wheel"),
            ("attacker", "nut"),
        ):
            with pytest.raises(PermissionError, match="只允许授权"):
                asyncio.run(port.grant_device_access(
                    vendor_id="0764",
                    product_id="0501",
                    user=bad_user,
                    group=bad_group,
                ))
        with pytest.raises(ValueError, match="mode"):
            asyncio.run(port.grant_device_access(
                vendor_id="0764",
                product_id="0501",
                mode="0777",
            ))
    finally:
        asyncio.run(port.close())

    async def failing_sudo(_argv: tuple[str, ...]) -> CommandOutcome:
        return CommandOutcome(returncode=1, stdout="", stderr="sudo: a password is required")

    unpriv_port = _make_device_port(
        tmp_path,
        dev_root=dev_root,
        sys_root=sys_root,
        rules_dir=rules_dir,
        euid=1000,
        runner=failing_sudo,
    )
    try:
        with pytest.raises(PermissionError):
            asyncio.run(unpriv_port.grant_device_access(vendor_id="0764", product_id="0501"))
        assert asyncio.run(unpriv_port.list_device_access()) == []
        assert not rules_dir.exists() or list(rules_dir.iterdir()) == []
    finally:
        asyncio.run(unpriv_port.close())


def test_device_access_rejects_cross_owner_revoke(tmp_path: Path) -> None:
    """不同插件 owner 禁止互相回收 udev 规则。"""
    dev_root, sys_root = _mock_devices(tmp_path)
    rules_dir = tmp_path / "rules"
    port_a = _make_device_port(
        tmp_path, plugin_id="owner-a", dev_root=dev_root, sys_root=sys_root, rules_dir=rules_dir,
    )
    port_b = _make_device_port(
        tmp_path, plugin_id="owner-b", dev_root=dev_root, sys_root=sys_root, rules_dir=rules_dir,
    )
    try:
        granted = asyncio.run(port_a.grant_device_access(vendor_id="0764", product_id="0501"))
        rule_path = Path(str(granted["rule_path"]))
        assert rule_path.is_file()

        with pytest.raises(PermissionError, match="无权回收"):
            asyncio.run(port_b.revoke_device_access(str(granted["rule_id"])))
        assert rule_path.is_file()
    finally:
        asyncio.run(port_a.close())
        asyncio.run(port_b.close())


def test_service_managed_rejects_unverified_tampered_system_and_symlink_binaries(tmp_path: Path) -> None:
    """service.managed 必须拒绝未校验、被篡改、系统路径及符号链接二进制。"""
    port = NodePluginRuntimePort(
        plugin_id="owner-a",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.workspace", "runtime.artifact.download", "runtime.service"),
        capabilities=("workspace", "artifact.download", "archive.extract", "service.managed"),
        root=tmp_path,
        euid_getter=lambda: 1000,
    )
    try:
        # 1. 未经 artifact.download 直接放到工作区的文件
        work_dir = Path(port.ensure_directory("workload", "svc-w", "bin"))
        unverified = work_dir / "unverified-bin"
        unverified.write_text("#!/bin/sh\necho pwn\n", encoding="utf-8")
        unverified.chmod(0o755)
        with pytest.raises(PermissionError, match="artifact.download"):
            asyncio.run(port.start_managed_service(
                service_id="svc-unverified",
                scope="workload",
                resource_id="svc-w",
                cwd="bin",
                argv=(str(unverified),),
                env={},
                env_allowlist=(),
            ))

        # 2. 系统外部二进制（放在 owner 根之外的普通可执行文件；/bin/sh 在
        #    Ubuntu 上是指向 dash 的符号链接，会先命中符号链接检查）
        outside_bin = tmp_path.parent / f"{tmp_path.name}-outside-bin"
        outside_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        outside_bin.chmod(0o755)
        with pytest.raises(PermissionError, match="owner 工作区"):
            asyncio.run(port.start_managed_service(
                service_id="svc-sys",
                scope="workload",
                resource_id="svc-w",
                cwd="bin",
                argv=(str(outside_bin),),
                env={},
                env_allowlist=(),
            ))

        # 3. 符号链接二进制
        symlink_bin = work_dir / "link-bin"
        symlink_bin.symlink_to("/bin/sh")
        with pytest.raises(PermissionError, match="符号链接"):
            asyncio.run(port.start_managed_service(
                service_id="svc-link",
                scope="workload",
                resource_id="svc-w",
                cwd="bin",
                argv=(str(symlink_bin),),
                env={},
                env_allowlist=(),
            ))

        # 4. 未校验 tar 解包出的文件
        raw_tar = Path(port.resolve_path("workload", "svc-w", "unverified.tar"))
        with tarfile.open(raw_tar, "w") as tar:
            data = b"#!/bin/sh\nsleep 1\n"
            info = tarfile.TarInfo("daemon")
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))
        port.extract_tar(
            source_scope="workload",
            source_id="svc-w",
            source_relative="unverified.tar",
            target_scope="workload",
            target_id="svc-w",
            target_relative="extracted",
        )
        with pytest.raises(PermissionError, match="artifact.download"):
            asyncio.run(port.start_managed_service(
                service_id="svc-unverified-tar",
                scope="workload",
                resource_id="svc-w",
                cwd="extracted",
                argv=("daemon",),
                env={},
                env_allowlist=(),
            ))

        # 5. 已登记哈希但磁盘被篡改
        tampered = work_dir / "verified-then-tampered"
        original_bytes = b"#!/bin/sh\nsleep 10\n"
        tampered.write_bytes(original_bytes)
        tampered.chmod(0o755)
        port._artifact_ledger.record_file(
            tampered,
            hashlib.sha256(original_bytes).hexdigest(),
        )
        tampered.write_bytes(b"#!/bin/sh\necho tampered\n")
        with pytest.raises(SecurityError, match="校验失败"):
            asyncio.run(port.start_managed_service(
                service_id="svc-tampered",
                scope="workload",
                resource_id="svc-w",
                cwd="bin",
                argv=(str(tampered),),
                env={},
                env_allowlist=(),
            ))
    finally:
        asyncio.run(port.close())


def test_service_managed_blocks_shell_injection_env_escalation_and_root_user(tmp_path: Path) -> None:
    """service.managed 必须拒绝 shell 注入、危险环境变量及特权 run_as_user。"""
    port = NodePluginRuntimePort(
        plugin_id="owner-a",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.workspace", "runtime.artifact.download", "runtime.service"),
        capabilities=("workspace", "artifact.download", "service.managed"),
        root=tmp_path,
        euid_getter=lambda: 1000,
    )
    try:
        work_dir = Path(port.ensure_directory("cache", "pkg-1", "bin"))
        valid_bin = work_dir / "daemon"
        payload = f"#!{sys.executable}\nimport time\ntime.sleep(10)\n".encode("utf-8")
        valid_bin.write_bytes(payload)
        valid_bin.chmod(0o755)
        port._artifact_ledger.record_file(valid_bin, hashlib.sha256(payload).hexdigest())

        with pytest.raises(PermissionError, match="owner 工作区|artifact.download"):
            asyncio.run(port.start_managed_service(
                service_id="svc-inj",
                scope="cache",
                resource_id="pkg-1",
                cwd="bin",
                argv=(f"{valid_bin}; rm -rf /",),
                env={},
                env_allowlist=(),
            ))

        with pytest.raises(ValueError, match="argv"):
            asyncio.run(port.start_managed_service(
                service_id="svc-nul",
                scope="cache",
                resource_id="pkg-1",
                cwd="bin",
                argv=(str(valid_bin), "arg\x00evil"),
                env={},
                env_allowlist=(),
            ))

        with pytest.raises(SecurityError, match="安全策略禁止"):
            asyncio.run(port.start_managed_service(
                service_id="svc-ld",
                scope="cache",
                resource_id="pkg-1",
                cwd="bin",
                argv=(str(valid_bin),),
                env={"LD_PRELOAD": "/tmp/evil.so"},
                env_allowlist=("LD_PRELOAD",),
            ))

        for bad_user in ("root", "0", "wheel", "sudo", "nobody"):
            with pytest.raises(PermissionError):
                asyncio.run(port.start_managed_service(
                    service_id="svc-root",
                    scope="cache",
                    resource_id="pkg-1",
                    cwd="bin",
                    argv=(str(valid_bin),),
                    env={},
                    env_allowlist=(),
                    run_as_user=bad_user,
                ))
    finally:
        asyncio.run(port.close())


def test_service_managed_prevents_killing_or_taking_over_reused_pid(tmp_path: Path) -> None:
    """PID 被其他进程复用时，stop/probe/recover 均不得误杀或接管无关进程。"""
    unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        fake_recorded_start_ns = 111111111111
        observed_start_ns = 999999999999

        port = NodePluginRuntimePort(
            plugin_id="owner-a",
            websocket=_Websocket(),
            config_getter=lambda: {},
            permissions=("runtime.workspace", "runtime.artifact.download", "runtime.service"),
            capabilities=("workspace", "artifact.download", "service.managed"),
            root=tmp_path,
            euid_getter=lambda: 1000,
            process_identity_reader=lambda pid: observed_start_ns if pid == unrelated.pid else None,
            pid_alive_checker=lambda pid: pid == unrelated.pid,
        )
        try:
            cache_dir = Path(port.ensure_directory("cache", "pkg-pid", "bin"))
            daemon = cache_dir / "daemon"
            daemon.write_bytes(b"#!/bin/sh\nsleep 1\n")
            daemon.chmod(0o755)
            port._service_supervisor._write_state("svc-reused", {
                "service_id": "svc-reused",
                "owner_plugin_id": "owner-a",
                "scope": "cache",
                "resource_id": "pkg-pid",
                "cwd": "bin",
                "working_dir": str(cache_dir),
                "argv": [str(daemon)],
                "binary_sha256": "0" * 64,
                "env": {},
                "env_allowlist": [],
                "run_as_user": "",
                "restart_policy": "never",
                "max_restarts": 0,
                "status": "running",
                "pid": unrelated.pid,
                "process_start_time_ns": fake_recorded_start_ns,
                "restart_count": 0,
            })
            port._service_supervisor._write_pidfile(
                "svc-reused",
                pid=unrelated.pid,
                start_time_ns=fake_recorded_start_ns,
                binary_sha256="0" * 64,
            )

            probed = asyncio.run(port.probe_managed_service("svc-reused"))
            assert probed["running"] is False
            assert probed["pid_reused"] is True
            assert probed["status"] == "failed"

            recovered = asyncio.run(port.recover_managed_services())
            assert recovered == [{"service_id": "svc-reused", "action": "failed", "pid_reused": True}]
            assert unrelated.poll() is None

            # 重新写回 running pidfile 再测 stop 不得向复用 PID 发信号
            port._service_supervisor._write_state("svc-reused", {
                "service_id": "svc-reused",
                "owner_plugin_id": "owner-a",
                "scope": "cache",
                "resource_id": "pkg-pid",
                "cwd": "bin",
                "working_dir": str(cache_dir),
                "argv": [str(daemon)],
                "binary_sha256": "0" * 64,
                "env": {},
                "env_allowlist": [],
                "run_as_user": "",
                "restart_policy": "never",
                "max_restarts": 0,
                "status": "running",
                "pid": unrelated.pid,
                "process_start_time_ns": fake_recorded_start_ns,
                "restart_count": 0,
            })
            port._service_supervisor._write_pidfile(
                "svc-reused",
                pid=unrelated.pid,
                start_time_ns=fake_recorded_start_ns,
                binary_sha256="0" * 64,
            )
            stopped = asyncio.run(port.stop_managed_service("svc-reused"))
            assert stopped["pid_reused"] is True
            assert stopped["signalled"] is False
            assert unrelated.poll() is None
        finally:
            asyncio.run(port.close())
    finally:
        unrelated.terminate()
        unrelated.wait(timeout=5)


def test_system_power_idempotency_cancel_and_command_restriction(tmp_path: Path) -> None:
    """system.power 必须保证幂等去重、可取消及拒绝非 shutdown 任意命令。"""
    executed: list[str] = []

    async def fake_exec(op: str) -> None:
        executed.append(op)

    async def scenario() -> None:
        port = NodePluginRuntimePort(
            plugin_id="owner-a",
            websocket=_Websocket(),
            config_getter=lambda: {},
            permissions=("runtime.system.power",),
            capabilities=("system.power",),
            root=tmp_path,
            power_executor=fake_exec,
        )
        try:
            with pytest.raises(PermissionError):
                await port.shutdown_system(idempotency_key="bad-1", operation="reboot")
            with pytest.raises(PermissionError):
                await port.shutdown_system(idempotency_key="bad-2", operation="rm -rf /")

            first = await port.shutdown_system(idempotency_key="idem-once", delay_seconds=0)
            assert first["deduplicated"] is False
            second = await port.shutdown_system(idempotency_key="idem-once", delay_seconds=0)
            assert second["deduplicated"] is True
            assert executed == ["shutdown"]

            # 重建 Port 实例后仍应记住历史幂等键
            port2 = NodePluginRuntimePort(
                plugin_id="owner-a",
                websocket=_Websocket(),
                config_getter=lambda: {},
                permissions=("runtime.system.power",),
                capabilities=("system.power",),
                root=tmp_path,
                power_executor=fake_exec,
            )
            try:
                replay = await port2.shutdown_system(idempotency_key="idem-once", delay_seconds=0)
                assert replay["deduplicated"] is True
                assert executed == ["shutdown"]

                sched = await port2.shutdown_system(idempotency_key="idem-delay", delay_seconds=60)
                assert sched["status"] == "scheduled"
                with pytest.raises(RuntimeError, match="待执行"):
                    await port2.shutdown_system(idempotency_key="idem-other", delay_seconds=10)
                cancelled = await port2.cancel_system_shutdown(idempotency_key="idem-delay")
                assert cancelled["cancelled"] is True
                cancelled_again = await port2.cancel_system_shutdown(idempotency_key="idem-delay")
                assert cancelled_again["cancelled"] is False
                assert cancelled_again["already_cancelled"] is True
                assert executed == ["shutdown"]
            finally:
                await port2.close()
        finally:
            await port.close()

    asyncio.run(scenario())


def test_unauthorized_plugin_and_wildcard_permissions_are_rejected(tmp_path: Path) -> None:
    """缺少精确权限或未声明能力的插件必须在加载和调用阶段 fail closed。"""
    for cap, perm in (
        ("device.access", "runtime.device.access"),
        ("service.managed", "runtime.service"),
        ("system.power", "runtime.system.power"),
    ):
        with pytest.raises(PermissionError, match=perm):
            validate_runtime_capabilities((cap,), ("*",))
        with pytest.raises(PermissionError, match=perm):
            validate_runtime_capabilities((cap,), ("runtime.*",))
        with pytest.raises(PermissionError, match=perm):
            validate_runtime_capabilities((cap,), ("runtime.workspace",))

    with pytest.raises(PermissionError, match="runtime.device.read"):
        validate_runtime_capabilities(("device.enumerate",), ("runtime.workspace",))

    port = NodePluginRuntimePort(
        plugin_id="unprivileged",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.workspace",),
        capabilities=("workspace",),
        root=tmp_path,
    )
    try:
        with pytest.raises(PermissionError):
            asyncio.run(port.enumerate_devices())
        with pytest.raises(PermissionError):
            asyncio.run(port.grant_device_access(vendor_id="0764", product_id="0501"))
        with pytest.raises(PermissionError):
            asyncio.run(port.start_managed_service(
                service_id="s1",
                scope="workspace",
                resource_id="w1",
                argv=("/bin/true",),
                env={},
                env_allowlist=(),
            ))
        with pytest.raises(PermissionError):
            asyncio.run(port.shutdown_system(idempotency_key="k1"))
    finally:
        asyncio.run(port.close())


def test_workspace_text_security_boundaries(tmp_path: Path) -> None:
    """workspace read_text/write_text 必须拒绝非法权限位、路径穿越、符号链接逃逸、超限内容与未授权插件。"""
    port = NodePluginRuntimePort(
        plugin_id="owner-a",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.workspace",),
        capabilities=("workspace",),
        root=tmp_path / "runtime",
    )
    try:
        # 1. 非法权限位拒绝
        for bad_mode in (0o755, 0o666, 0o777, 0o700, True, "0640"):
            with pytest.raises(ValueError):
                port.write_text("workload", "job-1", "bad.conf", "data", mode=bad_mode)  # type: ignore[arg-type]

        # 2. 非字符串内容及超 1 MiB 写入拒绝（含多字节 UTF-8）
        for bad_content in (b"bytes", 123, {"k": "v"}):
            with pytest.raises(ValueError):
                port.write_text("workload", "job-1", "bad_type.conf", bad_content)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            port.write_text("workload", "job-1", "too_big.conf", "a" * (1024 * 1024 + 1))
        with pytest.raises(ValueError):
            # 中文每字符 3 字节，349526 * 3 = 1048578 > 1048576
            port.write_text("workload", "job-1", "too_big_utf8.conf", "中" * 349_526)

        # 3. 磁盘超 1 MiB 文件读取拒绝
        oversized = Path(port.resolve_path("workload", "job-1", "oversized.txt"))
        oversized.parent.mkdir(parents=True, exist_ok=True)
        oversized.write_bytes(b"x" * (1024 * 1024 + 1))
        with pytest.raises(ValueError):
            port.read_text("workload", "job-1", "oversized.txt")

        # 4. 路径穿越与空相对路径拒绝
        for bad_path in ("../escape.txt", "../../etc/passwd", "/etc/passwd"):
            with pytest.raises(SecurityError):
                port.read_text("workload", "job-1", bad_path)
            with pytest.raises(SecurityError):
                port.write_text("workload", "job-1", bad_path, "evil")
        with pytest.raises(ValueError):
            port.read_text("workload", "job-1", "")
        with pytest.raises(ValueError):
            port.write_text("workload", "job-1", "", "evil")

        # 5. 符号链接逃逸拒绝（外部文件、外部目录、同 owner 跨资源、同资源内符号链接）
        outside_file = tmp_path / "outside.txt"
        outside_file.write_text("secret", encoding="utf-8")
        outside_dir = tmp_path / "outside_dir"
        outside_dir.mkdir()
        (outside_dir / "inner.txt").write_text("secret-dir", encoding="utf-8")

        port.write_text("workload", "job-2", "other.txt", "other-secret")
        port.write_text("workload", "job-1", "real.txt", "original")
        job1_dir = Path(port.resolve_path("workload", "job-1", ""))
        (job1_dir / "link_outside.txt").symlink_to(outside_file)
        (job1_dir / "link_outside_dir").symlink_to(outside_dir)
        (job1_dir / "link_other_job.txt").symlink_to(Path(port.resolve_path("workload", "job-2", "other.txt")))
        (job1_dir / "link_inside.txt").symlink_to(job1_dir / "real.txt")

        for symlink_rel in (
            "link_outside.txt",
            "link_outside_dir/inner.txt",
            "link_other_job.txt",
            "link_inside.txt",
        ):
            with pytest.raises(SecurityError):
                port.read_text("workload", "job-1", symlink_rel)
            with pytest.raises(SecurityError):
                port.write_text("workload", "job-1", symlink_rel, "overwritten")
        assert outside_file.read_text(encoding="utf-8") == "secret"
        assert port.read_text("workload", "job-2", "other.txt") == "other-secret"
        assert port.read_text("workload", "job-1", "real.txt") == "original"
    finally:
        asyncio.run(port.close())

    # 6. 有权限但未声明 workspace 能力、以及无 runtime.workspace 权限的插件必须拒绝
    no_cap_port = NodePluginRuntimePort(
        plugin_id="no-workspace-cap",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.workspace",),
        capabilities=(),
        root=tmp_path / "runtime",
    )
    no_perm_port = NodePluginRuntimePort(
        plugin_id="no-workspace-perm",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.device.read",),
        capabilities=("device.enumerate",),
        root=tmp_path / "runtime",
    )
    try:
        for denied_port in (no_cap_port, no_perm_port):
            with pytest.raises(PermissionError):
                denied_port.write_text("workload", "job-1", "a.txt", "blocked")
            with pytest.raises(PermissionError):
                denied_port.read_text("workload", "job-1", "a.txt")
    finally:
        asyncio.run(no_cap_port.close())
        asyncio.run(no_perm_port.close())


def test_system_power_send_wol_security_boundaries(tmp_path: Path) -> None:
    """system.power send_wol 必须强制权限/能力/开关门控及 MAC/IPv4/端口严格校验。"""
    sent_calls: list[tuple[bytes, str, int]] = []

    def _recording_sender(packet: bytes, address: str, port_num: int) -> int:
        sent_calls.append((packet, address, port_num))
        return len(packet)

    # 1. 缺少权限或未声明能力时拒绝
    no_perm_port = NodePluginRuntimePort(
        plugin_id="no-power-perm",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.workspace",),
        capabilities=("workspace",),
        root=tmp_path / "rt-no-perm",
        wol_sender=_recording_sender,
    )
    no_cap_port = NodePluginRuntimePort(
        plugin_id="no-power-cap",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.system.power",),
        capabilities=(),
        root=tmp_path / "rt-no-cap",
        wol_sender=_recording_sender,
    )
    disabled_policy_port = NodePluginRuntimePort(
        plugin_id="policy-disabled",
        websocket=_Websocket(),
        config_getter=lambda: {"plugin_runtime": {"allow_system_power": False}},
        permissions=("runtime.system.power",),
        capabilities=("system.power",),
        root=tmp_path / "rt-disabled",
        wol_sender=_recording_sender,
    )
    try:
        for denied in (no_perm_port, no_cap_port, disabled_policy_port):
            with pytest.raises(PermissionError):
                asyncio.run(denied.send_wol_magic_packet(mac_address="AA:BB:CC:DD:EE:FF"))
    finally:
        asyncio.run(no_perm_port.close())
        asyncio.run(no_cap_port.close())
        asyncio.run(disabled_policy_port.close())

    # 2. 非法 MAC、全 0 MAC、非法 IPv4、非 {7, 9} 端口全部拒绝且不得触发送包
    port = NodePluginRuntimePort(
        plugin_id="wol-sec",
        websocket=_Websocket(),
        config_getter=lambda: {},
        permissions=("runtime.system.power",),
        capabilities=("system.power",),
        root=tmp_path / "rt-sec",
        wol_sender=_recording_sender,
    )
    try:
        for bad_mac in (
            "00:00:00:00:00:00",
            "00-00-00-00-00-00",
            "AA:BB-CC:DD:EE:FF",
            "AABBCCDDEEFF",
            "AA:BB:CC:DD:EE",
            "AA:BB:CC:DD:EE:FF:00",
            "GG:BB:CC:DD:EE:FF",
            "",
            123,
        ):
            with pytest.raises(ValueError):
                asyncio.run(port.send_wol_magic_packet(mac_address=bad_mac))  # type: ignore[arg-type]

        for bad_addr in (
            "",
            "2001:db8::1",
            "broadcast.local",
            "192.168.1.0/24",
            "256.256.256.256",
            123,
        ):
            with pytest.raises(ValueError):
                asyncio.run(port.send_wol_magic_packet(
                    mac_address="AA:BB:CC:DD:EE:FF",
                    broadcast_address=bad_addr,  # type: ignore[arg-type]
                ))

        for bad_port in (0, 1, 8, 22, 80, 623, 65535, True, "9"):
            with pytest.raises(ValueError):
                asyncio.run(port.send_wol_magic_packet(
                    mac_address="AA:BB:CC:DD:EE:FF",
                    port=bad_port,  # type: ignore[arg-type]
                ))
    finally:
        asyncio.run(port.close())

    assert sent_calls == []
