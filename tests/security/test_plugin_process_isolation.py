"""节点插件工作进程隔离、崩溃恢复与日志回传安全测试。"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

from node_agent.plugins.bundle_installer import NodePluginBundleInstaller
from node_agent.plugins.bundle_trust import canonical_bundle_signature_payload
from node_agent.plugins.worker_process import _WorkerRuntime
from node_agent.protocol.parsers import parse_plugin_sync
from utils.plugin_manager import NodePluginManager


_PRIVATE_KEY = MLDSA87PrivateKey.from_seed_bytes(bytes(range(32)))
_PUBLIC_KEY = base64.b64encode(_PRIVATE_KEY.public_key().public_bytes_raw()).decode("ascii")

pytestmark = pytest.mark.skipif(
    sys.platform == "win32",
    reason="Windows 无节点插件 OS 沙箱，插件运行时按设计不可用",
)


class _Websocket:
    """记录节点插件运行日志和出站动作。"""

    def __init__(self, *, fail_count: int = 0) -> None:
        """初始化消息列表。"""
        self.messages: list[dict[str, object]] = []
        self.fail_count = fail_count

    async def websocket_send_json(self, payload: dict[str, object]) -> None:
        """记录宿主最终允许的消息。"""
        if self.fail_count > 0:
            self.fail_count -= 1
            raise ConnectionError("temporary websocket failure")
        self.messages.append(payload)


def _bundle(handler_source: str) -> bytes:
    """构建一个仅用于通用沙箱测试的签名节点插件包。"""
    manifest = json.dumps({
        "id": "isolation-sample",
        "name": "Isolation Sample",
        "version": "1.0.0",
        "permissions": ["node.action"],
        "node_actions": [{
            "name": "run",
            "handler": "handle_run",
            "direction": "panel_to_node",
            "critical": True,
            "protocol_version": 10,
            "channel": "command",
            "timeout_seconds": 5,
        }],
    }).encode("utf-8")
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for name, content in (
            ("plugin.json", manifest),
            ("handler.py", handler_source.encode("utf-8")),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(content))
    return output.getvalue()


def _signed_payload(bundle: bytes) -> dict[str, object]:
    """签署测试 bundle 身份。"""
    issued_at = int(time.time())
    payload = {
        "plugin_id": "isolation-sample",
        "version": "1.0.0",
        "bundle_url": "https://objects.invalid/isolation.tar.gz",
        "sha256": hashlib.sha256(bundle).hexdigest(),
        "size_bytes": len(bundle),
        "archive_format": "tar.gz",
        "sync_request_id": "2445ac48-69e3-4aa0-8f21-6f666ec0eb99",
        "signature_schema": "tenon.node-plugin-bundle.v2",
        "signature_scheme": "ml-dsa-87",
        "signing_key_id": "test-publisher",
        "bundle_signature": base64.b64encode(bytes(4627)).decode("ascii"),
        "signature_issued_at": issued_at,
        "signature_expires_at": issued_at + 3600,
    }
    parsed = parse_plugin_sync(payload)
    payload["bundle_signature"] = base64.b64encode(
        _PRIVATE_KEY.sign(canonical_bundle_signature_payload(parsed))
    ).decode("ascii")
    return payload


async def _install(
    tmp_path: Path,
    handler_source: str,
    *,
    restart_limit: int = 3,
    log_limit: int = 10,
    websocket_fail_count: int = 0,
) -> tuple[NodePluginManager, _Websocket, dict[str, object]]:
    """安装并启动一个隔离测试插件。"""
    bundle = _bundle(handler_source)
    config = {
        "safe": {"load_plugins": True},
        "plugin_runtime": {
            "trusted_signing_keys": [f"test-publisher:{_PUBLIC_KEY}"],
            "worker_restart_limit": restart_limit,
            "worker_restart_window_seconds": 300,
            "worker_log_lines_per_minute": log_limit,
            "worker_log_line_bytes": 1024,
            "worker_require_os_sandbox": os.name != "nt",
        },
    }
    websocket = _Websocket(fail_count=websocket_fail_count)
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda url, limit: bundle,
    )
    await installer.install(
        parse_plugin_sync(_signed_payload(bundle)),
        manager=manager,
        websocket=websocket,
        config_getter=lambda: config,
    )
    return manager, websocket, config


def _normal_handler(body: str = "return payload") -> str:
    """生成通用插件处理器源码。"""
    return (
        "from utils.plugin_manager import NodePluginBase\n"
        "class IsolationPlugin(NodePluginBase):\n"
        "    async def handle_run(self, payload: dict):\n"
        f"        {body}\n"
    )


def test_plugin_runs_in_distinct_process_and_redacts_logs(tmp_path: Path) -> None:
    """插件代码必须运行在独立 PID，日志回传必须脱敏。"""
    async def run() -> None:
        manager, websocket, _config = await _install(
            tmp_path,
            _normal_handler("print('password=supersecret'); return payload"),
        )
        try:
            plugin = manager.get_plugin("isolation-sample")
            assert plugin is not None
            assert plugin.worker_pid is not None
            assert plugin.worker_pid != os.getpid()
            assert await manager.handle_action("plugin:isolation-sample:run", {"value": 1}) is True
            await asyncio.sleep(0.05)
            runtime_logs = [
                message
                for message in websocket.messages
                if message.get("action") == "plugin:runtime_log"
            ]
            assert runtime_logs
            assert "supersecret" not in json.dumps(runtime_logs, ensure_ascii=False)
            assert "password=***" in json.dumps(runtime_logs, ensure_ascii=False)
        finally:
            manager.unload_plugin("isolation-sample")
            NodePluginManager.reset()

    asyncio.run(run())


def test_plugin_exception_does_not_kill_host_or_worker(tmp_path: Path) -> None:
    """插件业务异常应失败返回，但宿主和工作进程保持可用。"""
    async def run() -> None:
        manager, _websocket, _config = await _install(
            tmp_path,
            _normal_handler("raise RuntimeError('plugin failure')"),
        )
        try:
            plugin = manager.get_plugin("isolation-sample")
            assert plugin is not None
            worker_pid = plugin.worker_pid
            assert await manager.handle_action("plugin:isolation-sample:run", {}) is False
            assert os.getpid() > 0
            assert plugin.worker_pid == worker_pid
        finally:
            manager.unload_plugin("isolation-sample")
            NodePluginManager.reset()

    asyncio.run(run())


def test_undeclared_outbound_action_is_rejected_by_host_proxy(tmp_path: Path) -> None:
    """即使插件进程主动构造 action，宿主仍必须复验 owner 与方向。"""
    async def run() -> None:
        manager, _websocket, _config = await _install(
            tmp_path,
            _normal_handler("await self.send_to_server('undeclared', {}); return payload"),
        )
        try:
            plugin = manager.get_plugin("isolation-sample")
            assert plugin is not None
            worker_pid = plugin.worker_pid
            assert await manager.handle_action("plugin:isolation-sample:run", {}) is False
            assert plugin.worker_pid == worker_pid
        finally:
            manager.unload_plugin("isolation-sample")
            NodePluginManager.reset()

    asyncio.run(run())


@pytest.mark.parametrize("body", [
    "open('/etc/passwd', 'r').read(); return payload",
    "import socket; return payload",
    "import subprocess; return payload",
    "import aiohttp; return payload",
    "return (lambda: None).__globals__",
    "return '{0.__class__.__mro__}'.format(payload)",
    "import random; return random._os",
    "return self.get_system_info()",
])
def test_static_sandbox_rejects_host_escape_primitives(tmp_path: Path, body: str) -> None:
    """文件、网络、进程、反射和旧宿主直连能力必须在加载前拒绝。"""
    async def run() -> None:
        with pytest.raises(PermissionError, match="静态安全检查失败"):
            await _install(tmp_path, _normal_handler(body))
        assert os.getpid() > 0
        NodePluginManager.reset()

    asyncio.run(run())


def test_plugin_log_flood_is_rate_limited_and_host_survives(tmp_path: Path) -> None:
    """插件日志洪泛必须被截断并限流，不得拖垮节点宿主。"""
    async def run() -> None:
        statements = "; ".join(f"print('line-{index}')" for index in range(20))
        manager, websocket, _config = await _install(
            tmp_path,
            _normal_handler(f"{statements}; return payload"),
            log_limit=3,
        )
        try:
            assert await manager.handle_action("plugin:isolation-sample:run", {}) is True
            await asyncio.sleep(0.05)
            logs = [
                message
                for message in websocket.messages
                if message.get("action") == "plugin:runtime_log"
                and message.get("data", {}).get("event") in {"plugin_log", "log_rate_limited"}
            ]
            assert len(logs) <= 4
            assert any(
                message.get("data", {}).get("event") == "log_rate_limited"
                for message in logs
            )
            assert os.getpid() > 0
        finally:
            manager.unload_plugin("isolation-sample")
            NodePluginManager.reset()

    asyncio.run(run())


def test_runtime_logs_retry_after_temporary_websocket_failure(tmp_path: Path) -> None:
    """Panel 暂时不可达时日志应有界暂存，并在后续动作时重试。"""
    async def run() -> None:
        manager, websocket, _config = await _install(
            tmp_path,
            _normal_handler("print('retry-log'); return payload"),
            websocket_fail_count=1,
        )
        try:
            await asyncio.sleep(0.05)
            assert await manager.handle_action("plugin:isolation-sample:run", {}) is True
            await asyncio.sleep(0.1)
            events = [
                message.get("data", {}).get("event")
                for message in websocket.messages
                if message.get("action") == "plugin:runtime_log"
            ]
            assert "started" in events
            assert "plugin_log" in events
        finally:
            manager.unload_plugin("isolation-sample")
            NodePluginManager.reset()

    asyncio.run(run())


@pytest.mark.skipif(os.name == "nt", reason="Windows 无 seccomp/sandbox 实现，按策略拒绝 OS 沙箱")
def test_os_sandbox_blocks_network_and_process_creation() -> None:
    """平台 OS 沙箱必须在语言守卫之外拒绝 socket 和派生进程。"""
    repository_root = Path(__file__).resolve().parents[2]
    script = (
        "import errno,socket,subprocess,sys;"
        f"sys.path.insert(0,{str(repository_root)!r});"
        "from node_agent.plugins.worker_process import _apply_os_sandbox;"
        "backend=_apply_os_sandbox({'require_os_sandbox':True});"
        "blocked=[];"
        "\ntry:\n s=socket.socket(); s.connect(('127.0.0.1',9))\n"
        "except OSError as exc:\n"
        "\n if exc.errno in (errno.EPERM,errno.EACCES): blocked.append('network')\n"
        "try: subprocess.run([sys.executable,'-c','pass'],check=True)\n"
        "except (OSError,subprocess.SubprocessError): blocked.append('process')\n"
        "print(backend+':' + ','.join(blocked))"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", script],
        cwd=str(repository_root),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().endswith("network,process")


def test_worker_runtime_reuses_event_loop_created_before_os_sandbox(monkeypatch) -> None:
    """异步 handler 不得在 seccomp 生效后通过 asyncio.run 新建 self-pipe。"""
    event_loop = asyncio.new_event_loop()
    runtime = object.__new__(_WorkerRuntime)
    runtime._event_loop = event_loop
    runtime._plugin = SimpleNamespace(plugin_id="isolation-sample", permissions=("node.action",))

    async def handler() -> str:
        return "ok"

    monkeypatch.setattr(
        asyncio,
        "run",
        lambda _awaitable: (_ for _ in ()).throw(AssertionError("asyncio.run must not be used")),
    )
    try:
        assert runtime._invoke(handler, None) == "ok"
    finally:
        event_loop.close()


def test_killed_plugin_worker_restarts_without_host_restart(tmp_path: Path) -> None:
    """插件工作进程被杀死后应按策略重启，节点宿主 PID 不变。"""
    async def run() -> None:
        manager, _websocket, _config = await _install(tmp_path, _normal_handler())
        host_pid = os.getpid()
        try:
            plugin = manager.get_plugin("isolation-sample")
            assert plugin is not None and plugin.worker_pid is not None
            old_worker_pid = plugin.worker_pid
            os.kill(old_worker_pid, getattr(signal, "SIGKILL", signal.SIGTERM))
            await asyncio.sleep(0.05)
            assert await manager.handle_action("plugin:isolation-sample:run", {"retry": True}) is True
            assert os.getpid() == host_pid
            assert plugin.worker_pid is not None
            assert plugin.worker_pid != old_worker_pid
        finally:
            manager.unload_plugin("isolation-sample")
            NodePluginManager.reset()

    asyncio.run(run())


def test_repeated_worker_crashes_trigger_quarantine(tmp_path: Path) -> None:
    """连续崩溃达到阈值后必须熔断，避免无限重启消耗资源。"""
    async def run() -> None:
        manager, _websocket, _config = await _install(
            tmp_path,
            _normal_handler(),
            restart_limit=2,
        )
        try:
            plugin = manager.get_plugin("isolation-sample")
            assert plugin is not None and plugin.worker_pid is not None
            os.kill(plugin.worker_pid, getattr(signal, "SIGKILL", signal.SIGTERM))
            await asyncio.sleep(0.05)
            assert await manager.handle_action("plugin:isolation-sample:run", {"attempt": 1}) is True
            assert plugin.worker_pid is not None
            os.kill(plugin.worker_pid, getattr(signal, "SIGKILL", signal.SIGTERM))
            await asyncio.sleep(0.05)
            assert await manager.handle_action("plugin:isolation-sample:run", {"attempt": 2}) is False
            assert plugin.quarantined is True
            assert os.getpid() > 0
        finally:
            manager.unload_plugin("isolation-sample")
            NodePluginManager.reset()

    asyncio.run(run())
