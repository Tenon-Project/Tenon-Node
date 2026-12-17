"""宿主事件循环活性与插件失败错误透传回归测试。

- 缺陷②：长 Invoke（venv prepare）期间，插件经 runtime port 回调宿主执行的
  同步重 IO（GB 级解包 + 全树哈希记账、rmtree、目录遍历）在宿主事件循环
  线程内联执行，循环停摆 → 心跳/遥测停滞 >90s → 网关路由 TTL 过期、
  Panel 误判节点离线。修复后 heavy 方法经 ``asyncio.to_thread`` offload，
  租约获取（有限时自旋等待）同样在线程内执行。
- 缺陷③：进程失败时上层只看到退出码、无 stderr 明细。修复后
  ``run_process`` 返回值携带 ``stderr_tail``（stderr 解码尾部摘要）。
"""
from __future__ import annotations

import asyncio
import sys
import threading
import time
import types
from typing import Any
from pathlib import Path

import pytest

from node_agent.plugins.error_detail import PLUGIN_ERROR_DETAIL_LIMIT
from node_agent.plugins.process_runtime import PluginWorkerSupervisor
from node_agent.plugins.runtime_port import NodePluginRuntimePort
from node_agent.protocol.actions import register_plugin_actions, unregister_plugin_actions


class _FakeWebsocket:
    """记录插件运行时回传消息。"""

    def __init__(self) -> None:
        self.messages: list[dict[str, object]] = []

    async def websocket_send_json(self, payload: dict[str, object]) -> None:
        """记录一条回传消息。"""
        self.messages.append(payload)


class _FakeRuntime:
    """记录 heavy 方法执行线程并可注入阻塞的运行时替身。"""

    def __init__(self, block_seconds: float = 0.25) -> None:
        self.block_seconds = block_seconds
        self.call_threads: dict[str, int] = {}

    def _record(self, name: str) -> None:
        self.call_threads[name] = threading.get_ident()
        time.sleep(self.block_seconds)

    def extract_tar(self, *args: Any, **kwargs: Any) -> None:
        """同步重 IO 替身（记录执行线程并阻塞）。"""
        self._record("extract_tar")

    def extract_zip(self, *args: Any, **kwargs: Any) -> None:
        """同步重 IO 替身。"""
        self._record("extract_zip")

    def remove(self, *args: Any, **kwargs: Any) -> None:
        """同步重 IO 替身。"""
        self._record("remove")

    def move(self, *args: Any, **kwargs: Any) -> None:
        """同步重 IO 替身。"""
        self._record("move")

    def find_directories_containing(self, *args: Any, **kwargs: Any) -> list[str]:
        """同步目录遍历替身。"""
        self._record("find_directories_containing")
        return []

    def find_file_parent_directories(self, *args: Any, **kwargs: Any) -> list[str]:
        """同步目录遍历替身。"""
        self._record("find_file_parent_directories")
        return []

    async def download(self, *args: Any, **kwargs: Any) -> None:
        """异步方法替身（应保持在线程池之外、宿主循环内执行）。"""
        self._record("download")


def _supervisor(runtime: _FakeRuntime) -> types.SimpleNamespace:
    """构造仅提供 _runtime_port 的最小宿主（_invoke_runtime 只读该属性）。"""
    return types.SimpleNamespace(_runtime_port=runtime)


@pytest.mark.parametrize("method", [
    "extract_tar", "extract_zip", "remove", "move",
    "find_directories_containing", "find_file_parent_directories",
])
def test_heavy_runtime_calls_run_off_loop_and_heartbeat_survives(method: str) -> None:
    """heavy 同步方法必须在非宿主循环线程执行，期间心跳任务仍可 tick。"""
    runtime = _FakeRuntime(block_seconds=0.25)
    loop_thread = threading.get_ident()
    ticks = 0

    async def scenario() -> None:
        nonlocal ticks

        async def heartbeat() -> None:
            """模拟心跳任务：每 20ms tick 一次，需要循环存活才能运行。"""
            nonlocal ticks
            while True:
                ticks += 1
                await asyncio.sleep(0.02)

        hb = asyncio.create_task(heartbeat())
        await PluginWorkerSupervisor._invoke_runtime(
            _supervisor(runtime), method, (), {},
        )
        hb.cancel()
        try:
            await hb
        except asyncio.CancelledError:
            pass

    asyncio.run(scenario())

    assert runtime.call_threads.get(method) is not None
    assert runtime.call_threads[method] != loop_thread, (
        f"{method} 仍在宿主事件循环线程内联执行（长操作会停摆心跳）"
    )
    assert ticks >= 5, (
        f"heavy 操作阻塞期间心跳仅 tick {ticks} 次（事件循环被同步占用）"
    )


def test_async_runtime_methods_stay_on_loop() -> None:
    """异步方法（download 等）不应被误挪到线程池，仍在宿主循环执行。"""
    runtime = _FakeRuntime(block_seconds=0.0)
    loop_thread = threading.get_ident()

    async def scenario() -> None:
        await PluginWorkerSupervisor._invoke_runtime(_supervisor(runtime), "download", (), {})

    asyncio.run(scenario())
    assert runtime.call_threads.get("download") == loop_thread


@pytest.fixture
def runtime_port(tmp_path: Path):
    """创建 owner 隔离的通用运行时 Port（与 test_plugin_runtime_port 同构）。"""
    websocket = _FakeWebsocket()
    register_plugin_actions("sample-stderr", ({
        "name": "output",
        "direction": "node_to_panel",
        "protocol_version": 2,
        "channel": "command",
    },))
    port = NodePluginRuntimePort(
        plugin_id="sample-stderr",
        websocket=websocket,
        config_getter=lambda: {"safe": {"trusted_download_hosts": ""}},
        permissions=("runtime.workspace", "runtime.process"),
        capabilities=("workspace", "process.exec"),
        root=tmp_path,
    )
    try:
        yield port, websocket
    finally:
        asyncio.run(port.close())
        unregister_plugin_actions("sample-stderr")


def test_run_process_failure_returns_stderr_tail(runtime_port) -> None:
    """进程非零退出时返回值必须携带 stderr 尾部摘要（失败可定位）。"""
    port, _ = runtime_port

    async def scenario() -> dict[str, object]:
        return await port.run_process(
            workload_id="job-x",
            argv=(sys.executable, "-c", "import sys; sys.stderr.write('boom-to-stderr'); sys.exit(3)"),
            cwd="workspace",
            env={},
            timeout_seconds=30,
            output_action="output",
            output_context={"request_id": "r1", "job_id": "job-x", "phase": "prepare"},
        )

    result = asyncio.run(scenario())
    assert result["exit_code"] == 3
    assert result["timed_out"] is False
    assert "boom-to-stderr" in str(result["stderr_tail"])


def test_run_process_success_has_empty_stderr_tail(runtime_port) -> None:
    """成功进程（无 stderr）的 stderr_tail 为空串，不携带噪声。"""
    port, _ = runtime_port

    async def scenario() -> dict[str, object]:
        return await port.run_process(
            workload_id="job-x",
            argv=(sys.executable, "-c", "print('ok')"),
            cwd="workspace",
            env={},
            timeout_seconds=30,
            output_action="output",
            output_context={"request_id": "r1", "job_id": "job-x", "phase": "prepare"},
        )

    result = asyncio.run(scenario())
    assert result["exit_code"] == 0
    assert result["stderr_tail"] == ""


def test_run_process_stderr_tail_is_bounded(runtime_port) -> None:
    """stderr_tail 长度有界（4096 字符），防止错误串膨胀。"""
    port, _ = runtime_port

    async def scenario() -> dict[str, object]:
        return await port.run_process(
            workload_id="job-x",
            argv=(sys.executable, "-c", "import sys; sys.stderr.write('x'*9999); sys.exit(7)"),
            cwd="workspace",
            env={},
            timeout_seconds=30,
            output_action="output",
            output_context={"request_id": "r1", "job_id": "job-x", "phase": "prepare"},
        )

    result = asyncio.run(scenario())
    assert result["exit_code"] == 7
    assert len(str(result["stderr_tail"])) <= 4096


def test_plugin_error_detail_limit_contract() -> None:
    """插件失败链统一截断上限契约钉住（worker/host/RPC 各层共用）。"""
    assert PLUGIN_ERROR_DETAIL_LIMIT == 8192
