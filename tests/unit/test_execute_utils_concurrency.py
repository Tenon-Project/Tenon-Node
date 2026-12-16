"""节点端命令执行 utils 回归测试。

覆盖本轮修复：
1. 并发命令数上限的 TOCTOU（检查与登记在同一锁内，不突破 MAX_CONCURRENT_COMMANDS）。
2. abort_command 通过进程组清理子进程（start_new_session=True + killpg）。
3. close() 关闭时杀整个进程组，避免孤儿。
"""
from __future__ import annotations

import asyncio
import os
import signal
import subprocess
import threading
import time
import unittest
from unittest import mock

from utils import executeUtils


def _build_utils(command_policy=None):
    """在 running event loop 内构造 executeUtils（其 __init__ 需要 loop）。"""
    ws = mock.Mock()
    ws.websocket_send_json = mock.Mock()
    loop = asyncio.new_event_loop()

    async def _build():
        return executeUtils.executeUtils(ws, command_policy=command_policy or {"strict": False})

    utils = loop.run_until_complete(_build())
    # 关闭后台调度器，避免测试间泄漏
    try:
        utils._executeUtils__scheduler.shutdown(wait=False)  # noqa: SLF001
    except Exception:
        pass
    return utils, loop


class TestExecuteUtilsConcurrency(unittest.TestCase):
    """并发上限与 TOCTOU 防护。"""

    def test_max_concurrent_limit_enforced(self):
        """超过 MAX_CONCURRENT_COMMANDS 的请求应被拒绝（发送 -127 stop）。"""
        import uuid as _uuid
        utils, loop = _build_utils()
        sent_actions = []
        utils._executeUtils__send_websocket_action = lambda action, payload=None, force=False: sent_actions.append((action, payload))  # noqa: SLF001
        # 占满并发槽（用一个永不返回的假 Popen）
        for i in range(executeUtils.MAX_CONCURRENT_COMMANDS):
            fake = mock.Mock()
            fake.poll.return_value = None
            fake.pid = os.getpid()
            utils._executeUtils__process_list[str(_uuid.uuid4())] = fake  # noqa: SLF001
        # 再提交一个应被拒绝（合法 UUID）
        new_uuid = str(_uuid.uuid4())
        utils.executeShellCommand(new_uuid, None, "echo hi", request_id="r")
        # 应触发 -127 拒绝
        rejected = [a for a, p in sent_actions if a == "execute:stop" and p and p.get("code") == -127]
        self.assertTrue(rejected, "超过并发上限应返回 -127 拒绝")
        # 不应登记新进程
        self.assertNotIn(new_uuid, utils._executeUtils__process_list)  # noqa: SLF001
        loop.close()

    def test_concurrency_check_and_register_atomic(self):
        """并发槽检查通过后，request_id 应在同一锁内登记（避免 TOCTOU 间隙）。"""
        import uuid as _uuid
        utils, loop = _build_utils()
        utils._executeUtils__send_websocket_action = lambda action, payload=None, force=False: None  # noqa: SLF001
        # 用 mock 拦截 __run_shell，验证登记发生在调用前
        with mock.patch.object(executeUtils.executeUtils, "_executeUtils__run_shell", create=True) as mock_run:
            # 留一个空槽
            self.assertEqual(len(utils._executeUtils__process_list), 0)  # noqa: SLF001
            exec_uuid = str(_uuid.uuid4())
            utils.executeShellCommand(exec_uuid, None, "echo hi", request_id="req-1")
            # request_id 已登记
            self.assertEqual(utils._executeUtils__request_id.get(exec_uuid), "req-1")  # noqa: SLF001
        loop.close()


class TestExecuteUtilsProcessGroup(unittest.TestCase):
    """进程组清理（abort / close 杀整个进程组）。"""

    def test_popen_uses_start_new_session(self):
        """__run_shell 启动子进程时应设置 start_new_session=True。"""
        captured_kwargs = {}

        class FakePopen:
            def __init__(self, *args, **kwargs):
                captured_kwargs.update(kwargs)
                self.pid = os.getpid()
                self.stdout = mock.Mock()
                self.stderr = mock.Mock()
                self.poll = mock.Mock(return_value=0)
                self.returncode = 0
                self.wait = mock.Mock()

        utils, loop = _build_utils()
        utils._executeUtils__send_websocket_action = lambda *a, **k: None  # noqa: SLF001

        with mock.patch("utils.executeUtils.subprocess.Popen", FakePopen):
            try:
                utils._executeUtils__run_shell("echo hi", "pg-uuid", None, ["echo", "hi"])  # noqa: SLF001
            except Exception:
                pass
        self.assertTrue(captured_kwargs.get("start_new_session", False),
                        "子进程应使用 start_new_session=True 以支持进程组清理")
        loop.close()

    def test_abort_kills_process_group(self):
        """abort_command 应通过 killpg 杀整个进程组。"""
        utils, loop = _build_utils()
        utils._executeUtils__send_websocket_action = lambda *a, **k: None  # noqa: SLF001

        fake_proc = mock.Mock()
        # 用不存在的 PID：Windows 分支会按 pid 解析真实进程树，不能用测试进程自身。
        fake_proc.pid = 999_999
        fake_proc.poll.return_value = None
        fake_proc.wait = mock.Mock()  # 立即返回，不触发 SIGKILL
        utils._executeUtils__process_list["abort-uuid"] = fake_proc  # noqa: SLF001
        utils._executeUtils__request_id["abort-uuid"] = "r"  # noqa: SLF001

        if os.name == "nt":
            utils.abort_command("abort-uuid")
            self.assertTrue(
                fake_proc.terminate.called or fake_proc.kill.called,
                "Windows 下 abort 应终止子进程",
            )
            loop.close()
            return

        killed_signals = []
        with mock.patch("utils.executeUtils.os.getpgid", return_value=999), \
             mock.patch("utils.executeUtils.os.killpg", side_effect=lambda *a: killed_signals.append(a)) as mock_killpg, \
             mock.patch("utils.executeUtils.signal.SIGTERM", -15), \
             mock.patch("utils.executeUtils.signal.SIGKILL", -9):
            utils.abort_command("abort-uuid")
        # 应至少调用过 killpg（SIGTERM）
        self.assertTrue(mock_killpg.called, "abort 应通过 killpg 杀进程组")
        self.assertTrue(any(args[1] == -15 for args in killed_signals),
                        f"应先发 SIGTERM 给进程组，实际: {killed_signals}")
        loop.close()

    def test_abort_timeout_force_kills_on_windows(self):
        """Windows 无 SIGKILL：超时强制结束必须走 kill()，不能因取常量抛 AttributeError。"""
        utils, loop = _build_utils()
        sent_actions = []
        utils._executeUtils__send_websocket_action = (  # noqa: SLF001
            lambda action, payload=None, force=False: sent_actions.append((action, payload))
        )

        fake_proc = mock.Mock()
        # 不存在的 PID：psutil 查不到进程，走 terminate/kill 回退，不会波及测试进程。
        fake_proc.pid = 999_999
        fake_proc.poll.return_value = None
        fake_proc.wait = mock.Mock(side_effect=subprocess.TimeoutExpired("cmd", 2))
        utils._executeUtils__process_list["win-abort-uuid"] = fake_proc  # noqa: SLF001
        utils._executeUtils__request_id["win-abort-uuid"] = "r"  # noqa: SLF001

        with mock.patch("utils.executeUtils.sys.platform", "win32"):
            utils.abort_command("win-abort-uuid")

        self.assertTrue(fake_proc.terminate.called, "Windows 中止应先 terminate")
        self.assertTrue(fake_proc.kill.called, "超时后必须强制 kill")
        self.assertTrue(
            any(action == "execute:stop" for action, _payload in sent_actions),
            "强制结束后仍必须回传 execute:stop",
        )
        loop.close()


if __name__ == "__main__":
    unittest.main()
