"""GPU 健康采集的命令执行安全回归。

``nvidia-smi`` 查询必须始终使用固定 argv：任何来自面板或配置的字符串都
不得进入 argv，也不得经由 Shell 解释。本文件同时锁定“未安装驱动时不执行
任何命令”这一无副作用前提。
"""
from __future__ import annotations

import unittest
from collections.abc import Sequence
from unittest.mock import patch

from node_agent.services.gpu_health import _default_runner, collect_gpu_health


class GpuHealthCommandSecurityTest(unittest.TestCase):
    """验证采集器不存在命令注入面。"""

    def _identity(self) -> str:
        return "0, GPU-aaa, NVIDIA H100, 00000000:17:00.0, 165, 550.54.15"

    def test_every_command_is_a_fixed_argv_starting_with_nvidia_smi(self) -> None:
        """所有查询都必须以 nvidia-smi 起始且不含 Shell 元字符。"""
        calls: list[tuple[str, ...]] = []

        def runner(argv: Sequence[str]) -> str:
            calls.append(tuple(argv))
            return self._identity()

        collect_gpu_health(runner=runner, resolver=lambda _name: "/usr/bin/nvidia-smi")

        self.assertTrue(calls)
        for argv in calls:
            self.assertEqual(argv[0], "nvidia-smi")
            joined = " ".join(argv)
            for metacharacter in (";", "|", "&", "`", "$", "\n", ">", "<"):
                self.assertNotIn(metacharacter, joined)

    def test_query_argument_sets_are_exactly_the_expected_whitelist(self) -> None:
        """argv 必须来自固定白名单，不允许出现任何未预期的子命令。"""
        calls: list[tuple[str, ...]] = []

        def runner(argv: Sequence[str]) -> str:
            calls.append(tuple(argv))
            return self._identity()

        collect_gpu_health(runner=runner, resolver=lambda _name: "/usr/bin/nvidia-smi")

        allowed_subcommands = {"--format=csv,noheader,nounits", "topo", "-m", "nvlink", "--status"}
        for argv in calls:
            for token in argv[1:]:
                self.assertTrue(
                    token in allowed_subcommands or token.startswith("--query-gpu="),
                    f"未预期的命令参数: {token}",
                )

    def test_absent_driver_executes_no_command_at_all(self) -> None:
        """未安装 nvidia-smi 时连一次命令都不应执行。"""
        calls: list[tuple[str, ...]] = []

        def runner(argv: Sequence[str]) -> str:
            calls.append(tuple(argv))
            return self._identity()

        report = collect_gpu_health(runner=runner, resolver=lambda _name: None)

        self.assertFalse(report["supported"])
        self.assertEqual(calls, [])

    def test_default_runner_forces_shell_false(self) -> None:
        """默认执行器必须显式关闭 Shell，避免平台差异导致解释执行。"""
        with patch("node_agent.services.gpu_health.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b"ok"
            _default_runner(("nvidia-smi", "--query-gpu=index"))

        self.assertFalse(run.call_args.kwargs["shell"])
        self.assertEqual(run.call_args.kwargs["timeout"], 10)
        self.assertIsNotNone(run.call_args.kwargs["stdin"])

    def test_default_runner_returns_empty_string_on_failure(self) -> None:
        """非零退出码必须退化为空串，而不是抛出或返回部分数据。"""
        with patch("node_agent.services.gpu_health.subprocess.run") as run:
            run.return_value.returncode = 9
            run.return_value.stdout = b"should be ignored"

            self.assertEqual(_default_runner(("nvidia-smi",)), "")

    def test_default_runner_truncates_oversized_output(self) -> None:
        """超大输出必须截断，避免无界内存占用。"""
        with patch("node_agent.services.gpu_health.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b"x" * (512 * 1024)

            self.assertEqual(len(_default_runner(("nvidia-smi",))), 256 * 1024)


if __name__ == "__main__":
    unittest.main()