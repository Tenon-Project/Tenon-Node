"""通用 GPU 清单命令回退的安全边界测试。"""
from __future__ import annotations

import unittest
from subprocess import CompletedProcess

from node_agent.services.mig_inventory import collect_static_mig_inventory


class MigInventoryCommandSecurityTests(unittest.TestCase):
    """确保节点标识无法注入固定的只读 GPU 探测命令。"""

    def test_node_uuid_never_enters_nvidia_smi_argv(self):
        commands = []
        accelerator_commands = []

        def run_command(command):
            commands.append(command)
            return CompletedProcess(args=command, returncode=0, stdout="", stderr="")

        def run_accelerator_command(argv):
            accelerator_commands.append(tuple(argv))
            return ""

        collect_static_mig_inventory(
            "node-1; touch /tmp/injected",
            nvml_module=object(),
            nvidia_smi_runner=run_command,
            accelerator_runner=run_accelerator_command,
            timestamp=123,
        )

        self.assertEqual(len(commands), 1)
        self.assertEqual(commands[0][0], "nvidia-smi")
        self.assertNotIn("node-1", " ".join(commands[0]))
        self.assertNotIn("touch", " ".join(commands[0]))

        # 非 NVIDIA 采集器同样只能接收固定 argv，节点标识不得进入任何参数；
        # 注入 runner 也让本用例不依赖宿主机装了什么驱动。
        for argv in accelerator_commands:
            self.assertIsInstance(argv, tuple)
            self.assertNotIn("node-1", " ".join(argv))
            self.assertNotIn("touch", " ".join(argv))


if __name__ == "__main__":
    unittest.main()
