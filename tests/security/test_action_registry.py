import unittest

from node_agent.cli.shared import PROTOCOL_VERSION
from node_agent.protocol.actions import get_all_actions, needs_signature


class ActionRegistryTests(unittest.TestCase):
    def test_critical_actions_are_declared(self):
        self.assertTrue(needs_signature("execute:run_shell"))
        self.assertTrue(needs_signature("terminal:input"))
        self.assertTrue(needs_signature("docker:container:list"))
        self.assertTrue(needs_signature("docker:container:start"))
        self.assertTrue(needs_signature("process_list:start"))
        self.assertTrue(needs_signature("process_list:stop"))
        self.assertTrue(needs_signature("process_list:kill"))
        self.assertTrue(needs_signature("drift:collect_probe"))

    def test_public_actions_have_valid_protocol_version(self):
        for spec in get_all_actions().values():
            self.assertGreaterEqual(spec.protocol_version, 1)
            self.assertLessEqual(spec.protocol_version, PROTOCOL_VERSION)


class DockerReadActionSignatureTests(unittest.TestCase):
    """节点侧派发前必须认得出每一条 Docker 动作。

    ``dispatch`` 用 ``action.startswith("docker:")`` 兜底分派，因此漏注册的
    Docker 动作仍会执行，但 ``needs_signature`` 返回 False —— 等于这条动作
    完全不校验 HMAC。这里逐条钉住 Panel 侧允许的读操作，防止再漏。
    """

    READ_ACTIONS = (
        "docker:system:info",
        "docker:system:version",
        "docker:system:df",
        "docker:image:list",
        "docker:image:inspect",
        "docker:image:history",
        "docker:container:list",
        "docker:container:inspect",
        "docker:container:stats",
        "docker:container:logs",
        "docker:network:list",
        "docker:network:inspect",
        "docker:volume:list",
        "docker:volume:inspect",
        "docker:compose:list",
        "docker:compose:ps",
        "docker:compose:logs",
        "docker:compose:config",
        "docker:config:get",
        "docker:config:validate",
    )

    def test_every_docker_read_action_is_registered(self):
        registered = get_all_actions()
        missing = [action for action in self.READ_ACTIONS if action not in registered]
        self.assertEqual(missing, [], f"未注册的 Docker 读动作会在节点侧跳过验签: {missing}")

    def test_every_docker_read_action_requires_a_signature(self):
        unsigned = [action for action in self.READ_ACTIONS if not needs_signature(action)]
        self.assertEqual(unsigned, [], f"这些 Docker 读动作未要求签名: {unsigned}")

    def test_docker_read_actions_are_panel_to_node(self):
        registered = get_all_actions()
        wrong = [
            action for action in self.READ_ACTIONS
            if action in registered and registered[action].direction != "panel_to_node"
        ]
        self.assertEqual(wrong, [], f"方向声明错误的 Docker 读动作: {wrong}")

    def test_every_registered_docker_action_requires_a_signature(self):
        """所有 docker:* 动作都必须是 critical，没有例外。"""
        unsigned = [
            name for name in get_all_actions()
            if name.startswith("docker:") and not needs_signature(name)
        ]
        self.assertEqual(unsigned, [], f"未要求签名的 Docker 动作: {unsigned}")


if __name__ == "__main__":
    unittest.main()
