"""Unit tests for node_agent.protocol.actions — action registry."""
from __future__ import annotations

import unittest

from node_agent.protocol.actions import (
    ActionSpec,
    _ACTIONS,
    get_all_actions,
    needs_signature,
    register,
)


class TestActionSpec(unittest.TestCase):
    def test_frozen_dataclass(self):
        spec = ActionSpec(action="test:action", direction="panel_to_node")
        with self.assertRaises(AttributeError):
            spec.action = "changed"

    def test_default_values(self):
        spec = ActionSpec(action="test:action", direction="node_to_panel")
        self.assertFalse(spec.critical)
        self.assertEqual(spec.protocol_version, 1)
        self.assertEqual(spec.visibility, "public_protocol")
        self.assertEqual(spec.safe_flag, "")


class TestActionRegistry(unittest.TestCase):
    def test_known_critical_actions_are_critical(self):
        critical_actions = [
            "node:close",
            "node:init_config",
            "execute:run_shell",
            "terminal:create_session",
            "terminal:close_session",
            "terminal:input",
            "terminal:resize",
            "process_list:start",
            "process_list:stop",
            "process_list:kill",
            "task:add",
            "task:remove",
            "task:reload",
            "download_file:add_tasks",
            "file:deploy_bundle",
            "file:deploy_bundle_complete",
            "node:upload_mig_inventory",
            "drift:collect_probe",
            "node:upgrade",
        ]
        for action in critical_actions:
            with self.subTest(action=action):
                self.assertTrue(
                    needs_signature(action),
                    f"{action} should require signature",
                )

    def test_non_critical_actions_do_not_need_signature(self):
        non_critical = [
            "node:heartbeat",
            "node:upload_running_data",
            "terminal:output",
            "terminal:return_session",
            "process_list:show",
            "execute:output",
            "execute:stdout_chunk",
            "file:deploy_bundle_progress",
            "drift:probe_result",
            "error:action_failed",
            "panel:upgrade_started",
            "panel:upgrade_progress",
            "panel:upgrade_completed",
            "panel:upgrade_failed",
        ]
        for action in non_critical:
            with self.subTest(action=action):
                self.assertFalse(
                    needs_signature(action),
                    f"{action} should NOT require signature",
                )

    def test_plugin_actions_need_signature(self):
        self.assertTrue(needs_signature("plugin:my_plugin:some_action"))

    def test_panel_managed_plugin_sync_actions(self):
        """节点插件安装只能经签名的通用同步动作触发。"""
        all_actions = get_all_actions()
        sync_spec = all_actions["plugin:sync"]
        result_spec = all_actions["plugin:sync:result"]

        self.assertEqual(sync_spec.direction, "panel_to_node")
        self.assertEqual(sync_spec.safe_flag, "load_plugins")
        self.assertTrue(sync_spec.critical)
        self.assertEqual(sync_spec.protocol_version, 9)
        self.assertEqual(result_spec.direction, "node_to_panel")
        self.assertTrue(result_spec.critical)
        self.assertEqual(result_spec.protocol_version, 9)

    def test_unknown_action_does_not_need_signature(self):
        self.assertFalse(needs_signature("unknown:action"))

    def test_get_all_actions_returns_copy(self):
        all_actions = get_all_actions()
        self.assertIsInstance(all_actions, dict)
        self.assertIn("node:close", all_actions)
        # Modifying the copy should not affect the registry
        all_actions.pop("node:close")
        self.assertIn("node:close", get_all_actions())

    def test_registered_actions_have_correct_directions(self):
        all_actions = get_all_actions()
        self.assertEqual(all_actions["node:close"].direction, "panel_to_node")
        self.assertEqual(all_actions["node:heartbeat"].direction, "node_to_panel")
        self.assertEqual(all_actions["execute:stop"].direction, "bidirectional")
        self.assertEqual(all_actions["execute:stdout_chunk"].direction, "node_to_panel")
        self.assertEqual(all_actions["file:deploy_bundle"].direction, "panel_to_node")
        self.assertEqual(all_actions["file:deploy_bundle_progress"].direction, "node_to_panel")
        self.assertEqual(all_actions["file:deploy_bundle_complete"].direction, "node_to_panel")
        self.assertEqual(all_actions["drift:collect_probe"].direction, "panel_to_node")
        self.assertEqual(all_actions["drift:probe_result"].direction, "node_to_panel")
        self.assertEqual(all_actions["node:upload_mig_inventory"].direction, "node_to_panel")
        self.assertEqual(all_actions["error:action_failed"].direction, "node_to_panel")
        self.assertEqual(all_actions["node:upgrade"].direction, "panel_to_node")
        self.assertEqual(all_actions["panel:upgrade_started"].direction, "node_to_panel")

    def test_mig_inventory_action_is_signed_static_inventory_upload(self):
        all_actions = get_all_actions()
        spec = all_actions["node:upload_mig_inventory"]
        self.assertEqual(spec.direction, "node_to_panel")
        self.assertEqual(spec.protocol_version, 4)
        self.assertTrue(spec.critical)
        self.assertEqual(spec.safe_flag, "")
        self.assertTrue(needs_signature("node:upload_mig_inventory"))

    def test_docker_actions_are_critical(self):
        docker_actions = [
            "docker:image:pull",
            "docker:image:build",
            "docker:container:create",
            "docker:container:list",
            "docker:container:start",
            "docker:workspace:remove",
            "docker:network:create",
            "docker:volume:create",
            "docker:config:update",
            "docker:config:get",
            "docker:config:validate",
            "docker:compose:save",
            "docker:compose:list",
            "docker:compose:ps",
            "docker:compose:logs",
            "docker:compose:config",
        ]
        for action in docker_actions:
            with self.subTest(action=action):
                self.assertTrue(needs_signature(action))

    def test_file_manager_actions_are_critical(self):
        fm_actions = [
            "file_manager:list",
            "file_manager:read",
            "file_manager:write",
            "file_manager:mkdir",
            "file_manager:delete",
            "file_manager:rename",
            "file_manager:chmod",
            "file_manager:upload",
        ]
        for action in fm_actions:
            with self.subTest(action=action):
                self.assertTrue(needs_signature(action))

    def test_duplicate_registration_raises(self):
        with self.assertRaises(ValueError):
            register(ActionSpec(action="node:close", direction="panel_to_node"))


class TestActionSpecSafeFlag(unittest.TestCase):
    def test_execute_command_flag(self):
        all_actions = get_all_actions()
        self.assertEqual(all_actions["execute:run_shell"].safe_flag, "execute_command")

    def test_connect_terminal_flag(self):
        all_actions = get_all_actions()
        for action_name in ("terminal:create_session", "terminal:close_session", "terminal:input", "terminal:resize"):
            self.assertEqual(all_actions[action_name].safe_flag, "connect_terminal")

    def test_docker_manager_flag(self):
        all_actions = get_all_actions()
        self.assertEqual(all_actions["docker:image:pull"].safe_flag, "docker_manager")
        self.assertEqual(all_actions["docker:image:build"].safe_flag, "docker_manager")

    def test_deploy_bundle_flags(self):
        all_actions = get_all_actions()
        self.assertEqual(all_actions["file:deploy_bundle"].safe_flag, "download_file")
        self.assertEqual(all_actions["file:deploy_bundle_complete"].safe_flag, "download_file")

    def test_node_upgrade_flag(self):
        all_actions = get_all_actions()
        self.assertEqual(all_actions["node:upgrade"].safe_flag, "node_upgrade")


if __name__ == "__main__":
    unittest.main()
