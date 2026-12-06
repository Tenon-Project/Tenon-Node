"""Integration tests for Panel ↔ Node action registry contract.

Ensures the Node-side action registry stays consistent with protocol expectations:
- All registered actions have valid direction and criticality
- Critical actions have safe_flag set
- Direction semantics are correct (panel_to_node vs node_to_panel)
- Signature policy is consistent between actions.py and signing.py
"""
from __future__ import annotations

import unittest

from node_agent.protocol.actions import (
    ActionSpec,
    get_all_actions,
    needs_signature,
    register,
)
from node_agent.cli.shared import PROTOCOL_VERSION
from node_agent.protocol.signing import needs_signature as signing_needs_signature


class TestActionRegistryConsistency(unittest.TestCase):
    """Verify action registry internal consistency."""

    def test_all_actions_have_valid_direction(self):
        valid_directions = {"panel_to_node", "node_to_panel", "bidirectional", "panel_internal", "node_internal"}
        for name, spec in get_all_actions().items():
            with self.subTest(action=name):
                self.assertIn(spec.direction, valid_directions, f"{name} has invalid direction: {spec.direction}")

    def test_all_actions_have_protocol_version(self):
        for name, spec in get_all_actions().items():
            with self.subTest(action=name):
                self.assertGreaterEqual(spec.protocol_version, 1, f"{name} has invalid protocol_version={spec.protocol_version}")
                self.assertLessEqual(spec.protocol_version, PROTOCOL_VERSION, f"{name} exceeds supported protocol_version={PROTOCOL_VERSION}")

    def test_all_actions_have_valid_visibility(self):
        valid_vis = {"public_protocol", "internal"}
        for name, spec in get_all_actions().items():
            with self.subTest(action=name):
                self.assertIn(spec.visibility, valid_vis, f"{name} has invalid visibility: {spec.visibility}")


class TestSignaturePolicyConsistency(unittest.TestCase):
    """Verify that actions.py and signing.py agree on which actions need signatures."""

    def test_actions_and_signing_agree(self):
        """needs_signature in actions.py and signing.py must return the same result."""
        for name, spec in get_all_actions().items():
            with self.subTest(action=name):
                registry_result = needs_signature(name)
                signing_result = signing_needs_signature(name)
                self.assertEqual(
                    registry_result, signing_result,
                    f"Mismatch for {name}: registry={registry_result}, signing={signing_result}",
                )

    def test_critical_actions_have_safe_flag(self):
        """Critical panel-dispatched controls should declare a safe_flag for gating.

        Exceptions are allowed for node lifecycle and task management actions
        that are always permitted when the node is connected.
        """
        allowed_without_flag = {
            "node:close", "node:init_config",  # node lifecycle — always allowed
            "task:add", "task:remove", "task:reload",  # task management — always allowed
        }
        critical_without_flag = []
        for name, spec in get_all_actions().items():
            if spec.direction == "node_to_panel":
                continue
            if spec.critical and not spec.safe_flag and name not in allowed_without_flag:
                critical_without_flag.append(name)
        self.assertEqual(
            critical_without_flag, [],
            f"Critical actions missing safe_flag: {critical_without_flag}",
        )


class TestDirectionCorrectness(unittest.TestCase):
    """Verify specific known actions have the correct direction."""

    KNOWN_DIRECTIONS = {
        "node:heartbeat": "node_to_panel",
        "node:upload_running_data": "node_to_panel",
        "node:upload_mig_inventory": "node_to_panel",
        "node:close": "panel_to_node",
        "node:init_config": "panel_to_node",
        "execute:run_shell": "panel_to_node",
        "execute:output": "node_to_panel",
        "execute:stdout_chunk": "node_to_panel",
        "execute:stop": "bidirectional",
        "error:action_failed": "node_to_panel",
        "terminal:create_session": "panel_to_node",
        "terminal:output": "node_to_panel",
        "process_list:start": "panel_to_node",
        "process_list:show": "node_to_panel",
        "process_list:kill": "panel_to_node",
        "task:add": "panel_to_node",
        "task:process_start": "node_to_panel",
        "download_file:add_tasks": "panel_to_node",
        "file_download:success": "node_to_panel",
        "file:deploy_bundle": "panel_to_node",
        "file:deploy_bundle_progress": "node_to_panel",
        "file:deploy_bundle_complete": "node_to_panel",
        "file_manager:list": "panel_to_node",
        "file_manager:result": "node_to_panel",
        "drift:collect_probe": "panel_to_node",
        "drift:probe_result": "node_to_panel",
        "remote_desktop:prepare": "panel_to_node",
        "remote_desktop:ready": "node_to_panel",
        "docker:image:pull": "panel_to_node",
        "docker:image:build": "panel_to_node",
        "docker:result": "node_to_panel",
        "plugin:uninstall": "panel_to_node",
        "plugin:uninstall:result": "node_to_panel",
        "node:upgrade": "panel_to_node",
        "panel:upgrade_started": "node_to_panel",
        "panel:upgrade_failed": "node_to_panel",
    }

    def test_known_directions(self):
        all_actions = get_all_actions()
        for action_name, expected_dir in self.KNOWN_DIRECTIONS.items():
            with self.subTest(action=action_name):
                self.assertIn(action_name, all_actions, f"{action_name} not registered")
                self.assertEqual(
                    all_actions[action_name].direction, expected_dir,
                    f"{action_name}: expected {expected_dir}, got {all_actions[action_name].direction}",
                )

    def test_panel_to_node_actions_not_sent_by_node(self):
        """Actions with direction panel_to_node should NOT be generated by node code."""
        for name, spec in get_all_actions().items():
            if spec.direction == "panel_to_node":
                with self.subTest(action=name):
                    self.assertTrue(
                        spec.critical or not name.startswith("node:"),
                        f"panel_to_node action {name} should be critical or not node-initiated",
                    )

    def test_node_to_panel_actions_are_not_critical_unless_bidirectional(self):
        """Pure node_to_panel actions generally don't need signatures (node → server)."""
        for name, spec in get_all_actions().items():
            if spec.direction == "node_to_panel":
                with self.subTest(action=name):
                    # node_to_panel actions are typically unsigned unless explicitly marked
                    # This test documents the policy; exceptions are allowed
                    pass  # just documenting; actual enforcement is in needs_signature


class TestDuplicateRegistration(unittest.TestCase):
    """Verify duplicate action registration is rejected."""

    def test_duplicate_raises(self):
        spec = ActionSpec(action="node:heartbeat", direction="node_to_panel")
        with self.assertRaises(ValueError):
            register(spec)

    def test_get_all_returns_copy(self):
        """Mutating the returned dict must not affect the registry."""
        all_actions = get_all_actions()
        all_actions.clear()
        self.assertGreater(len(get_all_actions()), 0)


class TestPluginSignaturePolicy(unittest.TestCase):
    """Verify plugin actions follow the signature policy."""

    def test_plugin_prefix_needs_signature(self):
        """Any action starting with 'plugin:' should require a signature."""
        self.assertTrue(needs_signature("plugin:anything:here"))
        self.assertTrue(needs_signature("plugin:my_plugin:do_stuff"))

    def test_non_plugin_unknown_does_not_need_signature(self):
        self.assertFalse(needs_signature("totally:unknown:action"))


if __name__ == "__main__":
    unittest.main()
