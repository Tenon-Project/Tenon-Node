"""P0-4 node-side tests for the SingleNodeCommandPort actions and service.

Mirrors panel-side ``tests/protocol/test_exec_shell_single_parity.py`` for the
node registry and asserts dispatcher / parser / service wiring exist.
"""
from __future__ import annotations

import asyncio
import os
import unittest

from node_agent.protocol.actions import get_all_actions, needs_signature
from node_agent.protocol.parsers import (
    ExecShellSinglePayload,
    parse_exec_shell_single,
)


class TestExecShellSingleActionRegistry(unittest.TestCase):
    def test_node_exec_shell_single_registered_signed(self):
        actions = get_all_actions()
        self.assertIn("node:exec_shell_single", actions)
        spec = actions["node:exec_shell_single"]
        self.assertEqual(spec.direction, "panel_to_node")
        self.assertTrue(spec.critical)
        self.assertEqual(spec.safe_flag, "execute_command")

    def test_panel_responses_registered_signed(self):
        actions = get_all_actions()
        for name in ("panel:exec_shell_single_output", "panel:exec_shell_single_completed"):
            self.assertIn(name, actions)
            self.assertEqual(actions[name].direction, "node_to_panel")
            self.assertTrue(actions[name].critical)

    def test_needs_signature_recognises_new_actions(self):
        self.assertTrue(needs_signature("node:exec_shell_single"))
        self.assertTrue(needs_signature("panel:exec_shell_single_output"))
        self.assertTrue(needs_signature("panel:exec_shell_single_completed"))


class TestExecShellSingleParser(unittest.TestCase):
    def test_valid_minimal_payload(self):
        parsed = parse_exec_shell_single({
            "request_id": "req-1",
            "shell": "echo hello",
            "timeout_seconds": 5,
        })
        self.assertIsInstance(parsed, ExecShellSinglePayload)
        self.assertEqual(parsed.request_id, "req-1")
        self.assertEqual(parsed.shell, "echo hello")
        self.assertEqual(parsed.timeout_seconds, 5)
        self.assertEqual(parsed.base_path, "/")
        self.assertTrue(parsed.capture_stdout)
        self.assertEqual(parsed.max_output_lines, 10000)

    def test_rejects_missing_request_id(self):
        with self.assertRaises(ValueError):
            parse_exec_shell_single({"shell": "ls", "timeout_seconds": 5})

    def test_rejects_blank_shell(self):
        with self.assertRaises(ValueError):
            parse_exec_shell_single({"request_id": "r", "shell": "   ", "timeout_seconds": 5})

    def test_clamps_timeout_to_max(self):
        parsed = parse_exec_shell_single({
            "request_id": "r",
            "shell": "ls",
            "timeout_seconds": 999999,
        })
        self.assertLessEqual(parsed.timeout_seconds, 3600)


class _FakeClient:
    def __init__(self):
        self.sent: list[dict] = []

    async def websocket_send_json(self, data):
        self.sent.append(data)


class TestExecShellSingleService(unittest.TestCase):
    def test_service_executes_and_streams_completion(self):
        from node_agent.services.exec_shell_single import ExecShellSingleService

        fake = _FakeClient()
        service = ExecShellSingleService(fake, command_policy={"strict": False})
        echo_command = "cmd /c echo hello" if os.name == "nt" else "echo hello"

        async def _run():
            await service.execute(
                request_id="rq-1",
                shell=echo_command,
                base_path="/",
                timeout_seconds=10,
                capture_stdout=True,
                max_output_lines=100,
            )

        asyncio.run(_run())
        actions = [m["action"] for m in fake.sent]
        self.assertIn("panel:exec_shell_single_completed", actions)
        completed = [m for m in fake.sent if m["action"] == "panel:exec_shell_single_completed"]
        self.assertEqual(len(completed), 1)
        data = completed[0]["data"]
        self.assertEqual(data["request_id"], "rq-1")
        self.assertEqual(data["exit_code"], 0)

    def test_service_rejects_duplicate_request_id(self):
        from node_agent.services.exec_shell_single import ExecShellSingleService

        fake = _FakeClient()
        service = ExecShellSingleService(fake, command_policy={"strict": False})
        service._processes["dup"] = object()  # type: ignore[assignment]

        async def _run():
            await service.execute(
                request_id="dup",
                shell="echo x",
                base_path="/",
                timeout_seconds=2,
                capture_stdout=True,
                max_output_lines=100,
            )

        asyncio.run(_run())
        msgs = [m for m in fake.sent if m["action"] == "panel:exec_shell_single_completed"]
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["data"].get("error"), "duplicate request_id")


class TestDispatcherWiring(unittest.TestCase):
    def test_dispatcher_handles_node_exec_shell_single(self):
        from node_agent.rpc.bootstrap import get_registered_methods

        methods = get_registered_methods()
        method = "/tenon.node.v1.CommandExecutionService/ExecShellSingle"
        self.assertIn(method, methods)
        self.assertTrue(methods[method].critical)
        self.assertEqual(methods[method].safe_flag, "execute_command")


if __name__ == "__main__":
    unittest.main()
