import asyncio
import unittest
from unittest.mock import AsyncMock, patch

from node_agent.protocol.actions import needs_signature
from node_agent.protocol.parsers import parse_system_operation
from node_agent.protocol.signing import generate_signature
from node_agent.services.system_operation import SystemOperationExecutionError, SystemOperationExecutor
from node_agent.transport.action_dispatcher import NodeActionDispatcher


class _Client:
    def __init__(self, enabled=False):
        self.enabled = enabled
        self.sent = []
        self.closed = []

    def safe_enabled(self, key, default=False):
        return self.enabled if key == "system_operation" else default

    async def websocket_send_json(self, value):
        self.sent.append(value)

    def node_token(self):
        return "node-test-token"

    async def close_current_ws(self, code=None):
        self.closed.append(code)


class _Process:
    def __init__(self, returncode=0, stderr=b""):
        self.returncode = returncode
        self._stderr = stderr

    async def communicate(self):
        return b"", self._stderr


class SystemOperationTests(unittest.TestCase):
    def test_parser_allows_only_fixed_operations_and_known_fields(self):
        parsed = parse_system_operation({"request_id": "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0", "operation": "reboot"})
        self.assertEqual(parsed.operation, "reboot")
        with self.assertRaises(ValueError):
            parse_system_operation({"request_id": "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0", "operation": "rm -rf /"})
        with self.assertRaises(ValueError):
            parse_system_operation({"request_id": "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0", "operation": "reboot", "shell": "x"})

    def test_system_operation_action_requires_signature(self):
        self.assertTrue(needs_signature("node:system_operation"))
        self.assertTrue(needs_signature("panel:system_operation_result"))

    def test_disabled_executor_returns_explicit_failure_without_running_a_command(self):
        client = _Client(enabled=False)
        dispatcher = NodeActionDispatcher(client)
        asyncio.run(dispatcher.system_operation({"request_id": "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0", "operation": "shutdown"}))
        self.assertEqual(client.sent[0]["action"], "panel:system_operation_result")
        self.assertEqual(client.sent[0]["data"]["error_code"], "SYSTEM_OPERATION_DISABLED")

    def test_ack_is_sent_before_the_system_executor_starts(self):
        async def scenario():
            client = _Client(enabled=True)
            dispatcher = NodeActionDispatcher(client)
            with patch("node_agent.transport.action_dispatcher.SystemOperationExecutor.execute", new=AsyncMock()) as execute:
                await dispatcher.system_operation({"request_id": "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0", "operation": "reboot"})
                self.assertEqual(client.sent[0]["data"]["status"], "accepted")
                await asyncio.sleep(0)
                self.assertEqual(
                    [message["data"]["status"] for message in client.sent],
                    ["accepted", "executing"],
                )
                execute.assert_awaited_once_with("reboot")
        asyncio.run(scenario())

    @patch("node_agent.services.system_operation.platform.system", return_value="Linux")
    @patch("node_agent.services.system_operation.shutil.which", side_effect=lambda name: "/usr/bin/systemctl" if name == "systemctl" else None)
    def test_linux_executor_uses_fixed_sudo_systemctl_argv(self, _which, _platform):
        self.assertEqual(SystemOperationExecutor._command_for("reboot"), ("sudo", "-n", "/usr/bin/systemctl", "reboot"))
        self.assertEqual(SystemOperationExecutor._command_for("shutdown"), ("sudo", "-n", "/usr/bin/systemctl", "poweroff"))

    def test_executor_rejects_unknown_operation_even_when_called_without_parser(self):
        with self.assertRaises(SystemOperationExecutionError):
            SystemOperationExecutor._command_for("poweroff-now")

    @patch("node_agent.services.system_operation.platform.system", return_value="Linux")
    @patch("node_agent.services.system_operation.shutil.which", side_effect=lambda name: "/usr/bin/systemctl" if name == "systemctl" else None)
    def test_executor_reports_privilege_or_command_failure(self, _which, _platform):
        async def scenario():
            with patch(
                "node_agent.services.system_operation.asyncio.create_subprocess_exec",
                new=AsyncMock(return_value=_Process(returncode=1, stderr=b"sudo: permission denied")),
            ):
                with self.assertRaisesRegex(SystemOperationExecutionError, "permission denied"):
                    await SystemOperationExecutor().execute("reboot")

        asyncio.run(scenario())

    @patch("node_agent.services.system_operation.platform.system", return_value="Linux")
    @patch("node_agent.services.system_operation.shutil.which", side_effect=lambda name: "/usr/bin/systemctl" if name == "systemctl" else None)
    def test_executor_runs_fixed_argv_for_successful_operation(self, _which, _platform):
        async def scenario():
            with patch(
                "node_agent.services.system_operation.asyncio.create_subprocess_exec",
                new=AsyncMock(return_value=_Process()),
            ) as create_process:
                await SystemOperationExecutor().execute("shutdown")
            create_process.assert_awaited_once_with(
                "sudo", "-n", "/usr/bin/systemctl", "poweroff",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )

        asyncio.run(scenario())

    def test_signed_action_replay_is_rejected_before_a_second_system_operation(self):
        async def scenario():
            client = _Client(enabled=True)
            dispatcher = NodeActionDispatcher(client)
            payload = {"request_id": "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0", "operation": "reboot"}
            raw_message = {"_sign": generate_signature(client.node_token(), "node:system_operation", payload)}
            with patch("node_agent.transport.action_dispatcher.SystemOperationExecutor.execute", new=AsyncMock()) as execute:
                self.assertTrue(await dispatcher.dispatch("node:system_operation", payload, raw_message))
                await asyncio.sleep(0)
                self.assertFalse(await dispatcher.dispatch("node:system_operation", payload, raw_message))
                self.assertEqual(client.closed, [3001])
                execute.assert_awaited_once_with("reboot")

        asyncio.run(scenario())

    def test_executor_failure_is_reported_to_panel_after_ack(self):
        async def scenario():
            client = _Client(enabled=True)
            dispatcher = NodeActionDispatcher(client)
            with patch(
                "node_agent.transport.action_dispatcher.SystemOperationExecutor.execute",
                new=AsyncMock(side_effect=SystemOperationExecutionError("sudoers denied")),
            ):
                await dispatcher._execute_system_operation("5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0", "shutdown")
            self.assertEqual(client.sent[-1]["data"], {
                "request_id": "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0",
                "status": "failed",
                "error_code": "SYSTEM_OPERATION_FAILED",
                "error_message": "sudoers denied",
            })

        asyncio.run(scenario())
