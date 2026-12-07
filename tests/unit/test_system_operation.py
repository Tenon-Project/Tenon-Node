import asyncio
import unittest
from unittest.mock import AsyncMock, patch

from grpclib.const import Status
from grpclib.exceptions import GRPCError

from node_agent.gen.tenon_proto.tenon.node.v1 import system_operation_pb2
from node_agent.protocol.actions import needs_signature
from node_agent.protocol.parsers import parse_system_operation
from node_agent.protocol.signing import generate_grpc_signature
from node_agent.rpc.bootstrap import build_grpclib_mapping, get_registered_methods
from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext
from node_agent.rpc.handlers import system_operations as sysop_handlers
from node_agent.services.system_operation import (
    SystemOperationExecutionError,
    SystemOperationExecutor,
)

_TOKEN = "node-test-token"
_METHOD = "/tenon.node.v1.SystemOperationService/ExecutePowerOperation"


class _UnaryStream:
    def __init__(self, msg, metadata):
        self._msg = msg
        self.metadata = metadata
        self.peer = None
        self.deadline = None
        self.user_agent = None
        self.responses = []

    async def recv_message(self):
        return self._msg

    async def send_message(self, message, *, end=False):
        self.responses.append(message)

    async def send_initial_metadata(self, *, metadata=None):
        pass

    async def send_trailing_metadata(self, *, status=Status.OK, status_message=None, metadata=None):
        pass

    async def cancel(self):
        pass


class _Process:
    def __init__(self, returncode=0, stderr=b""):
        self.returncode = returncode
        self._stderr = stderr

    async def communicate(self):
        return b"", self._stderr


class SystemOperationTests(unittest.TestCase):
    def test_parser_allows_only_fixed_operations_and_known_fields(self):
        parsed = parse_system_operation(
            {"request_id": "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0", "operation": "reboot"}
        )
        self.assertEqual(parsed.operation, "reboot")
        with self.assertRaises(ValueError):
            parse_system_operation(
                {"request_id": "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0", "operation": "rm -rf /"}
            )
        with self.assertRaises(ValueError):
            parse_system_operation(
                {"request_id": "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0", "operation": "reboot", "shell": "x"}
            )

    def test_system_operation_action_requires_signature(self):
        self.assertTrue(get_registered_methods()[_METHOD].critical)
        self.assertTrue(needs_signature("node:system_operation"))
        self.assertTrue(needs_signature("panel:system_operation_result"))

    def test_disabled_executor_returns_permission_denied_without_running_command(self):
        ctx = RpcNodeContext(
            config_getter=lambda: {"safe": {"system_operation": False}},
            token_getter=lambda: _TOKEN,
            outbound=GrpcOutboundBridge(lambda: "node-1"),
        )
        handler = build_grpclib_mapping(lambda: ctx)[_METHOD].func
        req = system_operation_pb2.PowerOperationRequest(
            request_id="5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0",
            operation="shutdown",
        )
        meta = generate_grpc_signature(_TOKEN, _METHOD, req.SerializeToString(deterministic=True))
        stream = _UnaryStream(req, meta)
        with self.assertRaises(GRPCError) as exc_ctx:
            asyncio.run(handler(stream))
        self.assertEqual(exc_ctx.exception.status, Status.PERMISSION_DENIED)

    def test_ack_is_sent_before_the_system_executor_starts(self):
        async def scenario():
            outbound = GrpcOutboundBridge(lambda: "node-1")
            ctx = RpcNodeContext(
                config_getter=lambda: {"safe": {"system_operation": True}},
                token_getter=lambda: _TOKEN,
                outbound=outbound,
            )
            handler = build_grpclib_mapping(lambda: ctx)[_METHOD].func
            req = system_operation_pb2.PowerOperationRequest(
                request_id="5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0",
                operation="reboot",
            )
            meta = generate_grpc_signature(_TOKEN, _METHOD, req.SerializeToString(deterministic=True))
            stream = _UnaryStream(req, meta)
            with patch(
                "node_agent.rpc.handlers.system_operations.SystemOperationExecutor.execute",
                new=AsyncMock(),
            ) as execute:
                await handler(stream)
                self.assertEqual(stream.responses[0].status, "accepted")
                await asyncio.sleep(0)
                ev = outbound.queue.get_nowait()
                self.assertEqual(ev.system_operation_result.status, "executing")
                execute.assert_awaited_once_with("reboot")

        asyncio.run(scenario())

    @patch("node_agent.services.system_operation.platform.system", return_value="Linux")
    @patch(
        "node_agent.services.system_operation.shutil.which",
        side_effect=lambda name: "/usr/bin/systemctl" if name == "systemctl" else None,
    )
    def test_linux_executor_uses_fixed_sudo_systemctl_argv(self, _which, _platform):
        self.assertEqual(
            SystemOperationExecutor._command_for("reboot"),
            ("sudo", "-n", "/usr/bin/systemctl", "reboot"),
        )
        self.assertEqual(
            SystemOperationExecutor._command_for("shutdown"),
            ("sudo", "-n", "/usr/bin/systemctl", "poweroff"),
        )

    def test_executor_rejects_unknown_operation_even_when_called_without_parser(self):
        with self.assertRaises(SystemOperationExecutionError):
            SystemOperationExecutor._command_for("poweroff-now")

    @patch("node_agent.services.system_operation.platform.system", return_value="Linux")
    @patch(
        "node_agent.services.system_operation.shutil.which",
        side_effect=lambda name: "/usr/bin/systemctl" if name == "systemctl" else None,
    )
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
    @patch(
        "node_agent.services.system_operation.shutil.which",
        side_effect=lambda name: "/usr/bin/systemctl" if name == "systemctl" else None,
    )
    def test_executor_runs_fixed_argv_for_successful_operation(self, _which, _platform):
        async def scenario():
            with patch(
                "node_agent.services.system_operation.asyncio.create_subprocess_exec",
                new=AsyncMock(return_value=_Process()),
            ) as create_process:
                await SystemOperationExecutor().execute("shutdown")
            create_process.assert_awaited_once_with(
                "sudo",
                "-n",
                "/usr/bin/systemctl",
                "poweroff",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )

        asyncio.run(scenario())

    def test_signed_action_replay_is_rejected_before_a_second_system_operation(self):
        async def scenario():
            ctx = RpcNodeContext(
                config_getter=lambda: {"safe": {"system_operation": True}},
                token_getter=lambda: _TOKEN,
                outbound=GrpcOutboundBridge(lambda: "node-1"),
            )
            handler = build_grpclib_mapping(lambda: ctx)[_METHOD].func
            req = system_operation_pb2.PowerOperationRequest(
                request_id="5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0",
                operation="reboot",
            )
            meta = generate_grpc_signature(_TOKEN, _METHOD, req.SerializeToString(deterministic=True))
            with patch(
                "node_agent.rpc.handlers.system_operations.SystemOperationExecutor.execute",
                new=AsyncMock(),
            ) as execute:
                await handler(_UnaryStream(req, meta))
                await asyncio.sleep(0)
                with self.assertRaises(GRPCError) as exc_ctx:
                    await handler(_UnaryStream(req, meta))
                self.assertEqual(exc_ctx.exception.status, Status.PERMISSION_DENIED)
                execute.assert_awaited_once_with("reboot")

        asyncio.run(scenario())

    def test_executor_failure_is_reported_to_panel_after_ack(self):
        async def scenario():
            outbound = GrpcOutboundBridge(lambda: "node-1")
            ctx = RpcNodeContext(
                config_getter=lambda: {"safe": {"system_operation": True}},
                token_getter=lambda: _TOKEN,
                outbound=outbound,
            )
            with patch(
                "node_agent.rpc.handlers.system_operations.SystemOperationExecutor.execute",
                new=AsyncMock(side_effect=SystemOperationExecutionError("sudoers denied")),
            ):
                await sysop_handlers._run_power_operation_bg(
                    ctx, "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0", "shutdown"
                )
            events = []
            while not outbound.queue.empty():
                events.append(outbound.queue.get_nowait())
            self.assertEqual(events[-1].system_operation_result.status, "failed")
            self.assertEqual(events[-1].system_operation_result.error_code, "SYSTEM_OPERATION_FAILED")
            self.assertEqual(events[-1].system_operation_result.error_message, "sudoers denied")

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
