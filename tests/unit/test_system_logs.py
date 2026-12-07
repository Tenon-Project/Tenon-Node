import asyncio
from types import SimpleNamespace
from unittest.mock import patch

from grpclib.const import Status
from grpclib.exceptions import GRPCError
import pytest

from node_agent.gen.tenon_proto.tenon.node.v1 import diagnostics_pb2
from node_agent.protocol.actions import needs_signature
from node_agent.protocol.parsers import parse_system_log_follow, parse_system_log_query
from node_agent.protocol.signing import generate_grpc_signature
from node_agent.rpc.bootstrap import build_grpclib_mapping, get_registered_methods
from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext
from node_agent.services.system_logs import SystemLogQuery, _follow_argv, query_logs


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


def test_system_log_query_rejects_service_injection_before_subprocess():
    with pytest.raises(ValueError):
        query_logs(SystemLogQuery("service", 60, 50, "ssh;id"))


def test_system_log_query_uses_fixed_journalctl_argv_and_redacts_secrets():
    with patch("node_agent.services.system_logs.platform.system", return_value="Linux"), patch("node_agent.services.system_logs.shutil.which", return_value="/usr/bin/journalctl"), patch("node_agent.services.system_logs.subprocess.run", return_value=SimpleNamespace(stdout=b"2026 token=secret-value ok\n", stderr=b"", returncode=0)) as run:
        result = query_logs(SystemLogQuery("agent", 30, 50, contains="token"))
    argv = run.call_args.args[0]
    assert argv == ["/usr/bin/journalctl", "--no-pager", "--output=short-iso", "--since", "-30m", "-n", "50", "-u", "sm-agent"]
    assert result["entries"] == ["2026 token=*** ok"]


def test_system_log_query_accepts_only_known_minimum_severity_and_uses_fixed_priority():
    parsed = parse_system_log_query({
        "request_id": "6d49c987-7dc7-4b2c-8c82-8a7002f43994", "source": "agent",
        "since_minutes": 30, "limit": 50, "service_id": "", "contains": "", "severity": "error",
    })
    assert parsed.severity == "error"
    with patch("node_agent.services.system_logs.platform.system", return_value="Linux"), patch("node_agent.services.system_logs.shutil.which", return_value="/usr/bin/journalctl"), patch(
        "node_agent.services.system_logs.subprocess.run",
        return_value=SimpleNamespace(stdout=b"", stderr=b"", returncode=0),
    ) as run:
        query_logs(SystemLogQuery("agent", 30, 50, severity=parsed.severity))
    assert run.call_args.args[0] == [
        "/usr/bin/journalctl", "--no-pager", "--output=short-iso", "--since", "-30m", "-n", "50",
        "--priority", "0..3", "-u", "sm-agent",
    ]
    with pytest.raises(ValueError):
        parse_system_log_query({
            "request_id": "6d49c987-7dc7-4b2c-8c82-8a7002f43994", "source": "agent",
            "since_minutes": 30, "limit": 50, "service_id": "", "contains": "", "severity": "fatal",
        })


def test_system_log_query_rejects_a_failed_journalctl_invocation():
    with patch("node_agent.services.system_logs.platform.system", return_value="Linux"), patch("node_agent.services.system_logs.shutil.which", return_value="/usr/bin/journalctl"), patch(
        "node_agent.services.system_logs.subprocess.run",
        return_value=SimpleNamespace(stdout=b"", stderr=b"permission denied", returncode=1),
    ):
        with pytest.raises(ValueError, match="permission denied"):
            query_logs(SystemLogQuery("system", 30, 50))


def test_system_log_follow_parser_rejects_unknown_fields_and_non_service_unit():
    with pytest.raises(ValueError):
        parse_system_log_follow({"request_id": "6d49c987-7dc7-4b2c-8c82-8a7002f43994", "source": "agent", "service_id": "sm-agent", "contains": "", "max_seconds": 60})
    with pytest.raises(ValueError):
        parse_system_log_follow({"request_id": "6d49c987-7dc7-4b2c-8c82-8a7002f43994", "source": "agent", "service_id": "", "contains": "", "max_seconds": 60, "shell": "id"})


def test_system_log_follow_uses_fixed_journalctl_argv():
    with patch("node_agent.services.system_logs.platform.system", return_value="Linux"), patch("node_agent.services.system_logs.shutil.which", return_value="/usr/bin/journalctl"):
        argv = _follow_argv(SystemLogQuery("agent", 1, 1000, contains="warning"))
    assert argv == ["/usr/bin/journalctl", "--no-pager", "--output=short-iso", "--follow", "-n", "0", "-u", "sm-agent"]


def test_system_log_query_uses_fixed_windows_event_log_argv():
    with patch("node_agent.services.system_logs.platform.system", return_value="Windows"), patch("node_agent.services.system_logs.shutil.which", return_value="C:/Windows/System32/wevtutil.exe"), patch(
        "node_agent.services.system_logs.subprocess.run",
        return_value=SimpleNamespace(stdout=b"Event token=secret-value\n", stderr=b"", returncode=0),
    ) as run:
        result = query_logs(SystemLogQuery("service", 30, 50, "sm-agent", contains="event"))
    argv = run.call_args.args[0]
    assert argv == [
        "C:/Windows/System32/wevtutil.exe", "qe", "Application",
        "/q:*[System[Provider[@Name='sm-agent'] and TimeCreated[timediff(@SystemTime) <= 1800000]]]",
        "/f:text", "/c:50", "/rd:true",
    ]
    assert result["entries"] == ["Event token=***"]


def test_system_log_query_uses_fixed_windows_minimum_severity_predicate():
    with patch("node_agent.services.system_logs.platform.system", return_value="Windows"), patch("node_agent.services.system_logs.shutil.which", return_value="C:/Windows/System32/wevtutil.exe"), patch(
        "node_agent.services.system_logs.subprocess.run",
        return_value=SimpleNamespace(stdout=b"", stderr=b"", returncode=0),
    ) as run:
        query_logs(SystemLogQuery("system", 30, 50, severity="warning"))
    assert run.call_args.args[0][3] == "/q:*[System[Level <= 3 and TimeCreated[timediff(@SystemTime) <= 1800000]]]"


def test_system_log_query_uses_fixed_macos_unified_log_argv():
    with patch("node_agent.services.system_logs.platform.system", return_value="Darwin"), patch("node_agent.services.system_logs.shutil.which", return_value="/usr/bin/log"):
        argv = _follow_argv(SystemLogQuery("service", 30, 50, "sm-agent"))
    assert argv == ["/usr/bin/log", "stream", "--style", "syslog", "--predicate", 'process == "sm-agent"']


def test_system_log_query_rejects_service_id_for_non_service_source():
    with pytest.raises(ValueError):
        query_logs(SystemLogQuery("agent", 30, 50, "sm-agent"))


def test_system_log_follow_actions_are_signed_and_disabled_flag_returns_failure_without_task():
    method = "/tenon.node.v1.DiagnosticsService/FollowSystemLogs"
    assert get_registered_methods()[method].critical is True
    assert needs_signature("node:system_log_follow")
    token = "syslog-token"
    ctx = RpcNodeContext(
        config_getter=lambda: {"safe": {"system_log_follow": False}},
        token_getter=lambda: token,
        outbound=GrpcOutboundBridge(lambda: "node-1"),
    )
    handler = build_grpclib_mapping(lambda: ctx)[method].func
    req = diagnostics_pb2.FollowSystemLogsRequest(
        request_id="6d49c987-7dc7-4b2c-8c82-8a7002f43994",
        source="agent",
        max_seconds=60,
    )
    meta = generate_grpc_signature(token, method, req.SerializeToString(deterministic=True))
    stream = _UnaryStream(req, meta)
    with pytest.raises(GRPCError) as exc_info:
        asyncio.run(handler(stream))
    assert exc_info.value.status == Status.PERMISSION_DENIED
