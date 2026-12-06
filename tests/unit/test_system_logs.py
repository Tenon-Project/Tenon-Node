import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from node_agent.protocol.actions import needs_signature
from node_agent.protocol.parsers import parse_system_log_follow, parse_system_log_query
from node_agent.services.system_logs import SystemLogQuery, _follow_argv, query_logs
from node_agent.transport.action_dispatcher import NodeActionDispatcher


class _FollowClient:
    def __init__(self, enabled: bool):
        self.enabled = enabled
        self.sent: list[dict] = []

    def safe_enabled(self, key, default=False):
        return self.enabled if key == "system_log_follow" else default

    async def websocket_send_json(self, value):
        self.sent.append(value)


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
    assert needs_signature("node:system_log_follow")
    assert needs_signature("node:system_log_follow_stop")
    assert needs_signature("panel:system_log_follow_started")
    assert needs_signature("panel:system_log_follow_entry")
    assert needs_signature("panel:system_log_follow_result")
    client = _FollowClient(enabled=False)
    dispatcher = NodeActionDispatcher(client)
    asyncio.run(dispatcher.system_log_follow({
        "request_id": "6d49c987-7dc7-4b2c-8c82-8a7002f43994", "source": "agent", "service_id": "", "contains": "", "max_seconds": 60,
    }))
    assert client.sent == [{
        "action": "panel:system_log_follow_result",
        "data": {
            "request_id": "6d49c987-7dc7-4b2c-8c82-8a7002f43994", "status": "failed",
            "error_code": "PERMISSION_DENIED", "error": "节点未启用系统日志跟随能力",
        },
    }]
    assert not dispatcher._system_log_follow_tasks
