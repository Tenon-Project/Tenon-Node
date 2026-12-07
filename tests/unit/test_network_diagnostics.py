import asyncio
import pytest
from subprocess import CompletedProcess
from unittest.mock import patch

from grpclib.const import Status
from grpclib.exceptions import GRPCError

from node_agent.gen.tenon_proto.tenon.node.v1 import diagnostics_pb2
from node_agent.protocol.actions import needs_signature
from node_agent.protocol.signing import generate_grpc_signature
from node_agent.rpc.bootstrap import build_grpclib_mapping, get_registered_methods
from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext
from node_agent.services.network_diagnostics import DiagnosticRequest, execute, validate_request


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


class _HeadSocket:
    def __init__(self):
        self.sent = b""
        self._chunks = [b"HTTP/1.1 204 No Content\r\nContent-Type: text/plain\r\n", b"\r\n"]

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def settimeout(self, _seconds):
        return None

    def sendall(self, value):
        self.sent += value

    def recv(self, _size):
        return self._chunks.pop(0) if self._chunks else b""


def test_network_diagnostic_rejects_metadata_and_private_targets():
    with pytest.raises(ValueError):
        validate_request(DiagnosticRequest(kind="tcp", target="169.254.169.254", port=80, timeout_seconds=5))


def test_network_diagnostic_accepts_public_tcp_target():
    with patch("node_agent.services.network_diagnostics.socket.getaddrinfo", return_value=[(None, None, None, None, ("93.184.216.34", 0))]):
        request = validate_request(DiagnosticRequest(kind="tcp", target="example.com", port=443, timeout_seconds=5))
    assert request.port == 443


@pytest.mark.parametrize("kind", ["route", "mtu", "ntp"])
def test_extended_network_diagnostics_require_a_zero_port(kind):
    with patch("node_agent.services.network_diagnostics.socket.getaddrinfo", return_value=[(None, None, None, None, ("93.184.216.34", 0))]):
        request = validate_request(DiagnosticRequest(kind=kind, target="example.com", port=0, timeout_seconds=5))
        assert request.port == 0
        with pytest.raises(ValueError, match="不能指定端口"):
            validate_request(DiagnosticRequest(kind=kind, target="example.com", port=123, timeout_seconds=5))


def test_route_diagnostic_runs_only_a_fixed_command_against_the_revalidated_address():
    with patch("node_agent.services.network_diagnostics._resolve_allowed", return_value=["93.184.216.34"]), patch(
        "node_agent.services.network_diagnostics.platform.system", return_value="Linux",
    ), patch("node_agent.services.network_diagnostics._fixed_command", return_value=(True, "93.184.216.34 via 10.0.0.1 dev eth0")) as fixed:
        result = execute(DiagnosticRequest(kind="route", target="route.example", timeout_seconds=5))
    assert result["route_summary"] == "93.184.216.34 via 10.0.0.1 dev eth0"
    assert fixed.call_args.args[0] == ["ip", "route", "get", "93.184.216.34"]
    assert "route.example" not in fixed.call_args.args[0]


def test_mtu_diagnostic_uses_only_fixed_ping_argv_against_revalidated_address():
    with patch("node_agent.services.network_diagnostics._resolve_allowed", return_value=["93.184.216.34"]), patch(
        "node_agent.services.network_diagnostics.platform.system", return_value="Linux",
    ), patch("node_agent.services.network_diagnostics._fixed_command", side_effect=[(True, ""), (True, ""), (False, "")]) as fixed:
        result = execute(DiagnosticRequest(kind="mtu", target="mtu.example", timeout_seconds=5))
    assert result["mtu_status"] == "ok"
    assert result["path_mtu_bytes"] == 1428
    assert [call.args[0] for call in fixed.call_args_list] == [
        ["ping", "-n", "-c", "1", "-W", "5", "-M", "do", "-s", "1200", "93.184.216.34"],
        ["ping", "-n", "-c", "1", "-W", "5", "-M", "do", "-s", "1400", "93.184.216.34"],
        ["ping", "-n", "-c", "1", "-W", "5", "-M", "do", "-s", "1472", "93.184.216.34"],
    ]
    assert all("mtu.example" not in call.args[0] for call in fixed.call_args_list)


def test_mtu_diagnostic_uses_fixed_mac_os_ipv6_df_argv():
    with patch("node_agent.services.network_diagnostics._resolve_allowed", return_value=["2001:db8::1"]), patch(
        "node_agent.services.network_diagnostics.platform.system", return_value="Darwin",
    ), patch("node_agent.services.network_diagnostics._fixed_command", return_value=(False, "")) as fixed:
        result = execute(DiagnosticRequest(kind="mtu", target="mtu.example", timeout_seconds=3))
    assert result["mtu_status"] == "no_df_reply"
    assert fixed.call_args_list[0].args[0] == ["ping", "-6", "-n", "-D", "-c", "1", "-W", "3000", "-s", "1200", "2001:db8::1"]


class _NtpSocket:
    def __init__(self, response):
        self.response = response
        self.connected = None
        self.packet = b""

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def settimeout(self, _seconds):
        return None

    def connect(self, address):
        self.connected = address

    def send(self, packet):
        self.packet = bytes(packet)
        return len(packet)

    def recv(self, _size):
        return self.response


def test_ntp_diagnostic_uses_a_fixed_udp_packet_and_numeric_revalidated_address():
    response = bytearray(48)
    response[0], response[1] = 0x24, 2
    response[40:44] = (2_208_988_900).to_bytes(4, "big")
    connection = _NtpSocket(bytes(response))
    with patch("node_agent.services.network_diagnostics._resolve_allowed", return_value=["93.184.216.34"]), patch(
        "node_agent.services.network_diagnostics.socket.socket", return_value=connection,
    ) as socket_factory, patch("node_agent.services.network_diagnostics.time.time", side_effect=[100.0, 100.0]):
        result = execute(DiagnosticRequest(kind="ntp", target="ntp.example", timeout_seconds=5))
    assert socket_factory.call_args.args[0:2] == (2, 2)
    assert connection.connected == ("93.184.216.34", 123)
    assert len(connection.packet) == 48
    assert connection.packet[0] == 0x23
    assert result["ntp_stratum"] == 2
    assert result["ntp_offset_ms"] == 0


def test_ntp_diagnostic_uses_an_ipv6_socket_tuple_when_the_revalidated_address_is_ipv6():
    response = bytearray(48)
    response[0], response[1] = 0x24, 1
    response[40:44] = (2_208_988_900).to_bytes(4, "big")
    connection = _NtpSocket(bytes(response))
    with patch("node_agent.services.network_diagnostics._resolve_allowed", return_value=["2001:db8::1"]), patch(
        "node_agent.services.network_diagnostics.socket.socket", return_value=connection,
    ), patch("node_agent.services.network_diagnostics.time.time", side_effect=[100.0, 100.0]):
        execute(DiagnosticRequest(kind="ntp", target="ntp.example", timeout_seconds=5))
    assert connection.connected == ("2001:db8::1", 123, 0, 0)


def test_network_diagnostic_private_target_requires_explicit_host_or_cidr_allowlist():
    answers = [(None, None, None, None, ("10.0.0.8", 0))]
    with patch("node_agent.services.network_diagnostics.socket.getaddrinfo", return_value=answers):
        with pytest.raises(ValueError, match="受限地址"):
            validate_request(DiagnosticRequest(kind="tcp", target="db.internal", port=5432))
        allowed = validate_request(
            DiagnosticRequest(kind="tcp", target="db.internal", port=5432),
            config={"safe": {"network_diagnostic_allow_hosts": "db.internal"}},
        )
    assert allowed.target == "db.internal"


def test_network_diagnostic_never_allows_metadata_address():
    answers = [(None, None, None, None, ("169.254.169.254", 0))]
    with patch("node_agent.services.network_diagnostics.socket.getaddrinfo", return_value=answers):
        with pytest.raises(ValueError, match="元数据"):
            validate_request(
                DiagnosticRequest(kind="tcp", target="metadata.internal", port=80),
                config={"safe": {"network_diagnostic_allow_hosts": "metadata.internal", "network_diagnostic_allow_cidrs": "169.254.169.254/32"}},
            )


def test_dns_diagnostic_returns_structured_addresses():
    with patch("node_agent.services.network_diagnostics.socket.getaddrinfo", return_value=[(None, None, None, None, ("93.184.216.34", 0))]):
        result = execute(DiagnosticRequest(kind="dns", target="example.com"))
    assert result["addresses"] == ["93.184.216.34"]


def test_http_diagnostic_uses_fixed_head_request_and_never_accepts_urls():
    connection = _HeadSocket()
    with patch("node_agent.services.network_diagnostics.socket.getaddrinfo", return_value=[(None, None, None, None, ("93.184.216.34", 0))]), patch(
        "node_agent.services.network_diagnostics.socket.create_connection", return_value=connection,
    ):
        result = execute(DiagnosticRequest(kind="http", target="example.com", port=80))
    assert result["kind"] == "http"
    assert result["target"] == "example.com"
    assert result["port"] == 80
    assert result["http_status"] == 204
    assert result["response_content_type"] == "text/plain"
    assert isinstance(result["duration_ms"], int)
    assert b"HEAD / HTTP/1.1" in connection.sent
    assert b"\r\nHost: example.com\r\n" in connection.sent
    assert b"GET " not in connection.sent
    with pytest.raises(ValueError, match="主机名"):
        validate_request(DiagnosticRequest(kind="http", target="https://example.com", port=443))


def test_time_diagnostic_uses_only_panel_clock_and_rejects_a_network_target():
    with patch("node_agent.services.network_diagnostics.platform.system", return_value="Linux"), patch(
        "node_agent.services.network_diagnostics.subprocess.run",
        return_value=CompletedProcess(["timedatectl"], 0, "yes\n"),
    ):
        result = execute(DiagnosticRequest("time", "panel", panel_time_unix_ms=1_750_000_000_000))
    assert result["kind"] == "time"
    assert result["target"] == "panel"
    assert isinstance(result["clock_offset_ms"], int)
    assert result["time_synchronization_state"] == "synchronized"
    with pytest.raises(ValueError):
        validate_request(DiagnosticRequest("time", "ntp.example.com", panel_time_unix_ms=1_750_000_000_000))


@pytest.mark.parametrize(
    ("system", "output", "expected"),
    [
        ("Linux", "no\n", "unsynchronized"),
        ("Darwin", "Network Time: On\n", "synchronized"),
        ("Windows", "Source: Local CMOS Clock\n", "unsynchronized"),
        ("Windows", "Source: time.example.org\n", "synchronized"),
    ],
)
def test_time_diagnostic_reads_only_fixed_platform_status_commands(system, output, expected):
    with patch("node_agent.services.network_diagnostics.platform.system", return_value=system), patch(
        "node_agent.services.network_diagnostics.subprocess.run",
        return_value=CompletedProcess(["fixed"], 0, output),
    ) as run:
        result = execute(DiagnosticRequest("time", "panel", panel_time_unix_ms=1_750_000_000_000))
    assert result["time_synchronization_state"] == expected
    argv = run.call_args.args[0]
    assert argv in (
        ["timedatectl", "show", "--property=NTPSynchronized", "--value"],
        ["systemsetup", "-getusingnetworktime"],
        ["w32tm", "/query", "/status"],
    )


def test_time_diagnostic_degrades_to_unknown_when_local_status_command_fails():
    with patch("node_agent.services.network_diagnostics.platform.system", return_value="Linux"), patch(
        "node_agent.services.network_diagnostics.subprocess.run", side_effect=OSError("missing"),
    ):
        result = execute(DiagnosticRequest("time", "panel", panel_time_unix_ms=1_750_000_000_000))
    assert result["time_synchronization_state"] == "unknown"


def test_network_action_is_signed_and_disabled_flag_never_performs_network_io():
    method = "/tenon.node.v1.DiagnosticsService/NetworkDiagnose"
    assert get_registered_methods()[method].critical is True
    assert needs_signature("node:network_diagnose")
    token = "netdiag-token"
    ctx = RpcNodeContext(
        config_getter=lambda: {"safe": {"network_diagnose": False}},
        token_getter=lambda: token,
        outbound=GrpcOutboundBridge(lambda: "node-1"),
    )
    handler = build_grpclib_mapping(lambda: ctx)[method].func
    req = diagnostics_pb2.NetworkDiagnoseRequest(
        request_id="5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0",
        kind="dns",
        target="example.com",
    )
    meta = generate_grpc_signature(token, method, req.SerializeToString(deterministic=True))
    stream = _UnaryStream(req, meta)
    with pytest.raises(GRPCError) as exc_info:
        asyncio.run(handler(stream))
    assert exc_info.value.status == Status.PERMISSION_DENIED
