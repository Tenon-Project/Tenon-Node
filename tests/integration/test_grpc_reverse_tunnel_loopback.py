"""真实 grpclib 反向 HTTP/2 隧道端到端实测（Unary / ServerStream / BidiStream）。"""
from __future__ import annotations

import asyncio
import json
import socket
import sys

import grpclib.client
import pytest

from node_agent.gen.tenon_proto.tenon.common.v1.common_pb2 import CommandPolicy
from node_agent.gen.tenon_proto.tenon.gateway.v1.lifecycle_pb2 import NodeInitConfig
from node_agent.gen.tenon_proto.tenon.node.v1 import (
    command_pb2,
    node_control_pb2,
    plugin_pb2,
    system_management_pb2,
)
from node_agent.gen.tenon_proto.tenon.node.v1.command_grpc import (
    CommandExecutionServiceStub,
)
from node_agent.gen.tenon_proto.tenon.node.v1.node_control_grpc import (
    NodeLifecycleControlServiceStub,
)
from node_agent.gen.tenon_proto.tenon.node.v1.plugin_grpc import PluginServiceStub
from node_agent.gen.tenon_proto.tenon.node.v1.system_management_grpc import (
    SystemManagementServiceStub,
)
from node_agent.protocol.signing import generate_grpc_signature
from node_agent.rpc.bootstrap import build_grpc_server
from node_agent.rpc.client_tunnel import attach_reverse_downlink
from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext
from node_agent.rpc.registry import PLUGIN_ACTION_REGISTRY
from node_agent.services.exec_shell_single import ExecShellSingleService
from node_agent.transport.runtime_services import NodeRuntimeServices


async def _open_reversed_channel_pair(ctx: RpcNodeContext):
    """用 socketpair() 真实模拟 Gateway 接收反向 HTTP/2 连接并用 grpclib.client.Channel 反向发起 RPC。"""
    server = build_grpc_server(lambda: ctx)
    sock_gw, sock_node = socket.socketpair()
    sock_gw.setblocking(False)
    sock_node.setblocking(False)

    gw_reader, gw_writer = await asyncio.open_connection(sock=sock_gw)
    node_reader, node_writer = await asyncio.open_connection(sock=sock_node)

    node_transport, closed_ev = await attach_reverse_downlink(
        node_reader, node_writer, "epoch-loopback-99", server
    )
    preface1 = await asyncio.wait_for(gw_reader.readline(), timeout=2.0)
    preface2 = await asyncio.wait_for(gw_reader.readline(), timeout=2.0)
    assert preface1 == b"TENON-REV-H2\n"
    assert preface2 == b"epoch-loopback-99\n"

    channel = grpclib.client.Channel(host="127.0.0.1", port=9443)
    channel._protocol = channel._protocol_factory()
    gw_transport = gw_writer.transport
    gw_transport.set_protocol(channel._protocol)
    channel._protocol.connection_made(gw_transport)

    _keepalive = (gw_reader, gw_writer, node_reader, node_writer)

    async def _cleanup():
        _ = _keepalive
        channel.close()
        gw_transport.close()
        node_transport.close()
        if server._server is not None:
            server.close()

    return channel, closed_ev, _cleanup


@pytest.mark.asyncio
async def test_reverse_h2_tunnel_unary_server_stream_and_bidi_stream(tmp_path) -> None:
    token = "loopback-mTLS-hmac-secret"
    init_received: list[dict] = []

    async def _on_init(cfg: dict) -> None:
        init_received.append(cfg)

    outbound = GrpcOutboundBridge(lambda: "node-loopback")
    exec_single = ExecShellSingleService(outbound, {"strict": False})
    services = NodeRuntimeServices(
        scheduler=None,  # type: ignore[arg-type]
        tty=None,  # type: ignore[arg-type]
        shell_task=None,  # type: ignore[arg-type]
        shell_execute=None,  # type: ignore[arg-type]
        exec_shell_single=exec_single,
        artifact_upload=None,  # type: ignore[arg-type]
        download_file=None,  # type: ignore[arg-type]
        deploy_bundle=None,  # type: ignore[arg-type]
        file_manager=None,  # type: ignore[arg-type]
        docker_manager=None,  # type: ignore[arg-type]
        drift_probe=None,  # type: ignore[arg-type]
        remote_desktop=None,  # type: ignore[arg-type]
        per_proc_gpu=None,  # type: ignore[arg-type]
    )
    ctx = RpcNodeContext(
        config_getter=lambda: {
            "safe": {
                "execute_command": True,
                "system_service_management": True,
                "load_plugins": True,
                "allow_custom_exec_root": True,
                "exec_root": str(tmp_path),
            }
        },
        token_getter=lambda: token,
        outbound=outbound,
        services=services,
        on_init_config=_on_init,
    )

    async def _echo_plugin_action(payload: dict) -> dict:
        return {"echo": payload.get("msg"), "doubled": int(payload.get("n", 0)) * 2}

    PLUGIN_ACTION_REGISTRY.register_action("loopback-plugin", "echo", _echo_plugin_action)
    channel, closed_ev, cleanup = await _open_reversed_channel_pair(ctx)
    try:
        # 1. Unary RPC: NodeLifecycleControlService/PushInitConfig
        lc_stub = NodeLifecycleControlServiceStub(channel)
        push_req = node_control_pb2.PushInitConfigRequest(
            init_config=NodeInitConfig(
                heartbeat_time=20_000,
                upload_data_interval=10,
                command_policy=CommandPolicy(disable_command_list="shutdown", strict=True),
            )
        )
        push_meta = generate_grpc_signature(
            token,
            "/tenon.node.v1.NodeLifecycleControlService/PushInitConfig",
            push_req.SerializeToString(deterministic=True),
        )
        ack = await lc_stub.PushInitConfig(push_req, metadata=push_meta)
        assert ack.ok is True
        assert init_received[0]["heartbeat_time"] == 20_000

        # 2. Unary RPC: SystemManagementService/ProbeCapabilities
        mgmt_stub = SystemManagementServiceStub(channel)
        probe_req = system_management_pb2.ProbeCapabilitiesRequest(refresh=False)
        probe_meta = generate_grpc_signature(
            token,
            "/tenon.node.v1.SystemManagementService/ProbeCapabilities",
            probe_req.SerializeToString(deterministic=True),
        )
        probe_resp = await mgmt_stub.ProbeCapabilities(probe_req, metadata=probe_meta)
        assert probe_resp.platform != ""

        # 3. ServerStream RPC: CommandExecutionService/ExecShellSingle
        cmd_stub = CommandExecutionServiceStub(channel)
        echo_command = (
            "cmd /c echo hello-grpc-stream"
            if sys.platform == "win32"
            else "echo hello-grpc-stream"
        )
        exec_req = command_pb2.ExecShellSingleRequest(
            request_id="exec-loopback-1",
            shell=echo_command,
            base_path=str(tmp_path),
            timeout_seconds=10,
            capture_stdout=True,
            max_output_lines=100,
        )
        exec_meta = generate_grpc_signature(
            token,
            "/tenon.node.v1.CommandExecutionService/ExecShellSingle",
            exec_req.SerializeToString(deterministic=True),
        )
        frames = []
        async with cmd_stub.ExecShellSingle.open(metadata=exec_meta) as s:
            await s.send_message(exec_req, end=True)
            async for frame in s:
                frames.append(frame)
        output_bytes = b"".join(f.payload for f in frames if f.event_kind == "output")
        completed = [f for f in frames if f.event_kind == "completed"]
        assert b"hello-grpc-stream" in output_bytes
        assert len(completed) == 1
        assert completed[0].has_exit_code and completed[0].exit_code == 0

        # 4. BidiStream RPC: PluginService/InvokeStream
        plg_stub = PluginServiceStub(channel)
        f1 = plugin_pb2.PluginInvokeStreamFrame(
            plugin_id="loopback-plugin",
            action="echo",
            request_id="s1",
            frame_type="data",
            payload_bytes=json.dumps({"msg": "ping", "n": 21}).encode("utf-8"),
            end_of_stream=True,
        )
        bidi_meta = generate_grpc_signature(
            token,
            "/tenon.node.v1.PluginService/InvokeStream",
            f1.SerializeToString(deterministic=True),
        )
        bidi_replies = []
        async with plg_stub.InvokeStream.open(metadata=bidi_meta) as bs:
            await bs.send_message(f1, end=True)
            async for reply in bs:
                bidi_replies.append(reply)
        assert len(bidi_replies) == 1
        assert bidi_replies[0].frame_type == "result"
        assert json.loads(bidi_replies[0].payload_bytes.decode("utf-8")) == {
            "echo": "ping",
            "doubled": 42,
        }
    finally:
        PLUGIN_ACTION_REGISTRY.unregister_plugin("loopback-plugin")
        await cleanup()
        await asyncio.wait_for(closed_ev.wait(), timeout=2.0)


@pytest.mark.asyncio
async def test_signed_stdio_session_rejects_disabled_unsigned_and_tampered_requests(monkeypatch):
    import uuid
    from grpclib.const import Status
    from grpclib.exceptions import GRPCError
    from node_agent.gen.tenon_proto.tenon.node.v1.stdio_grpc import StdioServiceStub
    from node_agent.gen.tenon_proto.tenon.node.v1.stdio_pb2 import McpSessionRequest

    monkeypatch.delenv("TENON_MCP_SANDBOX_IMAGE", raising=False)
    token = "test-stdio-tunnel"
    safe = {"docker_manager": False}
    context = RpcNodeContext(
        config_getter=lambda: {"safe": safe}, token_getter=lambda: token,
        outbound=GrpcOutboundBridge(lambda: "test-stdio"),
    )
    channel, _, cleanup = await _open_reversed_channel_pair(context)
    try:
        stub = StdioServiceStub(channel)
        request = McpSessionRequest(request_id=str(uuid.uuid4()), command=["sample"], list_tools=True, timeout_seconds=10)

        def signature():
            return generate_grpc_signature(token, "/tenon.node.v1.StdioService/RunMcpSession",
                                           request.SerializeToString(deterministic=True))

        with pytest.raises(GRPCError) as disabled:
            await stub.RunMcpSession(request, metadata=signature())
        assert disabled.value.status == Status.PERMISSION_DENIED
        safe["docker_manager"] = True
        with pytest.raises(GRPCError) as unsigned:
            await stub.RunMcpSession(request)
        assert unsigned.value.status in (Status.UNAUTHENTICATED, Status.PERMISSION_DENIED)
        metadata = signature()
        request.command.append("changed")
        with pytest.raises(GRPCError) as tampered:
            await stub.RunMcpSession(request, metadata=metadata)
        assert tampered.value.status in (Status.UNAUTHENTICATED, Status.PERMISSION_DENIED)
        metadata = signature()
        reply = await stub.RunMcpSession(request, metadata=metadata)
        assert reply.error_code == "sandbox_unavailable" and reply.request_id == request.request_id
        with pytest.raises(GRPCError):
            await stub.RunMcpSession(request, metadata=metadata)
    finally:
        await cleanup()
