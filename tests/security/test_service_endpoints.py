"""节点本地受管服务端点所有权注册表与端口复用隔离安全测试（Task 03 / Group D）。"""
from __future__ import annotations

import socket
import sys
import time
import uuid

import pytest

from node_agent.gen.tenon_proto.tenon.node.v1 import service_proxy_pb2
from node_agent.rpc.handlers.service_endpoints import (
    LocalEndpointAttestation,
    ServiceEndpointRegistry,
    launch_managed_local_endpoint,
)


def test_rejects_untrusted_sources_and_bare_pid_or_port_bindings() -> None:
    """仅有端口或非可信来源的证明必须拒绝，监管器必须带 prebound_fd，容器必须带 container_id。"""
    reg = ServiceEndpointRegistry()

    with pytest.raises(PermissionError, match="Untrusted endpoint attestation source"):
        reg.bind_endpoint(
            LocalEndpointAttestation(
                endpoint_ref=str(uuid.uuid4()),
                owner_plugin_id="alpha",
                service="preview",
                instance_id="inst-1",
                generation=1,
                source="plugin_self_report",
                target_host="127.0.0.1",
                target_port=18080,
                prebound_fd=3,
            )
        )

    with pytest.raises(PermissionError, match="requires a valid prebound_fd"):
        reg.bind_endpoint(
            LocalEndpointAttestation(
                endpoint_ref=str(uuid.uuid4()),
                owner_plugin_id="alpha",
                service="preview",
                instance_id="inst-1",
                generation=1,
                source="node_supervisor",
                target_host="127.0.0.1",
                target_port=18080,
                prebound_fd=None,
            )
        )

    with pytest.raises(PermissionError, match="requires an immutable container_id"):
        reg.bind_endpoint(
            LocalEndpointAttestation(
                endpoint_ref=str(uuid.uuid4()),
                owner_plugin_id="alpha",
                service="preview",
                instance_id="inst-c1",
                generation=1,
                source="container_runtime",
                target_host="172.18.0.5",
                target_port=8080,
                container_id="",
            )
        )


@pytest.mark.parametrize(
    ("host", "port"),
    [
        ("127.0.0.1", 5432),
        ("127.0.0.1", 6379),
        ("127.0.0.1", 6041),
        ("127.0.0.1", 8443),
        ("127.0.0.1", 9443),
        ("169.254.169.254", 80),
        ("0.0.0.0", 18080),
        ("8.8.8.8", 18080),
        ("fe80::1", 18080),
    ],
)
def test_rejects_reserved_ports_metadata_ips_and_public_targets(host: str, port: int) -> None:
    """宿主基础设施端口、云元数据网段与公网地址均不得登记为本地受管端点。"""
    reg = ServiceEndpointRegistry()
    with pytest.raises(PermissionError):
        reg.bind_endpoint(
            LocalEndpointAttestation(
                endpoint_ref=str(uuid.uuid4()),
                owner_plugin_id="alpha",
                service="preview",
                instance_id="inst-sec",
                generation=1,
                source="node_supervisor",
                target_host=host,
                target_port=port,
                prebound_fd=5,
            )
        )


def test_rejects_relative_or_traversal_unix_socket_path() -> None:
    """Unix 套接字路径必须为不含点段穿越的绝对路径。"""
    reg = ServiceEndpointRegistry()
    for bad_path in ("relative/sock", "/tmp/tenon/../escape.sock"):
        with pytest.raises(ValueError, match="unix_socket_path"):
            reg.bind_endpoint(
                LocalEndpointAttestation(
                    endpoint_ref=str(uuid.uuid4()),
                    owner_plugin_id="alpha",
                    service="preview",
                    instance_id="inst-unix",
                    generation=1,
                    source="container_runtime",
                    scheme="unix",
                    unix_socket_path=bad_path,
                    container_id="ctr-123",
                )
            )


def test_generation_supersede_cancels_active_streams_and_forbids_revival() -> None:
    """同绑定升级代次时自动撤销旧代次并触发活动流取消回调；旧代次禁止复活。"""
    reg = ServiceEndpointRegistry()
    binding_ref = str(uuid.uuid4())
    ep_v1 = str(uuid.uuid4())
    ep_v2 = str(uuid.uuid4())

    reg.bind_endpoint(
        LocalEndpointAttestation(
            endpoint_ref=ep_v1,
            binding_ref=binding_ref,
            owner_plugin_id="alpha",
            service="preview",
            instance_id="inst-v1",
            generation=1,
            source="node_supervisor",
            target_host="127.0.0.1",
            target_port=18101,
            prebound_fd=10,
        )
    )

    cancelled: list[str] = []
    lease1, err1 = reg.acquire_stream(ep_v1, 1, lambda: cancelled.append("v1-stream"))
    assert lease1 is not None and err1 == 0
    assert reg.active_node_streams == 1

    # 升级到 generation=2：必须立即取消 generation=1 的活动流并拒绝后续 v1 获取
    reg.bind_endpoint(
        LocalEndpointAttestation(
            endpoint_ref=ep_v2,
            binding_ref=binding_ref,
            owner_plugin_id="alpha",
            service="preview",
            instance_id="inst-v2",
            generation=2,
            source="node_supervisor",
            target_host="127.0.0.1",
            target_port=18102,
            prebound_fd=11,
        )
    )
    assert cancelled == ["v1-stream"]

    stale_lease, stale_err = reg.acquire_stream(ep_v1, 1, lambda: None)
    assert stale_lease is None
    assert stale_err == service_proxy_pb2.PROXY_ERROR_CODE_STALE_GENERATION

    # 已撤销代次禁止再次登记复活
    with pytest.raises(ValueError, match="revoked"):
        reg.bind_endpoint(
            LocalEndpointAttestation(
                endpoint_ref=ep_v1,
                binding_ref=binding_ref,
                owner_plugin_id="alpha",
                service="preview",
                instance_id="inst-v1",
                generation=1,
                source="node_supervisor",
                target_host="127.0.0.1",
                target_port=18101,
                prebound_fd=10,
            )
        )

    lease1.release()
    assert reg.active_node_streams == 0


def test_quota_limits_per_node_and_per_plugin() -> None:
    """并发流超过每插件或每节点配额时拒绝并返回 QUOTA_EXCEEDED，释放后恢复可用。"""
    reg = ServiceEndpointRegistry(max_streams_per_node=3, max_streams_per_plugin=2)
    ep_alpha = str(uuid.uuid4())
    ep_beta = str(uuid.uuid4())

    reg.bind_endpoint(
        LocalEndpointAttestation(
            endpoint_ref=ep_alpha,
            owner_plugin_id="alpha",
            service="svc",
            instance_id="inst-a",
            generation=1,
            source="node_supervisor",
            target_host="127.0.0.1",
            target_port=18201,
            prebound_fd=12,
        )
    )
    reg.bind_endpoint(
        LocalEndpointAttestation(
            endpoint_ref=ep_beta,
            owner_plugin_id="beta",
            service="svc",
            instance_id="inst-b",
            generation=1,
            source="node_supervisor",
            target_host="127.0.0.1",
            target_port=18202,
            prebound_fd=13,
        )
    )

    la1, _ = reg.acquire_stream(ep_alpha, 1, lambda: None)
    la2, _ = reg.acquire_stream(ep_alpha, 1, lambda: None)
    assert la1 is not None and la2 is not None

    # alpha 插件达到上限 2
    la3, err_plugin = reg.acquire_stream(ep_alpha, 1, lambda: None)
    assert la3 is None
    assert err_plugin == service_proxy_pb2.PROXY_ERROR_CODE_QUOTA_EXCEEDED

    # beta 插件可占用第 3 条节点流
    lb1, _ = reg.acquire_stream(ep_beta, 1, lambda: None)
    assert lb1 is not None

    # 节点总流数达到上限 3
    lb2, err_node = reg.acquire_stream(ep_beta, 1, lambda: None)
    assert lb2 is None
    assert err_node == service_proxy_pb2.PROXY_ERROR_CODE_QUOTA_EXCEEDED

    la1.release()
    la2.release()
    lb1.release()
    assert reg.active_node_streams == 0
    assert reg.active_plugin_streams("alpha") == 0
    assert reg.active_plugin_streams("beta") == 0


def test_managed_launcher_invalidates_before_port_reuse() -> None:
    """R05/R07: 托管实例停止时先使旧端点失效再释放端口；新插件复用原端口后旧引用零访问。"""
    reg = ServiceEndpointRegistry()
    child_code = "import os, socket, time; s = socket.fromfd(int(os.environ['TENON_PREBOUND_FD']), socket.AF_INET, socket.SOCK_STREAM); time.sleep(30)"

    proc_a = launch_managed_local_endpoint(
        [sys.executable, "-c", child_code],
        owner_plugin_id="plugin_a",
        service="preview",
        instance_id="inst-a-1",
        generation=1,
        registry=reg,
    )
    reused_port = proc_a.port
    ep_a = proc_a.endpoint_ref

    cancelled = False

    def _on_cancel() -> None:
        nonlocal cancelled
        cancelled = True

    lease_a, err_a = reg.acquire_stream(ep_a, 1, _on_cancel)
    assert lease_a is not None and err_a == 0

    proc_a.stop(grace_seconds=1.0)
    assert cancelled is True
    lease_a.release()

    # 另一插件立即复用同一端口启动
    proc_b = launch_managed_local_endpoint(
        [sys.executable, "-c", child_code],
        owner_plugin_id="plugin_b",
        service="dashboard",
        instance_id="inst-b-1",
        generation=1,
        bind_port=reused_port,
        registry=reg,
    )
    try:
        assert proc_b.port == reused_port
        # 旧端点引用必须被拒绝，绝不能把流量导入复用同一端口的 plugin_b
        stale_lease, stale_code = reg.acquire_stream(ep_a, 1, lambda: None)
        assert stale_lease is None
        assert stale_code == service_proxy_pb2.PROXY_ERROR_CODE_STALE_GENERATION

        # 新实例必须凭独立 endpoint_ref 获取授权
        valid_lease, valid_code = reg.acquire_stream(proc_b.endpoint_ref, 1, lambda: None)
        assert valid_lease is not None and valid_code == 0
        assert valid_lease.bound.owner_plugin_id == "plugin_b"
        valid_lease.release()
    finally:
        proc_b.stop(grace_seconds=1.0)
