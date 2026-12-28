import asyncio
import io
from unittest.mock import patch

from node_agent.gen.tenon_proto.tenon.node.v1 import diagnostics_pb2
from node_agent.protocol.signing import generate_grpc_signature
from node_agent.rpc.bootstrap import build_grpclib_mapping
from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext
from node_agent.rpc.handlers import diagnostics as diag_handlers
from node_agent.rpc.proto_helpers import json_fallback_to_obj
from node_agent.services.inventory import _gpu_inventory, _system_security, collect_inventory

_TOKEN = "test-inventory-token"
_METHOD = "/tenon.node.v1.DiagnosticsService/CollectInventory"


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

    async def send_trailing_metadata(self, *, status=None, status_message=None, metadata=None):
        pass

    async def cancel(self):
        pass


def test_security_inventory_is_allowlisted_and_never_returns_configuration_values():
    summary = _system_security({
        "server": {"enable_SSL": True, "require_mtls": True, "client_token": "must-not-leak"},
        "safe": {"inventory_collect": True, "network_diagnose": True, "private_value": "must-not-leak"},
    })
    assert summary["panel_tls"] is True
    assert summary["require_mtls"] is True
    assert summary["safe_flags"] == {
        "artifact_upload": False,
        "diagnostic_collect": False,
        "gpu_health_collect": False,
        "inventory_collect": True,
        "package_inventory_collect": False,
        "network_diagnose": True,
        "system_maintenance": False,
        "node_upgrade": False,
    }
    assert "must-not-leak" not in repr(summary)


def test_cpu_model_reads_real_linux_brand_not_processor_architecture():
    from node_agent.services.inventory import _cpu_model

    with patch("node_agent.services.inventory.platform.system", return_value="Linux"), patch(
        "node_agent.services.inventory.platform.machine", return_value="x86_64",
    ), patch("node_agent.services.inventory.Path.open", return_value=io.BytesIO(
        b"processor : 0\nmodel name : Intel(R) Xeon(R) Gold 5218 CPU @ 2.30GHz\n"
    )), patch("node_agent.services.inventory._command_text") as fallback:
        assert _cpu_model() == "Intel(R) Xeon(R) Gold 5218 CPU @ 2.30GHz"
        fallback.assert_not_called()


def test_cpu_model_falls_back_to_lscpu_for_arm_and_unknown_is_not_architecture():
    from node_agent.services.inventory import _cpu_model

    with patch("node_agent.services.inventory.platform.system", return_value="Linux"), patch(
        "node_agent.services.inventory.platform.machine", return_value="aarch64",
    ), patch("node_agent.services.inventory.Path.open", side_effect=OSError), patch(
        "node_agent.services.inventory._command_text",
        return_value='{"lscpu":[{"field":"Model name:","data":"Cortex-A72"}]}',
    ) as command:
        assert _cpu_model() == "Cortex-A72"
        command.assert_called_once_with(("env", "LC_ALL=C", "lscpu", "--json"))
        command.return_value='{"lscpu":[{"field":"Model name:","data":"aarch64"}]}'
        assert _cpu_model() == ""


def test_cpu_model_uses_darwin_brand_string_and_rejects_architecture():
    from node_agent.services.inventory import _cpu_model

    with patch("node_agent.services.inventory.platform.system", return_value="Darwin"), patch(
        "node_agent.services.inventory.platform.machine", return_value="arm64",
    ), patch("node_agent.services.inventory._command_text", return_value="Apple M4 Pro\n") as command:
        assert _cpu_model() == "Apple M4 Pro"
        command.assert_called_once_with(("sysctl", "-n", "machdep.cpu.brand_string"))
        command.return_value = "arm64"
        assert _cpu_model() == ""


def test_inventory_includes_bounded_hardware_runtime_and_security_projection():
    with patch("node_agent.services.inventory._gpu_inventory", return_value=([{"name": "GPU-A", "memory_mib": 1024, "driver_version": "1"}], True)), patch(
        "node_agent.services.inventory._container_runtime", return_value={"name": "docker", "version": "27"},
    ), patch("node_agent.services.inventory._time_sync_state", return_value="synchronized"), patch(
        "node_agent.services.inventory._psutil_inventory",
        side_effect=lambda snapshot: snapshot.update({"memory_total_bytes": 16, "disks": [{"device": "disk0"}], "network_interfaces": [{"name": "en0"}]}),
    ):
        snapshot = collect_inventory({"safe": {"inventory_collect": True}})
    assert snapshot["gpus"] == [{"name": "GPU-A", "memory_mib": 1024, "driver_version": "1"}]
    assert snapshot["mig_enabled"] is True
    assert snapshot["container_runtime"] == {"name": "docker", "version": "27"}
    assert snapshot["time_synchronization_state"] == "synchronized"
    assert snapshot["memory_total_bytes"] == 16
    assert snapshot["security_capabilities"]["safe_flags"]["inventory_collect"] is True


# 硬件清单通道允许的精确键集，必须与宿主 apps/node_manager/services/inventory.py
# 的 GPU_INVENTORY_FIELDS 保持一致；任何多出的键都会让宿主丢弃整份清单。
_HOST_ALLOWED_GPU_KEYS = frozenset({
    "name", "memory_mib", "driver_version",
    "vendor", "accelerator_backend", "architecture", "generation",
    "sdk_family", "sdk_version", "compute_capability",
})


def _collector_payload(**overrides):
    """构造采集器返回的完整协议 payload，仅覆盖指定字段。"""
    base = {
        "gpu_uuid": "TCA24619050501",
        "gpu_index": 0,
        "name": "Hygon DCU BW",
        "vendor": "Hygon",
        "accelerator_backend": "hip",
        "architecture": "BW",
        "generation": "BW",
        "sdk_family": "dtk",
        "sdk_version": "1.24.0",
        "compute_capability": "0x6320",
        "driver_version": "6.3.31-V1.5.0a",
        "memory_total_mib": 65520,
        "mig_mode": "",
        "slices": [],
    }
    base.update(overrides)
    return base


def test_hardware_inventory_projects_collector_output_onto_host_contract():
    """采集器的完整字段必须裁剪成宿主白名单允许的形状。

    回归保护：曾因直接透传 14 个字段（含 gpu_uuid/mig_mode/slices）导致宿主
    ``_normalize_inventory`` 返回 None，整份硬件清单被静默丢弃。
    """
    with patch("node_agent.services.inventory.collect_accelerators", return_value=[_collector_payload()]):
        gpus, mig_enabled = _gpu_inventory()

    assert mig_enabled is False
    assert gpus == [{
        "name": "Hygon DCU BW",
        "memory_mib": 65520,
        "driver_version": "6.3.31-V1.5.0a",
        "vendor": "Hygon",
        "accelerator_backend": "hip",
        "architecture": "BW",
        "generation": "BW",
        "sdk_family": "dtk",
        "sdk_version": "1.24.0",
        "compute_capability": "0x6320",
    }]
    assert set(gpus[0]) == _HOST_ALLOWED_GPU_KEYS


def test_hardware_inventory_omits_blank_vendor_metadata():
    """缺失的厂商字段不应以空串形式写给宿主。"""
    payload = _collector_payload(vendor="", accelerator_backend="", architecture="")
    with patch("node_agent.services.inventory.collect_accelerators", return_value=[payload]):
        gpus, _ = _gpu_inventory()

    assert gpus == [{
        "name": "Hygon DCU BW",
        "memory_mib": 65520,
        "driver_version": "6.3.31-V1.5.0a",
        "generation": "BW",
        "sdk_family": "dtk",
        "sdk_version": "1.24.0",
        "compute_capability": "0x6320",
    }]


def test_hardware_inventory_stays_within_host_contract_for_legacy_nvidia_device():
    """不带厂商字段的旧设备也只输出宿主允许的三个基础键。"""
    payload = _collector_payload(
        gpu_uuid="GPU-abc", name="NVIDIA H100", vendor="NVIDIA",
        accelerator_backend="cuda", architecture="", generation="",
        sdk_family="", sdk_version="", compute_capability="",
        driver_version="550.54.15", memory_total_mib=81559,
    )
    with patch("node_agent.services.inventory.collect_accelerators", return_value=[payload]):
        gpus, _ = _gpu_inventory()

    assert gpus == [{
        "name": "NVIDIA H100",
        "memory_mib": 81559,
        "driver_version": "550.54.15",
        "vendor": "NVIDIA",
        "accelerator_backend": "cuda",
    }]


def test_inventory_action_passes_only_current_configuration_to_the_collector():
    diag_handlers._INVENTORY_CACHE.clear()
    cfg = {
        "server": {"enable_SSL": True, "require_mtls": True, "client_token": "must-not-leak"},
        "safe": {"inventory_collect": True, "network_diagnose": True, "private_value": "must-not-leak"},
    }
    ctx = RpcNodeContext(
        config_getter=lambda: cfg,
        token_getter=lambda: _TOKEN,
        outbound=GrpcOutboundBridge(lambda: "node-1"),
    )
    handler = build_grpclib_mapping(lambda: ctx)[_METHOD].func
    req = diagnostics_pb2.CollectInventoryRequest(request_id="5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0")
    meta = generate_grpc_signature(_TOKEN, _METHOD, req.SerializeToString(deterministic=True))
    stream = _UnaryStream(req, meta)
    with patch("node_agent.rpc.handlers.diagnostics.collect_inventory", return_value={"hostname": "node"}) as collect:
        asyncio.run(handler(stream))
    collect.assert_called_once_with(cfg)
    resp = stream.responses[0]
    assert resp.ok is True
    assert resp.request_id == "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0"
    assert json_fallback_to_obj(resp.result) == {"hostname": "node"}


def test_inventory_action_reuses_one_bounded_collection_for_duplicate_request_id():
    diag_handlers._INVENTORY_CACHE.clear()
    cfg = {
        "server": {"enable_SSL": True, "require_mtls": True, "client_token": "must-not-leak"},
        "safe": {"inventory_collect": True, "network_diagnose": True, "private_value": "must-not-leak"},
    }
    ctx = RpcNodeContext(
        config_getter=lambda: cfg,
        token_getter=lambda: _TOKEN,
        outbound=GrpcOutboundBridge(lambda: "node-1"),
    )
    handler = build_grpclib_mapping(lambda: ctx)[_METHOD].func
    with patch("node_agent.rpc.handlers.diagnostics.collect_inventory", return_value={"hostname": "node"}) as collect:
        for _ in range(2):
            req = diagnostics_pb2.CollectInventoryRequest(request_id="5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0")
            meta = generate_grpc_signature(_TOKEN, _METHOD, req.SerializeToString(deterministic=True))
            stream = _UnaryStream(req, meta)
            asyncio.run(handler(stream))
            assert json_fallback_to_obj(stream.responses[0].result) == {"hostname": "node"}
    collect.assert_called_once_with(cfg)
