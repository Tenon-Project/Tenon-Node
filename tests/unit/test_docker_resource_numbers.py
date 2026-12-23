"""Docker create resource bounds across protobuf Struct and SDK serialization."""
from __future__ import annotations

import json
import math

import pytest

from node_agent.gen.tenon_proto.tenon.node.v1.docker_pb2 import DockerContainerCreateRequest
from node_agent.rpc.handlers.docker import _map_container_create, _req_to_payload
from node_agent.services.docker import DockerService


_GIB = 1024 ** 3


def _wire(**kwargs):
    value = DockerContainerCreateRequest(image="ubuntu:latest", **kwargs)
    return DockerContainerCreateRequest.FromString(value.SerializeToString())


def _kwargs(request):
    return DockerService(None, safe_config_getter=lambda: {})._container_create_kwargs(
        _map_container_create(request, _req_to_payload(request))
    )


def test_protobuf_struct_to_real_docker_sdk_host_config_uses_integral_resources():
    from docker.types import HostConfig

    request = DockerContainerCreateRequest(image="ubuntu:latest", cpu_limit=1.0)
    request.options.data.update({
        "memory": _GIB, "cpu_shares": 128, "pids_limit": 64,
        "device_requests": [{"Count": 2, "Capabilities": [["gpu"]]}],
        "restart_policy": {"Name": "on-failure", "MaximumRetryCount": 3},
    })
    request = DockerContainerCreateRequest.FromString(request.SerializeToString())
    assert type(_req_to_payload(request)["options"]["memory"]) is float
    kwargs = _kwargs(request)
    host_config = HostConfig(version="1.43", **{key: kwargs[key] for key in (
        "mem_limit", "nano_cpus", "cpu_shares", "pids_limit", "device_requests", "restart_policy",
    )})
    payload = json.loads(json.dumps(host_config))
    for key, expected in {"Memory": _GIB, "NanoCpus": 1_000_000_000, "CpuShares": 128, "PidsLimit": 64}.items():
        assert type(payload[key]) is int and payload[key] == expected
    assert type(payload["DeviceRequests"][0]["Count"]) is int
    assert payload["DeviceRequests"][0]["Count"] == 2
    assert type(payload["RestartPolicy"]["MaximumRetryCount"]) is int
    assert payload["RestartPolicy"]["MaximumRetryCount"] == 3


def test_exact_json_fallback_bytes_preserve_int64_and_typed_proto_numeric_strings():
    exact = (1 << 53) + 1
    request = DockerContainerCreateRequest(image="ubuntu:latest", cpu_shares=256, nano_cpus=1_500_000_000, pids_limit=-1)
    request.options.data.update({"memory": exact})
    request.options.json_bytes = json.dumps({"memory": exact}).encode()
    request = DockerContainerCreateRequest.FromString(request.SerializeToString())
    assert _req_to_payload(request)["options"]["memory"] != exact
    kwargs = _kwargs(request)
    assert kwargs["mem_limit"] == exact and type(kwargs["mem_limit"]) is int
    assert kwargs["cpu_shares"] == 256 and type(kwargs["cpu_shares"]) is int
    assert kwargs["nano_cpus"] == 1_500_000_000
    assert kwargs["pids_limit"] == -1


@pytest.mark.parametrize("field,value", [
    ("memory", 1073741824.5), ("memory", True), ("memory", math.nan),
    ("memory", math.inf), ("memory", float(1 << 53)), ("memory", 1 << 63),
    ("mem_limit", "0.5b"), ("mem_limit", "1e-999999999m"), ("mem_limit", "-1"),
    ("nano_cpus", 1.5), ("nano_cpus", False), ("nano_cpus", -1),
    ("cpu_shares", 2.5), ("pids_limit", -2), ("pids_limit", 5.5),
    ("cpu_limit", -1.0), ("cpu_limit", math.nan), ("cpu_limit", True), ("cpu_limit", 1e-10),
    ("cpu_limit", 1e20),
    ("device_requests", [{"Count": 1.5, "Capabilities": [["gpu"]]}]),
    ("device_requests", [{"Count": True, "Capabilities": [["gpu"]]}]),
    ("restart_policy", {"Name": "on-failure", "MaximumRetryCount": 2.5}),
])
def test_invalid_resources_are_rejected_before_docker_create(field, value):
    with pytest.raises(ValueError):
        DockerService(None, safe_config_getter=lambda: {})._container_create_kwargs(
            {"image": "ubuntu:latest", field: value}
        )


def test_struct_non_integral_memory_and_options_conflicts_fail_closed():
    invalid = DockerContainerCreateRequest(image="ubuntu:latest")
    invalid.options.data.update({"memory": 1.5})
    with pytest.raises(ValueError):
        _kwargs(DockerContainerCreateRequest.FromString(invalid.SerializeToString()))
    conflicting = DockerContainerCreateRequest(image="ubuntu:latest", cpu_shares=128)
    conflicting.options.data.update({"cpu_shares": 256})
    with pytest.raises(ValueError):
        _kwargs(DockerContainerCreateRequest.FromString(conflicting.SerializeToString()))
    conflicting.options.data.update({"cpu_shares": 128})
    assert _kwargs(conflicting)["cpu_shares"] == 128
    with pytest.raises(ValueError):
        DockerService(None, safe_config_getter=lambda: {})._container_create_kwargs(
            {"image": "ubuntu:latest", "cpu_limit": 1, "nano_cpus": 0})


def test_legitimate_memory_units_and_cpu_ratio_preserve_exact_limits():
    kwargs = _kwargs(_wire(mem_limit="1.5g", cpu_limit=1.5))
    assert kwargs["mem_limit"] == 3 * _GIB // 2
    assert kwargs["nano_cpus"] == 1_500_000_000
    direct = DockerService(None, safe_config_getter=lambda: {})._container_create_kwargs(
        {"image": "ubuntu:latest", "memory": float(_GIB), "mem_limit": "1g",
         "cpu_limit": 1.0, "nano_cpus": 1_000_000_000.0, "pids_limit": -1}
    )
    assert direct["mem_limit"] == _GIB and direct["nano_cpus"] == 1_000_000_000 and direct["pids_limit"] == -1
