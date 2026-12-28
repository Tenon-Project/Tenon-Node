"""Docker 容器创建时普通卷与托管工作区挂载的合并回归。"""
from __future__ import annotations

from pathlib import Path

from node_agent.services import docker as docker_module
from node_agent.services.docker import DockerService


def test_empty_volumes_do_not_clear_managed_workspace_mount(monkeypatch, tmp_path: Path):
    """Panel 总会携带空 volumes 字段；它不得覆盖已解析的托管工作区绑定。"""
    workspace = tmp_path / "managed_workloads" / "job-1"
    for sub in ("checkpoints", "outputs"):
        (workspace / sub).mkdir(parents=True)
    monkeypatch.setattr(docker_module, "_managed_workspace_root", lambda: tmp_path / "managed_workloads")
    # This fixture models a bare-metal node; container-aware path mapping has its own tests.
    monkeypatch.setattr(DockerService, "_containerized_node", staticmethod(lambda: False))

    service = DockerService(ws=None, safe_config_getter=lambda: {})
    payload = {
        "image": "example-workload:latest",
        "volumes": {},
        "mounts": [
            {"type": "managed_workspace", "source": "", "target": "/workspace", "mode": "rw"},
            {"type": "managed_workspace", "source": "checkpoints", "target": "/workspace/checkpoints", "mode": "rw"},
        ],
        "managed_workspace": {
            "workspace_id": "job-1",
            "writable_directories": ["", "checkpoints", "outputs"],
        },
    }

    kwargs = service._container_create_kwargs(payload)

    assert kwargs["volumes"] == {
        str(workspace.resolve()): {"bind": "/workspace", "mode": "rw"},
        str((workspace / "checkpoints").resolve()): {"bind": "/workspace/checkpoints", "mode": "rw"},
    }


def test_managed_mounts_merge_with_explicit_volume(monkeypatch, tmp_path: Path):
    """显式普通卷与托管挂载同时存在时都必须保留。"""
    workspace = tmp_path / "managed_workloads" / "job-2"
    workspace.mkdir(parents=True)
    monkeypatch.setattr(docker_module, "_managed_workspace_root", lambda: tmp_path / "managed_workloads")
    # This fixture models a bare-metal node; container-aware path mapping has its own tests.
    monkeypatch.setattr(DockerService, "_containerized_node", staticmethod(lambda: False))

    service = DockerService(ws=None, safe_config_getter=lambda: {})
    payload = {
        "image": "example-workload:latest",
        "volumes": {"/host/data": {"bind": "/data", "mode": "ro"}},
        "mounts": [{"type": "managed_workspace", "source": "", "target": "/workspace", "mode": "rw"}],
        "managed_workspace": {"workspace_id": "job-2", "writable_directories": [""]},
    }

    volumes = service._container_create_kwargs(payload)["volumes"]

    assert volumes["/host/data"] == {"bind": "/data", "mode": "ro"}
    assert volumes[str(workspace.resolve())] == {"bind": "/workspace", "mode": "rw"}
