"""Docker Compose 宿主机项目发现、去重合并与外部项目操作单元测试。"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from node_agent.services import docker as docker_mod
from node_agent.services.docker import DockerService


def _make_service() -> DockerService:
    return DockerService(
        ws=None,
        safe_config_getter=lambda: {
            "docker_manager": True,
            "docker_compose_manage": True,
        },
    )


def _completed(stdout: str = "", returncode: int = 0, stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=["docker"], returncode=returncode, stdout=stdout, stderr=stderr)


def test_compose_list_discovers_managed_ls_json_array_and_label_fallback(tmp_path: Path, monkeypatch) -> None:
    base_dir = tmp_path / "managed_compose"
    managed_dir = base_dir / "panel-app"
    managed_dir.mkdir(parents=True)
    managed_file = managed_dir / "compose.yml"
    managed_file.write_text("services:\n  web:\n    image: nginx:alpine\n", encoding="utf-8")

    ext_dir = tmp_path / "opt_ext"
    ext_dir.mkdir()
    ext_file = ext_dir / "docker-compose.yml"
    ext_file.write_text("services:\n  api:\n    image: python:3.11\n", encoding="utf-8")

    stopped_dir = tmp_path / "opt_stopped"
    stopped_dir.mkdir()
    stopped_file = stopped_dir / "compose.yaml"
    stopped_file.write_text("services:\n  worker:\n    image: alpine:latest\n", encoding="utf-8")

    monkeypatch.setattr(docker_mod, "_COMPOSE_BASE_DIR", base_dir)
    monkeypatch.setattr(docker_mod.shutil, "which", lambda cmd: "/usr/bin/docker")

    ls_payload = json.dumps([
        {
            "Name": "panel-app",
            "Status": "running(1)",
            "ConfigFiles": str(managed_file),
        },
        {
            "Name": "host-stack",
            "Status": "running(2), exited(1)",
            "ConfigFiles": str(ext_file),
        },
    ])

    def fake_run(cmd, **kwargs):
        if cmd[:4] == ["docker", "compose", "ls", "--all"]:
            return _completed(stdout=ls_payload)
        if "ps" in cmd:
            return _completed(stdout='{"ID":"c1","Name":"panel-app-web-1","Service":"web","State":"running"}\n')
        return _completed()

    fake_containers = [
        SimpleNamespace(
            short_id="aaa111",
            name="host-stack-api-1",
            status="running",
            labels={
                "com.docker.compose.project": "host-stack",
                "com.docker.compose.service": "api",
                "com.docker.compose.project.config_files": str(ext_file),
                "com.docker.compose.project.working_dir": str(ext_dir),
            },
            image=SimpleNamespace(tags=["python:3.11"]),
            attrs={},
        ),
        SimpleNamespace(
            short_id="bbb222",
            name="label-only-worker-1",
            status="exited",
            labels={
                "com.docker.compose.project": "label-only",
                "com.docker.compose.service": "worker",
                "com.docker.compose.project.config_files": str(stopped_file),
                "com.docker.compose.project.working_dir": str(stopped_dir),
            },
            image=SimpleNamespace(tags=["alpine:latest"]),
            attrs={},
        ),
    ]
    fake_client = MagicMock()
    fake_client.containers.list.return_value = fake_containers

    svc = _make_service()
    with patch.object(docker_mod.subprocess, "run", side_effect=fake_run), patch.object(
        svc, "_docker_client", return_value=fake_client
    ):
        projects = svc._compose_list()

    by_name = {p["project"]: p for p in projects}
    assert set(by_name.keys()) == {"panel-app", "host-stack", "label-only"}

    # 托管项目优先保留 managed=True 且去重
    assert by_name["panel-app"]["managed"] is True
    assert by_name["panel-app"]["running_count"] == 1
    assert by_name["panel-app"]["container_count"] == 1

    # docker compose ls 发现的外部项目合并容器列表与配置路径
    assert by_name["host-stack"]["managed"] is False
    assert by_name["host-stack"]["path"] == str(ext_file.resolve())
    assert by_name["host-stack"]["working_dir"] == str(ext_dir.resolve())
    assert by_name["host-stack"]["status"] == "running(2), exited(1)"
    assert by_name["host-stack"]["container_count"] == 1
    assert by_name["host-stack"]["running_count"] == 1
    assert "python:3.11" in by_name["host-stack"]["content"]

    # 容器标签兜底发现的已停止外部项目
    assert by_name["label-only"]["managed"] is False
    assert by_name["label-only"]["path"] == str(stopped_file.resolve())
    assert by_name["label-only"]["container_count"] == 1
    assert by_name["label-only"]["running_count"] == 0
    assert by_name["label-only"]["status"] == "exited(1)"


def test_compose_operations_work_on_external_project_and_block_delete_and_traversal(
    tmp_path: Path, monkeypatch
) -> None:
    base_dir = tmp_path / "managed_compose"
    base_dir.mkdir()
    ext_dir = tmp_path / "srv_stack"
    ext_dir.mkdir()
    ext_file = ext_dir / "docker-compose.yml"
    ext_file.write_text("services:\n  redis:\n    image: redis:7\n", encoding="utf-8")

    monkeypatch.setattr(docker_mod, "_COMPOSE_BASE_DIR", base_dir)
    monkeypatch.setattr(docker_mod.shutil, "which", lambda cmd: "/usr/bin/docker")

    # 使用 JSON-lines 格式验证 docker compose ls 解析
    ls_lines = "\n".join([
        json.dumps({"Name": "srv.stack", "Status": "running(1)", "ConfigFiles": str(ext_file)}),
        json.dumps({"Name": "evil-stack", "Status": "exited(1)", "ConfigFiles": "/opt/../etc/passwd"}),
        json.dumps({"Name": "missing-stack", "Status": "exited(1)", "ConfigFiles": str(tmp_path / "missing.yml")}),
    ])

    recorded_cmds: list[tuple[list[str], str | None]] = []

    def fake_run(cmd, **kwargs):
        if cmd[:4] == ["docker", "compose", "ls", "--all"]:
            return _completed(stdout=ls_lines)
        recorded_cmds.append((cmd, kwargs.get("cwd")))
        if "ps" in cmd:
            return _completed(stdout='{"Name":"srv-redis-1","State":"running"}\n')
        if "config" in cmd:
            return _completed(stdout="name: srv.stack\nservices:\n  redis:\n    image: redis:7\n")
        return _completed(stdout="ok")

    svc = _make_service()
    with patch.object(docker_mod.subprocess, "run", side_effect=fake_run), patch.object(
        svc, "_docker_client", side_effect=RuntimeError("sdk unavailable")
    ):
        ps_res = svc._compose("ps", {"project": "srv.stack"})
        assert ps_res["ok"] is True
        assert ps_res["data"][0]["State"] == "running"

        cfg_res = svc._compose("config", {"project": "srv.stack"})
        assert cfg_res["managed"] is False
        assert "redis:7" in cfg_res["content"]
        assert "name: srv.stack" in cfg_res["rendered"]

        for op in ("logs", "up", "down", "start", "stop", "restart", "pull"):
            res = svc._compose(op, {"project": "srv.stack"})
            assert res["ok"] is True

        # 验证外部项目传递了 -p 和 -f 及正确 cwd
        assert recorded_cmds[0][0][:6] == [
            "docker", "compose", "-p", "srv.stack", "-f", str(ext_file.resolve()),
        ]
        assert recorded_cmds[0][1] == str(ext_dir.resolve())

        # 禁止删除非托管外部项目（不得 rmtree 宿主机目录）
        with pytest.raises(ValueError, match="仅支持删除面板托管"):
            svc._compose("delete", {"project": "srv.stack"})
        assert ext_dir.exists()

        # 拒绝路径穿越与不存在的配置文件
        with pytest.raises(ValueError, match="配置文件路径非法"):
            svc._compose("ps", {"project": "evil-stack"})
        with pytest.raises(ValueError, match="配置文件不存在"):
            svc._compose("ps", {"project": "missing-stack"})
