"""Docker 登录配置路径解析的回退行为测试。"""
from __future__ import annotations

from pathlib import Path

import pytest

from node_agent.services import docker as docker_module


def test_docker_auth_config_path_uses_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """正常环境继续使用 ``~/.docker/config.json``。"""
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

    assert docker_module._docker_auth_config_path() == tmp_path / ".docker" / "config.json"


def test_docker_auth_config_path_falls_back_when_home_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """净化环境缺少 HOME/USERPROFILE 时退回节点数据目录而不是导入崩溃。"""
    def missing_home(cls: type[Path]) -> Path:
        del cls
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "home", classmethod(missing_home))
    monkeypatch.setattr(docker_module, "data_root", lambda: Path("/node-data"))

    assert docker_module._docker_auth_config_path() == Path("/node-data/docker/config.json")
