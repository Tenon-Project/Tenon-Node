"""Docker 容器日志增量读取的回归测试。"""
from __future__ import annotations

from dataclasses import dataclass, field

import pytest
import base64

from node_agent.services.docker import DockerService


@dataclass
class _FakeContainer:
    """记录日志调用并返回可区分的标准输出和标准错误。"""

    stdout: bytes
    stderr: bytes
    calls: list[dict[str, object]] = field(default_factory=list)

    def logs(self, **kwargs: object) -> bytes:
        """按 Docker SDK 的 stdout/stderr 开关返回模拟日志。"""
        self.calls.append(dict(kwargs))
        include_stdout = kwargs.get("stdout") is True
        include_stderr = kwargs.get("stderr") is True
        if include_stdout and not include_stderr:
            return self.stdout
        if include_stderr and not include_stdout:
            return self.stderr
        return self.stdout + self.stderr


@dataclass(frozen=True)
class _FakeContainers:
    """提供 Docker SDK containers.get 的最小替身。"""

    container: _FakeContainer

    def get(self, container_id: str) -> _FakeContainer:
        """返回固定容器并校验调用目标。"""
        assert container_id == "container-1"
        return self.container


@dataclass(frozen=True)
class _FakeDockerClient:
    """提供 DockerService 所需的最小客户端接口。"""

    containers: _FakeContainers


def _service_with_logs(
    monkeypatch: pytest.MonkeyPatch,
    *,
    stdout: bytes,
    stderr: bytes,
) -> tuple[DockerService, _FakeContainer]:
    """创建绑定固定日志内容的 DockerService。"""
    container = _FakeContainer(stdout=stdout, stderr=stderr)
    client = _FakeDockerClient(containers=_FakeContainers(container=container))
    service = DockerService(ws=None)
    monkeypatch.setattr(service, "_docker_client", lambda: client)
    return service, container


def test_container_logs_returns_only_bytes_after_each_explicit_offset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """显式偏移模式必须分流并只返回尚未消费的日志。"""
    service, container = _service_with_logs(
        monkeypatch,
        stdout=b"step-1\nstep-2\n",
        stderr=b"warning-1\nwarning-2\n",
    )

    result = service._container(
        "logs",
        {
            "container": "container-1",
            "stdout_offset": len(b"step-1\n"),
            "stderr_offset": len(b"warning-1\n"),
        },
    )

    assert result == {"stdout": "step-2\n", "stderr": "warning-2\n"}
    assert container.calls == [
        {"stdout": True, "stderr": False, "tail": "all", "timestamps": False},
        {"stdout": False, "stderr": True, "tail": "all", "timestamps": False},
    ]


def test_base64_delta_preserves_offsets_inside_utf8_characters(monkeypatch):
    raw = "中文前缀".encode() + b"opaque-token-tail\n"
    service, _container = _service_with_logs(monkeypatch, stdout=raw, stderr=b"\xff\xfe")
    result = service._container("logs", {"container": "container-1", "stdout_offset": 1,
        "stderr_offset": 1, "encoding": "base64"})
    assert set(result) == {"stdout_base64", "stderr_base64", "stdout_has_more", "stderr_has_more"}
    assert result['stdout_has_more'] is False and result['stderr_has_more'] is False
    assert base64.b64decode(result["stdout_base64"], validate=True) == raw[1:]
    assert base64.b64decode(result["stderr_base64"], validate=True) == b"\xfe"


def test_container_logs_rejects_unknown_encoding(monkeypatch):
    service, _container = _service_with_logs(monkeypatch, stdout=b"", stderr=b"")
    with pytest.raises(ValueError, match="encoding"):
        service._container("logs", {"container": "container-1", "stdout_offset": 0, "encoding": "binary"})


def test_container_logs_offset_beyond_current_length_returns_empty_delta(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """节点或容器重启导致游标超前时不得重放完整日志。"""
    service, _container = _service_with_logs(
        monkeypatch,
        stdout=b"short\n",
        stderr=b"",
    )

    result = service._container(
        "logs",
        {
            "container": "container-1",
            "stdout_offset": 1024,
            "stderr_offset": 1024,
        },
    )

    assert result == {"stdout": "", "stderr": ""}


def test_container_logs_supports_single_stream_since_offset_contract(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Runner 的单流拉取契约也必须应用字节偏移。"""
    service, container = _service_with_logs(
        monkeypatch,
        stdout=b"first\nsecond\n",
        stderr=b"warning\n",
    )

    result = service._container(
        "logs",
        {
            "container": "container-1",
            "stream": "stdout",
            "since_offset": len(b"first\n"),
        },
    )

    assert result == "second\n"
    assert container.calls == [
        {"stdout": True, "stderr": False, "tail": "all", "timestamps": False},
    ]


def test_container_logs_rejects_negative_explicit_offset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """负偏移不得退化为完整日志读取并造成重复或越界语义。"""
    service, _container = _service_with_logs(
        monkeypatch,
        stdout=b"step\n",
        stderr=b"",
    )

    with pytest.raises(ValueError, match="stdout_offset"):
        service._container(
            "logs",
            {
                "container": "container-1",
                "stdout_offset": -1,
                "stderr_offset": 0,
            },
        )


def test_container_logs_without_offsets_keeps_legacy_text_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """普通 Docker 管理调用继续收到原有合并文本，保持协议兼容。"""
    service, container = _service_with_logs(
        monkeypatch,
        stdout=b"stdout\n",
        stderr=b"stderr\n",
    )

    result = service._container("logs", {"container": "container-1", "tail": 50})

    assert result == "stdout\nstderr\n"
    assert container.calls == [
        {"stdout": True, "stderr": True, "tail": 50, "timestamps": False},
    ]
