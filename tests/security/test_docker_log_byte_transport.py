"""容器日志字节传输的编码、内存上限和流释放边界。"""
import base64

import pytest

from node_agent.services.docker import DockerService


class Container:
    def __init__(self):
        self.closed = 0
        self.calls = []

    def logs(self, **kwargs):
        self.calls.append(kwargs)
        owner = self
        def chunks():
            try:
                for _ in range(40):
                    yield b"x" * 65536
            finally:
                owner.closed += 1
        return chunks()


def test_binary_delta_is_bounded_and_releases_transport():
    container = Container()
    result = DockerService(None)._container_log_delta(container, {"stdout_offset": 1,
        "stderr_offset": 0, "encoding": "base64"})
    assert set(result) == {"stdout_base64", "stderr_base64", "stdout_has_more", "stderr_has_more"}
    assert all(len(base64.b64decode(result[stream + '_base64'], validate=True)) == 256 * 1024 for stream in ('stdout', 'stderr'))
    assert result['stdout_has_more'] is True and result['stderr_has_more'] is True
    assert container.closed == 2
    assert all(call["follow"] is False and call["stream"] is True for call in container.calls)


@pytest.mark.parametrize("encoding", ["unknown", "eval", 1, False])
def test_unknown_encoding_never_reads_logs(encoding):
    container = Container()
    with pytest.raises(ValueError):
        DockerService(None)._container_log_delta(container, {"stdout_offset": 0, "encoding": encoding})
    assert container.calls == []
