import os

import pytest

from node_agent.services.workload_files import _open_regular_file, _path
from utils.security import SecurityError


@pytest.mark.parametrize("path", ["../escaped", "/absolute", "sub//file", "sub/../file", "sub/*.bin", "C:\\file"])
def test_workload_files_reject_ambiguous_paths(path):
    with pytest.raises(SecurityError):
        _path(path)


def test_workload_file_opens_only_regular_files_without_links(tmp_path):
    root = tmp_path / "workload"
    outputs = root / "outputs"
    outputs.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "file"
    secret.write_bytes(b"outside the workload")
    (outputs / "real").write_bytes(b"artifact")
    (outputs / "symlink").symlink_to(secret)
    (outputs / "redirect").symlink_to(outside, target_is_directory=True)
    os.link(secret, outputs / "hardlink")
    with _open_regular_file(root, ("outputs", "real")) as (stream, size):
        assert size == 8
        assert stream.read() == b"artifact"
    for parts in (("outputs", "symlink"), ("outputs", "redirect", "file"), ("outputs", "hardlink")):
        with pytest.raises((OSError, SecurityError)):
            with _open_regular_file(root, parts):
                pytest.fail("linked file was opened")
