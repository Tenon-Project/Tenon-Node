"""Docker 受控工作区代码快照交付的安全回归测试。"""
from __future__ import annotations

import io
import os
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest

from node_agent.config.loader import _DEFAULT_SAFE_CONFIG
from node_agent.services.docker import DockerService
from utils.config import DEFAULT_SAFE_CONFIG
from utils.security import SecurityError


def _build_tar_gz(path: Path, members: dict[str, bytes]) -> None:
    """生成 tar.gz 归档。"""
    with tarfile.open(path, 'w:gz') as archive:
        for name, payload in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))


def _build_zip(path: Path, members: dict[str, bytes]) -> None:
    """生成 zip 归档。"""
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, payload in members.items():
            archive.writestr(name, payload)


def test_extract_code_archive_rejects_tar_bomb(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """tar.gz 解压总量超过上限时中止（不信任头部 size）。"""
    import node_agent.services.docker as docker_module

    monkeypatch.setattr(docker_module, 'MAX_CODE_ARCHIVE_TOTAL_BYTES', 1024)
    archive_path = tmp_path / 'bomb.tar.gz'
    _build_tar_gz(archive_path, {'blob.bin': b'\0' * 4096})

    with pytest.raises(SecurityError):
        DockerService._extract_code_archive(archive_path, tmp_path / 'out', 'tar.gz')


def test_extract_code_archive_rejects_zip_bomb(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """zip 解压总量按实际字节累计，超过上限立即中止。"""
    import node_agent.services.docker as docker_module

    monkeypatch.setattr(docker_module, 'MAX_CODE_ARCHIVE_TOTAL_BYTES', 1024)
    archive_path = tmp_path / 'bomb.zip'
    _build_zip(archive_path, {'blob.bin': b'\0' * 4096})

    with pytest.raises(SecurityError):
        DockerService._extract_code_archive(archive_path, tmp_path / 'out', 'zip')


def test_extract_code_archive_extracts_within_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """正常归档在限额内可安全解包，目录结构保留。"""
    import node_agent.services.docker as docker_module

    monkeypatch.setattr(docker_module, '_managed_workspace_root', lambda: tmp_path)
    archive_path = tmp_path / 'code.tar.gz'
    _build_tar_gz(archive_path, {'src/main.py': b'print(1)\n', 'README.md': b'ok'})
    destination = tmp_path / 'out'

    DockerService._extract_code_archive(archive_path, destination, 'tar.gz')

    assert (destination / 'src' / 'main.py').read_bytes() == b'print(1)\n'
    assert (destination / 'README.md').read_bytes() == b'ok'


def test_extract_code_archive_extracts_zip_within_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """zip 正常解包（不再使用 extractall）。"""
    import node_agent.services.docker as docker_module

    monkeypatch.setattr(docker_module, '_managed_workspace_root', lambda: tmp_path)
    archive_path = tmp_path / 'code.zip'
    _build_zip(archive_path, {'pkg/app.py': b'x = 1\n'})
    destination = tmp_path / 'out'

    DockerService._extract_code_archive(archive_path, destination, 'zip')

    assert (destination / 'pkg' / 'app.py').read_bytes() == b'x = 1\n'


def test_archive_member_rejects_path_traversal(tmp_path: Path) -> None:
    """代码归档成员不得逃逸到目标目录外。"""
    with pytest.raises(SecurityError):
        DockerService._validate_archive_member(tmp_path, '../../etc/passwd')


def test_archive_member_accepts_relative_source_path(tmp_path: Path) -> None:
    """正常相对源码路径可被解包。"""
    DockerService._validate_archive_member(tmp_path, 'src/main.py')


def test_code_delivery_requires_safe_workspace_id() -> None:
    """Docker 代码交付只能落在当前受控工作区目录。"""
    service = DockerService(ws=None)
    with pytest.raises(SecurityError):
        service._workspace_id({'managed_workspace': {'workspace_id': '../unsafe'}})


def test_download_sources_use_one_neutral_host_policy() -> None:
    """所有制品下载共用 host allowlist，不再按业务功能增加 safe flag。"""
    assert DEFAULT_SAFE_CONFIG['trusted_download_hosts'] == ''
    assert _DEFAULT_SAFE_CONFIG['trusted_download_hosts'] == ''
    for obsolete_key in (
        'allow_managed_workspace_private_urls',
        'allow_plugin_private_urls',
        'allow_docker_private_build_context_urls',
    ):
        assert obsolete_key not in DEFAULT_SAFE_CONFIG
        assert obsolete_key not in _DEFAULT_SAFE_CONFIG


@pytest.mark.skipif(os.name == "nt", reason="场景模拟 POSIX chown 降级；Windows 无 os.chown")
@pytest.mark.parametrize("node_uid", [1000, 0])
def test_managed_runtime_uses_node_uid_when_named_user_cannot_be_chowned(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    node_uid: int,
) -> None:
    """普通用户节点无法 chown 时，容器应降级为节点 UID 且输出目录保持私有可写。"""
    import node_agent.services.docker as docker_service_module

    workspace_id = '72663496-56a5-477d-a760-1426980f91b3'
    monkeypatch.setattr(docker_service_module, '_managed_workspace_root', lambda: tmp_path)

    def deny_chown(path: str | bytes | os.PathLike[str] | os.PathLike[bytes], uid: int, gid: int) -> None:
        """模拟普通用户无权把目录转交给 ``nobody``。"""
        del path, uid, gid
        raise PermissionError('denied')

    monkeypatch.setattr(os, 'chown', deny_chown)
    # Reproduce both intended POSIX privilege cases even in root-run CI.
    monkeypatch.setattr(os, 'geteuid', lambda: node_uid)
    monkeypatch.setattr(os, 'getegid', lambda: node_uid)
    payload: dict[str, object] = {
        'managed_workspace': {
            'workspace_id': workspace_id,
            'writable_directories': ['checkpoints'],
        },
        'user': 'nobody',
    }
    service = DockerService(ws=None)

    if node_uid == 0:
        with pytest.raises(PermissionError, match="denied"):
            service._prepare_managed_runtime(payload)
        assert payload['user'] == 'nobody'
        return
    service._prepare_managed_runtime(payload)

    checkpoint_dir = tmp_path / workspace_id / 'checkpoints'
    assert payload['user'] == f'{node_uid}:{node_uid}'
    assert checkpoint_dir.is_dir()
    assert stat.S_IMODE(checkpoint_dir.stat().st_mode) == 0o700
