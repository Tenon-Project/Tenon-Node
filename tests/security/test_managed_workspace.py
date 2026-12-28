"""Docker 托管工作区安全边界测试。"""
from __future__ import annotations

from pathlib import Path
import hashlib
import os
import stat
from unittest.mock import AsyncMock

import pytest

from node_agent.services import docker as docker_service_module
from node_agent.services.docker import DockerService
from utils.security import SecurityError


def _service(monkeypatch: pytest.MonkeyPatch, root: Path) -> DockerService:
    """构造绑定临时托管根目录的 Docker 服务。"""
    monkeypatch.setattr(docker_service_module, "_managed_workspace_root", lambda: root)
    monkeypatch.setattr(DockerService, "_containerized_node", staticmethod(lambda: False))
    return DockerService(ws=None)


def test_workspace_remove_only_deletes_requested_child(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """递归删除只能落在固定托管根目录的单个工作区内。"""
    workspace = tmp_path / "job-abc-001"
    sibling = tmp_path / "job-abc-002"
    (workspace / "nested").mkdir(parents=True)
    sibling.mkdir()
    (workspace / "nested" / "artifact.bin").write_bytes(b"payload")

    result = _service(monkeypatch, tmp_path)._workspace(
        "remove",
        {"workspace_id": "job-abc-001"},
    )

    assert result == {"workspace_id": "job-abc-001", "removed": True}
    assert not workspace.exists()
    assert sibling.is_dir()


@pytest.mark.parametrize(
    "workspace_id",
    ("../etc", "a/b", "a\\b", "a;rm", "", ".", ".."),
)
def test_workspace_remove_rejects_unsafe_identifier(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    workspace_id: str,
) -> None:
    """工作区标识不得携带路径或命令控制字符。"""
    with pytest.raises(SecurityError):
        _service(monkeypatch, tmp_path)._workspace(
            "remove",
            {"workspace_id": workspace_id},
        )


def test_workspace_remove_is_idempotent_when_missing(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """工作区已不存在时返回幂等成功语义。"""
    result = _service(monkeypatch, tmp_path)._workspace(
        "remove",
        {"workspace_id": "job-abc-001"},
    )

    assert result == {
        "workspace_id": "job-abc-001",
        "removed": False,
        "missing": True,
    }


def test_managed_mount_resolves_inside_node_owned_workspace(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """面板只声明相对挂载，节点负责解析本地绝对路径。"""
    service = _service(monkeypatch, tmp_path)
    payload: dict[str, object] = {
        "managed_workspace": {
            "workspace_id": "job-abc-001",
            "writable_directories": ["checkpoints"],
        },
    }
    service._prepare_managed_runtime(payload)

    volumes = service._mounts_to_volumes(
        [{
            "source": "checkpoints",
            "target": "/workspace/checkpoints",
            "type": "managed_workspace",
            "mode": "rw",
        }],
        payload,
    )

    assert volumes == {
        str(tmp_path / "job-abc-001" / "checkpoints"): {
            "bind": "/workspace/checkpoints",
            "mode": "rw",
        },
    }


def test_managed_mount_rejects_undeclared_relative_source(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """托管挂载不得越过已声明的工作区目录集合。"""
    service = _service(monkeypatch, tmp_path)
    payload: dict[str, object] = {
        "managed_workspace": {
            "workspace_id": "job-abc-001",
            "writable_directories": ["checkpoints"],
        },
    }

    with pytest.raises(SecurityError):
        service._mounts_to_volumes(
            [{
                "source": "../escape",
                "target": "/workspace/escape",
                "type": "managed_workspace",
            }],
            payload,
        )


@pytest.mark.asyncio
async def test_declared_dataset_is_verified_materialized_and_mounted_read_only(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    service = _service(monkeypatch, tmp_path)
    data = b"path: ./\n"
    file_hash = hashlib.sha256(data).hexdigest()
    payload: dict[str, object] = {
        "user": "0:0" if os.name == "nt" else f"{os.geteuid()}:{os.getegid()}",
        "managed_workspace": {
            "workspace_id": "job-dataset-001",
            "writable_directories": ["checkpoints"],
        },
        "dataset_version_refs": [{
            "version_id": "version-1",
            "content_hash": "a" * 64,
            "files": [{
                "path": "data.yaml",
                "sha256": file_hash,
                "size_bytes": len(data),
                "presigned_url": "https://objects.invalid/data.yaml?signature=secret",
            }],
        }],
    }
    monkeypatch.setattr(
        docker_service_module,
        "validate_trusted_download_url",
        lambda url, **_kwargs: url,
    )

    async def download(_url, target, expected_hash, expected_size):
        assert expected_hash == file_hash
        assert expected_size == len(data)
        target.write_bytes(data)

    service._download_dataset_file = AsyncMock(side_effect=download)
    service._prepare_managed_runtime(payload)
    await service._prepare_managed_datasets(payload)

    dataset_file = tmp_path / "job-dataset-001" / "datasets" / "version-1" / "data.yaml"
    assert dataset_file.read_bytes() == data
    volumes = service._mounts_to_volumes([{
        "source": "datasets",
        "target": "/workspace/datasets",
        "type": "managed_workspace",
        "mode": "ro",
    }], payload)
    assert volumes[str(tmp_path / "job-dataset-001" / "datasets")] == {
        "bind": "/workspace/datasets",
        "mode": "ro",
    }


@pytest.mark.asyncio
async def test_declared_dataset_rejects_path_traversal_before_download(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    service = _service(monkeypatch, tmp_path)
    payload = {
        "managed_workspace": {
            "workspace_id": "job-dataset-unsafe",
            "writable_directories": ["checkpoints"],
        },
        "dataset_version_refs": [{
            "version_id": "version-1",
            "content_hash": "a" * 64,
            "files": [{
                "path": "../escape.yaml",
                "sha256": "b" * 64,
                "size_bytes": 1,
                "presigned_url": "https://objects.invalid/data.yaml",
            }],
        }],
    }
    service._download_dataset_file = AsyncMock()

    with pytest.raises(SecurityError, match="dataset 文件路径非法"):
        await service._prepare_managed_datasets(payload)
    service._download_dataset_file.assert_not_awaited()


@pytest.mark.parametrize("containerized", [False, True])
def test_managed_mount_does_not_require_arbitrary_host_mount_permission(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    containerized: bool,
) -> None:
    """节点拥有的托管目录可挂载，但不得要求开启任意宿主路径能力。"""
    monkeypatch.setattr(
        docker_service_module,
        "_managed_workspace_root",
        lambda: tmp_path,
    )
    monkeypatch.setattr(DockerService, "_containerized_node", staticmethod(lambda: containerized))
    monkeypatch.setattr(docker_service_module, "data_root", lambda: tmp_path)
    mapped_root = tmp_path / "host-mapped"
    service = DockerService(
        ws=None,
        safe_config_getter=lambda: {
            "allow_docker_host_mounts": False,
            "docker_allowed_registries": "registry.example.invalid",
            "host_data_root": str(mapped_root) if containerized else "",
        },
    )
    payload: dict[str, object] = {
        "image": "registry.example.invalid/train@sha256:" + "a" * 64,
        "managed_workspace": {
            "workspace_id": "job-abc-001",
            "writable_directories": ["checkpoints"],
        },
        "mounts": [
            {
                "source": "checkpoints",
                "target": "/workspace/checkpoints",
                "type": "managed_workspace",
                "mode": "rw",
            }
        ],
    }
    service._prepare_managed_runtime(payload)

    service._validate_container_mount_request(payload)
    kwargs = service._container_create_kwargs(payload)
    base = mapped_root if containerized else tmp_path
    assert str(base / "job-abc-001" / "checkpoints") in kwargs["volumes"]
    service._validate_container_safety(kwargs, has_managed_workspace=True)


def test_managed_mount_cannot_smuggle_arbitrary_host_bind(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """受控工作区存在时，普通 bind mount 仍受原安全开关约束。"""
    service = _service(monkeypatch, tmp_path)
    payload: dict[str, object] = {
        "image": "registry.example.invalid/train@sha256:" + "a" * 64,
        "managed_workspace": {
            "workspace_id": "job-abc-001",
            "writable_directories": ["checkpoints"],
        },
        "mounts": [
            {
                "source": "checkpoints",
                "target": "/workspace/checkpoints",
                "type": "managed_workspace",
                "mode": "rw",
            },
            {
                "source": "/tmp",
                "target": "/host-tmp",
                "type": "bind",
                "mode": "ro",
            },
        ],
    }
    service._prepare_managed_runtime(payload)

    with pytest.raises(SecurityError, match="宿主机路径挂载未启用"):
        service._validate_container_mount_request(payload)


def _mapping_service(root: Path, host_root: str) -> DockerService:
    """构造配置了宿主数据根映射的 Docker 服务。"""
    from node_agent.services.docker import DockerService as _Service
    return _Service(ws=None, safe_config_getter=lambda: {"host_data_root": host_root})


def test_managed_mount_uses_host_data_root_when_configured(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """容器化节点：托管工作区挂载必须换成宿主可见路径。

    节点自身跑在容器里经 docker.sock 创建兄弟容器时，``/app/data`` 只是节点
    容器内路径，宿主 daemon 会拒绝（``mounts denied: ... is not shared from
    the host``）。配置 ``host_data_root`` 后挂载源须替换为宿主路径。
    """
    container_root = tmp_path / "container-data"
    workspace = container_root / "managed_workloads" / "job-abc"
    (workspace / "outputs").mkdir(parents=True)
    monkeypatch.setattr(docker_service_module, "_managed_workspace_root", lambda: container_root / "managed_workloads")
    monkeypatch.setattr(docker_service_module, "data_root", lambda: container_root)

    host_root = tmp_path / "host-data"
    monkeypatch.setattr(DockerService, "_containerized_node", staticmethod(lambda: True))
    service = _mapping_service(tmp_path, str(host_root))

    volumes = service._mounts_to_volumes(
        [{"type": "managed_workspace", "source": "outputs", "target": "/workspace/outputs"}],
        {
            "request_id": "req-1",
            "managed_workspace": {
                "workspace_id": "job-abc",
                "writable_directories": ["outputs"],
            },
        },
    )

    assert list(volumes) == [str(host_root / "managed_workloads" / "job-abc" / "outputs")]


@pytest.mark.parametrize("host_root", ["", "relative", "/srv/../etc"])
def test_container_mount_requires_host_mapping(monkeypatch, tmp_path, host_root):
    service = _mapping_service(tmp_path, host_root)
    monkeypatch.setattr(DockerService, "_containerized_node", staticmethod(lambda: True))
    with pytest.raises(SecurityError, match="host_data_root"):
        service._resolve_host_mount_path(tmp_path)


def test_managed_mount_keeps_container_path_without_host_data_root(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """裸机节点不配置映射时行为不变，避免给既有部署引入路径改写。"""
    monkeypatch.setattr(DockerService, "_containerized_node", staticmethod(lambda: False))
    container_root = tmp_path / "container-data"
    workspace = container_root / "managed_workloads" / "job-abc"
    (workspace / "outputs").mkdir(parents=True)
    monkeypatch.setattr(docker_service_module, "_managed_workspace_root", lambda: container_root / "managed_workloads")
    monkeypatch.setattr(docker_service_module, "data_root", lambda: container_root)

    service = _mapping_service(tmp_path, "")

    volumes = service._mounts_to_volumes(
        [{"type": "managed_workspace", "source": "outputs", "target": "/workspace/outputs"}],
        {
            "request_id": "req-1",
            "managed_workspace": {
                "workspace_id": "job-abc",
                "writable_directories": ["outputs"],
            },
        },
    )

    assert list(volumes) == [str(workspace / "outputs")]


def test_host_data_root_mapping_rejects_paths_outside_the_data_root(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """只映射数据根之下的路径，其他路径原样返回，避免越权改写。"""
    container_root = tmp_path / "container-data"
    container_root.mkdir()
    outside = tmp_path / "elsewhere" / "artifact.bin"
    outside.parent.mkdir()
    outside.write_bytes(b"x")
    monkeypatch.setattr(docker_service_module, "data_root", lambda: container_root)

    host_root = tmp_path / "host-data"
    service = _mapping_service(tmp_path, str(host_root))

    assert service._resolve_host_mount_path(outside) == outside


def test_root_managed_workspace_mount_is_not_dropped(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """空 source 表示工作区根，不能被 ``a or b`` 链当成空值跳过。

    回归背景：``_mounts_to_volumes`` 早先用
    ``source = item.get("source") or item.get("src") or item.get("host")``，
    工作区根挂载（``source=""``）因此被 ``if not source: continue`` 丢弃，
    容器的 ``/workspace`` 仍指向镜像里归 root 的目录，训练进程写
    ``/workspace/outputs`` 得到 ``PermissionError``。
    """
    container_root = tmp_path / "container-data"
    workspace = container_root / "managed_workloads" / "job-abc"
    workspace.mkdir(parents=True)
    monkeypatch.setattr(docker_service_module, "_managed_workspace_root", lambda: container_root / "managed_workloads")
    monkeypatch.setattr(docker_service_module, "data_root", lambda: container_root)

    service = _service(monkeypatch, container_root / "managed_workloads")

    volumes = service._mounts_to_volumes(
        [{"type": "managed_workspace", "source": "", "target": "/workspace"}],
        {
            "request_id": "req-1",
            "managed_workspace": {
                "workspace_id": "job-abc",
                "writable_directories": [""],
            },
        },
    )

    assert list(volumes) == [str(workspace)]
    assert volumes[str(workspace)]["bind"] == "/workspace"


@pytest.mark.asyncio
async def test_dataset_download_resumes_from_partial_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """已存在的 .part 片段必须续传而不是从头重下。

    散图数据集单文件可能很大，中断后从头再来会把总耗时放大数倍。
    """
    service = _service(monkeypatch, tmp_path)
    target = tmp_path / "resume.bin"
    payload = b"0123456789"
    prefix = payload[:4]
    temporary = target.with_name(f".{target.name}.part")
    temporary.write_bytes(prefix)
    expected_hash = hashlib.sha256(payload).hexdigest()

    seen_ranges: list[str] = []

    class _Response:
        status = 206

        class content:
            @staticmethod
            async def iter_chunked(_size):
                yield payload[4:]

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class _Session:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        def get(self, url, headers=None, allow_redirects=False):
            seen_ranges.append(str((headers or {}).get("Range") or ""))
            return _Response()

    monkeypatch.setattr(docker_service_module.aiohttp, "ClientSession", _Session)

    await service._download_dataset_file("https://objects.invalid/x", target, expected_hash, len(payload))

    assert seen_ranges == ["bytes=4-"]
    assert target.read_bytes() == payload


@pytest.mark.asyncio
async def test_dataset_download_does_not_retry_checksum_mismatch(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """摘要不符属内容错误，重试无意义且会放大错误。"""
    service = _service(monkeypatch, tmp_path)
    target = tmp_path / "bad.bin"
    calls: list[int] = []

    async def _attempt(_url, _tmp, _hash, _size):
        calls.append(1)
        raise SecurityError("dataset 文件 SHA-256 校验失败")

    monkeypatch.setattr(service, "_download_dataset_attempt", _attempt)

    with pytest.raises(SecurityError):
        await service._download_dataset_file("https://objects.invalid/x", target, "a" * 64, 4)

    assert len(calls) == 1


@pytest.mark.asyncio
async def test_dataset_download_pool_reports_first_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """并发下载中任一文件失败都必须让整体失败，不能静默放过。"""
    service = _service(monkeypatch, tmp_path)

    async def _download(url, target, _hash, _size):
        if "bad" in url:
            raise SecurityError("dataset 文件 SHA-256 校验失败")
        target.write_bytes(b"ok")

    monkeypatch.setattr(service, "_download_dataset_file", _download)

    downloads = [
        ("https://objects.invalid/good-1", tmp_path / "a.txt", "a" * 64, 2),
        ("https://objects.invalid/bad", tmp_path / "b.txt", "b" * 64, 2),
        ("https://objects.invalid/good-2", tmp_path / "c.txt", "c" * 64, 2),
    ]

    with pytest.raises(SecurityError):
        await service._download_dataset_files(downloads)


@pytest.mark.asyncio
async def test_tar_dataset_volume_is_downloaded_and_extracted(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """tar 分卷必须解包出与原始成员一致的文件树。"""
    import io
    import tarfile

    service = _service(monkeypatch, tmp_path)
    staging = tmp_path / "staging"
    staging.mkdir()

    members = {"a.txt": b"alpha", "dir/b.bin": bytes(range(8))}
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, payload in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    volume_bytes = buffer.getvalue()
    volume_hash = hashlib.sha256(volume_bytes).hexdigest()

    monkeypatch.setattr(
        docker_service_module,
        "validate_trusted_download_url",
        lambda url, **_kwargs: url,
    )

    async def _download(_url, target, expected_hash, expected_size):
        assert expected_hash == volume_hash
        Path(target).write_bytes(volume_bytes)

    monkeypatch.setattr(service, "_download_dataset_file", _download)

    free_before = sum(len(p) for p in members.values())
    total = await service._materialize_dataset_tar(
        staging,
        [{
            "volume_index": 0,
            "object_key_hint": "volume-00000.tar",
            "size_bytes": len(volume_bytes),
            "sha256": volume_hash,
            "presigned_url": "https://objects.invalid/volume-00000.tar",
        }],
    )

    assert total == len(volume_bytes)
    assert (staging / "a.txt").read_bytes() == members["a.txt"]
    assert (staging / "dir" / "b.bin").read_bytes() == members["dir/b.bin"]
    assert free_before == sum(len(p) for p in members.values())


@pytest.mark.asyncio
async def test_tar_dataset_volume_rejects_path_traversal(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """分卷成员使用 ../ 逃逸时必须拒绝整个解包。"""
    import io
    import tarfile

    service = _service(monkeypatch, tmp_path)
    staging = tmp_path / "staging2"
    staging.mkdir()

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo(name="../escape.txt")
        payload = b"pwned"
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    volume_bytes = buffer.getvalue()
    volume_hash = hashlib.sha256(volume_bytes).hexdigest()

    monkeypatch.setattr(
        docker_service_module,
        "validate_trusted_download_url",
        lambda url, **_kwargs: url,
    )

    async def _download(_url, target, _h, _s):
        Path(target).write_bytes(volume_bytes)

    monkeypatch.setattr(service, "_download_dataset_file", _download)

    with pytest.raises(SecurityError):
        await service._materialize_dataset_tar(
            staging,
            [{
                "volume_index": 0,
                "object_key_hint": "volume-00000.tar",
                "size_bytes": len(volume_bytes),
                "sha256": volume_hash,
                "presigned_url": "https://objects.invalid/v0.tar",
            }],
        )
    assert not (tmp_path / "escape.txt").exists()


@pytest.mark.asyncio
async def test_tar_dataset_volume_skips_symlink_members(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """符号链接成员必须被跳过，不得写入文件系统。"""
    import io
    import tarfile

    service = _service(monkeypatch, tmp_path)
    staging = tmp_path / "staging3"
    staging.mkdir()

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        link = tarfile.TarInfo(name="evil-link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        archive.addfile(link)
        info = tarfile.TarInfo(name="ok.txt")
        payload = b"fine"
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    volume_bytes = buffer.getvalue()
    volume_hash = hashlib.sha256(volume_bytes).hexdigest()

    monkeypatch.setattr(
        docker_service_module,
        "validate_trusted_download_url",
        lambda url, **_kwargs: url,
    )

    async def _download(_url, target, _h, _s):
        Path(target).write_bytes(volume_bytes)

    monkeypatch.setattr(service, "_download_dataset_file", _download)

    await service._materialize_dataset_tar(
        staging,
        [{
            "volume_index": 0,
            "object_key_hint": "volume-00000.tar",
            "size_bytes": len(volume_bytes),
            "sha256": volume_hash,
            "presigned_url": "https://objects.invalid/v0.tar",
        }],
    )

    assert not (staging / "evil-link").exists()
    assert (staging / "ok.txt").read_bytes() == b"fine"


def test_remove_path_handles_readonly_dataset_tree(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """数据集树以只读权限交付后仍必须可被重试派发清理。"""
    service = _service(monkeypatch, tmp_path)
    target = tmp_path / "job-abc-001" / "datasets" / "version-1"
    target.mkdir(parents=True)
    sample = target / "sample.txt"
    sample.write_text("payload", encoding="utf-8")
    sample.chmod(0o400)
    target.chmod(0o500)

    service._remove_path(target)

    assert not target.exists()


def test_remove_path_keeps_shared_parent_permissions(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """清理只读子树不得把仍存活的共享父目录权限收窄。"""
    service = _service(monkeypatch, tmp_path)
    parent = tmp_path / "job-abc-001" / "datasets"
    target = parent / "version-1"
    target.mkdir(parents=True)
    (target / "sample.txt").write_text("payload", encoding="utf-8")
    target.chmod(0o500)
    parent.chmod(0o750)

    service._remove_path(target)

    assert not target.exists()
    if os.name != "nt":
        assert stat.S_IMODE(parent.stat().st_mode) == 0o750
