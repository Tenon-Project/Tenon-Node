"""节点托管代码快照到真实 Docker 容器的数据面 E2E。"""
from __future__ import annotations

import functools
import hashlib
import json
import os
import tarfile
import threading
import uuid
from contextlib import contextmanager
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import docker
import pytest

from node_agent.services import docker as docker_service_module
from node_agent.services.docker import DockerService


pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.skipif(
        os.environ.get("TENON_NODE_DOCKER_E2E") != "1",
        reason="set TENON_NODE_DOCKER_E2E=1 for real Docker execution",
    ),
]


class _WebSocket:
    def __init__(self) -> None:
        self.messages: list[dict[str, object]] = []

    async def websocket_send_json(self, value: dict[str, object]) -> None:
        self.messages.append(value)


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, _format: str, *_args: object) -> None:
        return


@contextmanager
def _serve_directory(directory: Path):
    handler = functools.partial(_QuietHandler, directory=str(directory))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _archive_source(tmp_path: Path) -> tuple[Path, str]:
    source = tmp_path / "source"
    source.mkdir()
    (source / "train.py").write_text(
        """from pathlib import Path
import json

payload = {
    "source_marker": "workspace-snapshot-executed",
}
probe = Path(__file__).parent / ".write-probe"
try:
    probe.write_text("denied", encoding="utf-8")
except OSError:
    payload["code_read_only"] = True
else:
    probe.unlink(missing_ok=True)
    payload["code_read_only"] = False
target = Path("/workspace/checkpoints/result.json")
target.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
print("managed-code-e2e-ok", flush=True)
""",
        encoding="utf-8",
    )
    archive = tmp_path / "snapshot.tar.gz"
    with tarfile.open(archive, "w:gz") as handle:
        handle.add(source / "train.py", arcname="train.py")
    return archive, hashlib.sha256(archive.read_bytes()).hexdigest()


def _result(message: dict[str, object]) -> dict[str, object]:
    assert message["action"] == "docker:result"
    data = message["data"]
    assert isinstance(data, dict)
    assert data["ok"] is True, data
    result = data.get("data")
    assert isinstance(result, dict)
    return result


async def test_managed_snapshot_executes_in_real_non_root_read_only_container(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = docker.from_env()
    client.ping()
    image = os.environ.get(
        "TENON_NODE_DOCKER_E2E_IMAGE",
        "tenon-django:workspace-e2e-current",
    )
    try:
        client.images.get(image)
    except docker.errors.ImageNotFound:
        pytest.skip(f"real Docker E2E image is unavailable: {image}")

    archive, content_hash = _archive_source(tmp_path)
    managed_root = tmp_path / "managed-workloads"
    monkeypatch.setattr(
        docker_service_module,
        "_managed_workspace_root",
        lambda: managed_root,
    )
    websocket = _WebSocket()
    safe = {
        "docker_manager": True,
        "docker_container_manage": True,
        "allow_unrestricted_docker_registries": True,
        "allow_docker_host_mounts": False,
        "allow_docker_privileged": False,
        "trusted_download_hosts": "127.0.0.1",
        "allow_insecure_trusted_download_http": True,
    }
    service = DockerService(websocket, safe_config_getter=lambda: safe)
    workspace_id = f"neutral-job-{uuid.uuid4().hex[:12]}"
    container_name = f"sm-node-managed-e2e-{uuid.uuid4().hex[:12]}"
    container_id = ""

    with _serve_directory(tmp_path) as port:
        create_payload: dict[str, object] = {
            "request_id": str(uuid.uuid4()),
            "image": image,
            "name": container_name,
            "entrypoint": ["python"],
            "command": ["/workspace/code/train.py"],
            "environment": {
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONUNBUFFERED": "1",
            },
            "working_dir": "/workspace/code",
            "user": f"{os.getuid()}:{os.getgid()}",
            "read_only": True,
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "pids_limit": 64,
            "memory": 256 * 1024**2,
            "pull_missing": False,
            "managed_workspace": {
                "workspace_id": workspace_id,
                "writable_directories": ["checkpoints"],
            },
            "code_repo_ref": {
                "snapshot_id": f"snapshot-{uuid.uuid4().hex[:12]}",
                "object_key": "neutral-e2e/snapshot.tar.gz",
                "content_hash": content_hash,
                "archive_format": "tar.gz",
                "commit_sha": "a" * 40,
                "presigned_url": f"http://127.0.0.1:{port}/{archive.name}",
            },
            "mounts": [
                {
                    "source": "code",
                    "target": "/workspace/code",
                    "type": "managed_workspace",
                    "mode": "ro",
                },
                {
                    "source": "checkpoints",
                    "target": "/workspace/checkpoints",
                    "type": "managed_workspace",
                    "mode": "rw",
                },
            ],
        }
        try:
            await service.handle("container", "create", create_payload)
            created = _result(websocket.messages[-1])
            container_id = str(created.get("id") or "")
            assert container_id

            await service.handle(
                "container",
                "start",
                {"request_id": str(uuid.uuid4()), "container": container_id},
            )
            _result(websocket.messages[-1])
            container = client.containers.get(container_id)
            wait_result = container.wait(timeout=60)
            assert int(wait_result.get("StatusCode", -1)) == 0
            assert "managed-code-e2e-ok" in container.logs().decode(
                "utf-8",
                errors="replace",
            )
            result_file = managed_root / workspace_id / "checkpoints" / "result.json"
            assert json.loads(result_file.read_text(encoding="utf-8")) == {
                "code_read_only": True,
                "source_marker": "workspace-snapshot-executed",
            }
        finally:
            if container_id:
                await service.handle(
                    "container",
                    "remove",
                    {
                        "request_id": str(uuid.uuid4()),
                        "container": container_id,
                        "force": True,
                    },
                )
            await service.handle(
                "workspace",
                "remove",
                {
                    "request_id": str(uuid.uuid4()),
                    "workspace_id": workspace_id,
                },
            )

    assert not managed_root.joinpath(workspace_id).exists()
    assert not client.containers.list(all=True, filters={"name": container_name})
