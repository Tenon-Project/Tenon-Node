"""节点系统用户双层隔离的真实容器 E2E。

在 debian 容器内以 root 运行 ``SystemUserService``（与 Runtime Port 同一
执行边界），验证真实 OS 层行为：useradd/usermod/setpriv、属权、跨用户
拒绝、reconcile。单测无法覆盖这些——mock 不会暴露属权问题，桌面环境
没有真实的用户数据库写路径。

环境门控：
* ``TENON_NODE_ISOLATION_E2E=1`` 才执行；
* ``TENON_NODE_ISOLATION_E2E_STAGE`` 指向包含节点源码布局与
  ``isolation_test.py`` 的暂存目录（见 docs/user-management-plan.md §20）；
* 数据目录必须用命名卷——Docker Desktop 的 macOS fakeowner 挂载会拒绝
  ``useradd --create-home`` 的目录创建序列（实测）。
"""
from __future__ import annotations

import os
import uuid

import docker
import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("TENON_NODE_ISOLATION_E2E") != "1",
    reason="set TENON_NODE_ISOLATION_E2E=1 for real-container isolation E2E",
)

#: 容器内运行所需的 apt 包。
_APT_PACKAGES = "python3 python3-pip util-linux passwd"
#: 容器内 pip 依赖（节点仓最小集）。
_PIP_PACKAGES = "peewee loguru"


def test_two_tier_isolation_in_real_container() -> None:
    """A/B 双层隔离六场景：ensure/缓存复用/跨用户拒绝/任务清理/平台保留/reconcile。"""
    client = docker.from_env()
    client.ping()
    image = os.environ.get("TENON_NODE_ISOLATION_E2E_IMAGE", "debian:bookworm-slim")
    try:
        client.images.get(image)
    except docker.errors.ImageNotFound:
        pytest.skip(f"isolation E2E image unavailable: {image}")

    staging = os.environ.get("TENON_NODE_ISOLATION_E2E_STAGE", "")
    script = staging and os.path.join(staging, "isolation_test.py")
    if not staging or not os.path.isfile(script):
        pytest.skip(
            "set TENON_NODE_ISOLATION_E2E_STAGE=<dir> containing isolation_test.py "
            "plus node_agent/ utils/ (see docs/user-management-plan.md §20)"
        )

    volume_name = f"sm-iso-e2e-{uuid.uuid4().hex[:12]}"
    container = None
    try:
        container = client.containers.run(
            image,
            entrypoint=["/bin/bash"],
            command=["-c", _container_command()],
            volumes={
                os.path.abspath(staging): {"bind": "/app", "mode": "ro"},
                volume_name: {"bind": "/data", "mode": "rw"},
            },
            detach=True,
            remove=False,
        )
        result = container.wait(timeout=900)
        logs = container.logs().decode("utf-8", errors="replace")
        exit_code = int(result.get("StatusCode", 1))
        assert exit_code == 0 and "CONTAINER-E2E-PASSED" in logs, (
            f"isolation container failed (exit={exit_code}):\n{logs[-4000:]}"
        )
    finally:
        if container is not None:
            container.remove(force=True)
        try:
            client.volumes.get(volume_name).remove()
        except Exception:  # noqa: BLE001 - 卷清理尽力而为
            pass


def _container_command() -> str:
    """组装容器内执行命令：装依赖 → 跑脚本 → 断言标记。"""
    return (
        "set -e; "
        "apt-get update -qq >/dev/null 2>&1; "
        f"DEBIAN_FRONTEND=noninteractive apt-get install -y -qq {_APT_PACKAGES} >/dev/null 2>&1; "
        f"pip3 install --quiet --break-system-packages {_PIP_PACKAGES} >/dev/null 2>&1; "
        "mkdir -p /data/plugin_runtime; "
        "python3 /app/isolation_test.py > /data/result.log 2>&1 || true; "
        "grep -q 'ISOLATION-E2E-OK' /data/result.log && echo CONTAINER-E2E-PASSED "
        "|| (echo CONTAINER-E2E-FAILED; tail -30 /data/result.log; exit 1)"
    )
