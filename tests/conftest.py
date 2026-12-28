"""节点侧测试的全局夹具。

存储切换锁、切换标记与回执都锚定在"权威 config.toml 所在安装目录"，
生产默认值取进程 cwd。测试若不重定向，会往**仓库根目录**写
`data/.storage_degraded` 之类的文件——一旦某个用例写入 degraded 标记，
同进程后续所有用例都会被判定为"存储降级"而失败（真实发生过）。
"""
from __future__ import annotations

import os
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest


# 根目录下的这两份历史脚本在模块导入时直接执行 POSIX shell / 伪终端代码，
# 不包含测试用例；Windows 上会在收集阶段直接失败。
if sys.platform == "win32":
    collect_ignore = ["test_subprocess.py", "test_terminal.py"]


@pytest.fixture(autouse=True)
def isolated_node_root(monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """把节点安装根指向一次性临时目录。"""
    with tempfile.TemporaryDirectory() as directory:
        monkeypatch.setenv("TENON_NODE_ROOT", directory)
        yield Path(directory)


@pytest.fixture(autouse=True)
def isolated_host_identity_policy(monkeypatch):
    """Use an explicit neutral empty operator policy in isolated node tests."""
    import hashlib
    import json
    from node_agent.plugins import identity_policy
    raw=json.dumps({"schema":1,"release_sha256":"a"*64,"docker_profiles":[],"protected_workload_owners":[]}).encode()
    monkeypatch.setattr(identity_policy,"_policy",None)
    identity_policy.install_reviewed_identity_policy(identity_policy.parse_identity_policy(raw,
        expected_policy_sha256=hashlib.sha256(raw).hexdigest(),expected_release_sha256="a"*64))
