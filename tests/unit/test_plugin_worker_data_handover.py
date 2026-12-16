"""节点插件工作进程数据目录交接测试。"""
from __future__ import annotations

import os

import pytest

if os.name != "posix":
    pytest.skip("插件数据目录 chown 交接仅在 POSIX 生效", allow_module_level=True)

import grp
import pwd
import types
from pathlib import Path

from node_agent.plugins.worker_process import _hand_over_plugin_data


def test_handover_skips_recursive_chown_for_already_owned_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """缓存目录已归属沙箱用户时不得再次递归 chown 数万个 venv 文件。"""
    data_root = tmp_path / 'data' / 'plugin_runtime' / 'demo'
    cache_file = data_root / 'cache' / 'venv' / 'bin' / 'python'
    cache_file.parent.mkdir(parents=True)
    cache_file.write_text('python', encoding='utf-8')
    plugin_root = tmp_path / 'plugins' / 'demo'
    plugin_root.mkdir(parents=True)

    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    monkeypatch.setattr(
        pwd,
        'getpwnam',
        lambda name: types.SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid()),
    )
    monkeypatch.setattr(grp, 'getgrgid', lambda gid: object())
    chown_calls: list[tuple] = []
    monkeypatch.setattr(os, 'chown', lambda *args, **kwargs: chown_calls.append(args))

    _hand_over_plugin_data({'sandbox_user': 'nobody'}, plugin_root)

    assert chown_calls == []


def test_handover_includes_managed_user_home_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """受管用户 home 根必须交接，否则降权插件无法创建临时用户。"""
    plugin_root = tmp_path / 'plugins' / 'demo'
    plugin_root.mkdir(parents=True)
    managed_root = tmp_path / 'data' / 'plugin_runtime' / 'managed_users' / 'demo'
    managed_root.mkdir(parents=True)

    target_uid = os.getuid() + 1
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    monkeypatch.setattr(
        pwd,
        'getpwnam',
        lambda name: types.SimpleNamespace(pw_uid=target_uid, pw_gid=target_uid),
    )
    monkeypatch.setattr(grp, 'getgrgid', lambda gid: object())
    chown_calls: list[tuple] = []
    monkeypatch.setattr(os, 'chown', lambda *args, **kwargs: chown_calls.append(args))

    _hand_over_plugin_data({'sandbox_user': 'nobody'}, plugin_root)

    assert managed_root in [Path(call[0]) for call in chown_calls]
