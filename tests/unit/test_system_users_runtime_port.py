"""Runtime Port 临时用户方法的权限与隔离测试。"""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from node_agent.plugins.runtime_port import NodePluginRuntimePort


class _Websocket:
    """记录回传消息的空实现。"""

    async def websocket_send_json(self, payload: dict[str, object]) -> None:
        del payload


def _port(tmp_path: Path, *, permissions: tuple[str, ...], capabilities: tuple[str, ...]) -> NodePluginRuntimePort:
    """构建带指定权限与能力的 Port。"""
    return NodePluginRuntimePort(
        plugin_id="owner-a",
        websocket=_Websocket(),
        config_getter=lambda: {
            "plugin_runtime": {"data_root": str(tmp_path / "plugin_runtime")},
            "user_management": {"enforce_quota": "off"},
        },
        permissions=permissions,
        capabilities=capabilities,
        root=tmp_path / "plugin_runtime",
    )


class TestTemporaryUserGates:
    """权限 / 能力 / owner 三重门。"""

    def test_requires_permission(self, tmp_path: Path) -> None:
        """未声明 runtime.user.managed 时在构造阶段即拒绝能力声明。"""
        with pytest.raises(PermissionError):
            _port(tmp_path, permissions=(), capabilities=("user.managed",))

    def test_requires_capability(self, tmp_path: Path) -> None:
        """有权限但未声明能力时同样拒绝。"""
        port = _port(tmp_path, permissions=("runtime.user.managed",), capabilities=())
        with pytest.raises(PermissionError):
            asyncio.run(port.ensure_temporary_user("panel-user-1"))
        asyncio.run(port.close())

    def test_capability_validation_rejects_wildcard_for_critical(self, tmp_path: Path) -> None:
        """critical 能力不接受通配权限。"""
        with pytest.raises(PermissionError):
            _port(tmp_path, permissions=("runtime.*",), capabilities=("user.managed",))

    def test_release_without_permission_rejected(self, tmp_path: Path) -> None:
        """release 同样必须过权限门。"""
        port = _port(tmp_path, permissions=(), capabilities=())
        with pytest.raises(PermissionError):
            asyncio.run(port.release_temporary_user("panel-user-1"))
        asyncio.run(port.close())

    def test_list_without_permission_rejected(self, tmp_path: Path) -> None:
        """list 同样必须过权限门。"""
        port = _port(tmp_path, permissions=(), capabilities=())
        with pytest.raises(PermissionError):
            asyncio.run(port.list_temporary_users())
        asyncio.run(port.close())

    def test_cleanup_without_permission_rejected(self, tmp_path: Path) -> None:
        """cleanup 同样必须过权限门。"""
        port = _port(tmp_path, permissions=(), capabilities=())
        with pytest.raises(PermissionError):
            asyncio.run(port.cleanup_temporary_user("panel-user-1", force=True))
        asyncio.run(port.close())


class TestWorkloadUserMigration:
    """任务用户创建走注册表后仍保持既有命名契约。"""

    def test_username_prefix_unchanged(self, tmp_path: Path) -> None:
        """``sm-work-<hash12>`` 命名不能变。"""
        import hashlib

        port = _port(tmp_path, permissions=("runtime.process",), capabilities=("process.isolation",))
        expected = "sm-work-" + hashlib.sha256(b"job-1").hexdigest()[:12]
        assert port._workload_username("job-1") == expected
        asyncio.run(port.close())

    def test_windows_delegates_to_managed_account_service(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Windows 账户由受管服务校验和创建，不再使用 POSIX 硬拒。"""
        port = _port(tmp_path, permissions=("runtime.process",), capabilities=("process.isolation",))
        port._platform_name = "windows"
        calls: list[tuple[str, str, str]] = []

        def ensure(workload_id: str, *, platform_group: str, owner_plugin_id: str) -> str:
            """只记录服务调用，禁止测试触及宿主账户。"""
            calls.append((workload_id, platform_group, owner_plugin_id))
            return "sm-work-expected"

        monkeypatch.setattr(port._system_users, "ensure_job_user", ensure)
        assert port._ensure_workload_user("ignored", "job-1") == "sm-work-expected"
        assert calls == [("job-1", "", "owner-a")]
        asyncio.run(port.close())


class TestCapabilityCatalogIntegration:
    """能力目录与 Port 的构造校验联动。"""

    def test_user_managed_accepted_with_exact_permission(self, tmp_path: Path) -> None:
        """精确权限下能力声明通过并可调用（不触达真实账户前即返回错误）。"""
        port = _port(
            tmp_path,
            permissions=("runtime.user.managed",),
            capabilities=("user.managed",),
        )
        # external_key 非法时应在校验阶段就拒绝，不会走到 useradd。
        with pytest.raises(ValueError):
            asyncio.run(port.ensure_temporary_user("../escape"))
        asyncio.run(port.close())
