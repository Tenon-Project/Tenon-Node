"""节点插件动态 action 注册表测试。"""
from __future__ import annotations

import json
import asyncio
import base64
import hashlib
import io
import os
import tempfile
import tarfile
import time
import uuid
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

from node_agent.protocol.actions import (
    get_all_actions,
    get_channel,
    needs_signature,
    register_plugin_actions,
    unregister_plugin_actions,
)
from utils.plugin_manager import NodePluginManager, _RegisteredPluginAction
from utils.plugin_manager import NodePluginBase
from node_agent.plugins.bundle_trust import canonical_bundle_signature_payload
from node_agent.protocol.parsers import parse_plugin_sync


def _sign_plugin_directory(plugin_root: Path, plugin_id: str, version: str) -> dict[str, object]:
    """为通用节点插件测试目录写入 Panel 签名元数据。"""
    private_key = MLDSA87PrivateKey.from_seed_bytes(bytes(range(32)))
    public_key = base64.b64encode(private_key.public_key().public_bytes_raw()).decode("ascii")
    archive_stream = io.BytesIO()
    with tarfile.open(fileobj=archive_stream, mode="w:gz") as archive:
        for filename in ("plugin.json", "handler.py"):
            content = plugin_root.joinpath(filename).read_bytes()
            member = tarfile.TarInfo(filename)
            member.size = len(content)
            member.mode = 0o644
            archive.addfile(member, io.BytesIO(content))
    bundle = archive_stream.getvalue()
    issued_at = int(time.time())
    payload = {
        "plugin_id": plugin_id,
        "version": version,
        "bundle_url": "https://objects.invalid/plugin.tar.gz",
        "sha256": hashlib.sha256(bundle).hexdigest(),
        "size_bytes": len(bundle),
        "archive_format": "tar.gz",
        "sync_request_id": str(uuid.uuid4()),
        "signature_schema": "tenon.node-plugin-bundle.v2",
        "signature_scheme": "ml-dsa-87",
        "signing_key_id": "test-publisher",
        "bundle_signature": base64.b64encode(bytes(4627)).decode("ascii"),
        "signature_issued_at": issued_at,
        "signature_expires_at": issued_at + 3600,
    }
    parsed = parse_plugin_sync(payload)
    payload["bundle_signature"] = base64.b64encode(
        private_key.sign(canonical_bundle_signature_payload(parsed))
    ).decode("ascii")
    metadata = {key: value for key, value in payload.items() if key != "bundle_url"}
    plugin_root.joinpath(".panel-bundle.json").write_text(
        json.dumps(metadata, sort_keys=True),
        encoding="utf-8",
    )
    plugin_root.joinpath(".panel-bundle.tar.gz").write_bytes(bundle)
    return {
        "safe": {"load_plugins": True},
        "plugin_runtime": {
            "trusted_signing_keys": [f"test-publisher:{public_key}"],
            "worker_require_os_sandbox": os.name != "nt",
        },
    }


class PluginActionRegistrationTests(unittest.TestCase):
    """验证插件 action 的所有权、签名与生命周期。"""

    plugin_id = "sample-runtime"

    def tearDown(self) -> None:
        """清理动态注册，避免污染静态 action 测试。"""
        unregister_plugin_actions(self.plugin_id)
        NodePluginManager.reset()

    def test_registers_owned_action_specs(self) -> None:
        """manifest action 必须映射到插件命名空间并继承通用门控。"""
        registered = register_plugin_actions(
            self.plugin_id,
            (
                {
                    "name": "prepare",
                    "handler": "handle_prepare",
                    "direction": "panel_to_node",
                    "critical": True,
                    "protocol_version": 3,
                    "channel": "command",
                    "timeout_seconds": 90,
                },
            ),
        )

        self.assertEqual(registered, ("plugin:sample-runtime:prepare",))
        spec = get_all_actions()[registered[0]]
        self.assertEqual(spec.owner_plugin_id, self.plugin_id)
        self.assertEqual(spec.safe_flag, "load_plugins")
        self.assertEqual(spec.protocol_version, 3)
        self.assertEqual(spec.handler_name, "handle_prepare")
        self.assertEqual(spec.timeout_seconds, 90)
        self.assertTrue(needs_signature(registered[0]))
        self.assertEqual(get_channel(registered[0]), "command")

    def test_explicit_signature_requirement_remains_strict(self) -> None:
        """显式或默认声明均强制签名，拒绝任何伪造关闭验签的值。"""
        definitions = (
            {"name": "prepare", "handler": "handle_prepare", "needs_signature": True},
            {"name": "status", "handler": "handle_status"},
        )
        registered = register_plugin_actions(self.plugin_id, definitions)
        for action in registered:
            self.assertTrue(needs_signature(action))
            self.assertTrue(get_all_actions()[action].critical)
        for disabled in (False, 0, 1, "true", "false", "", None, [], {}):
            with self.subTest(value=disabled):
                with self.assertRaisesRegex(ValueError, "needs_signature"):
                    register_plugin_actions(self.plugin_id, (
                        {"name": "bypass", "handler": "handle_bypass", "needs_signature": disabled},
                    ))
                self.assertNotIn(f"plugin:{self.plugin_id}:bypass", get_all_actions())
                self.assertTrue(needs_signature(f"plugin:{self.plugin_id}:bypass"))
                for action in registered:
                    self.assertTrue(get_all_actions()[action].critical)

    def test_builtin_node_bundle_manifests_all_actions_declare_valid_signature_policy(self) -> None:
        """面板内置节点 bundle 清单中的动作声明与节点签名策略一致（不硬编码特定业务插件名）。"""
        plugins_root = Path(__file__).resolve().parents[3] / "src" / "plugins"
        if not plugins_root.is_dir():
            self.skipTest("需要检测面板和节点联合源码工作区的真实 manifest")
        manifests = sorted(plugins_root.glob("**/node/plugin.json"))
        if not manifests:
            self.skipTest("当前工作区无内置 node/plugin.json 清单")
        for idx, manifest in enumerate(manifests):
            payload = json.loads(manifest.read_text(encoding="utf-8"))
            definitions = payload.get("node_actions") or []
            if not definitions:
                continue
            scoped_id = f"{self.plugin_id}_{idx}"
            registered = register_plugin_actions(scoped_id, definitions)
            self.assertEqual(len(registered), len(definitions))
            for action, definition in zip(registered, definitions):
                with self.subTest(manifest=manifest.parent.parent.name, action=action):
                    if "needs_signature" in definition:
                        self.assertIs(definition["needs_signature"], True)
                    spec = get_all_actions()[action]
                    self.assertTrue(spec.critical)
                    self.assertTrue(needs_signature(action))
                    self.assertEqual(spec.direction, definition["direction"])
                    self.assertEqual(spec.safe_flag, "load_plugins")

    def test_unregister_removes_only_owned_actions(self) -> None:
        """卸载插件时只能删除该插件拥有的动态 action。"""
        register_plugin_actions(self.plugin_id, (
            {"name": "ping", "handler": "handle_ping"},
            {"name": "status", "handler": "handle_status"},
        ))
        register_plugin_actions("other-runtime", ({"name": "ping", "handler": "handle_ping"},))

        unregister_plugin_actions(self.plugin_id)

        actions = get_all_actions()
        self.assertNotIn("plugin:sample-runtime:ping", actions)
        self.assertNotIn("plugin:sample-runtime:status", actions)
        self.assertIn("plugin:other-runtime:ping", actions)
        unregister_plugin_actions("other-runtime")

    def test_rejects_plugin_defined_safe_flag(self) -> None:
        """插件不得向宿主安全配置注入领域 safe flag。"""
        with self.assertRaisesRegex(ValueError, "safe_flag"):
            register_plugin_actions(
                self.plugin_id,
                ({"name": "prepare", "handler": "handle_prepare", "safe_flag": "sample_runtime"},),
            )

    def test_rejects_unknown_manifest_fields(self) -> None:
        """action 声明未知字段必须 fail closed。"""
        with self.assertRaisesRegex(ValueError, "未知字段"):
            register_plugin_actions(
                self.plugin_id,
                ({"name": "prepare", "handler": "handle_prepare", "handler_name": "dynamic"},),
            )

    def test_rejects_terminal_channel_for_plugin_actions(self) -> None:
        """插件不得占用宿主 per-session terminal 物理通道。"""
        with self.assertRaisesRegex(ValueError, "系统保留通道"):
            register_plugin_actions(
                self.plugin_id,
                ({
                    "name": "stream",
                    "handler": "handle_stream",
                    "direction": "panel_to_node",
                    "critical": True,
                    "channel": "terminal",
                },),
            )

    def test_rejects_bidirectional_telemetry_action(self) -> None:
        """telemetry 仅用于节点回传，插件不得借双向声明承载控制命令。"""
        with self.assertRaisesRegex(ValueError, "只允许节点回传"):
            register_plugin_actions(
                self.plugin_id,
                ({
                    "name": "metric_control",
                    "handler": "handle_metric_control",
                    "direction": "bidirectional",
                    "critical": True,
                    "channel": "telemetry",
                },),
            )

    def test_rejects_action_count_above_system_quota(self) -> None:
        """插件动作数量必须由系统配额控制。"""
        definitions = tuple({
            "name": f"action_{index}",
            "handler": f"handle_action_{index}",
            "direction": "panel_to_node",
            "critical": True,
        } for index in range(33))
        with self.assertRaisesRegex(ValueError, "数量超出"):
            register_plugin_actions(self.plugin_id, definitions)

    def test_allows_multiple_system_managed_channels(self) -> None:
        """单插件可使用多个逻辑通道，但不得创建宿主保留的物理通道。"""
        registered = register_plugin_actions(self.plugin_id, (
            {
                "name": "control_state",
                "direction": "node_to_panel",
                "critical": True,
                "channel": "control",
            },
            {
                "name": "metric",
                "direction": "node_to_panel",
                "critical": True,
                "channel": "telemetry",
            },
            {
                "name": "run",
                "handler": "handle_run",
                "direction": "panel_to_node",
                "critical": True,
                "channel": "command",
            },
        ))
        self.assertEqual(
            {get_channel(action) for action in registered},
            {"control", "telemetry", "command"},
        )

    def test_inbound_quota_is_isolated_per_managed_channel(self) -> None:
        """同一插件每个逻辑通道都受独立配额和全局配额双重限制。"""
        class FakePlugin:
            plugin_id = "sample-runtime"
            sandbox_disabled = False
            declared_permissions: list[str] = []
            _config = lambda self: {
                "plugin_runtime": {
                    "max_messages_per_minute": 4,
                    "max_messages_per_channel_per_minute": 1,
                },
            }

            async def invoke_action(
                self,
                action: str,
                payload: dict[str, object],
                timeout_seconds: int,
            ) -> object:
                """记录由宿主配额允许的动作。"""
                del action, payload, timeout_seconds
                return None

        manager = NodePluginManager()
        plugin = FakePlugin()
        manager._action_map = {
            "plugin:sample-runtime:control": _RegisteredPluginAction(
                plugin=plugin,
                action="plugin:sample-runtime:control",
                timeout_seconds=5,
                channel="control",
            ),
            "plugin:sample-runtime:command": _RegisteredPluginAction(
                plugin=plugin,
                action="plugin:sample-runtime:command",
                timeout_seconds=5,
                channel="command",
            ),
        }

        async def run() -> tuple[bool, bool, bool]:
            """连续触发同通道和另一通道动作。"""
            first = await manager.handle_action("plugin:sample-runtime:control", {})
            second = await manager.handle_action("plugin:sample-runtime:control", {})
            other_channel = await manager.handle_action("plugin:sample-runtime:command", {})
            return first, second, other_channel

        self.assertEqual(asyncio.run(run()), (True, False, True))

    def test_requires_explicit_handler_for_inbound_action(self) -> None:
        """Panel 下发 action 必须绑定显式处理器，禁止回退到中心 on_action 分支。"""
        with self.assertRaisesRegex(ValueError, "handler"):
            register_plugin_actions(
                self.plugin_id,
                ({"name": "prepare", "direction": "panel_to_node"},),
            )

    def test_plugin_base_only_builds_owned_action_prefix(self) -> None:
        """插件基类只构建 owner 前缀，最终声明与方向由宿主代理复验。"""
        sent: list[dict[str, object]] = []

        class Websocket:
            async def websocket_send_json(self, payload: dict[str, object]) -> None:
                sent.append(payload)

        plugin = NodePluginBase()
        plugin.plugin_id = self.plugin_id
        plugin.set_ws(Websocket())
        register_plugin_actions(self.plugin_id, ({
            "name": "state_changed",
            "direction": "node_to_panel",
            "protocol_version": 2,
            "channel": "command",
        },))

        asyncio.run(plugin.send_to_server("state_changed", {"status": "ok"}))
        self.assertEqual(sent[0]["action"], "plugin:sample-runtime:state_changed")

    @unittest.skipIf(os.name == "nt", "Windows 无节点插件 OS 沙箱，插件运行时按设计不可用")
    def test_plugin_manager_registers_and_unloads_manifest_actions(self) -> None:
        """插件加载/卸载必须驱动协议注册表生命周期。"""
        with tempfile.TemporaryDirectory() as temporary_directory:
            plugins_root = Path(temporary_directory)
            plugin_root = plugins_root / "sample_runtime"
            plugin_root.mkdir()
            (plugin_root / "plugin.json").write_text(
                json.dumps({
                    "id": self.plugin_id,
                    "name": "Sample Runtime",
                    "version": "1.0.0",
                    "permissions": ["node.action"],
                    "node_actions": [{
                        "name": "prepare",
                        "handler": "handle_prepare",
                        "direction": "panel_to_node",
                        "critical": True,
                        "protocol_version": 2,
                        "channel": "command",
                        "timeout_seconds": 5,
                    }],
                }),
                encoding="utf-8",
            )
            (plugin_root / "handler.py").write_text(
                "from utils.plugin_manager import NodePluginBase\n"
                "class SamplePlugin(NodePluginBase):\n"
                "    async def handle_prepare(self, payload: dict):\n"
                "        return payload\n",
                encoding="utf-8",
            )
            manager = NodePluginManager()
            manager._plugins_dir = str(plugins_root)
            runtime_config = _sign_plugin_directory(plugin_root, self.plugin_id, "1.0.0")

            manager.load_plugin("sample_runtime", config=lambda: runtime_config)
            self.assertIn("plugin:sample-runtime:prepare", get_all_actions())
            handled = asyncio.run(manager.handle_action("plugin:sample-runtime:prepare", {"value": 7}))
            self.assertTrue(handled)
            self.assertIsNotNone(manager.get_plugin(self.plugin_id).worker_pid)

            manager.unload_plugin(self.plugin_id)
            self.assertNotIn("plugin:sample-runtime:prepare", get_all_actions())

    @unittest.skipIf(os.name == "nt", "Windows 无节点插件 OS 沙箱，插件运行时按设计不可用")
    def test_duplicate_load_after_reconnect_preserves_registration(self) -> None:
        """tunnel 重连触发重复加载时不得误注销仍在服务的旧注册。

        client_tunnel 每次重连握手后都会调用 load_all_plugins；若已加载插件
        被重复 load_plugin，注册冲突的异常清理曾把旧注册一并注销，使插件
        action 从协议注册表消失、派发永久失联（孤儿 worker 仍在但不可达）。
        """
        with tempfile.TemporaryDirectory() as temporary_directory:
            plugins_root = Path(temporary_directory)
            plugin_root = plugins_root / "sample_runtime"
            plugin_root.mkdir()
            (plugin_root / "plugin.json").write_text(
                json.dumps({
                    "id": self.plugin_id,
                    "name": "Sample Runtime",
                    "version": "1.0.0",
                    "permissions": ["node.action"],
                    "node_actions": [{
                        "name": "prepare",
                        "handler": "handle_prepare",
                        "direction": "panel_to_node",
                        "critical": True,
                        "protocol_version": 2,
                        "channel": "command",
                        "timeout_seconds": 5,
                    }],
                }),
                encoding="utf-8",
            )
            (plugin_root / "handler.py").write_text(
                "from utils.plugin_manager import NodePluginBase\n"
                "class SamplePlugin(NodePluginBase):\n"
                "    async def handle_prepare(self, payload: dict):\n"
                "        return payload\n",
                encoding="utf-8",
            )
            manager = NodePluginManager()
            manager._plugins_dir = str(plugins_root)
            runtime_config = _sign_plugin_directory(plugin_root, self.plugin_id, "1.0.0")

            # 首次加载（agent 启动路径）
            manager.load_plugin("sample_runtime", config=lambda: runtime_config)
            self.assertIn("plugin:sample-runtime:prepare", get_all_actions())
            first_pid = manager.get_plugin(self.plugin_id).worker_pid
            self.assertIsNotNone(first_pid)

            # 模拟 tunnel 重连：load_all_plugins 再次调用 load_plugin
            manager.load_all_plugins(config=lambda: runtime_config)
            # 旧注册必须存活且仍路由到原 worker 进程
            self.assertIn("plugin:sample-runtime:prepare", get_all_actions())
            plugin = manager.get_plugin(self.plugin_id)
            self.assertIsNotNone(plugin)
            self.assertEqual(plugin.worker_pid, first_pid)
            handled = asyncio.run(manager.handle_action("plugin:sample-runtime:prepare", {"value": 8}))
            self.assertTrue(handled)

            manager.unload_plugin(self.plugin_id)
            self.assertNotIn("plugin:sample-runtime:prepare", get_all_actions())


if __name__ == "__main__":
    unittest.main()
