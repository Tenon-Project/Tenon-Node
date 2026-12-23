"""采集结果形状测试：data 不能多嵌一层，且健康样本被回填。

Panel 要求 ``data.devices`` 是数组。若节点在 to_data() 的 ``data`` 上再套一层
``data``，面板闭集校验会判定 devices 不是数组并整份丢弃——表现为"采集成功但
界面永远没有磁盘"。
"""
from __future__ import annotations

import unittest

from node_agent.services.system_storage.contracts import StorageOperation
from node_agent.services.system_storage.manager import StorageManagementService


class _Backend:
    """最小可用后端替身。"""

    platform_name = "linux"

    def capabilities(self) -> object:
        raise NotImplementedError

    def collect_devices(self) -> tuple[list[dict[str, object]], list[str]]:
        return [{
            "fingerprint": "a" * 32,
            "device_path": "/dev/sdb",
            "writable": True,
            "model": "TEST",
            "partitions": [],
        }], []

    def collect_mounts(self) -> list[dict[str, object]]:
        return []

    def collect_network_mounts(self) -> list[dict[str, object]]:
        return []

    def collect_raids(self) -> list[dict[str, object]]:
        return []

    def collect_health(self, paths: tuple[str, ...]) -> tuple[list[dict[str, object]], list[str]]:
        return [{
            "device_path": "/dev/sdb",
            "status": "passed",
            "temperature_c": 36,
            "power_on_hours": 100,
            "wear_level_percent": 2,
            "reallocated_sectors": 0,
        }], []


class InventoryShapeTests(unittest.TestCase):
    def _collect(self) -> dict[str, object]:
        service = StorageManagementService(backend=_Backend())
        operation = StorageOperation.parse({
            "request_id": "req-1",
            "operation": "inventory",
            "tier": "a_read",
            "payload": {},
        })
        return service.execute(operation, read_only=True).to_data()

    def test_devices_live_directly_under_data(self) -> None:
        data = self._collect()
        self.assertIsInstance(data["data"], dict)
        self.assertIsInstance(data["data"]["devices"], list)
        self.assertEqual(len(data["data"]["devices"]), 1)

    def test_no_extra_data_layer(self) -> None:
        data = self._collect()
        nested = data["data"].get("data")
        self.assertFalse(isinstance(nested, dict) and "devices" in nested)

    def test_result_carries_all_fields_panel_whitelists(self) -> None:
        """节点回执字段必须全部在 Panel 白名单内，否则整条被丢弃。"""
        data = self._collect()
        expected = {
            "request_id", "ok", "operation", "platform", "tier",
            "before", "after", "data", "error_code", "message",
            "raw_error_summary", "duration_ms",
        }
        self.assertTrue(expected.issubset(set(data)), f"缺少字段: {sorted(expected - set(data))}")


class HealthAttachmentTests(unittest.TestCase):
    def test_inventory_collect_attaches_health_samples(self) -> None:
        from node_agent.services.system_storage.actions import StorageActions
        import asyncio

        class _Actions(StorageActions):
            """固定后端与健康来源，避免触碰真实磁盘。"""

            def _service(self) -> StorageManagementService:
                return StorageManagementService(backend=_Backend())

            def _backend_health(self, paths: tuple[str, ...]):
                return _Backend().collect_health(paths)

        actions = _Actions(
            config_getter=lambda: {"storage_inventory": True},
            run=lambda argv, timeout: (127, "", "not found"),
        )
        result = asyncio.run(actions.collect_inventory({
            "request_id": "req-2", "operation": "inventory", "tier": "a_read", "payload": {},
        }))
        self.assertTrue(result["ok"], result)
        inventory = result["data"]
        samples = inventory.get("health_samples")
        self.assertIsInstance(samples, list)
        self.assertEqual(len(samples), 1)
        self.assertEqual(samples[0]["device_fingerprint"], "a" * 32)
        self.assertEqual(samples[0]["temperature_c"], 36)


class RpcCollectStorageInventoryTests(unittest.TestCase):
    def test_rpc_collect_inventory_uses_uid_only_on_posix(self) -> None:
        """POSIX 回填实际提权状态，Windows 不调用 POSIX 专属接口。"""
        import asyncio
        from types import SimpleNamespace
        from unittest.mock import AsyncMock, Mock, patch

        from node_agent.gen.tenon_proto.tenon.node.v1 import storage_pb2
        from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext, reset_rpc_context, set_rpc_context
        from node_agent.rpc.handlers.storage import collect_storage_inventory
        from node_agent.rpc.proto_helpers import json_fallback_to_obj

        ctx = RpcNodeContext(
            config_getter=lambda: {"safe": {"storage_inventory": True}},
            token_getter=lambda: "tok",
            outbound=GrpcOutboundBridge(lambda: "node-1"),
        )
        for platform, uid, carries_elevated, expected in (
            ("posix", 0, False, True),
            ("posix", 1000, False, False),
            ("nt", None, False, None),
            ("nt", None, True, True),
        ):
            with self.subTest(platform=platform, uid=uid, carries_elevated=carries_elevated):
                data = {"devices": []}
                result = {"ok": True, "data": data}
                if carries_elevated:
                    result["elevated"] = True
                actions = SimpleNamespace(collect_inventory=AsyncMock(return_value=result))
                stream = SimpleNamespace(
                    recv_message=AsyncMock(return_value=storage_pb2.CollectStorageInventoryRequest(request_id="req")),
                    send_message=AsyncMock(),
                )
                get_uid = Mock(return_value=uid)
                host_os = SimpleNamespace(name=platform, geteuid=get_uid)
                token = set_rpc_context(ctx)
                try:
                    with patch("node_agent.rpc.handlers.storage.build_context_storage_actions", return_value=actions), \
                         patch("node_agent.rpc.handlers.storage.os", host_os):
                        asyncio.run(collect_storage_inventory(stream))
                finally:
                    reset_rpc_context(token)
                resp = stream.send_message.call_args.args[0]
                body = json_fallback_to_obj(resp.data, {})
                self.assertTrue(resp.ok)
                self.assertEqual(body.get("elevated"), expected)
                if platform == "posix":
                    get_uid.assert_called_once_with()
                else:
                    get_uid.assert_not_called()

    def test_rpc_collect_inventory_passes_required_operation_and_tier_and_preserves_elevated(self) -> None:
        import asyncio
        from unittest.mock import patch

        from node_agent.gen.tenon_proto.tenon.node.v1 import storage_pb2
        from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext, reset_rpc_context, set_rpc_context
        from node_agent.rpc.handlers.storage import collect_storage_inventory
        from node_agent.rpc.proto_helpers import json_fallback_to_obj
        from node_agent.services.system_storage.actions import StorageActions

        class _FakeStream:
            def __init__(self, msg):
                self._msg = msg
                self.sent = []

            async def recv_message(self):
                return self._msg

            async def send_message(self, msg):
                self.sent.append(msg)

        class _Actions(StorageActions):
            def _service(self) -> StorageManagementService:
                return StorageManagementService(backend=_Backend())

            def _backend_health(self, paths: tuple[str, ...]):
                return _Backend().collect_health(paths)

        ctx = RpcNodeContext(
            config_getter=lambda: {"safe": {"storage_inventory": True}},
            token_getter=lambda: "tok",
            outbound=GrpcOutboundBridge(lambda: "node-1"),
        )
        actions = _Actions(
            config_getter=lambda: {"storage_inventory": True},
            run=lambda argv, timeout: (127, "", "not found"),
        )
        stream = _FakeStream(storage_pb2.CollectStorageInventoryRequest(request_id="req-rpc-1"))
        tok = set_rpc_context(ctx)
        try:
            with patch("node_agent.rpc.handlers.storage.build_context_storage_actions", return_value=actions):
                asyncio.run(collect_storage_inventory(stream))
        finally:
            reset_rpc_context(tok)

        self.assertEqual(len(stream.sent), 1)
        resp = stream.sent[0]
        self.assertTrue(resp.ok)
        self.assertEqual(resp.request_id, "req-rpc-1")
        self.assertEqual(resp.operation, "inventory")
        self.assertEqual(resp.platform, "linux")
        self.assertEqual(resp.tier, "a_read")
        body = json_fallback_to_obj(resp.data, {})
        self.assertIsInstance(body.get("devices"), list)
        self.assertEqual(len(body["devices"]), 1)
        self.assertIn("elevated", body)
        self.assertIsInstance(body["elevated"], bool)

    def test_rpc_collect_inventory_propagates_failure_result(self) -> None:
        import asyncio
        from unittest.mock import AsyncMock, MagicMock, patch

        from node_agent.gen.tenon_proto.tenon.node.v1 import storage_pb2
        from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext, reset_rpc_context, set_rpc_context
        from node_agent.rpc.handlers.storage import collect_storage_inventory

        class _FakeStream:
            def __init__(self, msg):
                self._msg = msg
                self.sent = []

            async def recv_message(self):
                return self._msg

            async def send_message(self, msg):
                self.sent.append(msg)

        fake_actions = MagicMock()
        fake_actions.collect_inventory = AsyncMock(return_value={
            "request_id": "req-rpc-fail",
            "ok": False,
            "operation": "inventory",
            "error_code": "backend_failed",
            "message": "lsblk failed",
        })
        ctx = RpcNodeContext(
            config_getter=lambda: {"safe": {"storage_inventory": True}},
            token_getter=lambda: "tok",
            outbound=GrpcOutboundBridge(lambda: "node-1"),
        )
        stream = _FakeStream(storage_pb2.CollectStorageInventoryRequest(request_id="req-rpc-fail"))
        tok = set_rpc_context(ctx)
        try:
            with patch("node_agent.rpc.handlers.storage.build_context_storage_actions", return_value=fake_actions):
                asyncio.run(collect_storage_inventory(stream))
        finally:
            reset_rpc_context(tok)

        resp = stream.sent[0]
        self.assertFalse(resp.ok)
        self.assertEqual(resp.error_code, "backend_failed")
        self.assertEqual(resp.message, "lsblk failed")


if __name__ == "__main__":
    unittest.main()
