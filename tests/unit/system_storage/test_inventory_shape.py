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


if __name__ == "__main__":
    unittest.main()
