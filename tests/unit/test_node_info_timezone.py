import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from utils.node import update_node_info, update_node_usage


def test_node_info_reports_boot_time_as_utc_iso8601() -> None:
    websocket = SimpleNamespace(websocket_send_json=AsyncMock())

    with (
        patch('utils.node.get_disk_list', new_callable=AsyncMock, return_value=[]),
        patch('utils.node.psutil.boot_time', return_value=1736951400),
        patch('utils.node.psutil.cpu_count', return_value=4),
        patch('utils.node.psutil.virtual_memory', return_value=SimpleNamespace(total=4096)),
    ):
        asyncio.run(update_node_info(websocket))

    payload = websocket.websocket_send_json.call_args.args[0]
    assert payload['action'] == 'node:refresh_info'
    assert payload['data']['boot_time'] == '2025-01-15T14:30:00+00:00'


def test_plugin_base_info_reports_boot_time_as_utc_iso8601() -> None:
    from utils.plugin_manager import NodePluginBase

    plugin = NodePluginBase()
    plugin.permissions = ['system.info']
    with patch('psutil.boot_time', return_value=1736951400):
        payload = plugin.get_node_base_info()

    assert payload['boot_time'] == '2025-01-15T14:30:00+00:00'


def test_node_usage_wire_payload_matches_panel_telemetry_contract() -> None:
    websocket = SimpleNamespace(websocket_send_json=AsyncMock())

    with (
        patch('utils.node._upload_mig_inventory_once', new_callable=AsyncMock),
        patch('utils.node.platform.system', return_value='Linux'),
        patch('utils.node.psutil.cpu_percent', side_effect=([10.0, 20.0], 15.0)),
        patch('utils.node.psutil.virtual_memory', return_value=SimpleNamespace(total=4096, used=2048)),
        patch('utils.node.psutil.swap_memory', return_value=SimpleNamespace(total=1024, used=256)),
        patch('utils.node.psutil.getloadavg', return_value=(1.0, 0.8, 0.5)),
        patch('utils.node.get_disk_io_counters', new_callable=AsyncMock, return_value={'read_bytes': 1, 'write_bytes': 2}),
        patch('utils.node.get_network_io_counters', new_callable=AsyncMock, return_value={
            'eth0': {'bytes_sent': 3, 'bytes_recv': 4},
        }),
        patch('utils.node.get_accelerator_usage', new_callable=AsyncMock, return_value=[]),
        patch('utils.node.get_disk_list', new_callable=AsyncMock, return_value=[]),
    ):
        asyncio.run(update_node_usage(websocket))

    wire_payload = json.loads(json.dumps(websocket.websocket_send_json.call_args.args[0]))
    assert wire_payload['action'] == 'node:upload_running_data'
    assert wire_payload['data']['network']['io'] == {'eth0': {'bytes_sent': 3, 'bytes_recv': 4}}
    assert wire_payload['data']['loadavg'] == [1.0, 0.8, 0.5]
