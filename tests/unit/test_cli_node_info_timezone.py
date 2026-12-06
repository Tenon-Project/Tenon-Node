import importlib.util
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch


_SHARED_PATH = Path(__file__).parents[2] / 'node_agent' / 'cli' / 'shared.py'
_SPEC = importlib.util.spec_from_file_location('node_cli_shared_for_timezone_test', _SHARED_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_SHARED = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _SHARED
_SPEC.loader.exec_module(_SHARED)


def test_cli_node_info_reports_boot_time_as_utc_iso8601() -> None:
    memory = MagicMock(total=1024, available=512)
    with (
        patch.object(_SHARED.psutil, 'boot_time', return_value=1736951400),
        patch.object(_SHARED.psutil, 'virtual_memory', return_value=memory),
        patch.object(_SHARED.psutil, 'disk_partitions', return_value=[]),
        patch.object(_SHARED.psutil, 'cpu_count', return_value=4),
        patch.object(_SHARED.time, 'time', return_value=1736955000),
    ):
        payload = _SHARED.collect_node_info()

    assert payload['boot_time'] == '2025-01-15T14:30:00+00:00'
