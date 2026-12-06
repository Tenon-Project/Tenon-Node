"""GPU 健康采集器解析测试。

夹具直接取自真实 ``nvidia-smi`` 输出格式，避免把宿主机装了什么驱动
当成测试输入。所有用例都注入 runner/resolver，不执行真实命令。
"""
from __future__ import annotations

from collections.abc import Sequence

from node_agent.services.gpu_health import (
    MAX_GPU_DEVICES,
    collect_gpu_health,
    parse_nvlink,
    parse_topology,
)

_IDENTITY_H100 = (
    "0, GPU-aaa11111-2222-3333-4444-555566667777, NVIDIA H100 80GB HBM3, 00000000:17:00.0, 550.54.15\n"
    "1, GPU-bbb11111-2222-3333-4444-555566667777, NVIDIA H100 80GB HBM3, 00000000:3B:00.0, 550.54.15"
)

# 真实 4×Tesla V100-SXM2 输出（驱动 580.178.04）。三点与合成夹具不同：
# 表头带 ANSI 下划线转义、含 CPU/NUMA Affinity 与 GPU NUMA ID 列、
# NVLink 全部 inactive（V100-SXM2 本应有 NVLink，全 inactive 即故障）。
_TOPO_V100_REAL = (
    "\x1b[4mGPU0\tGPU1\tGPU2\tGPU3\tCPU Affinity\tNUMA Affinity\tGPU NUMA ID\x1b[0m\n"
    "GPU0\t X \tPHB\tSYS\tSYS\t0-7,16-23\t0\t\tN/A\n"
    "GPU1\tPHB\t X \tSYS\tSYS\t0-7,16-23\t0\t\tN/A\n"
    "GPU2\tSYS\tSYS\t X \tPHB\t8-15,24-31\t1\t\tN/A\n"
    "GPU3\tSYS\tSYS\tPHB\t X \t8-15,24-31\t1\t\tN/A\n"
)
_NVLINK_V100_ALL_INACTIVE = (
    "GPU 0: Tesla V100-SXM2-16GB (UUID: GPU-42ca1d1b)\n"
    "NVML: Unable to retrieve NVLink information as all links are inActive\n"
    "GPU 1: Tesla V100-SXM2-16GB (UUID: GPU-78438602)\n"
    "NVML: Unable to retrieve NVLink information as all links are inActive\n"
)
_THERMAL_H100 = (
    "0, 45, 120.50, 700.00, 1980, 2619, 1980, 2619, P0, 40, 87, 81559, 12000\n"
    "1, 52, 310.75, 700.00, 1965, 2619, 1980, 2619, P0, 55, 92, 81559, 64000"
)
_ECC_H100 = (
    "0, Enabled, 0, 0, 3, 0\n"
    "1, Enabled, 2, 1, 17, 4"
)
_REMAPPED_H100 = (
    "0, No, No, 0\n"
    "1, Yes, No, 2"
)
# 只有 hw_thermal_slowdown 为 Active，其余为 Not Active。
_THROTTLE_H100 = (
    "0, Not Active, Not Active, Not Active, Not Active, Not Active, Not Active\n"
    "1, Not Active, Not Active, Not Active, Active, Not Active, Not Active"
)
_TOPO_H100 = (
    "\tGPU0\tGPU1\tNIC0\n"
    "GPU0\t X \tNV12\tNODE\n"
    "GPU1\tNV12\t X \tNODE\n"
    "NIC0\tNODE\tNODE\t X \n"
    "\nLegend:\n\n  X    = Self\n  NV#  = Connection traversing a bonded set of # NVLinks"
)
_NVLINK_H100 = (
    "GPU 0: NVIDIA H100 80GB HBM3 (UUID: GPU-aaa11111-2222-3333-4444-555566667777)\n"
    "\t Link 0: 26.562 GB/s\n"
    "\t Link 1: 26.562 GB/s\n"
    "GPU 1: NVIDIA H100 80GB HBM3 (UUID: GPU-bbb11111-2222-3333-4444-555566667777)\n"
    "\t Link 0: 26.562 GB/s\n"
    "\t Link 1: 0.000 GB/s"
)

# 消费级卡：ECC 与行重映射全部是占位符，必须归一为不支持而不是 0。
_IDENTITY_GEFORCE = "0, GPU-ccc11111-2222-3333-4444-555566667777, NVIDIA GeForce RTX 4090, 00000000:01:00.0, 550.54.15"
_THERMAL_GEFORCE = "0, 61, 180.20, 450.00, 2520, 10501, 2520, 10501, P2, 62, 43, 24564, 2048"
_ECC_GEFORCE = "0, [N/A], [N/A], [N/A], [N/A], [N/A]"
_REMAPPED_GEFORCE = "0, [N/A], [N/A], [N/A]"
_THROTTLE_GEFORCE = "0, Not Active, Not Active, Not Active, Not Active, Not Active, Not Active"


class _Runner:
    """按查询命令返回预置输出，并记录实际执行过的 argv。"""

    def __init__(self, responses: dict[str, str]):
        self._responses = responses
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, argv: Sequence[str]) -> str:
        self.calls.append(tuple(argv))
        for key, output in self._responses.items():
            if key in " ".join(argv):
                return output
        return ""


def _h100_runner() -> _Runner:
    return _Runner({
        "pci.bus_id": _IDENTITY_H100,
        "temperature.gpu": _THERMAL_H100,
        "ecc.mode.current": _ECC_H100,
        "retired_pages.pending": _REMAPPED_H100,
        "clocks_throttle_reasons.gpu_idle": _THROTTLE_H100,
        "nvlink --status": _NVLINK_H100,
        "topo -m": _TOPO_H100,
    })


def _always_present(name: str) -> str | None:
    return f"/usr/bin/{name}"


def test_reports_unsupported_without_running_any_command_when_driver_absent() -> None:
    """未安装 nvidia-smi 时必须直接返回 unsupported 且零命令执行。"""
    runner = _h100_runner()

    report = collect_gpu_health(runner=runner, resolver=lambda _name: None)

    assert report["supported"] is False
    assert report["devices"] == []
    assert report["topology"] is None
    assert runner.calls == []


def test_collects_identity_thermal_and_memory_for_two_h100s() -> None:
    """基础字段必须从身份与热/电/频两组查询正确合并。"""
    report = collect_gpu_health(runner=_h100_runner(), resolver=_always_present)

    assert report["supported"] is True
    assert report["source"] == "nvidia-smi"
    assert report["driver_version"] == "550.54.15"
    devices = report["devices"]
    assert len(devices) == 2

    first = devices[0]
    assert first["gpu_index"] == 0
    assert first["gpu_uuid"] == "GPU-aaa11111-2222-3333-4444-555566667777"
    assert first["name"] == "NVIDIA H100 80GB HBM3"
    assert first["pci_bus_id"] == "00000000:17:00.0"
    assert first["temperature_c"] == 45
    assert first["power_w"] == 120.5
    assert first["power_limit_w"] == 700
    assert first["clock_sm_mhz"] == 1980
    assert first["clock_mem_mhz"] == 2619
    assert first["clock_max_sm_mhz"] == 1980
    assert first["clock_max_mem_mhz"] == 2619
    assert first["pstate"] == "P0"
    assert first["fan_percent"] == 40
    assert first["utilization_percent"] == 87
    assert first["memory_total_mib"] == 81559
    assert first["memory_used_mib"] == 12000
    assert devices[1]["memory_used_mib"] == 64000


def test_collects_ecc_counters_for_each_device() -> None:
    """ECC 四类计数必须逐设备原样解析。"""
    report = collect_gpu_health(runner=_h100_runner(), resolver=_always_present)

    first, second = report["devices"]
    assert first["ecc_mode"] == "enabled"
    assert first["ecc"] == {
        "corrected_volatile": 0,
        "uncorrected_volatile": 0,
        "corrected_aggregate": 3,
        "uncorrected_aggregate": 0,
    }
    assert second["ecc"] == {
        "corrected_volatile": 2,
        "uncorrected_volatile": 1,
        "corrected_aggregate": 17,
        "uncorrected_aggregate": 4,
    }


def test_collects_retired_pages_and_remapped_rows() -> None:
    """退役页与行重映射标记必须解析为布尔/整数。"""
    report = collect_gpu_health(runner=_h100_runner(), resolver=_always_present)

    first, second = report["devices"]
    assert first["retired_pages_pending"] is False
    assert first["remapped_rows_pending"] is False
    assert first["remapped_rows_failure"] == 0
    assert second["retired_pages_pending"] is True
    assert second["remapped_rows_failure"] == 2


def test_only_active_throttle_reasons_are_reported() -> None:
    """只有 Active 的降频原因进入列表，Not Active 不得混入。"""
    report = collect_gpu_health(runner=_h100_runner(), resolver=_always_present)

    assert report["devices"][0]["throttle_reasons"] == []
    assert report["devices"][1]["throttle_reasons"] == ["hw_thermal_slowdown"]


def test_parses_topology_matrix_and_nic_affinity() -> None:
    """拓扑方阵与 NIC 亲和必须与 nvidia-smi 输出的格子一致。"""
    report = collect_gpu_health(runner=_h100_runner(), resolver=_always_present)

    topology = report["topology"]
    assert topology["labels"] == ["GPU0", "GPU1"]
    assert topology["matrix"] == [["X", "NV12"], ["NV12", "X"]]
    assert topology["links"] == [{"source": 0, "target": 1, "kind": "NV12", "link_count": 12}]
    assert topology["nic_links"] == [
        {"gpu": 0, "nic": "NIC0", "kind": "NODE"},
        {"gpu": 1, "nic": "NIC0", "kind": "NODE"},
    ]


def test_parses_nvlink_link_speed_into_state() -> None:
    """NVLink 速率大于 0 视为 active，零速率视为 inactive。"""
    report = collect_gpu_health(runner=_h100_runner(), resolver=_always_present)

    first_nvlink = report["devices"][0]["nvlink"]
    assert first_nvlink["supported"] is True
    assert first_nvlink["links"] == [
        {"link_id": 0, "state": "active", "speed_gbps": 26.562},
        {"link_id": 1, "state": "active", "speed_gbps": 26.562},
    ]
    second_links = report["devices"][1]["nvlink"]["links"]
    assert second_links[1] == {"link_id": 1, "state": "inactive", "speed_gbps": 0}


def test_geforce_placeholder_ecc_is_unsupported_not_zero() -> None:
    """消费级卡的 [N/A] 必须识别为不支持 ECC，绝不能当成 0 个错误。"""
    runner = _Runner({
        "pci.bus_id": _IDENTITY_GEFORCE,
        "temperature.gpu": _THERMAL_GEFORCE,
        "ecc.mode.current": _ECC_GEFORCE,
        "retired_pages.pending": _REMAPPED_GEFORCE,
        "clocks_throttle_reasons.gpu_idle": _THROTTLE_GEFORCE,
    })

    report = collect_gpu_health(runner=runner, resolver=_always_present)

    device = report["devices"][0]
    assert device["ecc_mode"] == "unsupported"
    assert "ecc" not in device
    assert "retired_pages_pending" not in device
    assert "remapped_rows_failure" not in device
    # 其余字段仍然可用。
    assert device["temperature_c"] == 61
    assert device["pstate"] == "P2"
    assert device["nvlink"]["supported"] is False


def test_unreadable_thermal_fields_are_omitted_not_null() -> None:
    """读不到的字段必须整体省略。

    回归保护：SXM 卡没有风扇（fan.speed 恒为 [N/A]），MIG 下部分计数也不可用。
    若写成 ``"fan_percent": None``，宿主的闭集校验会因"字段存在但值非法"把整份
    报告丢弃，导致所有数据中心卡都采不到数据。
    """
    identity = "0, GPU-aaa, NVIDIA H100 80GB HBM3, 00000000:17:00.0, 550.54.15"
    # fan.speed 与 power.draw 均为 [N/A]，对应 SXM 无风扇与部分受限场景。
    thermal = "0, 45, [N/A], 700.00, 1980, 2619, 1980, 2619, P0, [N/A], [N/A], 81559, 12000"
    report = collect_gpu_health(
        runner=_Runner({"pci.bus_id": identity, "temperature.gpu": thermal}),
        resolver=_always_present,
    )

    device = report["devices"][0]
    for field in ("fan_percent", "power_w", "utilization_percent"):
        assert field not in device, f"{field} 不应写入 null"
    # 可读字段仍然保留。
    assert device["temperature_c"] == 45
    assert device["power_limit_w"] == 700


def test_ecc_query_failure_does_not_drop_thermal_data() -> None:
    """ECC 查询失败时只缺 ECC 字段，温度与拓扑必须保留。"""
    responses = {
        "pci.bus_id": _IDENTITY_H100,
        "temperature.gpu": _THERMAL_H100,
        "topo -m": _TOPO_H100,
    }
    report = collect_gpu_health(runner=_Runner(responses), resolver=_always_present)

    first = report["devices"][0]
    assert "ecc" not in first
    assert "ecc_mode" not in first
    assert first["temperature_c"] == 45
    assert report["topology"]["labels"] == ["GPU0", "GPU1"]


def test_identity_failure_reports_unsupported() -> None:
    """驱动存在但查不到任何设备时按未安装处理，不产生空设备报告。"""
    report = collect_gpu_health(runner=_Runner({}), resolver=_always_present)

    assert report["supported"] is False
    assert report["devices"] == []


def test_topology_parser_returns_none_for_unparsable_output() -> None:
    """无法识别的拓扑输出必须显式降级为 None。"""
    assert parse_topology("") is None
    assert parse_topology("no gpu columns here") is None
    assert parse_topology("GPU0\n") is None


def test_nvlink_parser_ignores_devices_beyond_bound() -> None:
    """超出上限的 GPU 索引必须被忽略，避免无界列表。"""
    lines = [f"GPU {index}: Fake" for index in range(MAX_GPU_DEVICES + 1)]
    output = "\n".join(f"{line}\n\t Link 0: 26.562 GB/s" for line in lines)

    parsed = parse_nvlink(output)

    assert len(parsed) == MAX_GPU_DEVICES
    assert MAX_GPU_DEVICES not in parsed


def test_topology_parses_real_v100_with_ansi_and_affinity_columns() -> None:
    """真实 V100 表头（ANSI 转义 + Affinity 列）必须解析出完整 4 卡方阵。

    回归保护：驱动输出的表头带 ``\\x1b[4m`` 下划线转义且含 CPU/NUMA
    Affinity 列，未剥离转义会让首个列名匹配失败而漏掉 GPU0；数据行首列是
    行标签，直接用表头索引取值会整体错位一格。
    """
    topology = parse_topology(_TOPO_V100_REAL)

    assert topology is not None
    assert topology["labels"] == ["GPU0", "GPU1", "GPU2", "GPU3"]
    assert topology["matrix"] == [
        ["X", "PHB", "SYS", "SYS"],
        ["PHB", "X", "SYS", "SYS"],
        ["SYS", "SYS", "X", "PHB"],
        ["SYS", "SYS", "PHB", "X"],
    ]
    # 2 卡一组、组间跨 NUMA，与 nvidia-smi topo -m 逐格一致。
    kinds = {(link["source"], link["target"]): link["kind"] for link in topology["links"]}
    assert kinds == {
        (0, 1): "PHB", (0, 2): "SYS", (0, 3): "SYS",
        (1, 2): "SYS", (1, 3): "SYS", (2, 3): "PHB",
    }


def test_all_links_inactive_is_reported_as_fault_not_missing_data() -> None:
    """驱动报告"所有 NVLink 不活跃"必须置标记，不能当成没有链路。

    回归保护：V100-SXM2 本应有 NVLink，全 inactive 是真实故障。若只返回
    空 links，面板会把它当成"该卡没有 NVLink"而显示正常。
    """
    parsed = parse_nvlink(_NVLINK_V100_ALL_INACTIVE)

    assert parsed[0]["supported"] is True
    assert parsed[0]["all_links_inactive"] is True
    assert parsed[0]["links"] == []
    assert parsed[1]["all_links_inactive"] is True


def test_device_without_nvlink_section_is_not_flagged_inactive() -> None:
    """完全没有 NVLink 段的设备不得被置为故障。"""
    parsed = parse_nvlink("GPU 0: Tesla T4\n")

    assert parsed[0]["supported"] is True
    assert parsed[0]["all_links_inactive"] is False
    assert parsed[0]["links"] == []


def test_commands_are_fixed_argv_without_shell_interpretation() -> None:
    """所有查询必须是固定 argv 前缀，且不接受任何外部输入。"""
    runner = _h100_runner()

    collect_gpu_health(runner=runner, resolver=_always_present)

    assert runner.calls
    for argv in runner.calls:
        assert argv[0] == "nvidia-smi"
        joined = " ".join(argv)
        assert ";" not in joined
        assert "|" not in joined
        assert "`" not in joined
        assert "$" not in joined