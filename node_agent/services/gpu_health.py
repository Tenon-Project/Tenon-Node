"""NVIDIA GPU 健康采集：NVLink 拓扑、ECC 计数器、热/电/频与降频原因。

设计约束：

* 只使用固定 argv 的只读 ``nvidia-smi`` 查询，``shell=False``，不接受任何
  外部参数拼接。
* 查询拆成独立分组。``nvidia-smi`` 只要有一个字段不被当前驱动支持就会整条
  命令失败，分组后 ECC 缺失不会连带丢掉温度与拓扑。
* ``[N/A]`` / ``[Not Supported]`` / ``[Unknown Error]`` 一律归一为“未提供”，
  不能当成 0 —— 0 表示“确实没有错误”，与“读不到”语义完全相反。
"""
from __future__ import annotations

import re
import shutil
import subprocess
from collections.abc import Callable, Mapping, Sequence

MAX_GPU_DEVICES = 32
MAX_NVLINK_PER_DEVICE = 32
MAX_TOPOLOGY_LINKS = 1024
MAX_TEXT_LENGTH = 128
MAX_COMMAND_OUTPUT = 256 * 1024
COMMAND_TIMEOUT_SECONDS = 10

# 执行器契约：给定固定 argv，返回 stdout 文本；失败返回空串。
CommandRunner = Callable[[Sequence[str]], str]
ExecutableResolver = Callable[[str], str | None]

_NVIDIA_SMI = "nvidia-smi"
_IDENTITY_QUERY = (
    "--query-gpu=index,uuid,name,pci.bus_id,driver_version",
    "--format=csv,noheader,nounits",
)
_THERMAL_QUERY = (
    "--query-gpu=index,temperature.gpu,power.draw,power.limit,"
    "clocks.current.sm,clocks.current.memory,clocks.max.sm,clocks.max.memory,"
    "pstate,fan.speed,utilization.gpu,memory.total,memory.used",
    "--format=csv,noheader,nounits",
)
_ECC_QUERY = (
    "--query-gpu=index,ecc.mode.current,"
    "ecc.errors.corrected.volatile.total,ecc.errors.uncorrected.volatile.total,"
    "ecc.errors.corrected.aggregate.total,ecc.errors.uncorrected.aggregate.total",
    "--format=csv,noheader,nounits",
)
_REMAPPED_QUERY = (
    "--query-gpu=index,retired_pages.pending,remapped_rows.pending,remapped_rows.failure",
    "--format=csv,noheader,nounits",
)
_THROTTLE_QUERY = (
    "--query-gpu=index,"
    "clocks_throttle_reasons.gpu_idle,"
    "clocks_throttle_reasons.sw_power_cap,"
    "clocks_throttle_reasons.hw_slowdown,"
    "clocks_throttle_reasons.hw_thermal_slowdown,"
    "clocks_throttle_reasons.hw_power_brake_slowdown,"
    "clocks_throttle_reasons.sw_thermal_slowdown",
    "--format=csv,noheader,nounits",
)
_TOPOLOGY_ARGV = ("topo", "-m")
_NVLINK_ARGV = ("nvlink", "--status")

# 驱动用这些占位符表示“该字段不支持”，必须与真实的 0 区分。
_UNAVAILABLE_TOKENS = frozenset({"[n/a]", "[not supported]", "[unknown error]", "n/a", "not supported", "unknown"})

# 降频原因字段，顺序必须与 _THROTTLE_QUERY 的列顺序严格一致。
_THROTTLE_FIELDS = (
    "gpu_idle",
    "sw_power_cap",
    "hw_slowdown",
    "hw_thermal_slowdown",
    "hw_power_brake_slowdown",
    "sw_thermal_slowdown",
)

_GPU_ROW_RE = re.compile(r"^GPU\s+(\d+)\s*:")
# 拓扑表头只认 GPU<数字>，排除 "GPU NUMA ID" 之类的非设备列。
_GPU_COLUMN_RE = re.compile(r"^GPU(\d+)$", re.IGNORECASE)
_NVLINK_LINK_RE = re.compile(r"^Link\s+(\d+)\s*:\s*([0-9.]+)\s*GB/s", re.IGNORECASE)
_NV_LINK_KIND_RE = re.compile(r"^NV(\d+)$", re.IGNORECASE)
# 驱动在"所有 NVLink 都断开"时不下发链路行，而是回这条说明——必须识别为
# 故障状态，不能当成"该卡没有 NVLink"。原文是 "inActive"（大写 A），
# 因此匹配时统一转小写。
_NVLINK_INACTIVE_MARKER = "all links are inactive"
# nvidia-smi 的 topo 表头即使输出到管道也会带下划线转义，必须剥离后再匹配，
# 否则首个列名会变成 "\x1b[4mGPU0" 而漏掉 GPU0。
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(text: str) -> str:
    """去掉终端颜色/下划线等 ANSI 转义序列。"""
    return _ANSI_ESCAPE_RE.sub("", text)


def _default_runner(argv: Sequence[str]) -> str:
    """执行固定 argv 并返回受限长度的 stdout；任何失败都退化为空串。"""
    try:
        completed = subprocess.run(
            tuple(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if completed.returncode != 0:
        return ""
    return completed.stdout[:MAX_COMMAND_OUTPUT].decode("utf-8", errors="replace")


def _default_resolver(name: str) -> str | None:
    """解析可执行文件路径；未安装返回 ``None``。"""
    return shutil.which(name)


def _cell(value: str) -> str:
    """去除单元格首尾空白与引号。"""
    return str(value).strip().strip('"')


def _is_unavailable(value: str) -> bool:
    """判断驱动是否以占位符表示该字段不可用。"""
    return _cell(value).lower() in _UNAVAILABLE_TOKENS


def _bounded_text(value: object) -> str:
    """收敛任意值为定长文本。"""
    return str(value if value is not None else "").strip()[:MAX_TEXT_LENGTH]


def _optional_number(value: str, *, scale: float = 1.0) -> float | int | None:
    """把驱动输出转成数字，占位符与非数值返回 ``None``。"""
    if _is_unavailable(value):
        return None
    try:
        number = float(_cell(value))
    except (TypeError, ValueError):
        return None
    if scale != 1.0:
        number *= scale
    if number.is_integer():
        return int(number)
    return round(number, 4)


def _optional_bool(value: str) -> bool | None:
    """解析驱动返回的布尔值。

    ``nvidia-smi`` 的不同字段分别使用 ``Yes/No`` 与 ``Active/Not Active``
    两种词表，两者都必须识别，其余一律视为未提供。
    """
    text = _cell(value).lower()
    if text in {"yes", "true", "active"}:
        return True
    if text in {"no", "false", "not active"}:
        return False
    return None


def _csv_rows(output: str) -> list[list[str]]:
    """按行拆分 CSV 输出，跳过空行。"""
    rows: list[list[str]] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        rows.append([_cell(cell) for cell in line.split(",")])
    return rows


def _indexed_rows(output: str, width: int) -> dict[int, list[str]]:
    """把首列为 GPU 索引的 CSV 输出整理成字典，短行直接丢弃。"""
    indexed: dict[int, list[str]] = {}
    for row in _csv_rows(output):
        if len(row) < width:
            continue
        try:
            index = int(row[0])
        except (TypeError, ValueError):
            continue
        if 0 <= index < MAX_GPU_DEVICES:
            indexed[index] = row
    return indexed


def _collect_identity(output: str) -> dict[int, dict[str, object]]:
    """解析 GPU 身份与驱动版本，这是其余字段合并的基准。"""
    identity: dict[int, dict[str, object]] = {}
    for row in _csv_rows(output):
        if len(row) < 5:
            continue
        try:
            index = int(row[0])
        except (TypeError, ValueError):
            continue
        if not 0 <= index < MAX_GPU_DEVICES:
            continue
        identity[index] = {
            "gpu_index": index,
            "gpu_uuid": _bounded_text(row[1]) or f"index_{index}",
            "name": _bounded_text(row[2]) or f"NVIDIA GPU {index}",
            "pci_bus_id": _bounded_text(row[3]),
            "driver_version": _bounded_text(row[4]),
        }
    return identity


def _apply_thermal(devices: Mapping[int, dict[str, object]], output: str) -> None:
    """合并温度、功耗、时钟、pstate 与显存占用。"""
    rows = _indexed_rows(output, 13)
    for index, row in rows.items():
        device = devices.get(index)
        if device is None:
            continue
        # 读不到的字段整体省略，不写 null：null 会被宿主当成非法值，
        # 而 SXM 卡没有风扇、MIG 下部分计数不可用都是常态。
        for column, field in (
            (1, "temperature_c"),
            (2, "power_w"),
            (3, "power_limit_w"),
            (4, "clock_sm_mhz"),
            (5, "clock_mem_mhz"),
            (6, "clock_max_sm_mhz"),
            (7, "clock_max_mem_mhz"),
            (9, "fan_percent"),
            (10, "utilization_percent"),
            (11, "memory_total_mib"),
            (12, "memory_used_mib"),
        ):
            value = _optional_number(row[column])
            if value is not None:
                device[field] = value
        pstate = _cell(row[8])
        if not _is_unavailable(pstate):
            device["pstate"] = _bounded_text(pstate)


def _apply_ecc(devices: Mapping[int, dict[str, object]], output: str) -> None:
    """合并 ECC 模式与纠正/不可纠正错误计数。"""
    rows = _indexed_rows(output, 6)
    for index, row in rows.items():
        device = devices.get(index)
        if device is None:
            continue
        mode_raw = _cell(row[1]).lower()
        if mode_raw.startswith("enable"):
            mode = "enabled"
        elif mode_raw.startswith("disable"):
            mode = "disabled"
        else:
            # 占位符（通常是非 ECC 显存的消费级卡）不是“已禁用”，而是不支持。
            mode = "unsupported"
        device["ecc_mode"] = mode
        counters = {
            "corrected_volatile": _optional_number(row[2]),
            "uncorrected_volatile": _optional_number(row[3]),
            "corrected_aggregate": _optional_number(row[4]),
            "uncorrected_aggregate": _optional_number(row[5]),
        }
        if mode == "unsupported":
            # 不支持 ECC 时不写入任何计数，避免下游把缺失当成 0。
            continue
        device["ecc"] = {key: int(value) for key, value in counters.items() if isinstance(value, int)}


def _apply_remapped(devices: Mapping[int, dict[str, object]], output: str) -> None:
    """合并退役页与行重映射标记（Hopper 及更新的驱动才有）。"""
    rows = _indexed_rows(output, 4)
    for index, row in rows.items():
        device = devices.get(index)
        if device is None:
            continue
        retired = _optional_bool(row[1])
        remap_pending = _optional_bool(row[2])
        remap_failure = _optional_number(row[3])
        if retired is not None:
            device["retired_pages_pending"] = retired
        if remap_pending is not None:
            device["remapped_rows_pending"] = remap_pending
        if isinstance(remap_failure, int):
            device["remapped_rows_failure"] = remap_failure


def _apply_throttle(devices: Mapping[int, dict[str, object]], output: str) -> None:
    """合并当前生效的降频原因。"""
    rows = _indexed_rows(output, 7)
    for index, row in rows.items():
        device = devices.get(index)
        if device is None:
            continue
        reasons = [
            reason
            for offset, reason in enumerate(_THROTTLE_FIELDS)
            if _optional_bool(row[1 + offset]) is True
        ]
        device["throttle_reasons"] = reasons


def parse_topology(output: str) -> dict[str, object] | None:
    """解析 ``nvidia-smi topo -m`` 的 GPU/NIC 亲和矩阵。

    首行是列头，首列是行标签；只取以 ``GPU<n>`` 命名的行列构成方阵，
    NIC 行单独收集为 ``nic_links``。解析失败返回 ``None``，由上层决定降级。
    """
    rows = [_strip_ansi(line) for line in output.splitlines() if line.strip()]
    if not rows:
        return None
    header = [_cell(cell) for cell in rows[0].split("\t")]
    # 表头形如 "GPU0 GPU1 ... CPU Affinity NUMA Affinity"，而数据行形如
    # "GPU0 <X> <PHB> ..."，即数据行的首列是行标签、矩阵从第 1 列开始。
    # 因此列位置要按"表头中 GPU 列的序号"映射到"数据行的第 n+1 列"。
    gpu_header_positions = [
        position for position, label in enumerate(header) if _GPU_COLUMN_RE.match(label)
    ]
    if not gpu_header_positions:
        return None
    labels = [header[position].upper() for position in gpu_header_positions]
    if len(labels) > MAX_GPU_DEVICES:
        return None
    # 数据行的取值下标：表头第 n 个 GPU 列对应数据行第 n 列（跳过行标签）。
    gpu_cell_positions = list(range(len(gpu_header_positions)))

    matrix: list[list[str]] = []
    pending: dict[str, list[str]] = {}
    for line in rows[1:]:
        cells = [_cell(cell) for cell in line.split("\t")]
        if not cells:
            continue
        label = cells[0].upper()
        is_gpu_row = bool(re.fullmatch(r"GPU\d+", label))
        is_nic_row = label.startswith("NIC") or label.startswith("MLX")
        if not (is_gpu_row or is_nic_row):
            continue
        # 数据行 = 行标签 + 每个 GPU 列一格，长度必须足够。
        if len(cells) < len(gpu_cell_positions) + 1:
            continue
        values = [cells[position + 1].upper() for position in gpu_cell_positions]
        if is_gpu_row:
            matrix.append(values)
        else:
            pending[label] = values

    if not matrix:
        return None

    links: list[dict[str, object]] = []
    for source in range(len(matrix)):
        for target in range(source + 1, min(len(matrix), len(labels))):
            kind = matrix[source][target]
            if not kind or kind == "X":
                continue
            match = _NV_LINK_KIND_RE.match(kind)
            links.append({
                "source": source,
                "target": target,
                "kind": kind,
                "link_count": int(match.group(1)) if match else 0,
            })
            if len(links) >= MAX_TOPOLOGY_LINKS:
                break
        if len(links) >= MAX_TOPOLOGY_LINKS:
            break

    nic_links: list[dict[str, object]] = []
    for nic, cells in sorted(pending.items()):
        for position, kind in enumerate(cells):
            if not kind or kind == "X":
                continue
            nic_links.append({"gpu": position, "nic": _bounded_text(nic), "kind": kind})
            if len(nic_links) >= MAX_TOPOLOGY_LINKS:
                break
        if len(nic_links) >= MAX_TOPOLOGY_LINKS:
            break

    return {
        "labels": labels,
        "matrix": matrix,
        "links": links,
        "nic_links": nic_links,
    }


def parse_nvlink(output: str) -> dict[int, dict[str, object]]:
    """解析 ``nvidia-smi nvlink --status``，按 GPU 索引归并逐链路状态。

    三种情况必须区分，不能都归一成"没有链路"：

    * 正常：逐条 ``Link N: X GB/s``，速率大于 0 为 ``active``。
    * 全线不活跃：驱动返回 ``NVML: Unable to retrieve NVLink information as
      all links are inActive``——这是**明确的故障状态**，必须置
      ``all_links_inactive``，否则面板会把"NVLink 全断"显示成正常。
    * 该设备确实没有 NVLink：驱动对整卡直接不输出任何 NVLINK 段落。
    """
    per_gpu: dict[int, dict[str, object]] = {}
    current: int | None = None
    for raw_line in output.splitlines():
        # 链路行在真实输出里以制表符缩进，必须先剥离再匹配锚定正则。
        line = _strip_ansi(raw_line).strip()
        if not line:
            continue
        header = _GPU_ROW_RE.match(line)
        if header:
            current = int(header.group(1))
            if current >= MAX_GPU_DEVICES:
                current = None
                continue
            per_gpu[current] = {"supported": True, "links": [], "all_links_inactive": False}
            continue
        if current is None:
            continue
        if _NVLINK_INACTIVE_MARKER in line.lower():
            # 驱动明确报告所有链路不可用：这是故障，不是"没数据"。
            per_gpu[current]["all_links_inactive"] = True
            continue
        link = _NVLINK_LINK_RE.match(line)
        if link is None:
            continue
        bucket = per_gpu[current]
        links = bucket["links"]
        if not isinstance(links, list) or len(links) >= MAX_NVLINK_PER_DEVICE:
            continue
        speed = _optional_number(link.group(2))
        links.append({
            "link_id": int(link.group(1)),
            "state": "active" if isinstance(speed, (int, float)) and speed > 0 else "inactive",
            "speed_gbps": speed,
        })
    return per_gpu


def collect_gpu_health(
    *,
    runner: CommandRunner | None = None,
    resolver: ExecutableResolver | None = None,
) -> dict[str, object]:
    """采集 NVIDIA GPU 健康报告。

    未安装 ``nvidia-smi`` 时立即返回 ``supported=False`` 且不执行任何命令；
    装了驱动但查不到设备同样返回 ``supported=False``。各字段组独立容错，
    任意一组失败只让该组字段缺省，其余数据仍然有效。

    :param runner: 命令执行器，测试必须注入以保持封闭性
    :param resolver: 可执行文件解析器，测试可注入以模拟未安装驱动
    :return: 供面板闭集校验的结构化报告
    """
    run = runner or _default_runner
    resolve = resolver or _default_resolver
    if resolve(_NVIDIA_SMI) is None:
        return {"supported": False, "source": "", "driver_version": "", "devices": [], "topology": None}

    identity_output = run((_NVIDIA_SMI, *_IDENTITY_QUERY))
    devices = _collect_identity(identity_output)
    if not devices:
        return {"supported": False, "source": "", "driver_version": "", "devices": [], "topology": None}

    thermal_output = run((_NVIDIA_SMI, *_THERMAL_QUERY))
    if thermal_output:
        _apply_thermal(devices, thermal_output)

    ecc_output = run((_NVIDIA_SMI, *_ECC_QUERY))
    if ecc_output:
        _apply_ecc(devices, ecc_output)

    remapped_output = run((_NVIDIA_SMI, *_REMAPPED_QUERY))
    if remapped_output:
        _apply_remapped(devices, remapped_output)

    throttle_output = run((_NVIDIA_SMI, *_THROTTLE_QUERY))
    if throttle_output:
        _apply_throttle(devices, throttle_output)

    nvlink_output = run((_NVIDIA_SMI, *_NVLINK_ARGV))
    nvlink_by_index = parse_nvlink(nvlink_output) if nvlink_output else {}
    for index, device in devices.items():
        device["nvlink"] = nvlink_by_index.get(index, {"supported": False, "links": []})

    topology_output = run((_NVIDIA_SMI, *_TOPOLOGY_ARGV))
    topology = parse_topology(topology_output) if topology_output else None

    ordered = [devices[index] for index in sorted(devices)]
    driver_version = ""
    for device in ordered:
        candidate = device.get("driver_version")
        if isinstance(candidate, str) and candidate:
            driver_version = candidate
            break

    return {
        "supported": True,
        "source": _NVIDIA_SMI,
        "driver_version": driver_version,
        "devices": ordered,
        "topology": topology,
    }