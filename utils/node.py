import asyncio
import json
import os
import platform
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone as datetime_timezone
from threading import Lock, Thread

import aiohttp
import psutil
from psutil import AccessDenied

from node_agent.services.mig_inventory import collect_static_mig_inventory
from node_agent.services.system_maintenance import detect_system_profile
from utils.logger import logger
from utils.processUtils import kill_proc_tree

# import main

get_process_list_flag: bool = False
get_process_list_thread: Thread | None = None
_COMMAND_PATH_CACHE: dict[str, str | None] = {}
_APPLE_ACCELERATOR_CACHE: list[dict] | None = None
# Rockchip RKNPU 的 SoC 型号、核心数与节点名在运行期不变，命中后不再枚举。
_ROCKCHIP_NPU_STATIC_CACHE: list[dict] | None = None
# DCU 型号与唯一标识在进程生命周期内不变，命中后不再调用 hy-smi。
_HYGON_STATIC_CACHE: (
    tuple[dict[int, dict[str, str]], dict[int, dict[str, str]]] | None
) = None
_MIG_INVENTORY_UPLOADED: bool = False

# NVIDIA 遥测优先走进程内 NVML，避免每 5 秒拉起一次 nvidia-smi 子进程。
_NVML_TEMPERATURE_GPU = 0
_NVML_INIT_RETRY_SECONDS = 60.0
_NVML_LOCK = Lock()
_NVML_MODULE = None
_NVML_IMPORT_ATTEMPTED = False
_NVML_INITIALIZED = False
_NVML_INIT_RETRY_AFTER = 0.0


@logger.catch
async def get_disk_list():
    disk_list = []
    for item in psutil.disk_partitions():
        total = 0
        used = 0
        try:
            usage = psutil.disk_usage(item.mountpoint)
            total = usage.total
            used = usage.used
        except Exception:
            pass
        disk_list.append({
            "device": item.device,
            "mount_point": item.mountpoint,
            "fs_type": item.fstype,
            "total": total,
            "used": used
        })
    return disk_list


@logger.catch
async def update_node_info(ws):
    """更新节点信息"""
    node_info = {
        "system": platform.system(),
        "system_release": platform.release(),
        "system_build_version": platform.version(),
        "cpu": {
            "architecture": platform.machine(),
            "processor": psutil.cpu_count() or 0,
            "core": psutil.cpu_count(logical=False) or 0,
        },
        "memory_total": psutil.virtual_memory().total,
        "disks": await get_disk_list(),
        "hostname": platform.node(),
        "boot_time": datetime.fromtimestamp(psutil.boot_time(), tz=datetime_timezone.utc).isoformat()
    }
    node_info["system_profile"] = detect_system_profile().to_data()
    try:
        await ws.websocket_send_json({'action': 'node:refresh_info', 'data': node_info})
    except Exception as e:
        logger.error(f"节点信息更新上传失败！{e}")


def _io_rate_per_second(delta: float, elapsed: float) -> int:
    """把采样窗口内的计数增量换算为每秒速率（负值按计数器回绕归零）。"""
    if elapsed <= 0:
        return 0
    return max(0, int(round(delta / elapsed)))


@logger.catch
async def get_disk_io_counters(sample_seconds: float = 1) -> dict[str, int]:
    """采样磁盘 IO 速率（bytes/s）。"""
    start_counters = psutil.disk_io_counters()
    started_at = time.monotonic()
    try:
        await asyncio.sleep(sample_seconds)
    except asyncio.CancelledError:
        pass
    end_counters = psutil.disk_io_counters()
    if start_counters is None or end_counters is None:
        return {"read_bytes": 0, "write_bytes": 0}
    elapsed = max(time.monotonic() - started_at, 0.001)
    return {
        "read_bytes": _io_rate_per_second(end_counters.read_bytes - start_counters.read_bytes, elapsed),
        "write_bytes": _io_rate_per_second(end_counters.write_bytes - start_counters.write_bytes, elapsed),
    }


@logger.catch
async def get_network_io_counters(sample_seconds: float = 1) -> dict[str, dict[str, int]]:
    """采样网络 IO 速率（bytes/s，按网卡）。"""
    network_counters_start = psutil.net_io_counters(pernic=True) or {}
    all_network_counters_start = psutil.net_io_counters()
    started_at = time.monotonic()
    try:
        await asyncio.sleep(sample_seconds)
    except asyncio.CancelledError:
        pass
    network_counters_end = psutil.net_io_counters(pernic=True) or {}
    all_network_counters_end = psutil.net_io_counters()
    elapsed = max(time.monotonic() - started_at, 0.001)
    temp: dict[str, dict[str, int]] = {}
    if all_network_counters_start is not None and all_network_counters_end is not None:
        temp["_all"] = {
            "bytes_sent": _io_rate_per_second(
                all_network_counters_end.bytes_sent - all_network_counters_start.bytes_sent,
                elapsed,
            ),
            "bytes_recv": _io_rate_per_second(
                all_network_counters_end.bytes_recv - all_network_counters_start.bytes_recv,
                elapsed,
            ),
        }
    for key, start_counter in network_counters_start.items():
        end_counter = network_counters_end.get(key)
        if end_counter is None:
            continue
        temp[key] = {
            "bytes_sent": _io_rate_per_second(end_counter.bytes_sent - start_counter.bytes_sent, elapsed),
            "bytes_recv": _io_rate_per_second(end_counter.bytes_recv - start_counter.bytes_recv, elapsed),
        }
    return temp


def _command_path(command: str) -> str | None:
    if command not in _COMMAND_PATH_CACHE:
        _COMMAND_PATH_CACHE[command] = shutil.which(command)
    return _COMMAND_PATH_CACHE[command]


def _run_command(command: list[str], timeout: int = 3) -> str | None:
    """运行可选硬件工具；工具不存在或执行失败时静默跳过。"""
    if not command or not _command_path(command[0]):
        return None
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def _safe_float(value) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text or text.lower() in {"n/a", "na", "none", "null", "not supported", "[not supported]"}:
        return None
    match = re.search(r"-?\d+(?:\.\d+)?", text.replace(",", ""))
    return float(match.group(0)) if match else None


def _last_float(value) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    matches = re.findall(r"-?\d+(?:\.\d+)?", str(value).replace(",", ""))
    return float(matches[-1]) if matches else None


def _safe_int(value) -> int | None:
    number = _safe_float(value)
    return int(number) if number is not None else None


def _percent(value) -> float | None:
    number = _safe_float(value)
    if number is None:
        return None
    return max(0.0, min(100.0, round(number, 2)))


def _bytes_from_mib(value) -> int | None:
    number = _safe_float(value)
    return int(number * 1024 * 1024) if number is not None else None


def _bytes_from_metric(key: str, value) -> int | None:
    number = _safe_float(value)
    if number is None:
        return None
    unit_text = f"{key} {value}".lower()
    if "gib" in unit_text or " gb" in unit_text or "(gb" in unit_text:
        return int(number * 1024 * 1024 * 1024)
    if "mib" in unit_text or " mb" in unit_text or "(mb" in unit_text:
        return int(number * 1024 * 1024)
    if "kib" in unit_text or " kb" in unit_text or "(kb" in unit_text:
        return int(number * 1024)
    if "(b)" in unit_text or " bytes" in unit_text or number > 10_000_000:
        return int(number)
    return int(number * 1024 * 1024)


def _clean_text(value) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"n/a", "na", "none", "null", "not supported", "[not supported]"}:
        return None
    return _sanitize_str(text)


def _accelerator_payload(
        kind: str,
        vendor: str,
        index: int,
        name: str | None = None,
        uuid: str | None = None,
        usage=None,
        memory_total=None,
        memory_used=None,
        memory_usage=None,
        temperature=None,
        power=None,
        source: str | None = None,
) -> dict:
    memory = {}
    if memory_total is not None:
        memory["total"] = int(memory_total)
    if memory_used is not None:
        memory["used"] = int(memory_used)
    usage_percent = _percent(memory_usage)
    if usage_percent is None and memory.get("total") and memory.get("used") is not None:
        usage_percent = _percent(memory["used"] / memory["total"] * 100)
    if usage_percent is not None:
        memory["usage"] = usage_percent

    data = {
        "type": kind,
        "vendor": vendor,
        "index": index,
        "name": _clean_text(name) or f"{vendor} {kind} {index}",
        "uuid": _clean_text(uuid),
        "usage": _percent(usage),
        "memory": memory or None,
        "temperature": _safe_float(temperature),
        "power": _safe_float(power),
        "source": source,
    }
    return {key: value for key, value in data.items() if value is not None}


def _flatten_metrics(data, prefix: str = "") -> list[tuple[str, object]]:
    if isinstance(data, dict):
        rows = []
        for key, value in data.items():
            next_key = f"{prefix}.{key}" if prefix else str(key)
            rows.extend(_flatten_metrics(value, next_key))
        return rows
    if isinstance(data, list):
        rows = []
        for index, value in enumerate(data):
            next_key = f"{prefix}.{index}" if prefix else str(index)
            rows.extend(_flatten_metrics(value, next_key))
        return rows
    return [(prefix, data)]


def _metric(flat_metrics: list[tuple[str, object]], candidates: list[tuple[str, ...]],
            excludes: tuple[str, ...] = ()) -> tuple[str, object] | tuple[None, None]:
    for keywords in candidates:
        for key, value in flat_metrics:
            key_lower = key.lower().replace("_", " ")
            if all(keyword in key_lower for keyword in keywords) and not any(item in key_lower for item in excludes):
                return key, value
    return None, None


def _get_nvml_module():
    """惰性加载 pynvml；导入失败后不再重复尝试。"""
    global _NVML_MODULE, _NVML_IMPORT_ATTEMPTED
    if _NVML_IMPORT_ATTEMPTED:
        return _NVML_MODULE
    _NVML_IMPORT_ATTEMPTED = True
    try:
        import pynvml
    except ImportError:
        _NVML_MODULE = None
    else:
        _NVML_MODULE = pynvml
    return _NVML_MODULE


def _ensure_nvml_initialized(nvml) -> bool:
    """初始化 NVML 一次并保持到进程退出；失败后退避重试，避免每周期刷错。"""
    global _NVML_INITIALIZED, _NVML_INIT_RETRY_AFTER
    if _NVML_INITIALIZED:
        return True
    now = time.monotonic()
    if now < _NVML_INIT_RETRY_AFTER:
        return False
    try:
        nvml.nvmlInit()
    except Exception:
        _NVML_INIT_RETRY_AFTER = now + _NVML_INIT_RETRY_SECONDS
        return False
    _NVML_INITIALIZED = True
    return True


def _decode_nvml_text(value) -> str:
    """pynvml 不同版本返回 str 或 bytes，统一成合法文本。"""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if value is None:
        return ""
    return str(value)


def _nvml_call(callback, default=None):
    """NVML 单字段读取失败（如不支持功耗读数）时降级为空值。"""
    try:
        return callback()
    except Exception:
        return default


def _collect_nvidia_via_nvml(nvml) -> list[dict] | None:
    """通过进程内 NVML 采样 NVIDIA GPU；不可用时返回 None 交给 nvidia-smi 回退。"""
    try:
        count = int(nvml.nvmlDeviceGetCount())
    except Exception:
        return None
    if count < 0:
        return None
    if count == 0:
        return []
    accelerators: list[dict] = []
    for index in range(count):
        handle = _nvml_call(lambda: nvml.nvmlDeviceGetHandleByIndex(index))
        if handle is None:
            # 漏掉任意一张卡都容易误导排障，交回 nvidia-smi 回退取完整列表。
            return None
        uuid = _decode_nvml_text(_nvml_call(lambda: nvml.nvmlDeviceGetUUID(handle), ""))
        name = _decode_nvml_text(_nvml_call(lambda: nvml.nvmlDeviceGetName(handle), ""))
        utilization = _nvml_call(lambda: nvml.nvmlDeviceGetUtilizationRates(handle))
        memory_info = _nvml_call(lambda: nvml.nvmlDeviceGetMemoryInfo(handle))
        temperature = _nvml_call(
            lambda: nvml.nvmlDeviceGetTemperature(handle, _NVML_TEMPERATURE_GPU),
        )
        power_mw = _nvml_call(lambda: nvml.nvmlDeviceGetPowerUsage(handle))
        power = None
        if isinstance(power_mw, (int, float)) and not isinstance(power_mw, bool):
            power = float(power_mw) / 1000.0
        accelerators.append(_accelerator_payload(
            kind="GPU",
            vendor="NVIDIA",
            index=index,
            uuid=uuid,
            name=name,
            usage=getattr(utilization, "gpu", None) if utilization is not None else None,
            memory_usage=getattr(utilization, "memory", None) if utilization is not None else None,
            memory_total=getattr(memory_info, "total", None) if memory_info is not None else None,
            memory_used=getattr(memory_info, "used", None) if memory_info is not None else None,
            temperature=temperature,
            power=power,
            source="nvml",
        ))
    return accelerators or None


def _collect_nvidia_accelerators() -> list[dict]:
    with _NVML_LOCK:
        nvml = _get_nvml_module()
        nvml_ready = nvml is not None and _ensure_nvml_initialized(nvml)
    if nvml_ready:
        accelerators = _collect_nvidia_via_nvml(nvml)
        if accelerators is not None:
            return accelerators

    output = _run_command([
        "nvidia-smi",
        "--query-gpu=index,uuid,name,utilization.gpu,utilization.memory,memory.total,memory.used,temperature.gpu,power.draw",
        "--format=csv,noheader,nounits",
    ])
    if not output:
        return []

    accelerators = []
    for line in output.splitlines():
        columns = [item.strip() for item in line.split(",")]
        if len(columns) < 9:
            continue
        index = _safe_int(columns[0])
        accelerators.append(_accelerator_payload(
            kind="GPU",
            vendor="NVIDIA",
            index=index if index is not None else len(accelerators),
            uuid=columns[1],
            name=columns[2],
            usage=columns[3],
            memory_usage=columns[4],
            memory_total=_bytes_from_mib(columns[5]),
            memory_used=_bytes_from_mib(columns[6]),
            temperature=columns[7],
            power=columns[8],
            source="nvidia-smi",
        ))
    return accelerators


def _is_hygon_dcu_metrics(metrics: dict) -> bool:
    """判定单个 rocm-smi 设备条目是否属于海光 DCU。

    海光 DCU 的 rocm-smi 实为 hy-smi 包装，设备类型标记为 HCU；这些设备由
    ``_collect_hygon_dcu_accelerators`` 上报。判定必须下钻到设备级，否则同一
    台机器上混装的 AMD 卡会被一并丢弃。
    """
    for key, value in _flatten_metrics(metrics):
        key_lower = key.lower()
        if "hcu" in key_lower:
            return True
        if isinstance(value, str) and re.search(r"\bHCU\b", value):
            return True
    return False


def _collect_rocm_accelerators() -> list[dict]:
    output = _run_command([
        "rocm-smi",
        "--showid",
        "--showproductname",
        "--showuse",
        "--showmemuse",
        "--showmeminfo",
        "vram",
        "--showtemp",
        "--showpower",
        "--json",
    ])
    if not output:
        return []

    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        # 不支持 --json 的 rocm-smi 只能按文本解析；解析器会跳过 HCU 行，
        # 海光 DCU 因此仍只由 _collect_hygon_dcu_accelerators 上报。
        return _parse_rocm_text(output)

    accelerators = []
    if not isinstance(data, dict):
        return accelerators
    for card_key, metrics in data.items():
        if not isinstance(metrics, dict):
            continue
        if _is_hygon_dcu_metrics(metrics):
            continue
        flat_metrics = _flatten_metrics(metrics)
        index = _safe_int(card_key)
        if index is None:
            match = re.search(r"\d+", str(card_key))
            index = int(match.group(0)) if match else len(accelerators)

        _, name = _metric(flat_metrics, [
            ("product", "name"),
            ("card", "series"),
            ("card", "model"),
            ("gpu", "id"),
        ])
        _, usage = _metric(flat_metrics, [
            ("gpu", "use"),
            ("gpu", "util"),
            ("activity",),
        ], excludes=("memory", "mem"))
        _, memory_usage = _metric(flat_metrics, [
            ("memory", "use", "%"),
            ("memory", "usage"),
            ("memory", "allocated", "%"),
            ("memory", "percent"),
            ("mem", "use", "%"),
            ("vram", "%"),
        ], excludes=("total", "used", "(b)", "bytes"))
        total_key, memory_total = _metric(flat_metrics, [
            ("vram", "total", "memory"),
            ("total", "vram"),
            ("memory", "total"),
        ], excludes=("%", "use"))
        used_key, memory_used = _metric(flat_metrics, [
            ("vram", "used", "memory"),
            ("used", "vram"),
            ("memory", "used"),
            ("memory", "allocated"),
        ], excludes=("%",))
        _, temperature = _metric(flat_metrics, [
            ("temperature",),
            ("temp",),
        ])
        _, power = _metric(flat_metrics, [
            ("power",),
        ])
        accelerators.append(_accelerator_payload(
            kind="GPU",
            vendor="AMD",
            index=index,
            name=name,
            usage=usage,
            memory_total=_bytes_from_metric(total_key or "", memory_total),
            memory_used=_bytes_from_metric(used_key or "", memory_used),
            memory_usage=memory_usage,
            temperature=temperature,
            power=power,
            source="rocm-smi",
        ))
    return accelerators


def _parse_rocm_text(output: str) -> list[dict]:
    """解析 rocm-smi 文本表格，仅识别真正的 GPU 设备行。

    必须跳过海光 DCU：其 rocm-smi 是 hy-smi 包装，输出 ``HCU[n]`` 行，其中
    ``Card Vendor: C-3000 IC Design Co., Ltd.`` 会被宽松的设备行正则误判成
    索引 3000 的 AMD 卡，从而向 Panel 上报一台不存在的设备。
    """
    devices: dict[int, dict] = {}
    for line in output.splitlines():
        if re.search(r"\bHCU\b", line, re.IGNORECASE):
            continue
        # 设备行以 GPU 或 card 开头（可选方括号/空格后跟索引），避免命中
        # "Card Vendor: ..." 这类属性行。
        match = re.match(r"^\s*(?:GPU|card)\s*\[?(\d+)\]?", line, re.IGNORECASE)
        if not match:
            continue
        if re.search(r"\b(?:vendor|series|product name)\b\s*:", line, re.IGNORECASE):
            continue
        index = int(match.group(1))
        device = devices.setdefault(index, {})
        line_lower = line.lower()
        if "gpu use" in line_lower or "gpu utilization" in line_lower:
            device["usage"] = _last_float(line)
        elif "memory use" in line_lower or "mem use" in line_lower:
            device["memory_usage"] = _last_float(line)
        elif "temperature" in line_lower or "temp" in line_lower:
            device["temperature"] = _last_float(line)
        elif "power" in line_lower:
            device["power"] = _last_float(line)

    return [
        _accelerator_payload(kind="GPU", vendor="AMD", index=index, source="rocm-smi", **metrics)
        for index, metrics in sorted(devices.items())
    ]


def _hy_smi_executable() -> str | None:
    """返回可用的 hy-smi 路径；驱动包安装位置未必在 PATH 中。"""
    for candidate in ("hy-smi", "/opt/hyhal/bin/hy-smi"):
        resolved = _command_path(candidate)
        if resolved:
            return resolved
    return None


def _hy_smi_records(executable: str, *arguments: str) -> dict[int, dict[str, str]]:
    """执行一条 hy-smi 子命令，把 ``HCU[n] : Label: value`` 行按设备聚合。"""
    output = _run_command([executable, *arguments])
    records: dict[int, dict[str, str]] = {}
    if not output:
        return records
    for line in output.splitlines():
        match = re.match(r"^\s*HCU\[(\d+)\]\s*:\s*([^:]+):\s*(.*)$", line)
        if match is None:
            continue
        records.setdefault(int(match.group(1)), {})[match.group(2).strip()] = match.group(3).strip()
    return records


def _hygon_static_metrics(executable: str) -> tuple[dict[int, dict[str, str]], dict[int, dict[str, str]]]:
    """读取 DCU 型号与唯一标识；二者在一个进程生命周期内不变，命中即缓存。

    遥测周期默认 5 秒，而 hy-smi 每次调用都要初始化 ROCm 运行时；不做缓存
    会让静态字段反复触发重型子进程。
    """
    global _HYGON_STATIC_CACHE
    if _HYGON_STATIC_CACHE is not None:
        return _HYGON_STATIC_CACHE
    names = _hy_smi_records(executable, "--showproductname")
    identities = _hy_smi_records(executable, "--showuniqueid") if names else {}
    if names:
        _HYGON_STATIC_CACHE = (names, identities)
    return names, identities


def _collect_hygon_dcu_accelerators() -> list[dict]:
    """采集海光 DCU 使用率、显存、温度与功耗遥测。

    ``hy-smi`` 不支持 ``--json``，也不接受 ``rocm-smi`` 的查询开关，只能解析
    ``HCU[n] : Label: value`` 文本行。表格视图的列顺序在 DTK 版本间不保证
    稳定，因此不使用表格视图。

    ``-a`` 提供利用率、温度、功耗等动态指标，但**不含显存容量**；显存总量与
    已用量必须单独取 ``--showmeminfo vram``。两者合计每轮 2 个进程，型号与
    唯一标识走进程级缓存，不再重复查询。
    """
    executable = _hy_smi_executable()
    if not executable:
        return []
    names, identities = _hygon_static_metrics(executable)
    if not names:
        return []
    live = _hy_smi_records(executable, "-a")
    memory = _hy_smi_records(executable, "--showmeminfo", "vram")

    accelerators = []
    for index in sorted(names):
        product = names[index]
        metrics = live.get(index, {})
        memory_record = memory.get(index, {})
        card_series = product.get("Card Series") or ""
        accelerators.append(_accelerator_payload(
            kind="DCU",
            vendor="Hygon",
            index=index,
            uuid=identities.get(index, {}).get("Unique ID"),
            # Card Vendor 是 PCI 设计公司名，对用户无信息量，展示名只用系列代号。
            name=f"Hygon DCU {card_series}".strip() if card_series else "Hygon DCU",
            usage=_safe_float(metrics.get("HCU use (%)")),
            memory_total=_bytes_from_mib(
                _safe_int(memory_record.get("vram Total Memory (MiB)")),
            ),
            memory_used=_bytes_from_mib(
                _safe_int(memory_record.get("vram Total Used Memory (MiB)")),
            ),
            memory_usage=_percent(metrics.get("HCU memory use (%)")),
            temperature=_safe_float(metrics.get("Temperature (Sensor edge) (C)")),
            power=_safe_float(metrics.get("Average Graphics Package Power (W)")),
            source="hy-smi",
        ))
    return accelerators


def _collect_huawei_npu_accelerators() -> list[dict]:
    output = _run_command(["npu-smi", "info", "-t", "usages"]) or _run_command(["npu-smi", "info"])
    if not output:
        return []
    devices = _parse_npu_smi_key_values(output)
    if not devices:
        devices = _parse_npu_smi_table(output)
    return [
        _accelerator_payload(
            kind="NPU",
            vendor="Huawei",
            index=index,
            name=metrics.get("name"),
            usage=metrics.get("usage"),
            memory_total=metrics.get("memory_total"),
            memory_used=metrics.get("memory_used"),
            memory_usage=metrics.get("memory_usage"),
            temperature=metrics.get("temperature"),
            power=metrics.get("power"),
            source="npu-smi",
        )
        for index, metrics in sorted(devices.items())
    ]


def _parse_npu_smi_key_values(output: str) -> dict[int, dict]:
    devices: dict[int, dict] = {}
    current_index = 0
    for line in output.splitlines():
        id_match = re.search(r"(?:npu|device)\s*id\s*[:：]\s*(\d+)", line, re.IGNORECASE)
        if id_match:
            current_index = int(id_match.group(1))
            devices.setdefault(current_index, {})

        pair_match = re.search(r"([^:：]+)[:：]\s*(.+)", line)
        if not pair_match:
            continue
        key = pair_match.group(1).strip().lower()
        value = pair_match.group(2).strip()
        device = devices.setdefault(current_index, {})
        memory_key = "memory" in key or "hbm" in key
        if "name" in key or "product" in key:
            device["name"] = value
        elif memory_key and "usage" in key:
            device["memory_usage"] = value
        elif memory_key and "total" in key:
            device["memory_total"] = _bytes_from_metric(key, value)
        elif memory_key and ("used" in key or "use" in key):
            device["memory_used"] = _bytes_from_metric(key, value)
        elif ("aicore" in key or "ai core" in key or "usage" in key) and "%" in line:
            device["usage"] = value
        elif "temp" in key:
            device["temperature"] = value
        elif "power" in key:
            device["power"] = value
    return {index: metrics for index, metrics in devices.items() if metrics}


def _parse_npu_smi_table(output: str) -> dict[int, dict]:
    devices: dict[int, dict] = {}
    headers: list[str] | None = None
    for line in output.splitlines():
        cells = [cell.strip() for cell in line.split("|") if cell.strip()]
        if not cells:
            continue
        header_line = " ".join(cells).lower()
        if ("npu" in header_line or "chip" in header_line) and (
                "usage" in header_line or "aicore" in header_line or "memory" in header_line):
            headers = cells
            continue
        if not headers or not any(re.fullmatch(r"\d+", cell) for cell in cells[:2]):
            continue
        metrics = dict(zip(headers, cells))
        index = _safe_int(metrics.get("NPU ID") or metrics.get("NPU") or cells[0])
        if index is None:
            continue
        device = devices.setdefault(index, {})
        for key, value in metrics.items():
            key_lower = key.lower()
            memory_key = "memory" in key_lower or "hbm" in key_lower
            if "name" in key_lower or "product" in key_lower:
                device["name"] = value
            elif "aicore" in key_lower or "ai core" in key_lower:
                device["usage"] = value
            elif memory_key and "usage" in key_lower:
                if "/" in value:
                    used, total = value.split("/", 1)
                    device["memory_used"] = _bytes_from_metric(key, used)
                    device["memory_total"] = _bytes_from_metric(key, total)
                else:
                    device["memory_usage"] = value
            elif "temp" in key_lower:
                device["temperature"] = value
            elif "power" in key_lower:
                device["power"] = value
    return devices


def _collect_apple_accelerators() -> list[dict]:
    if platform.system() != "Darwin":
        return []

    devices = _apple_accelerator_devices()
    gpu_usage = None
    ane_usage = None
    # powermetrics 只允许 root 调用；非 root 节点直接跳过两个必然失败的子进程。
    if os.geteuid() == 0:
        gpu_usage = _parse_apple_active_residency(
            _run_command(["powermetrics", "--samplers", "gpu_power", "-n", "1", "-i", "1000"], timeout=5) or "",
            "gpu",
        )
        ane_usage = _parse_apple_active_residency(
            _run_command(["powermetrics", "--samplers", "ane_power", "-n", "1", "-i", "1000"], timeout=5) or "",
            "ane",
        )

    accelerators = []
    if not devices:
        devices = [{"index": 0, "name": "Apple GPU"}]
    for device in devices:
        accelerators.append(_accelerator_payload(
            kind="MPS",
            vendor="Apple",
            index=device["index"],
            name=device.get("name"),
            usage=gpu_usage,
            source="powermetrics" if gpu_usage is not None else "system_profiler",
        ))
    if ane_usage is not None:
        accelerators.append(_accelerator_payload(
            kind="NPU",
            vendor="Apple",
            index=0,
            name="Apple Neural Engine",
            usage=ane_usage,
            source="powermetrics",
        ))
    return accelerators


def _apple_accelerator_devices() -> list[dict]:
    global _APPLE_ACCELERATOR_CACHE
    if _APPLE_ACCELERATOR_CACHE is not None:
        return _APPLE_ACCELERATOR_CACHE

    output = _run_command(["system_profiler", "SPDisplaysDataType", "-json"], timeout=5)
    devices = []
    if output:
        try:
            data = json.loads(output)
        except json.JSONDecodeError:
            data = {}
        for index, item in enumerate(data.get("SPDisplaysDataType", [])):
            name = item.get("sppci_model") or item.get("sppci_vendor") or item.get("_name")
            if name:
                devices.append({"index": index, "name": name})
    _APPLE_ACCELERATOR_CACHE = devices
    return devices


def _parse_apple_active_residency(output: str, label: str) -> float | None:
    if not output:
        return None
    patterns = [
        rf"{label}[^:\n]*active[^:\n]*:\s*(\d+(?:\.\d+)?)\s*%",
        rf"{label}[^:\n]*residency[^:\n]*:\s*(\d+(?:\.\d+)?)\s*%",
        r"active residency[^:\n]*:\s*(\d+(?:\.\d+)?)\s*%",
    ]
    for pattern in patterns:
        match = re.search(pattern, output, re.IGNORECASE)
        if match:
            return _percent(match.group(1))
    return None


def _rockchip_probe_text(path: str, maximum: int = 4096) -> str:
    """读取瑞芯微伪文件系统中的定长文本；路径固定，任何异常返回空串。

    ``/sys`` 与 ``/proc/device-tree`` 下伪文件常见大小为 0，因此不按大小预判，
    直接按上限读取。符号链接由 ``O_NOFOLLOW`` 拒绝。
    """
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return ""
    try:
        return os.read(descriptor, maximum).decode("utf-8", errors="replace").strip()
    except OSError:
        return ""
    finally:
        os.close(descriptor)


_ROCKCHIP_RKNPU_DEBUGFS_LOAD = "/sys/kernel/debug/rknpu/load"
_ROCKCHIP_DEVICE_TREE_COMPATIBLE = "/proc/device-tree/compatible"
_ROCKCHIP_RKNPU_MODULE_ROOT = "/sys/module/rknpu"
_ROCKCHIP_SOC_RE = re.compile(r"^rockchip,(rk[0-9]{4}[a-z]?)(?=$|-)")
# debugfs 输出形如 ``NPU load:  0%`` 或 ``NPU load: Core0: 12%, Core1: 30%,``。
# 后者是同一 NPU 内部各核心的占用，聚合后作为该设备的使用率。
_ROCKCHIP_LOAD_PERCENT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*%")
_ROCKCHIP_LOAD_CORE_RE = re.compile(r"Core\s*(\d+)\s*:\s*(\d+(?:\.\d+)?)\s*%")
# 仅用于限制异常输出里的核心标签数量，不代表设备数量。
_MAX_ROCKCHIP_CORES = 128


def _rockchip_npu_static_devices() -> list[dict]:
    """解析 NPU 的静态信息（SoC 型号、展示名），进程内只解析一次。

    一个 NPU IP 块就是一个逻辑加速器设备，因此恒返回 1 条；多核平台的差异只
    体现在使用率的聚合上，不体现为设备数量。
    """
    global _ROCKCHIP_NPU_STATIC_CACHE
    if _ROCKCHIP_NPU_STATIC_CACHE is not None:
        return _ROCKCHIP_NPU_STATIC_CACHE

    if not os.path.isdir(_ROCKCHIP_RKNPU_MODULE_ROOT):
        _ROCKCHIP_NPU_STATIC_CACHE = []
        return _ROCKCHIP_NPU_STATIC_CACHE

    soc = ""
    for candidate in _rockchip_probe_text(_ROCKCHIP_DEVICE_TREE_COMPATIBLE).split("\0"):
        match = _ROCKCHIP_SOC_RE.match(candidate.strip())
        if match is not None:
            soc = match.group(1)
            break
    soc_label = soc.upper() if soc else ""
    display_name = f"Rockchip {soc_label} NPU".strip() if soc_label else "Rockchip NPU"
    _ROCKCHIP_NPU_STATIC_CACHE = [
        {"index": 0, "uuid": f"rockchip-npu-{soc or 'soc'}-0", "name": display_name}
    ]
    return _ROCKCHIP_NPU_STATIC_CACHE


def _rockchip_npu_load_percent() -> float | None:
    """读取 RKNPU 驱动统计的整体使用率。

    ``/sys/class/devfreq/<npu>/load`` 在 NPU 电源域关闭时恒报满载（实测空载
    平台返回 ``100@600000000Hz``），不可作为使用率来源；只有 debugfs 的
    ``load`` 反映真实占用，且要求 root 权限——节点 Agent 本身以 root 运行。

    多核心平台按 ``CoreN`` 分别汇报占用。这些核心同属一个 NPU 设备，并列的
    并行单元，因此取各核心平均作为整块使用率，与面板 ``gpu_usage`` 的平均口
    径一致；单核心平台只有整体值，直接返回。读不到或格式无法识别返回 ``None``。
    """
    output = _rockchip_probe_text(_ROCKCHIP_RKNPU_DEBUGFS_LOAD)
    if not output:
        return None
    per_core = _ROCKCHIP_LOAD_CORE_RE.findall(output)
    if per_core:
        by_core: dict[int, float] = {}
        for raw_index, raw_value in per_core:
            index = int(raw_index)
            if index >= _MAX_ROCKCHIP_CORES:
                # 超出核心数上限的标签直接丢弃，避免异常输出撑大内存。
                continue
            by_core.setdefault(index, _percent(raw_value))
        if not by_core:
            # 带核心标签但全部越界时不回退通用解析，否则被丢弃的读数会被
            # 当作整块使用率重新捡回来。
            return None
        return _percent(sum(by_core.values()) / len(by_core))
    values = [
        float(match.group(1))
        for match in _ROCKCHIP_LOAD_PERCENT_RE.finditer(output)
    ]
    if not values:
        return None
    return _percent(sum(values) / len(values))


def _collect_rockchip_npu_accelerators() -> list[dict]:
    """采集瑞芯微 RKNPU 使用率遥测。

    NPU 与 CPU 共享系统内存，没有独立显存与温度、功耗传感器接口，因此只上报
    使用率；缺失字段由 ``_accelerator_payload`` 自动省略。多核心平台把各核心
    占用聚合为一个整体读数，不拆成多台设备——核心不是可独立分配的设备。
    """
    devices = _rockchip_npu_static_devices()
    if not devices:
        return []
    usage = _rockchip_npu_load_percent()
    return [
        _accelerator_payload(
            kind="NPU",
            vendor="Rockchip",
            index=device["index"],
            uuid=device["uuid"],
            name=device["name"],
            usage=usage,
            source="rknpu",
        )
        for device in devices
    ]


@logger.catch
async def get_accelerator_usage() -> list[dict]:
    """采集GPU/NPU/MPS等加速器使用率。"""
    return await asyncio.to_thread(_collect_accelerator_usage)


def _collect_accelerator_usage() -> list[dict]:
    accelerators = []
    collectors = (
        _collect_nvidia_accelerators,
        _collect_hygon_dcu_accelerators,
        _collect_rocm_accelerators,
        _collect_huawei_npu_accelerators,
        _collect_rockchip_npu_accelerators,
        _collect_apple_accelerators,
    )
    for collector in collectors:
        try:
            accelerators.extend(collector())
        except Exception as e:
            logger.debug(f"采集加速器信息失败: {collector.__name__}: {e}")
    return accelerators


@logger.catch
async def update_node_usage(ws):
    """更新节点占用状态"""
    await _upload_mig_inventory_once(ws)
    node_core_usage = psutil.cpu_percent(percpu=True)
    node_cpu_usage = psutil.cpu_percent()
    node_memory = psutil.virtual_memory()
    if platform.system() != 'Windows':
        try:
            node_loadavg = psutil.getloadavg()
        except Exception:
            node_loadavg = (0.0, 0.0, 0.0)
    else:
        node_loadavg = (0.0, 0.0, 0.0)
    node_swap = psutil.swap_memory()
    node_disk_io, node_network_io, node_accelerators = await asyncio.gather(
        get_disk_io_counters(),
        get_network_io_counters(),
        get_accelerator_usage(),
    )
    if not node_disk_io or not node_network_io:
        return
    node_usage = {
        "loadavg": node_loadavg,
        "cpu": {
            "usage": node_cpu_usage,
            "core_usage": node_core_usage,
        },
        "memory": {
            "total": node_memory.total,
            "used": node_memory.used,
        },
        "swap": {
            "total": node_swap.total,
            "used": node_swap.used,
        },
        "disk": {
            "io": node_disk_io,
            'partition_list': await get_disk_list(),
        },
        "network": {
            "io": node_network_io
        },
        "accelerators": node_accelerators or [],
    }
    await ws.websocket_send_json({'action': 'node:upload_running_data', 'data': node_usage})


async def _upload_mig_inventory_once(ws) -> None:
    global _MIG_INVENTORY_UPLOADED
    if _MIG_INVENTORY_UPLOADED:
        return
    try:
        runtime_config = ws.current_config()
    except AttributeError:
        runtime_config = {}
    server_config = runtime_config.get("server") if isinstance(runtime_config, dict) else {}
    server_config = server_config if isinstance(server_config, dict) else {}
    node_uuid = str(server_config.get("node_uuid") or server_config.get("client_name") or "").strip()
    if not node_uuid:
        return
    try:
        payload = await asyncio.to_thread(collect_static_mig_inventory, node_uuid)
        await ws.websocket_send_json({'action': 'node:upload_mig_inventory', 'data': payload})
        _MIG_INVENTORY_UPLOADED = True
    except Exception as e:
        logger.debug(f"MIG静态清单上传失败: {e}")


@logger.catch
async def start_get_process_list(ws):
    global get_process_list_flag, get_process_list_thread
    """获取节点进程列表"""
    if not get_process_list_flag:
        logger.debug('服务端发起获取进程列表')
        loop = asyncio.get_running_loop()
        get_process_list_thread = Thread(target=get_process_list, args=(ws, loop))
        get_process_list_thread.daemon = True
        get_process_list_thread.start()


@logger.catch
async def stop_get_process_list():
    global get_process_list_flag
    if get_process_list_flag:
        get_process_list_flag = False
        logger.debug("服务端停止获取进程列表")


@logger.catch
async def kill_process(pid, tree_mode):
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return logger.error(f"invalid pid: {pid}")
    logger.warning(f"kill_process pid={pid} tree_mode={tree_mode}")
    if _is_protected_pid(pid):
        return logger.error("won't kill protected process")
    if not psutil.pid_exists(pid):
        logger.error(f"Process {pid} does not exist")
        return
    if not _same_process_owner(pid):
        return logger.error(f"won't kill process owned by another user: {pid}")
    if tree_mode:
        try:
            kill_proc_tree(pid)
        except (AccessDenied, psutil.NoSuchProcess) as e:
            logger.error(f"kill_proc_tree failed for pid {pid}: {e}")
    else:
        try:
            psutil.Process(pid).kill()
        except (AccessDenied, psutil.NoSuchProcess) as e:
            logger.error(f"kill process failed for pid {pid}: {e}")


def _is_protected_pid(pid: int) -> bool:
    protected = {0, 1, os.getpid(), os.getppid()}
    try:
        current = psutil.Process(os.getpid())
        protected.update(parent.pid for parent in current.parents())
    except Exception:
        pass
    return pid in protected


def _same_process_owner(pid: int) -> bool:
    try:
        current_user = psutil.Process(os.getpid()).username()
        target_user = psutil.Process(pid).username()
        return current_user == target_user
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False


@logger.catch
def get_process_list(ws, loop: asyncio.AbstractEventLoop):
    global get_process_list_flag
    get_process_list_flag = True
    logger.debug("获取进程列表进程已启动.....")
    total_memory = psutil.virtual_memory().total
    cpu_count = psutil.cpu_count() or 1
    while get_process_list_flag:
        try:
            temp = []
            for proc in psutil.process_iter(['pid', 'name', 'username', 'status', 'cpu_percent', 'memory_info']):
                try:
                    with proc.oneshot():
                        info = proc.as_dict(attrs=['pid', 'name', 'username', 'status', 'cpu_percent', 'memory_info'])
                    mem_info = info.get("memory_info")
                    temp.append({
                        "pid": info.get("pid"),
                        "name": _sanitize_str(info.get("name")),
                        "username": _sanitize_str(info.get("username")),
                        "status": _sanitize_str(info.get("status")),
                        "cpu_percent": round(info.get("cpu_percent", 0) / cpu_count, 1) if info.get("cpu_percent") else 0,
                        "memory_usage": round((mem_info.rss / total_memory) * 100, 1) if mem_info else 0,
                        "swap_usage": mem_info.vms if mem_info else 0
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
        except AccessDenied:
            logger.warning("无权限获取进程列表，请检查是否已用root用户运行")
            get_process_list_flag = False
        except Exception as e:
            logger.error(f"获取进程列表错误: {e}")
        else:
            asyncio.run_coroutine_threadsafe(
                ws.websocket_send_json({'action': 'process_list:show', 'data': {
                    'process_list': temp,
                }}),
                loop,
            )
        time.sleep(5)
    logger.debug("获取进程列表进程已停止")


def _sanitize_str(value):
    """清理字符串中的UTF-8代理字符"""
    if isinstance(value, str):
        return value.encode('utf-8', errors='replace').decode('utf-8')
    return value
