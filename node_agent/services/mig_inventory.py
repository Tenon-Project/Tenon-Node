"""Static accelerator inventory discovery and normalization.

This module is intentionally read-only. NVIDIA devices are queried through NVML
(or ``nvidia-smi``) to preserve static MIG layout detail; other vendors are
supplied by the registered collectors in
:mod:`node_agent.services.accelerator_inventory`. Results are normalized for
``node:upload_mig_inventory`` without exposing any create/destroy/reconfigure
operation.
"""
from __future__ import annotations

import csv
import io
import subprocess
import time
from collections.abc import Callable, Sequence
from typing import Any

from node_agent.services.accelerator_inventory import (
    BACKEND_CUDA,
    VENDOR_NVIDIA,
    CommandRunner,
    collect_accelerators,
)
from utils.logger import logger


NVIDIA_SMI_INVENTORY_COMMAND = (
    "nvidia-smi",
    "--query-gpu=index,uuid,name,memory.total,mig.mode.current",
    "--format=csv,noheader,nounits",
)
_MAX_FALLBACK_GPUS = 128
_MAX_COMMAND_OUTPUT = 64 * 1024


def _to_text(value: Any, default: str = "") -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    text = str(value or "").strip()
    return text if text else default


def _to_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _call(nvml: Any, method_name: str, *args: Any) -> Any:
    method = getattr(nvml, method_name, None)
    if method is None:
        raise AttributeError(method_name)
    return method(*args)


def _device_uuid(nvml: Any, handle: Any, index: int) -> str:
    try:
        return _to_text(_call(nvml, "nvmlDeviceGetUUID", handle), f"index_{index}")
    except Exception:
        return f"index_{index}"


def _device_name(nvml: Any, handle: Any, index: int) -> str:
    try:
        return _to_text(_call(nvml, "nvmlDeviceGetName", handle), f"NVIDIA GPU {index}")
    except Exception:
        return f"NVIDIA GPU {index}"


def _device_memory_total_mib(nvml: Any, handle: Any) -> int:
    try:
        memory = _call(nvml, "nvmlDeviceGetMemoryInfo", handle)
        total = _to_int(getattr(memory, "total", 0), 0)
        return total // (1024 * 1024)
    except Exception:
        return 0


def _mig_mode_name(nvml: Any, handle: Any) -> str:
    """返回协议允许的 MIG 模式：enabled / disabled。

    面板与调度器的契约值域只有这两种（外加空串）；``unknown`` 会被整批
    拒收，导致 accelerator 清单永远无法入库。NVML 抛错最常见于不支持 MIG
    的卡（V100 及更早世代，``nvmlDeviceGetMigMode`` 抛 NotSupported）——
    语义上等价于"未启用 MIG"，与 nvidia-smi 兜底路径
    （``_normalize_nvidia_smi_mig_mode`` 的未知输入归一为 disabled）保持
    一致。若该卡确实启用了 MIG，slices 非空会让调度器仍判 mig_enabled。
    """
    try:
        current, _pending = _call(nvml, "nvmlDeviceGetMigMode", handle)
    except Exception:
        return "disabled"
    return "enabled" if _to_int(current, 0) == 1 else "disabled"


def _profile_info(nvml: Any, gi_handle: Any, ci_handle: Any) -> tuple[str, int, int]:
    profile = "unknown"
    memory_size_mib = 0
    compute_slices = 0
    try:
        info = _call(nvml, "nvmlGpuInstanceGetInfo", gi_handle)
        profile_id = _to_int(getattr(info, "profileId", 0), 0)
        profile = f"profile_{profile_id}"
        placement = getattr(info, "placement", None)
        if placement is not None:
            compute_slices = _to_int(getattr(placement, "size", 0), 0)
        profile_info = _call(nvml, "nvmlDeviceGetGpuInstanceProfileInfo", getattr(info, "device", None), profile_id)
        memory_size_mib = _to_int(getattr(profile_info, "memorySizeMB", 0), 0)
    except Exception:
        pass
    try:
        ci_info = _call(nvml, "nvmlComputeInstanceGetInfo", ci_handle)
        ci_profile_id = _to_int(getattr(ci_info, "profileId", 0), 0)
        if profile == "unknown":
            profile = f"profile_{ci_profile_id}"
        if compute_slices <= 0:
            placement = getattr(ci_info, "placement", None)
            compute_slices = _to_int(getattr(placement, "size", 0), 0) if placement is not None else 0
    except Exception:
        pass
    return profile, memory_size_mib, compute_slices


def _mig_device_to_slice(nvml: Any, mig_handle: Any, gpu_uuid: str, gpu_index: int) -> dict | None:
    try:
        slice_uuid = _to_text(_call(nvml, "nvmlDeviceGetUUID", mig_handle), "")
    except Exception:
        slice_uuid = ""
    if not slice_uuid:
        return None

    gi_id = 0
    ci_id = 0
    profile = "unknown"
    memory_size_mib = 0
    compute_slices = 0
    try:
        gi_id = _to_int(_call(nvml, "nvmlDeviceGetGpuInstanceId", mig_handle), 0)
    except Exception:
        pass
    try:
        ci_id = _to_int(_call(nvml, "nvmlDeviceGetComputeInstanceId", mig_handle), 0)
    except Exception:
        pass
    try:
        gi_handle = _call(nvml, "nvmlDeviceGetGpuInstanceById", mig_handle, gi_id)
        ci_handle = _call(nvml, "nvmlGpuInstanceGetComputeInstanceById", gi_handle, ci_id)
        profile, memory_size_mib, compute_slices = _profile_info(nvml, gi_handle, ci_handle)
    except Exception:
        pass

    return {
        "slice_uuid": slice_uuid,
        "parent_gpu_uuid": gpu_uuid,
        "gpu_index": gpu_index,
        "gi_id": gi_id,
        "ci_id": ci_id,
        "profile": profile,
        "memory_size_mib": memory_size_mib,
        "compute_slices": compute_slices,
    }


def _collect_gpu(nvml: Any, index: int) -> dict:
    handle = _call(nvml, "nvmlDeviceGetHandleByIndex", index)
    gpu_uuid = _device_uuid(nvml, handle, index)
    mig_mode = _mig_mode_name(nvml, handle)
    slices: list[dict] = []
    if mig_mode == "enabled":
        try:
            max_devices = _to_int(_call(nvml, "nvmlDeviceGetMaxMigDeviceCount", handle), 0)
        except Exception:
            max_devices = 0
        for mig_index in range(max_devices):
            try:
                mig_handle = _call(nvml, "nvmlDeviceGetMigDeviceHandleByIndex", handle, mig_index)
            except Exception:
                continue
            mig_slice = _mig_device_to_slice(nvml, mig_handle, gpu_uuid, index)
            if mig_slice is not None:
                slices.append(mig_slice)

    return {
        "gpu_uuid": gpu_uuid,
        "gpu_index": index,
        "name": _device_name(nvml, handle, index),
        "mig_mode": mig_mode,
        "memory_total_mib": _device_memory_total_mib(nvml, handle),
        "slices": slices,
        # 显式补齐厂商元数据，避免宿主把 NVIDIA 设备记为未知厂商。
        "vendor": VENDOR_NVIDIA,
        "accelerator_backend": BACKEND_CUDA,
    }


def _default_nvidia_smi_runner(command: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
    """使用固定 argv 执行只读 GPU 清单查询，禁止 Shell 解释。"""
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
        shell=False,
        timeout=10,
    )


def _normalize_nvidia_smi_mig_mode(value: str) -> str:
    """将 nvidia-smi 的 MIG 状态收敛到协议允许值。"""
    normalized = str(value or "").strip().lower()
    if "enabled" in normalized:
        return "enabled"
    if "disabled" in normalized:
        return "disabled"
    return "disabled"


def _collect_nvidia_smi_gpus(
    runner: Callable[[tuple[str, ...]], subprocess.CompletedProcess[str]],
) -> list[dict]:
    """在 NVML 不可用时解析固定 nvidia-smi CSV 输出。"""
    result = runner(NVIDIA_SMI_INVENTORY_COMMAND)
    if result.returncode != 0:
        return []
    gpus: list[dict] = []
    reader = csv.reader(io.StringIO(str(result.stdout or "")))
    for row in reader:
        if len(gpus) >= _MAX_FALLBACK_GPUS:
            break
        columns = [str(item or "").strip() for item in row]
        if len(columns) < 4 or not columns[0].isdigit():
            continue
        gpu_uuid = columns[1][:128]
        if not gpu_uuid:
            continue
        try:
            memory_total_mib = max(0, int(float(columns[3])))
        except (TypeError, ValueError):
            memory_total_mib = 0
        gpus.append({
            "gpu_uuid": gpu_uuid,
            "gpu_index": int(columns[0]),
            "name": (columns[2] or f"NVIDIA GPU {columns[0]}")[:120],
            "mig_mode": _normalize_nvidia_smi_mig_mode(columns[4] if len(columns) > 4 else ""),
            "memory_total_mib": memory_total_mib,
            "slices": [],
            "vendor": VENDOR_NVIDIA,
            "accelerator_backend": BACKEND_CUDA,
        })
    return gpus


def collect_static_mig_inventory(
    node_uuid: str,
    *,
    nvml_module: Any | None = None,
    nvidia_smi_runner: Callable[[tuple[str, ...]], subprocess.CompletedProcess[str]] | None = None,
    accelerator_runner: CommandRunner | None = None,
    timestamp: int | None = None,
) -> dict:
    """Return the current static accelerator layout normalized for upload.

    NVIDIA 设备优先走 NVML 以保留 MIG 切片细节；NVML 不可用时回退
    ``nvidia-smi``。海光 DCU、AMD ROCm 等非 MIG 厂商由通用采集器补充，
    与 NVIDIA 结果按 ``gpu_uuid`` 去重，保证同一设备只上报一次。

    ``accelerator_runner`` 用于替换非 NVIDIA 采集器的命令执行器；生产环境
    留空即可，测试必须注入以保持封闭性，避免宿主机上装了什么驱动就测什么。
    """
    payload = {
        "node_uuid": str(node_uuid or "").strip(),
        "timestamp": int(time.time() if timestamp is None else timestamp),
        "gpus": [],
    }
    nvml = nvml_module
    initialized = False
    if nvml is None:
        try:
            import pynvml
            nvml = pynvml
        except ImportError:
            nvml = None
    if nvml is not None:
        try:
            _call(nvml, "nvmlInit")
            initialized = True
            count = _to_int(_call(nvml, "nvmlDeviceGetCount"), 0)
            payload["gpus"] = [_collect_gpu(nvml, index) for index in range(max(0, count))]
        except Exception as exc:
            logger.debug(f"采集 MIG 静态清单失败，回退 nvidia-smi: {exc}")
        finally:
            if initialized:
                try:
                    _call(nvml, "nvmlShutdown")
                except Exception:
                    pass
    if not payload["gpus"]:
        try:
            payload["gpus"] = _collect_nvidia_smi_gpus(
                nvidia_smi_runner or _default_nvidia_smi_runner,
            )
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            logger.debug(f"nvidia-smi 静态清单回退失败: {exc}")
            payload["gpus"] = []
    payload["gpus"].extend(
        _collect_other_vendor_accelerators(
            payload["gpus"],
            accelerator_runner if accelerator_runner is not None else _default_command_text,
        ),
    )
    return payload


def _default_command_text(argv: Sequence[str]) -> str:
    """以固定 argv 执行只读查询并返回有界 stdout；失败返回空串。"""
    try:
        completed = subprocess.run(
            tuple(argv),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            shell=False,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if completed.returncode != 0:
        return ""
    return str(completed.stdout or "")[:_MAX_COMMAND_OUTPUT]


def _collect_other_vendor_accelerators(
    existing: list[dict[str, object]],
    run: CommandRunner,
) -> list[dict[str, object]]:
    """补充非 NVIDIA 厂商加速器，跳过已上报的设备标识。"""
    known = {str(item.get("gpu_uuid") or "") for item in existing}
    collected: list[dict[str, object]] = []
    for device in collect_accelerators(run):
        identifier = str(device.get("gpu_uuid") or "")
        if not identifier or identifier in known:
            continue
        known.add(identifier)
        collected.append(device)
    return collected
