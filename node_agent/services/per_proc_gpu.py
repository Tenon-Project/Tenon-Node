"""PerProcessGpuService — per-process GPU attribution on the node (P0-8).

Samples NVML for per-process GPU usage, resolves container_id from
``/proc/<pid>/cgroup``, reads ``/proc/<pid>/stat`` field 22 for
``process_start_time_ns`` (PID-reuse defence; Oracle E), and batches samples
back to the panel as ``panel:per_proc_gpu_batch``.

Opt-out: if ``pynvml`` is unavailable or no NVIDIA GPUs are detected, the
service still responds to ``enable`` but stays disabled with a reason.

Scope: this service covers per-process attribution for NVML-visible devices
only. Other vendors are not out of scope system-wide — their static inventory
and aggregate telemetry are collected by
:mod:`node_agent.services.accelerator_inventory` and ``hy-smi`` respectively;
only the per-process breakdown stays NVML-only.

Backpressure: when the buffer would exceed 2x ``max_samples_per_batch`` the
oldest samples are dropped and a ``telemetry_lagging`` log warning is emitted.

Security: ``/proc/<pid>/environ`` may contain secrets — only the extracted
``job_id_hint`` value (configurable env var, default ``SM_WORKLOAD_ID``) is
ever exposed; raw environ contents are never logged.
"""
from __future__ import annotations

import asyncio
import os
import re
import time
from collections import deque
from dataclasses import dataclass, field

from utils.logger import logger


DOCKER_CGROUP_RE = re.compile(r"[0-9a-f]{64}")
DEFAULT_JOB_ID_ENV_VAR = "SM_WORKLOAD_ID"


@dataclass
class _ServiceState:
    enabled: bool = False
    sample_interval_seconds: int = 5
    batch_seconds: int = 30
    max_samples_per_batch: int = 60
    disabled_reason: str = ""
    job_id_env_var: str = DEFAULT_JOB_ID_ENV_VAR
    buffer: deque = field(default_factory=deque)
    task: asyncio.Task | None = None
    last_flush_at: float = 0.0
    dropped_proc_visibility: int = 0
    last_proc_visibility_warn_at: float = 0.0
    last_sample_error: str = ""


def _read_process_start_time_ns(pid: int) -> int:
    stat_path = f"/proc/{int(pid)}/stat"
    with open(stat_path, "r", encoding="utf-8") as fh:
        content = fh.read()
    rparen = content.rfind(")")
    if rparen < 0:
        raise ValueError("malformed /proc/<pid>/stat")
    fields = content[rparen + 2:].split()
    starttime_clk = int(fields[19])
    clk_tck = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    return starttime_clk * (1_000_000_000 // int(clk_tck))


def _extract_container_id_from_cgroup(text: str) -> str:
    if not text:
        return "host"
    for line in text.splitlines():
        if not line:
            continue
        for segment in line.split("/"):
            stripped = segment.strip()
            if not stripped:
                continue
            if stripped.startswith("cri-containerd-") and stripped.endswith(".scope"):
                hex_part = stripped[len("cri-containerd-"):-len(".scope")]
                if DOCKER_CGROUP_RE.fullmatch(hex_part):
                    return hex_part
            if stripped.startswith("docker-") and stripped.endswith(".scope"):
                hex_part = stripped[len("docker-"):-len(".scope")]
                if DOCKER_CGROUP_RE.fullmatch(hex_part):
                    return hex_part
            match = DOCKER_CGROUP_RE.search(stripped)
            if match:
                return match.group(0)
    return "host"


def _read_container_id(pid: int) -> str:
    try:
        with open(f"/proc/{int(pid)}/cgroup", "r", encoding="utf-8") as fh:
            return _extract_container_id_from_cgroup(fh.read())
    except (FileNotFoundError, PermissionError, OSError):
        return "host"


def _read_job_id_hint(pid: int, env_var: str) -> str:
    if not env_var:
        return ""
    try:
        with open(f"/proc/{int(pid)}/environ", "rb") as fh:
            raw = fh.read(64 * 1024)
    except (FileNotFoundError, PermissionError, OSError):
        return ""
    prefix = env_var.encode("utf-8") + b"="
    for entry in raw.split(b"\x00"):
        if entry.startswith(prefix):
            value = entry[len(prefix):]
            try:
                return value.decode("utf-8", errors="replace")[:64]
            except Exception:
                return ""
    return ""


class PerProcessGpuService:
    """Per-process GPU sampling service.

    Owns a single asyncio background task; ``enable``/``disable``/``configure``
    are idempotent and serialize through the asyncio event loop.
    """

    def __init__(self, nvml_module=None, time_func=None):
        self._state = _ServiceState()
        self._nvml = nvml_module
        self._nvml_initialized = False
        self._nvml_init_error = ""
        self._time = time_func or time.time
        self._lock = asyncio.Lock()
        # (pid, start_ns, env_var) → (container_id, job_id_hint)。两者在进程
        # 生命周期内不变；GPU 进程每 5 秒采样一次，不缓存会反复读取
        # /proc/<pid>/cgroup 与最多 64 KiB 的 environ。
        self._process_meta: dict[tuple[int, int, str], tuple[str, str]] = {}

    async def enable(
        self,
        *,
        sample_interval_seconds: int = 5,
        batch_seconds: int = 30,
        max_samples_per_batch: int = 60,
    ) -> dict:
        async with self._lock:
            if not self._ensure_nvml():
                self._state.enabled = False
                self._state.disabled_reason = self._nvml_init_error or "no NVIDIA GPUs"
                logger.info(
                    f"per_proc_gpu enable refused (opt-out): {self._state.disabled_reason}"
                )
                return {
                    "enabled": False,
                    "reason": self._state.disabled_reason,
                }
            self._state.sample_interval_seconds = max(1, min(300, int(sample_interval_seconds)))
            self._state.batch_seconds = max(1, min(600, int(batch_seconds)))
            self._state.max_samples_per_batch = max(1, min(10000, int(max_samples_per_batch)))
            self._state.disabled_reason = ""
            self._state.enabled = True
            self._state.last_flush_at = self._time()
            self._start_task_if_needed()
            return {"enabled": True}

    async def disable(self) -> None:
        async with self._lock:
            self._state.enabled = False
            await self._stop_task_if_running()
            self._state.buffer.clear()
            self._state.last_flush_at = self._time()

    async def drain_samples(self) -> list[dict]:
        """取出当前缓冲的按进程 GPU 采样，交由 TelemetryBatch 统一上报。"""
        async with self._lock:
            samples = list(self._state.buffer)
            self._state.buffer.clear()
            self._state.last_flush_at = self._time()
            return samples

    async def configure(
        self,
        *,
        enabled: bool,
        sample_interval_seconds: int,
        batch_seconds: int,
        max_samples_per_batch: int,
    ) -> dict:
        if not enabled:
            await self.disable()
            return {"enabled": False}
        return await self.enable(
            sample_interval_seconds=sample_interval_seconds,
            batch_seconds=batch_seconds,
            max_samples_per_batch=max_samples_per_batch,
        )

    def is_enabled(self) -> bool:
        return self._state.enabled

    def diagnostics(self) -> dict:
        return {
            "enabled": self._state.enabled,
            "disabled_reason": self._state.disabled_reason,
            "dropped_proc_visibility": self._state.dropped_proc_visibility,
            "last_sample_error": self._state.last_sample_error,
        }

    async def close(self) -> None:
        await self.disable()
        if self._nvml_initialized and self._nvml is not None:
            try:
                self._nvml.nvmlShutdown()
            except Exception:
                pass
            self._nvml_initialized = False

    def _ensure_nvml(self) -> bool:
        if self._nvml_initialized:
            return True
        if self._nvml is None:
            try:
                import pynvml
                self._nvml = pynvml
            except ImportError as exc:
                self._nvml_init_error = f"pynvml not installed: {exc}"
                return False
        try:
            self._nvml.nvmlInit()
            count = int(self._nvml.nvmlDeviceGetCount())
        except Exception as exc:
            self._nvml_init_error = f"nvmlInit failed: {exc}"
            return False
        if count <= 0:
            self._nvml_init_error = "no NVIDIA GPUs"
            return False
        self._nvml_initialized = True
        return True

    def _start_task_if_needed(self) -> None:
        if self._state.task is not None and not self._state.task.done():
            return
        loop = asyncio.get_event_loop()
        self._state.task = loop.create_task(self._run_loop())

    async def _stop_task_if_running(self) -> None:
        task = self._state.task
        self._state.task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass

    async def _run_loop(self) -> None:
        try:
            while self._state.enabled:
                tick_started = self._time()
                try:
                    await self._sample_once()
                except Exception as exc:
                    logger.warning(f"per_proc_gpu sample tick failed: {exc}")
                elapsed = self._time() - tick_started
                sleep_for = max(0.1, self._state.sample_interval_seconds - elapsed)
                try:
                    await asyncio.sleep(sleep_for)
                except asyncio.CancelledError:
                    raise
        except asyncio.CancelledError:
            return

    async def _sample_once(self) -> None:
        nvml = self._nvml
        try:
            device_count = int(nvml.nvmlDeviceGetCount())
        except Exception:
            return
        env_var = self._state.job_id_env_var
        now = self._time()
        ts_ns = int(now * 1_000_000_000)
        new_samples: list[dict] = []
        next_meta: dict[tuple[int, int, str], tuple[str, str]] = {}
        dropped_proc_count = 0
        for index in range(device_count):
            try:
                handle = nvml.nvmlDeviceGetHandleByIndex(index)
                accelerator_id = self._device_uuid(handle, index)
                running = self._compute_running_processes(handle)
            except Exception as exc:
                self._state.last_sample_error = f"device {index}: {type(exc).__name__}"
                logger.warning(f"per_proc_gpu device {index} sample failed: {exc}")
                continue
            util_map = self._process_utilization(handle)
            for entry in running:
                pid = int(entry.get("pid") or 0)
                if pid <= 0:
                    continue
                try:
                    start_ns = _read_process_start_time_ns(pid)
                except (FileNotFoundError, ValueError, OSError, PermissionError):
                    dropped_proc_count += 1
                    continue
                meta_key = (pid, start_ns, env_var)
                cached_meta = self._process_meta.get(meta_key)
                if cached_meta is None:
                    container_id = _read_container_id(pid)
                    job_id_hint = _read_job_id_hint(pid, env_var)
                else:
                    container_id, job_id_hint = cached_meta
                next_meta[meta_key] = (container_id, job_id_hint)
                util = util_map.get(pid) or {}
                new_samples.append({
                    "ts": ts_ns,
                    "accelerator_id": accelerator_id,
                    "pid": pid,
                    "container_id": container_id,
                    "process_start_time_ns": start_ns,
                    "gpu_mem_used_bytes": int(entry.get("used_memory") or 0),
                    "sm_util_pct": float(util.get("sm", 0.0) or 0.0),
                    "enc_util_pct": float(util.get("enc", 0.0) or 0.0),
                    "dec_util_pct": float(util.get("dec", 0.0) or 0.0),
                    "job_id_hint": job_id_hint,
                })
        self._process_meta = next_meta

        if dropped_proc_count > 0:
            self._state.dropped_proc_visibility += dropped_proc_count
            if (
                self._state.last_proc_visibility_warn_at <= 0.0
                or now - self._state.last_proc_visibility_warn_at >= 60.0
            ):
                self._state.last_proc_visibility_warn_at = now
                logger.warning(
                    f"per_proc_gpu dropped {dropped_proc_count} NVML PID(s) unreadable in /proc/<pid>/stat "
                    f"(total_dropped={self._state.dropped_proc_visibility}); if node agent runs inside a "
                    f"container, ensure --pid=host is configured for per-process GPU attribution"
                )

        if not new_samples:
            return

        overflow_limit = self._state.max_samples_per_batch * 2
        async with self._lock:
            self._state.buffer.extend(new_samples)
            if len(self._state.buffer) > overflow_limit:
                dropped = len(self._state.buffer) - overflow_limit
                for _ in range(dropped):
                    self._state.buffer.popleft()
                logger.warning(
                    f"per_proc_gpu telemetry_lagging: dropped {dropped} oldest samples (buffer over {overflow_limit})"
                )

    def _device_uuid(self, handle, index: int) -> str:
        try:
            uuid_val = self._nvml.nvmlDeviceGetUUID(handle)
            if isinstance(uuid_val, bytes):
                return uuid_val.decode("utf-8", errors="ignore")
            return str(uuid_val)
        except Exception:
            return f"index_{index}"

    def _compute_running_processes(self, handle) -> list[dict]:
        nvml = self._nvml
        result = []
        for method_name in ("nvmlDeviceGetComputeRunningProcesses_v3", "nvmlDeviceGetComputeRunningProcesses_v2", "nvmlDeviceGetComputeRunningProcesses"):
            method = getattr(nvml, method_name, None)
            if method is None:
                continue
            try:
                procs = method(handle)
            except Exception:
                continue
            for entry in procs:
                pid = getattr(entry, "pid", None) or 0
                used = getattr(entry, "usedGpuMemory", 0) or 0
                if pid:
                    result.append({"pid": int(pid), "used_memory": int(used)})
            return result
        return result

    def _process_utilization(self, handle) -> dict:
        nvml = self._nvml
        method = getattr(nvml, "nvmlDeviceGetProcessUtilization", None)
        if method is None:
            return {}
        try:
            samples = method(handle, 0)
        except Exception:
            return {}
        out: dict[int, dict] = {}
        for sample in samples:
            pid = int(getattr(sample, "pid", 0) or 0)
            if not pid:
                continue
            out[pid] = {
                "sm": float(getattr(sample, "smUtil", 0) or 0),
                "enc": float(getattr(sample, "encUtil", 0) or 0),
                "dec": float(getattr(sample, "decUtil", 0) or 0),
            }
        return out
