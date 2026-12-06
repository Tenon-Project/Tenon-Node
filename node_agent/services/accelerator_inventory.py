"""多厂商加速器静态清单采集，输出有界的结构化只读快照。

厂商采集器在模块底部用 ``register_collector`` 声明，导入期只登记不执行。
每个采集器只做「固定 argv + 固定超时 + 输出上限」的只读查询，不写设备状态。

字段语义：
- ``vendor``：厂商显示名（``NVIDIA`` / ``Hygon`` / ``AMD`` / ``Rockchip``）。
- ``accelerator_backend``：运行时栈标识（``cuda`` / ``hip`` / ``rocm`` / ``rknn``）。
- ``architecture``：微架构 target（NVIDIA 计算能力、AMD/Hygon 的 gfx target、
  Rockchip 的 SoC 型号）。
- ``sdk_family`` / ``sdk_version``：该厂商工具链家族与版本。
- ``driver_version``：内核驱动版本。
- ``mig_mode`` / ``slices``：仅 NVIDIA MIG 有意义；其余厂商恒为空值。

安全约束：
- 外部命令一律固定 argv、``shell=False``，不接受任何拼接参数。
- 输出截断由调用方传入的执行器负责（``inventory._command_text`` 与
  ``mig_inventory._default_command_text`` 都按 ``_MAX_COMMAND_OUTPUT`` 截断），
  采集器只处理已截断的文本。
- 采集器只读本地伪文件系统（``/sys``、``/proc/device-tree``）时同样限长，
  路径为模块内常量，不接受任何外部输入。
- 单个采集器失败只丢该厂商，不向上抛异常，也不把原始输出写进日志。
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from utils.logger import logger

VENDOR_NVIDIA = "NVIDIA"
VENDOR_HYGON = "Hygon"
VENDOR_AMD = "AMD"
VENDOR_ROCKCHIP = "Rockchip"

BACKEND_CUDA = "cuda"
BACKEND_HIP = "hip"
BACKEND_ROCM = "rocm"
BACKEND_RKNN = "rknn"

_MAX_ACCELERATORS = 128
_MAX_NAME_LENGTH = 120
_MAX_ID_LENGTH = 128
_MAX_TEXT_LENGTH = 64
_MAX_MEMORY_MIB = 10_000_000

# 厂商元数据字段名，供硬件清单、协议解析与遥测三处复用，避免各自重复维护。
VENDOR_METADATA_FIELDS: tuple[str, ...] = (
    "vendor",
    "accelerator_backend",
    "architecture",
    "generation",
    "sdk_family",
    "sdk_version",
    "compute_capability",
)

# 采集器统一接收的执行器：给定固定 argv，返回 stdout 文本（失败返回空串）。
CommandRunner = Callable[[Sequence[str]], str]


@dataclass(frozen=True)
class AcceleratorDevice:
    """单个加速器设备的静态描述，构造后由上层统一序列化为协议 payload。"""

    accelerator_id: str
    index: int
    name: str
    vendor: str
    accelerator_backend: str
    architecture: str = ""
    generation: str = ""
    sdk_family: str = ""
    sdk_version: str = ""
    compute_capability: str = ""
    driver_version: str = ""
    memory_total_mib: int = 0
    mig_mode: str = ""
    slices: tuple[dict[str, object], ...] = ()

    def to_payload(self) -> dict[str, object]:
        """转换为上传用字典，裁剪超长文本并收敛数值范围。"""
        return {
            "gpu_uuid": _bounded_text(self.accelerator_id, _MAX_ID_LENGTH),
            "gpu_index": max(0, int(self.index)),
            "name": _bounded_text(self.name, _MAX_NAME_LENGTH) or "unknown",
            "vendor": _bounded_text(self.vendor, _MAX_TEXT_LENGTH),
            "accelerator_backend": _bounded_text(self.accelerator_backend, _MAX_TEXT_LENGTH),
            "architecture": _bounded_text(self.architecture, _MAX_TEXT_LENGTH),
            "generation": _bounded_text(self.generation, _MAX_TEXT_LENGTH),
            "sdk_family": _bounded_text(self.sdk_family, _MAX_TEXT_LENGTH),
            "sdk_version": _bounded_text(self.sdk_version, _MAX_TEXT_LENGTH),
            "compute_capability": _bounded_text(self.compute_capability, _MAX_TEXT_LENGTH),
            "driver_version": _bounded_text(self.driver_version, _MAX_TEXT_LENGTH),
            "memory_total_mib": _bounded_int(self.memory_total_mib, _MAX_MEMORY_MIB),
            "mig_mode": _bounded_text(self.mig_mode, _MAX_TEXT_LENGTH),
            "slices": [dict(item) for item in self.slices],
        }


def _bounded_text(value: object, maximum: int) -> str:
    """收敛任意值为去除首尾空白的定长文本。"""
    return str(value if value is not None else "").strip()[:maximum]


def _bounded_int(value: object, maximum: int = _MAX_MEMORY_MIB) -> int:
    """收敛任意值为 ``[0, maximum]`` 区间整数，非法值归零。

    工具输出常带小数（例如 nvidia-smi 在某些版本返回 ``81559.0``），因此先按
    浮点解析再取整，避免显存被静默降级为 0。
    """
    if isinstance(value, bool):
        return 0
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return 0
    if number != number or number in {float("inf"), float("-inf")}:
        return 0
    return min(max(int(number), 0), maximum)


@dataclass(frozen=True)
class CollectorSpec:
    """一个厂商采集器的声明式描述。

    ``priority`` 决定命中顺序，数值小的先执行：有专用 SDK 的厂商排在通用
    ROCm 探测之前，避免同一批设备被两类采集器重复上报。
    """

    vendor: str
    priority: int
    collect: Callable[[CommandRunner], list[AcceleratorDevice]]


_REGISTRATION: list[CollectorSpec] = []
_FROZEN_COLLECTORS: tuple[CollectorSpec, ...] | None = None


def register_collector(
    *,
    vendor: str,
    priority: int,
) -> Callable[[Callable[[CommandRunner], list[AcceleratorDevice]]], None]:
    """把厂商采集器登记到模块级注册表；登记只入列表不执行。

    注册只在模块导入期发生；一旦 ``freeze_collectors`` 被调用，后续再登记会
    直接报错，防止运行期被动态追加采集器。
    """

    def decorator(function: Callable[[CommandRunner], list[AcceleratorDevice]]) -> None:
        if _FROZEN_COLLECTORS is not None:
            raise RuntimeError("处理器注册表已冻结，不能再注册新的采集器")
        _REGISTRATION.append(CollectorSpec(vendor=vendor, priority=priority, collect=function))

    return decorator


def freeze_collectors() -> tuple[CollectorSpec, ...]:
    """按优先级排序并冻结注册表，返回冻结后的不可变快照。"""
    global _FROZEN_COLLECTORS
    if _FROZEN_COLLECTORS is None:
        _FROZEN_COLLECTORS = tuple(
            sorted(_REGISTRATION, key=lambda item: (item.priority, item.vendor)),
        )
    return _FROZEN_COLLECTORS


def reset_collectors_for_tests() -> None:
    """解冻注册表，仅供测试在隔离用例中验证注册行为。

    生产代码不得调用；冻结是导入期一次性动作，解冻后需再次 ``freeze_collectors``。
    """
    global _FROZEN_COLLECTORS
    _FROZEN_COLLECTORS = None


def registered_collectors() -> tuple[CollectorSpec, ...]:
    """返回冻结后的采集器快照，供测试与诊断使用。"""
    return freeze_collectors()


def collect_accelerators(run: CommandRunner) -> list[dict[str, object]]:
    """依次执行已注册采集器，返回按 ``gpu_uuid`` 去重后的设备清单。

    单个采集器抛错只影响该厂商；总量受 ``_MAX_ACCELERATORS`` 约束，超出部分
    直接丢弃而不是报错。
    """
    devices: list[dict[str, object]] = []
    seen: set[str] = set()
    for spec in registered_collectors():
        try:
            collected = spec.collect(run)
        except Exception as exc:
            logger.debug(f"采集 {spec.vendor} 加速器失败: {exc}")
            continue
        for device in collected:
            payload = device.to_payload()
            identity = str(payload["gpu_uuid"])
            if not identity or identity in seen:
                continue
            seen.add(identity)
            devices.append(payload)
            if len(devices) >= _MAX_ACCELERATORS:
                return devices
    return devices


# --------------------------------------------------------------------------- #
# NVIDIA：固定列顺序的 CSV 查询，是有专用 SDK 的厂商，排在最前。
# --------------------------------------------------------------------------- #

_NVIDIA_QUERY = (
    "nvidia-smi",
    "--query-gpu=index,uuid,name,memory.total,driver_version,compute_cap",
    "--format=csv,noheader,nounits",
)

# 计算能力到微架构代号的映射，仅覆盖常见产品；未命中时留空而不是猜测。
_NVIDIA_COMPUTE_ARCH: dict[str, str] = {
    "7.0": "Volta",
    "7.5": "Turing",
    "8.0": "Ampere",
    "8.6": "Ampere",
    "8.9": "Ada Lovelace",
    "9.0": "Hopper",
    "10.0": "Blackwell",
}


def _nvidia_devices(run: CommandRunner) -> list[AcceleratorDevice]:
    """解析固定列顺序的 nvidia-smi CSV 输出。"""
    devices: list[AcceleratorDevice] = []
    for line in run(_NVIDIA_QUERY).splitlines():
        if len(devices) >= _MAX_ACCELERATORS:
            break
        columns = [item.strip() for item in line.split(",")]
        if len(columns) < 5 or not columns[0].isdigit():
            continue
        identifier = columns[1]
        if not identifier:
            continue
        compute_capability = columns[5] if len(columns) > 5 else ""
        devices.append(AcceleratorDevice(
            accelerator_id=identifier,
            index=int(columns[0]),
            name=columns[2] or f"NVIDIA GPU {columns[0]}",
            vendor=VENDOR_NVIDIA,
            accelerator_backend=BACKEND_CUDA,
            architecture=_NVIDIA_COMPUTE_ARCH.get(compute_capability, ""),
            sdk_family=BACKEND_CUDA,
            compute_capability=compute_capability,
            driver_version=columns[4],
            memory_total_mib=_bounded_int(columns[3]),
        ))
    return devices


# --------------------------------------------------------------------------- #
# 海光 DCU：hy-smi 不支持 --json，统一按 "HCU[n] : Label: value" 文本行解析。
# --------------------------------------------------------------------------- #

# hy-smi 由驱动包安装到 /opt/hyhal/bin，未必在 PATH 中；逐个尝试直到命中。
_HY_SMI_EXECUTABLES: tuple[str, ...] = ("hy-smi", "/opt/hyhal/bin/hy-smi")

_HY_SMI_LINE_RE = re.compile(r"^\s*HCU\[(\d+)\]\s*:\s*([^:]+):\s*(.*)$")
_HY_SMI_DRIVER_RE = re.compile(r"Driver\s+Version\s*:\s*(\S+)")

_HY_SMI_PRODUCT_ARGS: tuple[str, ...] = ("--showproductname",)
_HY_SMI_MEMORY_ARGS: tuple[str, ...] = ("--showmeminfo", "vram")
_HY_SMI_DEVICE_ARGS: tuple[str, ...] = ("-i",)
_HY_SMI_UNIQUE_ARGS: tuple[str, ...] = ("--showuniqueid",)
_HY_SMI_SERIAL_ARGS: tuple[str, ...] = ("--showserial",)
_HY_SMI_DRIVER_ARGS: tuple[str, ...] = ("--showdriverversion",)
_HY_SMI_VERSION_ARGS: tuple[str, ...] = ("--version",)

_HY_SMI_MEMORY_LABEL = "vram Total Memory (MiB)"

# ``Version 1.24.0 (Mar 23 2026 12:58:40 <commit>)``；只取版本号。
_HY_SMI_VERSION_RE = re.compile(r"^Version\s+(\S+)")


def _hy_smi_executable(run: CommandRunner) -> tuple[str, str]:
    """解析一次 hy-smi 可执行文件，并返回它与型号查询输出。

    驱动包把它装在 ``/opt/hyhal/bin``，该目录未必在 ``PATH`` 中，因此按候选
    顺序探测。探针本身就是型号查询，命中后直接复用其结果，避免同一子命令
    执行两次。探测失败返回 ``("", "")``，调用方据此跳过整个厂商采集器。
    """
    for executable in _HY_SMI_EXECUTABLES:
        output = run((executable, *_HY_SMI_PRODUCT_ARGS)).strip()
        if output:
            return executable, output
    return "", ""


def _hy_smi_run(run: CommandRunner, executable: str, arguments: tuple[str, ...]) -> str:
    """用已解析的可执行文件执行一条 hy-smi 子命令。"""
    if not executable:
        return ""
    return run((executable, *arguments))


def _hy_smi_records(output: str) -> dict[int, dict[str, str]]:
    """把 ``HCU[n] : Label: value`` 行按设备索引聚合成映射。"""
    records: dict[int, dict[str, str]] = {}
    for line in output.splitlines():
        match = _HY_SMI_LINE_RE.match(line)
        if match is None:
            continue
        index = int(match.group(1))
        records.setdefault(index, {})[match.group(2).strip()] = match.group(3).strip()
    return records


def _hy_smi_devices(run: CommandRunner) -> list[AcceleratorDevice]:
    """采集海光 DCU（BW / gfx936 系列）静态清单。

    设备标识优先取 ``--showuniqueid``，该值集群内唯一且跨重启稳定；缺失时
    依次回退到序列号与索引占位。任一子命令失败只丢对应字段。
    """
    executable, product_output = _hy_smi_executable(run)
    products = _hy_smi_records(product_output)
    if not products:
        return []
    memory = _hy_smi_records(_hy_smi_run(run, executable, _HY_SMI_MEMORY_ARGS))
    devices_info = _hy_smi_records(_hy_smi_run(run, executable, _HY_SMI_DEVICE_ARGS))
    unique_ids = _hy_smi_records(_hy_smi_run(run, executable, _HY_SMI_UNIQUE_ARGS))
    serials = _hy_smi_records(_hy_smi_run(run, executable, _HY_SMI_SERIAL_ARGS))

    # 驱动版本输出不带 HCU 前缀，直接按行正则提取。
    driver_version = ""
    match = _HY_SMI_DRIVER_RE.search(_hy_smi_run(run, executable, _HY_SMI_DRIVER_ARGS))
    if match is not None:
        driver_version = match.group(1)

    # 管理接口自身版本，作为 DTK 工具链版本的可获得代理值。
    sdk_version = ""
    version_match = _HY_SMI_VERSION_RE.search(_hy_smi_run(run, executable, _HY_SMI_VERSION_ARGS))
    if version_match is not None:
        sdk_version = version_match.group(1)

    devices: list[AcceleratorDevice] = []
    for index in sorted(products):
        if len(devices) >= _MAX_ACCELERATORS:
            break
        product = products[index]
        card_series = product.get("Card Series", "")
        identifier = (
            (unique_ids.get(index) or {}).get("Unique ID", "")
            or (serials.get(index) or {}).get("Serial Number", "")
            or f"hygon-dcu-{index}"
        )
        # Card Vendor 是 PCI 设计公司名（如 C-3000 IC Design），对用户无信息量；
        # 展示名统一用「Hygon DCU <系列>」，避免出现设计公司名。
        display_name = f"Hygon DCU {card_series}".strip() if card_series else "Hygon DCU"
        devices.append(AcceleratorDevice(
            accelerator_id=identifier,
            index=index,
            name=display_name,
            vendor=VENDOR_HYGON,
            accelerator_backend=BACKEND_HIP,
            # 产品名即 ISA 代际（BW 对应 gfx936），DTK 编译目标与之一致。
            architecture=card_series,
            generation=card_series,
            sdk_family="dtk",
            sdk_version=sdk_version,
            compute_capability=(devices_info.get(index) or {}).get("Device ID", ""),
            driver_version=driver_version,
            memory_total_mib=_bounded_int((memory.get(index) or {}).get(_HY_SMI_MEMORY_LABEL)),
        ))
    return devices


# --------------------------------------------------------------------------- #
# AMD ROCm：rocminfo 提供 gfx target 与稳定 UUID。
# --------------------------------------------------------------------------- #

_ROCMINFO_COMMAND = ("rocminfo",)
_ROCM_AGENT_RE = re.compile(r"^Agent\s+(\d+)\s*$")


def _rocminfo_agents(output: str) -> list[dict[str, str]]:
    """把 rocminfo 输出切成 agent 段并抽取字段，仅保留 GPU 类型。"""
    agents: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for line in output.splitlines():
        stripped = line.strip()
        if _ROCM_AGENT_RE.match(stripped):
            if current is not None and current.get("Device Type") == "GPU":
                agents.append(current)
            current = {}
            continue
        if current is None or ":" not in stripped:
            continue
        label, _, value = stripped.partition(":")
        current[label.strip()] = value.strip()
    if current is not None and current.get("Device Type") == "GPU":
        agents.append(current)
    return agents


def _rocm_devices(run: CommandRunner) -> list[AcceleratorDevice]:
    """采集 AMD ROCm 设备。

    海光 DCU 的 ``Device Type`` 为 ``HCU``，由海光采集器负责，这里只收 ``GPU``，
    避免同一批设备被两类采集器重复上报。
    """
    devices: list[AcceleratorDevice] = []
    for index, agent in enumerate(_rocminfo_agents(run(_ROCMINFO_COMMAND))):
        if len(devices) >= _MAX_ACCELERATORS:
            break
        identifier = agent.get("Uuid", "")
        if not identifier:
            continue
        devices.append(AcceleratorDevice(
            accelerator_id=identifier,
            index=index,
            name=agent.get("Marketing Name") or agent.get("Name") or f"AMD GPU {index}",
            vendor=VENDOR_AMD,
            accelerator_backend=BACKEND_ROCM,
            # rocminfo 的 Name 即 ISA target，例如 gfx90a。
            architecture=agent.get("Name", ""),
            sdk_family=BACKEND_ROCM,
            compute_capability=agent.get("Chip ID", ""),
        ))
    return devices


# --------------------------------------------------------------------------- #
# Rockchip RKNPU：无 SDK 命令行工具，全部信息来自 sysfs 与 device-tree 伪文件。
# --------------------------------------------------------------------------- #

# RKNPU 驱动加载后才有该目录；不存在即说明不是瑞芯微 NPU 平台。
_ROCKCHIP_RKNPU_MODULE_ROOT = "/sys/module/rknpu"
_ROCKCHIP_RKNPU_DRIVER_VERSION_PATH = "/sys/module/rknpu/version"
_ROCKCHIP_DEVICE_TREE_ROOT = "/proc/device-tree"
# RKNN 运行时库由瑞芯微 SDK 安装，位置随发行版而异；逐个尝试直到命中。
_ROCKCHIP_RKNN_RUNTIME_PATHS: tuple[str, ...] = (
    "/usr/lib/librknnrt.so",
    "/usr/lib/aarch64-linux-gnu/librknnrt.so",
    "/usr/local/lib/librknnrt.so",
    "/lib/librknnrt.so",
)

_ROCKCHIP_RKNN_VERSION_RE = re.compile(rb"librknnrt version:\s*([0-9]+(?:\.[0-9]+)+)")
# SoC 型号取 ``rockchip,<soc>`` 的型号段，例如 ``rockchip,rk3566-orangepi-cm4``
# → ``rk3566``、``rockchip,rk3588s`` → ``rk3588s``。变体后缀只允许单个字母且
# 必须紧接结尾或 ``-``，避免把 ``rk3566-orangepi`` 的开发板名并入 SoC 代号。
_ROCKCHIP_SOC_RE = re.compile(r"^rockchip,(rk[0-9]{4}[a-z]?)(?=$|-)")

_MAX_PROBE_TEXT = 4096
# 运行时库约 3.5 MB；版本串位于中段，按块流式扫描并设置总量上限。
_MAX_RKNN_SCAN_BYTES = 8 * 1024 * 1024
_RKNN_SCAN_CHUNK = 256 * 1024


def _probe_text(path: str, maximum: int = _MAX_PROBE_TEXT) -> str:
    """读取定长伪文件文本；路径为模块常量，任何异常一律返回空串。

    ``/sys`` 与 ``/proc/device-tree`` 下的伪文件大小常报 0，因此先按 ``maximum``
    读取再截断，不做 ``stat`` 预判。符号链接会被 ``O_NOFOLLOW`` 拒绝。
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


def _probe_rknn_runtime_version() -> str:
    """流式扫描 RKNN 运行时库中的版本串，命中即停并受总量上限约束。"""
    marker_overlap = 32
    for path in _ROCKCHIP_RKNN_RUNTIME_PATHS:
        try:
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            continue
        try:
            scanned = 0
            carry = b""
            while scanned < _MAX_RKNN_SCAN_BYTES:
                chunk = os.read(descriptor, _RKNN_SCAN_CHUNK)
                if not chunk:
                    break
                scanned += len(chunk)
                match = _ROCKCHIP_RKNN_VERSION_RE.search(carry + chunk)
                if match is not None:
                    return match.group(1).decode("ascii", errors="replace")
                carry = (carry + chunk)[-marker_overlap:]
        except OSError:
            continue
        finally:
            os.close(descriptor)
    return ""


def _rockchip_soc_model() -> str:
    """从 device-tree ``compatible`` 中取瑞芯微 SoC 型号的小写代号。"""
    compatible = _probe_text(f"{_ROCKCHIP_DEVICE_TREE_ROOT}/compatible", _MAX_PROBE_TEXT)
    for candidate in compatible.split("\0"):
        match = _ROCKCHIP_SOC_RE.match(candidate.strip())
        if match is not None:
            return match.group(1)
    return ""


def _rockchip_npu_devices(run: CommandRunner) -> list[AcceleratorDevice]:
    """采集瑞芯微 RKNPU 静态清单。

    RKNPU 没有可查询序列号或 UUID 的工具接口，且一个 NPU IP 块（含多个核心）
    就是一个逻辑加速器设备，因此本平台恒产出 1 台设备。``accelerator_id`` 由
    「SoC 型号 + 固定序号 0」组成，跨重启稳定。NPU 与 CPU 共享系统内存，没有
    独立显存，``memory_total_mib`` 恒为 0。

    核心数不体现在设备数量上：多核心平台的使用率由遥测侧按核心聚合后作为该
    设备的使用率上报。

    ``run`` 未使用：该平台的全部信息来自伪文件系统，没有可执行的查询工具。
    """
    if not os.path.isdir(_ROCKCHIP_RKNPU_MODULE_ROOT):
        return []
    # 驱动已加载即视为存在 NPU；devfreq 未暴露 IP 块时仍上报单设备，
    # 避免整机在资产清单里看不到加速器。
    soc = _rockchip_soc_model()
    driver_version = _probe_text(_ROCKCHIP_RKNPU_DRIVER_VERSION_PATH, _MAX_PROBE_TEXT)
    sdk_version = _probe_rknn_runtime_version()
    soc_label = soc.upper() if soc else ""
    display_name = f"Rockchip {soc_label} NPU".strip() if soc_label else "Rockchip NPU"

    return [AcceleratorDevice(
        accelerator_id=f"rockchip-npu-{soc or 'soc'}-0",
        index=0,
        name=display_name,
        vendor=VENDOR_ROCKCHIP,
        accelerator_backend=BACKEND_RKNN,
        architecture=soc_label,
        generation=soc_label,
        sdk_family=BACKEND_RKNN,
        sdk_version=sdk_version,
        driver_version=driver_version,
    )]


register_collector(vendor=VENDOR_NVIDIA, priority=10)(_nvidia_devices)
register_collector(vendor=VENDOR_HYGON, priority=20)(_hy_smi_devices)
register_collector(vendor=VENDOR_AMD, priority=30)(_rocm_devices)
register_collector(vendor=VENDOR_ROCKCHIP, priority=40)(_rockchip_npu_devices)

# 导入结束时一次性冻结，运行期不再接受新的厂商采集器。
freeze_collectors()


__all__ = (
    "AcceleratorDevice",
    "BACKEND_CUDA",
    "BACKEND_HIP",
    "BACKEND_RKNN",
    "BACKEND_ROCM",
    "CollectorSpec",
    "CommandRunner",
    "VENDOR_AMD",
    "VENDOR_HYGON",
    "VENDOR_METADATA_FIELDS",
    "VENDOR_NVIDIA",
    "VENDOR_ROCKCHIP",
    "collect_accelerators",
    "freeze_collectors",
    "register_collector",
    "registered_collectors",
)
