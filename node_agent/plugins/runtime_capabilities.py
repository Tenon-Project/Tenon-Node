"""节点插件中性运行时能力目录。"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class RuntimeCapabilitySpec:
    """单项中性运行时能力声明。"""

    name: str
    permission: str
    operations: tuple[str, ...]
    description: str
    risk_level: str = "medium"


_CAPABILITY_CATALOG = MappingProxyType({
    "workspace": RuntimeCapabilitySpec(
        name="workspace",
        permission="runtime.workspace",
        operations=(
            "resolve",
            "ensure_directory",
            "exists",
            "read_json",
            "write_json",
            "read_text",
            "write_text",
            "remove",
            "move",
            "discover",
            "cleanup",
        ),
        description="owner 隔离工作区、缓存与保留目录生命周期",
        risk_level="low",
    ),
    "cache.managed": RuntimeCapabilitySpec(
        name="cache.managed", permission="runtime.workspace",
        operations=("policy", "lease", "release", "fence_workload"),
        description="owner 隔离的节点缓存策略、租约和终态隔离", risk_level="medium",
    ),
    "package.python.offline": RuntimeCapabilitySpec(
        name="package.python.offline", permission="runtime.process",
        operations=("verified_install",),
        description="校验本地二进制制品并离线安装 Python 依赖", risk_level="high",
    ),
    "artifact.guarded_input.stage": RuntimeCapabilitySpec(
        name="artifact.guarded_input.stage", permission="runtime.artifact.guarded_input",
        operations=("begin", "chunk", "finish", "promote"),
        description="绑定任务、执行、节点和文件的加密输入制品暂存", risk_level="critical",
    ),
    "artifact.download": RuntimeCapabilitySpec(
        name="artifact.download",
        permission="runtime.artifact.download",
        operations=("download", "download_files", "sha256_verify", "size_limit"),
        description="受限 URL 制品下载、大小限制与内容哈希校验",
        risk_level="medium",
    ),
    "artifact.upload": RuntimeCapabilitySpec(
        name="artifact.upload",
        permission="runtime.artifact.upload",
        operations=("upload_files", "sha256", "size_limit"),
        description="工作负载目录内的受限流式上传",
        risk_level="medium",
    ),
    "archive.extract": RuntimeCapabilitySpec(
        name="archive.extract",
        permission="runtime.workspace",
        operations=("extract_tar", "extract_zip"),
        description="owner 工作区内防路径穿越归档解包",
        risk_level="medium",
    ),
    "process.exec": RuntimeCapabilitySpec(
        name="process.exec",
        permission="runtime.process",
        operations=("run", "stream_output"),
        description="direct argv 有界进程执行与输出回传",
        risk_level="high",
    ),
    "docker.logs.follow": RuntimeCapabilitySpec(
        name="docker.logs.follow", permission="runtime.docker.logs",
        operations=("follow", "acknowledge", "status", "stop"),
        description="与 owner 任务身份绑定的 Docker 实际日志订阅", risk_level="critical",
    ),
    "docker.artifacts.collect": RuntimeCapabilitySpec(
        name="docker.artifacts.collect", permission="runtime.docker.artifacts",
        operations=("manifest", "read_chunk", "release"),
        description="与 owner、已退出容器、绑定执行严格匹配的受控产物读取", risk_level="critical",
    ),
    "process.reliable_output": RuntimeCapabilitySpec(
        name="process.reliable_output", permission="runtime.process",
        operations=("capture", "acknowledge"), description="owner 隔离的进程日志持久投递与确认",
        risk_level="high",
    ),
    "process.managed": RuntimeCapabilitySpec(
        name="process.managed",
        permission="runtime.process",
        operations=("start", "signal", "probe", "terminate"),
        description="owner 绑定后台进程生命周期",
        risk_level="high",
    ),
    "process.isolation": RuntimeCapabilitySpec(
        name="process.isolation",
        permission="runtime.process",
        operations=("resource_limits", "workload_identity", "environment_filter"),
        description="工作负载用户、资源限制与环境变量过滤",
        risk_level="medium",
    ),
    "device.enumerate": RuntimeCapabilitySpec(
        name="device.enumerate",
        permission="runtime.device.read",
        operations=("enumerate",),
        description="只读枚举节点串口与 USB 设备信息",
        risk_level="low",
    ),
    "device.access": RuntimeCapabilitySpec(
        name="device.access",
        permission="runtime.device.access",
        operations=("grant", "revoke", "list"),
        description="为已枚举设备原子生成受限 udev 规则并按 owner 登记与回收",
        risk_level="critical",
    ),
    "service.managed": RuntimeCapabilitySpec(
        name="service.managed",
        permission="runtime.service",
        operations=("start", "stop", "probe", "list", "recover"),
        description="owner 绑定的受管长驻服务进程生命周期、崩溃退避重启与重启恢复",
        risk_level="critical",
    ),
    "system.power": RuntimeCapabilitySpec(
        name="system.power",
        permission="runtime.system.power",
        operations=("shutdown", "cancel", "status", "send_wol"),
        description="受控系统延时关机、取消、幂等状态追踪与网络唤醒魔术包发送",
        risk_level="critical",
    ),
    "user.managed": RuntimeCapabilitySpec(
        name="user.managed",
        permission="runtime.user.managed",
        operations=("ensure", "release", "list", "cleanup"),
        description="owner 绑定的受管临时用户与持久 home 生命周期",
        risk_level="critical",
    ),
})


def get_runtime_capability_catalog() -> dict[str, RuntimeCapabilitySpec]:
    """返回中性运行时能力目录副本。"""
    return dict(_CAPABILITY_CATALOG)


def validate_runtime_capabilities(
    capabilities: tuple[str, ...] | list[str],
    permissions: tuple[str, ...] | list[str],
) -> tuple[str, ...]:
    """校验 manifest 能力声明及其底层权限。"""
    if not isinstance(capabilities, (tuple, list)) or any(
        not isinstance(item, str) for item in capabilities
    ):
        raise ValueError("runtime_capabilities 必须是字符串列表")
    if not isinstance(permissions, (tuple, list)) or any(
        not isinstance(item, str) for item in permissions
    ):
        raise ValueError("permissions 必须是字符串列表")
    normalized_permissions = frozenset(str(item).strip() for item in permissions if str(item).strip())
    normalized: list[str] = []
    for raw_name in capabilities:
        name = str(raw_name or "").strip()
        if not name:
            raise ValueError("runtime_capabilities 不允许空项")
        spec = _CAPABILITY_CATALOG.get(name)
        if spec is None:
            raise ValueError(f"未知节点插件运行时能力: {name!r}")
        if spec.risk_level == "critical":
            has_permission = spec.permission in normalized_permissions
        else:
            has_permission = (
                spec.permission in normalized_permissions
                or "runtime.*" in normalized_permissions
                or "*" in normalized_permissions
            )
        if not has_permission:
            raise PermissionError(f"运行时能力 {name} 需要权限 {spec.permission}")
        if name not in normalized:
            normalized.append(name)
    return tuple(normalized)


__all__ = [
    "RuntimeCapabilitySpec",
    "get_runtime_capability_catalog",
    "validate_runtime_capabilities",
]
