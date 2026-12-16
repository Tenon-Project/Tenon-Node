"""Explicit parsers for each inbound action payload.

Every parser validates required fields and types before the payload reaches
business services.  Unknown fields are ignored at the parser level (the
envelope already strips the outer ``action``/``_sign`` wrapper).
"""
from __future__ import annotations

import os
import re
import uuid
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from utils.security import SecurityError, coerce_int, validate_sha256, validate_uuid


@dataclass(frozen=True)
class TerminalCreateSessionPayload:
    index: str
    host: str
    port: int
    username: str
    password_encrypted: str = ""


@dataclass(frozen=True)
class TerminalInputPayload:
    uuid: str
    command: str


@dataclass(frozen=True)
class TerminalResizePayload:
    uuid: str
    cols: int
    rows: int


@dataclass(frozen=True)
class TerminalClosePayload:
    uuid: str


@dataclass(frozen=True)
class ProcessKillPayload:
    pid: int
    tree_mode: bool = False


@dataclass(frozen=True)
class DownloadFilesPayload:
    task: str
    save_path: str = ""
    files: list[dict[str, Any]] = tuple()


@dataclass(frozen=True)
class ExecuteShellPayload:
    task_uuid: str
    shell: str = ""
    base_path: str | None = None
    request_id: str = ""


@dataclass(frozen=True)
class SystemOperationPayload:
    request_id: str
    operation: str


@dataclass(frozen=True)
class SystemMaintenancePayload:
    request_id: str
    operation: str
    packages: tuple[str, ...] = ()
    update_ids: tuple[str, ...] = ()
    query: str = ""
    package_kind: str = "formula"
    timeout_seconds: int = 3600


@dataclass(frozen=True)
class SystemMaintenanceCancelPayload:
    request_id: str


@dataclass(frozen=True)
class PackageInventoryCollectPayload:
    request_id: str


@dataclass(frozen=True)
class MaintenancePreviewTargetPayload:
    resource_type: str
    resource_id: str
    labels: dict[str, str]


@dataclass(frozen=True)
class MaintenancePreviewExecutePayload:
    request_id: str
    preview_id: str
    snapshot_sha256: str
    targets: tuple[MaintenancePreviewTargetPayload, ...]


@dataclass(frozen=True)
class PackageCachePreviewPayload:
    request_id: str


@dataclass(frozen=True)
class PackageCacheExecutePayload:
    request_id: str
    preview_id: str
    snapshot_sha256: str
    package_manager: str


@dataclass(frozen=True)
class NetworkDiagnosePayload:
    request_id: str
    kind: str
    target: str
    port: int = 0
    timeout_seconds: int = 5
    panel_time_unix_ms: int | None = None


@dataclass(frozen=True)
class DiagnosticCollectPayload:
    request_id: str
    template: str


@dataclass(frozen=True)
class SystemLogQueryPayload:
    request_id: str
    source: str
    since_minutes: int
    limit: int
    service_id: str = ""
    contains: str = ""
    severity: str = ""


@dataclass(frozen=True)
class SystemLogFollowPayload:
    request_id: str
    source: str
    service_id: str
    contains: str
    max_seconds: int


@dataclass(frozen=True)
class InventoryCollectPayload:
    request_id: str


@dataclass(frozen=True)
class GpuHealthCollectPayload:
    """GPU 健康采集请求：面板只下发请求号，采集参数由节点本地固定。"""

    request_id: str


@dataclass(frozen=True)
class PluginUninstallPayload:
    plugin_id: str
    remove_files: bool = True
    remove_venv: bool = True
    uninstall_request_id: str | None = None


@dataclass(frozen=True)
class PluginSyncPayload:
    """Panel 发布的节点插件 bundle 同步契约。"""

    plugin_id: str
    version: str
    bundle_url: str
    sha256: str
    size_bytes: int
    archive_format: str
    sync_request_id: str
    signature_schema: str
    signature_scheme: str
    signing_key_id: str
    bundle_signature: str
    signature_issued_at: int
    signature_expires_at: int


def _require_dict(data: Any) -> dict:
    if not isinstance(data, dict):
        raise ValueError("payload must be a dict")
    return data


def parse_terminal_create_session(data: Any) -> TerminalCreateSessionPayload:
    d = _require_dict(data)
    return TerminalCreateSessionPayload(
        index=str(d.get("index", "")),
        host=str(d.get("host", "")),
        port=coerce_int(d.get("port"), 22, minimum=1, maximum=65535),
        username=str(d.get("username", "")),
        password_encrypted=str(d.get("password_encrypted") or ""),
    )


def parse_terminal_input(data: Any) -> TerminalInputPayload:
    d = _require_dict(data)
    return TerminalInputPayload(
        uuid=str(d.get("uuid") or ""),
        command=str(d.get("command") or ""),
    )


def parse_terminal_resize(data: Any) -> TerminalResizePayload:
    d = _require_dict(data)
    return TerminalResizePayload(
        uuid=str(d.get("uuid") or ""),
        cols=coerce_int(d.get("cols"), 80, minimum=20, maximum=300),
        rows=coerce_int(d.get("rows"), 25, minimum=5, maximum=120),
    )


def parse_terminal_close(data: Any) -> TerminalClosePayload:
    d = _require_dict(data)
    return TerminalClosePayload(uuid=str(d.get("uuid") or ""))


def parse_process_kill(data: Any) -> ProcessKillPayload:
    d = _require_dict(data)
    return ProcessKillPayload(
        pid=coerce_int(d.get("pid"), 0, minimum=1),
        tree_mode=bool(d.get("tree_mode", False)),
    )


def parse_download_files(data: Any) -> DownloadFilesPayload:
    d = _require_dict(data)
    task = validate_uuid(d.get("task"), "task")
    raw_files = d.get("files")
    files = raw_files if isinstance(raw_files, list) else []
    return DownloadFilesPayload(
        task=task,
        save_path=str(d.get("save_path") or ""),
        files=files,
    )


def parse_execute_shell(data: Any) -> ExecuteShellPayload:
    d = _require_dict(data)
    return ExecuteShellPayload(
        task_uuid=validate_uuid(d.get("task_uuid"), "task_uuid"),
        shell=str(d.get("shell") or ""),
        base_path=d.get("base_path"),
        request_id=str(d.get("request_id") or ""),
    )


def parse_system_operation(data: Any) -> SystemOperationPayload:
    d = _require_dict(data)
    unknown = set(d) - {"request_id", "operation"}
    if unknown:
        raise ValueError("系统操作 payload 包含未知字段")
    operation = str(d.get("operation") or "").strip()
    if operation not in {"reboot", "shutdown"}:
        raise ValueError("不支持的系统操作")
    return SystemOperationPayload(
        request_id=validate_uuid(d.get("request_id"), "request_id"),
        operation=operation,
    )


def parse_system_maintenance(data: Any) -> SystemMaintenancePayload:
    """解析系统维护请求，拒绝任意命令和未声明字段。"""
    d = _require_dict(data)
    allowed = {"request_id", "operation", "packages", "update_ids", "query", "package_kind", "timeout_seconds"}
    unknown = set(d) - allowed
    if unknown:
        raise ValueError("系统维护 payload 包含未知字段")
    operation = str(d.get("operation") or "").strip()
    supported = {
        "check_system_updates", "check_package_updates", "refresh_package_metadata", "install_system_updates", "list_installed_packages",
        "search_packages", "get_package_info", "install_packages", "remove_packages",
        "upgrade_packages", "upgrade_all_packages", "clean_package_cache",
        "autoremove_packages", "repair_package_manager", "release_upgrade", "get_reboot_required",
    }
    if operation not in supported:
        raise ValueError("不支持的系统维护操作")
    raw_packages = d.get("packages", [])
    if not isinstance(raw_packages, list) or len(raw_packages) > 64:
        raise ValueError("packages 必须是不超过 64 项的数组")
    packages = tuple(str(item).strip() for item in raw_packages)
    if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+_.@-]{0,127}", item) for item in packages):
        raise ValueError("软件包标识非法")
    raw_update_ids = d.get("update_ids", [])
    if not isinstance(raw_update_ids, list) or len(raw_update_ids) > 64:
        raise ValueError("update_ids 必须是不超过 64 项的数组")
    update_ids = tuple(str(item).strip() for item in raw_update_ids)
    if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._+-]{0,127}", item) for item in update_ids):
        raise ValueError("更新标识非法")
    query = str(d.get("query") or "").strip()
    if query and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._+@-]{0,127}", query):
        raise ValueError("软件包搜索词非法")
    if operation in {"install_packages", "remove_packages", "upgrade_packages", "get_package_info"} and not packages:
        raise ValueError("该维护操作必须指定软件包")
    if operation == "search_packages" and not query:
        raise ValueError("搜索软件包必须提供 query")
    package_kind = str(d.get("package_kind") or "formula")
    if package_kind not in {"formula", "cask"}:
        raise ValueError("package_kind 非法")
    timeout_seconds = coerce_int(d.get("timeout_seconds"), 3600, minimum=1, maximum=4 * 3600)
    return SystemMaintenancePayload(
        request_id=validate_uuid(d.get("request_id"), "request_id"),
        operation=operation, packages=packages, update_ids=update_ids, query=query,
        package_kind=package_kind, timeout_seconds=timeout_seconds,
    )


def parse_system_maintenance_cancel(data: Any) -> SystemMaintenanceCancelPayload:
    d = _require_dict(data)
    if set(d) != {"request_id"}:
        raise ValueError("取消维护 payload 只能包含 request_id")
    return SystemMaintenanceCancelPayload(request_id=validate_uuid(d.get("request_id"), "request_id"))


def parse_network_diagnose(data: Any) -> NetworkDiagnosePayload:
    d = _require_dict(data)
    if set(d) - {"request_id", "kind", "target", "port", "timeout_seconds", "panel_time_unix_ms"}:
        raise ValueError("网络诊断 payload 包含未知字段")
    kind, target = str(d.get("kind") or ""), str(d.get("target") or "").strip()
    if kind not in {"dns", "tcp", "tls", "http", "https", "route", "mtu", "ntp", "time"} or not target or len(target) > 253:
        raise ValueError("网络诊断参数非法")
    port = coerce_int(d.get("port"), 0, 0, 65535)
    timeout_seconds = coerce_int(d.get("timeout_seconds"), 5, 1, 15)
    if kind == "time":
        panel_time_unix_ms = d.get("panel_time_unix_ms")
        if target != "panel" or port != 0 or isinstance(panel_time_unix_ms, bool) or not isinstance(panel_time_unix_ms, int) or not 1_500_000_000_000 <= panel_time_unix_ms <= 4_200_000_000_000:
            raise ValueError("时间诊断参数非法")
        return NetworkDiagnosePayload(validate_uuid(d.get("request_id"), "request_id"), kind, target, port, timeout_seconds, panel_time_unix_ms)
    if kind in {"tcp", "tls", "http", "https"} and not 1 <= port <= 65535:
        raise ValueError("网络诊断端口非法")
    if kind in {"dns", "route", "mtu", "ntp"} and port != 0:
        raise ValueError("当前网络诊断类型不能指定端口")
    if "panel_time_unix_ms" in d:
        raise ValueError("非时间诊断不能携带 Panel 时间")
    return NetworkDiagnosePayload(validate_uuid(d.get("request_id"), "request_id"), kind, target, port, timeout_seconds)


def parse_diagnostic_collect(data: Any) -> DiagnosticCollectPayload:
    d = _require_dict(data)
    if set(d) != {"request_id", "template"}:
        raise ValueError("诊断采集 payload 只能包含 request_id 和 template")
    template = str(d.get("template") or "")
    if template not in {"offline", "disk", "network", "time", "docker", "gpu", "update", "service", "agent"}:
        raise ValueError("诊断模板非法")
    return DiagnosticCollectPayload(validate_uuid(d.get("request_id"), "request_id"), template)


def parse_system_log_query(data: Any) -> SystemLogQueryPayload:
    d = _require_dict(data)
    allowed = {"request_id", "source", "since_minutes", "limit", "service_id", "contains", "severity"}
    if set(d) - allowed:
        raise ValueError("日志查询 payload 包含未知字段")
    source = str(d.get("source") or "")
    service_id, contains, severity = str(d.get("service_id") or ""), str(d.get("contains") or ""), str(d.get("severity") or "")
    if source not in {"system", "kernel", "agent", "service"} or severity not in {"", "debug", "info", "warning", "error", "critical"} or len(contains) > 128 or (source == "service" and not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", service_id)):
        raise ValueError("日志查询参数非法")
    return SystemLogQueryPayload(validate_uuid(d.get("request_id"), "request_id"), source, coerce_int(d.get("since_minutes"), 60, 1, 1440), coerce_int(d.get("limit"), 200, 1, 1000), service_id, contains, severity)


def parse_system_log_follow(data: Any) -> SystemLogFollowPayload:
    d = _require_dict(data)
    if set(d) != {"request_id", "source", "service_id", "contains", "max_seconds"}:
        raise ValueError("日志跟随 payload 字段非法")
    source, service_id, contains = str(d.get("source") or ""), str(d.get("service_id") or ""), str(d.get("contains") or "")
    if source not in {"system", "kernel", "agent", "service"} or len(contains) > 128 or any(ord(char) < 32 and char not in "\t" for char in contains):
        raise ValueError("日志跟随参数非法")
    if source == "service" and not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", service_id):
        raise ValueError("服务日志跟随必须指定服务标识")
    if source != "service" and service_id:
        raise ValueError("非服务日志跟随不能指定服务标识")
    return SystemLogFollowPayload(validate_uuid(d.get("request_id"), "request_id"), source, service_id, contains, coerce_int(d.get("max_seconds"), 300, 30, 600))


def parse_system_log_follow_stop(data: Any) -> str:
    d = _require_dict(data)
    if set(d) != {"request_id"}:
        raise ValueError("停止日志跟随 payload 只能包含 request_id")
    return validate_uuid(d.get("request_id"), "request_id")


def parse_inventory_collect(data: Any) -> InventoryCollectPayload:
    d = _require_dict(data)
    if set(d) != {"request_id"}:
        raise ValueError("清单采集 payload 只能包含 request_id")
    return InventoryCollectPayload(validate_uuid(d.get("request_id"), "request_id"))


def parse_gpu_health_collect(data: Any) -> GpuHealthCollectPayload:
    """解析 GPU 健康采集请求，只接受请求号，禁止任何采集参数注入。"""
    d = _require_dict(data)
    if set(d) != {"request_id"}:
        raise ValueError("GPU 健康采集 payload 只能包含 request_id")
    return GpuHealthCollectPayload(validate_uuid(d.get("request_id"), "request_id"))


def parse_package_inventory_collect(data: Any) -> PackageInventoryCollectPayload:
    d = _require_dict(data)
    if set(d) != {"request_id"}:
        raise ValueError("软件包清单采集 payload 只能包含 request_id")
    return PackageInventoryCollectPayload(validate_uuid(d.get("request_id"), "request_id"))


def parse_maintenance_preview_execute(data: Any) -> MaintenancePreviewExecutePayload:
    """解析固定维护快照，拒绝任意新增资源和未声明字段。"""
    d = _require_dict(data)
    if set(d) != {"request_id", "preview_id", "snapshot_sha256", "targets"}:
        raise ValueError("维护预览执行 payload 字段非法")
    raw_targets = d.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets or len(raw_targets) > 500:
        raise ValueError("维护预览 targets 必须是 1..500 项数组")
    targets: list[MaintenancePreviewTargetPayload] = []
    seen: set[tuple[str, str]] = set()
    for index, raw_target in enumerate(raw_targets):
        target = _require_dict(raw_target)
        if set(target) != {"resource_type", "resource_id", "labels"}:
            raise ValueError(f"维护预览 targets[{index}] 字段非法")
        resource_type = str(target.get("resource_type") or "")
        resource_id = str(target.get("resource_id") or "").strip()
        raw_labels = target.get("labels")
        if resource_type not in {"image", "container", "volume"} or not resource_id or len(resource_id) > 256:
            raise ValueError(f"维护预览 targets[{index}] 资源非法")
        if not isinstance(raw_labels, dict) or len(raw_labels) > 64:
            raise ValueError(f"维护预览 targets[{index}] 标签非法")
        labels = {str(key): str(value) for key, value in raw_labels.items()}
        if any(len(key) > 128 or len(value) > 256 for key, value in labels.items()):
            raise ValueError(f"维护预览 targets[{index}] 标签过长")
        key = (resource_type, resource_id)
        if key in seen:
            raise ValueError("维护预览 targets 不得重复")
        seen.add(key)
        targets.append(MaintenancePreviewTargetPayload(resource_type, resource_id, labels))
    return MaintenancePreviewExecutePayload(
        request_id=validate_uuid(d.get("request_id"), "request_id"),
        preview_id=validate_uuid(d.get("preview_id"), "preview_id"),
        snapshot_sha256=validate_sha256(d.get("snapshot_sha256"), "snapshot_sha256"),
        targets=tuple(targets),
    )


def parse_package_cache_preview(data: Any) -> PackageCachePreviewPayload:
    d = _require_dict(data)
    if set(d) != {"request_id"}:
        raise ValueError("包缓存预览 payload 只能包含 request_id")
    return PackageCachePreviewPayload(validate_uuid(d.get("request_id"), "request_id"))


def parse_package_cache_execute(data: Any) -> PackageCacheExecutePayload:
    d = _require_dict(data)
    if set(d) != {"request_id", "preview_id", "snapshot_sha256", "package_manager"}:
        raise ValueError("包缓存执行 payload 字段非法")
    manager = str(d.get("package_manager") or "")
    if manager not in {"apt-get", "dnf", "dnf5", "yum", "zypper", "pacman", "apk", "brew"}:
        raise ValueError("包缓存执行管理器非法")
    return PackageCacheExecutePayload(validate_uuid(d.get("request_id"), "request_id"), validate_uuid(d.get("preview_id"), "preview_id"), validate_sha256(d.get("snapshot_sha256"), "snapshot_sha256"), manager)


def parse_plugin_uninstall(data: Any) -> PluginUninstallPayload:
    d = _require_dict(data)
    return PluginUninstallPayload(
        plugin_id=str(d.get("plugin_id") or ""),
        remove_files=bool(d.get("remove_files", True)),
        remove_venv=bool(d.get("remove_venv", True)),
        uninstall_request_id=d.get("uninstall_request_id"),
    )


def parse_plugin_sync(data: object) -> PluginSyncPayload:
    """严格解析 Panel 下发的节点插件 bundle。"""
    d = _require_dict(data)
    allowed_fields = {
        "plugin_id",
        "version",
        "bundle_url",
        "sha256",
        "size_bytes",
        "archive_format",
        "sync_request_id",
        "signature_schema",
        "signature_scheme",
        "signing_key_id",
        "bundle_signature",
        "signature_issued_at",
        "signature_expires_at",
    }
    unknown_fields = set(d) - allowed_fields
    if unknown_fields:
        raise ValueError(f"插件同步 payload 包含未知字段: {sorted(unknown_fields)}")

    plugin_id = str(d.get("plugin_id") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", plugin_id) or ".." in plugin_id:
        raise ValueError("plugin_id 非法")
    version = str(d.get("version") or "").strip()
    if not version or len(version) > 128:
        raise ValueError("version 非法")
    bundle_url = str(d.get("bundle_url") or "").strip()
    parsed_url = urlparse(bundle_url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname:
        raise ValueError("bundle_url 非法")
    if parsed_url.username or parsed_url.password or len(bundle_url) > 4096:
        raise ValueError("bundle_url 非法")
    size_bytes = d.get("size_bytes")
    if isinstance(size_bytes, bool) or not isinstance(size_bytes, int):
        raise ValueError("size_bytes 必须是整数")
    if size_bytes < 1 or size_bytes > 64 * 1024 * 1024:
        raise ValueError("size_bytes 超出限制")
    archive_format = str(d.get("archive_format") or "").strip()
    if archive_format != "tar.gz":
        raise ValueError("archive_format 仅支持 tar.gz")
    sync_request_id = str(d.get("sync_request_id") or "").strip()
    try:
        sync_request_id = str(uuid.UUID(sync_request_id))
    except (ValueError, AttributeError) as exc:
        raise ValueError("sync_request_id 非法") from exc
    signature_schema = str(d.get("signature_schema") or "").strip()
    signature_scheme = str(d.get("signature_scheme") or "").strip()
    signing_key_id = str(d.get("signing_key_id") or "").strip()
    bundle_signature = str(d.get("bundle_signature") or "").strip()
    if len(signature_schema) > 128 or len(signature_scheme) > 32:
        raise ValueError("插件同步签名算法标识非法")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", signing_key_id):
        raise ValueError("signing_key_id 非法")
    if not bundle_signature or len(bundle_signature) > 8192:
        raise ValueError("bundle_signature 非法")
    signature_issued_at = d.get("signature_issued_at")
    signature_expires_at = d.get("signature_expires_at")
    if (
        isinstance(signature_issued_at, bool)
        or not isinstance(signature_issued_at, int)
        or isinstance(signature_expires_at, bool)
        or not isinstance(signature_expires_at, int)
    ):
        raise ValueError("插件同步签名时间必须是整数")

    return PluginSyncPayload(
        plugin_id=plugin_id,
        version=version,
        bundle_url=bundle_url,
        sha256=validate_sha256(d.get("sha256"), "sha256"),
        size_bytes=size_bytes,
        archive_format=archive_format,
        sync_request_id=sync_request_id,
        signature_schema=signature_schema,
        signature_scheme=signature_scheme,
        signing_key_id=signing_key_id,
        bundle_signature=bundle_signature,
        signature_issued_at=signature_issued_at,
        signature_expires_at=signature_expires_at,
    )


@dataclass(frozen=True)
class DeployBundlePayload:
    task_uuid: str
    bundle_type: str
    manifest_url: str
    manifest_hash: str
    target_dir: str
    backup: bool
    rollback_on_fail: bool


_DEPLOY_BUNDLE_FIELDS = frozenset({
    "task_uuid",
    "bundle_type",
    "manifest_url",
    "manifest_hash",
    "target_dir",
    "backup",
    "rollback_on_fail",
})
_DEPLOY_BUNDLE_TYPES = frozenset({"file", "dir", "archive"})


@dataclass(frozen=True)
class CollectDriftProbePayload:
    run_uuid: str
    probes: tuple[dict, ...] = ()
    request_id: str = ""


@dataclass(frozen=True)
class RunShellAbortPayload:
    task_uuid: str


def parse_run_shell_abort(data: Any) -> RunShellAbortPayload:
    d = _require_dict(data)
    return RunShellAbortPayload(
        task_uuid=validate_uuid(d.get("task_uuid"), "task_uuid"),
    )


def parse_deploy_bundle(data: Any) -> DeployBundlePayload:
    """严格解析 Panel 下发的 V2 文件包部署契约。"""
    d = _require_dict(data)
    unknown_fields = set(d) - _DEPLOY_BUNDLE_FIELDS
    if unknown_fields:
        raise ValueError(f"部署任务 payload 包含未知字段: {sorted(unknown_fields)}")
    missing_fields = _DEPLOY_BUNDLE_FIELDS - set(d)
    if missing_fields:
        raise ValueError(f"部署任务 payload 缺少必填字段: {sorted(missing_fields)}")

    raw_task_uuid = d["task_uuid"]
    if not isinstance(raw_task_uuid, str):
        raise ValueError("task_uuid 必须是 UUID 字符串")
    try:
        task_uuid = str(uuid.UUID(raw_task_uuid))
    except (ValueError, AttributeError) as exc:
        raise ValueError("task_uuid 非法") from exc
    if raw_task_uuid.lower() != task_uuid:
        raise ValueError("task_uuid 必须使用规范 UUID 格式")

    bundle_type = d["bundle_type"]
    if not isinstance(bundle_type, str) or bundle_type not in _DEPLOY_BUNDLE_TYPES:
        raise ValueError("bundle_type 非法")

    manifest_url = d["manifest_url"]
    if not isinstance(manifest_url, str) or not manifest_url or len(manifest_url) > 4096:
        raise ValueError("manifest_url 非法")
    try:
        parsed_url = urlparse(manifest_url)
        if (
            parsed_url.scheme not in {"http", "https"}
            or not parsed_url.hostname
            or parsed_url.username
            or parsed_url.password
        ):
            raise ValueError("manifest_url 非法")
    except ValueError as exc:
        raise ValueError("manifest_url 非法") from exc

    manifest_hash = d["manifest_hash"]
    if not isinstance(manifest_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", manifest_hash):
        raise ValueError("manifest_hash 必须是小写 SHA-256")

    target_dir = d["target_dir"]
    if (
        not isinstance(target_dir, str)
        or not target_dir.strip()
        or target_dir != target_dir.strip()
        or len(target_dir) > 1024
        or "\x00" in target_dir
    ):
        raise ValueError("target_dir 非法")

    backup = d["backup"]
    if not isinstance(backup, bool):
        raise ValueError("backup 必须是布尔值")
    rollback_on_fail = d["rollback_on_fail"]
    if not isinstance(rollback_on_fail, bool):
        raise ValueError("rollback_on_fail 必须是布尔值")

    return DeployBundlePayload(
        task_uuid=task_uuid,
        bundle_type=bundle_type,
        manifest_url=manifest_url,
        manifest_hash=manifest_hash,
        target_dir=target_dir,
        backup=backup,
        rollback_on_fail=rollback_on_fail,
    )


def parse_collect_drift_probe(data: Any) -> CollectDriftProbePayload:
    d = _require_dict(data)
    raw_probes = d.get("probes")
    probes = tuple(raw_probes) if isinstance(raw_probes, list) else ()
    run_uuid = str(d.get("run_uuid") or d.get("request_id") or "")
    return CollectDriftProbePayload(
        run_uuid=run_uuid,
        probes=probes,
        request_id=str(d.get("request_id") or ""),
    )


@dataclass(frozen=True)
class ExecShellSinglePayload:
    request_id: str
    shell: str
    base_path: str = "/"
    timeout_seconds: int = 300
    capture_stdout: bool = True
    max_output_lines: int = 10000


def parse_exec_shell_single(data: Any) -> ExecShellSinglePayload:
    d = _require_dict(data)
    request_id = str(d.get("request_id") or "").strip()
    if not request_id:
        raise ValueError("request_id is required")
    shell = str(d.get("shell") or "")
    if not shell.strip():
        raise ValueError("shell is required")
    timeout_seconds = coerce_int(d.get("timeout_seconds"), 300, minimum=1, maximum=3600)
    max_output_lines = coerce_int(d.get("max_output_lines"), 10000, minimum=1, maximum=100000)
    base_path = str(d.get("base_path") or "/")
    capture_stdout = bool(d.get("capture_stdout", True))
    return ExecShellSinglePayload(
        request_id=request_id,
        shell=shell,
        base_path=base_path,
        timeout_seconds=timeout_seconds,
        capture_stdout=capture_stdout,
        max_output_lines=max_output_lines,
    )


ARTIFACT_UPLOAD_MAX_SIZE_HARD_CAP = 10 * 1024 * 1024 * 1024
ARTIFACT_UPLOAD_ALLOWED_CHECKSUMS = ("sha256", "sha512")
_ARTIFACT_UPLOAD_ALLOWED_FIELDS = frozenset({
    "request_id",
    "local_path",
    "presigned_url",
    "presigned_headers",
    "max_size_bytes",
    "checksum_algo",
})


@dataclass(frozen=True)
class ArtifactUploadPayload:
    request_id: str
    local_path: str
    presigned_url: str
    presigned_headers: tuple[tuple[str, str], ...]
    max_size_bytes: int
    checksum_algo: str


def parse_artifact_upload(data: Any) -> ArtifactUploadPayload:
    """Strictly validate the panel's artifact upload instruction.

    Rejects unknown fields, oversize caps, relative paths, and unknown
    checksum algorithms before the service touches disk or network.
    """
    d = _require_dict(data)
    unknown = set(d.keys()) - _ARTIFACT_UPLOAD_ALLOWED_FIELDS
    if unknown:
        raise ValueError(f"artifact_upload payload contains unknown fields: {sorted(unknown)}")

    request_id = str(d.get("request_id") or "").strip()
    if not request_id:
        raise ValueError("request_id is required")

    local_path = str(d.get("local_path") or "").strip()
    if not local_path:
        raise ValueError("local_path is required")
    if not os.path.isabs(local_path):
        raise ValueError("local_path must be absolute")
    if "\x00" in local_path:
        raise ValueError("local_path contains NUL byte")

    presigned_url = str(d.get("presigned_url") or "").strip()
    if not presigned_url:
        raise ValueError("presigned_url is required")
    if not (presigned_url.startswith("http://") or presigned_url.startswith("https://")):
        raise ValueError("presigned_url must use http(s) scheme")

    raw_headers = d.get("presigned_headers")
    if not isinstance(raw_headers, list):
        raise ValueError("presigned_headers must be a list of [name, value] pairs")
    headers: list[tuple[str, str]] = []
    for item in raw_headers:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError("presigned_headers items must be 2-element lists")
        name = str(item[0] or "").strip()
        value = str(item[1] or "")
        if not name:
            raise ValueError("presigned header name must be non-empty")
        headers.append((name, value))

    raw_max_size = d.get("max_size_bytes")
    if isinstance(raw_max_size, bool) or not isinstance(raw_max_size, int):
        raise ValueError("max_size_bytes must be int")
    if raw_max_size <= 0:
        raise ValueError("max_size_bytes must be > 0")
    if raw_max_size > ARTIFACT_UPLOAD_MAX_SIZE_HARD_CAP:
        raise ValueError(
            f"max_size_bytes exceeds hard cap {ARTIFACT_UPLOAD_MAX_SIZE_HARD_CAP}: {raw_max_size}"
        )

    checksum_algo = str(d.get("checksum_algo") or "").strip().lower()
    if checksum_algo not in ARTIFACT_UPLOAD_ALLOWED_CHECKSUMS:
        raise ValueError(
            f"checksum_algo must be one of {ARTIFACT_UPLOAD_ALLOWED_CHECKSUMS}: {checksum_algo!r}"
        )

    return ArtifactUploadPayload(
        request_id=request_id,
        local_path=local_path,
        presigned_url=presigned_url,
        presigned_headers=tuple(headers),
        max_size_bytes=int(raw_max_size),
        checksum_algo=checksum_algo,
    )


def parse_file_operation(data: Any) -> dict:
    """Generic parser for file_manager payloads (list/read/write/etc)."""
    d = _require_dict(data)
    return d


def parse_docker_operation(data: Any) -> dict:
    """Generic parser for docker payloads."""
    d = _require_dict(data)
    return d


@dataclass(frozen=True)
class PerProcGpuEnablePayload:
    node_uuid: str
    sample_interval_seconds: int
    batch_seconds: int
    max_samples_per_batch: int


@dataclass(frozen=True)
class PerProcGpuDisablePayload:
    node_uuid: str


@dataclass(frozen=True)
class PerProcGpuConfigurePayload:
    node_uuid: str
    enabled: bool
    sample_interval_seconds: int
    batch_seconds: int
    max_samples_per_batch: int


@dataclass(frozen=True)
class MigSlicePayload:
    slice_uuid: str
    parent_gpu_uuid: str
    gpu_index: int
    gi_id: int
    ci_id: int
    profile: str
    memory_size_mib: int
    compute_slices: int


@dataclass(frozen=True)
class MigGpuPayload:
    gpu_uuid: str
    gpu_index: int
    name: str
    mig_mode: str
    memory_total_mib: int
    slices: tuple[MigSlicePayload, ...]
    vendor: str = ""
    accelerator_backend: str = ""
    architecture: str = ""
    generation: str = ""
    sdk_family: str = ""
    sdk_version: str = ""
    compute_capability: str = ""
    driver_version: str = ""


@dataclass(frozen=True)
class MigInventoryPayload:
    node_uuid: str
    timestamp: int
    gpus: tuple[MigGpuPayload, ...]


_MIG_INVENTORY_ALLOWED_FIELDS = frozenset({"node_uuid", "timestamp", "gpus"})
_MIG_GPU_REQUIRED_FIELDS = frozenset({
    "gpu_uuid",
    "gpu_index",
    "name",
    "mig_mode",
    "memory_total_mib",
    "slices",
})
# 非 NVIDIA 厂商的加速器字段；全部可选，缺省即视为未声明。
_MIG_GPU_OPTIONAL_FIELDS = frozenset({
    "vendor",
    "accelerator_backend",
    "architecture",
    "generation",
    "sdk_family",
    "sdk_version",
    "compute_capability",
    "driver_version",
})
_MIG_GPU_ALLOWED_FIELDS = _MIG_GPU_REQUIRED_FIELDS | _MIG_GPU_OPTIONAL_FIELDS
_MIG_GPU_MAX_OPTIONAL_LENGTH = 64
_MIG_SLICE_ALLOWED_FIELDS = frozenset({
    "slice_uuid",
    "parent_gpu_uuid",
    "gpu_index",
    "gi_id",
    "ci_id",
    "profile",
    "memory_size_mib",
    "compute_slices",
})


def _reject_unknown_fields(d: dict, allowed: frozenset[str], label: str) -> None:
    unknown = set(d.keys()) - allowed
    if unknown:
        raise ValueError(f"{label} contains unknown fields: {sorted(unknown)}")


def _required_text(d: dict, field: str, label: str) -> str:
    value = str(d.get(field) or "").strip()
    if not value:
        raise ValueError(f"{label}.{field} is required")
    return value


def _mig_mode_text(d: dict, field: str, label: str) -> str:
    """读取 MIG 模式：键必须存在，但允许空串。

    非 NVIDIA 厂商（如海光 DCU、AMD ROCm）没有 MIG 概念，采集器统一上报
    空串；把它当作缺字段拒绝会让这些设备无法通过协议校验。
    """
    if field not in d:
        raise ValueError(f"{label}.{field} is required")
    value = d[field]
    if not isinstance(value, str):
        raise ValueError(f"{label}.{field} must be str")
    normalized = value.strip().lower()
    if normalized not in {"", "enabled", "disabled"}:
        raise ValueError(f"{label}.{field} must be enabled, disabled or empty")
    return normalized


def _required_int(d: dict, field: str, label: str, *, minimum: int = 0) -> int:
    value = d.get(field)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{label}.{field} must be int")
    if value < minimum:
        raise ValueError(f"{label}.{field} must be >= {minimum}")
    return int(value)


def _optional_text(d: dict, field: str, label: str, maximum: int) -> str:
    """读取可选文本字段；缺省、空白或空串统一返回空串。

    返回值始终去除首尾空白，与宿主侧 ``value.strip()`` 和调度器
    ``_strict_event_text`` 的「无首尾空白」约束保持一致。
    """
    value = d.get(field)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{label}.{field} must be str")
    trimmed = value.strip()
    if len(trimmed) > maximum:
        raise ValueError(f"{label}.{field} exceeds {maximum} characters")
    return trimmed


def parse_mig_inventory(data: Any) -> MigInventoryPayload:
    d = _require_dict(data)
    _reject_unknown_fields(d, _MIG_INVENTORY_ALLOWED_FIELDS, "mig_inventory payload")

    node_uuid = _required_text(d, "node_uuid", "mig_inventory")
    timestamp = _required_int(d, "timestamp", "mig_inventory", minimum=0)
    raw_gpus = d.get("gpus")
    if not isinstance(raw_gpus, list):
        raise ValueError("mig_inventory.gpus must be a list")

    gpus: list[MigGpuPayload] = []
    for gpu_pos, raw_gpu in enumerate(raw_gpus):
        gpu_label = f"mig_inventory.gpus[{gpu_pos}]"
        gpu = _require_dict(raw_gpu)
        _reject_unknown_fields(gpu, _MIG_GPU_ALLOWED_FIELDS, gpu_label)
        raw_slices = gpu.get("slices")
        if not isinstance(raw_slices, list):
            raise ValueError(f"{gpu_label}.slices must be a list")

        gpu_uuid = _required_text(gpu, "gpu_uuid", gpu_label)
        gpu_index = _required_int(gpu, "gpu_index", gpu_label, minimum=0)
        slices: list[MigSlicePayload] = []
        for slice_pos, raw_slice in enumerate(raw_slices):
            slice_label = f"{gpu_label}.slices[{slice_pos}]"
            mig_slice = _require_dict(raw_slice)
            _reject_unknown_fields(mig_slice, _MIG_SLICE_ALLOWED_FIELDS, slice_label)
            parent_gpu_uuid = _required_text(mig_slice, "parent_gpu_uuid", slice_label)
            if parent_gpu_uuid != gpu_uuid:
                raise ValueError(f"{slice_label}.parent_gpu_uuid must match parent gpu_uuid")
            slice_gpu_index = _required_int(mig_slice, "gpu_index", slice_label, minimum=0)
            if slice_gpu_index != gpu_index:
                raise ValueError(f"{slice_label}.gpu_index must match parent gpu_index")
            slices.append(MigSlicePayload(
                slice_uuid=_required_text(mig_slice, "slice_uuid", slice_label),
                parent_gpu_uuid=parent_gpu_uuid,
                gpu_index=slice_gpu_index,
                gi_id=_required_int(mig_slice, "gi_id", slice_label, minimum=0),
                ci_id=_required_int(mig_slice, "ci_id", slice_label, minimum=0),
                profile=_required_text(mig_slice, "profile", slice_label),
                memory_size_mib=_required_int(mig_slice, "memory_size_mib", slice_label, minimum=0),
                compute_slices=_required_int(mig_slice, "compute_slices", slice_label, minimum=0),
            ))

        gpus.append(MigGpuPayload(
            gpu_uuid=gpu_uuid,
            gpu_index=gpu_index,
            name=_required_text(gpu, "name", gpu_label),
            mig_mode=_mig_mode_text(gpu, "mig_mode", gpu_label),
            memory_total_mib=_required_int(gpu, "memory_total_mib", gpu_label, minimum=0),
            slices=tuple(slices),
            vendor=_optional_text(gpu, "vendor", gpu_label, _MIG_GPU_MAX_OPTIONAL_LENGTH),
            accelerator_backend=_optional_text(
                gpu, "accelerator_backend", gpu_label, _MIG_GPU_MAX_OPTIONAL_LENGTH,
            ),
            architecture=_optional_text(gpu, "architecture", gpu_label, _MIG_GPU_MAX_OPTIONAL_LENGTH),
            generation=_optional_text(gpu, "generation", gpu_label, _MIG_GPU_MAX_OPTIONAL_LENGTH),
            sdk_family=_optional_text(gpu, "sdk_family", gpu_label, _MIG_GPU_MAX_OPTIONAL_LENGTH),
            sdk_version=_optional_text(gpu, "sdk_version", gpu_label, _MIG_GPU_MAX_OPTIONAL_LENGTH),
            compute_capability=_optional_text(
                gpu, "compute_capability", gpu_label, _MIG_GPU_MAX_OPTIONAL_LENGTH,
            ),
            driver_version=_optional_text(
                gpu, "driver_version", gpu_label, _MIG_GPU_MAX_OPTIONAL_LENGTH,
            ),
        ))

    return MigInventoryPayload(node_uuid=node_uuid, timestamp=timestamp, gpus=tuple(gpus))


def parse_per_proc_gpu_enable(data: Any) -> PerProcGpuEnablePayload:
    d = _require_dict(data)
    node_uuid = str(d.get("node_uuid") or "").strip()
    if not node_uuid:
        raise ValueError("node_uuid is required")
    return PerProcGpuEnablePayload(
        node_uuid=node_uuid,
        sample_interval_seconds=coerce_int(d.get("sample_interval_seconds"), 5, minimum=1, maximum=300),
        batch_seconds=coerce_int(d.get("batch_seconds"), 30, minimum=1, maximum=600),
        max_samples_per_batch=coerce_int(d.get("max_samples_per_batch"), 60, minimum=1, maximum=10000),
    )


def parse_per_proc_gpu_disable(data: Any) -> PerProcGpuDisablePayload:
    d = _require_dict(data)
    node_uuid = str(d.get("node_uuid") or "").strip()
    if not node_uuid:
        raise ValueError("node_uuid is required")
    return PerProcGpuDisablePayload(node_uuid=node_uuid)


def parse_per_proc_gpu_configure(data: Any) -> PerProcGpuConfigurePayload:
    d = _require_dict(data)
    node_uuid = str(d.get("node_uuid") or "").strip()
    if not node_uuid:
        raise ValueError("node_uuid is required")
    return PerProcGpuConfigurePayload(
        node_uuid=node_uuid,
        enabled=bool(d.get("enabled", False)),
        sample_interval_seconds=coerce_int(d.get("sample_interval_seconds"), 5, minimum=1, maximum=300),
        batch_seconds=coerce_int(d.get("batch_seconds"), 30, minimum=1, maximum=600),
        max_samples_per_batch=coerce_int(d.get("max_samples_per_batch"), 60, minimum=1, maximum=10000),
    )
