from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal


ActionDirection = Literal["panel_to_node", "node_to_panel", "bidirectional", "panel_internal", "node_internal"]

# 多通道分类：control / telemetry / terminal / command
ActionChannel = Literal["control", "telemetry", "terminal", "command"]


@dataclass(frozen=True)
class ActionSpec:
    """节点协议 action 的冻结声明。"""

    action: str
    direction: ActionDirection
    critical: bool = False
    protocol_version: int = 1
    visibility: Literal["public_protocol", "internal"] = "public_protocol"
    safe_flag: str = ""
    channel: ActionChannel = "control"
    owner_plugin_id: str = ""
    handler_name: str = ""
    timeout_seconds: int = 30


_ACTIONS: dict[str, ActionSpec] = {}
_PLUGIN_ACTIONS: dict[str, set[str]] = {}
_PLUGIN_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_PLUGIN_ACTION_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_PLUGIN_ACTION_FIELDS = frozenset({
    "name",
    "direction",
    "critical",
    "needs_signature",
    "protocol_version",
    "channel",
    "handler",
    "timeout_seconds",
})
_ACTION_DIRECTIONS = frozenset({
    "panel_to_node",
    "node_to_panel",
    "bidirectional",
    "panel_internal",
    "node_internal",
})
_ACTION_CHANNELS = frozenset({"control", "telemetry", "terminal", "command"})
_PLUGIN_ACTION_CHANNELS = frozenset({"control", "telemetry", "command"})
_DEFAULT_MAX_PLUGIN_ACTIONS = 32
_DEFAULT_MAX_PLUGIN_CHANNELS = 3
_PLUGIN_HANDLER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")


def register(spec: ActionSpec) -> ActionSpec:
    """注册静态或已验证的动态 action。"""
    if spec.action in _ACTIONS:
        raise ValueError(f"duplicate action: {spec.action}")
    _ACTIONS[spec.action] = spec
    return spec


PING = "ping"
PONG = "pong"


def get_all_actions() -> dict[str, ActionSpec]:
    """返回静态与插件动态 action 的防修改副本。"""
    return dict(_ACTIONS)


def get_plugin_action_capabilities() -> tuple[str, ...]:
    """返回插件运行时及已加载插件可由 Panel 派发的 action 能力。"""
    return tuple(sorted(
        action
        for action, spec in _ACTIONS.items()
        if action.startswith("plugin:")
        and spec.direction in {"panel_to_node", "bidirectional"}
    ))


def _plugin_identifier(value: object, field: str) -> str:
    """校验插件 ID 或插件 action 短名。"""
    text = str(value or "").strip()
    pattern = _PLUGIN_ID_RE if field == "plugin_id" else _PLUGIN_ACTION_NAME_RE
    if not pattern.fullmatch(text) or text in {".", ".."} or ".." in text:
        raise ValueError(f"{field} 非法: {text!r}")
    return text


def _plugin_action_spec(plugin_id: str, definition: object) -> ActionSpec:
    """把 manifest action 声明转换为宿主可审计协议声明。"""
    if isinstance(definition, Mapping):
        values = {str(key): value for key, value in definition.items()}
    else:
        raise ValueError("node_actions 条目必须是对象")
    unknown = set(values) - _PLUGIN_ACTION_FIELDS
    if "safe_flag" in values:
        raise ValueError("插件 action 不得声明 safe_flag")
    if unknown:
        raise ValueError(f"插件 action 包含未知字段: {sorted(unknown)}")

    action_name = _plugin_identifier(values.get("name"), "action_name")
    direction = str(values.get("direction") or "panel_to_node")
    if direction not in _ACTION_DIRECTIONS:
        raise ValueError(f"插件 action direction 非法: {direction}")
    critical = values.get("critical", True)
    if critical is not True:
        raise ValueError("插件 action 必须声明为 critical")
    # 兼容显式签名声明，但必须是严格布尔 True，任何插件均不能关闭验签。
    if values.get("needs_signature", True) is not True:
        raise ValueError("插件 action needs_signature 必须为 true")
    protocol_version = values.get("protocol_version", 1)
    if isinstance(protocol_version, bool) or not isinstance(protocol_version, int):
        raise ValueError("插件 action protocol_version 必须是正整数")
    if protocol_version < 1 or protocol_version > 999:
        raise ValueError("插件 action protocol_version 必须在 1..999")
    channel = str(values.get("channel") or "command")
    if channel not in _ACTION_CHANNELS:
        raise ValueError(f"插件 action channel 非法: {channel}")
    if channel not in _PLUGIN_ACTION_CHANNELS:
        raise ValueError(f"插件 action 不得使用系统保留通道: {channel}")
    if channel == "telemetry" and direction != "node_to_panel":
        raise ValueError("telemetry 通道只允许节点回传 action")
    handler_name = str(values.get("handler") or "").strip()
    if direction in {"panel_to_node", "bidirectional"}:
        if not _PLUGIN_HANDLER_RE.fullmatch(handler_name):
            raise ValueError("Panel 下发插件 action 必须声明合法 handler")
    elif handler_name:
        raise ValueError("仅 Panel 下发或双向插件 action 可以声明 handler")
    timeout_seconds = values.get("timeout_seconds", 30)
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int):
        raise ValueError("插件 action timeout_seconds 必须是正整数")
    if timeout_seconds < 1 or timeout_seconds > 3600:
        raise ValueError("插件 action timeout_seconds 必须在 1..3600")
    return ActionSpec(
        action=f"plugin:{plugin_id}:{action_name}",
        direction=direction,
        critical=True,
        protocol_version=protocol_version,
        safe_flag="load_plugins",
        channel=channel,
        owner_plugin_id=plugin_id,
        handler_name=handler_name,
        timeout_seconds=timeout_seconds,
    )


def register_plugin_actions(
    plugin_id: str,
    definitions: Sequence[object],
    *,
    max_actions: int = _DEFAULT_MAX_PLUGIN_ACTIONS,
    max_channels: int = _DEFAULT_MAX_PLUGIN_CHANNELS,
) -> tuple[str, ...]:
    """原子注册单个节点插件在 manifest 中声明的 action。"""
    owner = _plugin_identifier(plugin_id, "plugin_id")
    if isinstance(max_actions, bool) or not isinstance(max_actions, int) or max_actions < 1:
        raise ValueError("max_actions 必须是正整数")
    if isinstance(max_channels, bool) or not isinstance(max_channels, int) or max_channels < 1:
        raise ValueError("max_channels 必须是正整数")
    if len(definitions) > min(max_actions, _DEFAULT_MAX_PLUGIN_ACTIONS):
        raise ValueError(f"插件 {owner} action 数量超出系统限制")
    specs = tuple(_plugin_action_spec(owner, definition) for definition in definitions)
    action_names = tuple(spec.action for spec in specs)
    if len(action_names) != len(set(action_names)):
        raise ValueError(f"插件 {owner} action 重复")
    channels = {spec.channel for spec in specs}
    if len(channels) > min(max_channels, _DEFAULT_MAX_PLUGIN_CHANNELS):
        raise ValueError(f"插件 {owner} 使用的通道数量超出系统限制")
    conflicts = [name for name in action_names if name in _ACTIONS]
    if conflicts:
        raise ValueError(f"插件 {owner} action 已注册: {conflicts}")
    for spec in specs:
        register(spec)
    _PLUGIN_ACTIONS.setdefault(owner, set()).update(action_names)
    return action_names


def unregister_plugin_actions(plugin_id: str) -> None:
    """注销插件拥有的全部动态 action，不影响其他插件和静态协议。"""
    owner = _plugin_identifier(plugin_id, "plugin_id")
    for action in _PLUGIN_ACTIONS.pop(owner, set()):
        spec = _ACTIONS.get(action)
        if spec is not None and spec.owner_plugin_id == owner:
            _ACTIONS.pop(action, None)


def needs_signature(action: str) -> bool:
    """判断 action 是否必须携带节点协议签名。"""
    spec = _ACTIONS.get(action)
    if spec:
        return spec.critical or bool(spec.owner_plugin_id)
    return action.startswith("plugin:")


def get_channel(action: str) -> ActionChannel:
    """获取动作所属的多通道路由分类。

    用于 Node Agent 多通道客户端决定在哪个 WS 连接上发送/接收消息。
    未注册的 action 默认归入 control 通道。
    """
    spec = _ACTIONS.get(action)
    if spec:
        return spec.channel
    if action.startswith("plugin:"):
        return "command"
    if action.startswith("docker:"):
        return "command"
    return "control"


def _bulk(
    actions: tuple[str, ...],
    direction: ActionDirection,
    critical: bool = False,
    safe_flag: str = "",
    channel: ActionChannel = "control",
) -> None:
    for action in actions:
        register(ActionSpec(action=action, direction=direction, critical=critical, safe_flag=safe_flag, channel=channel))


# ---- 通道分类规则 ----
# control: 心跳/握手/信令/进程管理/文件管理/Docker/远程桌面/插件/升级
# telemetry: 遥测数据/MIG/per_proc_gpu/drift
# terminal: 终端会话
# command: 命令执行/任务/文件分发/artifact/插件动作

_bulk(("node:close", "node:init_config"), "panel_to_node", True, channel="control")
register(ActionSpec(
    action="node:network_diagnose",
    direction="panel_to_node",
    critical=True,
    protocol_version=23,
    safe_flag="network_diagnose",
    channel="command",
))
register(ActionSpec(
    action="panel:network_diagnose_result",
    direction="node_to_panel",
    critical=True,
    protocol_version=23,
    safe_flag="network_diagnose",
    channel="control",
))
register(ActionSpec(action="node:diagnostic_collect", direction="panel_to_node", critical=True, protocol_version=14, safe_flag="diagnostic_collect", channel="command"))
register(ActionSpec(action="panel:diagnostic_collect_result", direction="node_to_panel", critical=True, protocol_version=14, safe_flag="diagnostic_collect", channel="control"))
register(ActionSpec(action="node:system_log_query", direction="panel_to_node", critical=True, protocol_version=24, safe_flag="system_log_query", channel="command"))
register(ActionSpec(action="panel:system_log_query_result", direction="node_to_panel", critical=True, protocol_version=24, safe_flag="system_log_query", channel="control"))
register(ActionSpec(action="node:inventory_collect", direction="panel_to_node", critical=True, protocol_version=16, safe_flag="inventory_collect", channel="command"))
register(ActionSpec(action="panel:inventory_collect_result", direction="node_to_panel", critical=True, protocol_version=16, safe_flag="inventory_collect", channel="control"))
register(ActionSpec(action="node:package_inventory_collect", direction="panel_to_node", critical=True, protocol_version=17, safe_flag="package_inventory_collect", channel="command"))
register(ActionSpec(action="panel:package_inventory_collect_result", direction="node_to_panel", critical=True, protocol_version=17, safe_flag="package_inventory_collect", channel="control"))
register(ActionSpec(action="node:maintenance_preview_execute", direction="panel_to_node", critical=True, protocol_version=22, safe_flag="maintenance_preview_execute", channel="command"))
register(ActionSpec(action="panel:maintenance_preview_execute_result", direction="node_to_panel", critical=True, protocol_version=22, safe_flag="maintenance_preview_execute", channel="control"))
register(ActionSpec(action="node:package_cache_preview", direction="panel_to_node", critical=True, protocol_version=19, safe_flag="package_cache_preview", channel="command"))
register(ActionSpec(action="panel:package_cache_preview_result", direction="node_to_panel", critical=True, protocol_version=19, safe_flag="package_cache_preview", channel="control"))
register(ActionSpec(action="node:package_cache_execute", direction="panel_to_node", critical=True, protocol_version=20, safe_flag="package_cache_execute", channel="command"))
register(ActionSpec(action="panel:package_cache_execute_result", direction="node_to_panel", critical=True, protocol_version=20, safe_flag="package_cache_execute", channel="control"))
register(ActionSpec(action="node:system_log_follow", direction="panel_to_node", critical=True, protocol_version=21, safe_flag="system_log_follow", channel="command"))
register(ActionSpec(action="node:system_log_follow_stop", direction="panel_to_node", critical=True, protocol_version=21, safe_flag="system_log_follow", channel="command"))
register(ActionSpec(action="panel:system_log_follow_started", direction="node_to_panel", critical=True, protocol_version=21, safe_flag="system_log_follow", channel="control"))
register(ActionSpec(action="panel:system_log_follow_entry", direction="node_to_panel", critical=True, protocol_version=21, safe_flag="system_log_follow", channel="control"))
register(ActionSpec(action="panel:system_log_follow_result", direction="node_to_panel", critical=True, protocol_version=21, safe_flag="system_log_follow", channel="control"))
register(ActionSpec(
    action="node:system_operation",
    direction="panel_to_node",
    critical=True,
    protocol_version=11,
    safe_flag="system_operation",
    channel="control",
))
register(ActionSpec(
    action="panel:system_operation_result",
    direction="node_to_panel",
    critical=True,
    protocol_version=11,
    safe_flag="system_operation",
    channel="control",
))
register(ActionSpec(
    action="node:system_maintenance",
    direction="panel_to_node",
    critical=True,
    protocol_version=12,
    safe_flag="system_maintenance",
    channel="command",
))
register(ActionSpec(
    action="node:system_maintenance_cancel",
    direction="panel_to_node",
    critical=True,
    protocol_version=12,
    safe_flag="system_maintenance",
    channel="command",
))
register(ActionSpec(
    action="panel:system_maintenance_progress",
    direction="node_to_panel",
    critical=True,
    protocol_version=12,
    safe_flag="system_maintenance",
    channel="control",
))
register(ActionSpec(
    action="panel:system_maintenance_result",
    direction="node_to_panel",
    critical=True,
    protocol_version=12,
    safe_flag="system_maintenance",
    channel="control",
))
register(ActionSpec(
    action="node:system_management_probe",
    direction="panel_to_node",
    critical=True,
    protocol_version=13,
    safe_flag="system_service_management",
    channel="control",
))
register(ActionSpec(
    action="panel:system_management_capabilities",
    direction="node_to_panel",
    critical=True,
    protocol_version=13,
    safe_flag="system_service_management",
    channel="control",
))
register(ActionSpec(
    action="node:system_management",
    direction="panel_to_node",
    critical=True,
    protocol_version=13,
    safe_flag="system_service_management",
    channel="command",
))
register(ActionSpec(
    action="panel:system_management_result",
    direction="node_to_panel",
    critical=True,
    protocol_version=13,
    safe_flag="system_service_management",
    channel="control",
))
_bulk(("node:upload_running_data", "node:refresh_info", "node:upload_msg"), "node_to_panel", channel="telemetry")
register(ActionSpec(action="node:gpu_health_collect", direction="panel_to_node", critical=True, protocol_version=26, safe_flag="gpu_health_collect", channel="command"))
register(ActionSpec(action="panel:gpu_health_collect_result", direction="node_to_panel", critical=True, protocol_version=26, safe_flag="gpu_health_collect", channel="control"))
# 存储与磁盘管理：只读采集、受控写操作、数据根目录切换。
# safe_flag 按能力拆开，使运维能只开只读面而不放开写操作。
register(ActionSpec(action="node:storage_inventory_collect", direction="panel_to_node", critical=True, protocol_version=27, safe_flag="storage_inventory", channel="command"))
register(ActionSpec(action="panel:storage_inventory_result", direction="node_to_panel", critical=True, protocol_version=27, safe_flag="storage_inventory", channel="control"))
register(ActionSpec(action="node:storage_operation", direction="panel_to_node", critical=True, protocol_version=27, safe_flag="storage_manage", channel="command"))
register(ActionSpec(action="panel:storage_operation_result", direction="node_to_panel", critical=True, protocol_version=27, safe_flag="storage_manage", channel="control"))
register(ActionSpec(action="node:storage_config_set", direction="panel_to_node", critical=True, protocol_version=27, safe_flag="storage_config", channel="command"))
register(ActionSpec(action="panel:storage_config_result", direction="node_to_panel", critical=True, protocol_version=27, safe_flag="storage_config", channel="control"))
# 回执查询：面板重连后按 request_id 拉取切根结果，用于断线对账。
# 这是只读查询，协议 28 新增。
register(ActionSpec(action="node:storage_config_receipt_query", direction="panel_to_node", critical=True, protocol_version=28, safe_flag="storage_config", channel="command"))
register(ActionSpec(action="panel:storage_config_receipt_result", direction="node_to_panel", critical=True, protocol_version=28, safe_flag="storage_config", channel="control"))
register(ActionSpec(action="node:storage_credential_put", direction="panel_to_node", critical=True, protocol_version=27, safe_flag="storage_manage", channel="command"))
register(ActionSpec(action="panel:storage_credential_result", direction="node_to_panel", critical=True, protocol_version=27, safe_flag="storage_manage", channel="control"))
register(ActionSpec(action="node:docker_builder_prune", direction="panel_to_node", critical=True, protocol_version=27, safe_flag="docker_manager", channel="command"))
register(ActionSpec(action="panel:docker_builder_prune_result", direction="node_to_panel", critical=True, protocol_version=27, safe_flag="docker_manager", channel="control"))
# 系统用户管理：一个只读查询 + 一个写操作入口（operation 闭集区分 create/
# update/delete/cleanup），共用同一个 safe_flag 门控。协议 29 新增。
register(ActionSpec(action="node:system_user_query", direction="panel_to_node", critical=True, protocol_version=29, safe_flag="system_user_manage", channel="command"))
register(ActionSpec(action="panel:system_user_query_result", direction="node_to_panel", critical=True, protocol_version=29, safe_flag="system_user_manage", channel="control"))
register(ActionSpec(action="node:system_user_manage", direction="panel_to_node", critical=True, protocol_version=29, safe_flag="system_user_manage", channel="command"))
register(ActionSpec(action="panel:system_user_manage_result", direction="node_to_panel", critical=True, protocol_version=29, safe_flag="system_user_manage", channel="control"))
register(ActionSpec(action=PING, direction="node_to_panel", protocol_version=25, channel="control"))
register(ActionSpec(action=PONG, direction="panel_to_node", protocol_version=25, channel="control"))
register(ActionSpec(action="node:handshake", direction="node_to_panel", protocol_version=2, channel="control"))
register(ActionSpec(action="node:heartbeat", direction="node_to_panel", channel="control"))
_bulk(("process_list:start", "process_list:stop"), "panel_to_node", True, "process_list", channel="control")
_bulk(("process_list:show",), "node_to_panel", channel="control")
_bulk(("process_list:kill",), "panel_to_node", True, "process_kill", channel="control")
_bulk(("file_manager:list", "file_manager:read", "file_manager:write", "file_manager:mkdir", "file_manager:delete", "file_manager:rename", "file_manager:chmod", "file_manager:upload"), "panel_to_node", True, "file_manager", channel="control")
_bulk(("file_manager:result",), "node_to_panel", True, "file_manager", channel="control")
_bulk(("remote_desktop:prepare", "remote_desktop:close"), "panel_to_node", True, "remote_desktop", channel="control")
_bulk(("remote_desktop:ready", "remote_desktop:error"), "node_to_panel", channel="control")
_bulk((
    # 读动作必须逐条声明：`get_channel`/`needs_signature` 只认注册表里的条目，
    # 泄漏一条就等于该动作在节点侧跳过验签。
    "docker:system:info", "docker:system:version", "docker:system:df", "docker:system:events",
    "docker:image:list", "docker:image:inspect", "docker:image:history",
    "docker:image:pull", "docker:image:build", "docker:image:remove", "docker:image:tag", "docker:image:prune",
    "docker:container:list", "docker:container:inspect", "docker:container:stats", "docker:container:logs",
    "docker:container:create", "docker:container:start", "docker:container:stop", "docker:container:restart",
    "docker:container:kill", "docker:container:pause", "docker:container:unpause", "docker:container:remove",
    "docker:container:rename", "docker:container:update", "docker:container:exec",
    "docker:workspace:remove", "docker:workspace:collect",
    "docker:network:list", "docker:network:inspect",
    "docker:network:create", "docker:network:remove", "docker:network:connect", "docker:network:disconnect", "docker:network:prune",
    "docker:volume:list", "docker:volume:inspect",
    "docker:volume:create", "docker:volume:remove", "docker:volume:prune",
    "docker:config:get", "docker:config:validate",
    "docker:config:update", "docker:config:reload", "docker:config:restart_service",
    "docker:registry:sync",
    "docker:compose:list", "docker:compose:ps", "docker:compose:logs", "docker:compose:config",
    "docker:compose:save", "docker:compose:up", "docker:compose:down", "docker:compose:start", "docker:compose:stop",
    "docker:compose:restart", "docker:compose:pull", "docker:compose:build", "docker:compose:rm", "docker:compose:delete",
), "panel_to_node", True, "docker_manager", channel="control")
_bulk(("docker:result",), "node_to_panel", True, "docker_manager", channel="control")
register(ActionSpec(
    action="plugin:sync",
    direction="panel_to_node",
    critical=True,
    protocol_version=9,
    safe_flag="load_plugins",
    channel="control",
))
register(ActionSpec(
    action="plugin:sync:result",
    direction="node_to_panel",
    critical=True,
    protocol_version=9,
    safe_flag="load_plugins",
    channel="control",
))
register(ActionSpec(
    action="plugin:runtime_log",
    direction="node_to_panel",
    critical=True,
    protocol_version=10,
    safe_flag="load_plugins",
    channel="control",
))
_bulk(("plugin:uninstall",), "panel_to_node", True, "load_plugins", channel="control")
_bulk(("plugin:uninstall:result",), "node_to_panel", True, "load_plugins", channel="control")

# 终端通道
_bulk(("terminal:create_session", "terminal:close_session", "terminal:input", "terminal:resize"), "panel_to_node", True, "connect_terminal", channel="terminal")
_bulk(("terminal:output", "terminal:return_session", "terminal:login_failed", "safe:Terminal_not_enabled"), "node_to_panel", channel="terminal")

# 命令通道：仅承载手动命令执行任务（execute:*）——其 per-task 连接由
# open_command_channel 在任务开始时按需打开。task:* / file_download:* /
# file:deploy_bundle_* 没有对应的按需连接生命周期，回报一律走常驻 control。
_bulk(("execute:run_shell",), "panel_to_node", True, "execute_command", channel="command")
_bulk(("execute:output", "execute:stdout_chunk", "execute:start", "execute:result"), "node_to_panel", channel="command")
_bulk(("error:action_failed",), "node_to_panel", channel="control")
_bulk(("execute:stop",), "bidirectional", True, "execute_command", channel="command")
_bulk(("task:add", "task:remove", "task:reload"), "panel_to_node", True, channel="command")
_bulk(("task:process_start", "task:process_output", "task:process_stop"), "node_to_panel", channel="control")
_bulk(("download_file:add_tasks",), "panel_to_node", True, "download_file", channel="command")
_bulk(("file_download:success", "file_download:failure"), "node_to_panel", channel="control")

# 遥测通道
register(ActionSpec(
    action="node:upload_mig_inventory",
    direction="node_to_panel",
    critical=True,
    protocol_version=4,
    channel="telemetry",
))

# 中止运行中的 Shell
register(ActionSpec(
    action="execute:run_shell_abort",
    direction="panel_to_node",
    critical=True,
    protocol_version=2,
    safe_flag="execute_command",
    channel="command",
))

# 文件包分发
register(ActionSpec(
    action="file:deploy_bundle",
    direction="panel_to_node",
    critical=True,
    protocol_version=2,
    safe_flag="download_file",
    channel="command",
))

# 文件包进度回传
register(ActionSpec(
    action="file:deploy_bundle_progress",
    direction="node_to_panel",
    critical=False,
    protocol_version=2,
    channel="control",
))

register(ActionSpec(
    action="file:deploy_bundle_complete",
    direction="node_to_panel",
    critical=True,
    protocol_version=2,
    safe_flag="download_file",
    channel="control",
))

# 漂移探针采集
register(ActionSpec(
    action="drift:collect_probe",
    direction="panel_to_node",
    critical=True,
    protocol_version=2,
    safe_flag="drift_probe",
    channel="telemetry",
))

# 漂移探针结果回传
register(ActionSpec(
    action="drift:probe_result",
    direction="node_to_panel",
    critical=False,
    protocol_version=2,
    channel="telemetry",
))

register(ActionSpec(
    action="node:exec_shell_single",
    direction="panel_to_node",
    critical=True,
    protocol_version=2,
    safe_flag="execute_command",
    channel="command",
))

register(ActionSpec(
    action="panel:exec_shell_single_output",
    direction="node_to_panel",
    critical=True,
    protocol_version=2,
    channel="control",
))

register(ActionSpec(
    action="panel:exec_shell_single_completed",
    direction="node_to_panel",
    critical=True,
    protocol_version=2,
    channel="control",
))

# PerProcessGpuTelemetryPort
register(ActionSpec(
    action="node:per_proc_gpu_enable",
    direction="panel_to_node",
    critical=True,
    protocol_version=4,
    safe_flag="per_proc_gpu",
    channel="telemetry",
))

register(ActionSpec(
    action="node:per_proc_gpu_disable",
    direction="panel_to_node",
    critical=True,
    protocol_version=4,
    safe_flag="per_proc_gpu",
    channel="telemetry",
))

register(ActionSpec(
    action="node:per_proc_gpu_configure",
    direction="panel_to_node",
    critical=True,
    protocol_version=4,
    safe_flag="per_proc_gpu",
    channel="telemetry",
))

register(ActionSpec(
    action="panel:per_proc_gpu_batch",
    direction="node_to_panel",
    critical=True,
    protocol_version=4,
    channel="telemetry",
))

register(ActionSpec(
    action="node:artifact_upload",
    direction="panel_to_node",
    critical=True,
    protocol_version=3,
    safe_flag="artifact_upload",
    channel="command",
))

register(ActionSpec(
    action="panel:artifact_upload_result",
    direction="node_to_panel",
    critical=True,
    protocol_version=3,
    channel="control",
))

# ---- 节点客户端自升级 ----
register(ActionSpec(
    action="node:upgrade",
    direction="panel_to_node",
    critical=True,
    protocol_version=7,
    safe_flag="node_upgrade",
    channel="control",
))

register(ActionSpec(
    action="panel:upgrade_started",
    direction="node_to_panel",
    critical=False,
    protocol_version=7,
    channel="control",
))

register(ActionSpec(
    action="panel:upgrade_progress",
    direction="node_to_panel",
    critical=False,
    protocol_version=7,
    channel="control",
))

register(ActionSpec(
    action="panel:upgrade_completed",
    direction="node_to_panel",
    critical=False,
    protocol_version=7,
    channel="control",
))

register(ActionSpec(
    action="panel:upgrade_failed",
    direction="node_to_panel",
    critical=False,
    protocol_version=7,
    channel="control",
))
