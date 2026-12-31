from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class MaintenanceBlocker(_message.Message):
    __slots__ = ("code", "message")
    CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    code: str
    message: str
    def __init__(self, code: _Optional[str] = ..., message: _Optional[str] = ...) -> None: ...

class MaintenancePreflight(_message.Message):
    __slots__ = ("ok", "blockers", "disk_free_bytes", "requires_privilege")
    OK_FIELD_NUMBER: _ClassVar[int]
    BLOCKERS_FIELD_NUMBER: _ClassVar[int]
    DISK_FREE_BYTES_FIELD_NUMBER: _ClassVar[int]
    REQUIRES_PRIVILEGE_FIELD_NUMBER: _ClassVar[int]
    ok: bool
    blockers: _containers.RepeatedCompositeFieldContainer[MaintenanceBlocker]
    disk_free_bytes: int
    requires_privilege: bool
    def __init__(self, ok: _Optional[bool] = ..., blockers: _Optional[_Iterable[_Union[MaintenanceBlocker, _Mapping]]] = ..., disk_free_bytes: _Optional[int] = ..., requires_privilege: _Optional[bool] = ...) -> None: ...

class MaintenanceUpdateItem(_message.Message):
    __slots__ = ("id", "title", "kb", "categories", "size_bytes", "reboot_required")
    ID_FIELD_NUMBER: _ClassVar[int]
    TITLE_FIELD_NUMBER: _ClassVar[int]
    KB_FIELD_NUMBER: _ClassVar[int]
    CATEGORIES_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    REBOOT_REQUIRED_FIELD_NUMBER: _ClassVar[int]
    id: str
    title: str
    kb: _containers.RepeatedScalarFieldContainer[str]
    categories: _containers.RepeatedScalarFieldContainer[str]
    size_bytes: int
    reboot_required: bool
    def __init__(self, id: _Optional[str] = ..., title: _Optional[str] = ..., kb: _Optional[_Iterable[str]] = ..., categories: _Optional[_Iterable[str]] = ..., size_bytes: _Optional[int] = ..., reboot_required: _Optional[bool] = ...) -> None: ...

class MaintenancePackageItem(_message.Message):
    __slots__ = ("id", "name", "version", "kind")
    ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    KIND_FIELD_NUMBER: _ClassVar[int]
    id: str
    name: str
    version: str
    kind: str
    def __init__(self, id: _Optional[str] = ..., name: _Optional[str] = ..., version: _Optional[str] = ..., kind: _Optional[str] = ...) -> None: ...

class MaintenanceStructuredResult(_message.Message):
    __slots__ = ("status", "result_code", "reboot_required", "updates", "packages")
    STATUS_FIELD_NUMBER: _ClassVar[int]
    RESULT_CODE_FIELD_NUMBER: _ClassVar[int]
    REBOOT_REQUIRED_FIELD_NUMBER: _ClassVar[int]
    UPDATES_FIELD_NUMBER: _ClassVar[int]
    PACKAGES_FIELD_NUMBER: _ClassVar[int]
    status: str
    result_code: int
    reboot_required: bool
    updates: _containers.RepeatedCompositeFieldContainer[MaintenanceUpdateItem]
    packages: _containers.RepeatedCompositeFieldContainer[MaintenancePackageItem]
    def __init__(self, status: _Optional[str] = ..., result_code: _Optional[int] = ..., reboot_required: _Optional[bool] = ..., updates: _Optional[_Iterable[_Union[MaintenanceUpdateItem, _Mapping]]] = ..., packages: _Optional[_Iterable[_Union[MaintenancePackageItem, _Mapping]]] = ...) -> None: ...

class SystemMaintenanceProgressEvent(_message.Message):
    __slots__ = ("request_id", "phase", "current_package", "completed", "total", "output", "stream", "output_truncated", "profile", "preflight")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PHASE_FIELD_NUMBER: _ClassVar[int]
    CURRENT_PACKAGE_FIELD_NUMBER: _ClassVar[int]
    COMPLETED_FIELD_NUMBER: _ClassVar[int]
    TOTAL_FIELD_NUMBER: _ClassVar[int]
    OUTPUT_FIELD_NUMBER: _ClassVar[int]
    STREAM_FIELD_NUMBER: _ClassVar[int]
    OUTPUT_TRUNCATED_FIELD_NUMBER: _ClassVar[int]
    PROFILE_FIELD_NUMBER: _ClassVar[int]
    PREFLIGHT_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    phase: str
    current_package: str
    completed: int
    total: int
    output: str
    stream: str
    output_truncated: bool
    profile: _common_pb2.SystemProfile
    preflight: MaintenancePreflight
    def __init__(self, request_id: _Optional[str] = ..., phase: _Optional[str] = ..., current_package: _Optional[str] = ..., completed: _Optional[int] = ..., total: _Optional[int] = ..., output: _Optional[str] = ..., stream: _Optional[str] = ..., output_truncated: _Optional[bool] = ..., profile: _Optional[_Union[_common_pb2.SystemProfile, _Mapping]] = ..., preflight: _Optional[_Union[MaintenancePreflight, _Mapping]] = ...) -> None: ...

class SystemMaintenanceResultEvent(_message.Message):
    __slots__ = ("request_id", "status", "error_code", "error_message", "exit_code", "has_exit_code", "preflight", "reboot_required", "result")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    EXIT_CODE_FIELD_NUMBER: _ClassVar[int]
    HAS_EXIT_CODE_FIELD_NUMBER: _ClassVar[int]
    PREFLIGHT_FIELD_NUMBER: _ClassVar[int]
    REBOOT_REQUIRED_FIELD_NUMBER: _ClassVar[int]
    RESULT_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    status: str
    error_code: str
    error_message: str
    exit_code: int
    has_exit_code: bool
    preflight: MaintenancePreflight
    reboot_required: bool
    result: MaintenanceStructuredResult
    def __init__(self, request_id: _Optional[str] = ..., status: _Optional[str] = ..., error_code: _Optional[str] = ..., error_message: _Optional[str] = ..., exit_code: _Optional[int] = ..., has_exit_code: _Optional[bool] = ..., preflight: _Optional[_Union[MaintenancePreflight, _Mapping]] = ..., reboot_required: _Optional[bool] = ..., result: _Optional[_Union[MaintenanceStructuredResult, _Mapping]] = ...) -> None: ...

class UpgradeStatusEvent(_message.Message):
    __slots__ = ("request_id", "phase", "version", "percent", "message", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PHASE_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    PERCENT_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    phase: str
    version: str
    percent: int
    message: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., phase: _Optional[str] = ..., version: _Optional[str] = ..., percent: _Optional[int] = ..., message: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...

class DeployBundleProgressEvent(_message.Message):
    __slots__ = ("task_uuid", "event", "file", "downloaded", "timestamp")
    TASK_UUID_FIELD_NUMBER: _ClassVar[int]
    EVENT_FIELD_NUMBER: _ClassVar[int]
    FILE_FIELD_NUMBER: _ClassVar[int]
    DOWNLOADED_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    task_uuid: str
    event: str
    file: str
    downloaded: int
    timestamp: float
    def __init__(self, task_uuid: _Optional[str] = ..., event: _Optional[str] = ..., file: _Optional[str] = ..., downloaded: _Optional[int] = ..., timestamp: _Optional[float] = ...) -> None: ...

class DeployBundleCompleteEvent(_message.Message):
    __slots__ = ("task_uuid", "status", "error", "downloaded", "skipped", "timestamp")
    TASK_UUID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    DOWNLOADED_FIELD_NUMBER: _ClassVar[int]
    SKIPPED_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    task_uuid: str
    status: str
    error: str
    downloaded: int
    skipped: int
    timestamp: float
    def __init__(self, task_uuid: _Optional[str] = ..., status: _Optional[str] = ..., error: _Optional[str] = ..., downloaded: _Optional[int] = ..., skipped: _Optional[int] = ..., timestamp: _Optional[float] = ...) -> None: ...

class FileDownloadResultEvent(_message.Message):
    __slots__ = ("task", "file", "success", "save_path", "error_type", "error_content", "size_bytes")
    TASK_FIELD_NUMBER: _ClassVar[int]
    FILE_FIELD_NUMBER: _ClassVar[int]
    SUCCESS_FIELD_NUMBER: _ClassVar[int]
    SAVE_PATH_FIELD_NUMBER: _ClassVar[int]
    ERROR_TYPE_FIELD_NUMBER: _ClassVar[int]
    ERROR_CONTENT_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    task: str
    file: str
    success: bool
    save_path: str
    error_type: str
    error_content: str
    size_bytes: int
    def __init__(self, task: _Optional[str] = ..., file: _Optional[str] = ..., success: _Optional[bool] = ..., save_path: _Optional[str] = ..., error_type: _Optional[str] = ..., error_content: _Optional[str] = ..., size_bytes: _Optional[int] = ...) -> None: ...

class TaskProcessEvent(_message.Message):
    __slots__ = ("event_kind", "uuid", "mark", "timestamp", "line", "code", "has_code", "error", "interrupted")
    EVENT_KIND_FIELD_NUMBER: _ClassVar[int]
    UUID_FIELD_NUMBER: _ClassVar[int]
    MARK_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    LINE_FIELD_NUMBER: _ClassVar[int]
    CODE_FIELD_NUMBER: _ClassVar[int]
    HAS_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    INTERRUPTED_FIELD_NUMBER: _ClassVar[int]
    event_kind: str
    uuid: str
    mark: str
    timestamp: float
    line: str
    code: int
    has_code: bool
    error: str
    interrupted: bool
    def __init__(self, event_kind: _Optional[str] = ..., uuid: _Optional[str] = ..., mark: _Optional[str] = ..., timestamp: _Optional[float] = ..., line: _Optional[str] = ..., code: _Optional[int] = ..., has_code: _Optional[bool] = ..., error: _Optional[str] = ..., interrupted: _Optional[bool] = ...) -> None: ...

class ShellSingleOutputEvent(_message.Message):
    __slots__ = ("request_id", "stream", "seq", "payload")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    STREAM_FIELD_NUMBER: _ClassVar[int]
    SEQ_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    stream: str
    seq: int
    payload: bytes
    def __init__(self, request_id: _Optional[str] = ..., stream: _Optional[str] = ..., seq: _Optional[int] = ..., payload: _Optional[bytes] = ...) -> None: ...

class ShellSingleCompletedEvent(_message.Message):
    __slots__ = ("request_id", "exit_code", "has_exit_code", "finished_at", "truncated", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    EXIT_CODE_FIELD_NUMBER: _ClassVar[int]
    HAS_EXIT_CODE_FIELD_NUMBER: _ClassVar[int]
    FINISHED_AT_FIELD_NUMBER: _ClassVar[int]
    TRUNCATED_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    exit_code: int
    has_exit_code: bool
    finished_at: int
    truncated: bool
    error: str
    def __init__(self, request_id: _Optional[str] = ..., exit_code: _Optional[int] = ..., has_exit_code: _Optional[bool] = ..., finished_at: _Optional[int] = ..., truncated: _Optional[bool] = ..., error: _Optional[str] = ...) -> None: ...

class CommandAsyncOutputEvent(_message.Message):
    __slots__ = ("event_kind", "uuid", "request_id", "stream", "seq", "chunk", "line", "code", "has_code", "error", "timestamp")
    EVENT_KIND_FIELD_NUMBER: _ClassVar[int]
    UUID_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    STREAM_FIELD_NUMBER: _ClassVar[int]
    SEQ_FIELD_NUMBER: _ClassVar[int]
    CHUNK_FIELD_NUMBER: _ClassVar[int]
    LINE_FIELD_NUMBER: _ClassVar[int]
    CODE_FIELD_NUMBER: _ClassVar[int]
    HAS_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    event_kind: str
    uuid: str
    request_id: str
    stream: str
    seq: int
    chunk: bytes
    line: str
    code: int
    has_code: bool
    error: str
    timestamp: float
    def __init__(self, event_kind: _Optional[str] = ..., uuid: _Optional[str] = ..., request_id: _Optional[str] = ..., stream: _Optional[str] = ..., seq: _Optional[int] = ..., chunk: _Optional[bytes] = ..., line: _Optional[str] = ..., code: _Optional[int] = ..., has_code: _Optional[bool] = ..., error: _Optional[str] = ..., timestamp: _Optional[float] = ...) -> None: ...

class ArtifactUploadResultEvent(_message.Message):
    __slots__ = ("request_id", "status", "checksum_hex", "size_bytes", "error", "completed_at")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    CHECKSUM_HEX_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    COMPLETED_AT_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    status: str
    checksum_hex: str
    size_bytes: int
    error: str
    completed_at: int
    def __init__(self, request_id: _Optional[str] = ..., status: _Optional[str] = ..., checksum_hex: _Optional[str] = ..., size_bytes: _Optional[int] = ..., error: _Optional[str] = ..., completed_at: _Optional[int] = ...) -> None: ...

class PluginRuntimeLogEvent(_message.Message):
    __slots__ = ("plugin_id", "level", "event", "message", "sequence", "timestamp")
    PLUGIN_ID_FIELD_NUMBER: _ClassVar[int]
    LEVEL_FIELD_NUMBER: _ClassVar[int]
    EVENT_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    SEQUENCE_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    plugin_id: str
    level: str
    event: str
    message: str
    sequence: int
    timestamp: float
    def __init__(self, plugin_id: _Optional[str] = ..., level: _Optional[str] = ..., event: _Optional[str] = ..., message: _Optional[str] = ..., sequence: _Optional[int] = ..., timestamp: _Optional[float] = ...) -> None: ...

class NodeMessageEvent(_message.Message):
    __slots__ = ("type", "desc", "level")
    TYPE_FIELD_NUMBER: _ClassVar[int]
    DESC_FIELD_NUMBER: _ClassVar[int]
    LEVEL_FIELD_NUMBER: _ClassVar[int]
    type: str
    desc: str
    level: str
    def __init__(self, type: _Optional[str] = ..., desc: _Optional[str] = ..., level: _Optional[str] = ...) -> None: ...

class ActionFailedEvent(_message.Message):
    __slots__ = ("request_id", "action", "ok", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    action: str
    ok: bool
    error: str
    def __init__(self, request_id: _Optional[str] = ..., action: _Optional[str] = ..., ok: _Optional[bool] = ..., error: _Optional[str] = ...) -> None: ...

class SystemOperationResultEvent(_message.Message):
    __slots__ = ("request_id", "status", "error_code", "error_message")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    status: str
    error_code: str
    error_message: str
    def __init__(self, request_id: _Optional[str] = ..., status: _Optional[str] = ..., error_code: _Optional[str] = ..., error_message: _Optional[str] = ...) -> None: ...

class RemoteDesktopStatusEvent(_message.Message):
    __slots__ = ("session_id", "ready", "protocol", "target_host", "target_port", "msg")
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    READY_FIELD_NUMBER: _ClassVar[int]
    PROTOCOL_FIELD_NUMBER: _ClassVar[int]
    TARGET_HOST_FIELD_NUMBER: _ClassVar[int]
    TARGET_PORT_FIELD_NUMBER: _ClassVar[int]
    MSG_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    ready: bool
    protocol: str
    target_host: str
    target_port: int
    msg: str
    def __init__(self, session_id: _Optional[str] = ..., ready: _Optional[bool] = ..., protocol: _Optional[str] = ..., target_host: _Optional[str] = ..., target_port: _Optional[int] = ..., msg: _Optional[str] = ...) -> None: ...

class PluginLifecycleEvent(_message.Message):
    __slots__ = ("event_kind", "plugin_id", "version", "sha256", "ok", "changed", "error", "request_id")
    EVENT_KIND_FIELD_NUMBER: _ClassVar[int]
    PLUGIN_ID_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    SHA256_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    CHANGED_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    event_kind: str
    plugin_id: str
    version: str
    sha256: str
    ok: bool
    changed: bool
    error: str
    request_id: str
    def __init__(self, event_kind: _Optional[str] = ..., plugin_id: _Optional[str] = ..., version: _Optional[str] = ..., sha256: _Optional[str] = ..., ok: _Optional[bool] = ..., changed: _Optional[bool] = ..., error: _Optional[str] = ..., request_id: _Optional[str] = ...) -> None: ...

class DriftProbeItemResult(_message.Message):
    __slots__ = ("probe_uuid", "value", "actual_value")
    PROBE_UUID_FIELD_NUMBER: _ClassVar[int]
    VALUE_FIELD_NUMBER: _ClassVar[int]
    ACTUAL_VALUE_FIELD_NUMBER: _ClassVar[int]
    probe_uuid: str
    value: str
    actual_value: str
    def __init__(self, probe_uuid: _Optional[str] = ..., value: _Optional[str] = ..., actual_value: _Optional[str] = ...) -> None: ...

class DriftProbeResultEvent(_message.Message):
    __slots__ = ("run_uuid", "request_id", "results", "timestamp")
    RUN_UUID_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    RESULTS_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    run_uuid: str
    request_id: str
    results: _containers.RepeatedCompositeFieldContainer[DriftProbeItemResult]
    timestamp: float
    def __init__(self, run_uuid: _Optional[str] = ..., request_id: _Optional[str] = ..., results: _Optional[_Iterable[_Union[DriftProbeItemResult, _Mapping]]] = ..., timestamp: _Optional[float] = ...) -> None: ...

class PluginNodeActionEvent(_message.Message):
    __slots__ = ("action", "payload_json")
    ACTION_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_JSON_FIELD_NUMBER: _ClassVar[int]
    action: str
    payload_json: str
    def __init__(self, action: _Optional[str] = ..., payload_json: _Optional[str] = ...) -> None: ...

class AsyncNodeEvent(_message.Message):
    __slots__ = ("node_uuid", "event_id", "timestamp_ms", "system_maintenance_progress", "system_maintenance_result", "upgrade_status", "deploy_bundle_progress", "deploy_bundle_complete", "file_download_result", "task_process", "shell_single_output", "shell_single_completed", "command_async_output", "artifact_upload_result", "plugin_runtime_log", "node_message", "action_failed", "system_operation_result", "remote_desktop_status", "plugin_lifecycle", "drift_probe_result", "plugin_node_action")
    NODE_UUID_FIELD_NUMBER: _ClassVar[int]
    EVENT_ID_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_MS_FIELD_NUMBER: _ClassVar[int]
    SYSTEM_MAINTENANCE_PROGRESS_FIELD_NUMBER: _ClassVar[int]
    SYSTEM_MAINTENANCE_RESULT_FIELD_NUMBER: _ClassVar[int]
    UPGRADE_STATUS_FIELD_NUMBER: _ClassVar[int]
    DEPLOY_BUNDLE_PROGRESS_FIELD_NUMBER: _ClassVar[int]
    DEPLOY_BUNDLE_COMPLETE_FIELD_NUMBER: _ClassVar[int]
    FILE_DOWNLOAD_RESULT_FIELD_NUMBER: _ClassVar[int]
    TASK_PROCESS_FIELD_NUMBER: _ClassVar[int]
    SHELL_SINGLE_OUTPUT_FIELD_NUMBER: _ClassVar[int]
    SHELL_SINGLE_COMPLETED_FIELD_NUMBER: _ClassVar[int]
    COMMAND_ASYNC_OUTPUT_FIELD_NUMBER: _ClassVar[int]
    ARTIFACT_UPLOAD_RESULT_FIELD_NUMBER: _ClassVar[int]
    PLUGIN_RUNTIME_LOG_FIELD_NUMBER: _ClassVar[int]
    NODE_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    ACTION_FAILED_FIELD_NUMBER: _ClassVar[int]
    SYSTEM_OPERATION_RESULT_FIELD_NUMBER: _ClassVar[int]
    REMOTE_DESKTOP_STATUS_FIELD_NUMBER: _ClassVar[int]
    PLUGIN_LIFECYCLE_FIELD_NUMBER: _ClassVar[int]
    DRIFT_PROBE_RESULT_FIELD_NUMBER: _ClassVar[int]
    PLUGIN_NODE_ACTION_FIELD_NUMBER: _ClassVar[int]
    node_uuid: str
    event_id: str
    timestamp_ms: int
    system_maintenance_progress: SystemMaintenanceProgressEvent
    system_maintenance_result: SystemMaintenanceResultEvent
    upgrade_status: UpgradeStatusEvent
    deploy_bundle_progress: DeployBundleProgressEvent
    deploy_bundle_complete: DeployBundleCompleteEvent
    file_download_result: FileDownloadResultEvent
    task_process: TaskProcessEvent
    shell_single_output: ShellSingleOutputEvent
    shell_single_completed: ShellSingleCompletedEvent
    command_async_output: CommandAsyncOutputEvent
    artifact_upload_result: ArtifactUploadResultEvent
    plugin_runtime_log: PluginRuntimeLogEvent
    node_message: NodeMessageEvent
    action_failed: ActionFailedEvent
    system_operation_result: SystemOperationResultEvent
    remote_desktop_status: RemoteDesktopStatusEvent
    plugin_lifecycle: PluginLifecycleEvent
    drift_probe_result: DriftProbeResultEvent
    plugin_node_action: PluginNodeActionEvent
    def __init__(self, node_uuid: _Optional[str] = ..., event_id: _Optional[str] = ..., timestamp_ms: _Optional[int] = ..., system_maintenance_progress: _Optional[_Union[SystemMaintenanceProgressEvent, _Mapping]] = ..., system_maintenance_result: _Optional[_Union[SystemMaintenanceResultEvent, _Mapping]] = ..., upgrade_status: _Optional[_Union[UpgradeStatusEvent, _Mapping]] = ..., deploy_bundle_progress: _Optional[_Union[DeployBundleProgressEvent, _Mapping]] = ..., deploy_bundle_complete: _Optional[_Union[DeployBundleCompleteEvent, _Mapping]] = ..., file_download_result: _Optional[_Union[FileDownloadResultEvent, _Mapping]] = ..., task_process: _Optional[_Union[TaskProcessEvent, _Mapping]] = ..., shell_single_output: _Optional[_Union[ShellSingleOutputEvent, _Mapping]] = ..., shell_single_completed: _Optional[_Union[ShellSingleCompletedEvent, _Mapping]] = ..., command_async_output: _Optional[_Union[CommandAsyncOutputEvent, _Mapping]] = ..., artifact_upload_result: _Optional[_Union[ArtifactUploadResultEvent, _Mapping]] = ..., plugin_runtime_log: _Optional[_Union[PluginRuntimeLogEvent, _Mapping]] = ..., node_message: _Optional[_Union[NodeMessageEvent, _Mapping]] = ..., action_failed: _Optional[_Union[ActionFailedEvent, _Mapping]] = ..., system_operation_result: _Optional[_Union[SystemOperationResultEvent, _Mapping]] = ..., remote_desktop_status: _Optional[_Union[RemoteDesktopStatusEvent, _Mapping]] = ..., plugin_lifecycle: _Optional[_Union[PluginLifecycleEvent, _Mapping]] = ..., drift_probe_result: _Optional[_Union[DriftProbeResultEvent, _Mapping]] = ..., plugin_node_action: _Optional[_Union[PluginNodeActionEvent, _Mapping]] = ...) -> None: ...
