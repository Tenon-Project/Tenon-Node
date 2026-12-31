from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.gateway.v1 import lifecycle_pb2 as _lifecycle_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class NetworkDiagnoseRequest(_message.Message):
    __slots__ = ("request_id", "kind", "target", "port", "timeout_seconds", "panel_time_unix_ms", "has_panel_time_unix_ms")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    KIND_FIELD_NUMBER: _ClassVar[int]
    TARGET_FIELD_NUMBER: _ClassVar[int]
    PORT_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_SECONDS_FIELD_NUMBER: _ClassVar[int]
    PANEL_TIME_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    HAS_PANEL_TIME_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    kind: str
    target: str
    port: int
    timeout_seconds: int
    panel_time_unix_ms: int
    has_panel_time_unix_ms: bool
    def __init__(self, request_id: _Optional[str] = ..., kind: _Optional[str] = ..., target: _Optional[str] = ..., port: _Optional[int] = ..., timeout_seconds: _Optional[int] = ..., panel_time_unix_ms: _Optional[int] = ..., has_panel_time_unix_ms: _Optional[bool] = ...) -> None: ...

class NetworkDiagnoseResponse(_message.Message):
    __slots__ = ("request_id", "ok", "result", "error_code", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    RESULT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    result: _common_pb2.JsonFallback
    error_code: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., result: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., error_code: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...

class CollectDiagnosticRequest(_message.Message):
    __slots__ = ("request_id", "template")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    TEMPLATE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    template: str
    def __init__(self, request_id: _Optional[str] = ..., template: _Optional[str] = ...) -> None: ...

class CollectDiagnosticResponse(_message.Message):
    __slots__ = ("request_id", "ok", "local_path", "size_bytes", "error_code", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    LOCAL_PATH_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    local_path: str
    size_bytes: int
    error_code: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., local_path: _Optional[str] = ..., size_bytes: _Optional[int] = ..., error_code: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...

class QuerySystemLogsRequest(_message.Message):
    __slots__ = ("request_id", "source", "since_minutes", "limit", "service_id", "contains", "severity")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    SINCE_MINUTES_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    SERVICE_ID_FIELD_NUMBER: _ClassVar[int]
    CONTAINS_FIELD_NUMBER: _ClassVar[int]
    SEVERITY_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    source: str
    since_minutes: int
    limit: int
    service_id: str
    contains: str
    severity: str
    def __init__(self, request_id: _Optional[str] = ..., source: _Optional[str] = ..., since_minutes: _Optional[int] = ..., limit: _Optional[int] = ..., service_id: _Optional[str] = ..., contains: _Optional[str] = ..., severity: _Optional[str] = ...) -> None: ...

class QuerySystemLogsResponse(_message.Message):
    __slots__ = ("request_id", "ok", "result", "error_code", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    RESULT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    result: _common_pb2.JsonFallback
    error_code: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., result: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., error_code: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...

class FollowSystemLogsRequest(_message.Message):
    __slots__ = ("request_id", "source", "service_id", "contains", "max_seconds")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    SERVICE_ID_FIELD_NUMBER: _ClassVar[int]
    CONTAINS_FIELD_NUMBER: _ClassVar[int]
    MAX_SECONDS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    source: str
    service_id: str
    contains: str
    max_seconds: int
    def __init__(self, request_id: _Optional[str] = ..., source: _Optional[str] = ..., service_id: _Optional[str] = ..., contains: _Optional[str] = ..., max_seconds: _Optional[int] = ...) -> None: ...

class SystemLogFollowFrame(_message.Message):
    __slots__ = ("event_kind", "request_id", "sequence", "entry", "entry_data", "status", "error_code", "error")
    EVENT_KIND_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    SEQUENCE_FIELD_NUMBER: _ClassVar[int]
    ENTRY_FIELD_NUMBER: _ClassVar[int]
    ENTRY_DATA_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    event_kind: str
    request_id: str
    sequence: int
    entry: str
    entry_data: _common_pb2.JsonFallback
    status: str
    error_code: str
    error: str
    def __init__(self, event_kind: _Optional[str] = ..., request_id: _Optional[str] = ..., sequence: _Optional[int] = ..., entry: _Optional[str] = ..., entry_data: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., status: _Optional[str] = ..., error_code: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...

class CollectInventoryRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class CollectInventoryResponse(_message.Message):
    __slots__ = ("request_id", "ok", "result", "error_code", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    RESULT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    result: _common_pb2.JsonFallback
    error_code: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., result: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., error_code: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...

class CollectPackageInventoryRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class PackageInventoryEntry(_message.Message):
    __slots__ = ("name", "version", "source")
    NAME_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    name: str
    version: str
    source: str
    def __init__(self, name: _Optional[str] = ..., version: _Optional[str] = ..., source: _Optional[str] = ...) -> None: ...

class PackageInventoryData(_message.Message):
    __slots__ = ("platform", "package_manager", "agent_version", "reboot_required", "truncated", "packages")
    PLATFORM_FIELD_NUMBER: _ClassVar[int]
    PACKAGE_MANAGER_FIELD_NUMBER: _ClassVar[int]
    AGENT_VERSION_FIELD_NUMBER: _ClassVar[int]
    REBOOT_REQUIRED_FIELD_NUMBER: _ClassVar[int]
    TRUNCATED_FIELD_NUMBER: _ClassVar[int]
    PACKAGES_FIELD_NUMBER: _ClassVar[int]
    platform: str
    package_manager: str
    agent_version: str
    reboot_required: bool
    truncated: bool
    packages: _containers.RepeatedCompositeFieldContainer[PackageInventoryEntry]
    def __init__(self, platform: _Optional[str] = ..., package_manager: _Optional[str] = ..., agent_version: _Optional[str] = ..., reboot_required: _Optional[bool] = ..., truncated: _Optional[bool] = ..., packages: _Optional[_Iterable[_Union[PackageInventoryEntry, _Mapping]]] = ...) -> None: ...

class CollectPackageInventoryResponse(_message.Message):
    __slots__ = ("request_id", "ok", "result", "error_code", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    RESULT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    result: PackageInventoryData
    error_code: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., result: _Optional[_Union[PackageInventoryData, _Mapping]] = ..., error_code: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...

class CollectGpuHealthRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class CollectGpuHealthResponse(_message.Message):
    __slots__ = ("request_id", "ok", "result", "error_code", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    RESULT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    result: _common_pb2.JsonFallback
    error_code: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., result: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., error_code: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...

class CollectMigInventoryRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class CollectMigInventoryResponse(_message.Message):
    __slots__ = ("request_id", "ok", "inventory", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    INVENTORY_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    inventory: _lifecycle_pb2.MigInventoryReport
    error: str
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., inventory: _Optional[_Union[_lifecycle_pb2.MigInventoryReport, _Mapping]] = ..., error: _Optional[str] = ...) -> None: ...

class DriftProbeSpec(_message.Message):
    __slots__ = ("uuid", "type", "config")
    UUID_FIELD_NUMBER: _ClassVar[int]
    TYPE_FIELD_NUMBER: _ClassVar[int]
    CONFIG_FIELD_NUMBER: _ClassVar[int]
    uuid: str
    type: str
    config: _common_pb2.JsonFallback
    def __init__(self, uuid: _Optional[str] = ..., type: _Optional[str] = ..., config: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class CollectDriftProbeRequest(_message.Message):
    __slots__ = ("run_uuid", "probes", "request_id")
    RUN_UUID_FIELD_NUMBER: _ClassVar[int]
    PROBES_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    run_uuid: str
    probes: _containers.RepeatedCompositeFieldContainer[DriftProbeSpec]
    request_id: str
    def __init__(self, run_uuid: _Optional[str] = ..., probes: _Optional[_Iterable[_Union[DriftProbeSpec, _Mapping]]] = ..., request_id: _Optional[str] = ...) -> None: ...

class DriftProbeResultItem(_message.Message):
    __slots__ = ("probe_uuid", "value", "actual_value")
    PROBE_UUID_FIELD_NUMBER: _ClassVar[int]
    VALUE_FIELD_NUMBER: _ClassVar[int]
    ACTUAL_VALUE_FIELD_NUMBER: _ClassVar[int]
    probe_uuid: str
    value: str
    actual_value: str
    def __init__(self, probe_uuid: _Optional[str] = ..., value: _Optional[str] = ..., actual_value: _Optional[str] = ...) -> None: ...

class CollectDriftProbeResponse(_message.Message):
    __slots__ = ("run_uuid", "request_id", "results", "timestamp")
    RUN_UUID_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    RESULTS_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    run_uuid: str
    request_id: str
    results: _containers.RepeatedCompositeFieldContainer[DriftProbeResultItem]
    timestamp: float
    def __init__(self, run_uuid: _Optional[str] = ..., request_id: _Optional[str] = ..., results: _Optional[_Iterable[_Union[DriftProbeResultItem, _Mapping]]] = ..., timestamp: _Optional[float] = ...) -> None: ...
