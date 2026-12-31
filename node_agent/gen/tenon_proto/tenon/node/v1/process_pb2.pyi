from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class PerProcGpuMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PER_PROC_GPU_MODE_UNSPECIFIED: _ClassVar[PerProcGpuMode]
    PER_PROC_GPU_MODE_ENABLE: _ClassVar[PerProcGpuMode]
    PER_PROC_GPU_MODE_DISABLE: _ClassVar[PerProcGpuMode]
    PER_PROC_GPU_MODE_CONFIGURE: _ClassVar[PerProcGpuMode]
PER_PROC_GPU_MODE_UNSPECIFIED: PerProcGpuMode
PER_PROC_GPU_MODE_ENABLE: PerProcGpuMode
PER_PROC_GPU_MODE_DISABLE: PerProcGpuMode
PER_PROC_GPU_MODE_CONFIGURE: PerProcGpuMode

class StreamProcessListRequest(_message.Message):
    __slots__ = ("request_id", "interval_seconds")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    INTERVAL_SECONDS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    interval_seconds: int
    def __init__(self, request_id: _Optional[str] = ..., interval_seconds: _Optional[int] = ...) -> None: ...

class ProcessInfo(_message.Message):
    __slots__ = ("pid", "name", "username", "status", "cpu_percent", "memory_usage", "swap_usage")
    PID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    CPU_PERCENT_FIELD_NUMBER: _ClassVar[int]
    MEMORY_USAGE_FIELD_NUMBER: _ClassVar[int]
    SWAP_USAGE_FIELD_NUMBER: _ClassVar[int]
    pid: int
    name: str
    username: str
    status: str
    cpu_percent: float
    memory_usage: float
    swap_usage: int
    def __init__(self, pid: _Optional[int] = ..., name: _Optional[str] = ..., username: _Optional[str] = ..., status: _Optional[str] = ..., cpu_percent: _Optional[float] = ..., memory_usage: _Optional[float] = ..., swap_usage: _Optional[int] = ...) -> None: ...

class ProcessListSnapshot(_message.Message):
    __slots__ = ("timestamp_ms", "process_list")
    TIMESTAMP_MS_FIELD_NUMBER: _ClassVar[int]
    PROCESS_LIST_FIELD_NUMBER: _ClassVar[int]
    timestamp_ms: int
    process_list: _containers.RepeatedCompositeFieldContainer[ProcessInfo]
    def __init__(self, timestamp_ms: _Optional[int] = ..., process_list: _Optional[_Iterable[_Union[ProcessInfo, _Mapping]]] = ...) -> None: ...

class KillProcessRequest(_message.Message):
    __slots__ = ("pid", "tree_mode")
    PID_FIELD_NUMBER: _ClassVar[int]
    TREE_MODE_FIELD_NUMBER: _ClassVar[int]
    pid: int
    tree_mode: bool
    def __init__(self, pid: _Optional[int] = ..., tree_mode: _Optional[bool] = ...) -> None: ...

class ConfigurePerProcGpuRequest(_message.Message):
    __slots__ = ("node_uuid", "mode", "enabled", "sample_interval_seconds", "batch_seconds", "max_samples_per_batch")
    NODE_UUID_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    SAMPLE_INTERVAL_SECONDS_FIELD_NUMBER: _ClassVar[int]
    BATCH_SECONDS_FIELD_NUMBER: _ClassVar[int]
    MAX_SAMPLES_PER_BATCH_FIELD_NUMBER: _ClassVar[int]
    node_uuid: str
    mode: PerProcGpuMode
    enabled: bool
    sample_interval_seconds: int
    batch_seconds: int
    max_samples_per_batch: int
    def __init__(self, node_uuid: _Optional[str] = ..., mode: _Optional[_Union[PerProcGpuMode, str]] = ..., enabled: _Optional[bool] = ..., sample_interval_seconds: _Optional[int] = ..., batch_seconds: _Optional[int] = ..., max_samples_per_batch: _Optional[int] = ...) -> None: ...

class ConfigurePerProcGpuResponse(_message.Message):
    __slots__ = ("ok", "enabled", "reason")
    OK_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    ok: bool
    enabled: bool
    reason: str
    def __init__(self, ok: _Optional[bool] = ..., enabled: _Optional[bool] = ..., reason: _Optional[str] = ...) -> None: ...
