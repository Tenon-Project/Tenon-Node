from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class ScheduledTaskAction(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    SCHEDULED_TASK_ACTION_UNSPECIFIED: _ClassVar[ScheduledTaskAction]
    SCHEDULED_TASK_ACTION_ADD: _ClassVar[ScheduledTaskAction]
    SCHEDULED_TASK_ACTION_REMOVE: _ClassVar[ScheduledTaskAction]
    SCHEDULED_TASK_ACTION_RELOAD: _ClassVar[ScheduledTaskAction]
SCHEDULED_TASK_ACTION_UNSPECIFIED: ScheduledTaskAction
SCHEDULED_TASK_ACTION_ADD: ScheduledTaskAction
SCHEDULED_TASK_ACTION_REMOVE: ScheduledTaskAction
SCHEDULED_TASK_ACTION_RELOAD: ScheduledTaskAction

class RunShellRequest(_message.Message):
    __slots__ = ("task_uuid", "shell", "base_path", "request_id")
    TASK_UUID_FIELD_NUMBER: _ClassVar[int]
    SHELL_FIELD_NUMBER: _ClassVar[int]
    BASE_PATH_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    task_uuid: str
    shell: str
    base_path: str
    request_id: str
    def __init__(self, task_uuid: _Optional[str] = ..., shell: _Optional[str] = ..., base_path: _Optional[str] = ..., request_id: _Optional[str] = ...) -> None: ...

class RunShellOutputFrame(_message.Message):
    __slots__ = ("event_kind", "task_uuid", "request_id", "stream", "seq", "chunk", "line", "code", "has_code", "error", "timestamp")
    EVENT_KIND_FIELD_NUMBER: _ClassVar[int]
    TASK_UUID_FIELD_NUMBER: _ClassVar[int]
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
    task_uuid: str
    request_id: str
    stream: str
    seq: int
    chunk: bytes
    line: str
    code: int
    has_code: bool
    error: str
    timestamp: float
    def __init__(self, event_kind: _Optional[str] = ..., task_uuid: _Optional[str] = ..., request_id: _Optional[str] = ..., stream: _Optional[str] = ..., seq: _Optional[int] = ..., chunk: _Optional[bytes] = ..., line: _Optional[str] = ..., code: _Optional[int] = ..., has_code: _Optional[bool] = ..., error: _Optional[str] = ..., timestamp: _Optional[float] = ...) -> None: ...

class AbortShellRequest(_message.Message):
    __slots__ = ("task_uuid", "request_id")
    TASK_UUID_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    task_uuid: str
    request_id: str
    def __init__(self, task_uuid: _Optional[str] = ..., request_id: _Optional[str] = ...) -> None: ...

class ExecShellSingleRequest(_message.Message):
    __slots__ = ("request_id", "shell", "base_path", "timeout_seconds", "capture_stdout", "max_output_lines")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    SHELL_FIELD_NUMBER: _ClassVar[int]
    BASE_PATH_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_SECONDS_FIELD_NUMBER: _ClassVar[int]
    CAPTURE_STDOUT_FIELD_NUMBER: _ClassVar[int]
    MAX_OUTPUT_LINES_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    shell: str
    base_path: str
    timeout_seconds: int
    capture_stdout: bool
    max_output_lines: int
    def __init__(self, request_id: _Optional[str] = ..., shell: _Optional[str] = ..., base_path: _Optional[str] = ..., timeout_seconds: _Optional[int] = ..., capture_stdout: _Optional[bool] = ..., max_output_lines: _Optional[int] = ...) -> None: ...

class ExecShellSingleFrame(_message.Message):
    __slots__ = ("event_kind", "request_id", "stream", "seq", "payload", "exit_code", "has_exit_code", "finished_at", "truncated", "error")
    EVENT_KIND_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    STREAM_FIELD_NUMBER: _ClassVar[int]
    SEQ_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    EXIT_CODE_FIELD_NUMBER: _ClassVar[int]
    HAS_EXIT_CODE_FIELD_NUMBER: _ClassVar[int]
    FINISHED_AT_FIELD_NUMBER: _ClassVar[int]
    TRUNCATED_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    event_kind: str
    request_id: str
    stream: str
    seq: int
    payload: bytes
    exit_code: int
    has_exit_code: bool
    finished_at: int
    truncated: bool
    error: str
    def __init__(self, event_kind: _Optional[str] = ..., request_id: _Optional[str] = ..., stream: _Optional[str] = ..., seq: _Optional[int] = ..., payload: _Optional[bytes] = ..., exit_code: _Optional[int] = ..., has_exit_code: _Optional[bool] = ..., finished_at: _Optional[int] = ..., truncated: _Optional[bool] = ..., error: _Optional[str] = ...) -> None: ...

class ManageScheduledTaskRequest(_message.Message):
    __slots__ = ("action", "task", "task_uuid")
    ACTION_FIELD_NUMBER: _ClassVar[int]
    TASK_FIELD_NUMBER: _ClassVar[int]
    TASK_UUID_FIELD_NUMBER: _ClassVar[int]
    action: ScheduledTaskAction
    task: _common_pb2.ScheduledTaskSpec
    task_uuid: str
    def __init__(self, action: _Optional[_Union[ScheduledTaskAction, str]] = ..., task: _Optional[_Union[_common_pb2.ScheduledTaskSpec, _Mapping]] = ..., task_uuid: _Optional[str] = ...) -> None: ...
