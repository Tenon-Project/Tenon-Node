from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class McpSessionRequest(_message.Message):
    __slots__ = ("request_id", "command", "timeout_seconds", "list_tools", "call")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_SECONDS_FIELD_NUMBER: _ClassVar[int]
    LIST_TOOLS_FIELD_NUMBER: _ClassVar[int]
    CALL_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    command: _containers.RepeatedScalarFieldContainer[str]
    timeout_seconds: int
    list_tools: bool
    call: McpToolCall
    def __init__(self, request_id: _Optional[str] = ..., command: _Optional[_Iterable[str]] = ..., timeout_seconds: _Optional[int] = ..., list_tools: _Optional[bool] = ..., call: _Optional[_Union[McpToolCall, _Mapping]] = ...) -> None: ...

class McpToolCall(_message.Message):
    __slots__ = ("name", "arguments_json")
    NAME_FIELD_NUMBER: _ClassVar[int]
    ARGUMENTS_JSON_FIELD_NUMBER: _ClassVar[int]
    name: str
    arguments_json: bytes
    def __init__(self, name: _Optional[str] = ..., arguments_json: _Optional[bytes] = ...) -> None: ...

class McpSessionResponse(_message.Message):
    __slots__ = ("request_id", "stdout", "error_code")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    STDOUT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    stdout: bytes
    error_code: str
    def __init__(self, request_id: _Optional[str] = ..., stdout: _Optional[bytes] = ..., error_code: _Optional[str] = ...) -> None: ...
