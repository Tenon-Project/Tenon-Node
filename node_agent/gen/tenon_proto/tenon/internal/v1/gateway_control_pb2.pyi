from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class InvokeNodeUnaryRequest(_message.Message):
    __slots__ = ("node_uuid", "full_method", "request_protobuf", "timeout_ms", "actor_user_id", "trace_id", "forward_metadata")
    class ForwardMetadataEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    NODE_UUID_FIELD_NUMBER: _ClassVar[int]
    FULL_METHOD_FIELD_NUMBER: _ClassVar[int]
    REQUEST_PROTOBUF_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_MS_FIELD_NUMBER: _ClassVar[int]
    ACTOR_USER_ID_FIELD_NUMBER: _ClassVar[int]
    TRACE_ID_FIELD_NUMBER: _ClassVar[int]
    FORWARD_METADATA_FIELD_NUMBER: _ClassVar[int]
    node_uuid: str
    full_method: str
    request_protobuf: bytes
    timeout_ms: int
    actor_user_id: str
    trace_id: str
    forward_metadata: _containers.ScalarMap[str, str]
    def __init__(self, node_uuid: _Optional[str] = ..., full_method: _Optional[str] = ..., request_protobuf: _Optional[bytes] = ..., timeout_ms: _Optional[int] = ..., actor_user_id: _Optional[str] = ..., trace_id: _Optional[str] = ..., forward_metadata: _Optional[_Mapping[str, str]] = ...) -> None: ...

class InvokeNodeUnaryResponse(_message.Message):
    __slots__ = ("ok", "grpc_code", "error_message", "response_protobuf", "latency_ms")
    OK_FIELD_NUMBER: _ClassVar[int]
    GRPC_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    RESPONSE_PROTOBUF_FIELD_NUMBER: _ClassVar[int]
    LATENCY_MS_FIELD_NUMBER: _ClassVar[int]
    ok: bool
    grpc_code: int
    error_message: str
    response_protobuf: bytes
    latency_ms: int
    def __init__(self, ok: _Optional[bool] = ..., grpc_code: _Optional[int] = ..., error_message: _Optional[str] = ..., response_protobuf: _Optional[bytes] = ..., latency_ms: _Optional[int] = ...) -> None: ...

class InvokeNodeServerStreamRequest(_message.Message):
    __slots__ = ("node_uuid", "full_method", "request_protobuf", "timeout_ms", "actor_user_id", "trace_id", "forward_metadata")
    class ForwardMetadataEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    NODE_UUID_FIELD_NUMBER: _ClassVar[int]
    FULL_METHOD_FIELD_NUMBER: _ClassVar[int]
    REQUEST_PROTOBUF_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_MS_FIELD_NUMBER: _ClassVar[int]
    ACTOR_USER_ID_FIELD_NUMBER: _ClassVar[int]
    TRACE_ID_FIELD_NUMBER: _ClassVar[int]
    FORWARD_METADATA_FIELD_NUMBER: _ClassVar[int]
    node_uuid: str
    full_method: str
    request_protobuf: bytes
    timeout_ms: int
    actor_user_id: str
    trace_id: str
    forward_metadata: _containers.ScalarMap[str, str]
    def __init__(self, node_uuid: _Optional[str] = ..., full_method: _Optional[str] = ..., request_protobuf: _Optional[bytes] = ..., timeout_ms: _Optional[int] = ..., actor_user_id: _Optional[str] = ..., trace_id: _Optional[str] = ..., forward_metadata: _Optional[_Mapping[str, str]] = ...) -> None: ...

class InvokeNodeStreamChunk(_message.Message):
    __slots__ = ("seq", "response_protobuf", "eof", "grpc_code", "error_message")
    SEQ_FIELD_NUMBER: _ClassVar[int]
    RESPONSE_PROTOBUF_FIELD_NUMBER: _ClassVar[int]
    EOF_FIELD_NUMBER: _ClassVar[int]
    GRPC_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    seq: int
    response_protobuf: bytes
    eof: bool
    grpc_code: int
    error_message: str
    def __init__(self, seq: _Optional[int] = ..., response_protobuf: _Optional[bytes] = ..., eof: _Optional[bool] = ..., grpc_code: _Optional[int] = ..., error_message: _Optional[str] = ...) -> None: ...

class DisconnectNodeRequest(_message.Message):
    __slots__ = ("node_uuid", "reason")
    NODE_UUID_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    node_uuid: str
    reason: str
    def __init__(self, node_uuid: _Optional[str] = ..., reason: _Optional[str] = ...) -> None: ...

class GetGatewayStatsRequest(_message.Message):
    __slots__ = ("node_uuids",)
    NODE_UUIDS_FIELD_NUMBER: _ClassVar[int]
    node_uuids: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, node_uuids: _Optional[_Iterable[str]] = ...) -> None: ...

class ConnectedNodeStats(_message.Message):
    __slots__ = ("node_uuid", "remote_addr", "active_streams", "connected_at_ms", "last_heartbeat_ms", "protocol_version")
    NODE_UUID_FIELD_NUMBER: _ClassVar[int]
    REMOTE_ADDR_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_STREAMS_FIELD_NUMBER: _ClassVar[int]
    CONNECTED_AT_MS_FIELD_NUMBER: _ClassVar[int]
    LAST_HEARTBEAT_MS_FIELD_NUMBER: _ClassVar[int]
    PROTOCOL_VERSION_FIELD_NUMBER: _ClassVar[int]
    node_uuid: str
    remote_addr: str
    active_streams: int
    connected_at_ms: int
    last_heartbeat_ms: int
    protocol_version: int
    def __init__(self, node_uuid: _Optional[str] = ..., remote_addr: _Optional[str] = ..., active_streams: _Optional[int] = ..., connected_at_ms: _Optional[int] = ..., last_heartbeat_ms: _Optional[int] = ..., protocol_version: _Optional[int] = ...) -> None: ...

class GetGatewayStatsResponse(_message.Message):
    __slots__ = ("connected_nodes", "total_reverse_rpcs", "total_telemetry_batches", "uptime_seconds", "nodes")
    CONNECTED_NODES_FIELD_NUMBER: _ClassVar[int]
    TOTAL_REVERSE_RPCS_FIELD_NUMBER: _ClassVar[int]
    TOTAL_TELEMETRY_BATCHES_FIELD_NUMBER: _ClassVar[int]
    UPTIME_SECONDS_FIELD_NUMBER: _ClassVar[int]
    NODES_FIELD_NUMBER: _ClassVar[int]
    connected_nodes: int
    total_reverse_rpcs: int
    total_telemetry_batches: int
    uptime_seconds: int
    nodes: _containers.RepeatedCompositeFieldContainer[ConnectedNodeStats]
    def __init__(self, connected_nodes: _Optional[int] = ..., total_reverse_rpcs: _Optional[int] = ..., total_telemetry_batches: _Optional[int] = ..., uptime_seconds: _Optional[int] = ..., nodes: _Optional[_Iterable[_Union[ConnectedNodeStats, _Mapping]]] = ...) -> None: ...
