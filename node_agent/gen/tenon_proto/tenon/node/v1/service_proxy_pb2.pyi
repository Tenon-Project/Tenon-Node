from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class CancelReason(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CANCEL_REASON_UNSPECIFIED: _ClassVar[CancelReason]
    CANCEL_REASON_CLIENT_DISCONNECTED: _ClassVar[CancelReason]
    CANCEL_REASON_DEADLINE_EXCEEDED: _ClassVar[CancelReason]
    CANCEL_REASON_ROUTE_REVOKED: _ClassVar[CancelReason]
    CANCEL_REASON_GRANT_REVOKED: _ClassVar[CancelReason]
    CANCEL_REASON_OWNERSHIP_CHANGED: _ClassVar[CancelReason]
    CANCEL_REASON_BACKPRESSURE_OVERFLOW: _ClassVar[CancelReason]

class ProxyErrorCode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PROXY_ERROR_CODE_UNSPECIFIED: _ClassVar[ProxyErrorCode]
    PROXY_ERROR_CODE_UNAUTHORIZED_GRANT: _ClassVar[ProxyErrorCode]
    PROXY_ERROR_CODE_ENDPOINT_NOT_FOUND: _ClassVar[ProxyErrorCode]
    PROXY_ERROR_CODE_STALE_GENERATION: _ClassVar[ProxyErrorCode]
    PROXY_ERROR_CODE_QUOTA_EXCEEDED: _ClassVar[ProxyErrorCode]
    PROXY_ERROR_CODE_DIAL_TIMEOUT: _ClassVar[ProxyErrorCode]
    PROXY_ERROR_CODE_UPSTREAM_UNREACHABLE: _ClassVar[ProxyErrorCode]
    PROXY_ERROR_CODE_PROTOCOL_VIOLATION: _ClassVar[ProxyErrorCode]
    PROXY_ERROR_CODE_STALE_OWNER: _ClassVar[ProxyErrorCode]
    PROXY_ERROR_CODE_UNSUPPORTED_CAPABILITY: _ClassVar[ProxyErrorCode]
CANCEL_REASON_UNSPECIFIED: CancelReason
CANCEL_REASON_CLIENT_DISCONNECTED: CancelReason
CANCEL_REASON_DEADLINE_EXCEEDED: CancelReason
CANCEL_REASON_ROUTE_REVOKED: CancelReason
CANCEL_REASON_GRANT_REVOKED: CancelReason
CANCEL_REASON_OWNERSHIP_CHANGED: CancelReason
CANCEL_REASON_BACKPRESSURE_OVERFLOW: CancelReason
PROXY_ERROR_CODE_UNSPECIFIED: ProxyErrorCode
PROXY_ERROR_CODE_UNAUTHORIZED_GRANT: ProxyErrorCode
PROXY_ERROR_CODE_ENDPOINT_NOT_FOUND: ProxyErrorCode
PROXY_ERROR_CODE_STALE_GENERATION: ProxyErrorCode
PROXY_ERROR_CODE_QUOTA_EXCEEDED: ProxyErrorCode
PROXY_ERROR_CODE_DIAL_TIMEOUT: ProxyErrorCode
PROXY_ERROR_CODE_UPSTREAM_UNREACHABLE: ProxyErrorCode
PROXY_ERROR_CODE_PROTOCOL_VIOLATION: ProxyErrorCode
PROXY_ERROR_CODE_STALE_OWNER: ProxyErrorCode
PROXY_ERROR_CODE_UNSUPPORTED_CAPABILITY: ProxyErrorCode

class Header(_message.Message):
    __slots__ = ("name", "value")
    NAME_FIELD_NUMBER: _ClassVar[int]
    VALUE_FIELD_NUMBER: _ClassVar[int]
    name: str
    value: bytes
    def __init__(self, name: _Optional[str] = ..., value: _Optional[bytes] = ...) -> None: ...

class Open(_message.Message):
    __slots__ = ("request_id", "route_id", "route_version", "endpoint_ref", "endpoint_generation", "node_epoch", "grant", "method", "relative_uri", "headers", "upgrade", "policy_version")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    ROUTE_ID_FIELD_NUMBER: _ClassVar[int]
    ROUTE_VERSION_FIELD_NUMBER: _ClassVar[int]
    ENDPOINT_REF_FIELD_NUMBER: _ClassVar[int]
    ENDPOINT_GENERATION_FIELD_NUMBER: _ClassVar[int]
    NODE_EPOCH_FIELD_NUMBER: _ClassVar[int]
    GRANT_FIELD_NUMBER: _ClassVar[int]
    METHOD_FIELD_NUMBER: _ClassVar[int]
    RELATIVE_URI_FIELD_NUMBER: _ClassVar[int]
    HEADERS_FIELD_NUMBER: _ClassVar[int]
    UPGRADE_FIELD_NUMBER: _ClassVar[int]
    POLICY_VERSION_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    route_id: str
    route_version: int
    endpoint_ref: str
    endpoint_generation: int
    node_epoch: str
    grant: bytes
    method: str
    relative_uri: str
    headers: _containers.RepeatedCompositeFieldContainer[Header]
    upgrade: bool
    policy_version: int
    def __init__(self, request_id: _Optional[str] = ..., route_id: _Optional[str] = ..., route_version: _Optional[int] = ..., endpoint_ref: _Optional[str] = ..., endpoint_generation: _Optional[int] = ..., node_epoch: _Optional[str] = ..., grant: _Optional[bytes] = ..., method: _Optional[str] = ..., relative_uri: _Optional[str] = ..., headers: _Optional[_Iterable[_Union[Header, _Mapping]]] = ..., upgrade: _Optional[bool] = ..., policy_version: _Optional[int] = ...) -> None: ...

class Ready(_message.Message):
    __slots__ = ("endpoint_generation",)
    ENDPOINT_GENERATION_FIELD_NUMBER: _ClassVar[int]
    endpoint_generation: int
    def __init__(self, endpoint_generation: _Optional[int] = ...) -> None: ...

class ResponseHead(_message.Message):
    __slots__ = ("status", "headers")
    STATUS_FIELD_NUMBER: _ClassVar[int]
    HEADERS_FIELD_NUMBER: _ClassVar[int]
    status: int
    headers: _containers.RepeatedCompositeFieldContainer[Header]
    def __init__(self, status: _Optional[int] = ..., headers: _Optional[_Iterable[_Union[Header, _Mapping]]] = ...) -> None: ...

class Data(_message.Message):
    __slots__ = ("payload",)
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    payload: bytes
    def __init__(self, payload: _Optional[bytes] = ...) -> None: ...

class Trailers(_message.Message):
    __slots__ = ("headers",)
    HEADERS_FIELD_NUMBER: _ClassVar[int]
    headers: _containers.RepeatedCompositeFieldContainer[Header]
    def __init__(self, headers: _Optional[_Iterable[_Union[Header, _Mapping]]] = ...) -> None: ...

class HalfClose(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class Cancel(_message.Message):
    __slots__ = ("reason",)
    REASON_FIELD_NUMBER: _ClassVar[int]
    reason: CancelReason
    def __init__(self, reason: _Optional[_Union[CancelReason, str]] = ...) -> None: ...

class Error(_message.Message):
    __slots__ = ("code", "request_id")
    CODE_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    code: ProxyErrorCode
    request_id: str
    def __init__(self, code: _Optional[_Union[ProxyErrorCode, str]] = ..., request_id: _Optional[str] = ...) -> None: ...

class Frame(_message.Message):
    __slots__ = ("open", "ready", "response_head", "data", "half_close", "cancel", "error", "trailers")
    OPEN_FIELD_NUMBER: _ClassVar[int]
    READY_FIELD_NUMBER: _ClassVar[int]
    RESPONSE_HEAD_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    HALF_CLOSE_FIELD_NUMBER: _ClassVar[int]
    CANCEL_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    TRAILERS_FIELD_NUMBER: _ClassVar[int]
    open: Open
    ready: Ready
    response_head: ResponseHead
    data: Data
    half_close: HalfClose
    cancel: Cancel
    error: Error
    trailers: Trailers
    def __init__(self, open: _Optional[_Union[Open, _Mapping]] = ..., ready: _Optional[_Union[Ready, _Mapping]] = ..., response_head: _Optional[_Union[ResponseHead, _Mapping]] = ..., data: _Optional[_Union[Data, _Mapping]] = ..., half_close: _Optional[_Union[HalfClose, _Mapping]] = ..., cancel: _Optional[_Union[Cancel, _Mapping]] = ..., error: _Optional[_Union[Error, _Mapping]] = ..., trailers: _Optional[_Union[Trailers, _Mapping]] = ...) -> None: ...
