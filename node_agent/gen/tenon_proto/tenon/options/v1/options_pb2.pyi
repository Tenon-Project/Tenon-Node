from google.protobuf import descriptor_pb2 as _descriptor_pb2
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from typing import ClassVar as _ClassVar, Optional as _Optional

DESCRIPTOR: _descriptor.FileDescriptor
SECURITY_FIELD_NUMBER: _ClassVar[int]
security: _descriptor.FieldDescriptor

class RpcSecurityRule(_message.Message):
    __slots__ = ("critical", "permission_code", "safe_flag", "default_timeout_ms", "audit_category")
    CRITICAL_FIELD_NUMBER: _ClassVar[int]
    PERMISSION_CODE_FIELD_NUMBER: _ClassVar[int]
    SAFE_FLAG_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_TIMEOUT_MS_FIELD_NUMBER: _ClassVar[int]
    AUDIT_CATEGORY_FIELD_NUMBER: _ClassVar[int]
    critical: bool
    permission_code: str
    safe_flag: str
    default_timeout_ms: int
    audit_category: str
    def __init__(self, critical: _Optional[bool] = ..., permission_code: _Optional[str] = ..., safe_flag: _Optional[str] = ..., default_timeout_ms: _Optional[int] = ..., audit_category: _Optional[str] = ...) -> None: ...
