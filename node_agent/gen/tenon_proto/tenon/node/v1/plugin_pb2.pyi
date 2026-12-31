from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class PluginSyncBundleRequest(_message.Message):
    __slots__ = ("plugin_id", "version", "bundle_url", "sha256", "size_bytes", "archive_format", "sync_request_id", "signature_schema", "signature_scheme", "signing_key_id", "bundle_signature", "signature_issued_at", "signature_expires_at")
    PLUGIN_ID_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    BUNDLE_URL_FIELD_NUMBER: _ClassVar[int]
    SHA256_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    ARCHIVE_FORMAT_FIELD_NUMBER: _ClassVar[int]
    SYNC_REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_SCHEMA_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_SCHEME_FIELD_NUMBER: _ClassVar[int]
    SIGNING_KEY_ID_FIELD_NUMBER: _ClassVar[int]
    BUNDLE_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_ISSUED_AT_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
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
    def __init__(self, plugin_id: _Optional[str] = ..., version: _Optional[str] = ..., bundle_url: _Optional[str] = ..., sha256: _Optional[str] = ..., size_bytes: _Optional[int] = ..., archive_format: _Optional[str] = ..., sync_request_id: _Optional[str] = ..., signature_schema: _Optional[str] = ..., signature_scheme: _Optional[str] = ..., signing_key_id: _Optional[str] = ..., bundle_signature: _Optional[str] = ..., signature_issued_at: _Optional[int] = ..., signature_expires_at: _Optional[int] = ...) -> None: ...

class PluginSyncBundleResponse(_message.Message):
    __slots__ = ("plugin_id", "version", "sha256", "ok", "changed", "error", "sync_request_id")
    PLUGIN_ID_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    SHA256_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    CHANGED_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    SYNC_REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    plugin_id: str
    version: str
    sha256: str
    ok: bool
    changed: bool
    error: str
    sync_request_id: str
    def __init__(self, plugin_id: _Optional[str] = ..., version: _Optional[str] = ..., sha256: _Optional[str] = ..., ok: _Optional[bool] = ..., changed: _Optional[bool] = ..., error: _Optional[str] = ..., sync_request_id: _Optional[str] = ...) -> None: ...

class PluginUninstallBundleRequest(_message.Message):
    __slots__ = ("plugin_id", "remove_files", "remove_venv", "uninstall_request_id")
    PLUGIN_ID_FIELD_NUMBER: _ClassVar[int]
    REMOVE_FILES_FIELD_NUMBER: _ClassVar[int]
    REMOVE_VENV_FIELD_NUMBER: _ClassVar[int]
    UNINSTALL_REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    plugin_id: str
    remove_files: bool
    remove_venv: bool
    uninstall_request_id: str
    def __init__(self, plugin_id: _Optional[str] = ..., remove_files: _Optional[bool] = ..., remove_venv: _Optional[bool] = ..., uninstall_request_id: _Optional[str] = ...) -> None: ...

class PluginUninstallBundleResponse(_message.Message):
    __slots__ = ("plugin_id", "ok", "error", "uninstall_request_id")
    PLUGIN_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    UNINSTALL_REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    plugin_id: str
    ok: bool
    error: str
    uninstall_request_id: str
    def __init__(self, plugin_id: _Optional[str] = ..., ok: _Optional[bool] = ..., error: _Optional[str] = ..., uninstall_request_id: _Optional[str] = ...) -> None: ...

class PluginInvokeRequest(_message.Message):
    __slots__ = ("plugin_id", "action", "request_id", "payload_json", "payload", "timeout_seconds")
    PLUGIN_ID_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_JSON_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_SECONDS_FIELD_NUMBER: _ClassVar[int]
    plugin_id: str
    action: str
    request_id: str
    payload_json: bytes
    payload: _common_pb2.JsonFallback
    timeout_seconds: int
    def __init__(self, plugin_id: _Optional[str] = ..., action: _Optional[str] = ..., request_id: _Optional[str] = ..., payload_json: _Optional[bytes] = ..., payload: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., timeout_seconds: _Optional[int] = ...) -> None: ...

class PluginInvokeResponse(_message.Message):
    __slots__ = ("plugin_id", "action", "request_id", "ok", "result_json", "result", "error")
    PLUGIN_ID_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    RESULT_JSON_FIELD_NUMBER: _ClassVar[int]
    RESULT_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    plugin_id: str
    action: str
    request_id: str
    ok: bool
    result_json: bytes
    result: _common_pb2.JsonFallback
    error: str
    def __init__(self, plugin_id: _Optional[str] = ..., action: _Optional[str] = ..., request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., result_json: _Optional[bytes] = ..., result: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., error: _Optional[str] = ...) -> None: ...

class PluginInvokeStreamFrame(_message.Message):
    __slots__ = ("plugin_id", "action", "request_id", "frame_type", "payload_bytes", "end_of_stream", "error")
    PLUGIN_ID_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    FRAME_TYPE_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_BYTES_FIELD_NUMBER: _ClassVar[int]
    END_OF_STREAM_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    plugin_id: str
    action: str
    request_id: str
    frame_type: str
    payload_bytes: bytes
    end_of_stream: bool
    error: str
    def __init__(self, plugin_id: _Optional[str] = ..., action: _Optional[str] = ..., request_id: _Optional[str] = ..., frame_type: _Optional[str] = ..., payload_bytes: _Optional[bytes] = ..., end_of_stream: _Optional[bool] = ..., error: _Optional[str] = ...) -> None: ...
