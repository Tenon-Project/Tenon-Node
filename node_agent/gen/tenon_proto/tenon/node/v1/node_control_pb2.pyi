from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.gateway.v1 import lifecycle_pb2 as _lifecycle_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class PushInitConfigRequest(_message.Message):
    __slots__ = ("init_config",)
    INIT_CONFIG_FIELD_NUMBER: _ClassVar[int]
    init_config: _lifecycle_pb2.NodeInitConfig
    def __init__(self, init_config: _Optional[_Union[_lifecycle_pb2.NodeInitConfig, _Mapping]] = ...) -> None: ...

class TriggerAgentUpgradeRequest(_message.Message):
    __slots__ = ("request_id", "version", "install_dir", "venv_dir", "service_name", "source_url", "source_sha256", "requirements_url", "requirements_sha256", "wheelhouse_url", "wheelhouse_sha256", "pip_session_token")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    INSTALL_DIR_FIELD_NUMBER: _ClassVar[int]
    VENV_DIR_FIELD_NUMBER: _ClassVar[int]
    SERVICE_NAME_FIELD_NUMBER: _ClassVar[int]
    SOURCE_URL_FIELD_NUMBER: _ClassVar[int]
    SOURCE_SHA256_FIELD_NUMBER: _ClassVar[int]
    REQUIREMENTS_URL_FIELD_NUMBER: _ClassVar[int]
    REQUIREMENTS_SHA256_FIELD_NUMBER: _ClassVar[int]
    WHEELHOUSE_URL_FIELD_NUMBER: _ClassVar[int]
    WHEELHOUSE_SHA256_FIELD_NUMBER: _ClassVar[int]
    PIP_SESSION_TOKEN_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    version: str
    install_dir: str
    venv_dir: str
    service_name: str
    source_url: str
    source_sha256: str
    requirements_url: str
    requirements_sha256: str
    wheelhouse_url: str
    wheelhouse_sha256: str
    pip_session_token: str
    def __init__(self, request_id: _Optional[str] = ..., version: _Optional[str] = ..., install_dir: _Optional[str] = ..., venv_dir: _Optional[str] = ..., service_name: _Optional[str] = ..., source_url: _Optional[str] = ..., source_sha256: _Optional[str] = ..., requirements_url: _Optional[str] = ..., requirements_sha256: _Optional[str] = ..., wheelhouse_url: _Optional[str] = ..., wheelhouse_sha256: _Optional[str] = ..., pip_session_token: _Optional[str] = ...) -> None: ...

class TriggerAgentUpgradeResponse(_message.Message):
    __slots__ = ("request_id", "status", "version", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    status: str
    version: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., status: _Optional[str] = ..., version: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...

class DisconnectNodeControlRequest(_message.Message):
    __slots__ = ("reason",)
    REASON_FIELD_NUMBER: _ClassVar[int]
    reason: str
    def __init__(self, reason: _Optional[str] = ...) -> None: ...

class PrepareRemoteDesktopRequest(_message.Message):
    __slots__ = ("session_id", "token", "protocol", "target_host", "target_port", "node_relay_url", "verify_url", "ttl")
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    TOKEN_FIELD_NUMBER: _ClassVar[int]
    PROTOCOL_FIELD_NUMBER: _ClassVar[int]
    TARGET_HOST_FIELD_NUMBER: _ClassVar[int]
    TARGET_PORT_FIELD_NUMBER: _ClassVar[int]
    NODE_RELAY_URL_FIELD_NUMBER: _ClassVar[int]
    VERIFY_URL_FIELD_NUMBER: _ClassVar[int]
    TTL_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    token: str
    protocol: str
    target_host: str
    target_port: int
    node_relay_url: str
    verify_url: str
    ttl: int
    def __init__(self, session_id: _Optional[str] = ..., token: _Optional[str] = ..., protocol: _Optional[str] = ..., target_host: _Optional[str] = ..., target_port: _Optional[int] = ..., node_relay_url: _Optional[str] = ..., verify_url: _Optional[str] = ..., ttl: _Optional[int] = ...) -> None: ...

class PrepareRemoteDesktopResponse(_message.Message):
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

class CloseRemoteDesktopRequest(_message.Message):
    __slots__ = ("session_id",)
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    def __init__(self, session_id: _Optional[str] = ...) -> None: ...
