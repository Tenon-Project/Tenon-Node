from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class TerminalCreateSession(_message.Message):
    __slots__ = ("index", "host", "port", "username", "password_encrypted", "cols", "rows", "allow_pivot")
    INDEX_FIELD_NUMBER: _ClassVar[int]
    HOST_FIELD_NUMBER: _ClassVar[int]
    PORT_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    PASSWORD_ENCRYPTED_FIELD_NUMBER: _ClassVar[int]
    COLS_FIELD_NUMBER: _ClassVar[int]
    ROWS_FIELD_NUMBER: _ClassVar[int]
    ALLOW_PIVOT_FIELD_NUMBER: _ClassVar[int]
    index: str
    host: str
    port: int
    username: str
    password_encrypted: str
    cols: int
    rows: int
    allow_pivot: bool
    def __init__(self, index: _Optional[str] = ..., host: _Optional[str] = ..., port: _Optional[int] = ..., username: _Optional[str] = ..., password_encrypted: _Optional[str] = ..., cols: _Optional[int] = ..., rows: _Optional[int] = ..., allow_pivot: bool = ...) -> None: ...

class TerminalInput(_message.Message):
    __slots__ = ("uuid", "data", "command")
    UUID_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    uuid: str
    data: bytes
    command: str
    def __init__(self, uuid: _Optional[str] = ..., data: _Optional[bytes] = ..., command: _Optional[str] = ...) -> None: ...

class TerminalResize(_message.Message):
    __slots__ = ("uuid", "cols", "rows")
    UUID_FIELD_NUMBER: _ClassVar[int]
    COLS_FIELD_NUMBER: _ClassVar[int]
    ROWS_FIELD_NUMBER: _ClassVar[int]
    uuid: str
    cols: int
    rows: int
    def __init__(self, uuid: _Optional[str] = ..., cols: _Optional[int] = ..., rows: _Optional[int] = ...) -> None: ...

class TerminalCloseSession(_message.Message):
    __slots__ = ("uuid",)
    UUID_FIELD_NUMBER: _ClassVar[int]
    uuid: str
    def __init__(self, uuid: _Optional[str] = ...) -> None: ...

class TerminalClientFrame(_message.Message):
    __slots__ = ("create_session", "input", "resize", "close_session")
    CREATE_SESSION_FIELD_NUMBER: _ClassVar[int]
    INPUT_FIELD_NUMBER: _ClassVar[int]
    RESIZE_FIELD_NUMBER: _ClassVar[int]
    CLOSE_SESSION_FIELD_NUMBER: _ClassVar[int]
    create_session: TerminalCreateSession
    input: TerminalInput
    resize: TerminalResize
    close_session: TerminalCloseSession
    def __init__(self, create_session: _Optional[_Union[TerminalCreateSession, _Mapping]] = ..., input: _Optional[_Union[TerminalInput, _Mapping]] = ..., resize: _Optional[_Union[TerminalResize, _Mapping]] = ..., close_session: _Optional[_Union[TerminalCloseSession, _Mapping]] = ...) -> None: ...

class TerminalSessionCreated(_message.Message):
    __slots__ = ("index", "uuid")
    INDEX_FIELD_NUMBER: _ClassVar[int]
    UUID_FIELD_NUMBER: _ClassVar[int]
    index: str
    uuid: str
    def __init__(self, index: _Optional[str] = ..., uuid: _Optional[str] = ...) -> None: ...

class TerminalOutput(_message.Message):
    __slots__ = ("uuid", "data", "output")
    UUID_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    OUTPUT_FIELD_NUMBER: _ClassVar[int]
    uuid: str
    data: bytes
    output: str
    def __init__(self, uuid: _Optional[str] = ..., data: _Optional[bytes] = ..., output: _Optional[str] = ...) -> None: ...

class TerminalLoginFailed(_message.Message):
    __slots__ = ("index", "reason")
    INDEX_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    index: str
    reason: str
    def __init__(self, index: _Optional[str] = ..., reason: _Optional[str] = ...) -> None: ...

class TerminalNotEnabled(_message.Message):
    __slots__ = ("index", "msg")
    INDEX_FIELD_NUMBER: _ClassVar[int]
    MSG_FIELD_NUMBER: _ClassVar[int]
    index: str
    msg: str
    def __init__(self, index: _Optional[str] = ..., msg: _Optional[str] = ...) -> None: ...

class TerminalSessionClosed(_message.Message):
    __slots__ = ("uuid", "reason")
    UUID_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    uuid: str
    reason: str
    def __init__(self, uuid: _Optional[str] = ..., reason: _Optional[str] = ...) -> None: ...

class TerminalServerFrame(_message.Message):
    __slots__ = ("session_created", "output", "login_failed", "not_enabled", "session_closed")
    SESSION_CREATED_FIELD_NUMBER: _ClassVar[int]
    OUTPUT_FIELD_NUMBER: _ClassVar[int]
    LOGIN_FAILED_FIELD_NUMBER: _ClassVar[int]
    NOT_ENABLED_FIELD_NUMBER: _ClassVar[int]
    SESSION_CLOSED_FIELD_NUMBER: _ClassVar[int]
    session_created: TerminalSessionCreated
    output: TerminalOutput
    login_failed: TerminalLoginFailed
    not_enabled: TerminalNotEnabled
    session_closed: TerminalSessionClosed
    def __init__(self, session_created: _Optional[_Union[TerminalSessionCreated, _Mapping]] = ..., output: _Optional[_Union[TerminalOutput, _Mapping]] = ..., login_failed: _Optional[_Union[TerminalLoginFailed, _Mapping]] = ..., not_enabled: _Optional[_Union[TerminalNotEnabled, _Mapping]] = ..., session_closed: _Optional[_Union[TerminalSessionClosed, _Mapping]] = ...) -> None: ...
