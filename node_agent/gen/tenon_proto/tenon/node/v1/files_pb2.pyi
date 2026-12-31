from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class FileListRequest(_message.Message):
    __slots__ = ("request_id", "path", "show_hidden")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    SHOW_HIDDEN_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    path: str
    show_hidden: bool
    def __init__(self, request_id: _Optional[str] = ..., path: _Optional[str] = ..., show_hidden: _Optional[bool] = ...) -> None: ...

class FileEntry(_message.Message):
    __slots__ = ("name", "path", "type", "size", "mode", "mtime", "is_symlink", "readable", "writable", "error")
    NAME_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    TYPE_FIELD_NUMBER: _ClassVar[int]
    SIZE_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    MTIME_FIELD_NUMBER: _ClassVar[int]
    IS_SYMLINK_FIELD_NUMBER: _ClassVar[int]
    READABLE_FIELD_NUMBER: _ClassVar[int]
    WRITABLE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    name: str
    path: str
    type: str
    size: int
    mode: str
    mtime: float
    is_symlink: bool
    readable: bool
    writable: bool
    error: str
    def __init__(self, name: _Optional[str] = ..., path: _Optional[str] = ..., type: _Optional[str] = ..., size: _Optional[int] = ..., mode: _Optional[str] = ..., mtime: _Optional[float] = ..., is_symlink: _Optional[bool] = ..., readable: _Optional[bool] = ..., writable: _Optional[bool] = ..., error: _Optional[str] = ...) -> None: ...

class FileListResponse(_message.Message):
    __slots__ = ("request_id", "ok", "error", "path", "parent", "entries")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    PARENT_FIELD_NUMBER: _ClassVar[int]
    ENTRIES_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    error: str
    path: str
    parent: str
    entries: _containers.RepeatedCompositeFieldContainer[FileEntry]
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., error: _Optional[str] = ..., path: _Optional[str] = ..., parent: _Optional[str] = ..., entries: _Optional[_Iterable[_Union[FileEntry, _Mapping]]] = ...) -> None: ...

class FileReadRequest(_message.Message):
    __slots__ = ("request_id", "path")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    path: str
    def __init__(self, request_id: _Optional[str] = ..., path: _Optional[str] = ...) -> None: ...

class FileReadResponse(_message.Message):
    __slots__ = ("request_id", "ok", "error", "path", "name", "size", "encoding", "binary", "content", "raw_bytes")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    SIZE_FIELD_NUMBER: _ClassVar[int]
    ENCODING_FIELD_NUMBER: _ClassVar[int]
    BINARY_FIELD_NUMBER: _ClassVar[int]
    CONTENT_FIELD_NUMBER: _ClassVar[int]
    RAW_BYTES_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    error: str
    path: str
    name: str
    size: int
    encoding: str
    binary: bool
    content: str
    raw_bytes: bytes
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., error: _Optional[str] = ..., path: _Optional[str] = ..., name: _Optional[str] = ..., size: _Optional[int] = ..., encoding: _Optional[str] = ..., binary: _Optional[bool] = ..., content: _Optional[str] = ..., raw_bytes: _Optional[bytes] = ...) -> None: ...

class FileWriteRequest(_message.Message):
    __slots__ = ("request_id", "path", "content", "encoding", "raw_bytes")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    CONTENT_FIELD_NUMBER: _ClassVar[int]
    ENCODING_FIELD_NUMBER: _ClassVar[int]
    RAW_BYTES_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    path: str
    content: str
    encoding: str
    raw_bytes: bytes
    def __init__(self, request_id: _Optional[str] = ..., path: _Optional[str] = ..., content: _Optional[str] = ..., encoding: _Optional[str] = ..., raw_bytes: _Optional[bytes] = ...) -> None: ...

class FileMkdirRequest(_message.Message):
    __slots__ = ("request_id", "path", "parents")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    PARENTS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    path: str
    parents: bool
    def __init__(self, request_id: _Optional[str] = ..., path: _Optional[str] = ..., parents: _Optional[bool] = ...) -> None: ...

class FileDeleteRequest(_message.Message):
    __slots__ = ("request_id", "path", "recursive")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    RECURSIVE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    path: str
    recursive: bool
    def __init__(self, request_id: _Optional[str] = ..., path: _Optional[str] = ..., recursive: _Optional[bool] = ...) -> None: ...

class FileRenameRequest(_message.Message):
    __slots__ = ("request_id", "path", "target_path")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    TARGET_PATH_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    path: str
    target_path: str
    def __init__(self, request_id: _Optional[str] = ..., path: _Optional[str] = ..., target_path: _Optional[str] = ...) -> None: ...

class FileChmodRequest(_message.Message):
    __slots__ = ("request_id", "path", "mode")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    path: str
    mode: str
    def __init__(self, request_id: _Optional[str] = ..., path: _Optional[str] = ..., mode: _Optional[str] = ...) -> None: ...

class FileUploadRequest(_message.Message):
    __slots__ = ("request_id", "target_dir", "path", "file_name", "download_url", "hash", "chunk_index", "total_chunks", "offset", "chunk_data", "is_last")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_DIR_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    FILE_NAME_FIELD_NUMBER: _ClassVar[int]
    DOWNLOAD_URL_FIELD_NUMBER: _ClassVar[int]
    HASH_FIELD_NUMBER: _ClassVar[int]
    CHUNK_INDEX_FIELD_NUMBER: _ClassVar[int]
    TOTAL_CHUNKS_FIELD_NUMBER: _ClassVar[int]
    OFFSET_FIELD_NUMBER: _ClassVar[int]
    CHUNK_DATA_FIELD_NUMBER: _ClassVar[int]
    IS_LAST_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    target_dir: str
    path: str
    file_name: str
    download_url: str
    hash: str
    chunk_index: int
    total_chunks: int
    offset: int
    chunk_data: bytes
    is_last: bool
    def __init__(self, request_id: _Optional[str] = ..., target_dir: _Optional[str] = ..., path: _Optional[str] = ..., file_name: _Optional[str] = ..., download_url: _Optional[str] = ..., hash: _Optional[str] = ..., chunk_index: _Optional[int] = ..., total_chunks: _Optional[int] = ..., offset: _Optional[int] = ..., chunk_data: _Optional[bytes] = ..., is_last: _Optional[bool] = ...) -> None: ...

class FileOperationResponse(_message.Message):
    __slots__ = ("request_id", "action", "ok", "error", "path", "target_path", "target_dir", "size", "mode")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    TARGET_PATH_FIELD_NUMBER: _ClassVar[int]
    TARGET_DIR_FIELD_NUMBER: _ClassVar[int]
    SIZE_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    action: str
    ok: bool
    error: str
    path: str
    target_path: str
    target_dir: str
    size: int
    mode: str
    def __init__(self, request_id: _Optional[str] = ..., action: _Optional[str] = ..., ok: _Optional[bool] = ..., error: _Optional[str] = ..., path: _Optional[str] = ..., target_path: _Optional[str] = ..., target_dir: _Optional[str] = ..., size: _Optional[int] = ..., mode: _Optional[str] = ...) -> None: ...

class DownloadFileItem(_message.Message):
    __slots__ = ("hash", "file_name")
    HASH_FIELD_NUMBER: _ClassVar[int]
    FILE_NAME_FIELD_NUMBER: _ClassVar[int]
    hash: str
    file_name: str
    def __init__(self, hash: _Optional[str] = ..., file_name: _Optional[str] = ...) -> None: ...

class DownloadTasksRequest(_message.Message):
    __slots__ = ("task", "save_path", "files")
    TASK_FIELD_NUMBER: _ClassVar[int]
    SAVE_PATH_FIELD_NUMBER: _ClassVar[int]
    FILES_FIELD_NUMBER: _ClassVar[int]
    task: str
    save_path: str
    files: _containers.RepeatedCompositeFieldContainer[DownloadFileItem]
    def __init__(self, task: _Optional[str] = ..., save_path: _Optional[str] = ..., files: _Optional[_Iterable[_Union[DownloadFileItem, _Mapping]]] = ...) -> None: ...

class DeployBundleRequest(_message.Message):
    __slots__ = ("task_uuid", "bundle_type", "manifest_url", "manifest_hash", "target_dir", "backup", "rollback_on_fail")
    TASK_UUID_FIELD_NUMBER: _ClassVar[int]
    BUNDLE_TYPE_FIELD_NUMBER: _ClassVar[int]
    MANIFEST_URL_FIELD_NUMBER: _ClassVar[int]
    MANIFEST_HASH_FIELD_NUMBER: _ClassVar[int]
    TARGET_DIR_FIELD_NUMBER: _ClassVar[int]
    BACKUP_FIELD_NUMBER: _ClassVar[int]
    ROLLBACK_ON_FAIL_FIELD_NUMBER: _ClassVar[int]
    task_uuid: str
    bundle_type: str
    manifest_url: str
    manifest_hash: str
    target_dir: str
    backup: bool
    rollback_on_fail: bool
    def __init__(self, task_uuid: _Optional[str] = ..., bundle_type: _Optional[str] = ..., manifest_url: _Optional[str] = ..., manifest_hash: _Optional[str] = ..., target_dir: _Optional[str] = ..., backup: _Optional[bool] = ..., rollback_on_fail: _Optional[bool] = ...) -> None: ...

class ArtifactUploadRequest(_message.Message):
    __slots__ = ("request_id", "local_path", "presigned_url", "presigned_headers", "max_size_bytes", "checksum_algo")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    LOCAL_PATH_FIELD_NUMBER: _ClassVar[int]
    PRESIGNED_URL_FIELD_NUMBER: _ClassVar[int]
    PRESIGNED_HEADERS_FIELD_NUMBER: _ClassVar[int]
    MAX_SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    CHECKSUM_ALGO_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    local_path: str
    presigned_url: str
    presigned_headers: _containers.RepeatedCompositeFieldContainer[_common_pb2.KeyValue]
    max_size_bytes: int
    checksum_algo: str
    def __init__(self, request_id: _Optional[str] = ..., local_path: _Optional[str] = ..., presigned_url: _Optional[str] = ..., presigned_headers: _Optional[_Iterable[_Union[_common_pb2.KeyValue, _Mapping]]] = ..., max_size_bytes: _Optional[int] = ..., checksum_algo: _Optional[str] = ...) -> None: ...

class ArtifactUploadResponse(_message.Message):
    __slots__ = ("request_id", "status", "checksum_hex", "size_bytes", "error", "completed_at")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    CHECKSUM_HEX_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    COMPLETED_AT_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    status: str
    checksum_hex: str
    size_bytes: int
    error: str
    completed_at: int
    def __init__(self, request_id: _Optional[str] = ..., status: _Optional[str] = ..., checksum_hex: _Optional[str] = ..., size_bytes: _Optional[int] = ..., error: _Optional[str] = ..., completed_at: _Optional[int] = ...) -> None: ...
