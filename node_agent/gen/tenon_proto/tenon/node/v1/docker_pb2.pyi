from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class DockerResultResponse(_message.Message):
    __slots__ = ("request_id", "resource", "operation", "ok", "error", "data", "error_code", "message")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    RESOURCE_FIELD_NUMBER: _ClassVar[int]
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    resource: str
    operation: str
    ok: bool
    error: str
    data: _common_pb2.JsonFallback
    error_code: str
    message: str
    def __init__(self, request_id: _Optional[str] = ..., resource: _Optional[str] = ..., operation: _Optional[str] = ..., ok: _Optional[bool] = ..., error: _Optional[str] = ..., data: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., error_code: _Optional[str] = ..., message: _Optional[str] = ...) -> None: ...

class DockerSystemDfRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class DockerSystemInfoRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class DockerSystemVersionRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class DockerStreamEventsRequest(_message.Message):
    __slots__ = ("request_id", "since", "until", "window", "limit", "filters")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    SINCE_FIELD_NUMBER: _ClassVar[int]
    UNTIL_FIELD_NUMBER: _ClassVar[int]
    WINDOW_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    FILTERS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    since: int
    until: int
    window: int
    limit: int
    filters: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., since: _Optional[int] = ..., until: _Optional[int] = ..., window: _Optional[int] = ..., limit: _Optional[int] = ..., filters: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class DockerEventFrame(_message.Message):
    __slots__ = ("request_id", "time", "type", "action", "raw_event")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    TIME_FIELD_NUMBER: _ClassVar[int]
    TYPE_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    RAW_EVENT_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    time: int
    type: str
    action: str
    raw_event: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., time: _Optional[int] = ..., type: _Optional[str] = ..., action: _Optional[str] = ..., raw_event: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class DockerImageListRequest(_message.Message):
    __slots__ = ("request_id", "all")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    ALL_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    all: bool
    def __init__(self, request_id: _Optional[str] = ..., all: _Optional[bool] = ...) -> None: ...

class DockerImageSummary(_message.Message):
    __slots__ = ("id", "short_id", "tags", "labels", "created", "size", "virtual_size", "architecture", "os")
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    ID_FIELD_NUMBER: _ClassVar[int]
    SHORT_ID_FIELD_NUMBER: _ClassVar[int]
    TAGS_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    CREATED_FIELD_NUMBER: _ClassVar[int]
    SIZE_FIELD_NUMBER: _ClassVar[int]
    VIRTUAL_SIZE_FIELD_NUMBER: _ClassVar[int]
    ARCHITECTURE_FIELD_NUMBER: _ClassVar[int]
    OS_FIELD_NUMBER: _ClassVar[int]
    id: str
    short_id: str
    tags: _containers.RepeatedScalarFieldContainer[str]
    labels: _containers.ScalarMap[str, str]
    created: str
    size: int
    virtual_size: int
    architecture: str
    os: str
    def __init__(self, id: _Optional[str] = ..., short_id: _Optional[str] = ..., tags: _Optional[_Iterable[str]] = ..., labels: _Optional[_Mapping[str, str]] = ..., created: _Optional[str] = ..., size: _Optional[int] = ..., virtual_size: _Optional[int] = ..., architecture: _Optional[str] = ..., os: _Optional[str] = ...) -> None: ...

class DockerImageListResponse(_message.Message):
    __slots__ = ("request_id", "ok", "error", "images")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    IMAGES_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    error: str
    images: _containers.RepeatedCompositeFieldContainer[DockerImageSummary]
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., error: _Optional[str] = ..., images: _Optional[_Iterable[_Union[DockerImageSummary, _Mapping]]] = ...) -> None: ...

class DockerImageInspectRequest(_message.Message):
    __slots__ = ("request_id", "image")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    IMAGE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    image: str
    def __init__(self, request_id: _Optional[str] = ..., image: _Optional[str] = ...) -> None: ...

class DockerImageHistoryRequest(_message.Message):
    __slots__ = ("request_id", "image")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    IMAGE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    image: str
    def __init__(self, request_id: _Optional[str] = ..., image: _Optional[str] = ...) -> None: ...

class DockerImagePullRequest(_message.Message):
    __slots__ = ("request_id", "repository", "tag", "registry_auth", "registry_account_id")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    REPOSITORY_FIELD_NUMBER: _ClassVar[int]
    TAG_FIELD_NUMBER: _ClassVar[int]
    REGISTRY_AUTH_FIELD_NUMBER: _ClassVar[int]
    REGISTRY_ACCOUNT_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    repository: str
    tag: str
    registry_auth: _common_pb2.RegistryAuth
    registry_account_id: int
    def __init__(self, request_id: _Optional[str] = ..., repository: _Optional[str] = ..., tag: _Optional[str] = ..., registry_auth: _Optional[_Union[_common_pb2.RegistryAuth, _Mapping]] = ..., registry_account_id: _Optional[int] = ...) -> None: ...

class DockerRegistryLogin(_message.Message):
    __slots__ = ("server", "username", "password")
    SERVER_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    PASSWORD_FIELD_NUMBER: _ClassVar[int]
    server: str
    username: str
    password: str
    def __init__(self, server: _Optional[str] = ..., username: _Optional[str] = ..., password: _Optional[str] = ...) -> None: ...

class DockerImageBuildRequest(_message.Message):
    __slots__ = ("request_id", "context_url", "dockerfile", "image", "repository", "tag", "timeout", "ephemeral", "push", "registry_login")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    CONTEXT_URL_FIELD_NUMBER: _ClassVar[int]
    DOCKERFILE_FIELD_NUMBER: _ClassVar[int]
    IMAGE_FIELD_NUMBER: _ClassVar[int]
    REPOSITORY_FIELD_NUMBER: _ClassVar[int]
    TAG_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_FIELD_NUMBER: _ClassVar[int]
    EPHEMERAL_FIELD_NUMBER: _ClassVar[int]
    PUSH_FIELD_NUMBER: _ClassVar[int]
    REGISTRY_LOGIN_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    context_url: str
    dockerfile: str
    image: str
    repository: str
    tag: str
    timeout: int
    ephemeral: bool
    push: bool
    registry_login: DockerRegistryLogin
    def __init__(self, request_id: _Optional[str] = ..., context_url: _Optional[str] = ..., dockerfile: _Optional[str] = ..., image: _Optional[str] = ..., repository: _Optional[str] = ..., tag: _Optional[str] = ..., timeout: _Optional[int] = ..., ephemeral: _Optional[bool] = ..., push: _Optional[bool] = ..., registry_login: _Optional[_Union[DockerRegistryLogin, _Mapping]] = ...) -> None: ...

class DockerImageRemoveRequest(_message.Message):
    __slots__ = ("request_id", "image", "force", "noprune")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    IMAGE_FIELD_NUMBER: _ClassVar[int]
    FORCE_FIELD_NUMBER: _ClassVar[int]
    NOPRUNE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    image: str
    force: bool
    noprune: bool
    def __init__(self, request_id: _Optional[str] = ..., image: _Optional[str] = ..., force: _Optional[bool] = ..., noprune: _Optional[bool] = ...) -> None: ...

class DockerImageTagRequest(_message.Message):
    __slots__ = ("request_id", "image", "repository", "tag", "force")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    IMAGE_FIELD_NUMBER: _ClassVar[int]
    REPOSITORY_FIELD_NUMBER: _ClassVar[int]
    TAG_FIELD_NUMBER: _ClassVar[int]
    FORCE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    image: str
    repository: str
    tag: str
    force: bool
    def __init__(self, request_id: _Optional[str] = ..., image: _Optional[str] = ..., repository: _Optional[str] = ..., tag: _Optional[str] = ..., force: _Optional[bool] = ...) -> None: ...

class DockerPruneRequest(_message.Message):
    __slots__ = ("request_id", "filters")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    FILTERS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    filters: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., filters: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class DockerContainerListRequest(_message.Message):
    __slots__ = ("request_id", "all", "filters")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    ALL_FIELD_NUMBER: _ClassVar[int]
    FILTERS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    all: bool
    filters: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., all: _Optional[bool] = ..., filters: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class DockerContainerSummary(_message.Message):
    __slots__ = ("id", "short_id", "name", "image", "image_id", "status", "labels", "created", "started_at", "finished_at", "exit_code", "restart_count", "ports", "networks")
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    ID_FIELD_NUMBER: _ClassVar[int]
    SHORT_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    IMAGE_FIELD_NUMBER: _ClassVar[int]
    IMAGE_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    CREATED_FIELD_NUMBER: _ClassVar[int]
    STARTED_AT_FIELD_NUMBER: _ClassVar[int]
    FINISHED_AT_FIELD_NUMBER: _ClassVar[int]
    EXIT_CODE_FIELD_NUMBER: _ClassVar[int]
    RESTART_COUNT_FIELD_NUMBER: _ClassVar[int]
    PORTS_FIELD_NUMBER: _ClassVar[int]
    NETWORKS_FIELD_NUMBER: _ClassVar[int]
    id: str
    short_id: str
    name: str
    image: str
    image_id: str
    status: str
    labels: _containers.ScalarMap[str, str]
    created: str
    started_at: str
    finished_at: str
    exit_code: int
    restart_count: int
    ports: _common_pb2.JsonFallback
    networks: _common_pb2.JsonFallback
    def __init__(self, id: _Optional[str] = ..., short_id: _Optional[str] = ..., name: _Optional[str] = ..., image: _Optional[str] = ..., image_id: _Optional[str] = ..., status: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ..., created: _Optional[str] = ..., started_at: _Optional[str] = ..., finished_at: _Optional[str] = ..., exit_code: _Optional[int] = ..., restart_count: _Optional[int] = ..., ports: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., networks: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class DockerContainerListResponse(_message.Message):
    __slots__ = ("request_id", "ok", "error", "containers")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    CONTAINERS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    error: str
    containers: _containers.RepeatedCompositeFieldContainer[DockerContainerSummary]
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., error: _Optional[str] = ..., containers: _Optional[_Iterable[_Union[DockerContainerSummary, _Mapping]]] = ...) -> None: ...

class DockerContainerIdRequest(_message.Message):
    __slots__ = ("request_id", "container")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    CONTAINER_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    container: str
    def __init__(self, request_id: _Optional[str] = ..., container: _Optional[str] = ...) -> None: ...

class DockerContainerStatsRequest(_message.Message):
    __slots__ = ("request_id", "container", "batch", "all", "running_only", "limit", "filters")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    CONTAINER_FIELD_NUMBER: _ClassVar[int]
    BATCH_FIELD_NUMBER: _ClassVar[int]
    ALL_FIELD_NUMBER: _ClassVar[int]
    RUNNING_ONLY_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    FILTERS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    container: str
    batch: bool
    all: bool
    running_only: bool
    limit: int
    filters: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., container: _Optional[str] = ..., batch: _Optional[bool] = ..., all: _Optional[bool] = ..., running_only: _Optional[bool] = ..., limit: _Optional[int] = ..., filters: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class DockerContainerLogsRequest(_message.Message):
    __slots__ = ("request_id", "container", "stdout", "stderr", "tail", "timestamps", "follow", "stdout_offset", "stderr_offset", "stream", "since_offset", "encoding")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    CONTAINER_FIELD_NUMBER: _ClassVar[int]
    STDOUT_FIELD_NUMBER: _ClassVar[int]
    STDERR_FIELD_NUMBER: _ClassVar[int]
    TAIL_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMPS_FIELD_NUMBER: _ClassVar[int]
    FOLLOW_FIELD_NUMBER: _ClassVar[int]
    STDOUT_OFFSET_FIELD_NUMBER: _ClassVar[int]
    STDERR_OFFSET_FIELD_NUMBER: _ClassVar[int]
    STREAM_FIELD_NUMBER: _ClassVar[int]
    SINCE_OFFSET_FIELD_NUMBER: _ClassVar[int]
    ENCODING_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    container: str
    stdout: bool
    stderr: bool
    tail: int
    timestamps: bool
    follow: bool
    stdout_offset: int
    stderr_offset: int
    stream: str
    since_offset: int
    encoding: str
    def __init__(self, request_id: _Optional[str] = ..., container: _Optional[str] = ..., stdout: _Optional[bool] = ..., stderr: _Optional[bool] = ..., tail: _Optional[int] = ..., timestamps: _Optional[bool] = ..., follow: _Optional[bool] = ..., stdout_offset: _Optional[int] = ..., stderr_offset: _Optional[int] = ..., stream: _Optional[str] = ..., since_offset: _Optional[int] = ..., encoding: _Optional[str] = ...) -> None: ...

class DockerContainerLogChunk(_message.Message):
    __slots__ = ("request_id", "stream", "data", "text", "stdout_has_more", "stderr_has_more", "eof")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    STREAM_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    TEXT_FIELD_NUMBER: _ClassVar[int]
    STDOUT_HAS_MORE_FIELD_NUMBER: _ClassVar[int]
    STDERR_HAS_MORE_FIELD_NUMBER: _ClassVar[int]
    EOF_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    stream: str
    data: bytes
    text: str
    stdout_has_more: bool
    stderr_has_more: bool
    eof: bool
    def __init__(self, request_id: _Optional[str] = ..., stream: _Optional[str] = ..., data: _Optional[bytes] = ..., text: _Optional[str] = ..., stdout_has_more: _Optional[bool] = ..., stderr_has_more: _Optional[bool] = ..., eof: _Optional[bool] = ...) -> None: ...

class DockerMountSpec(_message.Message):
    __slots__ = ("type", "source", "target", "mode")
    TYPE_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    TARGET_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    type: str
    source: str
    target: str
    mode: str
    def __init__(self, type: _Optional[str] = ..., source: _Optional[str] = ..., target: _Optional[str] = ..., mode: _Optional[str] = ...) -> None: ...

class ManagedWorkspaceSpec(_message.Message):
    __slots__ = ("workspace_id", "writable_directories")
    WORKSPACE_ID_FIELD_NUMBER: _ClassVar[int]
    WRITABLE_DIRECTORIES_FIELD_NUMBER: _ClassVar[int]
    workspace_id: str
    writable_directories: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, workspace_id: _Optional[str] = ..., writable_directories: _Optional[_Iterable[str]] = ...) -> None: ...

class CodeRepoRef(_message.Message):
    __slots__ = ("snapshot_id", "object_key", "content_hash", "archive_format", "commit_sha", "presigned_url")
    SNAPSHOT_ID_FIELD_NUMBER: _ClassVar[int]
    OBJECT_KEY_FIELD_NUMBER: _ClassVar[int]
    CONTENT_HASH_FIELD_NUMBER: _ClassVar[int]
    ARCHIVE_FORMAT_FIELD_NUMBER: _ClassVar[int]
    COMMIT_SHA_FIELD_NUMBER: _ClassVar[int]
    PRESIGNED_URL_FIELD_NUMBER: _ClassVar[int]
    snapshot_id: str
    object_key: str
    content_hash: str
    archive_format: str
    commit_sha: str
    presigned_url: str
    def __init__(self, snapshot_id: _Optional[str] = ..., object_key: _Optional[str] = ..., content_hash: _Optional[str] = ..., archive_format: _Optional[str] = ..., commit_sha: _Optional[str] = ..., presigned_url: _Optional[str] = ...) -> None: ...

class DatasetFileRef(_message.Message):
    __slots__ = ("path", "sha256", "size_bytes", "presigned_url")
    PATH_FIELD_NUMBER: _ClassVar[int]
    SHA256_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    PRESIGNED_URL_FIELD_NUMBER: _ClassVar[int]
    path: str
    sha256: str
    size_bytes: int
    presigned_url: str
    def __init__(self, path: _Optional[str] = ..., sha256: _Optional[str] = ..., size_bytes: _Optional[int] = ..., presigned_url: _Optional[str] = ...) -> None: ...

class DatasetVolumeRef(_message.Message):
    __slots__ = ("volume_index", "object_key_hint", "size_bytes", "sha256", "presigned_url")
    VOLUME_INDEX_FIELD_NUMBER: _ClassVar[int]
    OBJECT_KEY_HINT_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    SHA256_FIELD_NUMBER: _ClassVar[int]
    PRESIGNED_URL_FIELD_NUMBER: _ClassVar[int]
    volume_index: int
    object_key_hint: str
    size_bytes: int
    sha256: str
    presigned_url: str
    def __init__(self, volume_index: _Optional[int] = ..., object_key_hint: _Optional[str] = ..., size_bytes: _Optional[int] = ..., sha256: _Optional[str] = ..., presigned_url: _Optional[str] = ...) -> None: ...

class DatasetVersionRef(_message.Message):
    __slots__ = ("version_id", "content_hash", "archive_format", "files", "volumes")
    VERSION_ID_FIELD_NUMBER: _ClassVar[int]
    CONTENT_HASH_FIELD_NUMBER: _ClassVar[int]
    ARCHIVE_FORMAT_FIELD_NUMBER: _ClassVar[int]
    FILES_FIELD_NUMBER: _ClassVar[int]
    VOLUMES_FIELD_NUMBER: _ClassVar[int]
    version_id: str
    content_hash: str
    archive_format: str
    files: _containers.RepeatedCompositeFieldContainer[DatasetFileRef]
    volumes: _containers.RepeatedCompositeFieldContainer[DatasetVolumeRef]
    def __init__(self, version_id: _Optional[str] = ..., content_hash: _Optional[str] = ..., archive_format: _Optional[str] = ..., files: _Optional[_Iterable[_Union[DatasetFileRef, _Mapping]]] = ..., volumes: _Optional[_Iterable[_Union[DatasetVolumeRef, _Mapping]]] = ...) -> None: ...

class WorkloadInputFileRef(_message.Message):
    __slots__ = ("path", "size_bytes", "sha256", "presigned_url")
    PATH_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    SHA256_FIELD_NUMBER: _ClassVar[int]
    PRESIGNED_URL_FIELD_NUMBER: _ClassVar[int]
    path: str
    size_bytes: int
    sha256: str
    presigned_url: str
    def __init__(self, path: _Optional[str] = ..., size_bytes: _Optional[int] = ..., sha256: _Optional[str] = ..., presigned_url: _Optional[str] = ...) -> None: ...

class DockerContainerCreateRequest(_message.Message):
    __slots__ = ("request_id", "image", "name", "command", "command_str", "hostname", "user", "detach", "environment", "ports", "volumes", "mounts", "network", "working_dir", "entrypoint", "labels", "restart_policy", "mem_limit", "cpu_shares", "cpu_limit", "nano_cpus", "gpus", "privileged", "tty", "stdin_open", "auto_remove", "cap_drop", "security_opt", "read_only", "pids_limit", "pull_missing", "registry_auth", "registry_account_id", "managed_workspace", "code_repo_ref", "dataset_version_refs", "input_file_refs", "options")
    class EnvironmentEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    IMAGE_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    COMMAND_STR_FIELD_NUMBER: _ClassVar[int]
    HOSTNAME_FIELD_NUMBER: _ClassVar[int]
    USER_FIELD_NUMBER: _ClassVar[int]
    DETACH_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_FIELD_NUMBER: _ClassVar[int]
    PORTS_FIELD_NUMBER: _ClassVar[int]
    VOLUMES_FIELD_NUMBER: _ClassVar[int]
    MOUNTS_FIELD_NUMBER: _ClassVar[int]
    NETWORK_FIELD_NUMBER: _ClassVar[int]
    WORKING_DIR_FIELD_NUMBER: _ClassVar[int]
    ENTRYPOINT_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    RESTART_POLICY_FIELD_NUMBER: _ClassVar[int]
    MEM_LIMIT_FIELD_NUMBER: _ClassVar[int]
    CPU_SHARES_FIELD_NUMBER: _ClassVar[int]
    CPU_LIMIT_FIELD_NUMBER: _ClassVar[int]
    NANO_CPUS_FIELD_NUMBER: _ClassVar[int]
    GPUS_FIELD_NUMBER: _ClassVar[int]
    PRIVILEGED_FIELD_NUMBER: _ClassVar[int]
    TTY_FIELD_NUMBER: _ClassVar[int]
    STDIN_OPEN_FIELD_NUMBER: _ClassVar[int]
    AUTO_REMOVE_FIELD_NUMBER: _ClassVar[int]
    CAP_DROP_FIELD_NUMBER: _ClassVar[int]
    SECURITY_OPT_FIELD_NUMBER: _ClassVar[int]
    READ_ONLY_FIELD_NUMBER: _ClassVar[int]
    PIDS_LIMIT_FIELD_NUMBER: _ClassVar[int]
    PULL_MISSING_FIELD_NUMBER: _ClassVar[int]
    REGISTRY_AUTH_FIELD_NUMBER: _ClassVar[int]
    REGISTRY_ACCOUNT_ID_FIELD_NUMBER: _ClassVar[int]
    MANAGED_WORKSPACE_FIELD_NUMBER: _ClassVar[int]
    CODE_REPO_REF_FIELD_NUMBER: _ClassVar[int]
    DATASET_VERSION_REFS_FIELD_NUMBER: _ClassVar[int]
    INPUT_FILE_REFS_FIELD_NUMBER: _ClassVar[int]
    OPTIONS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    image: str
    name: str
    command: _containers.RepeatedScalarFieldContainer[str]
    command_str: str
    hostname: str
    user: str
    detach: bool
    environment: _containers.ScalarMap[str, str]
    ports: _common_pb2.JsonFallback
    volumes: _common_pb2.JsonFallback
    mounts: _containers.RepeatedCompositeFieldContainer[DockerMountSpec]
    network: str
    working_dir: str
    entrypoint: _containers.RepeatedScalarFieldContainer[str]
    labels: _containers.ScalarMap[str, str]
    restart_policy: _common_pb2.JsonFallback
    mem_limit: str
    cpu_shares: int
    cpu_limit: float
    nano_cpus: int
    gpus: str
    privileged: bool
    tty: bool
    stdin_open: bool
    auto_remove: bool
    cap_drop: _containers.RepeatedScalarFieldContainer[str]
    security_opt: _containers.RepeatedScalarFieldContainer[str]
    read_only: bool
    pids_limit: int
    pull_missing: bool
    registry_auth: _common_pb2.RegistryAuth
    registry_account_id: int
    managed_workspace: ManagedWorkspaceSpec
    code_repo_ref: CodeRepoRef
    dataset_version_refs: _containers.RepeatedCompositeFieldContainer[DatasetVersionRef]
    input_file_refs: _containers.RepeatedCompositeFieldContainer[WorkloadInputFileRef]
    options: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., image: _Optional[str] = ..., name: _Optional[str] = ..., command: _Optional[_Iterable[str]] = ..., command_str: _Optional[str] = ..., hostname: _Optional[str] = ..., user: _Optional[str] = ..., detach: _Optional[bool] = ..., environment: _Optional[_Mapping[str, str]] = ..., ports: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., volumes: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., mounts: _Optional[_Iterable[_Union[DockerMountSpec, _Mapping]]] = ..., network: _Optional[str] = ..., working_dir: _Optional[str] = ..., entrypoint: _Optional[_Iterable[str]] = ..., labels: _Optional[_Mapping[str, str]] = ..., restart_policy: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., mem_limit: _Optional[str] = ..., cpu_shares: _Optional[int] = ..., cpu_limit: _Optional[float] = ..., nano_cpus: _Optional[int] = ..., gpus: _Optional[str] = ..., privileged: _Optional[bool] = ..., tty: _Optional[bool] = ..., stdin_open: _Optional[bool] = ..., auto_remove: _Optional[bool] = ..., cap_drop: _Optional[_Iterable[str]] = ..., security_opt: _Optional[_Iterable[str]] = ..., read_only: _Optional[bool] = ..., pids_limit: _Optional[int] = ..., pull_missing: _Optional[bool] = ..., registry_auth: _Optional[_Union[_common_pb2.RegistryAuth, _Mapping]] = ..., registry_account_id: _Optional[int] = ..., managed_workspace: _Optional[_Union[ManagedWorkspaceSpec, _Mapping]] = ..., code_repo_ref: _Optional[_Union[CodeRepoRef, _Mapping]] = ..., dataset_version_refs: _Optional[_Iterable[_Union[DatasetVersionRef, _Mapping]]] = ..., input_file_refs: _Optional[_Iterable[_Union[WorkloadInputFileRef, _Mapping]]] = ..., options: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class DockerContainerTimeoutRequest(_message.Message):
    __slots__ = ("request_id", "container", "timeout")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    CONTAINER_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    container: str
    timeout: int
    def __init__(self, request_id: _Optional[str] = ..., container: _Optional[str] = ..., timeout: _Optional[int] = ...) -> None: ...

class DockerContainerKillRequest(_message.Message):
    __slots__ = ("request_id", "container", "signal")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    CONTAINER_FIELD_NUMBER: _ClassVar[int]
    SIGNAL_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    container: str
    signal: str
    def __init__(self, request_id: _Optional[str] = ..., container: _Optional[str] = ..., signal: _Optional[str] = ...) -> None: ...

class DockerContainerRemoveRequest(_message.Message):
    __slots__ = ("request_id", "container", "force", "volumes")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    CONTAINER_FIELD_NUMBER: _ClassVar[int]
    FORCE_FIELD_NUMBER: _ClassVar[int]
    VOLUMES_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    container: str
    force: bool
    volumes: bool
    def __init__(self, request_id: _Optional[str] = ..., container: _Optional[str] = ..., force: _Optional[bool] = ..., volumes: _Optional[bool] = ...) -> None: ...

class DockerContainerRenameRequest(_message.Message):
    __slots__ = ("request_id", "container", "new_name")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    CONTAINER_FIELD_NUMBER: _ClassVar[int]
    NEW_NAME_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    container: str
    new_name: str
    def __init__(self, request_id: _Optional[str] = ..., container: _Optional[str] = ..., new_name: _Optional[str] = ...) -> None: ...

class DockerContainerUpdateRequest(_message.Message):
    __slots__ = ("request_id", "container", "update")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    CONTAINER_FIELD_NUMBER: _ClassVar[int]
    UPDATE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    container: str
    update: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., container: _Optional[str] = ..., update: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class DockerContainerExecRequest(_message.Message):
    __slots__ = ("request_id", "container", "command", "command_str", "tty", "privileged", "user", "workdir", "environment")
    class EnvironmentEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    CONTAINER_FIELD_NUMBER: _ClassVar[int]
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    COMMAND_STR_FIELD_NUMBER: _ClassVar[int]
    TTY_FIELD_NUMBER: _ClassVar[int]
    PRIVILEGED_FIELD_NUMBER: _ClassVar[int]
    USER_FIELD_NUMBER: _ClassVar[int]
    WORKDIR_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    container: str
    command: _containers.RepeatedScalarFieldContainer[str]
    command_str: str
    tty: bool
    privileged: bool
    user: str
    workdir: str
    environment: _containers.ScalarMap[str, str]
    def __init__(self, request_id: _Optional[str] = ..., container: _Optional[str] = ..., command: _Optional[_Iterable[str]] = ..., command_str: _Optional[str] = ..., tty: _Optional[bool] = ..., privileged: _Optional[bool] = ..., user: _Optional[str] = ..., workdir: _Optional[str] = ..., environment: _Optional[_Mapping[str, str]] = ...) -> None: ...

class DockerNetworkListRequest(_message.Message):
    __slots__ = ("request_id", "filters")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    FILTERS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    filters: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., filters: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class DockerNetworkSummary(_message.Message):
    __slots__ = ("id", "short_id", "name", "driver", "scope", "containers", "labels")
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    ID_FIELD_NUMBER: _ClassVar[int]
    SHORT_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    DRIVER_FIELD_NUMBER: _ClassVar[int]
    SCOPE_FIELD_NUMBER: _ClassVar[int]
    CONTAINERS_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    id: str
    short_id: str
    name: str
    driver: str
    scope: str
    containers: _common_pb2.JsonFallback
    labels: _containers.ScalarMap[str, str]
    def __init__(self, id: _Optional[str] = ..., short_id: _Optional[str] = ..., name: _Optional[str] = ..., driver: _Optional[str] = ..., scope: _Optional[str] = ..., containers: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., labels: _Optional[_Mapping[str, str]] = ...) -> None: ...

class DockerNetworkListResponse(_message.Message):
    __slots__ = ("request_id", "ok", "error", "networks")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    NETWORKS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    error: str
    networks: _containers.RepeatedCompositeFieldContainer[DockerNetworkSummary]
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., error: _Optional[str] = ..., networks: _Optional[_Iterable[_Union[DockerNetworkSummary, _Mapping]]] = ...) -> None: ...

class DockerNetworkIdRequest(_message.Message):
    __slots__ = ("request_id", "network")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    network: str
    def __init__(self, request_id: _Optional[str] = ..., network: _Optional[str] = ...) -> None: ...

class DockerNetworkCreateRequest(_message.Message):
    __slots__ = ("request_id", "name", "options")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    OPTIONS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    name: str
    options: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., name: _Optional[str] = ..., options: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class DockerNetworkConnectRequest(_message.Message):
    __slots__ = ("request_id", "network", "container", "options")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_FIELD_NUMBER: _ClassVar[int]
    CONTAINER_FIELD_NUMBER: _ClassVar[int]
    OPTIONS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    network: str
    container: str
    options: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., network: _Optional[str] = ..., container: _Optional[str] = ..., options: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class DockerNetworkDisconnectRequest(_message.Message):
    __slots__ = ("request_id", "network", "container", "force")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_FIELD_NUMBER: _ClassVar[int]
    CONTAINER_FIELD_NUMBER: _ClassVar[int]
    FORCE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    network: str
    container: str
    force: bool
    def __init__(self, request_id: _Optional[str] = ..., network: _Optional[str] = ..., container: _Optional[str] = ..., force: _Optional[bool] = ...) -> None: ...

class DockerVolumeListRequest(_message.Message):
    __slots__ = ("request_id", "filters")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    FILTERS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    filters: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., filters: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class DockerVolumeSummary(_message.Message):
    __slots__ = ("name", "driver", "mountpoint", "labels", "scope", "created_at")
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    NAME_FIELD_NUMBER: _ClassVar[int]
    DRIVER_FIELD_NUMBER: _ClassVar[int]
    MOUNTPOINT_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    SCOPE_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    name: str
    driver: str
    mountpoint: str
    labels: _containers.ScalarMap[str, str]
    scope: str
    created_at: str
    def __init__(self, name: _Optional[str] = ..., driver: _Optional[str] = ..., mountpoint: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ..., scope: _Optional[str] = ..., created_at: _Optional[str] = ...) -> None: ...

class DockerVolumeListResponse(_message.Message):
    __slots__ = ("request_id", "ok", "error", "volumes")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    VOLUMES_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    error: str
    volumes: _containers.RepeatedCompositeFieldContainer[DockerVolumeSummary]
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., error: _Optional[str] = ..., volumes: _Optional[_Iterable[_Union[DockerVolumeSummary, _Mapping]]] = ...) -> None: ...

class DockerVolumeIdRequest(_message.Message):
    __slots__ = ("request_id", "volume")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    VOLUME_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    volume: str
    def __init__(self, request_id: _Optional[str] = ..., volume: _Optional[str] = ...) -> None: ...

class DockerVolumeCreateRequest(_message.Message):
    __slots__ = ("request_id", "name", "driver", "driver_opts", "labels")
    class DriverOptsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    DRIVER_FIELD_NUMBER: _ClassVar[int]
    DRIVER_OPTS_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    name: str
    driver: str
    driver_opts: _containers.ScalarMap[str, str]
    labels: _containers.ScalarMap[str, str]
    def __init__(self, request_id: _Optional[str] = ..., name: _Optional[str] = ..., driver: _Optional[str] = ..., driver_opts: _Optional[_Mapping[str, str]] = ..., labels: _Optional[_Mapping[str, str]] = ...) -> None: ...

class DockerVolumeRemoveRequest(_message.Message):
    __slots__ = ("request_id", "volume", "force")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    VOLUME_FIELD_NUMBER: _ClassVar[int]
    FORCE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    volume: str
    force: bool
    def __init__(self, request_id: _Optional[str] = ..., volume: _Optional[str] = ..., force: _Optional[bool] = ...) -> None: ...

class DockerComposeListRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class DockerComposeProjectRequest(_message.Message):
    __slots__ = ("request_id", "project")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PROJECT_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    project: str
    def __init__(self, request_id: _Optional[str] = ..., project: _Optional[str] = ...) -> None: ...

class DockerComposeLogsRequest(_message.Message):
    __slots__ = ("request_id", "project", "tail", "service")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PROJECT_FIELD_NUMBER: _ClassVar[int]
    TAIL_FIELD_NUMBER: _ClassVar[int]
    SERVICE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    project: str
    tail: int
    service: str
    def __init__(self, request_id: _Optional[str] = ..., project: _Optional[str] = ..., tail: _Optional[int] = ..., service: _Optional[str] = ...) -> None: ...

class DockerComposeSaveRequest(_message.Message):
    __slots__ = ("request_id", "project", "content")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PROJECT_FIELD_NUMBER: _ClassVar[int]
    CONTENT_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    project: str
    content: str
    def __init__(self, request_id: _Optional[str] = ..., project: _Optional[str] = ..., content: _Optional[str] = ...) -> None: ...

class DockerComposeUpRequest(_message.Message):
    __slots__ = ("request_id", "project", "build")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PROJECT_FIELD_NUMBER: _ClassVar[int]
    BUILD_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    project: str
    build: bool
    def __init__(self, request_id: _Optional[str] = ..., project: _Optional[str] = ..., build: _Optional[bool] = ...) -> None: ...

class DockerComposeDownRequest(_message.Message):
    __slots__ = ("request_id", "project", "volumes")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PROJECT_FIELD_NUMBER: _ClassVar[int]
    VOLUMES_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    project: str
    volumes: bool
    def __init__(self, request_id: _Optional[str] = ..., project: _Optional[str] = ..., volumes: _Optional[bool] = ...) -> None: ...

class DockerComposeServiceOpRequest(_message.Message):
    __slots__ = ("request_id", "project", "service")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PROJECT_FIELD_NUMBER: _ClassVar[int]
    SERVICE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    project: str
    service: str
    def __init__(self, request_id: _Optional[str] = ..., project: _Optional[str] = ..., service: _Optional[str] = ...) -> None: ...

class DockerComposeDeleteRequest(_message.Message):
    __slots__ = ("request_id", "project", "down")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PROJECT_FIELD_NUMBER: _ClassVar[int]
    DOWN_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    project: str
    down: bool
    def __init__(self, request_id: _Optional[str] = ..., project: _Optional[str] = ..., down: _Optional[bool] = ...) -> None: ...

class DockerConfigGetRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class DockerDaemonConfigRequest(_message.Message):
    __slots__ = ("request_id", "daemon_json", "config")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    DAEMON_JSON_FIELD_NUMBER: _ClassVar[int]
    CONFIG_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    daemon_json: str
    config: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., daemon_json: _Optional[str] = ..., config: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class DockerConfigActionRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class DockerRegistrySyncRequest(_message.Message):
    __slots__ = ("request_id", "accounts")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    ACCOUNTS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    accounts: _containers.RepeatedCompositeFieldContainer[_common_pb2.RegistryAuth]
    def __init__(self, request_id: _Optional[str] = ..., accounts: _Optional[_Iterable[_Union[_common_pb2.RegistryAuth, _Mapping]]] = ...) -> None: ...

class DockerWorkspaceCollectFileSpec(_message.Message):
    __slots__ = ("path", "presigned_url", "presigned_headers", "max_size_bytes", "checksum_algo")
    PATH_FIELD_NUMBER: _ClassVar[int]
    PRESIGNED_URL_FIELD_NUMBER: _ClassVar[int]
    PRESIGNED_HEADERS_FIELD_NUMBER: _ClassVar[int]
    MAX_SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    CHECKSUM_ALGO_FIELD_NUMBER: _ClassVar[int]
    path: str
    presigned_url: str
    presigned_headers: _containers.RepeatedCompositeFieldContainer[_common_pb2.KeyValue]
    max_size_bytes: int
    checksum_algo: str
    def __init__(self, path: _Optional[str] = ..., presigned_url: _Optional[str] = ..., presigned_headers: _Optional[_Iterable[_Union[_common_pb2.KeyValue, _Mapping]]] = ..., max_size_bytes: _Optional[int] = ..., checksum_algo: _Optional[str] = ...) -> None: ...

class DockerWorkspaceCollectRequest(_message.Message):
    __slots__ = ("request_id", "workspace_id", "directory", "files")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    WORKSPACE_ID_FIELD_NUMBER: _ClassVar[int]
    DIRECTORY_FIELD_NUMBER: _ClassVar[int]
    FILES_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    workspace_id: str
    directory: str
    files: _containers.RepeatedCompositeFieldContainer[DockerWorkspaceCollectFileSpec]
    def __init__(self, request_id: _Optional[str] = ..., workspace_id: _Optional[str] = ..., directory: _Optional[str] = ..., files: _Optional[_Iterable[_Union[DockerWorkspaceCollectFileSpec, _Mapping]]] = ...) -> None: ...

class DockerWorkspaceRemoveRequest(_message.Message):
    __slots__ = ("request_id", "workspace_id")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    WORKSPACE_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    workspace_id: str
    def __init__(self, request_id: _Optional[str] = ..., workspace_id: _Optional[str] = ...) -> None: ...

class DockerBuilderPruneRequest(_message.Message):
    __slots__ = ("request_id", "keep_storage_gb")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    KEEP_STORAGE_GB_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    keep_storage_gb: int
    def __init__(self, request_id: _Optional[str] = ..., keep_storage_gb: _Optional[int] = ...) -> None: ...
