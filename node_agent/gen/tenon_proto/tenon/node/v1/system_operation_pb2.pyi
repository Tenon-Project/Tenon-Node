from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class PowerOperationRequest(_message.Message):
    __slots__ = ("request_id", "operation")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    operation: str
    def __init__(self, request_id: _Optional[str] = ..., operation: _Optional[str] = ...) -> None: ...

class PowerOperationResponse(_message.Message):
    __slots__ = ("request_id", "status", "error_code", "error_message")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    status: str
    error_code: str
    error_message: str
    def __init__(self, request_id: _Optional[str] = ..., status: _Optional[str] = ..., error_code: _Optional[str] = ..., error_message: _Optional[str] = ...) -> None: ...

class ExecuteMaintenanceRequest(_message.Message):
    __slots__ = ("request_id", "operation", "packages", "update_ids", "query", "package_kind", "timeout_seconds", "ephemeral_repo")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    PACKAGES_FIELD_NUMBER: _ClassVar[int]
    UPDATE_IDS_FIELD_NUMBER: _ClassVar[int]
    QUERY_FIELD_NUMBER: _ClassVar[int]
    PACKAGE_KIND_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_SECONDS_FIELD_NUMBER: _ClassVar[int]
    EPHEMERAL_REPO_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    operation: str
    packages: _containers.RepeatedScalarFieldContainer[str]
    update_ids: _containers.RepeatedScalarFieldContainer[str]
    query: str
    package_kind: str
    timeout_seconds: int
    ephemeral_repo: ManagedRepoBundle
    def __init__(self, request_id: _Optional[str] = ..., operation: _Optional[str] = ..., packages: _Optional[_Iterable[str]] = ..., update_ids: _Optional[_Iterable[str]] = ..., query: _Optional[str] = ..., package_kind: _Optional[str] = ..., timeout_seconds: _Optional[int] = ..., ephemeral_repo: _Optional[_Union[ManagedRepoBundle, _Mapping]] = ...) -> None: ...

class ManagedRepoEntry(_message.Message):
    __slots__ = ("slug", "suites", "components", "public_key", "releasever", "basearch", "package_signature_required", "apk_paths", "apk_public_keys", "apk_os")
    class ApkPublicKeysEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    SLUG_FIELD_NUMBER: _ClassVar[int]
    SUITES_FIELD_NUMBER: _ClassVar[int]
    COMPONENTS_FIELD_NUMBER: _ClassVar[int]
    PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    RELEASEVER_FIELD_NUMBER: _ClassVar[int]
    BASEARCH_FIELD_NUMBER: _ClassVar[int]
    PACKAGE_SIGNATURE_REQUIRED_FIELD_NUMBER: _ClassVar[int]
    APK_PATHS_FIELD_NUMBER: _ClassVar[int]
    APK_PUBLIC_KEYS_FIELD_NUMBER: _ClassVar[int]
    APK_OS_FIELD_NUMBER: _ClassVar[int]
    slug: str
    suites: _containers.RepeatedScalarFieldContainer[str]
    components: _containers.RepeatedScalarFieldContainer[str]
    public_key: str
    releasever: str
    basearch: str
    package_signature_required: bool
    apk_paths: _containers.RepeatedScalarFieldContainer[str]
    apk_public_keys: _containers.ScalarMap[str, str]
    apk_os: str
    def __init__(self, slug: _Optional[str] = ..., suites: _Optional[_Iterable[str]] = ..., components: _Optional[_Iterable[str]] = ..., public_key: _Optional[str] = ..., releasever: _Optional[str] = ..., basearch: _Optional[str] = ..., package_signature_required: _Optional[bool] = ..., apk_paths: _Optional[_Iterable[str]] = ..., apk_public_keys: _Optional[_Mapping[str, str]] = ..., apk_os: _Optional[str] = ...) -> None: ...

class ManagedRepoBundle(_message.Message):
    __slots__ = ("origin", "format", "username", "password", "entries", "arch")
    ORIGIN_FIELD_NUMBER: _ClassVar[int]
    FORMAT_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    PASSWORD_FIELD_NUMBER: _ClassVar[int]
    ENTRIES_FIELD_NUMBER: _ClassVar[int]
    ARCH_FIELD_NUMBER: _ClassVar[int]
    origin: str
    format: str
    username: str
    password: str
    entries: _containers.RepeatedCompositeFieldContainer[ManagedRepoEntry]
    arch: str
    def __init__(self, origin: _Optional[str] = ..., format: _Optional[str] = ..., username: _Optional[str] = ..., password: _Optional[str] = ..., entries: _Optional[_Iterable[_Union[ManagedRepoEntry, _Mapping]]] = ..., arch: _Optional[str] = ...) -> None: ...

class ApplyManagedRepoRequest(_message.Message):
    __slots__ = ("request_id", "revision", "sources")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    REVISION_FIELD_NUMBER: _ClassVar[int]
    SOURCES_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    revision: int
    sources: ManagedRepoBundle
    def __init__(self, request_id: _Optional[str] = ..., revision: _Optional[int] = ..., sources: _Optional[_Union[ManagedRepoBundle, _Mapping]] = ...) -> None: ...

class RestoreManagedRepoRequest(_message.Message):
    __slots__ = ("request_id", "snapshot_id")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    snapshot_id: str
    def __init__(self, request_id: _Optional[str] = ..., snapshot_id: _Optional[str] = ...) -> None: ...

class GetManagedRepoStateRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class ManagedRepoState(_message.Message):
    __slots__ = ("state", "snapshot_id", "revision")
    STATE_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_ID_FIELD_NUMBER: _ClassVar[int]
    REVISION_FIELD_NUMBER: _ClassVar[int]
    state: str
    snapshot_id: str
    revision: int
    def __init__(self, state: _Optional[str] = ..., snapshot_id: _Optional[str] = ..., revision: _Optional[int] = ...) -> None: ...

class CancelMaintenanceRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class MaintenancePreviewTarget(_message.Message):
    __slots__ = ("resource_type", "resource_id", "labels")
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    RESOURCE_ID_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    resource_id: str
    labels: _containers.ScalarMap[str, str]
    def __init__(self, resource_type: _Optional[str] = ..., resource_id: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ...) -> None: ...

class PreviewMaintenanceExecuteRequest(_message.Message):
    __slots__ = ("request_id", "preview_id", "snapshot_sha256", "targets")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PREVIEW_ID_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_SHA256_FIELD_NUMBER: _ClassVar[int]
    TARGETS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    preview_id: str
    snapshot_sha256: str
    targets: _containers.RepeatedCompositeFieldContainer[MaintenancePreviewTarget]
    def __init__(self, request_id: _Optional[str] = ..., preview_id: _Optional[str] = ..., snapshot_sha256: _Optional[str] = ..., targets: _Optional[_Iterable[_Union[MaintenancePreviewTarget, _Mapping]]] = ...) -> None: ...

class MaintenancePreviewOutcomeItem(_message.Message):
    __slots__ = ("resource_type", "resource_id", "status", "reason")
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    RESOURCE_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    resource_id: str
    status: str
    reason: str
    def __init__(self, resource_type: _Optional[str] = ..., resource_id: _Optional[str] = ..., status: _Optional[str] = ..., reason: _Optional[str] = ...) -> None: ...

class MaintenancePreviewResultData(_message.Message):
    __slots__ = ("items", "actual_freed_bytes", "before_disk", "after_disk")
    class BeforeDiskEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: int
        def __init__(self, key: _Optional[str] = ..., value: _Optional[int] = ...) -> None: ...
    class AfterDiskEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: int
        def __init__(self, key: _Optional[str] = ..., value: _Optional[int] = ...) -> None: ...
    ITEMS_FIELD_NUMBER: _ClassVar[int]
    ACTUAL_FREED_BYTES_FIELD_NUMBER: _ClassVar[int]
    BEFORE_DISK_FIELD_NUMBER: _ClassVar[int]
    AFTER_DISK_FIELD_NUMBER: _ClassVar[int]
    items: _containers.RepeatedCompositeFieldContainer[MaintenancePreviewOutcomeItem]
    actual_freed_bytes: int
    before_disk: _containers.ScalarMap[str, int]
    after_disk: _containers.ScalarMap[str, int]
    def __init__(self, items: _Optional[_Iterable[_Union[MaintenancePreviewOutcomeItem, _Mapping]]] = ..., actual_freed_bytes: _Optional[int] = ..., before_disk: _Optional[_Mapping[str, int]] = ..., after_disk: _Optional[_Mapping[str, int]] = ...) -> None: ...

class PreviewMaintenanceExecuteResponse(_message.Message):
    __slots__ = ("request_id", "preview_id", "snapshot_sha256", "ok", "result", "error_code", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PREVIEW_ID_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_SHA256_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    RESULT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    preview_id: str
    snapshot_sha256: str
    ok: bool
    result: MaintenancePreviewResultData
    error_code: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., preview_id: _Optional[str] = ..., snapshot_sha256: _Optional[str] = ..., ok: _Optional[bool] = ..., result: _Optional[_Union[MaintenancePreviewResultData, _Mapping]] = ..., error_code: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...

class PreviewPackageCacheRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class PackageCacheSource(_message.Message):
    __slots__ = ("source_id", "package_manager", "category", "size_bytes", "truncated")
    SOURCE_ID_FIELD_NUMBER: _ClassVar[int]
    PACKAGE_MANAGER_FIELD_NUMBER: _ClassVar[int]
    CATEGORY_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    TRUNCATED_FIELD_NUMBER: _ClassVar[int]
    source_id: str
    package_manager: str
    category: str
    size_bytes: int
    truncated: bool
    def __init__(self, source_id: _Optional[str] = ..., package_manager: _Optional[str] = ..., category: _Optional[str] = ..., size_bytes: _Optional[int] = ..., truncated: _Optional[bool] = ...) -> None: ...

class PackageCachePreviewData(_message.Message):
    __slots__ = ("platform", "sources", "estimated_reclaimable_bytes", "snapshot_sha256")
    PLATFORM_FIELD_NUMBER: _ClassVar[int]
    SOURCES_FIELD_NUMBER: _ClassVar[int]
    ESTIMATED_RECLAIMABLE_BYTES_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_SHA256_FIELD_NUMBER: _ClassVar[int]
    platform: str
    sources: _containers.RepeatedCompositeFieldContainer[PackageCacheSource]
    estimated_reclaimable_bytes: int
    snapshot_sha256: str
    def __init__(self, platform: _Optional[str] = ..., sources: _Optional[_Iterable[_Union[PackageCacheSource, _Mapping]]] = ..., estimated_reclaimable_bytes: _Optional[int] = ..., snapshot_sha256: _Optional[str] = ...) -> None: ...

class PreviewPackageCacheResponse(_message.Message):
    __slots__ = ("request_id", "ok", "result", "error_code", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    RESULT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    result: PackageCachePreviewData
    error_code: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., result: _Optional[_Union[PackageCachePreviewData, _Mapping]] = ..., error_code: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...

class ExecutePackageCacheRequest(_message.Message):
    __slots__ = ("request_id", "preview_id", "snapshot_sha256", "package_manager")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PREVIEW_ID_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_SHA256_FIELD_NUMBER: _ClassVar[int]
    PACKAGE_MANAGER_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    preview_id: str
    snapshot_sha256: str
    package_manager: str
    def __init__(self, request_id: _Optional[str] = ..., preview_id: _Optional[str] = ..., snapshot_sha256: _Optional[str] = ..., package_manager: _Optional[str] = ...) -> None: ...

class PackageCacheExecutionData(_message.Message):
    __slots__ = ("actual_freed_bytes", "before_reclaimable_bytes", "after_reclaimable_bytes", "package_manager")
    ACTUAL_FREED_BYTES_FIELD_NUMBER: _ClassVar[int]
    BEFORE_RECLAIMABLE_BYTES_FIELD_NUMBER: _ClassVar[int]
    AFTER_RECLAIMABLE_BYTES_FIELD_NUMBER: _ClassVar[int]
    PACKAGE_MANAGER_FIELD_NUMBER: _ClassVar[int]
    actual_freed_bytes: int
    before_reclaimable_bytes: int
    after_reclaimable_bytes: int
    package_manager: str
    def __init__(self, actual_freed_bytes: _Optional[int] = ..., before_reclaimable_bytes: _Optional[int] = ..., after_reclaimable_bytes: _Optional[int] = ..., package_manager: _Optional[str] = ...) -> None: ...

class ExecutePackageCacheResponse(_message.Message):
    __slots__ = ("request_id", "preview_id", "snapshot_sha256", "ok", "result", "error_code", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    PREVIEW_ID_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_SHA256_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    RESULT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    preview_id: str
    snapshot_sha256: str
    ok: bool
    result: PackageCacheExecutionData
    error_code: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., preview_id: _Optional[str] = ..., snapshot_sha256: _Optional[str] = ..., ok: _Optional[bool] = ..., result: _Optional[_Union[PackageCacheExecutionData, _Mapping]] = ..., error_code: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...
