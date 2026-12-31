from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class ProbeCapabilitiesRequest(_message.Message):
    __slots__ = ("refresh",)
    REFRESH_FIELD_NUMBER: _ClassVar[int]
    refresh: bool
    def __init__(self, refresh: _Optional[bool] = ...) -> None: ...

class ProbeCapabilitiesResponse(_message.Message):
    __slots__ = ("platform", "version", "distribution", "service_backend", "firewall_backend", "service_operations", "firewall_capabilities", "elevated", "restricted", "reasons", "detected_at")
    PLATFORM_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    DISTRIBUTION_FIELD_NUMBER: _ClassVar[int]
    SERVICE_BACKEND_FIELD_NUMBER: _ClassVar[int]
    FIREWALL_BACKEND_FIELD_NUMBER: _ClassVar[int]
    SERVICE_OPERATIONS_FIELD_NUMBER: _ClassVar[int]
    FIREWALL_CAPABILITIES_FIELD_NUMBER: _ClassVar[int]
    ELEVATED_FIELD_NUMBER: _ClassVar[int]
    RESTRICTED_FIELD_NUMBER: _ClassVar[int]
    REASONS_FIELD_NUMBER: _ClassVar[int]
    DETECTED_AT_FIELD_NUMBER: _ClassVar[int]
    platform: str
    version: str
    distribution: str
    service_backend: str
    firewall_backend: str
    service_operations: _containers.RepeatedScalarFieldContainer[str]
    firewall_capabilities: _containers.RepeatedScalarFieldContainer[str]
    elevated: bool
    restricted: bool
    reasons: _containers.RepeatedScalarFieldContainer[str]
    detected_at: int
    def __init__(self, platform: _Optional[str] = ..., version: _Optional[str] = ..., distribution: _Optional[str] = ..., service_backend: _Optional[str] = ..., firewall_backend: _Optional[str] = ..., service_operations: _Optional[_Iterable[str]] = ..., firewall_capabilities: _Optional[_Iterable[str]] = ..., elevated: _Optional[bool] = ..., restricted: _Optional[bool] = ..., reasons: _Optional[_Iterable[str]] = ..., detected_at: _Optional[int] = ...) -> None: ...

class FirewallRuleDraft(_message.Message):
    __slots__ = ("name", "direction", "action", "protocol", "source_addresses", "destination_addresses", "source_ports", "destination_ports", "interfaces", "address_family", "priority", "has_priority", "persistent", "description")
    NAME_FIELD_NUMBER: _ClassVar[int]
    DIRECTION_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    PROTOCOL_FIELD_NUMBER: _ClassVar[int]
    SOURCE_ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    DESTINATION_ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    SOURCE_PORTS_FIELD_NUMBER: _ClassVar[int]
    DESTINATION_PORTS_FIELD_NUMBER: _ClassVar[int]
    INTERFACES_FIELD_NUMBER: _ClassVar[int]
    ADDRESS_FAMILY_FIELD_NUMBER: _ClassVar[int]
    PRIORITY_FIELD_NUMBER: _ClassVar[int]
    HAS_PRIORITY_FIELD_NUMBER: _ClassVar[int]
    PERSISTENT_FIELD_NUMBER: _ClassVar[int]
    DESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    name: str
    direction: str
    action: str
    protocol: str
    source_addresses: _containers.RepeatedScalarFieldContainer[str]
    destination_addresses: _containers.RepeatedScalarFieldContainer[str]
    source_ports: _containers.RepeatedScalarFieldContainer[str]
    destination_ports: _containers.RepeatedScalarFieldContainer[str]
    interfaces: _containers.RepeatedScalarFieldContainer[str]
    address_family: str
    priority: int
    has_priority: bool
    persistent: bool
    description: str
    def __init__(self, name: _Optional[str] = ..., direction: _Optional[str] = ..., action: _Optional[str] = ..., protocol: _Optional[str] = ..., source_addresses: _Optional[_Iterable[str]] = ..., destination_addresses: _Optional[_Iterable[str]] = ..., source_ports: _Optional[_Iterable[str]] = ..., destination_ports: _Optional[_Iterable[str]] = ..., interfaces: _Optional[_Iterable[str]] = ..., address_family: _Optional[str] = ..., priority: _Optional[int] = ..., has_priority: _Optional[bool] = ..., persistent: _Optional[bool] = ..., description: _Optional[str] = ...) -> None: ...

class ManagementOperationRequest(_message.Message):
    __slots__ = ("request_id", "domain", "operation", "resource_id", "service_ids", "rule", "confirm_token", "preview_operation", "risk_approved")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    DOMAIN_FIELD_NUMBER: _ClassVar[int]
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    RESOURCE_ID_FIELD_NUMBER: _ClassVar[int]
    SERVICE_IDS_FIELD_NUMBER: _ClassVar[int]
    RULE_FIELD_NUMBER: _ClassVar[int]
    CONFIRM_TOKEN_FIELD_NUMBER: _ClassVar[int]
    PREVIEW_OPERATION_FIELD_NUMBER: _ClassVar[int]
    RISK_APPROVED_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    domain: str
    operation: str
    resource_id: str
    service_ids: _containers.RepeatedScalarFieldContainer[str]
    rule: FirewallRuleDraft
    confirm_token: str
    preview_operation: str
    risk_approved: bool
    def __init__(self, request_id: _Optional[str] = ..., domain: _Optional[str] = ..., operation: _Optional[str] = ..., resource_id: _Optional[str] = ..., service_ids: _Optional[_Iterable[str]] = ..., rule: _Optional[_Union[FirewallRuleDraft, _Mapping]] = ..., confirm_token: _Optional[str] = ..., preview_operation: _Optional[str] = ..., risk_approved: _Optional[bool] = ...) -> None: ...

class ManagementOperationResponse(_message.Message):
    __slots__ = ("request_id", "ok", "operation", "platform", "backend", "before", "after", "changes", "error_code", "message", "raw_error_summary", "rollback_performed", "rollback_ok", "has_rollback_ok", "duration_ms")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    PLATFORM_FIELD_NUMBER: _ClassVar[int]
    BACKEND_FIELD_NUMBER: _ClassVar[int]
    BEFORE_FIELD_NUMBER: _ClassVar[int]
    AFTER_FIELD_NUMBER: _ClassVar[int]
    CHANGES_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    RAW_ERROR_SUMMARY_FIELD_NUMBER: _ClassVar[int]
    ROLLBACK_PERFORMED_FIELD_NUMBER: _ClassVar[int]
    ROLLBACK_OK_FIELD_NUMBER: _ClassVar[int]
    HAS_ROLLBACK_OK_FIELD_NUMBER: _ClassVar[int]
    DURATION_MS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    operation: str
    platform: str
    backend: str
    before: _common_pb2.JsonFallback
    after: _common_pb2.JsonFallback
    changes: _common_pb2.JsonFallback
    error_code: str
    message: str
    raw_error_summary: str
    rollback_performed: bool
    rollback_ok: bool
    has_rollback_ok: bool
    duration_ms: int
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., operation: _Optional[str] = ..., platform: _Optional[str] = ..., backend: _Optional[str] = ..., before: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., after: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., changes: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., error_code: _Optional[str] = ..., message: _Optional[str] = ..., raw_error_summary: _Optional[str] = ..., rollback_performed: _Optional[bool] = ..., rollback_ok: _Optional[bool] = ..., has_rollback_ok: _Optional[bool] = ..., duration_ms: _Optional[int] = ...) -> None: ...

class QuerySystemUsersRequest(_message.Message):
    __slots__ = ("request_id", "source", "tags", "statuses", "include_usage", "page", "page_size")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    TAGS_FIELD_NUMBER: _ClassVar[int]
    STATUSES_FIELD_NUMBER: _ClassVar[int]
    INCLUDE_USAGE_FIELD_NUMBER: _ClassVar[int]
    PAGE_FIELD_NUMBER: _ClassVar[int]
    PAGE_SIZE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    source: str
    tags: _containers.RepeatedScalarFieldContainer[str]
    statuses: _containers.RepeatedScalarFieldContainer[str]
    include_usage: bool
    page: int
    page_size: int
    def __init__(self, request_id: _Optional[str] = ..., source: _Optional[str] = ..., tags: _Optional[_Iterable[str]] = ..., statuses: _Optional[_Iterable[str]] = ..., include_usage: _Optional[bool] = ..., page: _Optional[int] = ..., page_size: _Optional[int] = ...) -> None: ...

class SystemUserRecord(_message.Message):
    __slots__ = ("username", "uid", "gid", "group_name", "shell", "home", "extra_groups", "locked", "source", "kind", "tags", "owner_plugin_id", "external_key", "status", "quota_bytes", "quota_enforced", "quota_used_bytes", "has_quota_used_bytes", "active_refs", "active_workloads", "last_active_at", "has_last_active_at", "created_at", "has_created_at", "created_by", "note")
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    UID_FIELD_NUMBER: _ClassVar[int]
    GID_FIELD_NUMBER: _ClassVar[int]
    GROUP_NAME_FIELD_NUMBER: _ClassVar[int]
    SHELL_FIELD_NUMBER: _ClassVar[int]
    HOME_FIELD_NUMBER: _ClassVar[int]
    EXTRA_GROUPS_FIELD_NUMBER: _ClassVar[int]
    LOCKED_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    KIND_FIELD_NUMBER: _ClassVar[int]
    TAGS_FIELD_NUMBER: _ClassVar[int]
    OWNER_PLUGIN_ID_FIELD_NUMBER: _ClassVar[int]
    EXTERNAL_KEY_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    QUOTA_BYTES_FIELD_NUMBER: _ClassVar[int]
    QUOTA_ENFORCED_FIELD_NUMBER: _ClassVar[int]
    QUOTA_USED_BYTES_FIELD_NUMBER: _ClassVar[int]
    HAS_QUOTA_USED_BYTES_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_REFS_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_WORKLOADS_FIELD_NUMBER: _ClassVar[int]
    LAST_ACTIVE_AT_FIELD_NUMBER: _ClassVar[int]
    HAS_LAST_ACTIVE_AT_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    HAS_CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    CREATED_BY_FIELD_NUMBER: _ClassVar[int]
    NOTE_FIELD_NUMBER: _ClassVar[int]
    username: str
    uid: int
    gid: int
    group_name: str
    shell: str
    home: str
    extra_groups: _containers.RepeatedScalarFieldContainer[str]
    locked: bool
    source: str
    kind: str
    tags: _containers.RepeatedScalarFieldContainer[str]
    owner_plugin_id: str
    external_key: str
    status: str
    quota_bytes: int
    quota_enforced: bool
    quota_used_bytes: int
    has_quota_used_bytes: bool
    active_refs: int
    active_workloads: int
    last_active_at: float
    has_last_active_at: bool
    created_at: float
    has_created_at: bool
    created_by: str
    note: str
    def __init__(self, username: _Optional[str] = ..., uid: _Optional[int] = ..., gid: _Optional[int] = ..., group_name: _Optional[str] = ..., shell: _Optional[str] = ..., home: _Optional[str] = ..., extra_groups: _Optional[_Iterable[str]] = ..., locked: _Optional[bool] = ..., source: _Optional[str] = ..., kind: _Optional[str] = ..., tags: _Optional[_Iterable[str]] = ..., owner_plugin_id: _Optional[str] = ..., external_key: _Optional[str] = ..., status: _Optional[str] = ..., quota_bytes: _Optional[int] = ..., quota_enforced: _Optional[bool] = ..., quota_used_bytes: _Optional[int] = ..., has_quota_used_bytes: _Optional[bool] = ..., active_refs: _Optional[int] = ..., active_workloads: _Optional[int] = ..., last_active_at: _Optional[float] = ..., has_last_active_at: _Optional[bool] = ..., created_at: _Optional[float] = ..., has_created_at: _Optional[bool] = ..., created_by: _Optional[str] = ..., note: _Optional[str] = ...) -> None: ...

class QuerySystemUsersResponse(_message.Message):
    __slots__ = ("request_id", "ok", "users", "total", "page", "page_size", "quota_mode", "usage_scanned_at", "has_usage_scanned_at", "error_code", "message")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    USERS_FIELD_NUMBER: _ClassVar[int]
    TOTAL_FIELD_NUMBER: _ClassVar[int]
    PAGE_FIELD_NUMBER: _ClassVar[int]
    PAGE_SIZE_FIELD_NUMBER: _ClassVar[int]
    QUOTA_MODE_FIELD_NUMBER: _ClassVar[int]
    USAGE_SCANNED_AT_FIELD_NUMBER: _ClassVar[int]
    HAS_USAGE_SCANNED_AT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    users: _containers.RepeatedCompositeFieldContainer[SystemUserRecord]
    total: int
    page: int
    page_size: int
    quota_mode: str
    usage_scanned_at: float
    has_usage_scanned_at: bool
    error_code: str
    message: str
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., users: _Optional[_Iterable[_Union[SystemUserRecord, _Mapping]]] = ..., total: _Optional[int] = ..., page: _Optional[int] = ..., page_size: _Optional[int] = ..., quota_mode: _Optional[str] = ..., usage_scanned_at: _Optional[float] = ..., has_usage_scanned_at: _Optional[bool] = ..., error_code: _Optional[str] = ..., message: _Optional[str] = ...) -> None: ...

class UserCreateSpec(_message.Message):
    __slots__ = ("username", "shell", "extra_groups", "tags", "create_home", "note")
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    SHELL_FIELD_NUMBER: _ClassVar[int]
    EXTRA_GROUPS_FIELD_NUMBER: _ClassVar[int]
    TAGS_FIELD_NUMBER: _ClassVar[int]
    CREATE_HOME_FIELD_NUMBER: _ClassVar[int]
    NOTE_FIELD_NUMBER: _ClassVar[int]
    username: str
    shell: str
    extra_groups: _containers.RepeatedScalarFieldContainer[str]
    tags: _containers.RepeatedScalarFieldContainer[str]
    create_home: bool
    note: str
    def __init__(self, username: _Optional[str] = ..., shell: _Optional[str] = ..., extra_groups: _Optional[_Iterable[str]] = ..., tags: _Optional[_Iterable[str]] = ..., create_home: _Optional[bool] = ..., note: _Optional[str] = ...) -> None: ...

class UserUpdateSpec(_message.Message):
    __slots__ = ("username", "shell", "has_shell", "extra_groups", "has_extra_groups", "locked", "has_locked", "note", "has_note")
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    SHELL_FIELD_NUMBER: _ClassVar[int]
    HAS_SHELL_FIELD_NUMBER: _ClassVar[int]
    EXTRA_GROUPS_FIELD_NUMBER: _ClassVar[int]
    HAS_EXTRA_GROUPS_FIELD_NUMBER: _ClassVar[int]
    LOCKED_FIELD_NUMBER: _ClassVar[int]
    HAS_LOCKED_FIELD_NUMBER: _ClassVar[int]
    NOTE_FIELD_NUMBER: _ClassVar[int]
    HAS_NOTE_FIELD_NUMBER: _ClassVar[int]
    username: str
    shell: str
    has_shell: bool
    extra_groups: _containers.RepeatedScalarFieldContainer[str]
    has_extra_groups: bool
    locked: bool
    has_locked: bool
    note: str
    has_note: bool
    def __init__(self, username: _Optional[str] = ..., shell: _Optional[str] = ..., has_shell: _Optional[bool] = ..., extra_groups: _Optional[_Iterable[str]] = ..., has_extra_groups: _Optional[bool] = ..., locked: _Optional[bool] = ..., has_locked: _Optional[bool] = ..., note: _Optional[str] = ..., has_note: _Optional[bool] = ...) -> None: ...

class UserDeleteSpec(_message.Message):
    __slots__ = ("username", "remove_home")
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    REMOVE_HOME_FIELD_NUMBER: _ClassVar[int]
    username: str
    remove_home: bool
    def __init__(self, username: _Optional[str] = ..., remove_home: _Optional[bool] = ...) -> None: ...

class UserCleanupSpec(_message.Message):
    __slots__ = ("usernames", "force")
    USERNAMES_FIELD_NUMBER: _ClassVar[int]
    FORCE_FIELD_NUMBER: _ClassVar[int]
    usernames: _containers.RepeatedScalarFieldContainer[str]
    force: bool
    def __init__(self, usernames: _Optional[_Iterable[str]] = ..., force: _Optional[bool] = ...) -> None: ...

class ManageSystemUserRequest(_message.Message):
    __slots__ = ("request_id", "operation", "create", "update", "delete", "cleanup")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    CREATE_FIELD_NUMBER: _ClassVar[int]
    UPDATE_FIELD_NUMBER: _ClassVar[int]
    DELETE_FIELD_NUMBER: _ClassVar[int]
    CLEANUP_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    operation: str
    create: UserCreateSpec
    update: UserUpdateSpec
    delete: UserDeleteSpec
    cleanup: UserCleanupSpec
    def __init__(self, request_id: _Optional[str] = ..., operation: _Optional[str] = ..., create: _Optional[_Union[UserCreateSpec, _Mapping]] = ..., update: _Optional[_Union[UserUpdateSpec, _Mapping]] = ..., delete: _Optional[_Union[UserDeleteSpec, _Mapping]] = ..., cleanup: _Optional[_Union[UserCleanupSpec, _Mapping]] = ...) -> None: ...

class ManageSystemUserResponse(_message.Message):
    __slots__ = ("request_id", "ok", "operation", "target", "detail", "results", "error_code", "message", "duration_ms")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    TARGET_FIELD_NUMBER: _ClassVar[int]
    DETAIL_FIELD_NUMBER: _ClassVar[int]
    RESULTS_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    DURATION_MS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    operation: str
    target: str
    detail: _common_pb2.JsonFallback
    results: _containers.RepeatedCompositeFieldContainer[_common_pb2.JsonFallback]
    error_code: str
    message: str
    duration_ms: int
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., operation: _Optional[str] = ..., target: _Optional[str] = ..., detail: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., results: _Optional[_Iterable[_Union[_common_pb2.JsonFallback, _Mapping]]] = ..., error_code: _Optional[str] = ..., message: _Optional[str] = ..., duration_ms: _Optional[int] = ...) -> None: ...
