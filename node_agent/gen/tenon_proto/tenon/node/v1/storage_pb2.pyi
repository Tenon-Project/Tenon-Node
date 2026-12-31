from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class CollectStorageInventoryRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class StorageHealthOperationPayload(_message.Message):
    __slots__ = ("device_fingerprints",)
    DEVICE_FINGERPRINTS_FIELD_NUMBER: _ClassVar[int]
    device_fingerprints: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, device_fingerprints: _Optional[_Iterable[str]] = ...) -> None: ...

class MountDevicePayload(_message.Message):
    __slots__ = ("device_fingerprint", "mount_point", "read_only")
    DEVICE_FINGERPRINT_FIELD_NUMBER: _ClassVar[int]
    MOUNT_POINT_FIELD_NUMBER: _ClassVar[int]
    READ_ONLY_FIELD_NUMBER: _ClassVar[int]
    device_fingerprint: str
    mount_point: str
    read_only: bool
    def __init__(self, device_fingerprint: _Optional[str] = ..., mount_point: _Optional[str] = ..., read_only: _Optional[bool] = ...) -> None: ...

class UnmountDevicePayload(_message.Message):
    __slots__ = ("mount_point",)
    MOUNT_POINT_FIELD_NUMBER: _ClassVar[int]
    mount_point: str
    def __init__(self, mount_point: _Optional[str] = ...) -> None: ...

class ConnectSmbPayload(_message.Message):
    __slots__ = ("share", "mount_point", "credential_ref", "read_only", "domain", "username")
    SHARE_FIELD_NUMBER: _ClassVar[int]
    MOUNT_POINT_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_REF_FIELD_NUMBER: _ClassVar[int]
    READ_ONLY_FIELD_NUMBER: _ClassVar[int]
    DOMAIN_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    share: str
    mount_point: str
    credential_ref: str
    read_only: bool
    domain: str
    username: str
    def __init__(self, share: _Optional[str] = ..., mount_point: _Optional[str] = ..., credential_ref: _Optional[str] = ..., read_only: _Optional[bool] = ..., domain: _Optional[str] = ..., username: _Optional[str] = ...) -> None: ...

class ConnectNfsPayload(_message.Message):
    __slots__ = ("server", "export_path", "mount_point", "credential_ref", "read_only")
    SERVER_FIELD_NUMBER: _ClassVar[int]
    EXPORT_PATH_FIELD_NUMBER: _ClassVar[int]
    MOUNT_POINT_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_REF_FIELD_NUMBER: _ClassVar[int]
    READ_ONLY_FIELD_NUMBER: _ClassVar[int]
    server: str
    export_path: str
    mount_point: str
    credential_ref: str
    read_only: bool
    def __init__(self, server: _Optional[str] = ..., export_path: _Optional[str] = ..., mount_point: _Optional[str] = ..., credential_ref: _Optional[str] = ..., read_only: _Optional[bool] = ...) -> None: ...

class ConnectIscsiPayload(_message.Message):
    __slots__ = ("portal", "target_iqn", "mount_point", "credential_ref", "read_only")
    PORTAL_FIELD_NUMBER: _ClassVar[int]
    TARGET_IQN_FIELD_NUMBER: _ClassVar[int]
    MOUNT_POINT_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_REF_FIELD_NUMBER: _ClassVar[int]
    READ_ONLY_FIELD_NUMBER: _ClassVar[int]
    portal: str
    target_iqn: str
    mount_point: str
    credential_ref: str
    read_only: bool
    def __init__(self, portal: _Optional[str] = ..., target_iqn: _Optional[str] = ..., mount_point: _Optional[str] = ..., credential_ref: _Optional[str] = ..., read_only: _Optional[bool] = ...) -> None: ...

class DisconnectNetworkMountPayload(_message.Message):
    __slots__ = ("mount_point",)
    MOUNT_POINT_FIELD_NUMBER: _ClassVar[int]
    mount_point: str
    def __init__(self, mount_point: _Optional[str] = ...) -> None: ...

class CreatePartitionPayload(_message.Message):
    __slots__ = ("device_fingerprint", "size_bytes", "label", "partition_table", "confirmation")
    DEVICE_FINGERPRINT_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    LABEL_FIELD_NUMBER: _ClassVar[int]
    PARTITION_TABLE_FIELD_NUMBER: _ClassVar[int]
    CONFIRMATION_FIELD_NUMBER: _ClassVar[int]
    device_fingerprint: str
    size_bytes: int
    label: str
    partition_table: str
    confirmation: str
    def __init__(self, device_fingerprint: _Optional[str] = ..., size_bytes: _Optional[int] = ..., label: _Optional[str] = ..., partition_table: _Optional[str] = ..., confirmation: _Optional[str] = ...) -> None: ...

class DeletePartitionPayload(_message.Message):
    __slots__ = ("device_fingerprint", "partition_number", "confirmation")
    DEVICE_FINGERPRINT_FIELD_NUMBER: _ClassVar[int]
    PARTITION_NUMBER_FIELD_NUMBER: _ClassVar[int]
    CONFIRMATION_FIELD_NUMBER: _ClassVar[int]
    device_fingerprint: str
    partition_number: int
    confirmation: str
    def __init__(self, device_fingerprint: _Optional[str] = ..., partition_number: _Optional[int] = ..., confirmation: _Optional[str] = ...) -> None: ...

class FormatDevicePayload(_message.Message):
    __slots__ = ("device_fingerprint", "filesystem", "label", "confirmation")
    DEVICE_FINGERPRINT_FIELD_NUMBER: _ClassVar[int]
    FILESYSTEM_FIELD_NUMBER: _ClassVar[int]
    LABEL_FIELD_NUMBER: _ClassVar[int]
    CONFIRMATION_FIELD_NUMBER: _ClassVar[int]
    device_fingerprint: str
    filesystem: str
    label: str
    confirmation: str
    def __init__(self, device_fingerprint: _Optional[str] = ..., filesystem: _Optional[str] = ..., label: _Optional[str] = ..., confirmation: _Optional[str] = ...) -> None: ...

class CreateRaidPayload(_message.Message):
    __slots__ = ("device_fingerprints", "level", "name", "confirmation", "resolved_unique_id")
    DEVICE_FINGERPRINTS_FIELD_NUMBER: _ClassVar[int]
    LEVEL_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    CONFIRMATION_FIELD_NUMBER: _ClassVar[int]
    RESOLVED_UNIQUE_ID_FIELD_NUMBER: _ClassVar[int]
    device_fingerprints: _containers.RepeatedScalarFieldContainer[str]
    level: str
    name: str
    confirmation: str
    resolved_unique_id: str
    def __init__(self, device_fingerprints: _Optional[_Iterable[str]] = ..., level: _Optional[str] = ..., name: _Optional[str] = ..., confirmation: _Optional[str] = ..., resolved_unique_id: _Optional[str] = ...) -> None: ...

class DestroyRaidPayload(_message.Message):
    __slots__ = ("name", "confirmation", "resolved_unique_id")
    NAME_FIELD_NUMBER: _ClassVar[int]
    CONFIRMATION_FIELD_NUMBER: _ClassVar[int]
    RESOLVED_UNIQUE_ID_FIELD_NUMBER: _ClassVar[int]
    name: str
    confirmation: str
    resolved_unique_id: str
    def __init__(self, name: _Optional[str] = ..., confirmation: _Optional[str] = ..., resolved_unique_id: _Optional[str] = ...) -> None: ...

class CreateZpoolPayload(_message.Message):
    __slots__ = ("device_fingerprints", "name", "raid_level", "confirmation", "resolved_unique_id")
    DEVICE_FINGERPRINTS_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    RAID_LEVEL_FIELD_NUMBER: _ClassVar[int]
    CONFIRMATION_FIELD_NUMBER: _ClassVar[int]
    RESOLVED_UNIQUE_ID_FIELD_NUMBER: _ClassVar[int]
    device_fingerprints: _containers.RepeatedScalarFieldContainer[str]
    name: str
    raid_level: str
    confirmation: str
    resolved_unique_id: str
    def __init__(self, device_fingerprints: _Optional[_Iterable[str]] = ..., name: _Optional[str] = ..., raid_level: _Optional[str] = ..., confirmation: _Optional[str] = ..., resolved_unique_id: _Optional[str] = ...) -> None: ...

class DestroyZpoolPayload(_message.Message):
    __slots__ = ("name", "confirmation", "resolved_unique_id")
    NAME_FIELD_NUMBER: _ClassVar[int]
    CONFIRMATION_FIELD_NUMBER: _ClassVar[int]
    RESOLVED_UNIQUE_ID_FIELD_NUMBER: _ClassVar[int]
    name: str
    confirmation: str
    resolved_unique_id: str
    def __init__(self, name: _Optional[str] = ..., confirmation: _Optional[str] = ..., resolved_unique_id: _Optional[str] = ...) -> None: ...

class ExecuteStorageOperationRequest(_message.Message):
    __slots__ = ("request_id", "operation", "tier", "health", "mount_device", "unmount_device", "connect_smb", "connect_nfs", "connect_iscsi", "disconnect_network_mount", "create_partition", "delete_partition", "format_device", "create_raid", "destroy_raid", "create_zpool", "destroy_zpool", "raw_payload")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    TIER_FIELD_NUMBER: _ClassVar[int]
    HEALTH_FIELD_NUMBER: _ClassVar[int]
    MOUNT_DEVICE_FIELD_NUMBER: _ClassVar[int]
    UNMOUNT_DEVICE_FIELD_NUMBER: _ClassVar[int]
    CONNECT_SMB_FIELD_NUMBER: _ClassVar[int]
    CONNECT_NFS_FIELD_NUMBER: _ClassVar[int]
    CONNECT_ISCSI_FIELD_NUMBER: _ClassVar[int]
    DISCONNECT_NETWORK_MOUNT_FIELD_NUMBER: _ClassVar[int]
    CREATE_PARTITION_FIELD_NUMBER: _ClassVar[int]
    DELETE_PARTITION_FIELD_NUMBER: _ClassVar[int]
    FORMAT_DEVICE_FIELD_NUMBER: _ClassVar[int]
    CREATE_RAID_FIELD_NUMBER: _ClassVar[int]
    DESTROY_RAID_FIELD_NUMBER: _ClassVar[int]
    CREATE_ZPOOL_FIELD_NUMBER: _ClassVar[int]
    DESTROY_ZPOOL_FIELD_NUMBER: _ClassVar[int]
    RAW_PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    operation: str
    tier: str
    health: StorageHealthOperationPayload
    mount_device: MountDevicePayload
    unmount_device: UnmountDevicePayload
    connect_smb: ConnectSmbPayload
    connect_nfs: ConnectNfsPayload
    connect_iscsi: ConnectIscsiPayload
    disconnect_network_mount: DisconnectNetworkMountPayload
    create_partition: CreatePartitionPayload
    delete_partition: DeletePartitionPayload
    format_device: FormatDevicePayload
    create_raid: CreateRaidPayload
    destroy_raid: DestroyRaidPayload
    create_zpool: CreateZpoolPayload
    destroy_zpool: DestroyZpoolPayload
    raw_payload: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., operation: _Optional[str] = ..., tier: _Optional[str] = ..., health: _Optional[_Union[StorageHealthOperationPayload, _Mapping]] = ..., mount_device: _Optional[_Union[MountDevicePayload, _Mapping]] = ..., unmount_device: _Optional[_Union[UnmountDevicePayload, _Mapping]] = ..., connect_smb: _Optional[_Union[ConnectSmbPayload, _Mapping]] = ..., connect_nfs: _Optional[_Union[ConnectNfsPayload, _Mapping]] = ..., connect_iscsi: _Optional[_Union[ConnectIscsiPayload, _Mapping]] = ..., disconnect_network_mount: _Optional[_Union[DisconnectNetworkMountPayload, _Mapping]] = ..., create_partition: _Optional[_Union[CreatePartitionPayload, _Mapping]] = ..., delete_partition: _Optional[_Union[DeletePartitionPayload, _Mapping]] = ..., format_device: _Optional[_Union[FormatDevicePayload, _Mapping]] = ..., create_raid: _Optional[_Union[CreateRaidPayload, _Mapping]] = ..., destroy_raid: _Optional[_Union[DestroyRaidPayload, _Mapping]] = ..., create_zpool: _Optional[_Union[CreateZpoolPayload, _Mapping]] = ..., destroy_zpool: _Optional[_Union[DestroyZpoolPayload, _Mapping]] = ..., raw_payload: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class StorageOperationResponse(_message.Message):
    __slots__ = ("request_id", "ok", "operation", "platform", "tier", "before", "after", "data", "error_code", "message", "raw_error_summary", "error", "duration_ms")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    PLATFORM_FIELD_NUMBER: _ClassVar[int]
    TIER_FIELD_NUMBER: _ClassVar[int]
    BEFORE_FIELD_NUMBER: _ClassVar[int]
    AFTER_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    RAW_ERROR_SUMMARY_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    DURATION_MS_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    operation: str
    platform: str
    tier: str
    before: _common_pb2.JsonFallback
    after: _common_pb2.JsonFallback
    data: _common_pb2.JsonFallback
    error_code: str
    message: str
    raw_error_summary: str
    error: str
    duration_ms: int
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., operation: _Optional[str] = ..., platform: _Optional[str] = ..., tier: _Optional[str] = ..., before: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., after: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., data: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., error_code: _Optional[str] = ..., message: _Optional[str] = ..., raw_error_summary: _Optional[str] = ..., error: _Optional[str] = ..., duration_ms: _Optional[int] = ...) -> None: ...

class SetStorageConfigRequest(_message.Message):
    __slots__ = ("request_id", "data_root", "migrate_existing", "expected_scopes")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    DATA_ROOT_FIELD_NUMBER: _ClassVar[int]
    MIGRATE_EXISTING_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_SCOPES_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    data_root: str
    migrate_existing: bool
    expected_scopes: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, request_id: _Optional[str] = ..., data_root: _Optional[str] = ..., migrate_existing: _Optional[bool] = ..., expected_scopes: _Optional[_Iterable[str]] = ...) -> None: ...

class SetStorageConfigResponse(_message.Message):
    __slots__ = ("request_id", "ok", "changed", "root", "migrated", "data", "error_code", "message", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    CHANGED_FIELD_NUMBER: _ClassVar[int]
    ROOT_FIELD_NUMBER: _ClassVar[int]
    MIGRATED_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    changed: bool
    root: str
    migrated: bool
    data: _common_pb2.JsonFallback
    error_code: str
    message: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., changed: _Optional[bool] = ..., root: _Optional[str] = ..., migrated: _Optional[bool] = ..., data: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ..., error_code: _Optional[str] = ..., message: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...

class QueryStorageConfigReceiptRequest(_message.Message):
    __slots__ = ("request_id",)
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    def __init__(self, request_id: _Optional[str] = ...) -> None: ...

class StorageConfigReceipt(_message.Message):
    __slots__ = ("request_id", "ok", "root", "cancelled_after_commit", "error_code", "message", "timestamp", "extra")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    ROOT_FIELD_NUMBER: _ClassVar[int]
    CANCELLED_AFTER_COMMIT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    EXTRA_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    root: str
    cancelled_after_commit: bool
    error_code: str
    message: str
    timestamp: int
    extra: _common_pb2.JsonFallback
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., root: _Optional[str] = ..., cancelled_after_commit: _Optional[bool] = ..., error_code: _Optional[str] = ..., message: _Optional[str] = ..., timestamp: _Optional[int] = ..., extra: _Optional[_Union[_common_pb2.JsonFallback, _Mapping]] = ...) -> None: ...

class QueryStorageConfigReceiptResponse(_message.Message):
    __slots__ = ("request_id", "ok", "receipts", "error_code", "message", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    RECEIPTS_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    receipts: _containers.RepeatedCompositeFieldContainer[StorageConfigReceipt]
    error_code: str
    message: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., receipts: _Optional[_Iterable[_Union[StorageConfigReceipt, _Mapping]]] = ..., error_code: _Optional[str] = ..., message: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...

class PutStorageCredentialRequest(_message.Message):
    __slots__ = ("request_id", "kind", "username", "password", "domain")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    KIND_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    PASSWORD_FIELD_NUMBER: _ClassVar[int]
    DOMAIN_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    kind: str
    username: str
    password: str
    domain: str
    def __init__(self, request_id: _Optional[str] = ..., kind: _Optional[str] = ..., username: _Optional[str] = ..., password: _Optional[str] = ..., domain: _Optional[str] = ...) -> None: ...

class PutStorageCredentialResponse(_message.Message):
    __slots__ = ("request_id", "ok", "credential_ref", "error_code", "message", "error")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_REF_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    ok: bool
    credential_ref: str
    error_code: str
    message: str
    error: str
    def __init__(self, request_id: _Optional[str] = ..., ok: _Optional[bool] = ..., credential_ref: _Optional[str] = ..., error_code: _Optional[str] = ..., message: _Optional[str] = ..., error: _Optional[str] = ...) -> None: ...
