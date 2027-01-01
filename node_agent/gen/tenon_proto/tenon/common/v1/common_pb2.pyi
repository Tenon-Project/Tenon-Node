from google.protobuf import struct_pb2 as _struct_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class Empty(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class Ack(_message.Message):
    __slots__ = ("ok", "code", "message")
    OK_FIELD_NUMBER: _ClassVar[int]
    CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    ok: bool
    code: str
    message: str
    def __init__(self, ok: _Optional[bool] = ..., code: _Optional[str] = ..., message: _Optional[str] = ...) -> None: ...

class KeyValue(_message.Message):
    __slots__ = ("key", "value")
    KEY_FIELD_NUMBER: _ClassVar[int]
    VALUE_FIELD_NUMBER: _ClassVar[int]
    key: str
    value: str
    def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...

class KeyValueList(_message.Message):
    __slots__ = ("items",)
    ITEMS_FIELD_NUMBER: _ClassVar[int]
    items: _containers.RepeatedCompositeFieldContainer[KeyValue]
    def __init__(self, items: _Optional[_Iterable[_Union[KeyValue, _Mapping]]] = ...) -> None: ...

class JsonFallback(_message.Message):
    __slots__ = ("data", "json_bytes")
    DATA_FIELD_NUMBER: _ClassVar[int]
    JSON_BYTES_FIELD_NUMBER: _ClassVar[int]
    data: _struct_pb2.Struct
    json_bytes: bytes
    def __init__(self, data: _Optional[_Union[_struct_pb2.Struct, _Mapping]] = ..., json_bytes: _Optional[bytes] = ...) -> None: ...

class DiskPartition(_message.Message):
    __slots__ = ("device", "mount_point", "fs_type", "total", "used", "free")
    DEVICE_FIELD_NUMBER: _ClassVar[int]
    MOUNT_POINT_FIELD_NUMBER: _ClassVar[int]
    FS_TYPE_FIELD_NUMBER: _ClassVar[int]
    TOTAL_FIELD_NUMBER: _ClassVar[int]
    USED_FIELD_NUMBER: _ClassVar[int]
    FREE_FIELD_NUMBER: _ClassVar[int]
    device: str
    mount_point: str
    fs_type: str
    total: int
    used: int
    free: int
    def __init__(self, device: _Optional[str] = ..., mount_point: _Optional[str] = ..., fs_type: _Optional[str] = ..., total: _Optional[int] = ..., used: _Optional[int] = ..., free: _Optional[int] = ...) -> None: ...

class SystemProfile(_message.Message):
    __slots__ = ("os_family", "product_name", "version", "build_version", "architecture", "system_role", "linux_id", "id_like", "version_id", "version_codename", "pretty_name", "init_system", "package_manager", "execution_identity", "elevated", "supports_sudo", "capabilities", "support_state", "reboot_required", "windows_update_api_supported", "windows_update_service_state", "windows_update_policy_state", "windows_update_wsus_managed", "id_like_list", "openwrt_target", "openwrt_arch", "kernel_vermagic")
    OS_FAMILY_FIELD_NUMBER: _ClassVar[int]
    PRODUCT_NAME_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    BUILD_VERSION_FIELD_NUMBER: _ClassVar[int]
    ARCHITECTURE_FIELD_NUMBER: _ClassVar[int]
    SYSTEM_ROLE_FIELD_NUMBER: _ClassVar[int]
    LINUX_ID_FIELD_NUMBER: _ClassVar[int]
    ID_LIKE_FIELD_NUMBER: _ClassVar[int]
    VERSION_ID_FIELD_NUMBER: _ClassVar[int]
    VERSION_CODENAME_FIELD_NUMBER: _ClassVar[int]
    PRETTY_NAME_FIELD_NUMBER: _ClassVar[int]
    INIT_SYSTEM_FIELD_NUMBER: _ClassVar[int]
    PACKAGE_MANAGER_FIELD_NUMBER: _ClassVar[int]
    EXECUTION_IDENTITY_FIELD_NUMBER: _ClassVar[int]
    ELEVATED_FIELD_NUMBER: _ClassVar[int]
    SUPPORTS_SUDO_FIELD_NUMBER: _ClassVar[int]
    CAPABILITIES_FIELD_NUMBER: _ClassVar[int]
    SUPPORT_STATE_FIELD_NUMBER: _ClassVar[int]
    REBOOT_REQUIRED_FIELD_NUMBER: _ClassVar[int]
    WINDOWS_UPDATE_API_SUPPORTED_FIELD_NUMBER: _ClassVar[int]
    WINDOWS_UPDATE_SERVICE_STATE_FIELD_NUMBER: _ClassVar[int]
    WINDOWS_UPDATE_POLICY_STATE_FIELD_NUMBER: _ClassVar[int]
    WINDOWS_UPDATE_WSUS_MANAGED_FIELD_NUMBER: _ClassVar[int]
    ID_LIKE_LIST_FIELD_NUMBER: _ClassVar[int]
    OPENWRT_TARGET_FIELD_NUMBER: _ClassVar[int]
    OPENWRT_ARCH_FIELD_NUMBER: _ClassVar[int]
    KERNEL_VERMAGIC_FIELD_NUMBER: _ClassVar[int]
    os_family: str
    product_name: str
    version: str
    build_version: str
    architecture: str
    system_role: str
    linux_id: str
    id_like: str
    version_id: str
    version_codename: str
    pretty_name: str
    init_system: str
    package_manager: str
    execution_identity: str
    elevated: bool
    supports_sudo: bool
    capabilities: _containers.RepeatedScalarFieldContainer[str]
    support_state: str
    reboot_required: bool
    windows_update_api_supported: bool
    windows_update_service_state: str
    windows_update_policy_state: str
    windows_update_wsus_managed: bool
    id_like_list: _containers.RepeatedScalarFieldContainer[str]
    openwrt_target: str
    openwrt_arch: str
    kernel_vermagic: str
    def __init__(self, os_family: _Optional[str] = ..., product_name: _Optional[str] = ..., version: _Optional[str] = ..., build_version: _Optional[str] = ..., architecture: _Optional[str] = ..., system_role: _Optional[str] = ..., linux_id: _Optional[str] = ..., id_like: _Optional[str] = ..., version_id: _Optional[str] = ..., version_codename: _Optional[str] = ..., pretty_name: _Optional[str] = ..., init_system: _Optional[str] = ..., package_manager: _Optional[str] = ..., execution_identity: _Optional[str] = ..., elevated: _Optional[bool] = ..., supports_sudo: _Optional[bool] = ..., capabilities: _Optional[_Iterable[str]] = ..., support_state: _Optional[str] = ..., reboot_required: _Optional[bool] = ..., windows_update_api_supported: _Optional[bool] = ..., windows_update_service_state: _Optional[str] = ..., windows_update_policy_state: _Optional[str] = ..., windows_update_wsus_managed: _Optional[bool] = ..., id_like_list: _Optional[_Iterable[str]] = ..., openwrt_target: _Optional[str] = ..., openwrt_arch: _Optional[str] = ..., kernel_vermagic: _Optional[str] = ...) -> None: ...

class RegistryAuth(_message.Message):
    __slots__ = ("username", "password", "email", "serveraddress", "registry_url", "is_insecure")
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    PASSWORD_FIELD_NUMBER: _ClassVar[int]
    EMAIL_FIELD_NUMBER: _ClassVar[int]
    SERVERADDRESS_FIELD_NUMBER: _ClassVar[int]
    REGISTRY_URL_FIELD_NUMBER: _ClassVar[int]
    IS_INSECURE_FIELD_NUMBER: _ClassVar[int]
    username: str
    password: str
    email: str
    serveraddress: str
    registry_url: str
    is_insecure: bool
    def __init__(self, username: _Optional[str] = ..., password: _Optional[str] = ..., email: _Optional[str] = ..., serveraddress: _Optional[str] = ..., registry_url: _Optional[str] = ..., is_insecure: _Optional[bool] = ...) -> None: ...

class ScheduledTaskSpec(_message.Message):
    __slots__ = ("uuid", "name", "type", "exec_path", "shell", "time", "week", "exec_count", "count")
    UUID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    TYPE_FIELD_NUMBER: _ClassVar[int]
    EXEC_PATH_FIELD_NUMBER: _ClassVar[int]
    SHELL_FIELD_NUMBER: _ClassVar[int]
    TIME_FIELD_NUMBER: _ClassVar[int]
    WEEK_FIELD_NUMBER: _ClassVar[int]
    EXEC_COUNT_FIELD_NUMBER: _ClassVar[int]
    COUNT_FIELD_NUMBER: _ClassVar[int]
    uuid: str
    name: str
    type: str
    exec_path: str
    shell: str
    time: int
    week: _containers.RepeatedScalarFieldContainer[int]
    exec_count: int
    count: int
    def __init__(self, uuid: _Optional[str] = ..., name: _Optional[str] = ..., type: _Optional[str] = ..., exec_path: _Optional[str] = ..., shell: _Optional[str] = ..., time: _Optional[int] = ..., week: _Optional[_Iterable[int]] = ..., exec_count: _Optional[int] = ..., count: _Optional[int] = ...) -> None: ...

class CommandPolicy(_message.Message):
    __slots__ = ("disable_command_list", "warn_command_list", "strict")
    DISABLE_COMMAND_LIST_FIELD_NUMBER: _ClassVar[int]
    WARN_COMMAND_LIST_FIELD_NUMBER: _ClassVar[int]
    STRICT_FIELD_NUMBER: _ClassVar[int]
    disable_command_list: str
    warn_command_list: str
    strict: bool
    def __init__(self, disable_command_list: _Optional[str] = ..., warn_command_list: _Optional[str] = ..., strict: _Optional[bool] = ...) -> None: ...
