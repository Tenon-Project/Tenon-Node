from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class HandshakeRequest(_message.Message):
    __slots__ = ("node_uuid", "node_name", "protocol_version", "agent_version", "capabilities", "safe_flags", "client_ip", "timestamp_ms")
    class SafeFlagsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: bool
        def __init__(self, key: _Optional[str] = ..., value: _Optional[bool] = ...) -> None: ...
    NODE_UUID_FIELD_NUMBER: _ClassVar[int]
    NODE_NAME_FIELD_NUMBER: _ClassVar[int]
    PROTOCOL_VERSION_FIELD_NUMBER: _ClassVar[int]
    AGENT_VERSION_FIELD_NUMBER: _ClassVar[int]
    CAPABILITIES_FIELD_NUMBER: _ClassVar[int]
    SAFE_FLAGS_FIELD_NUMBER: _ClassVar[int]
    CLIENT_IP_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_MS_FIELD_NUMBER: _ClassVar[int]
    node_uuid: str
    node_name: str
    protocol_version: int
    agent_version: str
    capabilities: _containers.RepeatedScalarFieldContainer[str]
    safe_flags: _containers.ScalarMap[str, bool]
    client_ip: str
    timestamp_ms: int
    def __init__(self, node_uuid: _Optional[str] = ..., node_name: _Optional[str] = ..., protocol_version: _Optional[int] = ..., agent_version: _Optional[str] = ..., capabilities: _Optional[_Iterable[str]] = ..., safe_flags: _Optional[_Mapping[str, bool]] = ..., client_ip: _Optional[str] = ..., timestamp_ms: _Optional[int] = ...) -> None: ...

class NodeInitConfig(_message.Message):
    __slots__ = ("heartbeat_time", "upload_data_interval", "tasks", "command_policy")
    HEARTBEAT_TIME_FIELD_NUMBER: _ClassVar[int]
    UPLOAD_DATA_INTERVAL_FIELD_NUMBER: _ClassVar[int]
    TASKS_FIELD_NUMBER: _ClassVar[int]
    COMMAND_POLICY_FIELD_NUMBER: _ClassVar[int]
    heartbeat_time: int
    upload_data_interval: int
    tasks: _containers.RepeatedCompositeFieldContainer[_common_pb2.ScheduledTaskSpec]
    command_policy: _common_pb2.CommandPolicy
    def __init__(self, heartbeat_time: _Optional[int] = ..., upload_data_interval: _Optional[int] = ..., tasks: _Optional[_Iterable[_Union[_common_pb2.ScheduledTaskSpec, _Mapping]]] = ..., command_policy: _Optional[_Union[_common_pb2.CommandPolicy, _Mapping]] = ...) -> None: ...

class HandshakeResponse(_message.Message):
    __slots__ = ("ok", "code", "message", "init_config", "server_time_ms")
    OK_FIELD_NUMBER: _ClassVar[int]
    CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    INIT_CONFIG_FIELD_NUMBER: _ClassVar[int]
    SERVER_TIME_MS_FIELD_NUMBER: _ClassVar[int]
    ok: bool
    code: str
    message: str
    init_config: NodeInitConfig
    server_time_ms: int
    def __init__(self, ok: _Optional[bool] = ..., code: _Optional[str] = ..., message: _Optional[str] = ..., init_config: _Optional[_Union[NodeInitConfig, _Mapping]] = ..., server_time_ms: _Optional[int] = ...) -> None: ...

class HeartbeatRequest(_message.Message):
    __slots__ = ("node_uuid", "timestamp_ms", "sequence", "active_terminals", "active_commands", "ping_only")
    NODE_UUID_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_MS_FIELD_NUMBER: _ClassVar[int]
    SEQUENCE_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_TERMINALS_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_COMMANDS_FIELD_NUMBER: _ClassVar[int]
    PING_ONLY_FIELD_NUMBER: _ClassVar[int]
    node_uuid: str
    timestamp_ms: int
    sequence: int
    active_terminals: int
    active_commands: int
    ping_only: bool
    def __init__(self, node_uuid: _Optional[str] = ..., timestamp_ms: _Optional[int] = ..., sequence: _Optional[int] = ..., active_terminals: _Optional[int] = ..., active_commands: _Optional[int] = ..., ping_only: _Optional[bool] = ...) -> None: ...

class HeartbeatResponse(_message.Message):
    __slots__ = ("ok", "server_time_ms", "config_stale")
    OK_FIELD_NUMBER: _ClassVar[int]
    SERVER_TIME_MS_FIELD_NUMBER: _ClassVar[int]
    CONFIG_STALE_FIELD_NUMBER: _ClassVar[int]
    ok: bool
    server_time_ms: int
    config_stale: bool
    def __init__(self, ok: _Optional[bool] = ..., server_time_ms: _Optional[int] = ..., config_stale: _Optional[bool] = ...) -> None: ...

class CpuInventoryInfo(_message.Message):
    __slots__ = ("architecture", "processor", "core", "model")
    ARCHITECTURE_FIELD_NUMBER: _ClassVar[int]
    PROCESSOR_FIELD_NUMBER: _ClassVar[int]
    CORE_FIELD_NUMBER: _ClassVar[int]
    MODEL_FIELD_NUMBER: _ClassVar[int]
    architecture: str
    processor: int
    core: int
    model: str
    def __init__(self, architecture: _Optional[str] = ..., processor: _Optional[int] = ..., core: _Optional[int] = ..., model: _Optional[str] = ...) -> None: ...

class NodeRefreshInfo(_message.Message):
    __slots__ = ("system", "system_release", "system_build_version", "hostname", "boot_time", "cpu", "memory_total", "disks", "system_profile", "storage_total_bytes", "storage_free_bytes")
    SYSTEM_FIELD_NUMBER: _ClassVar[int]
    SYSTEM_RELEASE_FIELD_NUMBER: _ClassVar[int]
    SYSTEM_BUILD_VERSION_FIELD_NUMBER: _ClassVar[int]
    HOSTNAME_FIELD_NUMBER: _ClassVar[int]
    BOOT_TIME_FIELD_NUMBER: _ClassVar[int]
    CPU_FIELD_NUMBER: _ClassVar[int]
    MEMORY_TOTAL_FIELD_NUMBER: _ClassVar[int]
    DISKS_FIELD_NUMBER: _ClassVar[int]
    SYSTEM_PROFILE_FIELD_NUMBER: _ClassVar[int]
    STORAGE_TOTAL_BYTES_FIELD_NUMBER: _ClassVar[int]
    STORAGE_FREE_BYTES_FIELD_NUMBER: _ClassVar[int]
    system: str
    system_release: str
    system_build_version: str
    hostname: str
    boot_time: str
    cpu: CpuInventoryInfo
    memory_total: int
    disks: _containers.RepeatedCompositeFieldContainer[_common_pb2.DiskPartition]
    system_profile: _common_pb2.SystemProfile
    storage_total_bytes: int
    storage_free_bytes: int
    def __init__(self, system: _Optional[str] = ..., system_release: _Optional[str] = ..., system_build_version: _Optional[str] = ..., hostname: _Optional[str] = ..., boot_time: _Optional[str] = ..., cpu: _Optional[_Union[CpuInventoryInfo, _Mapping]] = ..., memory_total: _Optional[int] = ..., disks: _Optional[_Iterable[_Union[_common_pb2.DiskPartition, _Mapping]]] = ..., system_profile: _Optional[_Union[_common_pb2.SystemProfile, _Mapping]] = ..., storage_total_bytes: _Optional[int] = ..., storage_free_bytes: _Optional[int] = ...) -> None: ...

class MigSliceInfo(_message.Message):
    __slots__ = ("slice_uuid", "parent_gpu_uuid", "gpu_index", "gi_id", "ci_id", "profile", "memory_size_mib", "compute_slices")
    SLICE_UUID_FIELD_NUMBER: _ClassVar[int]
    PARENT_GPU_UUID_FIELD_NUMBER: _ClassVar[int]
    GPU_INDEX_FIELD_NUMBER: _ClassVar[int]
    GI_ID_FIELD_NUMBER: _ClassVar[int]
    CI_ID_FIELD_NUMBER: _ClassVar[int]
    PROFILE_FIELD_NUMBER: _ClassVar[int]
    MEMORY_SIZE_MIB_FIELD_NUMBER: _ClassVar[int]
    COMPUTE_SLICES_FIELD_NUMBER: _ClassVar[int]
    slice_uuid: str
    parent_gpu_uuid: str
    gpu_index: int
    gi_id: int
    ci_id: int
    profile: str
    memory_size_mib: int
    compute_slices: int
    def __init__(self, slice_uuid: _Optional[str] = ..., parent_gpu_uuid: _Optional[str] = ..., gpu_index: _Optional[int] = ..., gi_id: _Optional[int] = ..., ci_id: _Optional[int] = ..., profile: _Optional[str] = ..., memory_size_mib: _Optional[int] = ..., compute_slices: _Optional[int] = ...) -> None: ...

class MigGpuInfo(_message.Message):
    __slots__ = ("gpu_uuid", "gpu_index", "name", "mig_mode", "memory_total_mib", "slices", "vendor", "accelerator_backend", "architecture", "generation", "sdk_family", "sdk_version", "compute_capability", "driver_version")
    GPU_UUID_FIELD_NUMBER: _ClassVar[int]
    GPU_INDEX_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    MIG_MODE_FIELD_NUMBER: _ClassVar[int]
    MEMORY_TOTAL_MIB_FIELD_NUMBER: _ClassVar[int]
    SLICES_FIELD_NUMBER: _ClassVar[int]
    VENDOR_FIELD_NUMBER: _ClassVar[int]
    ACCELERATOR_BACKEND_FIELD_NUMBER: _ClassVar[int]
    ARCHITECTURE_FIELD_NUMBER: _ClassVar[int]
    GENERATION_FIELD_NUMBER: _ClassVar[int]
    SDK_FAMILY_FIELD_NUMBER: _ClassVar[int]
    SDK_VERSION_FIELD_NUMBER: _ClassVar[int]
    COMPUTE_CAPABILITY_FIELD_NUMBER: _ClassVar[int]
    DRIVER_VERSION_FIELD_NUMBER: _ClassVar[int]
    gpu_uuid: str
    gpu_index: int
    name: str
    mig_mode: str
    memory_total_mib: int
    slices: _containers.RepeatedCompositeFieldContainer[MigSliceInfo]
    vendor: str
    accelerator_backend: str
    architecture: str
    generation: str
    sdk_family: str
    sdk_version: str
    compute_capability: str
    driver_version: str
    def __init__(self, gpu_uuid: _Optional[str] = ..., gpu_index: _Optional[int] = ..., name: _Optional[str] = ..., mig_mode: _Optional[str] = ..., memory_total_mib: _Optional[int] = ..., slices: _Optional[_Iterable[_Union[MigSliceInfo, _Mapping]]] = ..., vendor: _Optional[str] = ..., accelerator_backend: _Optional[str] = ..., architecture: _Optional[str] = ..., generation: _Optional[str] = ..., sdk_family: _Optional[str] = ..., sdk_version: _Optional[str] = ..., compute_capability: _Optional[str] = ..., driver_version: _Optional[str] = ...) -> None: ...

class MigInventoryReport(_message.Message):
    __slots__ = ("node_uuid", "timestamp", "gpus")
    NODE_UUID_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    GPUS_FIELD_NUMBER: _ClassVar[int]
    node_uuid: str
    timestamp: int
    gpus: _containers.RepeatedCompositeFieldContainer[MigGpuInfo]
    def __init__(self, node_uuid: _Optional[str] = ..., timestamp: _Optional[int] = ..., gpus: _Optional[_Iterable[_Union[MigGpuInfo, _Mapping]]] = ...) -> None: ...

class ReportInventoryRequest(_message.Message):
    __slots__ = ("node_uuid", "refresh_info", "mig_inventory")
    NODE_UUID_FIELD_NUMBER: _ClassVar[int]
    REFRESH_INFO_FIELD_NUMBER: _ClassVar[int]
    MIG_INVENTORY_FIELD_NUMBER: _ClassVar[int]
    node_uuid: str
    refresh_info: NodeRefreshInfo
    mig_inventory: MigInventoryReport
    def __init__(self, node_uuid: _Optional[str] = ..., refresh_info: _Optional[_Union[NodeRefreshInfo, _Mapping]] = ..., mig_inventory: _Optional[_Union[MigInventoryReport, _Mapping]] = ...) -> None: ...

class RenewCertificateRequest(_message.Message):
    __slots__ = ("node_uuid", "csr_pem", "current_serial", "timestamp_ms")
    NODE_UUID_FIELD_NUMBER: _ClassVar[int]
    CSR_PEM_FIELD_NUMBER: _ClassVar[int]
    CURRENT_SERIAL_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_MS_FIELD_NUMBER: _ClassVar[int]
    node_uuid: str
    csr_pem: bytes
    current_serial: str
    timestamp_ms: int
    def __init__(self, node_uuid: _Optional[str] = ..., csr_pem: _Optional[bytes] = ..., current_serial: _Optional[str] = ..., timestamp_ms: _Optional[int] = ...) -> None: ...

class RenewCertificateResponse(_message.Message):
    __slots__ = ("ok", "code", "message", "certificate_pem", "ca_chain_pem", "expires_at_ms", "serial")
    OK_FIELD_NUMBER: _ClassVar[int]
    CODE_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    CERTIFICATE_PEM_FIELD_NUMBER: _ClassVar[int]
    CA_CHAIN_PEM_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_MS_FIELD_NUMBER: _ClassVar[int]
    SERIAL_FIELD_NUMBER: _ClassVar[int]
    ok: bool
    code: str
    message: str
    certificate_pem: bytes
    ca_chain_pem: bytes
    expires_at_ms: int
    serial: str
    def __init__(self, ok: _Optional[bool] = ..., code: _Optional[str] = ..., message: _Optional[str] = ..., certificate_pem: _Optional[bytes] = ..., ca_chain_pem: _Optional[bytes] = ..., expires_at_ms: _Optional[int] = ..., serial: _Optional[str] = ...) -> None: ...
