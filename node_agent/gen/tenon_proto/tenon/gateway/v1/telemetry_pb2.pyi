from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2 as _common_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class NodeUsageSample(_message.Message):
    __slots__ = ("ts_ms", "cpu_usage", "memory_total", "memory_used", "swap_total", "swap_used", "disk_io_read", "disk_io_write", "loadavg_1m", "loadavg_5m", "loadavg_15m", "disk_partitions")
    TS_MS_FIELD_NUMBER: _ClassVar[int]
    CPU_USAGE_FIELD_NUMBER: _ClassVar[int]
    MEMORY_TOTAL_FIELD_NUMBER: _ClassVar[int]
    MEMORY_USED_FIELD_NUMBER: _ClassVar[int]
    SWAP_TOTAL_FIELD_NUMBER: _ClassVar[int]
    SWAP_USED_FIELD_NUMBER: _ClassVar[int]
    DISK_IO_READ_FIELD_NUMBER: _ClassVar[int]
    DISK_IO_WRITE_FIELD_NUMBER: _ClassVar[int]
    LOADAVG_1M_FIELD_NUMBER: _ClassVar[int]
    LOADAVG_5M_FIELD_NUMBER: _ClassVar[int]
    LOADAVG_15M_FIELD_NUMBER: _ClassVar[int]
    DISK_PARTITIONS_FIELD_NUMBER: _ClassVar[int]
    ts_ms: int
    cpu_usage: float
    memory_total: int
    memory_used: int
    swap_total: int
    swap_used: int
    disk_io_read: int
    disk_io_write: int
    loadavg_1m: float
    loadavg_5m: float
    loadavg_15m: float
    disk_partitions: _containers.RepeatedCompositeFieldContainer[_common_pb2.DiskPartition]
    def __init__(self, ts_ms: _Optional[int] = ..., cpu_usage: _Optional[float] = ..., memory_total: _Optional[int] = ..., memory_used: _Optional[int] = ..., swap_total: _Optional[int] = ..., swap_used: _Optional[int] = ..., disk_io_read: _Optional[int] = ..., disk_io_write: _Optional[int] = ..., loadavg_1m: _Optional[float] = ..., loadavg_5m: _Optional[float] = ..., loadavg_15m: _Optional[float] = ..., disk_partitions: _Optional[_Iterable[_Union[_common_pb2.DiskPartition, _Mapping]]] = ...) -> None: ...

class CpuCoreSample(_message.Message):
    __slots__ = ("ts_ms", "core_index", "usage")
    TS_MS_FIELD_NUMBER: _ClassVar[int]
    CORE_INDEX_FIELD_NUMBER: _ClassVar[int]
    USAGE_FIELD_NUMBER: _ClassVar[int]
    ts_ms: int
    core_index: int
    usage: float
    def __init__(self, ts_ms: _Optional[int] = ..., core_index: _Optional[int] = ..., usage: _Optional[float] = ...) -> None: ...

class NetworkSample(_message.Message):
    __slots__ = ("ts_ms", "port_name", "bytes_sent", "bytes_recv")
    TS_MS_FIELD_NUMBER: _ClassVar[int]
    PORT_NAME_FIELD_NUMBER: _ClassVar[int]
    BYTES_SENT_FIELD_NUMBER: _ClassVar[int]
    BYTES_RECV_FIELD_NUMBER: _ClassVar[int]
    ts_ms: int
    port_name: str
    bytes_sent: int
    bytes_recv: int
    def __init__(self, ts_ms: _Optional[int] = ..., port_name: _Optional[str] = ..., bytes_sent: _Optional[int] = ..., bytes_recv: _Optional[int] = ...) -> None: ...

class AcceleratorSample(_message.Message):
    __slots__ = ("ts_ms", "accelerator_id", "accelerator_type", "vendor", "name", "device_index", "usage", "memory_total", "memory_used", "memory_usage", "temperature", "power", "source", "has_usage", "has_memory_total", "has_memory_used", "has_memory_usage", "has_temperature", "has_power")
    TS_MS_FIELD_NUMBER: _ClassVar[int]
    ACCELERATOR_ID_FIELD_NUMBER: _ClassVar[int]
    ACCELERATOR_TYPE_FIELD_NUMBER: _ClassVar[int]
    VENDOR_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    DEVICE_INDEX_FIELD_NUMBER: _ClassVar[int]
    USAGE_FIELD_NUMBER: _ClassVar[int]
    MEMORY_TOTAL_FIELD_NUMBER: _ClassVar[int]
    MEMORY_USED_FIELD_NUMBER: _ClassVar[int]
    MEMORY_USAGE_FIELD_NUMBER: _ClassVar[int]
    TEMPERATURE_FIELD_NUMBER: _ClassVar[int]
    POWER_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    HAS_USAGE_FIELD_NUMBER: _ClassVar[int]
    HAS_MEMORY_TOTAL_FIELD_NUMBER: _ClassVar[int]
    HAS_MEMORY_USED_FIELD_NUMBER: _ClassVar[int]
    HAS_MEMORY_USAGE_FIELD_NUMBER: _ClassVar[int]
    HAS_TEMPERATURE_FIELD_NUMBER: _ClassVar[int]
    HAS_POWER_FIELD_NUMBER: _ClassVar[int]
    ts_ms: int
    accelerator_id: str
    accelerator_type: str
    vendor: str
    name: str
    device_index: int
    usage: float
    memory_total: int
    memory_used: int
    memory_usage: float
    temperature: float
    power: float
    source: str
    has_usage: bool
    has_memory_total: bool
    has_memory_used: bool
    has_memory_usage: bool
    has_temperature: bool
    has_power: bool
    def __init__(self, ts_ms: _Optional[int] = ..., accelerator_id: _Optional[str] = ..., accelerator_type: _Optional[str] = ..., vendor: _Optional[str] = ..., name: _Optional[str] = ..., device_index: _Optional[int] = ..., usage: _Optional[float] = ..., memory_total: _Optional[int] = ..., memory_used: _Optional[int] = ..., memory_usage: _Optional[float] = ..., temperature: _Optional[float] = ..., power: _Optional[float] = ..., source: _Optional[str] = ..., has_usage: _Optional[bool] = ..., has_memory_total: _Optional[bool] = ..., has_memory_used: _Optional[bool] = ..., has_memory_usage: _Optional[bool] = ..., has_temperature: _Optional[bool] = ..., has_power: _Optional[bool] = ...) -> None: ...

class AcceleratorProcessSample(_message.Message):
    __slots__ = ("ts_ms", "accelerator_id", "pid", "container_id", "process_start_time_ns", "gpu_mem_used_bytes", "sm_util_pct", "enc_util_pct", "dec_util_pct", "job_id_hint", "has_gpu_mem_used_bytes", "has_sm_util_pct", "has_enc_util_pct", "has_dec_util_pct")
    TS_MS_FIELD_NUMBER: _ClassVar[int]
    ACCELERATOR_ID_FIELD_NUMBER: _ClassVar[int]
    PID_FIELD_NUMBER: _ClassVar[int]
    CONTAINER_ID_FIELD_NUMBER: _ClassVar[int]
    PROCESS_START_TIME_NS_FIELD_NUMBER: _ClassVar[int]
    GPU_MEM_USED_BYTES_FIELD_NUMBER: _ClassVar[int]
    SM_UTIL_PCT_FIELD_NUMBER: _ClassVar[int]
    ENC_UTIL_PCT_FIELD_NUMBER: _ClassVar[int]
    DEC_UTIL_PCT_FIELD_NUMBER: _ClassVar[int]
    JOB_ID_HINT_FIELD_NUMBER: _ClassVar[int]
    HAS_GPU_MEM_USED_BYTES_FIELD_NUMBER: _ClassVar[int]
    HAS_SM_UTIL_PCT_FIELD_NUMBER: _ClassVar[int]
    HAS_ENC_UTIL_PCT_FIELD_NUMBER: _ClassVar[int]
    HAS_DEC_UTIL_PCT_FIELD_NUMBER: _ClassVar[int]
    ts_ms: int
    accelerator_id: str
    pid: int
    container_id: str
    process_start_time_ns: int
    gpu_mem_used_bytes: int
    sm_util_pct: float
    enc_util_pct: float
    dec_util_pct: float
    job_id_hint: str
    has_gpu_mem_used_bytes: bool
    has_sm_util_pct: bool
    has_enc_util_pct: bool
    has_dec_util_pct: bool
    def __init__(self, ts_ms: _Optional[int] = ..., accelerator_id: _Optional[str] = ..., pid: _Optional[int] = ..., container_id: _Optional[str] = ..., process_start_time_ns: _Optional[int] = ..., gpu_mem_used_bytes: _Optional[int] = ..., sm_util_pct: _Optional[float] = ..., enc_util_pct: _Optional[float] = ..., dec_util_pct: _Optional[float] = ..., job_id_hint: _Optional[str] = ..., has_gpu_mem_used_bytes: _Optional[bool] = ..., has_sm_util_pct: _Optional[bool] = ..., has_enc_util_pct: _Optional[bool] = ..., has_dec_util_pct: _Optional[bool] = ...) -> None: ...

class DiskHealthSample(_message.Message):
    __slots__ = ("ts_ms", "device_fingerprint", "temperature_c", "wear_level_percent", "power_on_hours", "reallocated_sectors", "status_code", "has_temperature_c", "has_wear_level_percent", "has_power_on_hours", "has_reallocated_sectors", "has_status_code")
    TS_MS_FIELD_NUMBER: _ClassVar[int]
    DEVICE_FINGERPRINT_FIELD_NUMBER: _ClassVar[int]
    TEMPERATURE_C_FIELD_NUMBER: _ClassVar[int]
    WEAR_LEVEL_PERCENT_FIELD_NUMBER: _ClassVar[int]
    POWER_ON_HOURS_FIELD_NUMBER: _ClassVar[int]
    REALLOCATED_SECTORS_FIELD_NUMBER: _ClassVar[int]
    STATUS_CODE_FIELD_NUMBER: _ClassVar[int]
    HAS_TEMPERATURE_C_FIELD_NUMBER: _ClassVar[int]
    HAS_WEAR_LEVEL_PERCENT_FIELD_NUMBER: _ClassVar[int]
    HAS_POWER_ON_HOURS_FIELD_NUMBER: _ClassVar[int]
    HAS_REALLOCATED_SECTORS_FIELD_NUMBER: _ClassVar[int]
    HAS_STATUS_CODE_FIELD_NUMBER: _ClassVar[int]
    ts_ms: int
    device_fingerprint: str
    temperature_c: int
    wear_level_percent: int
    power_on_hours: int
    reallocated_sectors: int
    status_code: int
    has_temperature_c: bool
    has_wear_level_percent: bool
    has_power_on_hours: bool
    has_reallocated_sectors: bool
    has_status_code: bool
    def __init__(self, ts_ms: _Optional[int] = ..., device_fingerprint: _Optional[str] = ..., temperature_c: _Optional[int] = ..., wear_level_percent: _Optional[int] = ..., power_on_hours: _Optional[int] = ..., reallocated_sectors: _Optional[int] = ..., status_code: _Optional[int] = ..., has_temperature_c: _Optional[bool] = ..., has_wear_level_percent: _Optional[bool] = ..., has_power_on_hours: _Optional[bool] = ..., has_reallocated_sectors: _Optional[bool] = ..., has_status_code: _Optional[bool] = ...) -> None: ...

class PluginMetricSample(_message.Message):
    __slots__ = ("ts_ms", "plugin_id", "project_id", "stream", "entity_id", "metric_name", "sequence", "numeric_value", "source", "partition", "sample_key")
    TS_MS_FIELD_NUMBER: _ClassVar[int]
    PLUGIN_ID_FIELD_NUMBER: _ClassVar[int]
    PROJECT_ID_FIELD_NUMBER: _ClassVar[int]
    STREAM_FIELD_NUMBER: _ClassVar[int]
    ENTITY_ID_FIELD_NUMBER: _ClassVar[int]
    METRIC_NAME_FIELD_NUMBER: _ClassVar[int]
    SEQUENCE_FIELD_NUMBER: _ClassVar[int]
    NUMERIC_VALUE_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    PARTITION_FIELD_NUMBER: _ClassVar[int]
    SAMPLE_KEY_FIELD_NUMBER: _ClassVar[int]
    ts_ms: int
    plugin_id: str
    project_id: str
    stream: str
    entity_id: str
    metric_name: str
    sequence: int
    numeric_value: float
    source: str
    partition: int
    sample_key: str
    def __init__(self, ts_ms: _Optional[int] = ..., plugin_id: _Optional[str] = ..., project_id: _Optional[str] = ..., stream: _Optional[str] = ..., entity_id: _Optional[str] = ..., metric_name: _Optional[str] = ..., sequence: _Optional[int] = ..., numeric_value: _Optional[float] = ..., source: _Optional[str] = ..., partition: _Optional[int] = ..., sample_key: _Optional[str] = ...) -> None: ...

class TelemetryBatch(_message.Message):
    __slots__ = ("node_uuid", "batch_seq", "sent_at_ms", "node_usages", "cpu_cores", "networks", "accelerators", "accelerator_processes", "disk_healths", "plugin_metrics")
    NODE_UUID_FIELD_NUMBER: _ClassVar[int]
    BATCH_SEQ_FIELD_NUMBER: _ClassVar[int]
    SENT_AT_MS_FIELD_NUMBER: _ClassVar[int]
    NODE_USAGES_FIELD_NUMBER: _ClassVar[int]
    CPU_CORES_FIELD_NUMBER: _ClassVar[int]
    NETWORKS_FIELD_NUMBER: _ClassVar[int]
    ACCELERATORS_FIELD_NUMBER: _ClassVar[int]
    ACCELERATOR_PROCESSES_FIELD_NUMBER: _ClassVar[int]
    DISK_HEALTHS_FIELD_NUMBER: _ClassVar[int]
    PLUGIN_METRICS_FIELD_NUMBER: _ClassVar[int]
    node_uuid: str
    batch_seq: int
    sent_at_ms: int
    node_usages: _containers.RepeatedCompositeFieldContainer[NodeUsageSample]
    cpu_cores: _containers.RepeatedCompositeFieldContainer[CpuCoreSample]
    networks: _containers.RepeatedCompositeFieldContainer[NetworkSample]
    accelerators: _containers.RepeatedCompositeFieldContainer[AcceleratorSample]
    accelerator_processes: _containers.RepeatedCompositeFieldContainer[AcceleratorProcessSample]
    disk_healths: _containers.RepeatedCompositeFieldContainer[DiskHealthSample]
    plugin_metrics: _containers.RepeatedCompositeFieldContainer[PluginMetricSample]
    def __init__(self, node_uuid: _Optional[str] = ..., batch_seq: _Optional[int] = ..., sent_at_ms: _Optional[int] = ..., node_usages: _Optional[_Iterable[_Union[NodeUsageSample, _Mapping]]] = ..., cpu_cores: _Optional[_Iterable[_Union[CpuCoreSample, _Mapping]]] = ..., networks: _Optional[_Iterable[_Union[NetworkSample, _Mapping]]] = ..., accelerators: _Optional[_Iterable[_Union[AcceleratorSample, _Mapping]]] = ..., accelerator_processes: _Optional[_Iterable[_Union[AcceleratorProcessSample, _Mapping]]] = ..., disk_healths: _Optional[_Iterable[_Union[DiskHealthSample, _Mapping]]] = ..., plugin_metrics: _Optional[_Iterable[_Union[PluginMetricSample, _Mapping]]] = ...) -> None: ...

class TelemetryAck(_message.Message):
    __slots__ = ("ok", "last_accepted_seq", "accepted_samples", "message")
    OK_FIELD_NUMBER: _ClassVar[int]
    LAST_ACCEPTED_SEQ_FIELD_NUMBER: _ClassVar[int]
    ACCEPTED_SAMPLES_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    ok: bool
    last_accepted_seq: int
    accepted_samples: int
    message: str
    def __init__(self, ok: _Optional[bool] = ..., last_accepted_seq: _Optional[int] = ..., accepted_samples: _Optional[int] = ..., message: _Optional[str] = ...) -> None: ...
