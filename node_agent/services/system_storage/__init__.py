"""节点侧存储治理与磁盘管理能力。

模块分三层：
``contracts`` 负责闭集校验，``platform_*`` 负责固定 argv 的平台实现，
``manager`` 负责分派与设备指纹解析。权限与 safe_flag 由调用方裁决。
"""
from .contracts import (
    ALL_OPERATIONS,
    DESTRUCTIVE_OPERATIONS,
    READ_OPERATIONS,
    REVERSIBLE_OPERATIONS,
    StorageCapability,
    StorageError,
    StorageOperation,
    StorageOperationResult,
)
from .credentials import CredentialStore, derive_key
from .manager import (
    StorageManagementService,
    build_backend,
    build_service,
    operation_is_destructive,
    operation_is_reversible,
    tier_is_destructive,
)

__all__ = [
    "ALL_OPERATIONS",
    "DESTRUCTIVE_OPERATIONS",
    "READ_OPERATIONS",
    "REVERSIBLE_OPERATIONS",
    "CredentialStore",
    "StorageCapability",
    "StorageError",
    "StorageManagementService",
    "StorageOperation",
    "StorageOperationResult",
    "build_backend",
    "build_service",
    "derive_key",
    "operation_is_destructive",
    "operation_is_reversible",
    "tier_is_destructive",
]
