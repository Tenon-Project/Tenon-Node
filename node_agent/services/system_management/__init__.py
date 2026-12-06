"""跨平台服务与防火墙管理的受控节点侧实现。

该包是 Node Agent 唯一允许接触平台管理命令的边界。调用方只能传递
``contracts`` 中的冻结 DTO；适配器永远不接收 shell 或 PowerShell 文本。
"""

from .contracts import (
    CapabilityReport,
    FirewallRule,
    FirewallRuleDraft,
    ManagementError,
    ManagementOperation,
    OperationResult,
    ServiceRecord,
)
from .detector import CapabilityProbe
from .manager import SystemManagementService

__all__ = [
    "CapabilityProbe",
    "CapabilityReport",
    "FirewallRule",
    "FirewallRuleDraft",
    "ManagementError",
    "ManagementOperation",
    "OperationResult",
    "ServiceRecord",
    "SystemManagementService",
]
