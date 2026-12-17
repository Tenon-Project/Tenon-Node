"""插件失败链错误明细串的统一上限。

插件失败错误串依次经过 worker 子进程 → 宿主 worker 监管 → gRPC RPC 响应
三层，各层若各自截断，失败明细（如 run_process 的 stderr 尾部摘要）会被
层层砍掉，最终只剩退出码。这里声明统一上限，链上各层按同一口径截断。
"""
from __future__ import annotations

# 插件失败链错误明细字符上限（worker/host/RPC 各层一致）：
# 需容纳 stderr 尾部（4096 字符）+ 异常类型名与上下文前缀，
# 且保持有界（错误串会回传 Panel 并落入 UI/日志/审计）。
PLUGIN_ERROR_DETAIL_LIMIT = 8192
