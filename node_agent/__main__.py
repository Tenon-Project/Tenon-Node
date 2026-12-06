"""Tenon Node CLI 工具入口。

默认行为（无 `cli` 子命令）保持启动节点主进程的既有约定，
以便 systemd/OpenRC 的 `ExecStart=-m node_agent` 继续工作。
仅当首参为 `cli` 时切到命令行管理工具。
"""
from __future__ import annotations

import sys


def main() -> None:
    """命令分发：`cli` 走 CLI，其余走节点主进程。"""
    if sys.argv[1:] == ["--native-workload"]:
        from node_agent.plugins.native_process import main as run_native_workload

        raise SystemExit(run_native_workload())
    if len(sys.argv) > 1 and sys.argv[1] == "cli":
        # 剥掉 `cli` 参数后交给 typer app 解析剩余参数
        sys.argv = [sys.argv[0]] + sys.argv[2:]
        from node_agent.cli import build_app

        build_app()()
        return

    # 默认：启动节点主进程（与 main.py 行为一致）
    import asyncio

    from node_agent.lifecycle import run_node_agent
    from node_agent.storage import initialize_storage

    initialize_storage()
    asyncio.run(run_node_agent())


if __name__ == "__main__":
    main()
