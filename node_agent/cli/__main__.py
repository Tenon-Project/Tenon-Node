"""支持 `python -m node_agent.cli` 直接调用。"""
from __future__ import annotations

from node_agent.cli import build_app

if __name__ == "__main__":
    build_app()()
