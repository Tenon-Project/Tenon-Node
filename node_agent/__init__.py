"""Tenon Node v1 typed protocol scaffold."""

# 节点客户端版本号，作为版本号单一来源。
# 供 CLI `version` 命令、握手上报 node_version、打包产物校验等统一读取。
from pathlib import Path

try:
    __version__ = (Path(__file__).resolve().parents[1] / "VERSION").read_text(encoding="utf-8").strip()
except OSError:
    # 打包为 standalone 客户端时可能没有外部版本文件。
    __version__ = "1.0.11"

