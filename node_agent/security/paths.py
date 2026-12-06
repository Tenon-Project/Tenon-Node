"""Path security utilities"""
from __future__ import annotations

import os


def safe_join(root: str, user_path: str) -> str:
    """安全路径拼接，防止路径逃逸"""
    resolved = os.path.realpath(os.path.join(root, user_path))
    root_real = os.path.realpath(root)
    if not resolved.startswith(root_real + os.sep) and resolved != root_real:
        raise ValueError(f"Path escape attempt: {user_path}")
    return resolved


def validate_filename(name: str) -> str:
    """验证文件名安全性"""
    if not name or not name.strip():
        raise ValueError("Filename cannot be empty")
    if '..' in name or '/' in name or '\\' in name:
        raise ValueError(f"Invalid filename: {name}")
    if any(ord(c) < 32 for c in name):
        raise ValueError(f"Filename contains control characters")
    return name.strip()
