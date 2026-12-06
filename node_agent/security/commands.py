"""Command security utilities"""
from __future__ import annotations

import re
from utils.logger import logger

DANGEROUS_PATTERNS = [
    r';\s*\w', r'&&', r'\|\|', r'\|', r'\$\(', r'`', r'\n',
    r'>\s*/', r'<\s*/',
]

BLOCKED_COMMANDS = [
    'rm -rf /', 'mkfs', 'dd if=', ':(){', 'fork bomb',
]


def is_dangerous_command(cmd: str) -> bool:
    """检查命令是否包含危险模式"""
    cmd_lower = cmd.lower().strip()
    for blocked in BLOCKED_COMMANDS:
        if blocked in cmd_lower:
            logger.warning(f"Blocked dangerous command pattern: {blocked}")
            return True
    for pattern in DANGEROUS_PATTERNS:
        if re.search(pattern, cmd):
            logger.warning(f"Dangerous command pattern detected: {pattern}")
            return True
    return False


def sanitize_command(cmd: str) -> str:
    """清理命令（去除首尾空白）"""
    return cmd.strip()
