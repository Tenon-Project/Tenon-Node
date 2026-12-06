"""Token security utilities — masking, validation, and safe handling."""
from __future__ import annotations

import re
from typing import Any

__all__ = [
    "mask_token",
    "mask_sensitive_fields",
    "is_token_like",
    "sanitize_log_context",
]

# Patterns that look like tokens/secrets
_TOKEN_PATTERNS = [
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{20,}"),
    re.compile(r"[A-Za-z0-9._-]{20,}\.[A-Za-z0-9._-]{20,}\.[A-Za-z0-9._-]{20,}"),
    re.compile(r"[a-f0-9]{64}"),
    re.compile(r"[a-f0-9]{32}"),
]

# Field names that contain sensitive data
_SENSITIVE_KEYS = frozenset({
    "password", "passwd", "pwd", "token", "node_token", "client_token",
    "server_token", "access", "refresh", "authorization", "signature",
    "_sign", "secret", "secret_key", "api_key", "apikey", "private_key",
    "relay_token", "gateway_token", "otp", "otp_code",
})

_MASK = "***"


def mask_token(value: str) -> str:
    """Mask token-like strings in text."""
    if not value:
        return value
    result = value
    for pattern in _TOKEN_PATTERNS:
        result = pattern.sub(_MASK, result)
    return result


def is_token_like(key: str) -> bool:
    """Check if a key name suggests it contains sensitive data."""
    key_lower = key.lower()
    return (
        key_lower in _SENSITIVE_KEYS
        or any(part in key_lower for part in ("password", "token", "secret"))
    )


def mask_sensitive_fields(data: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of dict with sensitive fields masked."""
    if not isinstance(data, dict):
        return data
    result = {}
    for key, value in data.items():
        if is_token_like(key):
            result[key] = _MASK
        elif isinstance(value, dict):
            result[key] = mask_sensitive_fields(value)
        elif isinstance(value, str):
            result[key] = mask_token(value)
        else:
            result[key] = value
    return result


def sanitize_log_context(context: dict[str, Any]) -> dict[str, Any]:
    """Sanitize a log context dict, masking all sensitive fields."""
    return mask_sensitive_fields(context)
