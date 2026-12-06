"""HMAC-SHA256 signing and verification for critical WebSocket actions.

Canonical source for signature policy — the action registry in
``actions.py`` determines which actions are critical.

Nonce 防重放：使用进程内 OrderedDict + sqlite 持久化双层存储。
进程重启后从 sqlite 恢复未过期的 nonce，关闭重启窗口内的重放攻击面。
nonce 占位在签名校验通过后进行，避免无效签名污染 nonce 表。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import secrets
import sqlite3
import threading
import time
import uuid
from collections import OrderedDict
from datetime import date, datetime
from pathlib import Path
from typing import Any

from node_agent.protocol.actions import needs_signature as _registry_needs_signature

ALLOWED_TIME_DRIFT = 300
MAX_NONCE_CACHE_SIZE = 2048

_seen_nonces: OrderedDict[str, float] = OrderedDict()
_seen_nonces_lock = threading.Lock()

__all__ = [
    "generate_signature",
    "verify_signature",
    "needs_signature",
]


def _canonical_payload_hash(payload: dict) -> str:
    def _json_default(value: object):
        if isinstance(value, (datetime, date)):
            return value.isoformat()
        if isinstance(value, uuid.UUID):
            return str(value)
        raise TypeError(f"unsupported signature payload type: {type(value).__name__}")

    return hashlib.sha256(
        json.dumps(
            payload,
            default=_json_default,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


def _nonce_db_path() -> Path:
    """nonce 持久化 sqlite 路径（data/security/nonce_store.db）。"""
    try:
        from utils.security import safe_data_dir
        return safe_data_dir("security", create=True) / "nonce_store.db"
    except Exception:
        # 测试/无 data_root 环境下回退到临时文件
        return Path.home() / ".tenon_node" / "nonce_store.db"


_NONCE_DB_LOCK = threading.Lock()
_nonce_db: sqlite3.Connection | None = None


def _get_nonce_db() -> sqlite3.Connection | None:
    """懒初始化 nonce 持久化连接（单例）。返回 None 表示不可用（仅降级到内存）。"""
    global _nonce_db
    if _nonce_db is not None:
        return _nonce_db
    with _NONCE_DB_LOCK:
        if _nonce_db is not None:
            return _nonce_db
        try:
            path = _nonce_db_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(path), check_same_thread=False, timeout=5)
            conn.execute(
                "CREATE TABLE IF NOT EXISTS seen_nonces ("
                "  nonce_key TEXT PRIMARY KEY,"
                "  seen_at REAL NOT NULL"
                ")"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_seen_nonces_seen_at ON seen_nonces(seen_at)")
            conn.commit()
            _nonce_db = conn
            return _nonce_db
        except Exception:
            return None


def _persist_nonce(nonce_key: str, seen_at: float) -> None:
    db = _get_nonce_db()
    if db is None:
        return
    try:
        with _NONCE_DB_LOCK:
            db.execute(
                "INSERT OR IGNORE INTO seen_nonces (nonce_key, seen_at) VALUES (?, ?)",
                (nonce_key, seen_at),
            )
            db.commit()
    except Exception:
        pass


def _nonce_seen_persisted(nonce_key: str) -> bool:
    db = _get_nonce_db()
    if db is None:
        return False
    try:
        with _NONCE_DB_LOCK:
            cur = db.execute(
                "SELECT 1 FROM seen_nonces WHERE nonce_key = ? LIMIT 1",
                (nonce_key,),
            )
            return cur.fetchone() is not None
    except Exception:
        return False


def _sweep_expired_nonces(now: float) -> None:
    """清理已过期的 nonce（超过 ALLOWED_TIME_DRIFT）。"""
    # 内存层：在 _seen_nonces_lock 保护下清理，避免并发迭代/修改崩溃
    with _seen_nonces_lock:
        while _seen_nonces and now - next(iter(_seen_nonces.values())) > ALLOWED_TIME_DRIFT:
            _seen_nonces.popitem(last=False)
    # 持久层
    db = _get_nonce_db()
    if db is None:
        return
    try:
        with _NONCE_DB_LOCK:
            db.execute("DELETE FROM seen_nonces WHERE seen_at < ?", (now - ALLOWED_TIME_DRIFT,))
            db.commit()
    except Exception:
        pass


def _claim_nonce(nonce_key: str, now: float) -> bool:
    """原子占位 nonce：内存 + 持久层都未见过才返回 True。

    返回 True 表示本次签名首次见到，可放行；False 表示重放。
    统一在 _seen_nonces_lock 内完成内存校验、持久层查重与落盘（锁序恒为
    _seen_nonces_lock -> _NONCE_DB_LOCK），消除并发重放 TOCTOU 窗口。
    """
    with _seen_nonces_lock:
        if nonce_key in _seen_nonces:
            return False
        if _nonce_seen_persisted(nonce_key):
            return False
        _seen_nonces[nonce_key] = now
        while len(_seen_nonces) > MAX_NONCE_CACHE_SIZE:
            _seen_nonces.popitem(last=False)
        _persist_nonce(nonce_key, now)
        return True


def generate_signature(token: str, action: str, payload: dict) -> dict[str, str]:
    timestamp = str(time.time())
    nonce = secrets.token_hex(16)
    payload_hash = _canonical_payload_hash(payload)
    message = f"{action}:{timestamp}:{nonce}:{payload_hash}"
    signature = hmac.new(
        token.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {"timestamp": timestamp, "nonce": nonce, "signature": signature}


def verify_signature(token: str, action: str, payload: dict, sign_data: dict[str, Any]) -> bool:
    try:
        if not isinstance(sign_data, dict):
            return False
        timestamp = sign_data.get("timestamp")
        nonce = sign_data.get("nonce")
        signature = sign_data.get("signature")
        if not (timestamp and nonce and signature):
            return False
        if not isinstance(nonce, str) or not isinstance(signature, str):
            return False
        req_time = float(timestamp)
        now = time.time()
        if not math.isfinite(req_time) or abs(now - req_time) > ALLOWED_TIME_DRIFT:
            return False
        payload_hash = _canonical_payload_hash(payload)
        message = f"{action}:{timestamp}:{nonce}:{payload_hash}"
        expected = hmac.new(
            token.encode("utf-8"),
            message.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, signature):
            return False
        # 签名校验通过后占位 nonce，防重放（内存 + sqlite 双层）
        if not _claim_nonce(f"{action}:{nonce}:{signature}", now):
            return False
        _sweep_expired_nonces(now)
        return True
    except (ValueError, TypeError, KeyError):
        return False


def needs_signature(action: str) -> bool:
    return _registry_needs_signature(action)
