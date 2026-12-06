"""Tenon-Node 对称加密与短时效票据解密工具（HKDF-SHA384 + AES-256-GCM）。"""
from __future__ import annotations

import base64
import json
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

V2_PREFIX = "enc:v2:"
_HKDF_SALT = b"tenon.aead.v2"
_NONCE_BYTES = 12
_MIN_AEAD_BYTES = _NONCE_BYTES + 16


class NodeCryptoError(ValueError):
    """节点侧 AES-256-GCM 解密或票据校验失败。"""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    if not isinstance(encoded, str) or not encoded:
        raise NodeCryptoError("密文编码为空")
    padding = "=" * (-len(encoded) % 4)
    try:
        raw = base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    except (UnicodeEncodeError, ValueError) as exc:
        raise NodeCryptoError("密文 base64url 解码失败") from exc
    if _b64url_encode(raw) != encoded:
        raise NodeCryptoError("密文不是规范 base64url 编码")
    return raw


def decrypt_ephemeral_token(
    secret: bytes | str,
    token: str,
    *,
    domain: str,
    max_age_seconds: int,
    now: float | None = None,
) -> dict[str, Any]:
    """解密并验证 Panel 下发的 ``enc:v2:`` 短时效凭据票据。"""
    if not isinstance(token, str) or not token.startswith(V2_PREFIX):
        raise NodeCryptoError("仅支持 enc:v2 AES-256-GCM 密文票据")
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not secret_bytes:
        raise NodeCryptoError("节点共享密钥为空")
    raw = _b64url_decode(token[len(V2_PREFIX) :])
    if len(raw) < _MIN_AEAD_BYTES:
        raise NodeCryptoError("密文长度不足")
    nonce = raw[:_NONCE_BYTES]
    ct = raw[_NONCE_BYTES:]
    domain_bytes = domain.encode("ascii")
    key = HKDF(
        algorithm=hashes.SHA384(),
        length=32,
        salt=_HKDF_SALT,
        info=domain_bytes,
    ).derive(secret_bytes)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ct, domain_bytes)
    except InvalidTag as exc:
        raise NodeCryptoError("密文认证失败") from exc
    try:
        data = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NodeCryptoError("票据载荷不是合法 JSON") from exc
    if not isinstance(data, dict):
        raise NodeCryptoError("票据载荷必须是对象")
    current = time.time() if now is None else float(now)
    issued_at = float(data.get("issued_at") or 0)
    expires_at = float(data.get("expires_at") or 0)
    if issued_at <= 0 or expires_at <= 0:
        raise NodeCryptoError("票据缺少时间戳")
    if current > expires_at or (current - issued_at) > max_age_seconds:
        raise NodeCryptoError("终端密码票据已过期")
    return data
