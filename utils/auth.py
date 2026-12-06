import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import time

import aiohttp
from utils.logger import logger


ACCESS_TOKEN_REAUTH_WINDOW_SECONDS = 300


def access_token_expires_soon(
    token: str | None,
    *,
    within_seconds: int = ACCESS_TOKEN_REAUTH_WINDOW_SECONDS,
    now: float | None = None,
) -> bool:
    """仅解析 JWT 的 ``exp`` 作为重认证时机提示。

    签名仍由 Panel 在握手时验证；这里不把未验证的 payload 当作身份依据。
    无法解析时按即将过期处理，回到节点 HMAC 认证流程获取新 token。
    """
    try:
        payload_segment = str(token or "").split(".")[1]
        padding = "=" * (-len(payload_segment) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_segment + padding))
        expires_at = float(payload["exp"])
        current_time = time.time() if now is None else float(now)
        return expires_at <= current_time + max(0, int(within_seconds))
    except (IndexError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return True


def generate_node_signature(node_name: str, node_token: str) -> dict:
    timestamp = str(time.time())
    nonce = secrets.token_hex(16)
    message = f"{node_name}:{timestamp}:{nonce}"
    signature = hmac.new(
        node_token.encode('utf-8'),
        message.encode('utf-8'),
        hashlib.sha512
    ).hexdigest()
    return {
        "timestamp": timestamp,
        "nonce": nonce,
        "signature": signature,
    }

async def authenticate(session, auth_path, auth_data):
    """
    客户端认证
    返回 (session, auth_status, access_token, refresh_token)
    """
    node_name = auth_data.get("node_name")
    node_token = auth_data.get("signing_token") or auth_data.get("node_token")
    if not node_name or not node_token:
        logger.error("认证参数不完整")
        return session, False, None, None

    sign_data = generate_node_signature(node_name, node_token)
    auth_payload = {
        "node_name": node_name,
        "timestamp": sign_data["timestamp"],
        "nonce": sign_data["nonce"],
        "signature": sign_data["signature"],
    }

    try:
        async with session.post(auth_path, json=auth_payload, timeout=aiohttp.ClientTimeout(total=10)) as resp:
            try:
                data = await resp.json()
                if data.get("status") == 1:
                    res_data = data.get('data', {})
                    access_token = res_data.get("access")
                    refresh_token = res_data.get("refresh")
                    if not access_token:
                        logger.error("认证失败，缺少access token")
                        return session, False, None, None
                    server_name = res_data.get("server_name", "未知")
                    logger.success(f'认证成功，欢迎连接：{server_name}')
                    return session, True, access_token, refresh_token
                else:
                    logger.error(f"认证失败: {data.get('msg', '未知错误')}({data.get('status')})")
                    return session, False, None, None
            except Exception as e:
                logger.error(f"服务端返回了无效认证消息(http code:{resp.status})")
                return session, False, None, None
    except asyncio.exceptions.TimeoutError:
        logger.error("验证超时，请检查服务器")
        return session, False, None, None
    except aiohttp.ClientError as e:
        logger.error(f"连接服务端失败: {e}")
        return session, False, None, None


def verify_password(hashed_password, password, salt):
    """
    验证密码（兼容旧 PBKDF2-HMAC-SHA256 与 Argon2id 格式）
    """
    stored = str(hashed_password or "")
    raw_password = str(password or "").encode("utf-8")
    if stored.startswith("argon2id$"):
        import re
        from cryptography.exceptions import InvalidKey
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

        matched = re.fullmatch(
            r"^argon2id\$v=(?P<version>\d+)\$m=(?P<memory>\d+),t=(?P<iterations>\d+),p=(?P<lanes>\d+)"
            r"\$(?P<salt>[A-Za-z0-9+/=_-]+)\$(?P<digest>[A-Za-z0-9+/=_-]+)$",
            stored,
        )
        if not matched or int(matched.group("version")) != 19:
            return False
        try:
            s = matched.group("salt")
            d = matched.group("digest")
            salt_bytes = base64.urlsafe_b64decode((s + "=" * (-len(s) % 4)).encode("ascii"))
            expected_digest = base64.urlsafe_b64decode((d + "=" * (-len(d) % 4)).encode("ascii"))
            Argon2id(
                salt=salt_bytes,
                length=len(expected_digest),
                iterations=int(matched.group("iterations")),
                lanes=int(matched.group("lanes")),
                memory_cost=int(matched.group("memory")),
            ).verify(raw_password, expected_digest)
            return True
        except (InvalidKey, ValueError, TypeError):
            return False
    expected = hashlib.pbkdf2_hmac(
        'sha256',
        raw_password,
        str(salt or "").encode('utf-8'),
        100000
    ).hex()
    return hmac.compare_digest(stored, expected)
