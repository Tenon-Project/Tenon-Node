import hashlib
import hmac
import json
import math
import threading
import time
import secrets
from collections import OrderedDict

ALLOWED_TIME_DRIFT = 300  # 5分钟时间容差
MAX_NONCE_CACHE_SIZE = 2048
_seen_nonces: OrderedDict[str, float] = OrderedDict()
_seen_nonces_lock = threading.Lock()

CRITICAL_ACTIONS = {
    "execute:run_shell",
    "download_file:add_tasks",
    "task:add",
    "task:remove",
    "task:reload",
    "terminal:create_session",
    "terminal:close_session",
    "terminal:input",
    "terminal:resize",
    "process_list:kill",
    "node:close",
    "node:init_config",
    "file_manager:list",
    "file_manager:read",
    "file_manager:write",
    "file_manager:mkdir",
    "file_manager:delete",
    "file_manager:rename",
    "file_manager:chmod",
    "file_manager:upload",
    "file_manager:result",
    "remote_desktop:prepare",
    "remote_desktop:close",
    "docker:image:pull",
    "docker:image:build",
    "docker:image:remove",
    "docker:image:tag",
    "docker:image:prune",
    "docker:container:create",
    "docker:container:list",
    "docker:container:start",
    "docker:container:stop",
    "docker:container:restart",
    "docker:container:kill",
    "docker:container:pause",
    "docker:container:unpause",
    "docker:container:remove",
    "docker:container:rename",
    "docker:container:update",
    "docker:container:exec",
    "docker:network:create",
    "docker:network:remove",
    "docker:network:connect",
    "docker:network:disconnect",
    "docker:network:prune",
    "docker:volume:create",
    "docker:volume:remove",
    "docker:volume:prune",
    "docker:config:update",
    "docker:config:reload",
    "docker:config:restart_service",
    "docker:compose:save",
    "docker:compose:up",
    "docker:compose:down",
    "docker:compose:start",
    "docker:compose:stop",
    "docker:compose:restart",
    "docker:compose:pull",
    "docker:compose:build",
    "docker:compose:rm",
    "docker:compose:delete",
    "docker:result",
    "plugin:uninstall",
    "plugin:uninstall:result",
}


def _canonical_payload_hash(payload: dict) -> str:
    return hashlib.sha512(
        json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')
    ).hexdigest()


def generate_signature(token: str, action: str, payload: dict) -> dict:
    """
    生成HMAC-SHA512签名
    :param token: 共享密钥（node_token）
    :param action: 消息动作
    :param payload: 消息载荷
    :return: {"timestamp": str, "nonce": str, "signature": str}
    """
    timestamp = str(time.time())
    nonce = secrets.token_hex(16)
    payload_hash = _canonical_payload_hash(payload)
    message = f"{action}:{timestamp}:{nonce}:{payload_hash}"
    signature = hmac.new(
        token.encode('utf-8'),
        message.encode('utf-8'),
        hashlib.sha512
    ).hexdigest()
    return {
        "timestamp": timestamp,
        "nonce": nonce,
        "signature": signature,
    }


def verify_signature(token: str, action: str, payload: dict, sign_data: dict) -> bool:
    """
    验证HMAC-SHA512签名
    :param token: 共享密钥
    :param action: 消息动作
    :param payload: 消息载荷
    :param sign_data: {"timestamp": str, "nonce": str, "signature": str}
    :return: 签名是否有效
    """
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
        if not math.isfinite(req_time) or abs(time.time() - req_time) > ALLOWED_TIME_DRIFT:
            return False
        nonce_key = f"{action}:{nonce}:{signature}"
        payload_hash = _canonical_payload_hash(payload)
        message = f"{action}:{timestamp}:{nonce}:{payload_hash}"
        expected = hmac.new(
            token.encode('utf-8'),
            message.encode('utf-8'),
            hashlib.sha512
        ).hexdigest()
        if not hmac.compare_digest(expected, signature):
            return False
        now = time.time()
        with _seen_nonces_lock:
            if nonce_key in _seen_nonces:
                return False
            _seen_nonces[nonce_key] = now
            while _seen_nonces and (len(_seen_nonces) > MAX_NONCE_CACHE_SIZE or now - next(iter(_seen_nonces.values())) > ALLOWED_TIME_DRIFT):
                _seen_nonces.popitem(last=False)
        return True
    except (ValueError, TypeError, KeyError):
        return False


def needs_signature(action: str) -> bool:
    """检查该动作是否需要签名验证"""
    if action in CRITICAL_ACTIONS:
        return True
    if action.startswith('plugin:'):
        parts = action.split(':')
        if len(parts) >= 3:
            return True
    return False
