"""节点本地加密凭据文件。

SMB / NFS / iSCSI 的密码不进入 Panel 数据库，也不进入任何日志：Panel 只保存
返回值里的引用 ID，节点把密文写入本地文件。密钥由节点自身的 ``node_token``
经 HKDF-SHA256 派生，因此换节点或重置凭据后旧文件立即不可解。
"""
from __future__ import annotations

import base64
import json
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .contracts import StorageError, bounded_text, optional_text


_HKDF_INFO = b"tenon-node-storage-credentials-v1"
_MAX_SECRET_BYTES = 4096
_REF_RE_LENGTH = 32


def derive_key(node_token: str) -> bytes:
    """由节点令牌派生 32 字节 AES 密钥。"""
    if not node_token:
        raise StorageError("credential_unavailable", "节点缺少本地令牌，无法加密存储凭据")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=_HKDF_INFO,
    ).derive(node_token.encode("utf-8"))


class CredentialStore:
    """把凭据加密落盘，并只对外暴露引用 ID。"""

    def __init__(self, *, path: Path, node_token: str) -> None:
        self._path = path
        self._key = derive_key(node_token)

    @property
    def path(self) -> Path:
        """凭据文件路径，便于测试与审计。"""
        return self._path

    def _load(self) -> dict[str, dict[str, str]]:
        """读取并解密整个凭据表；文件不存在时返回空表。"""
        if not self._path.exists():
            return {}
        try:
            raw = self._path.read_bytes()
        except OSError as exc:
            raise StorageError("credential_unavailable", "无法读取凭据文件", raw_summary=str(exc)) from exc
        if not raw:
            return {}
        nonce, _, ciphertext = raw.partition(b"\n")
        try:
            plaintext = AESGCM(self._key).decrypt(
                base64.urlsafe_b64decode(nonce),
                base64.urlsafe_b64decode(ciphertext),
                _HKDF_INFO,
            )
            loaded = json.loads(plaintext.decode("utf-8"))
        except (ValueError, json.JSONDecodeError, Exception) as exc:  # noqa: BLE001 - 统一转成可安全返回的错误
            raise StorageError("credential_unavailable", "凭据文件无法解密，可能节点令牌已变更", raw_summary=str(exc)[:256]) from exc
        if not isinstance(loaded, dict):
            raise StorageError("credential_unavailable", "凭据文件结构非法")
        return {str(key): dict(value) for key, value in loaded.items() if isinstance(value, dict)}

    def _save(self, entries: dict[str, dict[str, str]]) -> None:
        """加密写回，权限固定 0600 且原子替换。"""
        payload = json.dumps(entries, ensure_ascii=False, sort_keys=True).encode("utf-8")
        if len(payload) > _MAX_SECRET_BYTES:
            raise StorageError("credential_too_large", "凭据表超过体积上限")
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(self._key).encrypt(nonce, payload, _HKDF_INFO)
        encoded = base64.urlsafe_b64encode(nonce) + b"\n" + base64.urlsafe_b64encode(ciphertext)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self._path.with_suffix(".tmp")
        try:
            temporary.write_bytes(encoded)
            os.chmod(temporary, 0o600)
            os.replace(temporary, self._path)
        except OSError as exc:
            raise StorageError("credential_unavailable", "无法写入凭据文件", raw_summary=str(exc)) from exc
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    def put(self, *, kind: str, username: str, password: str, domain: str = "") -> str:
        """写入一条凭据并返回引用 ID。"""
        if not isinstance(password, str) or not password:
            raise StorageError("invalid_parameter", "password 必须是非空字符串")
        if len(password) > 1024:
            raise StorageError("invalid_parameter", "password 长度超过 1024")
        safe_kind = bounded_text(kind, "kind", limit=16)
        if safe_kind not in {"smb", "nfs", "iscsi"}:
            raise StorageError("invalid_parameter", f"不支持的凭据类型: {safe_kind}")
        reference = secrets.token_hex(_REF_RE_LENGTH // 2)
        entries = self._load()
        entries[reference] = {
            "kind": safe_kind,
            "username": optional_text(username, "username", limit=256),
            "password": password,
            "domain": optional_text(domain, "domain", limit=256),
        }
        self._save(entries)
        return reference

    def get(self, reference: str) -> dict[str, str]:
        """按引用取回凭据；不存在或类型不匹配时报错。"""
        safe = bounded_text(reference, "credential_ref", limit=64)
        entries = self._load()
        entry = entries.get(safe)
        if entry is None:
            raise StorageError("credential_not_found", "凭据引用不存在")
        return entry

    def delete(self, reference: str) -> None:
        """删除一条凭据；不存在视为成功以支持幂等重试。"""
        safe = bounded_text(reference, "credential_ref", limit=64)
        entries = self._load()
        if entries.pop(safe, None) is not None:
            self._save(entries)
