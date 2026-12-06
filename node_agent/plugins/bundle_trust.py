"""Panel 发布节点插件 bundle 的信任锚与 ML-DSA-87 验签。"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import tarfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey

from node_agent.protocol.parsers import PluginSyncPayload
from node_agent.protocol.parsers import parse_plugin_sync


BUNDLE_SIGNATURE_SCHEMA = "tenon.node-plugin-bundle.v2"
BUNDLE_SIGNATURE_SCHEME = "ml-dsa-87"
MLDSA87_PUBLIC_KEY_BYTES = 2592
MLDSA87_SIGNATURE_BYTES = 4627
MAX_SIGNATURE_LIFETIME_SECONDS = 24 * 60 * 60
MAX_CLOCK_SKEW_SECONDS = 300
MAX_ARCHIVE_MEMBERS = 4096
MAX_EXTRACTED_BYTES = 256 * 1024 * 1024
MAX_HANDLER_BYTES = 512 * 1024
METADATA_FILE = ".panel-bundle.json"
ARCHIVE_FILE = ".panel-bundle.tar.gz"
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


@dataclass(frozen=True)
class VerifiedInstalledBundle:
    """从原始签名归档恢复的节点插件执行输入。"""

    payload: PluginSyncPayload
    manifest: dict[str, object]
    handler_source: str

    @property
    def plugin_id(self) -> str:
        """返回签名绑定的插件 ID。"""
        return self.payload.plugin_id

    @property
    def version(self) -> str:
        """返回签名绑定的插件版本。"""
        return self.payload.version


def canonical_bundle_signature_payload(payload: PluginSyncPayload) -> bytes:
    """构建与 Panel 完全一致的签名消息。"""
    statement = {
        "archive_format": payload.archive_format,
        "expires_at": payload.signature_expires_at,
        "issued_at": payload.signature_issued_at,
        "plugin_id": payload.plugin_id,
        "schema": BUNDLE_SIGNATURE_SCHEMA,
        "sha256": payload.sha256.lower(),
        "size_bytes": payload.size_bytes,
        "sync_request_id": payload.sync_request_id,
        "version": payload.version,
    }
    return json.dumps(
        statement,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")


def trusted_signing_keys(
    config_getter: Callable[[], dict[str, object]],
) -> dict[str, MLDSA87PublicKey]:
    """从节点配置读取并严格解析可轮换的 ML-DSA-87 发布公钥。"""
    config = config_getter() or {}
    runtime = config.get("plugin_runtime") if isinstance(config, dict) else None
    raw_keys = runtime.get("trusted_signing_keys", ()) if isinstance(runtime, Mapping) else ()
    if isinstance(raw_keys, str):
        entries: Sequence[object] = tuple(item.strip() for item in raw_keys.split(",") if item.strip())
    elif isinstance(raw_keys, Sequence) and not isinstance(raw_keys, (bytes, bytearray)):
        entries = raw_keys
    else:
        raise ValueError("plugin_runtime.trusted_signing_keys 必须是字符串列表")
    parsed: dict[str, MLDSA87PublicKey] = {}
    for raw_entry in entries:
        entry = str(raw_entry or "").strip()
        key_id, separator, encoded_key = entry.rpartition(":")
        if not separator or not _KEY_ID_RE.fullmatch(key_id):
            raise ValueError("节点插件发布公钥描述非法")
        try:
            public_bytes = base64.b64decode(encoded_key.encode("ascii"), validate=True)
        except (UnicodeEncodeError, ValueError) as exc:
            raise ValueError(f"节点插件发布公钥 {key_id} 不是合法 base64") from exc
        if len(public_bytes) != MLDSA87_PUBLIC_KEY_BYTES:
            raise ValueError(f"节点插件发布公钥 {key_id} 长度非法")
        if key_id in parsed:
            raise ValueError(f"节点插件发布公钥 key id 重复: {key_id}")
        parsed[key_id] = MLDSA87PublicKey.from_public_bytes(public_bytes)
    if not parsed:
        raise PermissionError("节点未配置可信插件发布公钥，拒绝安装")
    return parsed


def verify_bundle_signature(
    payload: PluginSyncPayload,
    *,
    config_getter: Callable[[], dict[str, object]],
    now: int | None = None,
    enforce_freshness: bool = True,
) -> None:
    """在任何网络下载发生前验证发布者身份、签名和时效。"""
    if payload.signature_schema != BUNDLE_SIGNATURE_SCHEMA:
        raise ValueError("节点插件 bundle signature schema 不受支持")
    if payload.signature_scheme != BUNDLE_SIGNATURE_SCHEME:
        raise ValueError("节点插件 bundle signature scheme 不受支持")
    issued_at = payload.signature_issued_at
    expires_at = payload.signature_expires_at
    if issued_at >= expires_at:
        raise ValueError("节点插件 bundle 签名时间窗口非法")
    if expires_at - issued_at > MAX_SIGNATURE_LIFETIME_SECONDS:
        raise ValueError("节点插件 bundle 签名有效期过长")
    if enforce_freshness:
        current_time = int(time.time()) if now is None else int(now)
        if issued_at > current_time + MAX_CLOCK_SKEW_SECONDS:
            raise PermissionError("节点插件 bundle 签名尚未生效")
        if expires_at < current_time - MAX_CLOCK_SKEW_SECONDS:
            raise PermissionError("节点插件 bundle 签名已过期")
    public_key = trusted_signing_keys(config_getter).get(payload.signing_key_id)
    if public_key is None:
        raise PermissionError(f"节点不信任插件发布密钥: {payload.signing_key_id}")
    try:
        signature = base64.b64decode(payload.bundle_signature.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError) as exc:
        raise ValueError("节点插件 bundle 签名不是合法 base64") from exc
    if len(signature) != MLDSA87_SIGNATURE_BYTES:
        raise ValueError("节点插件 bundle 签名长度非法")
    try:
        public_key.verify(signature, canonical_bundle_signature_payload(payload))
    except InvalidSignature as exc:
        raise PermissionError("节点插件 bundle 发布签名验证失败") from exc


def verify_installed_bundle(
    plugin_root: object,
    *,
    config_getter: Callable[[], dict[str, object]],
) -> VerifiedInstalledBundle:
    """从原始签名归档复验并恢复插件 manifest 与处理器源码。"""
    root = Path(plugin_root).resolve()
    metadata_path = root / METADATA_FILE
    if not metadata_path.is_file() or metadata_path.is_symlink():
        raise PermissionError("节点插件缺少 Panel 签名安装元数据")
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PermissionError("节点插件 Panel 签名安装元数据不可读") from exc
    if not isinstance(metadata, dict):
        raise PermissionError("节点插件 Panel 签名安装元数据非法")
    allowed_fields = {
        "plugin_id",
        "version",
        "sha256",
        "size_bytes",
        "archive_format",
        "signature_schema",
        "signature_scheme",
        "signing_key_id",
        "bundle_signature",
        "signature_issued_at",
        "signature_expires_at",
        "sync_request_id",
    }
    if set(metadata) != allowed_fields:
        raise PermissionError("节点插件 Panel 签名安装元数据字段不完整")
    payload = parse_plugin_sync({
        **metadata,
        "bundle_url": "https://installed.invalid/plugin-bundle.tar.gz",
    })
    verify_bundle_signature(
        payload,
        config_getter=config_getter,
        enforce_freshness=False,
    )
    archive_path = root / ARCHIVE_FILE
    if not archive_path.is_file() or archive_path.is_symlink():
        raise PermissionError("节点插件缺少原始签名归档")
    archive_bytes = archive_path.read_bytes()
    if len(archive_bytes) != payload.size_bytes:
        raise PermissionError("节点插件原始签名归档大小不匹配")
    if hashlib.sha256(archive_bytes).hexdigest() != payload.sha256:
        raise PermissionError("节点插件原始签名归档哈希不匹配")

    files = _verified_archive_files(archive_bytes)
    manifest_bytes = files.get("plugin.json")
    handler_bytes = files.get("handler.py")
    if manifest_bytes is None or handler_bytes is None:
        raise PermissionError("节点插件原始签名归档缺少 plugin.json 或 handler.py")
    if len(handler_bytes) > MAX_HANDLER_BYTES:
        raise PermissionError("节点插件 handler.py 超出大小限制")
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        handler_source = handler_bytes.decode("utf-8")
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PermissionError("节点插件签名归档内容无法解析") from exc
    if not isinstance(manifest, dict):
        raise PermissionError("节点插件签名 manifest 顶层必须是对象")
    if str(manifest.get("id") or "") != payload.plugin_id:
        raise PermissionError("节点插件签名 manifest owner 不匹配")
    if str(manifest.get("version") or "") != payload.version:
        raise PermissionError("节点插件签名 manifest version 不匹配")

    expected_files = set(files)
    actual_files = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if (path.is_file() or path.is_symlink())
        and path.name not in {METADATA_FILE, ARCHIVE_FILE}
    }
    if actual_files != expected_files:
        raise PermissionError("节点插件安装目录与原始签名归档文件集合不一致")
    for relative_path, expected_bytes in files.items():
        installed_path = root.joinpath(*PurePosixPath(relative_path).parts)
        if installed_path.is_symlink() or not installed_path.is_file():
            raise PermissionError(f"节点插件安装文件非法: {relative_path}")
        if installed_path.read_bytes() != expected_bytes:
            raise PermissionError(f"节点插件安装文件已被篡改: {relative_path}")
    return VerifiedInstalledBundle(
        payload=payload,
        manifest={str(key): value for key, value in manifest.items()},
        handler_source=handler_source,
    )


def _verified_archive_files(archive_bytes: bytes) -> dict[str, bytes]:
    """安全读取签名 tar.gz 中的普通文件。"""
    files: dict[str, bytes] = {}
    total_size = 0
    try:
        archive = tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz")
    except tarfile.TarError as exc:
        raise PermissionError("节点插件原始签名归档无法打开") from exc
    with archive:
        members = archive.getmembers()
        if len(members) > MAX_ARCHIVE_MEMBERS:
            raise PermissionError("节点插件原始签名归档成员过多")
        for member in members:
            relative = PurePosixPath(member.name)
            if (
                not member.name
                or relative.is_absolute()
                or ".." in relative.parts
                or relative.as_posix() in {METADATA_FILE, ARCHIVE_FILE}
                or member.issym()
                or member.islnk()
                or member.isdev()
                or member.isfifo()
            ):
                raise PermissionError(f"节点插件原始签名归档成员非法: {member.name}")
            if member.isdir():
                continue
            path_key = relative.as_posix()
            if not member.isfile() or path_key in files:
                raise PermissionError(f"节点插件原始签名归档成员非法: {member.name}")
            total_size += member.size
            if total_size > MAX_EXTRACTED_BYTES:
                raise PermissionError("节点插件原始签名归档解压后超出限制")
            source = archive.extractfile(member)
            if source is None:
                raise PermissionError(f"节点插件原始签名归档成员不可读: {member.name}")
            files[path_key] = source.read()
    return files


__all__ = [
    "BUNDLE_SIGNATURE_SCHEMA",
    "BUNDLE_SIGNATURE_SCHEME",
    "VerifiedInstalledBundle",
    "canonical_bundle_signature_payload",
    "trusted_signing_keys",
    "verify_bundle_signature",
    "verify_installed_bundle",
]
