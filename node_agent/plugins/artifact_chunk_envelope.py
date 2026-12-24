"""Authenticated confidential transport for bounded guarded artifact chunks."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from uuid import UUID

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_DOMAIN = b"tenon-guarded-artifact-chunk-v1"
_ACTION = re.compile(r"plugin:[A-Za-z0-9_.-]{1,64}:collect_chunk\Z")
_HANDLE = re.compile(r"dispatch-[a-f0-9]{64}\Z")
_TRANSFER = re.compile(r"[a-f0-9]{32}\Z")
_HEX = re.compile(r"[a-f0-9]{64}\Z")
_TOKEN = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
MAX_BYTES = 524288
MAX_PLAINTEXT = 720000


class ArtifactEnvelopeError(ValueError):
    pass


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _uuid(value):
    try:
        if type(value) is not str or str(UUID(value)) != value:
            raise ValueError()
    except (TypeError, ValueError, AttributeError):
        raise ArtifactEnvelopeError("invalid guarded artifact UUID") from None
    return value


def _handle(value):
    handle = value.get("handle_id") or value.get("attempt_id")
    if type(handle) is not str or not _HANDLE.fullmatch(handle):
        raise ArtifactEnvelopeError("invalid guarded artifact execution")
    if value.get("handle_id") and value.get("attempt_id") and value["handle_id"] != value["attempt_id"]:
        raise ArtifactEnvelopeError("ambiguous guarded artifact execution")
    return handle


def _scope(node_uuid, action, request):
    if type(action) is not str or not _ACTION.fullmatch(action):
        raise ArtifactEnvelopeError("invalid guarded artifact action")
    transfer, request_id = request.get("transfer_id"), request.get("request_id")
    idx, offset, length = request.get("index"), request.get("offset"), request.get("length")
    if (type(transfer) is not str or not _TRANSFER.fullmatch(transfer)
            or type(request_id) is not str or not _TOKEN.fullmatch(request_id)
            or type(idx) is not int or not 0 <= idx < 128
            or type(offset) is not int or not 0 <= offset <= 1024**3
            or type(length) is not int or not 1 <= length <= MAX_BYTES or offset + length > 1024**3):
        raise ArtifactEnvelopeError("invalid guarded artifact range")
    scope = {"node_uuid": _uuid(node_uuid), "action": action, "job_id": _uuid(request.get("job_id")),
            "handle_id": _handle(request), "artifact_attempt_id": _uuid(request.get("artifact_attempt_id")),
            "transfer_id": transfer, "index": idx, "offset": offset, "length": length, "request_id": request_id}
    if "attempt_generation" in request:
        generation = request["attempt_generation"]
        if type(generation) is not int or not 1 <= generation <= 2**63-1:
            raise ArtifactEnvelopeError("invalid guarded artifact generation")
        scope["attempt_generation"] = generation
    if "project_id" in request or "container_id" in request:
        container = request.get("container_id")
        if type(container) is not str or not _HEX.fullmatch(container):
            raise ArtifactEnvelopeError("invalid guarded artifact container")
        scope["project_id"] = _uuid(request.get("project_id"))
        scope["container_id"] = container
    return scope


def _pub(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _key_id(key):
    return hashlib.sha256(_DOMAIN+b"/kid/"+_pub(key)).hexdigest()


def _public(value):
    if type(value) is not str or not _HEX.fullmatch(value):
        raise ArtifactEnvelopeError("invalid guarded artifact public key")
    return X25519PublicKey.from_public_bytes(bytes.fromhex(value))


def _private(secret, scope):
    if type(secret) is not str or len(secret) < 32:
        raise ArtifactEnvelopeError("guarded artifact host key unavailable")
    seed = HKDF(algorithm=hashes.SHA256(), length=32, salt=hashlib.sha256(_DOMAIN+b"/host").digest(),
                info=_DOMAIN+b"/scope/"+_canonical(scope)).derive(secret.encode())
    return X25519PrivateKey.from_private_bytes(seed)


def _aead(shared, metadata):
    return AESGCM(HKDF(algorithm=hashes.SHA256(), length=32, salt=hashlib.sha256(_DOMAIN+b"/shared").digest(),
                       info=_DOMAIN+b"/aead/"+hashlib.sha256(metadata).digest()).derive(shared))


def host_public_key(node_uuid, action, request, *, secret):
    return _pub(_private(secret, _scope(node_uuid, action, request)).public_key()).hex()


def _validate_result(scope, result):
    if type(result) is not dict or result.get("protocol") != "guarded_chunk_v1":
        raise ArtifactEnvelopeError("invalid guarded artifact result")
    for key in ("job_id", "artifact_attempt_id", "transfer_id", "index", "offset"):
        if result.get(key) != scope[key]:
            raise ArtifactEnvelopeError("guarded artifact result binding mismatch")
    if (type(result.get("index")) is not int or type(result.get("offset")) is not int
            or _handle(result) != scope["handle_id"] or type(result.get("size_bytes")) is not int or result["size_bytes"] != scope["length"]):
        raise ArtifactEnvelopeError("guarded artifact length mismatch")
    if "attempt_generation" in scope and (type(result.get("attempt_generation")) is not int or result["attempt_generation"] != scope["attempt_generation"]):
        raise ArtifactEnvelopeError("guarded artifact generation mismatch")
    encoded, digest = result.get("body_b64"), result.get("chunk_sha256")
    try:
        if type(encoded) is not str or len(encoded) > 4*((MAX_BYTES+2)//3) or type(digest) is not str or not _HEX.fullmatch(digest):
            raise ValueError()
        content=base64.b64decode(encoded, validate=True)
        if len(content) != scope["length"] or base64.b64encode(content).decode("ascii") != encoded or hashlib.sha256(content).hexdigest() != digest:
            raise ValueError()
    except (ValueError, TypeError):
        raise ArtifactEnvelopeError("guarded artifact bytes verification failed") from None


def seal_chunk(node_uuid, action, request, result, public_key):
    scope = _scope(node_uuid, action, request)
    _validate_result(scope, result)
    recipient = _public(public_key)
    ephemeral = X25519PrivateKey.generate()
    nonce = os.urandom(12)
    fields = {"version": 1, "key_id": _key_id(recipient), "ephemeral_public": _pub(ephemeral.public_key()).hex(),
              "nonce": nonce.hex(), "chunk_sha256": result["chunk_sha256"]}
    aad = _canonical({**scope, **fields})
    raw = _canonical(result)
    if len(raw) > MAX_PLAINTEXT:
        raise ArtifactEnvelopeError("guarded artifact frame too large")
    try:
        cipher = _aead(ephemeral.exchange(recipient), aad).encrypt(nonce, raw, aad)
    except Exception:
        raise ArtifactEnvelopeError("guarded artifact encryption failed") from None
    return {**fields, "ciphertext_b64": base64.b64encode(cipher).decode("ascii")}


def open_chunk(node_uuid, action, request, envelope, *, secrets):
    scope = _scope(node_uuid, action, request)
    keys = {"version","key_id","ephemeral_public","nonce","chunk_sha256","ciphertext_b64"}
    if (type(envelope) is not dict or set(envelope) != keys or type(envelope["version"]) is not int or envelope["version"] != 1
            or type(envelope["key_id"]) is not str or not _HEX.fullmatch(envelope["key_id"])
            or type(envelope["chunk_sha256"]) is not str or not _HEX.fullmatch(envelope["chunk_sha256"])
            or type(envelope["nonce"]) is not str or not re.fullmatch(r"[a-f0-9]{24}", envelope["nonce"])
            or type(envelope["ciphertext_b64"]) is not str or len(envelope["ciphertext_b64"]) > 4*((MAX_PLAINTEXT+18)//3)):
        raise ArtifactEnvelopeError("invalid guarded artifact ciphertext")
    ephemeral = _public(envelope["ephemeral_public"])
    try:
        ciphertext=base64.b64decode(envelope["ciphertext_b64"],validate=True)
        if not 17 <= len(ciphertext) <= MAX_PLAINTEXT+16 or base64.b64encode(ciphertext).decode("ascii") != envelope["ciphertext_b64"]:
            raise ValueError()
        aad=_canonical({**scope, **{k:v for k,v in envelope.items() if k != "ciphertext_b64"}})
        if not isinstance(secrets,(tuple,list)) or not 1 <= len(secrets) <= 5:
            raise ValueError()
        for secret in secrets:
            private = _private(secret, scope)
            if _key_id(private.public_key()) != envelope["key_id"]:
                continue
            raw = _aead(private.exchange(ephemeral), aad).decrypt(bytes.fromhex(envelope["nonce"]), ciphertext, aad)
            result = json.loads(raw)
            if _canonical(result) != raw or result.get("chunk_sha256") != envelope["chunk_sha256"]:
                raise ValueError()
            _validate_result(scope, result)
            return result
    except Exception:
        raise ArtifactEnvelopeError("guarded artifact response authentication failed") from None
    raise ArtifactEnvelopeError("guarded artifact key version unavailable")
