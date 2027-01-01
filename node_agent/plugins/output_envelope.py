"""Authenticated confidential transport for owner-bound reliable output.

Only the Panel host derives private X25519 keys. The Node receives the public
key in its existing signed command and seals source bytes before durable
gateway transport, with a fresh ephemeral agreement key and GCM nonce.
"""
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

_VERSION = 1
_DOMAIN = b"tenon-owner-reliable-output-v1"
_OWNER_ACTION = re.compile(r"plugin:[A-Za-z0-9_.-]{1,64}:output_frame")
_HANDLE = re.compile(r"dispatch-[0-9a-f]{64}")
_HEX32 = re.compile(r"[0-9a-f]{64}")
_POS = 2**53-1
_META = ("job_id","request_id","seq","stream","stream_offset")
_FIELDS = frozenset((*_META,"version","key_id","ephemeral_public","nonce","ciphertext_b64"))
_RAW_FIELDS = frozenset((*_META,"phase","bytes_b64","overlap_b64","raw_digest","overlap_digest"))
_DELTA_FIELDS = (_RAW_FIELDS - {"overlap_b64"}) | {"tail_digest"}
_PREFIX_FIELDS = _DELTA_FIELDS | {"prefix_length"}
_GAP_FIELDS = frozenset((*_META,"phase","record_type","gap_size","observed_from_ms","observed_to_ms"))

def _valid_payload(payload, *, allow_gap=False):
    if type(payload) is not dict or payload.get("phase") != "launch":
        return False
    fields = set(payload)
    if fields in (_RAW_FIELDS, _DELTA_FIELDS):
        return True
    if not allow_gap:
        return False
    if fields == _PREFIX_FIELDS:
        prefix,offset = payload.get("prefix_length"),payload.get("stream_offset")
        return type(prefix) is int and type(offset) is int and 0 <= prefix <= min(65536,offset)
    if fields == _GAP_FIELDS:
        size,offset,first,last = (payload.get(k) for k in
                                 ("gap_size","stream_offset","observed_from_ms","observed_to_ms"))
        return (payload.get("record_type") == "gap" and all(type(x) is int for x in (size,offset,first,last))
                and 0 < size <= _POS and 0 <= offset <= _POS-size and 0 < first <= last <= _POS)
    return False


class OutputEnvelopeError(ValueError):
    pass

def _canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def _uuid(value):
    try:
        if type(value) is not str or str(UUID(value)) != value:
            raise ValueError()
    except (ValueError,TypeError,AttributeError):
        raise OutputEnvelopeError("invalid output envelope identity") from None
    return value

def _scope(node_uuid,action,job,handle):
    if type(action) is not str or not _OWNER_ACTION.fullmatch(action) or type(handle) is not str or not _HANDLE.fullmatch(handle):
        raise OutputEnvelopeError("invalid output envelope scope")
    return {"version":_VERSION,"node_uuid":_uuid(node_uuid),"action":action,"job_id":_uuid(job),"request_id":handle}

def _meta(node_uuid,action,value):
    scope=_scope(node_uuid,action,value.get("job_id"),value.get("request_id"))
    seq,offset,stream=value.get("seq"),value.get("stream_offset"),value.get("stream")
    if type(seq) is not int or type(offset) is not int or not 0<=seq<=_POS or not 0<=offset<=_POS or stream not in ("stdout","stderr"):
        raise OutputEnvelopeError("invalid output envelope position")
    return {**scope,"seq":seq,"stream_offset":offset,"stream":stream}

def _public(value):
    if type(value) is not str or not _HEX32.fullmatch(value):
        raise OutputEnvelopeError("invalid output envelope public key")
    return X25519PublicKey.from_public_bytes(bytes.fromhex(value))

def _pub_bytes(key):
    return key.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)

def _kid(public):
    return hashlib.sha256(_DOMAIN+b"/kid/"+_pub_bytes(public)).hexdigest()

def _derive(shared,aad):
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=hashlib.sha256(_DOMAIN+b"/agreement").digest(),
                info=_DOMAIN+b"/aead/"+hashlib.sha256(aad).digest()).derive(shared)

def seal_output(node_uuid,action,payload,public_key,*,allow_gap=False):
    if not _valid_payload(payload,allow_gap=allow_gap):
        raise OutputEnvelopeError("invalid source output frame")
    recipient=_public(public_key)
    metadata=_meta(node_uuid,action,payload)
    ephemeral=X25519PrivateKey.generate()
    ephemeral_public=_pub_bytes(ephemeral.public_key()).hex()
    nonce=os.urandom(12)
    metadata.update(key_id=_kid(recipient),ephemeral_public=ephemeral_public,nonce=nonce.hex())
    aad=_canonical(metadata)
    raw=_canonical(payload)
    if len(raw)>110_000:
        raise OutputEnvelopeError("source output frame exceeds bound")
    try:
        key=_derive(ephemeral.exchange(recipient),aad)
        cipher=AESGCM(key).encrypt(nonce,raw,aad)
    except Exception:
        raise OutputEnvelopeError("output encryption failed") from None
    return {**{key:payload[key] for key in _META},"version":_VERSION,"key_id":metadata["key_id"],
            "ephemeral_public":ephemeral_public,"nonce":nonce.hex(),"ciphertext_b64":base64.b64encode(cipher).decode("ascii")}

def validate_public_key(value):
    _public(value)
    return value
