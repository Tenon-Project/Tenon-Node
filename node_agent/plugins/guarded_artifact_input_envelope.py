"""Domain-separated, bounded encrypted guarded input transfer (Panel seals, Node opens)."""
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

CHUNK_BYTES = 512 * 1024
MAX_ARTIFACT_BYTES = 1024 ** 3
def valid_owner(owner):
    return type(owner) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,63}", owner) is not None
BINDING_FIELDS = frozenset({"node_uuid","job_id","project_id","exec_handle_id","attempt_generation","artifact_id","path","size_bytes","sha256"})
CHUNK_FIELDS = frozenset({"offset","next_offset","chunk_sha256"})
SEALED_FIELDS = frozenset({"version","key_id","ephemeral_public","nonce","ciphertext_b64"})
DOMAIN = b"tenon-guarded-artifact-input-v1"
_HEX = re.compile(r"[0-9a-f]{64}")
_HANDLE = re.compile(r"dispatch-[0-9a-f]{64}")

class GuardedInputError(ValueError):
    """Safe fixed error, never contains payload bytes or private material."""

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def _uuid(value):
    try:
        if type(value) is not str or str(UUID(value)) != value: raise ValueError()
    except (TypeError,ValueError,AttributeError):
        raise GuardedInputError("invalid guarded input identity") from None
    return value

def _digest(value):
    if type(value) is not str or not _HEX.fullmatch(value):
        raise GuardedInputError("invalid guarded input digest")
    return value

def path_parts(value):
    if (type(value) is not str or not value or len(value.encode("utf-8",errors="surrogatepass"))>512
            or any(ord(ch)<32 or ord(ch)==127 or 0xD800<=ord(ch)<=0xDFFF or ch in "\\:" for ch in value)):
        raise GuardedInputError("invalid guarded input path")
    parts=value.split("/")
    if len(parts)>16 or any(not p or p in {".",".."} or p.endswith((" ",".")) or len(p.encode("utf-8"))>255 for p in parts):
        raise GuardedInputError("invalid guarded input path")
    return tuple(parts)

def binding(owner, value):
    if not valid_owner(owner) or not isinstance(value,dict) or set(value)!=BINDING_FIELDS:
        raise GuardedInputError("invalid guarded input binding")
    for field in ("node_uuid","job_id","project_id","artifact_id"):_uuid(value[field])
    if type(value["exec_handle_id"]) is not str or not _HANDLE.fullmatch(value["exec_handle_id"]):
        raise GuardedInputError("invalid guarded input execution")
    generation=value["attempt_generation"];size=value["size_bytes"]
    if type(generation) is not int or not 0<=generation<=2**53-1 or type(size) is not int or not 0<=size<=MAX_ARTIFACT_BYTES:
        raise GuardedInputError("invalid guarded input bounds")
    path_parts(value["path"]);_digest(value["sha256"])
    return {"owner":owner,**value}

def transfer_id(owner,value):
    return hashlib.sha256(canonical(binding(owner,value))).hexdigest()

def request_id(owner,value,phase,offset=None):
    token=transfer_id(owner,value)
    if phase not in ("begin","chunk","finish"):raise GuardedInputError("invalid guarded input phase")
    if phase=="chunk":
        if type(offset) is not int or not 0<=offset<=MAX_ARTIFACT_BYTES:raise GuardedInputError("invalid guarded input position")
        return f"gi-{token}-chunk-{offset}"
    return f"gi-{token}-{phase}"

def _chunk(owner,value,metadata):
    scope=binding(owner,value)
    if not isinstance(metadata,dict) or set(metadata)!=CHUNK_FIELDS:
        raise GuardedInputError("invalid guarded input frame")
    offset=metadata["offset"];next_offset=metadata["next_offset"];size=scope["size_bytes"]
    if (type(offset) is not int or type(next_offset) is not int or not 0<=offset<size
            or offset%CHUNK_BYTES or next_offset!=min(offset+CHUNK_BYTES,size)):
        raise GuardedInputError("invalid guarded input chunk position")
    _digest(metadata["chunk_sha256"])
    return {**scope,**metadata,"request_id":request_id(owner,value,"chunk",offset)}

def _public(value):
    try:
        if type(value) is not str or not _HEX.fullmatch(value):raise ValueError()
        return X25519PublicKey.from_public_bytes(bytes.fromhex(value))
    except Exception:raise GuardedInputError("invalid guarded input public key") from None

def _pub_bytes(key):
    return key.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)

def public_hex(private):
    return _pub_bytes(private.public_key()).hex()

def _kid(public):
    return hashlib.sha256(DOMAIN+b"/kid/"+_pub_bytes(public)).hexdigest()

def _derive(shared,aad):
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=hashlib.sha256(DOMAIN+b"/agreement").digest(),
                info=DOMAIN+b"/aead/"+hashlib.sha256(aad).digest()).derive(shared)

def seal_input(owner,value,metadata,raw,public_key):
    """Panel host only: validate raw bytes and encrypt before Node dispatch/cache."""
    aad_fields=_chunk(owner,value,metadata)
    if type(raw) is not bytes or len(raw)!=metadata["next_offset"]-metadata["offset"] or hashlib.sha256(raw).hexdigest()!=metadata["chunk_sha256"]:
        raise GuardedInputError("invalid guarded input chunk bytes")
    recipient=_public(public_key)
    ephemeral=X25519PrivateKey.generate();nonce=os.urandom(12)
    header={"version":1,"key_id":_kid(recipient),"ephemeral_public":public_hex(ephemeral),"nonce":nonce.hex()}
    aad=canonical({**aad_fields,**header})
    try:
        cipher=AESGCM(_derive(ephemeral.exchange(recipient),aad)).encrypt(nonce,raw,aad)
    except Exception:raise GuardedInputError("guarded input encryption failed") from None
    return {**header,"ciphertext_b64":base64.b64encode(cipher).decode("ascii")}

def open_input(owner,value,metadata,sealed,private):
    """Node host only; returns bytes only after exact metadata and AEAD verification."""
    aad_fields=_chunk(owner,value,metadata)
    if type(sealed) is not dict or set(sealed)!=SEALED_FIELDS or type(sealed["version"]) is not int or sealed["version"]!=1:
        raise GuardedInputError("invalid guarded input envelope")
    try:
        if sealed["key_id"]!=_kid(private.public_key()):raise ValueError()
        ephemeral=_public(sealed["ephemeral_public"])
        nonce=sealed["nonce"]
        if type(nonce) is not str or not re.fullmatch(r"[0-9a-f]{24}",nonce):raise ValueError()
        expected=metadata["next_offset"]-metadata["offset"]+16
        body=sealed["ciphertext_b64"]
        if type(body) is not str or len(body)!=4*((expected+2)//3):raise ValueError()
        ciphertext=base64.b64decode(body,validate=True)
        if len(ciphertext)!=expected or base64.b64encode(ciphertext).decode("ascii")!=body:raise ValueError()
        header={k:v for k,v in sealed.items() if k!="ciphertext_b64"}
        aad=canonical({**aad_fields,**header})
        raw=AESGCM(_derive(private.exchange(ephemeral),aad)).decrypt(bytes.fromhex(nonce),ciphertext,aad)
        if len(raw)!=expected-16 or hashlib.sha256(raw).hexdigest()!=metadata["chunk_sha256"]:raise ValueError()
        return raw
    except Exception:raise GuardedInputError("guarded input envelope authentication failed") from None
