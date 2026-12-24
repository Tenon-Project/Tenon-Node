"""Host-private restart-safe bounded input staging, never a general file writer.

Signed input requests are resolved by owner/node/job/project/dispatch/generation
and the approved artifact descriptor, not by caller-supplied filesystem paths.
Only verified immutable parts reach a job-local inputs directory.
"""
from __future__ import annotations
from contextlib import contextmanager
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from .guarded_artifact_input_envelope import (
    BINDING_FIELDS, CHUNK_FIELDS, CHUNK_BYTES, MAX_ARTIFACT_BYTES, valid_owner,
    GuardedInputError, binding, canonical, path_parts, public_hex, request_id,
    open_input, transfer_id,
)

MAX_FILES=64
MAX_METADATA_BYTES=8192
_META="binding.json"
_ATTEMPT="attempt.json"
_ROOT="guarded_inputs"
_PART=re.compile(r"([0-9]{12})-([0-9a-f]{64})\.part")
_TEMP=re.compile(r"\.tmp-[0-9a-f]{32}")
_UUID=re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TRANSFER=re.compile(r"[0-9a-f]{64}")
_CLOSED=re.compile(r"closed-[0-9a-f]{64}")
_DIR_FLAGS=os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE_FLAGS=os.O_RDONLY | os.O_NOFOLLOW

def _refuse(message="guarded input staging refused"):
    raise GuardedInputError(message)

def _regular(fd, *, host=False):
    info=os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
        _refuse("unsafe guarded input file")
    if host and (info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o077):
        _refuse("unsafe guarded input host file")
    return info

def _dir(fd, *, host=False):
    info=os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode):_refuse("unsafe guarded input directory")
    if host and (info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o077):
        _refuse("unsafe guarded input host directory")
    return fd

@contextmanager
def _absolute(path: Path, *, create=False, create_mode=0o700):
    """Open all components using dirfd/O_NOFOLLOW, never resolve symlinks."""
    path=Path(path)
    if not path.is_absolute() or any(part in (".","..") for part in path.parts):_refuse("unsafe input target root")
    fd=os.open(path.anchor,_DIR_FLAGS)
    try:
        for part in path.parts[1:]:
            if create:
                try:os.mkdir(part,mode=create_mode,dir_fd=fd)
                except FileExistsError:pass
            child=os.open(part,_DIR_FLAGS,dir_fd=fd)
            os.close(fd);fd=child
        yield _dir(fd)
    finally:os.close(fd)

@contextmanager
def _child(root,name,*,create=False,host=True):
    if create:
        try:os.mkdir(name,mode=0o700,dir_fd=root);os.fsync(root)
        except FileExistsError:pass
    fd=os.open(name,_DIR_FLAGS,dir_fd=root)
    try:yield _dir(fd,host=host)
    finally:os.close(fd)

def _read_json(root,name):
    try:fd=os.open(name,_FILE_FLAGS,dir_fd=root)
    except FileNotFoundError:return None
    try:
        info=_regular(fd,host=True)
        if not 1<=info.st_size<=MAX_METADATA_BYTES:_refuse("invalid guarded input metadata")
        raw=os.read(fd,MAX_METADATA_BYTES+1)
        result=json.loads(raw)
        if type(result) is not dict:_refuse("invalid guarded input metadata")
        return result
    except (UnicodeError,ValueError,TypeError) as exc:
        if isinstance(exc,GuardedInputError):raise
        raise GuardedInputError("invalid guarded input metadata") from None
    finally:os.close(fd)

def _write_bytes(fd,data):
    view=memoryview(data)
    while view:
        count=os.write(fd,view)
        if count<=0:raise OSError("short guarded write")
        view=view[count:]

def _atomic(root,name,data,*,replace=True):
    """Only host-private directories use this helper; file and parent are durable."""
    temp=".tmp-"+secrets.token_hex(16)
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=root)
    try:
        _regular(fd,host=True);_write_bytes(fd,data);os.fsync(fd);os.close(fd);fd=-1
        if replace:
            old=_read_json(root,name)
            if old is None:
                # owner-private directory and locked by the only writer.
                pass
            os.replace(temp,name,src_dir_fd=root,dst_dir_fd=root)
        else:
            # Host-private staging is locked; no untrusted writer can race.
            # Publish with atomic no-replace (no hardlink crash window).
            _rename_noreplace(root,temp,root,name)
        os.fsync(root)
    finally:
        if fd>=0:os.close(fd)
        try:os.unlink(temp,dir_fd=root)
        except FileNotFoundError:pass

def _temps(root):
    """Discard only our own closed temporary regular files after a restart."""
    for name in os.listdir(root):
        if _TEMP.fullmatch(name):
            fd=os.open(name,_FILE_FLAGS,dir_fd=root)
            try:_regular(fd,host=True)
            finally:os.close(fd)
            os.unlink(name,dir_fd=root)
    os.fsync(root)

@contextmanager
def _locked(host_state_dir: Path):
    # Serialize guarded-input quota checks and writes across the two owners.
    # Existing runtime data-root write lease independently excludes migration.
    host_state_dir=Path(host_state_dir)
    with _absolute(host_state_dir.parent,create=True) as shared:
        info=os.fstat(shared)
        if info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o022:
            _refuse("unsafe guarded input common host root")
        global_lock=os.open(".guarded-input-node.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600,dir_fd=shared)
        try:
            _regular(global_lock,host=True);fcntl.flock(global_lock,fcntl.LOCK_EX)
            with _absolute(host_state_dir,create=True) as host:
                info=os.fstat(host)
                if info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o022:
                    _refuse("unsafe guarded input host root")
                with _child(host,_ROOT,create=True) as root:
                    _temps(root)
                    yield root
        finally:fcntl.flock(global_lock,fcntl.LOCK_UN);os.close(global_lock)

def _attempt_scope(scope):
    return {key:scope[key] for key in ("owner","node_uuid","job_id","project_id","exec_handle_id","attempt_generation")}

def _closed_key(expected):
    return "closed-"+hashlib.sha256(canonical(expected)).hexdigest()

def _attempt(root,scope,*,create=False):
    marker=_read_json(root,_ATTEMPT);expected=_attempt_scope(scope)
    if _read_json(root,_closed_key(expected)) is not None:
        _refuse("closed guarded input attempt")
    if marker is None:
        if not create:_refuse("guarded input attempt not established")
        if any(name!=_ATTEMPT for name in os.listdir(root)):
            _refuse("unbound guarded input staging data")
        _atomic(root,_ATTEMPT,canonical({**expected,"closed":False}))
        return
    fields=set(expected)|{"closed"}
    if set(marker)!=fields or type(marker["closed"]) is not bool:_refuse("invalid guarded input attempt")
    previous={k:marker[k] for k in expected}
    if previous==expected and not marker["closed"]:return
    # Venv requires monotonic queue generations. Docker V3 has unique
    # immutable dispatch handles; a closed handle has its own permanent
    # tombstone, so equal generation may only open a distinct new handle.
    newer=(type(marker["attempt_generation"]) is int and (
        expected["attempt_generation"]>marker["attempt_generation"]
        or
           expected["attempt_generation"]==marker["attempt_generation"]))
    if (create and marker["closed"] and newer
            and all(previous[k]==expected[k] for k in ("owner","job_id","node_uuid","project_id"))
            and previous["exec_handle_id"]!=expected["exec_handle_id"]
            and _read_json(root,_closed_key(previous))==previous
            and all(n==_ATTEMPT or _CLOSED.fullmatch(n) for n in os.listdir(root))):
        _atomic(root,_ATTEMPT,canonical({**expected,"closed":False}));return
    _refuse("stale or closed guarded input attempt")

def _metadata(root,scope,*,create=False):
    state=_read_json(root,_META)
    if state is None:
        if not create or os.listdir(root):_refuse("unbound guarded input transfer")
        key=X25519PrivateKey.generate()
        key_hex=key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption()).hex()
        state={"scope":scope,"key":key_hex,"ready":False,"promotion_temp":None}
        _atomic(root,_META,canonical(state))
    if set(state)!={"scope","key","ready","promotion_temp"} or state["scope"]!=scope or type(state["ready"]) is not bool:
        _refuse("guarded input transfer identity mismatch")
    try:
        if type(state["key"]) is not str or not re.fullmatch(r"[0-9a-f]{64}",state["key"]):raise ValueError()
        key=X25519PrivateKey.from_private_bytes(bytes.fromhex(state["key"]))
    except Exception:raise GuardedInputError("invalid guarded input private receiver") from None
    return state,key

def _parts(root,size):
    """Return contiguous part list and offset; fail on unknown or torn data."""
    names=[]
    for name in os.listdir(root):
        if name==_META:continue
        m=_PART.fullmatch(name)
        if not m:_refuse("unexpected guarded input part")
        names.append((int(m[1]),m[2],name))
    if len(names)>MAX_ARTIFACT_BYTES//CHUNK_BYTES:_refuse("too many guarded input parts")
    next_offset=0
    for offset,digest,name in sorted(names):
        if offset!=next_offset or offset>=size:_refuse("noncontiguous guarded input parts")
        fd=os.open(name,_FILE_FLAGS,dir_fd=root)
        try:info=_regular(fd,host=True)
        finally:os.close(fd)
        expected=min(CHUNK_BYTES,size-offset)
        if info.st_size!=expected:_refuse("incomplete guarded input part")
        next_offset+=expected
    return sorted(names),next_offset

def _verify_parts(root,parts,scope,*,output=None):
    full=hashlib.sha256();total=0
    for _,digest,name in parts:
        fd=os.open(name,_FILE_FLAGS,dir_fd=root)
        try:
            info=_regular(fd,host=True);buf=bytearray()
            while len(buf)<info.st_size:
                b=os.read(fd,info.st_size-len(buf))
                if not b:_refuse("truncated guarded input part")
                buf.extend(b)
            if os.read(fd,1) or hashlib.sha256(buf).hexdigest()!=digest:_refuse("guarded input part digest mismatch")
            full.update(buf);total+=len(buf)
            if output is not None:_write_bytes(output,buf)
        finally:os.close(fd)
    if total!=scope["size_bytes"] or full.hexdigest()!=scope["sha256"]:_refuse("guarded input full digest mismatch")

def _receipt(token,state,next_offset):
    return {"transfer_id":token,"next_offset":next_offset,"ready":state["ready"],
            "size_bytes":state["scope"]["size_bytes"],"sha256":state["scope"]["sha256"]}

def _quota_check(quota_check,size):
    if quota_check is not None:quota_check(size)

def stage_action(host_state_dir,owner,node_uuid,action,payload,*,quota_check=None,authorize=None):
    """Accept only host-authenticated exact action routing. No worker RPC exposure."""
    if not isinstance(payload,dict) or not valid_owner(owner) or action not in ("stage_input_begin","stage_input_chunk","stage_input_finish"):
        _refuse("invalid guarded input action")
    phase=action.removeprefix("stage_input_")
    fields=BINDING_FIELDS|{"request_id"}|(CHUNK_FIELDS|{"sealed_chunk"} if phase=="chunk" else set())
    if set(payload)!=fields:_refuse("invalid guarded input action fields")
    data={field:payload[field] for field in BINDING_FIELDS};scope=binding(owner,data)
    if scope["node_uuid"]!=node_uuid:_refuse("guarded input node mismatch")
    offset=payload.get("offset")
    if payload["request_id"]!=request_id(owner,data,phase,offset):_refuse("guarded input request mismatch")
    token=transfer_id(owner,data)
    if authorize is None:_refuse("guarded input host authorization missing")
    authorize(scope,phase)
    with _locked(Path(host_state_dir)) as root:
        job=scope["job_id"]
        with _child(root,job,create=phase=="begin") as j:
            _temps(j);_attempt(j,scope,create=phase=="begin")
            transfers=[n for n in os.listdir(j) if _TRANSFER.fullmatch(n)]
            if any(n!=_ATTEMPT and not _TRANSFER.fullmatch(n) and not _CLOSED.fullmatch(n) for n in os.listdir(j)):
                _refuse("unexpected guarded input transfer state")
            # All descriptors for one consuming attempt must use unique paths.
            if token not in transfers:
                if phase!="begin" or len(transfers)>=MAX_FILES:_refuse("guarded input file limit or identity")
                for other in transfers:
                    with _child(j,other) as existing:
                        m=_read_json(existing,_META)
                        if not m or m["scope"]["path"]==scope["path"]:_refuse("duplicate guarded input destination")
                _quota_check(quota_check,scope["size_bytes"])
            with _child(j,token,create=phase=="begin") as t:
                _temps(t);state,key=_metadata(t,scope,create=phase=="begin");parts,next_offset=_parts(t,scope["size_bytes"])
                if phase=="begin":
                    return {**_receipt(token,state,next_offset),"public_key":public_hex(key)}
                if phase=="chunk":
                    raw=open_input(owner,data,{k:payload[k] for k in CHUNK_FIELDS},payload["sealed_chunk"],key)
                    # Every repeated offset must match the immutable exact existing chunk.
                    digest=payload["chunk_sha256"];name=f"{offset:012d}-{digest}.part"
                    if offset<next_offset:
                        if not any(p==(offset,digest,name) for p in parts):_refuse("conflicting guarded input replay")
                        fd=os.open(name,_FILE_FLAGS,dir_fd=t)
                        try:
                            info=_regular(fd,host=True)
                            if info.st_size!=len(raw) or os.read(fd,len(raw))!=raw or os.read(fd,1):_refuse("conflicting guarded input replay")
                        finally:os.close(fd)
                    elif offset==next_offset and not state["ready"]:
                        _quota_check(quota_check,len(raw));_atomic(t,name,raw,replace=False)
                        next_offset+=len(raw)
                    else:_refuse("out-of-order or sealed guarded input chunk")
                    return _receipt(token,state,next_offset)
                if next_offset!=scope["size_bytes"]:_refuse("guarded input transfer incomplete")
                _verify_parts(t,parts,scope)
                if not state["ready"]:
                    authorize(scope,"finish")
                    state["ready"]=True;_atomic(t,_META,canonical(state))
                return _receipt(token,state,next_offset)

@contextmanager
def _target_parent(root_fd,parts):
    current=os.dup(root_fd)
    try:
        for part in parts:
            try:os.mkdir(part,mode=0o755,dir_fd=current)
            except FileExistsError:pass
            child=os.open(part,_DIR_FLAGS,dir_fd=current);os.close(current);current=child
        yield current
    finally:os.close(current)

def _target_matches(root,name,size,digest):
    try:fd=os.open(name,_FILE_FLAGS,dir_fd=root)
    except FileNotFoundError:return False
    try:
        info=_regular(fd)
        if info.st_size!=size or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o444:_refuse("guarded input destination conflict")
        h=hashlib.sha256()
        while True:
            b=os.read(fd,CHUNK_BYTES)
            if not b:break
            h.update(b)
        if h.hexdigest()!=digest:_refuse("guarded input destination conflict")
        return True
    finally:os.close(fd)

def _rename_noreplace(src_fd,src,dst_fd,dst):
    """Atomic non-overwriting publication on Linux and Darwin; fail closed elsewhere."""
    libc=ctypes.CDLL(None,use_errno=True)
    if sys.platform.startswith("linux"):
        fn=getattr(libc,"renameat2",None);flag=1  # RENAME_NOREPLACE
    elif sys.platform=="darwin":
        fn=getattr(libc,"renameatx_np",None);flag=4  # RENAME_EXCL
    else:fn=None;flag=0
    if fn is None:_refuse("atomic guarded input publication unavailable")
    fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    fn.restype=ctypes.c_int
    if fn(src_fd,os.fsencode(src),dst_fd,os.fsencode(dst),flag)!=0:
        err=ctypes.get_errno()
        if err==errno.EEXIST:raise FileExistsError("guarded input destination already exists")
        raise GuardedInputError("atomic guarded input publication failed")

def _clear_target_temp(root,t,state):
    previous=state["promotion_temp"]
    if previous is None:return
    info=os.fstat(root)
    if (type(previous) is not dict or set(previous)!={"name","dev","ino"}
            or not re.fullmatch(r"\.tenon-guarded-input-[0-9a-f]{32}",str(previous["name"]))
            or previous["dev"]!=info.st_dev or previous["ino"]!=info.st_ino):
        _refuse("guarded input promotion directory changed")
    try:fd=os.open(previous["name"],_FILE_FLAGS,dir_fd=root)
    except FileNotFoundError:fd=None
    if fd is not None:
        try:
            temp_info=_regular(fd)
            if temp_info.st_uid!=os.geteuid() or stat.S_IMODE(temp_info.st_mode) not in (0o600,0o444):
                _refuse("unsafe guarded input promotion temporary")
        finally:os.close(fd)
        os.unlink(previous["name"],dir_fd=root);os.fsync(root)
    state["promotion_temp"]=None;_atomic(t,_META,canonical(state))

def _promote_one(root,name,t,parts,scope,quota_check,authorize):
    state,_=_metadata(t,scope)
    _clear_target_temp(root,t,state)
    if _target_matches(root,name,scope["size_bytes"],scope["sha256"]):return
    _quota_check(quota_check,scope["size_bytes"])
    temp=".tenon-guarded-input-"+secrets.token_hex(16)
    info=os.fstat(root)
    state["promotion_temp"]={"name":temp,"dev":info.st_dev,"ino":info.st_ino}
    _atomic(t,_META,canonical(state))
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=root)
    try:
        _regular(fd,host=True);_verify_parts(t,parts,scope,output=fd);os.fchmod(fd,0o444);os.fsync(fd);os.close(fd);fd=-1
        # Atomic no-replace publishes only the fully verified file. No link
        # transition and no window that exposes incomplete final content.
        if authorize is not None:authorize()
        try:_rename_noreplace(root,temp,root,name)
        except FileExistsError:
            if not _target_matches(root,name,scope["size_bytes"],scope["sha256"]):_refuse("guarded input destination conflict")
        os.fsync(root)
        if not _target_matches(root,name,scope["size_bytes"],scope["sha256"]):_refuse("guarded input destination changed")
    finally:
        if fd>=0:os.close(fd)
        _clear_target_temp(root,t,state)

def _refs(owner,node_uuid,job_id,project_id,exec_handle_id,attempt_generation,refs):
    if type(refs) is not list or not 1<=len(refs)<=MAX_FILES:_refuse("invalid guarded input references")
    result=[];paths=set()
    for ref in refs:
        if type(ref) is not dict or set(ref)!={"path","size_bytes","sha256","guarded_artifact_id","transfer_protocol"} or ref["transfer_protocol"]!="guarded_chunk_v1":
            _refuse("invalid guarded input reference")
        value={"node_uuid":node_uuid,"job_id":job_id,"project_id":project_id,"exec_handle_id":exec_handle_id,
                "attempt_generation":attempt_generation,"artifact_id":ref["guarded_artifact_id"],"path":ref["path"],
                "size_bytes":ref["size_bytes"],"sha256":ref["sha256"]}
        scope=binding(owner,value);parts=path_parts(scope["path"])
        if parts in paths or any(parts[:len(old)]==old or old[:len(parts)]==parts for old in paths):
            _refuse("duplicate or conflicting guarded input path")
        paths.add(parts);result.append((transfer_id(owner,value),scope,parts))
    return result

def split_input_refs(files):
    """Retain legacy-only behavior; mixed lists must not collide by path."""
    if not isinstance(files,list):_refuse("invalid guarded input list")
    guarded=[item for item in files if isinstance(item,dict) and
             ("transfer_protocol" in item or "guarded_artifact_id" in item)]
    if not guarded:return files,[]
    if len(files)>MAX_FILES:_refuse("guarded input file limit exceeded")
    legacy=[];paths=set()
    for ref in files:
        if type(ref) is not dict:_refuse("invalid guarded input reference")
        if ref in guarded:
            if set(ref)!={"path","size_bytes","sha256","guarded_artifact_id","transfer_protocol"} or ref["transfer_protocol"]!="guarded_chunk_v1":
                _refuse("invalid guarded input reference")
        else:
            if set(ref)!={"path","size_bytes","sha256","presigned_url"}:_refuse("invalid mixed input reference")
            legacy.append(ref)
        parts=path_parts(ref["path"])
        if parts in paths or any(parts[:len(old)]==old or old[:len(parts)]==parts for old in paths):
            _refuse("duplicate or conflicting guarded input path")
        paths.add(parts)
    return legacy,guarded

def promote_inputs(host_state_dir,owner,node_uuid,job_id,project_id,exec_handle_id,attempt_generation,target_root,refs,*,quota_check=None,authorize=None):
    """Promote a complete selected set only at trusted runtime input staging."""
    result=_refs(owner,node_uuid,job_id,project_id,exec_handle_id,attempt_generation,refs)
    with _locked(Path(host_state_dir)) as root:
        with _child(root,job_id) as j:
            _attempt(j,result[0][1]);validated=[]
            for token,scope,target_parts in result:
                with _child(j,token) as t:
                    _temps(t);state,_=_metadata(t,scope);parts,offset=_parts(t,scope["size_bytes"])
                    if not state["ready"] or offset!=scope["size_bytes"]:_refuse("guarded input not ready")
                    _verify_parts(t,parts,scope);validated.append((token,scope,target_parts,parts))
            # No partially received file is ever exposed to the workload.
            with _absolute(Path(target_root),create=True,create_mode=0o755) as out:
                for token,scope,target_parts,parts in validated:
                    with _child(j,token) as t, _target_parent(out,target_parts[:-1]) as parent:
                        _promote_one(parent,target_parts[-1],t,parts,scope,quota_check,authorize)
    return [{"path":scope["path"],"size_bytes":scope["size_bytes"],"sha256":scope["sha256"]} for _,scope,_ in result]

def staged_project(host_state_dir,owner,node_uuid,job_id,exec_handle_id,attempt_generation):
    """Resolve project only from the signed prior attempt, for existing Venv prepare wire."""
    if type(job_id) is not str or not _UUID.fullmatch(job_id):_refuse("invalid guarded input job")
    with _locked(Path(host_state_dir)) as root:
        with _child(root,job_id) as j:
            marker=_read_json(j,_ATTEMPT)
            if (not marker or marker.get("owner")!=owner or marker.get("node_uuid")!=node_uuid
                    or marker.get("job_id")!=job_id or marker.get("exec_handle_id")!=exec_handle_id
                    or marker.get("attempt_generation")!=attempt_generation or marker.get("closed") is not False):
                _refuse("guarded input attempt mismatch")
            return marker["project_id"]

def close_attempt(host_state_dir,owner,node_uuid,job_id,project_id,exec_handle_id,attempt_generation):
    """Only called from exact authenticated, positively completed workload cleanup."""
    # Reuse canonical binding validation, without constructing an arbitrary path.
    v={"node_uuid":node_uuid,"job_id":job_id,"project_id":project_id,"exec_handle_id":exec_handle_id,
       "attempt_generation":attempt_generation,"artifact_id":"00000000-0000-0000-0000-000000000000","path":"_",
       "size_bytes":0,"sha256":hashlib.sha256(b"").hexdigest()}
    scope=binding(owner,v);expected=_attempt_scope(scope)
    with _locked(Path(host_state_dir)) as root:
        with _child(root,job_id,create=True) as j:
            _temps(j);marker=_read_json(j,_ATTEMPT)
            if marker is not None and any(marker.get(k)!=v for k,v in expected.items()):
                if _read_json(j,_closed_key(expected))==expected:return
                _refuse("stale guarded input cleanup")
            if marker is None and os.listdir(j):_refuse("unbound guarded input cleanup")
            # Fence first; if cleanup crashes, replay exact attempt can finish.
            _atomic(j,_ATTEMPT,canonical({**expected,"closed":True}))
            _atomic(j,_closed_key(expected),canonical(expected))
            for token in os.listdir(j):
                if token==_ATTEMPT or _CLOSED.fullmatch(token):continue
                if not _TRANSFER.fullmatch(token):_refuse("unexpected guarded input cleanup state")
                with _child(j,token) as t:
                    _temps(t)
                    for name in os.listdir(t):
                        if name!=_META and not _PART.fullmatch(name):_refuse("unexpected guarded input cleanup file")
                        fd=os.open(name,_FILE_FLAGS,dir_fd=t)
                        try:_regular(fd,host=True)
                        finally:os.close(fd)
                        os.unlink(name,dir_fd=t)
                    os.fsync(t)
                os.rmdir(token,dir_fd=j)
            os.fsync(j)

def close_bound_attempt(host_state_dir,owner,node_uuid,job_id,exec_handle_id,attempt_generation):
    path=Path(host_state_dir)/_ROOT
    if not path.exists():return
    if not isinstance(job_id,str) or not _UUID.fullmatch(job_id):_refuse("invalid guarded input cleanup job")
    with _locked(Path(host_state_dir)) as root:
        try:
            with _child(root,job_id) as j: marker=_read_json(j,_ATTEMPT)
        except FileNotFoundError:return
        if marker is None:return
        if (marker.get("owner")!=owner or marker.get("node_uuid")!=node_uuid or marker.get("job_id")!=job_id
                or marker.get("exec_handle_id")!=exec_handle_id or marker.get("attempt_generation")!=attempt_generation):
            _refuse("guarded input cleanup binding mismatch")
        project_id=marker["project_id"]
    close_attempt(host_state_dir,owner,node_uuid,job_id,project_id,exec_handle_id,attempt_generation)

def active_workload_ids(host_state_dir,owner):
    """Nonblocking storage-only inventory; atomic markers are read without IO lock."""
    path=Path(host_state_dir)/_ROOT
    if path.is_symlink():_refuse("unsafe guarded input inventory")
    if not path.exists():return ()
    result=[]
    with _absolute(path) as root:
        _dir(root,host=True)
        for job in os.listdir(root):
            if not _UUID.fullmatch(job):continue
            with _child(root,job) as j:
                marker=_read_json(j,_ATTEMPT)
                # Be conservative while creation/cleanup is incomplete. Closed
                # tombstones alone do not pin storage, but remaining parts do.
                if (marker is None or marker.get("owner")!=owner
                        or marker.get("closed") is not True
                        or any(_TRANSFER.fullmatch(n) or _TEMP.fullmatch(n) for n in os.listdir(j))):
                    result.append(job)
    return tuple(result)
