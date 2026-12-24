"""Host-only immutable read plan for signed guarded artifact collection."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import uuid
from contextlib import contextmanager, nullcontext
from pathlib import Path

from node_agent.services.workload_files import _list_output_files, _open_regular_file, _output_path, _path
from node_agent.plugins.artifact_filter import compile_path_filter
from node_agent.plugins.guarded_artifact_archive import (make_archive, open_archive, cleanup_archive,
    private_lock, discard_unpublished_archives, MAX_ARCHIVE_MEMBERS)
from utils.security import SecurityError

MAX_CHUNK = 524288
MAX_FILES = 128
MAX_FILE_BYTES = 1024**3
MAX_MATCH_BYTES = 4 * MAX_FILE_BYTES
EXPANSION_PROTOCOL = "guarded_artifact_expansion_v1"
_TRANSFER = re.compile(r"[a-f0-9]{32}\Z")
_HANDLE = re.compile(r"dispatch-[a-f0-9]{64}\Z")


def supports_expansion() -> bool:
    return os.name=="posix"


def _uuid(value: object) -> str:
    try:
        if type(value) is not str or str(uuid.UUID(value)) != value:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise SecurityError("invalid guarded artifact identity") from None
    return value


def _identity(job: str, handle: str, generation: int, artifact_attempt: str, transfer: str) -> dict:
    if (type(handle) is not str or not _HANDLE.fullmatch(handle) or type(generation) is not int
            or not 1 <= generation <= 2**63-1 or type(transfer) is not str or not _TRANSFER.fullmatch(transfer)):
        raise SecurityError("invalid guarded artifact identity")
    return {"job_id": _uuid(job), "attempt_id": handle, "attempt_generation": generation,
            "artifact_attempt_id": _uuid(artifact_attempt), "transfer_id": transfer}


def _private_dir(path: Path, *, create: bool) -> Path:
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise SecurityError("unsafe guarded artifact plan directory")
    return path


def _attempt_directory(root: Path, job: str, handle: str, generation: int, *, create: bool) -> Path:
    token = hashlib.sha256(f"{job}\0{handle}\0{generation}".encode()).hexdigest()
    return _private_dir(_private_dir(root / "guarded_artifact_plans", create=create) / token, create=create)


@contextmanager
def _locked_attempt(root: Path, job: str, handle: str, generation: int, *, create: bool, archive_budget: bool=False,missing_ok: bool=False):
    if not supports_expansion():
        # Keep the previous single-file path unchanged on hosts where the new
        # cross-process archive lock is unavailable. Expansion is refused before
        # this helper is called.
        try:
            attempt=_attempt_directory(root,job,handle,generation,create=create)
        except FileNotFoundError:
            if not missing_ok:raise
            attempt=None
        yield attempt
        return
    token=hashlib.sha256(f"{job}\0{handle}\0{generation}".encode()).hexdigest()
    try:
        plans=_private_dir(root/"guarded_artifact_plans",create=create)
    except FileNotFoundError:
        if not missing_ok:raise
        yield None
        return
    # A fixed 64 buckets bound retained lock metadata for arbitrary attempts.
    lock=f"attempt-{int(token[:2],16)%64:02x}.lock"
    with private_lock(plans,lock):
        with private_lock(plans,"archive-budget.lock") if archive_budget else nullcontext():
            try:
                attempt=_private_dir(plans/token,create=create)
            except FileNotFoundError:
                if not missing_ok:raise
                yield None
                return
            yield attempt


def _read_plan(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 256 * 1024):
            raise SecurityError("unsafe guarded artifact plan")
        with os.fdopen(os.dup(fd), "rb") as stream:
            value = json.load(stream)
        if type(value) is not dict or set(value) != {"identity", "directory", "files", "entries"}:
            raise SecurityError("invalid guarded artifact plan")
        return value
    finally:
        os.close(fd)


def _write_plan(path: Path, value: dict) -> None:
    temporary = path.with_name("." + uuid.uuid4().hex)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, separators=(",", ":"), ensure_ascii=True)
            stream.flush()
            os.fsync(stream.fileno())
        # The attempt lock excludes concurrent publication. Rename atomically;
        # retries never overwrite a prior read plan.
        if supports_expansion():
            try:
                path.lstat()
            except FileNotFoundError:
                os.replace(temporary,path)
            else:
                raise FileExistsError(path)
        else:
            os.link(temporary,path,follow_symlinks=False)
        if os.name == "posix":
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)


def _discard_plan_temporary(path: Path) -> bool:
    if not re.fullmatch(r"\.[a-f0-9]{32}",path.name):return False
    info=path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1
            or stat.S_IMODE(info.st_mode)!=0o600):raise SecurityError("unsafe private artifact plan temporary")
    path.unlink()
    return True


def _file_identity(stream) -> list[int]:
    info = os.fstat(stream.fileno())
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def _snapshot(root: Path, directory: tuple[str, ...], item: dict) -> dict:
    index = item["index"]
    try:
        with _open_regular_file(root, directory + _output_path(item["path"])) as (stream, size):
            if size > item["max_size_bytes"] or size < 0:
                return {"index": index, "status": "failed", "detail": "文件超过声明大小上限"}
            identity = _file_identity(stream)
            digest = hashlib.sha256()
            count = 0
            while block := stream.read(1024 * 1024):
                count += len(block)
                if count > size:
                    raise SecurityError("artifact changed while hashing")
                digest.update(block)
            if count != size or identity != _file_identity(stream):
                raise SecurityError("artifact changed while hashing")
            return {"index": index, "status": "ready", "size_bytes": size,
                    "sha256": digest.hexdigest(), "file_identity": identity}
    except FileNotFoundError:
        return {"index": index, "status": "missing", "detail": "未找到声明产物"}
    except (OSError, SecurityError, ValueError):
        return {"index": index, "status": "failed", "detail": "产物不是稳定的工作负载普通文件"}


def _validate_files(files: object) -> list[dict]:
    if type(files) is not list or len(files) > MAX_FILES:
        raise SecurityError("invalid guarded artifact files")
    seen = set()
    normalized = []
    for item in files:
        if type(item) is not dict or set(item) not in (
                {"index", "path", "max_size_bytes"},
                {"index", "path", "max_size_bytes", "mode", "pattern", "pattern_kind"}):
            raise SecurityError("invalid guarded artifact file")
        index, limit = item["index"], item["max_size_bytes"]
        if (type(index) is not int or not 0 <= index < MAX_FILES or index in seen
                or type(limit) is not int or not 1 <= limit <= MAX_FILE_BYTES):
            raise SecurityError("invalid guarded artifact file limits")
        mode = item.get("mode", "file")
        if type(mode) is not str:
            raise SecurityError("invalid guarded artifact mode")
        if mode == "file":
            if "mode" in item:
                raise SecurityError("invalid guarded artifact legacy rule")
            _output_path(item["path"])
        elif mode in {"files", "directory"}:
            if item["path"] != ".":
                _path(item["path"])
            if (type(item["pattern"]) is not str or (mode == "files" and not item["pattern"])
                    or (mode == "directory" and item["pattern_kind"] != "regex")):
                raise SecurityError("invalid guarded artifact filter")
            try:
                compile_path_filter(item["pattern_kind"], item["pattern"])
            except ValueError as exc:
                raise SecurityError("invalid guarded artifact filter") from exc
        else:
            raise SecurityError("invalid guarded artifact mode")
        seen.add(index)
        normalized.append(dict(item))
    return normalized


def _expanded_entries(root: Path, directory: tuple[str, ...], rules: list[dict],
                      plan_directory: Path, transfer: str) -> list[dict]:
    entries = []
    for rule_no, rule in enumerate(rules):
        mode = rule.get("mode", "file")
        base = {k: rule[k] for k in ("path", "max_size_bytes")}
        rule_index = rule["index"]
        index = len(entries)
        remaining = len(rules) - rule_no - 1
        if mode == "file":
            row = _snapshot(root, directory, {**base, "index": index})
            entries.append({**row, "rule_index": rule_index, "path": rule["path"]})
            continue
        try:
            pattern = compile_path_filter(rule["pattern_kind"], rule["pattern"])
            prefix = () if rule["path"] == "." else _path(rule["path"])
            found = _list_output_files(root, directory + prefix, max_depth=16, strict_depth=True,
                                       matches=pattern.fullmatch if pattern is not None else None,
                                       max_files=MAX_ARCHIVE_MEMBERS if mode == "directory" else 64)
            found.sort(key=lambda f: f["path"])
            if not found:
                entries.append({"index":index, "rule_index":rule_index, "path":rule["path"],
                                "status":"missing", "detail":"未找到声明产物"})
                continue
            if mode == "directory":
                size, digest, identity = make_archive(root, directory + prefix, found, plan_directory,
                    transfer=transfer, index=index, limit=rule["max_size_bytes"])
                entries.append({"index":index, "rule_index":rule_index, "path":rule["path"], "status":"ready",
                    "size_bytes":size, "sha256":digest, "file_identity":identity, "archive":True,
                    "member_count":len(found)})
            else:
                if len(entries) + len(found) + remaining > MAX_FILES:
                    raise SecurityError("expanded artifact count exceeded")
                if sum(m["size_bytes"] for m in found) > MAX_MATCH_BYTES:
                    raise SecurityError("expanded artifact size exceeded")
                # Validate every full path before publishing any row of this rule.
                paths = ["/".join(prefix + _path(member["path"])) for member in found]
                for value in paths:
                    if len(value.encode("utf-8")) > 500:
                        raise SecurityError("expanded artifact path too long")
                    _path(value)
                rows = []
                for member_path in paths:
                    row = _snapshot(root, directory, {"index":index+len(rows), "path":member_path,
                                                    "max_size_bytes":rule["max_size_bytes"]})
                    rows.append({**row, "rule_index":rule_index, "path":member_path})
                entries.extend(rows)
        except (OSError, SecurityError, ValueError) as exc:
            # Never expose raw filesystem exception paths.
            reasons={"输出目录条目过多":"输出目录扫描超过4096项", "输出目录文件数超限":"匹配文件数量超过上限",
                "输出目录深度超限":"目录递归深度超过16层", "expanded artifact count exceeded":"任务匹配产物总数超过128",
                "expanded artifact size exceeded":"多文件规则总大小超过4 GiB", "expanded artifact path too long":"匹配路径超过500字节",
                "uncompressed artifact archive exceeds size limit":"目录原始内容超过1 GiB",
                "compressed artifact archive exceeds size limit":"压缩归档超过1 GiB或剩余空间上限",
                "attempt archive storage limit exceeded":"任务私有归档空间超过1 GiB",
                "node archive storage limit exceeded":"节点私有归档空间已达4 GiB",
                "node archive attempt limit exceeded":"节点归档计划数量超过上限"}
            entries.append({"index":index, "rule_index":rule_index, "path":rule["path"],
                            "status":"failed", "detail":reasons.get(str(exc),"声明目录产物不可安全读取或超过限制")})
    return entries


def prepare_manifest(host_root: Path, workload_root: Path, *, job_id: str, attempt_id: str,
                     attempt_generation: int, artifact_attempt_id: str, transfer_id: str,
                     directory: str, files: object) -> dict:
    identity = _identity(job_id, attempt_id, attempt_generation, artifact_attempt_id, transfer_id)
    declared = _validate_files(files)
    parts = _path(directory)
    expanded = any(rule.get("mode", "file") != "file" for rule in declared)
    if expanded and not supports_expansion():
        raise SecurityError("artifact expansion is unavailable on this host platform")
    archive_budget=any(rule.get("mode")=="directory" for rule in declared)
    with _locked_attempt(host_root,job_id,attempt_id,attempt_generation,create=True,archive_budget=archive_budget) as attempt_dir:
        return _prepare_locked(workload_root,identity,declared,parts,directory,attempt_dir/(transfer_id+".json"),expanded,archive_budget,transfer_id)


def _prepare_locked(workload_root,identity,declared,parts,directory,path,expanded,archive_budget,transfer_id):
    try:
        plan = _read_plan(path)
    except FileNotFoundError:
        if supports_expansion():
            for temporary in path.parent.iterdir():
                _discard_plan_temporary(temporary)
        if sum(entry.suffix == ".json" for entry in path.parent.iterdir()) >= 8:
            raise SecurityError("guarded artifact transfer admission limit reached")
        if archive_budget:
            discard_unpublished_archives(path.parent,transfer_id)
        entries = (_expanded_entries(workload_root, parts, declared, path.parent, transfer_id)
                   if expanded else [_snapshot(workload_root, parts, item) for item in declared])
        plan = {"identity": identity, "directory": directory, "files": declared, "entries": entries}
        try:
            _write_plan(path, plan)
        except FileExistsError:
            plan = _read_plan(path)
    if plan["identity"] != identity or plan["directory"] != directory or plan["files"] != declared:
        raise SecurityError("guarded artifact transfer plan changed")
    return {**identity, "protocol": "guarded_chunk_v1",
            **({"expansion": EXPANSION_PROTOCOL} if expanded else {}),
            "files": [{k: v for k, v in row.items() if k not in {"file_identity", "archive"}}
                      for row in plan["entries"]]}


def read_chunk(host_root: Path, workload_root: Path, *, job_id: str, attempt_id: str,
               attempt_generation: int, artifact_attempt_id: str, transfer_id: str,
               index: int, offset: int, length: int) -> dict:
    identity = _identity(job_id, attempt_id, attempt_generation, artifact_attempt_id, transfer_id)
    if type(index) is not int or type(offset) is not int or type(length) is not int or offset < 0 or not 1 <= length <= MAX_CHUNK:
        raise SecurityError("invalid guarded artifact chunk range")
    with _locked_attempt(host_root,job_id,attempt_id,attempt_generation,create=False) as attempt_dir:
        return _read_chunk_locked(workload_root,identity,attempt_dir/(transfer_id+".json"),transfer_id,index,offset,length)


def _read_chunk_locked(workload_root,identity,path,transfer_id,index,offset,length):
    plan = _read_plan(path)
    if plan["identity"] != identity:
        raise SecurityError("guarded artifact plan identity mismatch")
    entry = next((row for row in plan["entries"] if row["index"] == index), None)
    declared = next((row for row in plan["files"] if entry and row["index"] == entry.get("rule_index", index)), None)
    if (not declared or not entry or entry["status"] != "ready" or offset >= entry["size_bytes"]
            or offset + length > entry["size_bytes"]):
        raise SecurityError("guarded artifact chunk outside immutable plan")
    try:
        if entry.get("archive") is True:
            with open_archive(path.parent / f"{transfer_id}-{index}.zip") as stream:
                if _file_identity(stream) != entry["file_identity"]:
                    raise SecurityError("guarded artifact archive changed")
                stream.seek(offset)
                content = stream.read(length)
                if len(content) != length or _file_identity(stream) != entry["file_identity"]:
                    raise SecurityError("guarded artifact archive changed while reading")
            return {**identity, "protocol": "guarded_chunk_v1", "index": index, "offset": offset,
                    "size_bytes": length, "chunk_sha256": hashlib.sha256(content).hexdigest(),
                    "body_b64": base64.b64encode(content).decode("ascii")}
        source_path = entry.get("path", declared["path"])
        with _open_regular_file(workload_root, _path(plan["directory"]) + _output_path(source_path)) as (stream, size):
            if size != entry["size_bytes"] or _file_identity(stream) != entry["file_identity"]:
                raise SecurityError("guarded artifact identity changed")
            stream.seek(offset)
            content = stream.read(length)
            if len(content) != length or _file_identity(stream) != entry["file_identity"]:
                raise SecurityError("guarded artifact changed while reading")
    except (OSError, ValueError):
        raise SecurityError("guarded artifact source unavailable") from None
    return {**identity, "protocol": "guarded_chunk_v1", "index": index, "offset": offset,
            "size_bytes": length, "chunk_sha256": hashlib.sha256(content).hexdigest(),
            "body_b64": base64.b64encode(content).decode("ascii")}


def release_attempt(host_root: Path, job_id: str, attempt_id: str, generation: int) -> None:
    """Remove metadata only after exact workload cleanup; never touch user files."""
    with _locked_attempt(host_root,job_id,attempt_id,generation,create=False,archive_budget=True,missing_ok=True) as directory:
        if directory is None:return
        for path in tuple(directory.iterdir()):
            if cleanup_archive(path) or supports_expansion() and _discard_plan_temporary(path):
                continue
            if not re.fullmatch(r"[a-f0-9]{32}\.json", path.name):
                raise SecurityError("unexpected guarded artifact plan file")
            _read_plan(path)
            path.unlink()
        directory.rmdir()
