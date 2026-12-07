"""文件管理、下载、Bundle 部署与产物上传 RPC 处理器（FileService）。"""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
from typing import Any

from node_agent.gen.tenon_proto.tenon.common.v1.common_pb2 import Ack
from node_agent.gen.tenon_proto.tenon.node.v1 import files_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.files_grpc import FileServiceStub
from node_agent.rpc.context import RequestCaptureBridge, RpcNodeContext, get_rpc_context
from node_agent.rpc.proto_helpers import ack_ok, kv_list_to_dict
from node_agent.rpc.registry import RpcModuleRegistry
from utils.fileManager import FileManager, UPLOAD_LIMIT
from utils.logger import logger
from utils.security import (
    SecurityError,
    ensure_dir,
    safe_data_dir,
    safe_join,
    sanitize_filename,
    validate_sha256,
)

REGISTRY = RpcModuleRegistry("files")


def resolve_download_path(ctx: RpcNodeContext, raw_path: str | None) -> str:
    safe_cfg = ctx.safe_config()
    if safe_cfg.get("allow_custom_download_root", False):
        if raw_path:
            return str(ensure_dir(Path(str(raw_path)).expanduser().resolve()))
        configured = safe_cfg.get("download_root")
        if configured:
            return str(ensure_dir(Path(str(configured)).expanduser().resolve()))
    base_root = safe_data_dir("download", create=True)
    if not raw_path:
        return str(base_root)
    candidate = str(raw_path).strip().lstrip("/")
    if not candidate:
        return str(base_root)
    resolved = safe_join(base_root, candidate)
    ensure_dir(resolved)
    return str(resolved)


def _request_file_manager(ctx: RpcNodeContext, bridge: RequestCaptureBridge) -> FileManager:
    if ctx.services is not None and ctx.services.file_manager is not None:
        return ctx.services.file_manager.with_transport(bridge)
    return FileManager(bridge, None, "http://127.0.0.1", ctx.token_getter(), ctx.safe_config)


def _to_file_operation_response(
    request_id: str, action: str, res: dict[str, Any]
) -> files_pb2.FileOperationResponse:
    ok = bool(res.get("ok", False))
    data = res.get("data") if isinstance(res.get("data"), dict) else {}
    return files_pb2.FileOperationResponse(
        request_id=str(res.get("request_id") or request_id),
        action=str(res.get("action") or action),
        ok=ok,
        error=str(res.get("error") or ""),
        path=str(data.get("path") or ""),
        target_path=str(data.get("target_path") or ""),
        target_dir=str(data.get("target_dir") or ""),
        size=int(data.get("size") or 0),
        mode=str(data.get("mode") or ""),
    )


@REGISTRY.rpc_method(
    FileServiceStub,
    "List",
    critical=True,
    safe_flag="file_manager",
    timeout_seconds=15.0,
)
async def list_files(stream: Any) -> None:
    req: files_pb2.FileListRequest = await stream.recv_message()
    ctx = get_rpc_context()
    bridge = RequestCaptureBridge()
    fm = _request_file_manager(ctx, bridge)
    await fm.list_dir(
        {
            "request_id": req.request_id,
            "path": req.path,
            "show_hidden": bool(req.show_hidden),
        }
    )
    res = bridge.last_data()
    ok = bool(res.get("ok", False))
    data = res.get("data") if isinstance(res.get("data"), dict) else {}
    entries_pb = []
    for entry in data.get("entries") or ():
        if not isinstance(entry, dict):
            continue
        entries_pb.append(
            files_pb2.FileEntry(
                name=str(entry.get("name") or ""),
                path=str(entry.get("path") or ""),
                type=str(entry.get("type") or ""),
                size=int(entry.get("size") or 0),
                mode=str(entry.get("mode") or ""),
                mtime=float(entry.get("mtime") or 0.0),
                is_symlink=bool(entry.get("is_symlink", False)),
                readable=bool(entry.get("readable", False)),
                writable=bool(entry.get("writable", False)),
                error=str(entry.get("error") or ""),
            )
        )
    await stream.send_message(
        files_pb2.FileListResponse(
            request_id=str(res.get("request_id") or req.request_id),
            ok=ok,
            error=str(res.get("error") or ""),
            path=str(data.get("path") or ""),
            parent=str(data.get("parent") or ""),
            entries=entries_pb,
        )
    )


@REGISTRY.rpc_method(
    FileServiceStub,
    "Read",
    critical=True,
    safe_flag="file_manager",
    timeout_seconds=15.0,
)
async def read_file(stream: Any) -> None:
    req: files_pb2.FileReadRequest = await stream.recv_message()
    ctx = get_rpc_context()
    bridge = RequestCaptureBridge()
    fm = _request_file_manager(ctx, bridge)
    await fm.read_file({"request_id": req.request_id, "path": req.path})
    res = bridge.last_data()
    ok = bool(res.get("ok", False))
    data = res.get("data") if isinstance(res.get("data"), dict) else {}
    encoding = str(data.get("encoding") or "")
    binary = bool(data.get("binary", False))
    content_str = str(data.get("content") or "")
    raw_bytes = b""
    if ok and binary and encoding == "base64" and content_str:
        try:
            raw_bytes = base64.b64decode(content_str)
        except Exception:
            raw_bytes = b""
    await stream.send_message(
        files_pb2.FileReadResponse(
            request_id=str(res.get("request_id") or req.request_id),
            ok=ok,
            error=str(res.get("error") or ""),
            path=str(data.get("path") or ""),
            name=str(data.get("name") or ""),
            size=int(data.get("size") or 0),
            encoding=encoding,
            binary=binary,
            content="" if binary else content_str,
            raw_bytes=raw_bytes,
        )
    )


@REGISTRY.rpc_method(
    FileServiceStub,
    "Write",
    critical=True,
    safe_flag="file_manager",
    timeout_seconds=30.0,
    refuse_when_switching=True,
)
async def write_file(stream: Any) -> None:
    req: files_pb2.FileWriteRequest = await stream.recv_message()
    ctx = get_rpc_context()
    bridge = RequestCaptureBridge()
    fm = _request_file_manager(ctx, bridge)
    encoding = req.encoding or ("base64" if req.raw_bytes else "utf-8")
    content = (
        base64.b64encode(req.raw_bytes).decode("ascii")
        if req.raw_bytes and encoding == "base64"
        else req.content
    )
    await fm.write_file(
        {
            "request_id": req.request_id,
            "path": req.path,
            "content": content,
            "encoding": encoding,
        }
    )
    await stream.send_message(_to_file_operation_response(req.request_id, "write", bridge.last_data()))


@REGISTRY.rpc_method(
    FileServiceStub,
    "Mkdir",
    critical=True,
    safe_flag="file_manager",
    timeout_seconds=15.0,
    refuse_when_switching=True,
)
async def mkdir_files(stream: Any) -> None:
    req: files_pb2.FileMkdirRequest = await stream.recv_message()
    ctx = get_rpc_context()
    bridge = RequestCaptureBridge()
    fm = _request_file_manager(ctx, bridge)
    await fm.mkdir({"request_id": req.request_id, "path": req.path, "parents": bool(req.parents)})
    await stream.send_message(_to_file_operation_response(req.request_id, "mkdir", bridge.last_data()))


@REGISTRY.rpc_method(
    FileServiceStub,
    "Delete",
    critical=True,
    safe_flag="file_manager",
    timeout_seconds=30.0,
    refuse_when_switching=True,
)
async def delete_files(stream: Any) -> None:
    req: files_pb2.FileDeleteRequest = await stream.recv_message()
    ctx = get_rpc_context()
    bridge = RequestCaptureBridge()
    fm = _request_file_manager(ctx, bridge)
    await fm.delete(
        {
            "request_id": req.request_id,
            "path": req.path,
            "recursive": bool(req.recursive),
        }
    )
    await stream.send_message(_to_file_operation_response(req.request_id, "delete", bridge.last_data()))


@REGISTRY.rpc_method(
    FileServiceStub,
    "Rename",
    critical=True,
    safe_flag="file_manager",
    timeout_seconds=15.0,
    refuse_when_switching=True,
)
async def rename_files(stream: Any) -> None:
    req: files_pb2.FileRenameRequest = await stream.recv_message()
    ctx = get_rpc_context()
    bridge = RequestCaptureBridge()
    fm = _request_file_manager(ctx, bridge)
    await fm.rename(
        {
            "request_id": req.request_id,
            "path": req.path,
            "target_path": req.target_path,
        }
    )
    await stream.send_message(_to_file_operation_response(req.request_id, "rename", bridge.last_data()))


@REGISTRY.rpc_method(
    FileServiceStub,
    "Chmod",
    critical=True,
    safe_flag="file_manager",
    timeout_seconds=15.0,
    refuse_when_switching=True,
)
async def chmod_files(stream: Any) -> None:
    req: files_pb2.FileChmodRequest = await stream.recv_message()
    ctx = get_rpc_context()
    bridge = RequestCaptureBridge()
    fm = _request_file_manager(ctx, bridge)
    await fm.chmod({"request_id": req.request_id, "path": req.path, "mode": req.mode})
    await stream.send_message(_to_file_operation_response(req.request_id, "chmod", bridge.last_data()))


@REGISTRY.rpc_method(
    FileServiceStub,
    "UploadChunk",
    critical=True,
    safe_flag="file_manager",
    timeout_seconds=120.0,
    refuse_when_switching=True,
)
async def upload_chunk(stream: Any) -> None:
    req: files_pb2.FileUploadRequest = await stream.recv_message()
    ctx = get_rpc_context()
    if req.download_url:
        bridge = RequestCaptureBridge()
        fm = _request_file_manager(ctx, bridge)
        await fm.upload(
            {
                "request_id": req.request_id,
                "target_dir": req.target_dir,
                "path": req.path,
                "file_name": req.file_name,
                "download_url": req.download_url,
                "hash": req.hash,
            }
        )
        await stream.send_message(
            _to_file_operation_response(req.request_id, "upload", bridge.last_data())
        )
        return

    if not ctx.safe_config().get("file_manager_upload", False):
        await stream.send_message(
            files_pb2.FileOperationResponse(
                request_id=req.request_id,
                action="upload",
                ok=False,
                error="文件上传未启用",
            )
        )
        return

    try:
        configured = ctx.safe_config().get("file_manager_root")
        if ctx.safe_config().get("allow_custom_file_manager_root", False) and configured:
            base_dir = ensure_dir(Path(str(configured)).expanduser().resolve())
        else:
            base_dir = safe_data_dir("file_manager", create=True)
        rel_dir = str(req.target_dir or req.path or "").strip().lstrip("/")
        target_dir = safe_join(base_dir, rel_dir) if rel_dir else base_dir
        ensure_dir(target_dir)
        fname = sanitize_filename(req.file_name, "upload.bin")
        target_path = safe_join(target_dir, fname)

        mode = "r+b" if (req.offset > 0 or req.chunk_index > 0) and os.path.exists(target_path) else "wb"
        with open(target_path, mode) as fd:
            if req.offset > 0:
                fd.seek(int(req.offset))
            if fd.tell() + len(req.chunk_data) > UPLOAD_LIMIT:
                raise ValueError(f"文件超过{UPLOAD_LIMIT}字节")
            fd.write(req.chunk_data)

        if req.is_last and req.hash:
            expected_hash = validate_sha256(req.hash, "hash")
            sha = hashlib.sha256()
            with open(target_path, "rb") as fd:
                for blk in iter(lambda: fd.read(65536), b""):
                    sha.update(blk)
            actual = sha.hexdigest()
            if actual != expected_hash:
                try:
                    os.remove(target_path)
                except OSError:
                    pass
                raise ValueError(f"文件哈希校验失败: {expected_hash} != {actual}")

        size = os.path.getsize(target_path)
        await stream.send_message(
            files_pb2.FileOperationResponse(
                request_id=req.request_id,
                action="upload",
                ok=True,
                path=str(target_path),
                target_dir=str(target_dir),
                size=int(size),
            )
        )
    except Exception as exc:
        await stream.send_message(
            files_pb2.FileOperationResponse(
                request_id=req.request_id,
                action="upload",
                ok=False,
                error=str(exc)[:512],
            )
        )


@REGISTRY.rpc_method(
    FileServiceStub,
    "DownloadTasks",
    critical=True,
    safe_flag="download_file",
    timeout_seconds=30.0,
    refuse_when_switching=True,
)
async def download_tasks(stream: Any) -> None:
    req: files_pb2.DownloadTasksRequest = await stream.recv_message()
    ctx = get_rpc_context()
    if ctx.services is None or ctx.services.download_file is None:
        raise ValueError("DownloadService unavailable")
    save_path = resolve_download_path(ctx, req.save_path)
    scheduled = 0
    for item in req.files:
        file_hash = validate_sha256(item.hash, "file_hash")
        file_name = item.file_name or None
        await ctx.services.download_file.download_file(
            req.task,
            file_hash,
            save_path,
            True,
            file_hash,
            file_name,
        )
        scheduled += 1
    await stream.send_message(ack_ok(f"scheduled {scheduled} downloads"))


@REGISTRY.rpc_method(
    FileServiceStub,
    "DeployBundle",
    critical=True,
    safe_flag="download_file",
    timeout_seconds=30.0,
    refuse_when_switching=True,
)
async def deploy_bundle(stream: Any) -> None:
    req: files_pb2.DeployBundleRequest = await stream.recv_message()
    ctx = get_rpc_context()
    if ctx.services is None or ctx.services.deploy_bundle is None:
        raise ValueError("DeployBundleService unavailable")
    await ctx.services.deploy_bundle.deploy(
        task_uuid=req.task_uuid,
        bundle_type=req.bundle_type,
        manifest_url=req.manifest_url,
        manifest_hash=req.manifest_hash,
        target_dir=req.target_dir,
        backup=bool(req.backup),
        rollback_on_fail=bool(req.rollback_on_fail),
    )
    await stream.send_message(ack_ok("deploy bundle started"))


@REGISTRY.rpc_method(
    FileServiceStub,
    "ArtifactUpload",
    critical=True,
    safe_flag="artifact_upload",
    timeout_seconds=300.0,
)
async def artifact_upload(stream: Any) -> None:
    req: files_pb2.ArtifactUploadRequest = await stream.recv_message()
    ctx = get_rpc_context()
    service = ctx.services.artifact_upload if ctx.services is not None else None
    if service is None:
        raise ValueError("ArtifactUploadService unavailable")
    headers = tuple(kv_list_to_dict(req.presigned_headers).items())
    ctx.outbound.register_stream_listener(req.request_id, queue := __import_queue())
    await service.upload(
        request_id=req.request_id,
        local_path=req.local_path,
        presigned_url=req.presigned_url,
        presigned_headers=headers,
        max_size_bytes=int(req.max_size_bytes or 0),
        checksum_algo=req.checksum_algo or "sha256",
    )
    try:
        msg = await queue.get()
        data = msg.get("data") if isinstance(msg.get("data"), dict) else {}
        await stream.send_message(
            files_pb2.ArtifactUploadResponse(
                request_id=str(data.get("request_id") or req.request_id),
                status=str(data.get("status") or ""),
                checksum_hex=str(data.get("checksum_hex") or ""),
                size_bytes=int(data.get("size_bytes") or 0),
                error=str(data.get("error") or ""),
                completed_at=int(float(data.get("completed_at") or 0)),
            )
        )
    finally:
        ctx.outbound.unregister_stream_listener(req.request_id)


def __import_queue():
    import asyncio

    return asyncio.Queue(maxsize=16)
