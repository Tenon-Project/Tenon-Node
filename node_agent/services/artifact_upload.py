"""ArtifactUploadService — P0-5 node-side streaming upload to MinIO via presigned PUT.

Receives ``node:artifact_upload`` from the panel, validates the local file,
streams it to the MinIO presigned URL in 1 MB chunks, computes a checksum
while streaming, and reports ``panel:artifact_upload_result``.

Security invariants:
- Refuse symbolic links whose ultimate target escapes the original directory
  (defence in depth against ``ln -s /etc/passwd`` style attacks).
- Hard-cap the upload at ``max_size_bytes`` even if disk size lies (stream
  count is the source of truth; abort if exceeded mid-stream).
- Never log the presigned URL verbatim; treat as credential.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import time
from dataclasses import dataclass
from pathlib import Path

import aiohttp

from utils.logger import logger
from utils.security import SecurityError, data_root, validate_http_url


CHUNK_SIZE_BYTES = 1024 * 1024
UPLOAD_TIMEOUT_SECONDS = 1800
_ALLOWED_CHECKSUMS = ("sha256", "sha512")


@dataclass
class _UploadOutcome:
    status: str
    checksum_hex: str | None
    size_bytes: int | None
    error: str | None


class ArtifactUploadService:
    """Single instance bound to one node WebSocket client."""

    def __init__(self, client, session: aiohttp.ClientSession | None = None):
        self._client = client
        self._session = session
        self._inflight: set[str] = set()

    def set_session(self, session: aiohttp.ClientSession) -> None:
        self._session = session

    async def close(self) -> None:
        self._inflight.clear()

    async def upload(
        self,
        *,
        request_id: str,
        local_path: str,
        presigned_url: str,
        presigned_headers: tuple[tuple[str, str], ...],
        max_size_bytes: int,
        checksum_algo: str,
    ) -> None:
        if request_id in self._inflight:
            await self._send_result(request_id, status="failed", error="duplicate request_id")
            return
        self._inflight.add(request_id)
        try:
            outcome = await self._do_upload(
                request_id=request_id,
                local_path=local_path,
                presigned_url=presigned_url,
                presigned_headers=presigned_headers,
                max_size_bytes=max_size_bytes,
                checksum_algo=checksum_algo,
            )
        finally:
            self._inflight.discard(request_id)
        await self._send_result(
            request_id,
            status=outcome.status,
            checksum_hex=outcome.checksum_hex,
            size_bytes=outcome.size_bytes,
            error=outcome.error,
        )

    async def _do_upload(
        self,
        *,
        request_id: str,
        local_path: str,
        presigned_url: str,
        presigned_headers: tuple[tuple[str, str], ...],
        max_size_bytes: int,
        checksum_algo: str,
    ) -> _UploadOutcome:
        if checksum_algo not in _ALLOWED_CHECKSUMS:
            return _UploadOutcome("failed", None, None, f"unsupported checksum_algo: {checksum_algo}")

        try:
            presigned_url = validate_http_url(presigned_url, "presigned_url", allow_private_network=True)
            local_path_real = self._safe_resolve_path(local_path)
        except (ValueError, SecurityError) as exc:
            return _UploadOutcome("failed", None, None, str(exc))

        if not os.path.isfile(local_path_real):
            return _UploadOutcome("failed", None, None, f"local file not found: {local_path}")

        try:
            stat = os.stat(local_path_real)
        except OSError as exc:
            return _UploadOutcome("failed", None, None, f"stat failed: {exc}")

        on_disk_size = int(stat.st_size)
        if on_disk_size > max_size_bytes:
            return _UploadOutcome(
                "failed",
                None,
                on_disk_size,
                f"file size {on_disk_size} exceeds max_size_bytes {max_size_bytes}",
            )

        hasher = hashlib.new(checksum_algo)
        session = self._session
        owns_session = False
        if session is None:
            session = aiohttp.ClientSession()
            owns_session = True

        bytes_uploaded = 0
        try:
            try:
                file_handle = open(local_path_real, "rb")
            except OSError as exc:
                return _UploadOutcome("failed", None, None, f"open failed: {exc}")

            async def _stream():
                nonlocal bytes_uploaded
                try:
                    while True:
                        chunk = await asyncio.to_thread(file_handle.read, CHUNK_SIZE_BYTES)
                        if not chunk:
                            break
                        bytes_uploaded += len(chunk)
                        if bytes_uploaded > max_size_bytes:
                            raise ValueError(
                                f"streamed bytes {bytes_uploaded} exceeded max_size_bytes {max_size_bytes}"
                            )
                        hasher.update(chunk)
                        yield chunk
                finally:
                    file_handle.close()

            headers = {name: value for name, value in presigned_headers}
            headers.setdefault("Content-Length", str(on_disk_size))

            try:
                timeout = aiohttp.ClientTimeout(total=UPLOAD_TIMEOUT_SECONDS)
                async with session.put(
                    presigned_url,
                    data=_stream(),
                    headers=headers,
                    timeout=timeout,
                ) as response:
                    if response.status < 200 or response.status >= 300:
                        body = await response.text(errors="ignore")
                        body_excerpt = body[:200] if body else ""
                        logger.warning(
                            f"artifact upload non-2xx({request_id}): {response.status} {body_excerpt}"
                        )
                        return _UploadOutcome(
                            "failed",
                            None,
                            bytes_uploaded,
                            f"HTTP {response.status}",
                        )
            except aiohttp.ClientError as exc:
                logger.warning(f"artifact upload network error({request_id}): {exc}")
                return _UploadOutcome("failed", None, bytes_uploaded, f"network error: {exc}")
            except asyncio.TimeoutError:
                return _UploadOutcome("failed", None, bytes_uploaded, "upload timeout")
            except ValueError as exc:
                return _UploadOutcome("failed", None, bytes_uploaded, str(exc))
            except Exception as exc:
                logger.error(f"artifact upload unexpected error({request_id}): {exc}")
                return _UploadOutcome("failed", None, bytes_uploaded, f"unexpected error: {exc}")
        finally:
            if owns_session:
                await session.close()

        return _UploadOutcome(
            "completed",
            hasher.hexdigest(),
            bytes_uploaded,
            None,
        )

    def _safe_resolve_path(self, local_path: str) -> str:
        """Resolve and reject symlinks that escape their declared parent directory.

        Concretely: we compute the realpath, then the realpath of the parent
        directory of the *declared* local_path. If the realpath of the file is
        not contained under the realpath of the original declared parent, we
        treat it as a symlink escape and reject.

        This protects against attacks like ``ln -s /etc/passwd local_artifact``
        where the artifact directory was supposed to contain only managed workload
        outputs.
        """
        if not os.path.isabs(local_path):
            raise ValueError("local_path must be absolute")
        if "\x00" in local_path:
            raise ValueError("local_path contains NUL byte")
        declared_parent = os.path.realpath(os.path.dirname(local_path) or os.path.sep)
        target_real = os.path.realpath(local_path)
        try:
            common = os.path.commonpath([declared_parent, target_real])
        except ValueError:
            raise ValueError(f"symlink target escapes declared parent: {local_path}")
        if os.path.normcase(common) != os.path.normcase(declared_parent):
            raise ValueError(f"symlink target escapes declared parent: {local_path}")
        runtime_root = data_root()
        try:
            common_root = os.path.commonpath([str(runtime_root), target_real])
        except ValueError:
            raise ValueError(f"local_path must stay under node data root: {local_path}")
        if os.path.normcase(common_root) != os.path.normcase(str(runtime_root)):
            raise ValueError(f"local_path must stay under node data root: {local_path}")
        return target_real

    async def _send_result(
        self,
        request_id: str,
        *,
        status: str,
        checksum_hex: str | None = None,
        size_bytes: int | None = None,
        error: str | None = None,
    ) -> None:
        payload: dict = {
            "request_id": request_id,
            "status": status,
            "completed_at": int(time.time()),
        }
        if checksum_hex is not None:
            payload["checksum_hex"] = checksum_hex
        if size_bytes is not None:
            payload["size_bytes"] = int(size_bytes)
        if error is not None:
            payload["error"] = error
        await self._client.websocket_send_json({
            "action": "panel:artifact_upload_result",
            "data": payload,
        })
