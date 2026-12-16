"""工作负载产物回执：失败/缺失必须携带可展示原因。"""
from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

from node_agent.services import workload_files


class _Session:
    """不上传任何内容的最小时长会话桩。"""

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


def _wire(monkeypatch):
    monkeypatch.setattr(workload_files, "_session", lambda _getter: _Session())
    monkeypatch.setattr(
        workload_files,
        "validate_trusted_download_url",
        lambda url, **_kwargs: url,
    )


def test_missing_and_oversized_receipts_carry_detail(monkeypatch, tmp_path: Path):
    """缺失与超限都是可见失败，回执应带原因而不是只给状态。"""
    _wire(monkeypatch)
    root = tmp_path / "managed"
    (root / "outputs").mkdir(parents=True)
    (root / "outputs" / "big.bin").write_bytes(b"x" * 10)

    receipts = asyncio.run(workload_files.upload_workload_files(
        root,
        [
            {
                "index": 0,
                "path": "missing.bin",
                "max_size_bytes": 100,
                "presigned_url": "https://s3.test/missing",
                "headers": {},
            },
            {
                "index": 1,
                "path": "big.bin",
                "max_size_bytes": 5,
                "presigned_url": "https://s3.test/big",
                "headers": {},
            },
        ],
        directory="outputs",
        config_getter=lambda: {},
    ))

    assert receipts[0]["status"] == "missing"
    assert receipts[0]["detail"]
    assert receipts[1]["status"] == "failed"
    assert "超过上限" in receipts[1]["detail"]


class _Response:
    status = 200

    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    @property
    def content(self):
        payload = self._payload

        class _Content:
            async def iter_chunked(self, _size: int):
                yield payload

        return _Content()


class _DownloadSession(_Session):
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def get(self, _url: str, **_kwargs: object) -> _Response:
        return _Response(self._payload)


def test_download_temp_file_is_closed_before_atomic_replace(
    monkeypatch,
    tmp_path: Path,
) -> None:
    """Windows 不允许替换仍打开的文件：临时文件必须先关闭再 os.replace。"""
    import hashlib

    payload = b"dataset-content"
    monkeypatch.setattr(workload_files, "_session", lambda _getter: _DownloadSession(payload))
    monkeypatch.setattr(workload_files, "validate_trusted_download_url", lambda url, **_kw: url)
    closed: list[bool] = []
    real_named_temporary = tempfile.NamedTemporaryFile

    class _TrackingStream:
        def __init__(self, stream) -> None:
            self._stream = stream

        def __getattr__(self, name: str):
            return getattr(self._stream, name)

        def __enter__(self):
            return self._stream.__enter__()

        def __exit__(self, *args):
            closed.append(True)
            return self._stream.__exit__(*args)

    def fake_named_temporary(*args, **kwargs):
        return _TrackingStream(real_named_temporary(*args, **kwargs))

    real_replace = workload_files.os.replace

    def guarded_replace(source, target):
        assert closed, "os.replace 执行前临时文件必须已关闭"
        return real_replace(source, target)

    monkeypatch.setattr(workload_files.tempfile, "NamedTemporaryFile", fake_named_temporary)
    monkeypatch.setattr(workload_files.os, "replace", guarded_replace)

    asyncio.run(workload_files.download_workload_files(
        tmp_path / "managed",
        [{
            "path": "data/data.txt",
            "size_bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "presigned_url": "https://s3.test/data",
        }],
        config_getter=lambda: {},
    ))

    assert (tmp_path / "managed" / "data" / "data.txt").read_bytes() == payload
    assert not list((tmp_path / "managed" / "data").glob("tmp*"))
