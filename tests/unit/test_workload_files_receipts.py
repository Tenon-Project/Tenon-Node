"""工作负载产物回执：失败/缺失必须携带可展示原因。"""
from __future__ import annotations

import asyncio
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
