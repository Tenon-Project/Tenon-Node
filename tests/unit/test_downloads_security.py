from __future__ import annotations

import asyncio
import hashlib
import tempfile
import unittest
from pathlib import Path

from node_agent.services.downloads import DownloadService, _DownloadTaskConfig


class _Response:
    def __init__(self, body: bytes):
        self.status = 200
        self.headers = {"Content-Length": str(len(body))}
        self._body = body
        self.content = self
        self._used = False

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def read(self, _size: int):
        if self._used:
            return b""
        self._used = True
        return self._body


class _Session:
    def __init__(self, body: bytes):
        self.body = body

    def get(self, url, timeout=None):
        return _Response(self.body)


class _FakeDownloadService(DownloadService):
    def __init__(self, body: bytes):
        super().__init__(ws=None, session=_Session(body), download_url="https://panel/download", access_token="token")
        self.events: list[tuple[str, dict]] = []

    async def _get_download_url(self, task):
        return "https://93.184.216.34/file.bin", "artifact.bin"

    def _enqueue_ws(self, action: str, payload: dict | None = None):
        self.events.append((action, payload or {}))

    def _decrement_threads(self):
        return None


class DownloadSecurityTests(unittest.TestCase):
    def test_hash_mismatch_keeps_existing_target_file(self):
        body = b"new untrusted bytes"
        service = _FakeDownloadService(body)
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "artifact.bin"
            target.write_bytes(b"old verified bytes")
            task = _DownloadTaskConfig(
                "11111111-1111-1111-1111-111111111111",
                "a" * 64,
                "artifact.bin",
                tmpdir,
                True,
                "b" * 64,
            )

            asyncio.run(service._execute_download(task))

            self.assertEqual(target.read_bytes(), b"old verified bytes")
            self.assertEqual(service.events[-1][0], "file_download:failure")
            self.assertIn("哈希", service.events[-1][1]["error_type"])

    def test_successful_hash_verification_replaces_target_atomically(self):
        body = b"trusted bytes"
        service = _FakeDownloadService(body)
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "artifact.bin"
            target.write_bytes(b"old bytes")
            digest = hashlib.sha256(body).hexdigest()
            task = _DownloadTaskConfig(
                "11111111-1111-1111-1111-111111111111",
                digest,
                "artifact.bin",
                tmpdir,
                True,
                digest,
            )

            asyncio.run(service._execute_download(task))

            self.assertEqual(target.read_bytes(), body)
            self.assertEqual(service.events[-1][0], "file_download:success")


if __name__ == "__main__":
    unittest.main()
