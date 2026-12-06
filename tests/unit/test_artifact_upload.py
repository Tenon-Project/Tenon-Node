"""P0-5 node-side tests for the NodeArtifactUploadPort actions/parser/service."""
from __future__ import annotations

import asyncio
import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from node_agent.protocol.actions import get_all_actions, needs_signature
from node_agent.protocol.parsers import (
    ArtifactUploadPayload,
    ARTIFACT_UPLOAD_MAX_SIZE_HARD_CAP,
    parse_artifact_upload,
)


class TestArtifactUploadActionRegistry(unittest.TestCase):
    def test_node_artifact_upload_registered_signed(self):
        actions = get_all_actions()
        self.assertIn("node:artifact_upload", actions)
        spec = actions["node:artifact_upload"]
        self.assertEqual(spec.direction, "panel_to_node")
        self.assertTrue(spec.critical)
        self.assertEqual(spec.safe_flag, "artifact_upload")
        self.assertGreaterEqual(spec.protocol_version, 3)

    def test_panel_artifact_upload_result_registered_signed(self):
        actions = get_all_actions()
        self.assertIn("panel:artifact_upload_result", actions)
        spec = actions["panel:artifact_upload_result"]
        self.assertEqual(spec.direction, "node_to_panel")
        self.assertTrue(spec.critical)

    def test_needs_signature_recognises_new_actions(self):
        self.assertTrue(needs_signature("node:artifact_upload"))
        self.assertTrue(needs_signature("panel:artifact_upload_result"))


class TestArtifactUploadParser(unittest.TestCase):
    def _valid_payload(self, **overrides):
        base = {
            "request_id": "rq-1",
            "local_path": "/tmp/file.bin",
            "presigned_url": "https://minio.local/bucket/x?sig=fake",
            "presigned_headers": [["Content-Type", "application/octet-stream"]],
            "max_size_bytes": 1024,
            "checksum_algo": "sha256",
        }
        base.update(overrides)
        return base

    def test_valid_payload(self):
        parsed = parse_artifact_upload(self._valid_payload())
        self.assertIsInstance(parsed, ArtifactUploadPayload)
        self.assertEqual(parsed.request_id, "rq-1")
        self.assertEqual(parsed.local_path, "/tmp/file.bin")
        self.assertEqual(parsed.checksum_algo, "sha256")
        self.assertEqual(parsed.max_size_bytes, 1024)

    def test_rejects_missing_request_id(self):
        payload = self._valid_payload()
        del payload["request_id"]
        with self.assertRaises(ValueError):
            parse_artifact_upload(payload)

    def test_rejects_relative_local_path(self):
        with self.assertRaises(ValueError):
            parse_artifact_upload(self._valid_payload(local_path="relative/path"))

    def test_rejects_unknown_field(self):
        with self.assertRaises(ValueError):
            parse_artifact_upload(self._valid_payload(evil_field="x"))

    def test_rejects_oversize_max(self):
        with self.assertRaises(ValueError):
            parse_artifact_upload(self._valid_payload(
                max_size_bytes=ARTIFACT_UPLOAD_MAX_SIZE_HARD_CAP + 1,
            ))

    def test_rejects_unknown_checksum_algo(self):
        with self.assertRaises(ValueError):
            parse_artifact_upload(self._valid_payload(checksum_algo="md5"))

    def test_rejects_non_http_url(self):
        with self.assertRaises(ValueError):
            parse_artifact_upload(self._valid_payload(presigned_url="file:///etc/passwd"))

    def test_rejects_zero_max_size(self):
        with self.assertRaises(ValueError):
            parse_artifact_upload(self._valid_payload(max_size_bytes=0))

    def test_rejects_string_max_size(self):
        with self.assertRaises(ValueError):
            parse_artifact_upload(self._valid_payload(max_size_bytes="1024"))


class _FakeClient:
    def __init__(self):
        self.sent: list[dict] = []

    async def websocket_send_json(self, data):
        self.sent.append(data)


class TestArtifactUploadService(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)

    def tearDown(self):
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def _data_file(self, name: str, body: bytes) -> str:
        path = Path("data/artifacts") / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        return str(path.resolve())

    def test_file_not_found_marked_failed(self):
        from node_agent.services.artifact_upload import ArtifactUploadService

        fake = _FakeClient()
        service = ArtifactUploadService(fake, session=None)

        async def _run():
            missing_path = Path("data/artifacts/missing.bin").resolve()
            missing_path.parent.mkdir(parents=True, exist_ok=True)
            await service.upload(
                request_id="rq-1",
                local_path=str(missing_path),
                presigned_url="https://93.184.216.34/bucket/x",
                presigned_headers=(("Content-Type", "application/octet-stream"),),
                max_size_bytes=1024,
                checksum_algo="sha256",
            )

        asyncio.run(_run())
        self.assertEqual(len(fake.sent), 1)
        msg = fake.sent[0]
        self.assertEqual(msg["action"], "panel:artifact_upload_result")
        self.assertEqual(msg["data"]["status"], "failed")
        self.assertIn("local file not found", msg["data"]["error"])

    def test_rejects_local_path_outside_data_root(self):
        from node_agent.services.artifact_upload import ArtifactUploadService

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"secret")
            outside_path = tmp.name
        try:
            fake = _FakeClient()
            service = ArtifactUploadService(fake, session=None)

            async def _run():
                await service.upload(
                    request_id="rq-outside",
                    local_path=outside_path,
                    presigned_url="https://93.184.216.34/bucket/x",
                    presigned_headers=(("Content-Type", "application/octet-stream"),),
                    max_size_bytes=1024,
                    checksum_algo="sha256",
                )

            asyncio.run(_run())
            self.assertEqual(fake.sent[-1]["data"]["status"], "failed")
            self.assertIn("data root", fake.sent[-1]["data"]["error"])
        finally:
            os.unlink(outside_path)

    def test_oversize_file_marked_failed(self):
        from node_agent.services.artifact_upload import ArtifactUploadService

        tmp_path = self._data_file("oversize.bin", b"x" * 2048)
        fake = _FakeClient()
        service = ArtifactUploadService(fake, session=None)

        async def _run():
            await service.upload(
                request_id="rq-2",
                local_path=tmp_path,
                presigned_url="https://93.184.216.34/bucket/x",
                presigned_headers=(("Content-Type", "application/octet-stream"),),
                max_size_bytes=1024,
                checksum_algo="sha256",
            )

        asyncio.run(_run())
        self.assertEqual(len(fake.sent), 1)
        msg = fake.sent[0]
        self.assertEqual(msg["data"]["status"], "failed")
        self.assertIn("exceeds max_size_bytes", msg["data"]["error"])

    def test_unsupported_checksum_marked_failed(self):
        from node_agent.services.artifact_upload import ArtifactUploadService

        tmp_path = self._data_file("checksum.bin", b"hi")
        fake = _FakeClient()
        service = ArtifactUploadService(fake, session=None)

        async def _run():
            await service.upload(
                request_id="rq-3",
                local_path=tmp_path,
                presigned_url="https://93.184.216.34/bucket/x",
                presigned_headers=(("Content-Type", "application/octet-stream"),),
                max_size_bytes=1024,
                checksum_algo="md5",
            )

        asyncio.run(_run())
        self.assertEqual(fake.sent[-1]["data"]["status"], "failed")
        self.assertIn("checksum_algo", fake.sent[-1]["data"]["error"])

    def test_checksum_computed_correctly_on_small_file(self):
        from node_agent.services.artifact_upload import ArtifactUploadService

        payload = b"hello world\n"
        expected_sha = hashlib.sha256(payload).hexdigest()
        tmp_path = self._data_file("small.bin", payload)

        captured: dict = {}

        class _StubResponse:
            status = 200

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            async def text(self, errors="ignore"):
                return ""

        class _StubSession:
            def put(self, url, data, headers, timeout):
                captured["url"] = url
                captured["headers"] = dict(headers)
                captured["data"] = data
                return self._consume_then(data)

            def _consume_then(self, data):
                async def _consume():
                    total = 0
                    async for chunk in data:
                        total += len(chunk)
                    captured["total"] = total
                    return _StubResponse()

                class _Ctx:
                    async def __aenter__(_self):
                        return await _consume()

                    async def __aexit__(_self, *a):
                        return False

                return _Ctx()

        fake_client = _FakeClient()
        service = ArtifactUploadService(fake_client, session=_StubSession())

        async def _run():
            await service.upload(
                request_id="rq-4",
                local_path=tmp_path,
                presigned_url="https://93.184.216.34/bucket/x",
                presigned_headers=(("Content-Type", "application/octet-stream"),),
                max_size_bytes=1024,
                checksum_algo="sha256",
            )

        asyncio.run(_run())
        self.assertEqual(fake_client.sent[-1]["data"]["status"], "completed")
        self.assertEqual(fake_client.sent[-1]["data"]["checksum_hex"], expected_sha)
        self.assertEqual(fake_client.sent[-1]["data"]["size_bytes"], len(payload))
        self.assertEqual(captured["total"], len(payload))

    def test_http_error_marked_failed(self):
        from node_agent.services.artifact_upload import ArtifactUploadService

        payload = b"x" * 10
        tmp_path = self._data_file("http-error.bin", payload)

        class _StubResponse:
            status = 403

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def text(self, errors="ignore"):
                return "Access Denied"

        class _StubSession:
            def put(self, url, data, headers, timeout):
                async def _consume_and_return():
                    async for _ in data:
                        pass
                    return _StubResponse()

                class _Ctx:
                    async def __aenter__(_self):
                        return await _consume_and_return()

                    async def __aexit__(_self, *a):
                        return False

                return _Ctx()

        fake_client = _FakeClient()
        service = ArtifactUploadService(fake_client, session=_StubSession())

        async def _run():
            await service.upload(
                request_id="rq-5",
                local_path=tmp_path,
                presigned_url="https://93.184.216.34/bucket/x",
                presigned_headers=(("Content-Type", "application/octet-stream"),),
                max_size_bytes=1024,
                checksum_algo="sha256",
            )

        asyncio.run(_run())
        self.assertEqual(fake_client.sent[-1]["data"]["status"], "failed")
        self.assertIn("HTTP 403", fake_client.sent[-1]["data"]["error"])

    def test_symlink_escape_rejected(self):
        from node_agent.services.artifact_upload import ArtifactUploadService

        with tempfile.TemporaryDirectory() as outer_dir:
            inner_dir = Path("data/artifacts/symlink").resolve()
            inner_dir.mkdir(parents=True, exist_ok=True)
            target_path = os.path.join(outer_dir, "secret.txt")
            with open(target_path, "w") as f:
                f.write("SECRET DATA")
            link_path = os.path.join(inner_dir, "innocent.bin")
            os.symlink(target_path, link_path)

            fake = _FakeClient()
            service = ArtifactUploadService(fake, session=None)

            async def _run():
                await service.upload(
                    request_id="rq-sym",
                    local_path=link_path,
                    presigned_url="https://93.184.216.34/x",
                    presigned_headers=(("Content-Type", "application/octet-stream"),),
                    max_size_bytes=1024,
                    checksum_algo="sha256",
                )

            asyncio.run(_run())
            self.assertEqual(fake.sent[-1]["data"]["status"], "failed")
            self.assertIn("symlink target escapes", fake.sent[-1]["data"]["error"])


class TestDispatcherWiring(unittest.TestCase):
    def test_dispatcher_handles_node_artifact_upload(self):
        """Verify the dispatcher's action map text includes node:artifact_upload.

        We avoid constructing NodeActionDispatcher because unrelated P0-8
        handlers may be missing at construction time; the registry test
        below validates the action is in the source-of-truth map.
        """
        import inspect

        try:
            from node_agent.transport import action_dispatcher
        except ModuleNotFoundError as exc:
            self.skipTest(f"transport import requires extra deps: {exc}")

        source = inspect.getsource(action_dispatcher)
        self.assertIn('"node:artifact_upload"', source)
        self.assertIn("self.artifact_upload", source)


if __name__ == "__main__":
    unittest.main()
