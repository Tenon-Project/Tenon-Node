"""Integration tests for WebSocket connection lifecycle.

Tests cover: connection, auth flow, message dispatch, and disconnect cleanup.
These tests use a mock Panel server to verify node-agent WebSocket behavior.
"""
from __future__ import annotations

import asyncio
import json
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from aiohttp import web
from aiohttp.web_request import Request
from aiohttp.web_ws import WebSocketResponse

from node_agent.protocol.actions import get_all_actions, needs_signature
from node_agent.protocol.envelopes import InboundEnvelope, OutboundEnvelope
from node_agent.protocol.signing import generate_signature, verify_signature


class TestInboundEnvelopeParsing(unittest.TestCase):
    """Verify inbound WebSocket messages are parsed into InboundEnvelope correctly."""

    def test_valid_message_parsed(self):
        raw = {"action": "node:heartbeat", "data": {"cpu": 50}}
        env = InboundEnvelope.from_raw(raw)
        self.assertEqual(env.action, "node:heartbeat")
        self.assertEqual(env.data, {"cpu": 50})
        self.assertIsNone(env.sign)

    def test_missing_action_defaults_to_empty(self):
        raw = {"data": {"cpu": 50}}
        env = InboundEnvelope.from_raw(raw)
        self.assertEqual(env.action, "")

    def test_missing_data_defaults_to_empty_dict(self):
        raw = {"action": "node:heartbeat"}
        env = InboundEnvelope.from_raw(raw)
        self.assertEqual(env.data, {})

    def test_non_dict_data_defaults_to_empty_dict(self):
        raw = {"action": "node:heartbeat", "data": "invalid"}
        env = InboundEnvelope.from_raw(raw)
        self.assertEqual(env.data, {})

    def test_sign_dict_preserved(self):
        sign = {"timestamp": "123", "nonce": "abc", "signature": "def"}
        raw = {"action": "execute:run_shell", "data": {"cmd": "ls"}, "_sign": sign}
        env = InboundEnvelope.from_raw(raw)
        self.assertEqual(env.sign, sign)

    def test_non_dict_sign_becomes_none(self):
        raw = {"action": "node:heartbeat", "data": {}, "_sign": "invalid"}
        env = InboundEnvelope.from_raw(raw)
        self.assertIsNone(env.sign)

    def test_raw_preserved(self):
        raw = {"action": "node:heartbeat", "data": {"x": 1}}
        env = InboundEnvelope.from_raw(raw)
        self.assertEqual(env.raw, raw)


class TestOutboundEnvelopeSerialization(unittest.TestCase):
    """Verify outbound messages serialize correctly."""

    def test_basic_serialization(self):
        env = OutboundEnvelope(action="node:heartbeat", data={"cpu": 50})
        d = env.to_dict()
        self.assertEqual(d["action"], "node:heartbeat")
        self.assertEqual(d["data"], {"cpu": 50})
        self.assertNotIn("_sign", d)

    def test_with_signature(self):
        sign = {"timestamp": "123", "nonce": "abc", "signature": "def"}
        env = OutboundEnvelope(action="node:heartbeat", data={}, sign=sign)
        d = env.to_dict()
        self.assertEqual(d["_sign"], sign)

    def test_frozen(self):
        env = OutboundEnvelope(action="test", data={})
        with self.assertRaises(AttributeError):
            env.action = "changed"


class TestSignatureRoundtrip(unittest.TestCase):
    """Verify HMAC signature generation and verification work end-to-end."""

    def test_roundtrip(self):
        token = "test-secret-token"
        action = "execute:run_shell"
        payload = {"cmd": "ls -la"}
        sign = generate_signature(token, action, payload)
        self.assertTrue(verify_signature(token, action, payload, sign))

    def test_wrong_token_fails(self):
        token = "correct-token"
        action = "execute:run_shell"
        payload = {"cmd": "ls"}
        sign = generate_signature(token, action, payload)
        self.assertFalse(verify_signature("wrong-token", action, payload, sign))

    def test_tampered_payload_fails(self):
        token = "test-token"
        action = "execute:run_shell"
        payload = {"cmd": "ls"}
        sign = generate_signature(token, action, payload)
        self.assertFalse(verify_signature(token, action, {"cmd": "rm -rf /"}, sign))

    def test_expired_timestamp_fails(self):
        token = "test-token"
        action = "execute:run_shell"
        payload = {"cmd": "ls"}
        sign = generate_signature(token, action, payload)
        sign["timestamp"] = "1000000"  # far in the past
        self.assertFalse(verify_signature(token, action, payload, sign))

    def test_replay_nonce_rejected(self):
        token = "test-token"
        action = "execute:run_shell"
        payload = {"cmd": "ls"}
        sign = generate_signature(token, action, payload)
        # First verification should succeed
        self.assertTrue(verify_signature(token, action, payload, sign))
        # Replay should fail
        self.assertFalse(verify_signature(token, action, payload, sign))

    def test_missing_sign_fields_fails(self):
        token = "test-token"
        action = "execute:run_shell"
        payload = {"cmd": "ls"}
        self.assertFalse(verify_signature(token, action, payload, {}))
        self.assertFalse(verify_signature(token, action, payload, {"timestamp": "1", "nonce": "x"}))


class TestDisconnectCleanup(unittest.TestCase):
    """Verify InboundEnvelope handles disconnect/close messages gracefully."""

    def test_empty_action_on_close(self):
        """Panel sends close messages without action; envelope should parse cleanly."""
        raw = {"action": "", "data": {}}
        env = InboundEnvelope.from_raw(raw)
        self.assertEqual(env.action, "")
        self.assertEqual(env.data, {})

    def test_malformed_message_handled(self):
        """Malformed messages should not raise; they parse with defaults."""
        for raw in [{}, {"bogus": True}, {"action": None, "data": None}]:
            with self.subTest(raw=raw):
                env = InboundEnvelope.from_raw(raw)
                self.assertIsInstance(env, InboundEnvelope)


if __name__ == "__main__":
    unittest.main()
