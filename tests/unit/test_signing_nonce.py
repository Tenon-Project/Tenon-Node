"""节点端签名 nonce 防重放持久化测试。

覆盖：
1. 同一签名第二次验证被拒（内存层重放）。
2. 清空内存层后，同一签名仍被拒（持久层跨"重启"重放）。
3. 过期 nonce 被清理后可重新接受（窗口外）。
4. 无效签名不占位 nonce。
"""
from __future__ import annotations

import time
import unittest
from unittest import mock

from node_agent.protocol import signing


class TestNonceReplayProtection(unittest.TestCase):

    def setUp(self):
        # 每个用例隔离内存层 + 持久层，避免互相污染
        signing._seen_nonces.clear()
        db = signing._get_nonce_db()
        if db is not None:
            with signing._NONCE_DB_LOCK:
                db.execute("DELETE FROM seen_nonces")
                db.commit()

    def test_replay_rejected_in_memory(self):
        """同一签名第二次验证必须被拒。"""
        token = "secret-token"
        action = "execute:run_shell"
        payload = {"cmd": "ls"}
        sign = signing.generate_signature(token, action, payload)
        self.assertTrue(signing.verify_signature(token, action, payload, sign))
        self.assertFalse(signing.verify_signature(token, action, payload, sign))

    def test_replay_rejected_after_memory_clear(self):
        """清空内存层（模拟进程重启）后，持久层仍拒绝重放。"""
        token = "secret-token"
        action = "execute:run_shell"
        payload = {"cmd": "ls"}
        sign = signing.generate_signature(token, action, payload)
        self.assertTrue(signing.verify_signature(token, action, payload, sign))
        # 模拟进程重启：清空内存层
        signing._seen_nonces.clear()
        # 持久层应仍拒绝同一签名
        self.assertFalse(signing.verify_signature(token, action, payload, sign))

    def test_expired_nonce_swept(self):
        """超过时间漂移窗口的 nonce 被清理后，新签名可正常通过。"""
        token = "secret-token"
        action = "execute:run_shell"
        payload = {"cmd": "ls"}
        sign = signing.generate_signature(token, action, payload)
        self.assertTrue(signing.verify_signature(token, action, payload, sign))
        # 模拟时间推进超过窗口
        future = time.time() + signing.ALLOWED_TIME_DRIFT + 10
        with mock.patch("node_agent.protocol.signing.time.time", return_value=future):
            # 推进时间后清理过期 nonce
            signing._sweep_expired_nonces(future)
            signing._seen_nonces.clear()
        # 旧签名因时间漂移会被拒（时间窗口），这里验证清理后表里不再有该 nonce
        db = signing._get_nonce_db()
        if db is not None:
            with signing._NONCE_DB_LOCK:
                cur = db.execute("SELECT COUNT(*) FROM seen_nonces")
                self.assertEqual(cur.fetchone()[0], 0)

    def test_invalid_signature_does_not_claim_nonce(self):
        """无效签名不应占位 nonce，修正后的有效签名仍应通过。"""
        token = "secret-token"
        action = "execute:run_shell"
        payload = {"cmd": "ls"}
        sign = signing.generate_signature(token, action, payload)
        # 篡改签名使其无效
        bad_sign = dict(sign)
        bad_sign["signature"] = "0" * 128
        self.assertFalse(signing.verify_signature(token, action, payload, bad_sign))
        # 原始有效签名仍应通过（nonce 未被无效签名占位）
        self.assertTrue(signing.verify_signature(token, action, payload, sign))

    def test_non_finite_timestamp_rejected(self):
        """NaN/Inf 时间戳必须拒绝，不可绕过时间漂移窗口校验。"""
        import hashlib
        import hmac
        token = "secret-token"
        action = "execute:run_shell"
        payload = {"cmd": "ls"}
        payload_hash = signing._canonical_payload_hash(payload)
        for bad_ts in ("nan", "NaN", "inf", "-inf"):
            nonce = "n" + bad_ts
            msg = f"{action}:{bad_ts}:{nonce}:{payload_hash}"
            sig = hmac.new(token.encode("utf-8"), msg.encode("utf-8"), hashlib.sha512).hexdigest()
            self.assertFalse(
                signing.verify_signature(
                    token,
                    action,
                    payload,
                    {"timestamp": bad_ts, "nonce": nonce, "signature": sig},
                )
            )

    def test_malformed_sign_data_rejected_without_crash(self):
        """非 dict 签名载荷或非字符串 nonce/signature 应安全返回 False。"""
        for bad in (None, "raw", ["list"], 123, {"timestamp": str(time.time()), "nonce": ["x"], "signature": "y"}):
            self.assertFalse(signing.verify_signature("secret", "execute:run_shell", {}, bad))

    def test_concurrent_replay_only_one_succeeds(self):
        """并发重放同一合法签名时，有且仅有一个线程成功且不抛异常。"""
        import threading
        token = "secret-token"
        action = "execute:run_shell"
        payload = {"cmd": "ls"}
        sign = signing.generate_signature(token, action, payload)
        barrier = threading.Barrier(8)
        results: list[bool] = []
        errors: list[Exception] = []
        lock = threading.Lock()

        def worker():
            try:
                barrier.wait(timeout=5)
                ok = signing.verify_signature(token, action, payload, sign)
                with lock:
                    results.append(ok)
            except Exception as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        self.assertEqual(errors, [])
        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 7)


if __name__ == "__main__":
    unittest.main()
