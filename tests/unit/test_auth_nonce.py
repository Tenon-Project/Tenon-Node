import hashlib
import hmac
from unittest.mock import patch

from utils.auth import generate_node_signature


def test_generate_node_signature_binds_nonce():
    with patch("utils.auth.time.time", return_value=123.0), patch("utils.auth.secrets.token_hex", return_value="nonce-abc"):
        sign = generate_node_signature("node-a", "token-secret")

    expected = hmac.new(
        b"token-secret",
        b"node-a:123.0:nonce-abc",
        hashlib.sha512,
    ).hexdigest()
    assert sign == {
        "timestamp": "123.0",
        "nonce": "nonce-abc",
        "signature": expected,
    }
