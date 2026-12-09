"""Focused unit tests for gateway authentication helpers; no server or n8n required."""
import os
import unittest

# app.py reads configuration at import time. Supply test-only values before importing it.
os.environ.setdefault("AUTH_USER", "test-analyst")
os.environ.setdefault("AUTH_PASSWORD_HASH", "pbkdf2:1000:00112233445566778899aabbccddeeff:PLACEHOLDER")
os.environ.setdefault("SESSION_SECRET", "unit-test-only-secret-change-me")
os.environ.setdefault("CHAT_WEBHOOK_URL", "http://127.0.0.1:9/test-webhook")

from gateway import app


class GatewayAuthTests(unittest.TestCase):
    def test_password_hash_verification(self):
        import hashlib
        salt = bytes.fromhex("00112233445566778899aabbccddeeff")
        password = "Correct-Test-Password"
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 1000).hex()
        stored = f"pbkdf2:1000:{salt.hex()}:{digest}"
        self.assertTrue(app.verify_password(password, stored))
        self.assertFalse(app.verify_password("wrong-password", stored))

    def test_password_verification_rejects_malformed_hash(self):
        self.assertFalse(app.verify_password("anything", "not-a-valid-hash"))

    def test_session_token_round_trip(self):
        token = app.make_token("test-analyst")
        self.assertEqual(app.read_token(token), "test-analyst")

    def test_tampered_session_token_is_rejected(self):
        token = app.make_token("test-analyst")
        payload, signature = token.split(".")
        tampered_signature = ("A" if signature[0] != "A" else "B") + signature[1:]
        tampered = payload + "." + tampered_signature
        self.assertIsNone(app.read_token(tampered))

    def test_malformed_session_token_is_rejected(self):
        self.assertIsNone(app.read_token("not-a-session-token"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
