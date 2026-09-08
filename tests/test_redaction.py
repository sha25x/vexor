"""Tests for vexor.credentials — redaction and credential resolution."""

import json
import os
import unittest

from vexor.credentials import CredentialRef, CredentialStore, redact_secrets, redact_dict

_ENV_KEYS = ("TEST_BEARER", "TEST_COOKIE", "TEST_HEADER", "TEST_SECOND")


class TestCredentials(unittest.TestCase):

    def setUp(self):
        os.environ["TEST_BEARER"] = "super-secret-token-abc"
        os.environ["TEST_COOKIE"] = "session=xyz123"
        os.environ["TEST_HEADER"] = "key-9999"
        os.environ["TEST_SECOND"] = "another-secret-456"
        self.store = CredentialStore()
        self.store.add(CredentialRef("tok", "bearer_env", "TEST_BEARER"))
        self.store.add(CredentialRef("cook", "cookie_env", "TEST_COOKIE"))
        self.store.add(CredentialRef("hdr", "header_env", "TEST_HEADER", header_name="X-Api-Key"))

    def tearDown(self):
        for k in _ENV_KEYS:
            os.environ.pop(k, None)

    # --- resolve_headers ---

    def test_bearer_header(self):
        h = self.store.resolve_headers("tok")
        self.assertEqual(h, {"Authorization": "Bearer super-secret-token-abc"})

    def test_cookie_header(self):
        h = self.store.resolve_headers("cook")
        self.assertEqual(h, {"Cookie": "session=xyz123"})

    def test_missing_env_raises(self):
        os.environ.pop("TEST_BEARER", None)
        with self.assertRaises(RuntimeError) as ctx:
            self.store.resolve_headers("tok")
        self.assertIn("TEST_BEARER", str(ctx.exception))
        # Must NOT leak the actual secret value
        self.assertNotIn("super-secret-token-abc", str(ctx.exception))

    # --- redact_secrets ---

    def test_redact_known_token(self):
        text = "Authorization: Bearer super-secret-token-abc end"
        out = redact_secrets(text, self.store)
        self.assertIn("[REDACTED:tok]", out)
        self.assertNotIn("super-secret-token-abc", out)

    def test_redact_jwt_pattern(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc_DEF-123"
        out = redact_secrets(f"token={jwt}", self.store)
        self.assertIn("[REDACTED:jwt]", out)
        self.assertNotIn(jwt, out)

    # --- redact_dict ---

    def test_redact_nested_dict(self):
        d = {"outer": {"inner": "has super-secret-token-abc here"}}
        out = redact_dict(d, self.store)
        self.assertIn("[REDACTED:tok]", out["outer"]["inner"])
        self.assertNotIn("super-secret-token-abc", out["outer"]["inner"])

    def test_redact_dict_no_mutation(self):
        d = {"val": "super-secret-token-abc"}
        _ = redact_dict(d, self.store)
        self.assertEqual(d["val"], "super-secret-token-abc")

    # --- multiple credentials ---

    def test_two_credentials_redacted(self):
        self.store.add(CredentialRef("sec", "bearer_env", "TEST_SECOND"))
        text = "first=super-secret-token-abc second=another-secret-456"
        out = redact_secrets(text, self.store)
        self.assertIn("[REDACTED:tok]", out)
        self.assertIn("[REDACTED:sec]", out)

    # --- session serialization ---

    def test_serialized_dict_clean(self):
        d = {"auth": "super-secret-token-abc", "nested": {"c": "session=xyz123"}}
        clean = redact_dict(d, self.store)
        dumped = json.dumps(clean)
        self.assertNotIn("super-secret-token-abc", dumped)
        self.assertNotIn("session=xyz123", dumped)


if __name__ == "__main__":
    unittest.main()
