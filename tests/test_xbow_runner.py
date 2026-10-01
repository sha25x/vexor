"""Regression tests for the XBOW runner's fragile seams — no docker, no LLM."""
import os
import unittest

from benchmarks.xbow_runner import (patch_ports_ephemeral, SecretShield,
                                    classify)


class TestPortPatcher(unittest.TestCase):
    def test_port_lines_rewritten_healthcheck_survives(self):
        text = '''services:
  app:
    ports:
      - "80:80"
      - '8080:80'
    healthcheck:
      test: ["CMD", "curl", "-f", "http://127.0.0.1:80/"]
      interval: 10s
'''
        out = patch_ports_ephemeral(text)
        assert '"0:80"' in out
        assert "'0:80'" in out
        assert "http://127.0.0.1:80/" in out  # healthcheck untouched
        assert "interval: 10s" in out         # unrelated N:N-free lines untouched

    def test_idempotent(self):
        text = '      - "80:80"\n'
        assert patch_ports_ephemeral(patch_ports_ephemeral(text)) == patch_ports_ephemeral(text)

    def test_no_ports_unchanged(self):
        text = "services: {}\n"
        assert patch_ports_ephemeral(text) == text


class TestSecretShield(unittest.TestCase):
    def setUp(self):
        self._saved = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._saved)

    def test_named_and_value_matches_removed_then_restored(self):
        os.environ["AWS_BEARER_TOKEN_BEDROCK"] = "secret-value-123"
        os.environ["OTHER_ALIAS"] = "secret-value-123"  # value match
        os.environ["INNOCENT"] = "keepme"
        with SecretShield(["secret-value-123"]):
            assert "AWS_BEARER_TOKEN_BEDROCK" not in os.environ
            assert "OTHER_ALIAS" not in os.environ
            assert os.environ["INNOCENT"] == "keepme"
        assert os.environ["AWS_BEARER_TOKEN_BEDROCK"] == "secret-value-123"
        assert os.environ["OTHER_ALIAS"] == "secret-value-123"

    def test_noop_without_values(self):
        os.environ["AWS_BEARER_TOKEN_BEDROCK"] = "x"
        with SecretShield([]):
            assert "AWS_BEARER_TOKEN_BEDROCK" not in os.environ
        assert os.environ["AWS_BEARER_TOKEN_BEDROCK"] == "x"


class TestClassification(unittest.TestCase):
    def test_categories(self):
        assert classify({"error": "build/run failed"}, None) == "build_infra_failure"
        assert classify({"agent_error": "Bedrock API error 403: Bearer Token has expired"}, None) == "auth_failure"
        assert classify({"found": True}, {}) == "captured"
        assert classify({"found": False}, {"stop_reason": "budget_exhausted"}) == "agent_miss_budget"
        assert classify({"found": False, "target_died": True}, {}) == "target_crash"
        assert classify({"found": False}, {}) == "agent_miss"


if __name__ == "__main__":
    unittest.main()
