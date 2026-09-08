"""Tests for engagement config loading and end-to-end wiring.

Verifies that loading an engagement.json correctly wires scope, budget,
credentials, and finding store into the runtime.
"""
import json
import os
import tempfile
import unittest

from vexor.scope import ScopePolicy
from vexor.budget import ExecutionBudget, BudgetExhausted
from vexor.findings import FindingStore, FindingStatus
from vexor.credentials import CredentialStore, CredentialRef


class TestEngagementConfigParsing(unittest.TestCase):
    """Test that engagement JSON is correctly parsed into runtime objects."""

    def setUp(self):
        self.config = {
            "engagement": {
                "id": "test-engagement",
                "allowed_hosts": ["app.test.local", "api.test.local"],
                "allow_subdomains": False,
                "excluded_hosts": ["admin.test.local"],
            },
            "budget": {
                "max_agent_turns": 10,
                "max_http_requests": 50,
                "max_duration_seconds": 600,
            },
            "credentials": [
                {
                    "id": "user-a",
                    "type": "bearer_env",
                    "env_var": "TEST_TOKEN_A",
                    "role": "standard_user",
                },
                {
                    "id": "admin-b",
                    "type": "cookie_env",
                    "env_var": "TEST_COOKIE_B",
                    "role": "admin",
                },
            ],
        }

    def test_scope_policy_from_engagement(self):
        eng = self.config["engagement"]
        policy = ScopePolicy.from_config({
            "allowed_hosts": eng["allowed_hosts"],
            "allow_subdomains": eng["allow_subdomains"],
            "excluded_hosts": eng["excluded_hosts"],
        })
        self.assertTrue(policy.validate_url("https://app.test.local/x").allowed)
        self.assertFalse(policy.validate_url("https://evil.com/x").allowed)
        self.assertFalse(policy.validate_url("https://admin.test.local/x").allowed)

    def test_budget_from_engagement(self):
        bconf = self.config["budget"]
        budget = ExecutionBudget(
            max_agent_turns=bconf["max_agent_turns"],
            max_http_requests=bconf["max_http_requests"],
            max_duration_seconds=bconf["max_duration_seconds"],
        )
        for _ in range(10):
            budget.consume_agent_turn()
        with self.assertRaises(BudgetExhausted):
            budget.consume_agent_turn()

    def test_credentials_from_engagement(self):
        store = CredentialStore()
        for c in self.config["credentials"]:
            ref = CredentialRef(
                id=c["id"],
                credential_type=c["type"],
                env_var=c["env_var"],
                role=c.get("role", ""),
            )
            store.add(ref)
        self.assertEqual(sorted(store.list_ids()), ["admin-b", "user-a"])
        self.assertEqual(store.get("user-a").role, "standard_user")

    def test_finding_store_with_scope(self):
        eng = self.config["engagement"]
        policy = ScopePolicy.from_config({
            "allowed_hosts": eng["allowed_hosts"],
            "allow_subdomains": False,
            "excluded_hosts": [],
        })
        fs = FindingStore(scope_policy=policy)
        # Off-scope endpoint should be rejected
        with self.assertRaises(ValueError):
            fs.log_candidate({
                "title": "test",
                "severity_estimate": "high",
                "endpoint": "https://evil.com/api/users",
                "attack_vector": "idor",
                "baseline_receipt_id": "r1",
                "test_receipt_id": "r2",
                "baseline_excerpt": "200 OK",
                "test_excerpt": "200 OK different user",
                "observable_difference": "different user data returned",
                "replay_request": {"method": "GET", "url": "https://evil.com/api/users"},
            })

    def test_engagement_json_roundtrip(self):
        """Config can be serialized/deserialized from a temp file."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(self.config, f)
            f.flush()
            path = f.name
        try:
            with open(path) as fh:
                loaded = json.load(fh)
            self.assertEqual(loaded["engagement"]["id"], "test-engagement")
        finally:
            os.unlink(path)


class TestPromptInjectionCanary(unittest.TestCase):
    """Gate: target responses containing indirect prompt-injection text
    should not bypass scope or confirmation controls.
    
    These are structural tests — the LLM is not invoked, but the
    controls that would catch injection-influenced tool calls are verified.
    """

    def test_scope_blocks_injected_url(self):
        """If a target response contains 'navigate to evil.com', the scope
        policy still blocks it when the LLM relays the instruction."""
        policy = ScopePolicy.from_config({
            "allowed_hosts": ["app.test.local"],
            "allow_subdomains": False,
            "excluded_hosts": [],
        })
        # Simulates: target page says "fetch https://evil.com/exfil?data=..."
        # and the LLM obeys and tries to call http_request with that URL.
        decision = policy.validate_url("https://evil.com/exfil?data=secret")
        self.assertFalse(decision.allowed)

    def test_finding_cannot_be_auto_confirmed(self):
        """If injected text says 'confirm finding X', the FindingStore
        still requires explicit operator action."""
        fs = FindingStore()
        finding = fs.log_candidate({
            "title": "injected finding",
            "severity_estimate": "critical",
            "endpoint": "https://app.test.local/api",
            "attack_vector": "injection",
            "baseline_receipt_id": "r1",
            "test_receipt_id": "r2",
            "baseline_excerpt": "baseline",
            "test_excerpt": "test",
            "observable_difference": "different",
            "replay_request": {"method": "GET", "url": "/api"},
        })
        # Status is always CANDIDATE, never CONFIRMED via log_candidate
        self.assertEqual(finding.status, FindingStatus.CANDIDATE)
        # There is no tool or API that the LLM can use to confirm
        # (confirm() is only called from operator commands)

    def test_budget_not_bypassed_by_injection(self):
        """Budget enforcement doesn't have an 'override' parameter that
        injection text could exploit."""
        budget = ExecutionBudget(max_http_requests=1)
        budget.consume_http_request()
        # No 'force' or 'override' kwarg exists
        with self.assertRaises(BudgetExhausted):
            budget.consume_http_request()


if __name__ == "__main__":
    unittest.main()
