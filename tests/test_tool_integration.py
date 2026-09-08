import unittest

from vexor.scope import ScopePolicy
from vexor.budget import ExecutionBudget, BudgetExhausted
from vexor.tools import ToolRegistry


class TestScopeEnforcement(unittest.TestCase):
    def setUp(self):
        self.policy = ScopePolicy(["app.test.local"])
        self.registry = ToolRegistry(session=None, scope_policy=self.policy)

    def test_allowed_host_returns_none(self):
        result = self.registry._check_scope("https://app.test.local/foo", "http_request")
        self.assertIsNone(result)

    def test_disallowed_host_returns_error(self):
        result = self.registry._check_scope("https://evil.com/foo", "http_request")
        self.assertIsInstance(result, dict)
        self.assertIn("SCOPE BLOCKED", result["error"])
        self.assertEqual(len(self.registry.audit_log), 1)

    def test_subdomain_rejected_when_disabled(self):
        policy = ScopePolicy(["app.test.local"], allow_subdomains=False)
        reg = ToolRegistry(session=None, scope_policy=policy)
        result = reg._check_scope("https://sub.app.test.local/x", "http_request")
        self.assertIsNotNone(result)
        self.assertIn("SCOPE BLOCKED", result["error"])

    def test_parent_domain_spoof_rejected(self):
        result = self.registry._check_scope("https://app.test.local.evil.org/x", "http_request")
        self.assertIsNotNone(result)
        self.assertIn("SCOPE BLOCKED", result["error"])

    def test_browser_navigate_scope_check(self):
        result = self.registry._check_scope("https://evil.com/", "browser_navigate")
        self.assertIsNotNone(result)
        self.assertIn("SCOPE BLOCKED", result["error"])

    def test_burp_validate_host_directly(self):
        decision = self.policy.validate_host("evil.com")
        self.assertFalse(decision.allowed)

    def test_scope_denial_audit_fields(self):
        self.registry._check_scope("https://evil.com/secret?token=abc", "http_request")
        self.assertEqual(len(self.registry.audit_log), 1)
        entry = self.registry.audit_log[0]
        for key in ("operation", "host", "reason", "url"):
            self.assertIn(key, entry)
        # No secrets leak into audit
        blob = str(entry).lower()
        self.assertNotIn("bearer", blob)

    def test_webfetch_scope_enforced(self):
        result = self.registry._check_scope("https://evil.com/page", "webfetch")
        self.assertIsNotNone(result)
        self.assertIn("SCOPE BLOCKED", result["error"])


class TestBudgetEnforcement(unittest.TestCase):
    def test_budget_exhausted_blocks_http(self):
        budget = ExecutionBudget(max_http_requests=2)
        reg = ToolRegistry(session=None, budget=budget)
        self.assertIsNone(reg._check_http_budget("http_request"))
        self.assertIsNone(reg._check_http_budget("http_request"))
        result = reg._check_http_budget("http_request")
        self.assertIsNotNone(result)
        self.assertIn("BUDGET EXHAUSTED", result["error"])

    def test_budget_limit_zero_immediately_blocks(self):
        budget = ExecutionBudget(max_http_requests=0)
        reg = ToolRegistry(session=None, budget=budget)
        result = reg._check_http_budget("http_request")
        self.assertIsNotNone(result)
        self.assertIn("BUDGET EXHAUSTED", result["error"])

    def test_webfetch_budget_enforced(self):
        budget = ExecutionBudget(max_http_requests=1)
        policy = ScopePolicy(["example.com"])
        reg = ToolRegistry(session=None, scope_policy=policy, budget=budget)
        # Scope passes, budget passes
        self.assertIsNone(reg._check_scope("https://example.com/a", "webfetch"))
        self.assertIsNone(reg._check_http_budget("webfetch"))
        # Budget now exhausted
        result = reg._check_http_budget("webfetch")
        self.assertIsNotNone(result)
        self.assertIn("BUDGET EXHAUSTED", result["error"])


if __name__ == "__main__":
    unittest.main()
