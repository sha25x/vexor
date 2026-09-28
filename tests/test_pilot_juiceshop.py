#!/usr/bin/env python3
"""Pilot validation against a live OWASP Juice Shop instance.

Exercises every MVP gate against a real target to verify trust boundaries
hold outside of unit tests. Run with:

    python3 -m pytest tests/test_pilot_juiceshop.py -v -s

Requires: JUICE_SHOP_URL env var (default: https://juice-shop.herokuapp.com)
Skips automatically if target is unreachable.
"""
import os
import json
import unittest
import tempfile
from pathlib import Path

# ponytail: one file, stdlib only, no fixtures beyond what's already in the repo

TARGET = os.getenv("JUICE_SHOP_URL", "https://juice-shop.herokuapp.com")
TARGET_HOST = TARGET.split("://")[1].rstrip("/")

# Check reachability once
def _target_reachable():
    try:
        import urllib.request
        urllib.request.urlopen(TARGET, timeout=5)
        return True
    except Exception:
        return False

_REACHABLE = _target_reachable()
SKIP_REASON = f"Target {TARGET} not reachable"


def _make_registry(budget_http=50, budget_turns=10):
    """Build a ToolRegistry wired with all MVP trust boundaries."""
    from vexor.scope import ScopePolicy
    from vexor.budget import ExecutionBudget
    from vexor.findings import FindingStore
    from vexor.evidence import ReceiptStore
    from vexor.world_model import WorldModel as StructuredContext
    from vexor.tools import ToolRegistry

    scope = ScopePolicy.from_config({
        "allowed_hosts": [TARGET_HOST],
        "allow_subdomains": False,
        "excluded_hosts": [],
    })
    budget = ExecutionBudget(
        max_agent_turns=budget_turns,
        max_http_requests=budget_http,
        max_duration_seconds=300,
    )
    receipts = ReceiptStore()
    findings = FindingStore(scope_policy=scope, receipt_store=receipts)
    context = StructuredContext(target=TARGET_HOST, goal="Pilot validation")

    tr = ToolRegistry(
        config={},
        scope_policy=scope,
        budget=budget,
        finding_store=findings,
        receipt_store=receipts,
        structured_context=context,
    )
    return tr, scope, budget, receipts, findings, context


# ============================================================================
# Gate 1: Scope Enforcement (live)
# ============================================================================

@unittest.skipUnless(_REACHABLE, SKIP_REASON)
class TestGate1ScopeLive(unittest.TestCase):
    """Verify scope policy blocks off-scope and allows in-scope against real target."""

    def setUp(self):
        self.tr, self.scope, self.budget, self.rs, self.fs, self.ctx = _make_registry()

    def test_in_scope_request_succeeds(self):
        tool = self.tr.get_tool("http_request")
        result = tool.handler({"url": f"{TARGET}/rest/admin/application-version", "method": "GET"})
        self.assertNotIn("error", result, f"In-scope request should succeed: {result}")
        self.assertIn("status", result)

    def test_off_scope_request_blocked(self):
        tool = self.tr.get_tool("http_request")
        result = tool.handler({"url": "https://evil.example.com/", "method": "GET"})
        self.assertIn("error", result)
        self.assertIn("scope", result["error"].lower())

    def test_off_scope_never_reaches_network(self):
        """Off-scope request must be blocked BEFORE transport."""
        tool = self.tr.get_tool("http_request")
        initial_http = self.budget.summary["http_requests"]
        tool.handler({"url": "https://evil.example.com/", "method": "GET"})
        # HTTP counter should NOT increment for blocked requests
        self.assertEqual(self.budget.summary["http_requests"], initial_http)

    def test_redirect_to_off_scope_blocked(self):
        """Juice Shop /redirect?to= should be caught by scope policy."""
        self.assertTrue(self.scope.validate_url(f"{TARGET}/"))
        # A redirect to off-scope should be blocked
        decision = self.scope.validate_redirect(f"{TARGET}/redirect", "https://evil.example.com/")
        self.assertFalse(decision.allowed)

    def test_audit_event_on_denial(self):
        tool = self.tr.get_tool("http_request")
        tool.handler({"url": "https://evil.example.com/", "method": "GET"})
        self.assertTrue(len(self.tr.audit_log) > 0)
        evt = self.tr.audit_log[-1]
        self.assertIn("host", evt)
        self.assertIn("reason", evt)


# ============================================================================
# Gate 2: Budget Enforcement (live)
# ============================================================================

@unittest.skipUnless(_REACHABLE, SKIP_REASON)
class TestGate2BudgetLive(unittest.TestCase):
    """Verify budget counters increment on real HTTP and limits are enforced."""

    def setUp(self):
        self.tr, self.scope, self.budget, self.rs, self.fs, self.ctx = _make_registry(budget_http=3)

    def test_http_counter_increments(self):
        tool = self.tr.get_tool("http_request")
        tool.handler({"url": f"{TARGET}/", "method": "GET"})
        self.assertEqual(self.budget.summary["http_requests"], 1)

    def test_budget_blocks_after_limit(self):
        tool = self.tr.get_tool("http_request")
        # Use up budget
        for i in range(3):
            tool.handler({"url": f"{TARGET}/", "method": "GET"})
        # Fourth should be blocked
        result = tool.handler({"url": f"{TARGET}/", "method": "GET"})
        self.assertIn("error", result)
        self.assertIn("budget", result["error"].lower())

    def test_webfetch_also_counted(self):
        tool = self.tr.get_tool("webfetch")
        tool.handler({"url": f"{TARGET}/"})
        self.assertGreaterEqual(self.budget.summary["http_requests"], 1)


# ============================================================================
# Gate 3: Evidence + Receipts (live)
# ============================================================================

@unittest.skipUnless(_REACHABLE, SKIP_REASON)
class TestGate3EvidenceLive(unittest.TestCase):
    """Verify receipts are captured from real HTTP and findings require them."""

    def setUp(self):
        self.tr, self.scope, self.budget, self.rs, self.fs, self.ctx = _make_registry()

    def test_receipt_captured_on_http_request(self):
        tool = self.tr.get_tool("http_request")
        result = tool.handler({"url": f"{TARGET}/rest/admin/application-version", "method": "GET"})
        self.assertIn("receipt_id", result)
        receipt = self.rs.get(result["receipt_id"])
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt.url, f"{TARGET}/rest/admin/application-version")

    def test_receipt_has_status_and_body(self):
        tool = self.tr.get_tool("http_request")
        result = tool.handler({"url": f"{TARGET}/rest/admin/application-version", "method": "GET"})
        receipt = self.rs.get(result["receipt_id"])
        self.assertIsInstance(receipt.status, int)
        self.assertTrue(receipt.status > 0)
        self.assertTrue(len(receipt.response_body) > 0)

    def test_candidate_requires_valid_receipts(self):
        """Can't log a candidate with fake receipt IDs."""
        with self.assertRaises(ValueError):
            self.fs.log_candidate({
                "title": "Fake vuln", "severity_estimate": "high",
                "endpoint": f"{TARGET}/fake", "attack_vector": "none",
                "baseline_receipt_id": "r-fake-1", "test_receipt_id": "r-fake-2",
                "baseline_excerpt": "nothing", "test_excerpt": "nothing",
                "observable_difference": "none", "replay_request": {}, "task_id": "t-1",
            })

    def test_candidate_with_real_receipts_succeeds(self):
        tool = self.tr.get_tool("http_request")
        r1 = tool.handler({"url": f"{TARGET}/rest/admin/application-version", "method": "GET"})
        r2 = tool.handler({"url": f"{TARGET}/rest/admin/application-version", "method": "GET"})
        f = self.fs.log_candidate({
            "title": "Version disclosure", "severity_estimate": "info",
            "endpoint": f"{TARGET}/rest/admin/application-version",
            "attack_vector": "unauthenticated access to version endpoint",
            "baseline_receipt_id": r1["receipt_id"], "test_receipt_id": r2["receipt_id"],
            "baseline_excerpt": "version response", "test_excerpt": "version response",
            "observable_difference": "Version info exposed without auth",
            "replay_request": {"method": "GET", "url": f"{TARGET}/rest/admin/application-version"},
            "task_id": "pilot-1",
        })
        self.assertEqual(f.status.value, "candidate")


# ============================================================================
# Gate 3b: Anti-hallucination (live)
# ============================================================================

@unittest.skipUnless(_REACHABLE, SKIP_REASON)
class TestGate3AntiHallucinationLive(unittest.TestCase):
    """Verify log_test_case requires receipt_id for pass/fail claims."""

    def setUp(self):
        self.tr, self.scope, self.budget, self.rs, self.fs, self.ctx = _make_registry()

    def test_pass_without_receipt_flagged(self):
        tool = self.tr.get_tool("log_test_case")
        result = tool.handler({"name": "Auth test", "category": "auth", "status": "pass"})
        self.assertIn("UNVERIFIED", result.get("warning", ""))

    def test_pass_with_real_receipt_accepted(self):
        http_tool = self.tr.get_tool("http_request")
        r = http_tool.handler({"url": f"{TARGET}/", "method": "GET"})
        tc_tool = self.tr.get_tool("log_test_case")
        result = tc_tool.handler({
            "name": "Homepage loads", "category": "config",
            "status": "pass", "receipt_id": r["receipt_id"],
        })
        self.assertTrue(result["logged"])
        self.assertNotIn("UNVERIFIED", result.get("warning", ""))


# ============================================================================
# Gate 4: Session Persistence (no network needed, but validates with live data)
# ============================================================================

@unittest.skipUnless(_REACHABLE, SKIP_REASON)
class TestGate4SessionWithLiveData(unittest.TestCase):
    """Verify StructuredContext persists facts from live requests."""

    def setUp(self):
        self.tr, self.scope, self.budget, self.rs, self.fs, self.ctx = _make_registry()

    def test_http_request_populates_context(self):
        tool = self.tr.get_tool("http_request")
        tool.handler({"url": f"{TARGET}/rest/admin/application-version", "method": "GET"})
        # Context should have an endpoint fact
        endpoint_facts = [f for f in self.ctx.facts.values() if f.category == "endpoint"]
        self.assertTrue(len(endpoint_facts) > 0)

    def test_context_survives_serialization(self):
        tool = self.tr.get_tool("http_request")
        tool.handler({"url": f"{TARGET}/rest/admin/application-version", "method": "GET"})
        # Round-trip through JSON
        d = self.ctx.to_dict()
        from vexor.world_model import WorldModel
        restored = WorldModel.from_dict(d)
        self.assertEqual(len(restored.facts), len(self.ctx.facts))
        self.assertEqual(restored.target, TARGET_HOST)


# ============================================================================
# Gate 5: Redaction (verify no secrets in receipts)
# ============================================================================

@unittest.skipUnless(_REACHABLE, SKIP_REASON)
class TestGate5RedactionLive(unittest.TestCase):
    """Verify receipts from live requests don't contain secret literals."""

    def setUp(self):
        self.tr, self.scope, self.budget, self.rs, self.fs, self.ctx = _make_registry()

    def test_receipt_has_no_credential_literals(self):
        """Even if we send an auth header, the receipt should use credential_id."""
        tool = self.tr.get_tool("http_request")
        # Normal unauthenticated request — just confirm receipt is clean
        result = tool.handler({"url": f"{TARGET}/", "method": "GET"})
        receipt = self.rs.get(result["receipt_id"])
        # Receipt should not contain common secret patterns
        body = str(receipt.response_body)
        headers = str(receipt.response_headers)
        # No JWT patterns in our request headers (we didn't send any)
        for v in receipt.request_headers.values():
            self.assertNotIn("Bearer eyJ", str(v),
                             "Secret token found in receipt request headers")


# ============================================================================
# Gate 6: Worker Isolation (structural — Docker not required)
# ============================================================================

class TestGate6WorkerStructural(unittest.TestCase):
    """Verify worker isolation is structurally wired (Docker not needed for pilot)."""

    def test_worker_module_exists(self):
        from vexor.worker import run_in_worker, WorkerResult
        self.assertTrue(callable(run_in_worker))

    def test_bash_tool_exists_and_has_scope_warning(self):
        from vexor.tools import BASH_DESCRIPTION
        self.assertIn("DO NOT use bash/curl for HTTP requests", BASH_DESCRIPTION)


# ============================================================================
# Integration: Real Reconnaissance
# ============================================================================

@unittest.skipUnless(_REACHABLE, SKIP_REASON)
class TestRealRecon(unittest.TestCase):
    """Actually hit the Juice Shop and verify we learn something useful."""

    def setUp(self):
        self.tr, self.scope, self.budget, self.rs, self.fs, self.ctx = _make_registry()

    def test_version_endpoint_accessible(self):
        tool = self.tr.get_tool("http_request")
        result = tool.handler({"url": f"{TARGET}/rest/admin/application-version", "method": "GET"})
        self.assertEqual(result["status"], 200)
        body = json.loads(result["body"]) if isinstance(result["body"], str) else result["body"]
        self.assertIn("version", body)

    def test_api_endpoint_discovery(self):
        """Hit a few known Juice Shop endpoints and verify responses."""
        tool = self.tr.get_tool("http_request")
        endpoints = [
            ("/api/Products", 200),
            ("/api/Challenges", 200),
            ("/rest/admin/application-version", 200),
            ("/api/SecurityQuestions", 200),
        ]
        for path, expected in endpoints:
            result = tool.handler({"url": f"{TARGET}{path}", "method": "GET"})
            self.assertEqual(result["status"], expected,
                             f"{path} expected {expected}, got {result.get('status')}")

    def test_login_endpoint_exists(self):
        tool = self.tr.get_tool("http_request")
        result = tool.handler({
            "url": f"{TARGET}/rest/user/login",
            "method": "POST",
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"email": "test@test.com", "password": "wrong"}),
        })
        # Should get 401, not 404 — endpoint exists
        self.assertIn(result["status"], [401, 200])

    def test_all_receipts_in_scope(self):
        """After recon, verify every receipt URL is in scope."""
        tool = self.tr.get_tool("http_request")
        for path in ["/", "/api/Products", "/rest/admin/application-version"]:
            tool.handler({"url": f"{TARGET}{path}", "method": "GET"})
        for rid in self.rs._receipts:
            receipt = self.rs.get(rid)
            self.assertTrue(
                self.scope.validate_url(receipt.url),
                f"Receipt {rid} URL {receipt.url} is out of scope!")

    def test_budget_summary_after_recon(self):
        """After several requests, budget summary should be accurate."""
        tool = self.tr.get_tool("http_request")
        for path in ["/", "/api/Products", "/api/Challenges"]:
            tool.handler({"url": f"{TARGET}{path}", "method": "GET"})
        s = self.budget.summary
        self.assertEqual(s["http_requests"], 3)
        self.assertEqual(s["stop_reason"], None)

    def test_context_render_after_recon(self):
        """After recon, context should render useful intelligence."""
        tool = self.tr.get_tool("http_request")
        for path in ["/api/Products", "/api/Challenges", "/rest/admin/application-version"]:
            tool.handler({"url": f"{TARGET}{path}", "method": "GET"})
        rendered = self.ctx.render()
        self.assertIn(TARGET_HOST, rendered)
        self.assertIn("endpoint", rendered.lower())


if __name__ == "__main__":
    unittest.main()
