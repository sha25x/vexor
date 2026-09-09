import json
import unittest

from vexor.context import StructuredContext, Fact


class TestFactAccumulation(unittest.TestCase):
    def test_add_fact_new(self):
        ctx = StructuredContext(target="https://app.test", goal="find vulns")
        assert ctx.add_fact("endpoint", "/api/users", "REST, returns JSON") is True
        assert len(ctx.facts) == 1

    def test_add_fact_higher_confidence_updates(self):
        ctx = StructuredContext()
        ctx.add_fact("endpoint", "/login", "form-based", confidence=0.3)
        ctx.add_fact("endpoint", "/login", "form-based, CSRF token", confidence=0.7)
        assert ctx.facts["endpoint:/login"].confidence == 0.7
        assert "CSRF" in ctx.facts["endpoint:/login"].value

    def test_add_fact_lower_confidence_ignored(self):
        ctx = StructuredContext()
        ctx.add_fact("endpoint", "/login", "upgraded info", confidence=0.8)
        assert ctx.add_fact("endpoint", "/login", "downgrade", confidence=0.3) is False
        assert "upgraded" in ctx.facts["endpoint:/login"].value

    def test_eviction_on_overflow(self):
        ctx = StructuredContext()
        ctx._max_facts = 5
        for i in range(7):
            ctx.add_fact("endpoint", f"/ep{i}", f"val{i}", confidence=0.1 * i)
        assert len(ctx.facts) <= 5
        # Lowest confidence should be evicted
        remaining_confs = [f.confidence for f in ctx.facts.values()]
        assert min(remaining_confs) >= 0.2  # 0.0 and 0.1 should be gone


class TestFailedApproaches(unittest.TestCase):
    def test_mark_and_check(self):
        ctx = StructuredContext()
        ctx.mark_failed("/login", "' OR 1=1--", "sqli")
        assert ctx.was_tried("/login", "' OR 1=1--") is True
        assert ctx.was_tried("/login", "' OR 1=2--") is False

    def test_tested_techniques_tracked(self):
        ctx = StructuredContext()
        ctx.mark_failed("/api", "payload", "blind_sqli")
        assert "/api:blind_sqli" in ctx.tested_techniques


class TestRendering(unittest.TestCase):
    def test_render_includes_target(self):
        ctx = StructuredContext(target="https://app.test", goal="assess")
        ctx.add_fact("endpoint", "/api", "REST API")
        output = ctx.render(max_chars=2000)
        assert "https://app.test" in output
        assert "/api" in output

    def test_render_respects_budget(self):
        ctx = StructuredContext(target="https://app.test", goal="assess")
        for i in range(100):
            ctx.add_fact("endpoint", f"/ep{i}", f"description {i}" * 10)
        output = ctx.render(max_chars=500)
        assert len(output) <= 600  # some slack for section headers

    def test_render_prioritizes_vulnerabilities(self):
        ctx = StructuredContext()
        ctx.add_fact("endpoint", "/api", "some endpoint", confidence=0.3)
        ctx.add_fact("vulnerability", "sqli_login", "SQL injection in /login", confidence=0.9)
        output = ctx.render()
        # Vulnerability should appear before endpoint
        vuln_pos = output.find("sqli_login")
        ep_pos = output.find("/api")
        assert vuln_pos < ep_pos


class TestPersistence(unittest.TestCase):
    def test_round_trip(self):
        ctx = StructuredContext(target="https://app.test", goal="pentest")
        ctx.add_fact("auth", "admin", "default creds admin:admin", confidence=0.9)
        ctx.mark_failed("/login", "payload1", "brute_force")
        ctx.mark_task_done("Recon complete")
        ctx.current_phase = "exploit"

        d = ctx.to_dict()
        ctx2 = StructuredContext.from_dict(d)

        assert ctx2.target == "https://app.test"
        assert ctx2.current_phase == "exploit"
        assert len(ctx2.facts) == 1
        assert ctx2.facts["auth:admin"].confidence == 0.9
        assert ctx2.was_tried("/login", "payload1")
        assert "Recon complete" in ctx2.completed_tasks

    def test_json_round_trip(self):
        ctx = StructuredContext(target="t", goal="g")
        ctx.add_fact("x", "y", "z")
        s = json.dumps(ctx.to_dict())
        ctx2 = StructuredContext.from_dict(json.loads(s))
        assert len(ctx2.facts) == 1

    def test_save_load_session(self):
        """Mock session with memory_read/memory_write."""
        store = {}

        class FakeSession:
            def memory_write(self, key, val):
                store[key] = val
            def memory_read(self, key):
                return store.get(key)

        ctx = StructuredContext(target="t", goal="g")
        ctx.add_fact("endpoint", "/x", "y")
        ctx.save_to_session(FakeSession())

        loaded = StructuredContext.load_from_session(FakeSession())
        assert loaded is not None
        assert len(loaded.facts) == 1

    def test_load_missing_returns_none(self):
        class EmptySession:
            def memory_read(self, key):
                return None
        assert StructuredContext.load_from_session(EmptySession()) is None


class TestContextWiring(unittest.TestCase):
    """Test that ToolRegistry writes to StructuredContext at chokepoints."""

    def test_receipt_capture_writes_endpoint_fact(self):
        from vexor.evidence import ReceiptStore
        from vexor.tools import ToolRegistry

        rs = ReceiptStore()
        ctx = StructuredContext(target="https://app.test")
        tr = ToolRegistry(receipt_store=rs, structured_context=ctx)

        result = {"status": 200, "headers": {"Server": "nginx/1.21"}, "body": "ok"}
        tr._capture_receipt(result, "GET", "https://app.test/api/users")

        assert result.get("receipt_id") == "r-0001"
        assert "endpoint:GET /api/users" in ctx.facts
        assert "technology:server" in ctx.facts
        assert ctx.facts["technology:server"].value == "nginx/1.21"

    def test_log_candidate_writes_vuln_fact(self):
        from vexor.evidence import ReceiptStore
        from vexor.findings import FindingStore
        from vexor.tools import ToolRegistry

        rs = ReceiptStore()
        rs.capture("GET", "https://app.test/", {}, None, 200, {}, "baseline")
        rs.capture("GET", "https://app.test/?q=x", {}, None, 200, {}, "<script>")
        ctx = StructuredContext()
        ctx.current_phase = "exploit"  # recon phase denies log_candidate_finding
        fs = FindingStore(receipt_store=rs)
        tr = ToolRegistry(finding_store=fs, structured_context=ctx, receipt_store=rs)

        tool = tr.get_tool("log_candidate_finding")
        result = tool.handler({
            "title": "XSS", "severity_estimate": "high",
            "endpoint": "https://app.test/",
            "attack_vector": "reflected XSS",
            "baseline_receipt_id": "r-0001", "test_receipt_id": "r-0002",
            "baseline_excerpt": "normal", "test_excerpt": "script",
            "observable_difference": "script reflected",
            "replay_request": {"method": "GET", "url": "https://app.test/?q=x"},
        })
        assert result.get("logged") is True
        fid = result["id"]
        assert f"vulnerability:{fid}" in ctx.facts
        assert "Tested reflected XSS" in ctx.completed_tasks[-1]


class TestPhasePrompts(unittest.TestCase):
    def test_default_phase_is_recon(self):
        ctx = StructuredContext()
        assert ctx.current_phase == "recon"

    def test_phase_transitions(self):
        ctx = StructuredContext()
        ctx.current_phase = "exploit"
        assert ctx.current_phase == "exploit"
        ctx.mark_task_done("Phase complete: recon")
        assert "Phase complete: recon" in ctx.completed_tasks

    def test_phase_survives_persistence(self):
        ctx = StructuredContext()
        ctx.current_phase = "report"
        d = ctx.to_dict()
        ctx2 = StructuredContext.from_dict(d)
        assert ctx2.current_phase == "report"


class TestAutoVerifyStitch(unittest.TestCase):
    """Stitch 1: log_candidate_finding auto-verifies and refutes bad evidence."""

    def test_identical_responses_auto_refuted(self):
        from vexor.evidence import ReceiptStore
        from vexor.findings import FindingStore
        from vexor.tools import ToolRegistry

        rs = ReceiptStore()
        # Baseline and test have identical bodies — no real differential
        rs.capture("GET", "https://app.test/", {}, None, 200, {}, "same body")
        rs.capture("GET", "https://app.test/?q=x", {}, None, 200, {}, "same body")
        ctx = StructuredContext()
        ctx.current_phase = "exploit"
        fs = FindingStore(receipt_store=rs)
        tr = ToolRegistry(finding_store=fs, structured_context=ctx, receipt_store=rs)

        tool = tr.get_tool("log_candidate_finding")
        result = tool.handler({
            "title": "Fake XSS", "severity_estimate": "high",
            "endpoint": "https://app.test/",
            "attack_vector": "reflected XSS",
            "baseline_receipt_id": "r-0001", "test_receipt_id": "r-0002",
            "baseline_excerpt": "same", "test_excerpt": "same",
            "observable_difference": "none actually",
            "replay_request": {"method": "GET", "url": "https://app.test/?q=x"},
        })
        # Auto-refuted: identical bodies
        assert result["evidence_verdict"] == "refuted"
        assert result["status"] == "dismissed"
        assert "REFUTED" in result["message"]

    def test_real_differential_stays_candidate(self):
        from vexor.evidence import ReceiptStore
        from vexor.findings import FindingStore
        from vexor.tools import ToolRegistry

        rs = ReceiptStore()
        rs.capture("GET", "https://app.test/", {}, None, 401, {}, "unauthorized")
        rs.capture("GET", "https://app.test/admin", {}, None, 200, {}, '{"role":"admin"}')
        ctx = StructuredContext()
        ctx.current_phase = "exploit"
        fs = FindingStore(receipt_store=rs)
        tr = ToolRegistry(finding_store=fs, structured_context=ctx, receipt_store=rs)

        tool = tr.get_tool("log_candidate_finding")
        result = tool.handler({
            "title": "Auth Bypass", "severity_estimate": "critical",
            "endpoint": "https://app.test/admin",
            "attack_vector": "IDOR",
            "baseline_receipt_id": "r-0001", "test_receipt_id": "r-0002",
            "baseline_excerpt": "unauthorized", "test_excerpt": "admin",
            "observable_difference": "401 vs 200",
            "replay_request": {"method": "GET", "url": "https://app.test/admin"},
        })
        # Real differential: stays as suspected, filed immediately
        assert result["evidence_verdict"] == "suspected"
        assert result["status"] == "confirmed"


class TestPhaseEnforcement(unittest.TestCase):
    """Stitch 2: phase deny-lists actually remove tools."""

    def test_recon_denies_log_candidate(self):
        from vexor.tools import ToolRegistry
        from vexor.findings import FindingStore

        ctx = StructuredContext()
        ctx.current_phase = "recon"
        fs = FindingStore()
        tr = ToolRegistry(finding_store=fs, structured_context=ctx)
        assert tr.get_tool("log_candidate_finding") is None
        # But recon tools should exist
        assert tr.get_tool("bash") is not None
        assert tr.get_tool("http_request") is not None

    def test_exploit_has_all_tools(self):
        from vexor.tools import ToolRegistry
        from vexor.findings import FindingStore

        ctx = StructuredContext()
        ctx.current_phase = "exploit"
        fs = FindingStore()
        tr = ToolRegistry(finding_store=fs, structured_context=ctx)
        assert tr.get_tool("log_candidate_finding") is not None
        assert tr.get_tool("bash") is not None
        assert tr.get_tool("http_request") is not None

    def test_report_denies_bash_and_http(self):
        from vexor.tools import ToolRegistry

        ctx = StructuredContext()
        ctx.current_phase = "report"
        tr = ToolRegistry(structured_context=ctx)
        assert tr.get_tool("bash") is None
        assert tr.get_tool("http_request") is None
        # Report tools should exist
        assert tr.get_tool("generate_report") is not None
        assert tr.get_tool("think") is not None

    def test_no_context_means_no_gating(self):
        from vexor.tools import ToolRegistry

        tr = ToolRegistry()  # no structured_context
        assert tr.get_tool("bash") is not None
        assert tr.get_tool("http_request") is not None


if __name__ == "__main__":
    unittest.main()
