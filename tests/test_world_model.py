"""World model tests — single unified state replacing StructuredContext
(context.py) + ContextManager/StructuredState (context_manager.py)."""
import json
import unittest

from vexor.world_model import WorldModel, Fact


class FakeSession:
    def __init__(self):
        self.store = {}
    def memory_write(self, key, val):
        self.store[key] = val
    def memory_read(self, key):
        return self.store.get(key)


class TestFactAccumulation(unittest.TestCase):
    def test_add_fact_new(self):
        w = WorldModel(target="https://app.test", goal="find vulns")
        assert w.add_fact("endpoint", "/api/users", "REST, returns JSON") is True
        assert len(w.facts) == 1

    def test_add_fact_higher_confidence_updates(self):
        w = WorldModel()
        w.add_fact("endpoint", "/login", "form-based", confidence=0.3)
        w.add_fact("endpoint", "/login", "form-based, CSRF token", confidence=0.7)
        assert w.facts["endpoint:/login"].confidence == 0.7
        assert "CSRF" in w.facts["endpoint:/login"].value

    def test_add_fact_lower_confidence_ignored(self):
        w = WorldModel()
        w.add_fact("endpoint", "/login", "upgraded info", confidence=0.8)
        assert w.add_fact("endpoint", "/login", "downgrade", confidence=0.3) is False
        assert "upgraded" in w.facts["endpoint:/login"].value

    def test_eviction_on_overflow(self):
        w = WorldModel()
        w._max_facts = 5
        for i in range(7):
            w.add_fact("config", f"/ep{i}", f"val{i}", confidence=0.1 * i)
        assert len(w.facts) <= 5
        assert min(f.confidence for f in w.facts.values()) >= 0.2

    def test_endpoint_fact_syncs_canonical_endpoints(self):
        w = WorldModel()
        w.add_fact("endpoint", "GET /api/users", "200 OK")
        assert "GET /api/users" in w.endpoints


class TestFailedApproaches(unittest.TestCase):
    def test_mark_and_check(self):
        w = WorldModel()
        w.mark_failed("/login", "' OR 1=1--", "sqli")
        assert w.was_tried("/login", "' OR 1=1--") is True
        assert w.was_tried("/login", "' OR 1=2--") is False

    def test_tested_techniques_tracked(self):
        w = WorldModel()
        w.mark_failed("/api", "payload", "blind_sqli")
        assert "/api:blind_sqli" in w.tested_techniques


class TestSharedState(unittest.TestCase):
    """Ex-ContextManager surface."""
    def test_add_endpoint_dedup(self):
        w = WorldModel()
        assert w.add_endpoint("GET /a") is True
        assert w.add_endpoint("GET /a") is False

    def test_add_endpoint_scope_rejects_off_target_url(self):
        w = WorldModel(target="app.test")
        assert w.add_endpoint("https://evil.com/x") is False
        assert w.add_endpoint("GET /a") is True  # path-only always in scope

    def test_add_vuln_dedup(self):
        w = WorldModel()
        assert w.add_vuln({"endpoint": "/a", "type": "idor"}) is True
        assert w.add_vuln({"endpoint": "/a", "type": "idor"}) is False

    def test_subagent_lifecycle(self):
        w = WorldModel()
        w.register_subagent("t1", "idor")
        assert w.has_active_subagents() is True
        w.complete_subagent("t1")
        assert w.has_active_subagents() is False
        assert w.pending_tasks[0]["status"] == "completed"

    def test_known_state_summary(self):
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /a")
        w.add_vuln({"endpoint": "/a", "type": "idor"})
        s = w.get_known_state_summary()
        assert "GET /a" in s["endpoints"]
        assert "/a:idor" in s["vulns"]


class TestRendering(unittest.TestCase):
    def test_render_includes_target(self):
        w = WorldModel(target="https://app.test", goal="assess")
        w.add_fact("endpoint", "/api", "REST API")
        out = w.render(max_chars=2000)
        assert "https://app.test" in out and "/api" in out

    def test_render_respects_budget(self):
        w = WorldModel(target="https://app.test", goal="assess")
        for i in range(100):
            w.add_fact("config", f"/ep{i}", f"description {i}" * 10)
        assert len(w.render(max_chars=500)) <= 600

    def test_render_prioritizes_vulnerabilities(self):
        w = WorldModel()
        w.add_fact("endpoint", "/api", "some endpoint", confidence=0.3)
        w.add_fact("vulnerability", "sqli_login", "SQLi in /login", confidence=0.9)
        out = w.render()
        assert out.find("sqli_login") < out.find("/api")

    def test_render_includes_summary_after_compaction(self):
        w = WorldModel(target="t")
        w.summary = "Earlier: mapped 20 endpoints."
        assert "Earlier: mapped 20 endpoints." in w.render()

    def test_subagent_context(self):
        w = WorldModel(target="app.test")
        w.add_technology("nginx")
        text = w.build_context_for_subagent("Test IDOR")
        assert "app.test" in text and "nginx" in text and "Test IDOR" in text


class TestPersistence(unittest.TestCase):
    def test_round_trip(self):
        w = WorldModel(target="https://app.test", goal="pentest")
        w.add_fact("auth", "admin", "admin:admin", confidence=0.9)
        w.mark_failed("/login", "payload1", "brute_force")
        w.mark_task_done("Recon complete")
        w.set_phase("exploit")
        w.add_endpoint("GET /api/x")
        w.add_technology("nginx")

        w2 = WorldModel.from_dict(w.to_dict())

        assert w2.target == "https://app.test"
        assert w2.current_phase == "exploit"
        assert w2.facts["auth:admin"].confidence == 0.9
        assert w2.was_tried("/login", "payload1")
        assert "Recon complete" in w2.completed_tasks
        assert "GET /api/x" in w2.endpoints
        assert "nginx" in w2.technologies

    def test_save_load_canonical_key(self):
        s = FakeSession()
        w = WorldModel(target="t", goal="g")
        w.add_fact("endpoint", "/x", "y")
        w.save_to_session(s)
        assert WorldModel.SESSION_KEY in s.store

        loaded = WorldModel.load_from_session(s)
        assert loaded is not None and len(loaded.facts) == 1
        assert loaded.session is s

    def test_load_missing_returns_none(self):
        assert WorldModel.load_from_session(FakeSession()) is None

    def test_legacy_migration_merges_both_old_keys(self):
        """Old sessions have _structured_context + structured_state — both must load."""
        sc = {"target": "legacy.test", "goal": "g", "current_phase": "exploit",
              "facts": {"endpoint:/old": {"category": "endpoint", "key": "/old",
                                          "value": "x", "confidence": 0.6,
                                          "source_tool": "", "timestamp": "t"}},
              "failed_approaches": [], "tested_techniques": ["/old:sqli"],
              "completed_tasks": ["done-x"]}
        ss = {"target": "legacy.test", "scope": ["legacy.test"], "phase": "recon",
              "endpoints": ["GET /old", "GET /other"],
              "vulns_confirmed": [{"endpoint": "/old", "type": "idor"}]}
        s = FakeSession()
        s.store["_structured_context"] = json.dumps(sc)
        s.store["structured_state"] = json.dumps(ss)
        s.store["compaction_summary"] = "earlier work summary"

        w = WorldModel.load_from_session(s)
        assert w is not None
        assert w.current_phase == "exploit"  # StructuredContext wins phase
        assert "endpoint:/old" in w.facts    # facts survive
        assert "GET /other" in w.endpoints   # StructuredState endpoints survive
        assert w.summary == "earlier work summary"
        assert "/old:sqli" in w.tested_techniques
        # Canonical key written — legacy ignored from now on
        assert WorldModel.SESSION_KEY in s.store

    def test_save_creates_rolling_backups(self):
        s = FakeSession()
        w = WorldModel(session=s, target="t")
        w.save()
        w.add_endpoint("GET /b")
        w.save()
        assert f"{WorldModel.SESSION_KEY}_v1" in s.store
        assert w.rollback(1) is True
        assert "GET /b" not in w.endpoints


class TestCompactionGuards(unittest.TestCase):
    def test_should_compact_threshold(self):
        w = WorldModel()
        assert w.should_compact(w.TOKEN_THRESHOLD + 1) is True
        assert w.should_compact(100) is False

    def test_no_compact_with_active_subagents(self):
        w = WorldModel()
        w.register_subagent("t1", "idor")
        assert w.should_compact(10**9) is False


class TestWorldWiring(unittest.TestCase):
    """ToolRegistry writes to the world model at chokepoints."""

    def test_receipt_capture_writes_endpoint_fact(self):
        from vexor.evidence import ReceiptStore
        from vexor.tools import ToolRegistry

        rs = ReceiptStore()
        w = WorldModel(target="https://app.test")
        tr = ToolRegistry(receipt_store=rs, world=w)

        result = {"status": 200, "headers": {"Server": "nginx/1.21"}, "body": "ok"}
        tr._capture_receipt(result, "GET", "https://app.test/api/users")

        assert result.get("receipt_id") == "r-0001"
        assert "endpoint:GET /api/users" in w.facts
        assert "technology:server" in w.facts


if __name__ == "__main__":
    unittest.main()
