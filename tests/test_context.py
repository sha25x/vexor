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


if __name__ == "__main__":
    unittest.main()
