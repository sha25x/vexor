"""TestLedger tests — structured test memory for the world model."""
import unittest
from vexor.world_model import WorldModel, TestRecord, VALID_OUTCOMES


def _world_with_endpoints(n=45):
    w = WorldModel(target="app.test")
    for i in range(n):
        w.add_endpoint(f"GET /api/ep{i}")
    return w


class TestRecordBasics(unittest.TestCase):
    def test_add_record_and_render(self):
        w = _world_with_endpoints(10)
        w.add_test_record("GET /api/ep0", "idor", "no_signal", insight="authz enforced")
        w.add_test_record("GET /api/ep1", "sqli", "blocked_waf", insight="WAF strips quotes")
        out = w.render_test_coverage()
        assert "idor" in out
        assert "sqli" in out
        assert "UNTESTED" in out  # other taxonomy classes

    def test_invalid_outcome_raises(self):
        w = WorldModel(target="app.test")
        with self.assertRaises(ValueError):
            w.add_test_record("GET /x", "idor", "maybe_vulnerable")

    def test_valid_outcomes_accepted(self):
        w = WorldModel(target="app.test")
        for outcome in VALID_OUTCOMES:
            w.add_test_record(f"GET /ep/{outcome}", "idor", outcome)
        assert len(w.test_ledger) == len(VALID_OUTCOMES)

    def test_backward_compat_tested_techniques(self):
        w = WorldModel(target="app.test")
        w.add_test_record("GET /api/users", "idor", "no_signal")
        assert "GET /api/users:idor" in w.tested_techniques


class TestStagnation(unittest.TestCase):
    def test_stagnant_after_three(self):
        w = WorldModel(target="app.test")
        for _ in range(3):
            w.add_test_record("GET /api/users", "idor", "no_signal")
        stag = w.stagnant_directions()
        assert "GET /api/users:idor" in stag

    def test_confirmed_clears_stagnation(self):
        w = WorldModel(target="app.test")
        for _ in range(3):
            w.add_test_record("GET /api/users", "idor", "no_signal")
        w.add_test_record("GET /api/users", "idor", "confirmed")
        stag = w.stagnant_directions()
        assert "GET /api/users:idor" not in stag


class TestSerialization(unittest.TestCase):
    def test_roundtrip(self):
        w = _world_with_endpoints(5)
        w.add_test_record("GET /api/ep0", "idor", "no_signal", insight="authz enforced")
        w.add_test_record("GET /api/ep1", "sqli", "confirmed", receipt_id="r-001")
        d = w.to_dict()
        w2 = WorldModel.from_dict(d)
        assert len(w2.test_ledger) == 2
        assert w2.test_ledger[0].asset == "GET /api/ep0"
        assert w2.test_ledger[1].outcome == "confirmed"

    def test_from_dict_without_ledger(self):
        """Old world dicts without test_ledger should load fine."""
        w = WorldModel.from_dict({"target": "app.test"})
        assert w.test_ledger == []


class TestPatterns(unittest.TestCase):
    def test_numeric_id_idor_pattern(self):
        w = WorldModel(target="app.test")
        for i in range(5):
            w.add_endpoint(f"GET /api/users/{i}")
        patterns = w._detect_patterns()
        assert any("IDOR" in p for p in patterns)

    def test_waf_pattern(self):
        w = _world_with_endpoints(10)
        for i in range(3):
            w.add_test_record(f"GET /api/ep{i}", "sqli", "blocked_waf", insight="WAF")
        patterns = w._detect_patterns()
        assert any("WAF" in p for p in patterns)


class TestCoverageTail(unittest.TestCase):
    def test_coverage_shows_tested_count(self):
        w = _world_with_endpoints(45)
        for i in range(12):
            w.add_test_record(f"GET /api/ep{i}", "idor", "no_signal",
                              insight="authz enforced")
        out = w.render_test_coverage()
        assert "12/45" in out or "12 of 12" in out
        # Must NOT be a bare universal claim
        assert "untested" in out.lower() or "UNTESTED" in out

    def test_confirmed_evicts_from_insight(self):
        w = _world_with_endpoints(10)
        for i in range(5):
            w.add_test_record(f"GET /api/ep{i}", "idor", "no_signal",
                              insight="authz enforced")
        w.add_test_record("GET /api/ep5", "idor", "confirmed",
                          receipt_id="r-0191")
        out = w.render_test_coverage()
        assert "EXCEPTION" in out
        assert "r-0191" in out

    def test_hunt_the_exception(self):
        w = _world_with_endpoints(20)
        for i in range(6):
            w.add_test_record(f"GET /api/ep{i}", "idor", "no_signal",
                              insight="authz middleware")
        patterns = w._detect_patterns()
        assert any("hunt the exception" in p.lower() or "exception" in p.lower()
                    for p in patterns)


class TestRenderIntegration(unittest.TestCase):
    def test_render_includes_coverage(self):
        w = _world_with_endpoints(5)
        w.add_test_record("GET /api/ep0", "idor", "no_signal")
        rendered = w.render(6000)
        assert "Test Coverage" in rendered or "Coverage" in rendered

    def test_render_includes_patterns(self):
        w = WorldModel(target="app.test")
        for i in range(5):
            w.add_endpoint(f"GET /api/users/{i}")
        rendered = w.render(6000)
        assert "IDOR" in rendered or "Pattern" in rendered


if __name__ == "__main__":
    unittest.main()
