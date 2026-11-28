"""Blind-spot and stagnation nag tests."""
import unittest
from vexor.planner import Planner, _CATEGORY_PRIOR
from vexor.world_model import WorldModel


def _world_with_endpoints():
    w = WorldModel(target="app.test")
    w.add_endpoint("GET /api/users/123")
    w.add_endpoint("POST /api/orders")
    return w


class TestBlindSpotNag(unittest.TestCase):
    def test_untested_classes_shown(self):
        w = _world_with_endpoints()
        w.add_test_record("GET /api/users/123", "idor", "no_signal")
        w.add_test_record("POST /api/orders", "injection", "no_signal")
        p = Planner(w)
        # tick at iteration 3 (multiple of 3) should show untested nag
        res = p.tick(3, {"agent_turns": 1, "total_turns": 10, "max_agent_turns": 10})
        assert "UNTESTED" in res.render

    def test_all_tested_no_nag(self):
        w = _world_with_endpoints()
        for cat in _CATEGORY_PRIOR:
            w.add_test_record("GET /api/users/123", cat, "no_signal")
        p = Planner(w)
        res = p.tick(3, {"agent_turns": 1, "total_turns": 10, "max_agent_turns": 10})
        assert "UNTESTED ATTACK CLASSES" not in res.render

    def test_no_nag_on_non_multiple_of_3(self):
        w = _world_with_endpoints()
        w.add_test_record("GET /api/users/123", "idor", "no_signal")
        p = Planner(w)
        res = p.tick(1, {"agent_turns": 1, "total_turns": 10, "max_agent_turns": 10})
        assert "UNTESTED ATTACK CLASSES" not in res.render


class TestStagnationNag(unittest.TestCase):
    def test_stagnant_direction_shown(self):
        w = _world_with_endpoints()
        for _ in range(3):
            w.add_test_record("GET /api/users/123", "idor", "no_signal")
        p = Planner(w)
        res = p.tick(1, {"agent_turns": 1, "total_turns": 10, "max_agent_turns": 10})
        assert "STAGNANT" in res.render

    def test_confirmed_not_stagnant(self):
        w = _world_with_endpoints()
        for _ in range(3):
            w.add_test_record("GET /api/users/123", "idor", "no_signal")
        w.add_test_record("GET /api/users/123", "idor", "confirmed")
        p = Planner(w)
        res = p.tick(1, {"agent_turns": 1, "total_turns": 10, "max_agent_turns": 10})
        # stagnant_directions excludes pairs that have a confirmed
        assert "STAGNANT" not in res.render or "GET /api/users/123:idor" not in res.render


if __name__ == "__main__":
    unittest.main()
