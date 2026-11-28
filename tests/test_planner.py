"""Planner tests — deterministic ranking, allocation, scenario generation."""
import json
import unittest

from vexor.planner import Planner, _EDGE_CASE_CATALOG
from vexor.world_model import WorldModel


def _world_with_endpoint(ep="GET /api/users/123"):
    w = WorldModel(target="app.test")
    w.add_endpoint(ep)
    return w


class MockLLM:
    def __init__(self, text="{}"):
        self.text = text
        self.calls = 0

    def _invoke(self, messages=None, system=None, max_tokens=None):
        self.calls += 1
        return {"content": [{"type": "text", "text": self.text}]}


class FailingLLM:
    def _invoke(self, **kwargs):
        raise RuntimeError("bedrock down")


class TestScoring(unittest.TestCase):
    def test_numeric_id_boosts_access_control(self):
        w = _world_with_endpoint()
        p = Planner(w)
        idor = p.score_branch("GET /api/users/123", "idor")
        plain = p.score_branch("GET /api/status", "idor")
        assert idor.score > plain.score
        assert any("numeric" in r for r in idor.reasons)

    def test_sensitive_keyword_bonus(self):
        w = _world_with_endpoint("POST /api/admin/settings")
        p = Planner(w)
        b = p.score_branch("POST /api/admin/settings", "authz")
        assert any("sensitive" in r for r in b.reasons)

    def test_tested_penalty(self):
        w = _world_with_endpoint()
        p = Planner(w)
        fresh = p.score_branch("GET /api/users/123", "idor")
        w.tested_techniques.add("GET /api/users/123:idor")
        tested = p.score_branch("GET /api/users/123", "idor")
        assert tested.score < fresh.score
        assert any("already tested" in r for r in tested.reasons)

    def test_tested_alias_sqli_matches_injection(self):
        w = _world_with_endpoint("GET /api/search?q=x")
        w.tested_techniques.add("GET /api/search?q=x:sqli")
        p = Planner(w)
        b = p.score_branch("GET /api/search?q=x", "injection")
        assert any("already tested" in r for r in b.reasons)

    def test_yield_decay_on_barren_branch(self):
        w = _world_with_endpoint()
        p = Planner(w)
        p.registry.upsert(p.score_branch("GET /api/users/123", "idor"))
        item = p.registry.get("GET /api/users/123|idor")
        item.turns_spent, item.yield_count = 8.0, 0.0
        fresh = p.score_branch("GET /api/users/123", "idor").score
        p2 = Planner(_world_with_endpoint())
        base_line = max(p2.score_branch("GET /api/users/123", "idor").score, 1e-9)
        assert fresh < base_line


class TestPlanConstruction(unittest.TestCase):
    def test_empty_world_empty_plan(self):
        assert Planner(WorldModel()).build_plan() == []

    def test_plan_ranks_and_caps(self):
        w = WorldModel(target="app.test")
        for ep in ("GET /api/users/123", "POST /api/auth/login",
                   "GET /static/logo.png", "POST /api/settings/update"):
            w.add_endpoint(ep)
        plan = Planner(w).build_plan(max_items=3)
        assert 1 <= len(plan) <= 3
        scores = [b.score for b in plan]
        assert scores == sorted(scores, reverse=True)
        # no duplicate branch keys
        assert len({b.key for b in plan}) == len(plan)

    def test_no_near_zero_tail(self):
        w = _world_with_endpoint()
        w.tested_techniques.update({
            "GET /api/users/123:idor", "GET /api/users/123:authz"})
        plan = Planner(w).build_plan()
        for b in plan:
            assert b.score >= 0.05


class TestAllocation(unittest.TestCase):
    def test_budgets_bounded_and_proportional(self):
        w = WorldModel(target="app.test")
        for ep in ("GET /api/users/123", "POST /api/auth/login",
                   "GET /api/search?q=x"):
            w.add_endpoint(ep)
        p = Planner(w)
        plan = p.build_plan()
        p.allocate_turns(plan, turns_remaining=30)
        for b in plan:
            assert 2 <= b.turn_budget <= 10
        # proportional sanity: highest score gets >= budget of lowest
        assert plan[0].turn_budget >= plan[-1].turn_budget

    def test_zero_remaining_gives_minimum(self):
        w = _world_with_endpoint()
        p = Planner(w)
        plan = p.build_plan()
        p.allocate_turns(plan, turns_remaining=0)
        assert all(b.turn_budget == 2 for b in plan)


class TestScenarios(unittest.TestCase):
    def test_catalog_fallback_without_llm(self):
        w = _world_with_endpoint()
        p = Planner(w)  # no llm
        plan = p.build_plan()
        p.allocate_turns(plan, 20)
        p.propose_scenarios(plan)
        for b in plan:
            assert b.scenarios
            assert set(b.scenarios) <= set(_EDGE_CASE_CATALOG[b.category.lower()])

    def test_scenarios_are_normalized_unique_within_each_branch(self):
        """Each branch should contain scenarios with unique normalized text."""
        p = Planner(_world_with_endpoint())
        plan = p.build_plan()
        p.propose_scenarios(plan)

        for branch in plan:
            normalized = [p._normalize_scenario(s) for s in branch.scenarios]
            assert len(normalized) == len(set(normalized)), branch.key

    def test_llm_duplicate_scenarios_are_removed(self):
        w = _world_with_endpoint()
        response = {
            "GET /api/users/123|idor": [
                "Check ID ownership",
                "Check_ID_ownership",
            ]
        }
        p = Planner(w, llm=MockLLM(json.dumps(response)))
        plan = p.build_plan()
        p.propose_scenarios(plan)

        branch = next(b for b in plan if b.category == "idor")
        matching = [s for s in branch.scenarios if "ownership" in s.lower()]
        assert matching == ["Check ID ownership"]

    def test_evidence_aware_selection(self):
        """Known lead evidence must not prevent the planner proposing scenarios."""
        w = _world_with_endpoint()
        w.add_fact("lead", "/api/orders/123", "confirmed: order_id param accepts UUIDs")
        p = Planner(w)
        plan = p.build_plan()
        p.allocate_turns(plan, 0)
        p.propose_scenarios(plan)

        for b in plan:
            assert b.scenarios, f"Branch {b.key} should have scenarios even with evidence"

    def test_llm_scenarios_win_over_catalog(self):
        w = _world_with_endpoint()
        w.add_fact("vulnerability", "f1", "IDOR at /api/orders confirmed")
        scen = {"GET /api/users/123|idor": ["Chain: combine /api/users/123 IDOR with pagination dump of /api/users?page=N"]}
        p = Planner(w, llm=MockLLM(json.dumps(scen)))
        plan = p.build_plan()
        p.propose_scenarios(plan)
        idor_branch = next(b for b in plan if b.category == "idor")
        assert any("Chain:" in s for s in idor_branch.scenarios)

    def test_llm_failure_keeps_catalog(self):
        w = _world_with_endpoint()
        p = Planner(w, llm=FailingLLM())
        plan = p.build_plan()
        p.propose_scenarios(plan)  # must not raise
        for b in plan:
            assert b.scenarios

    def test_llm_tolerant_of_fenced_json(self):
        w = _world_with_endpoint()
        body = "```json\n{\"GET /api/users/123|idor\": [\"probe with negative id\"]}\n```"
        p = Planner(w, llm=MockLLM(body))
        plan = p.build_plan()
        p.propose_scenarios(plan)
        idor_branch = next(b for b in plan if b.category == "idor")
        assert any("negative id" in s for s in idor_branch.scenarios)


class TestTickRender(unittest.TestCase):
    def test_block_contents(self):
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /api/users/123")
        w.add_endpoint("POST /api/auth/login")
        p = Planner(w)
        res = p.tick(iteration=6,
                     budget_summary={"max_agent_turns": 50, "agent_turns": 12})
        assert "[PLAN — iteration 6 | 38 turns left]" in res.render
        assert "STOP-CONDITION" in res.render
        assert "GET /api/users/123" in res.render

    def test_empty_when_no_endpoints(self):
        assert Planner(WorldModel()).tick(
            budget_summary={"max_agent_turns": 10, "agent_turns": 0}).render == ""

    def test_yield_attribution_between_ticks(self):
        w = _world_with_endpoint()
        p = Planner(w)
        p.tick(budget_summary={"max_agent_turns": 50, "agent_turns": 5})
        credited_key = p.last_plan[0].key  # capture BEFORE re-rank
        # Agent made progress: one new fact, 4 more turns spent
        w.add_fact("config", "csp", "missing header")
        p.tick(budget_summary={"max_agent_turns": 50, "agent_turns": 9})
        top = p.registry.get(credited_key)
        assert top.turns_spent == 4
        assert top.yield_count == 1

    def test_barren_branch_saturates(self):
        w = _world_with_endpoint()
        p = Planner(w)
        p.tick(budget_summary={"max_agent_turns": 50, "agent_turns": 5})
        key = p.last_plan[0].key
        item = p.registry.get(key)
        item.turns_spent = item.turn_budget * p.SATURATION_FACTOR
        item.yield_count = 0
        res = p.tick(budget_summary={"max_agent_turns": 50, "agent_turns": 30})
        assert p.registry.get(key).status.value == "saturated"
        assert any(d.kind == "stop_hint" and d.node == key for d in res.decisions)


# ── Dispatch registry / lifecycle ─────────────────────────────────────────

from vexor.planner import DispatchRegistry, WorkItem, WorkStatus, IllegalTransition


class TestDispatchRegistry(unittest.TestCase):
    def test_legal_lifecycle(self):
        r = DispatchRegistry()
        r.upsert(WorkItem(endpoint="GET /a", category="idor"))
        r.transition("GET /a|idor", WorkStatus.READY)
        r.transition("GET /a|idor", WorkStatus.DISPATCHED)
        r.transition("GET /a|idor", WorkStatus.VALIDATING)
        r.transition("GET /a|idor", WorkStatus.FILED)
        assert r.get("GET /a|idor").dispatch_count == 1

    def test_double_dispatch_raises(self):
        """The bug class from this morning: dispatching a dispatched node."""
        r = DispatchRegistry()
        r.upsert(WorkItem(endpoint="GET /a", category="idor"))
        r.transition("GET /a|idor", WorkStatus.READY)
        r.transition("GET /a|idor", WorkStatus.DISPATCHED)
        with self.assertRaises(IllegalTransition):
            r.transition("GET /a|idor", WorkStatus.DISPATCHED)

    def test_refuted_can_replan(self):
        r = DispatchRegistry()
        r.upsert(WorkItem(endpoint="GET /a", category="idor"))
        r.transition("GET /a|idor", WorkStatus.READY)
        r.transition("GET /a|idor", WorkStatus.DISPATCHED)
        r.transition("GET /a|idor", WorkStatus.VALIDATING)
        r.transition("GET /a|idor", WorkStatus.REFUTED)
        r.transition("GET /a|idor", WorkStatus.READY)
        assert r.get("GET /a|idor").status == WorkStatus.READY

    def test_unknown_node_raises(self):
        with self.assertRaises(IllegalTransition):
            DispatchRegistry().transition("nope|idor", WorkStatus.READY)

    def test_idempotent_self_transition(self):
        r = DispatchRegistry()
        w = r.upsert(WorkItem(endpoint="GET /a", category="idor"))
        same = r.transition("GET /a|idor", WorkStatus.QUEUED)
        assert same is w

    def test_find_node_tolerates_url_and_path(self):
        r = DispatchRegistry()
        r.upsert(WorkItem(endpoint="GET /api/users/1", category="idor", score=0.9))
        assert r.find_node("https://app.test/api/users/1").key == "GET /api/users/1|idor"
        assert r.find_node("/api/users/1", "idor") is not None
        assert r.find_node("/other/thing") is None


class TestToolEventHook(unittest.TestCase):
    def _planner(self):
        w = _world_with_endpoint()
        p = Planner(w)
        p.tick(budget_summary={"max_agent_turns": 50, "agent_turns": 5})
        return p

    def test_dispatch_event_moves_to_dispatched(self):
        p = self._planner()
        p.on_tool_event("dispatch_testers",
                        {"raw_request": "GET /api/users/123 HTTP/1.1\nHost: app.test"},
                        {"mode": "dispatched",
                         "testers_run": [{"type": "idor", "status": "completed",
                                          "iterations": 3, "findings": 0, "duration": 5.0}]})
        item = p.registry.find_node("GET /api/users/123", "idor")
        assert item.status == WorkStatus.DISPATCHED
        assert item.dispatch_count == 1

    def test_note_finding_moves_dispatched_to_validating(self):
        p = self._planner()
        p.on_tool_event("dispatch_testers",
                        {"raw_request": "GET /api/users/123 HTTP/1.1"},
                        {"mode": "dispatched", "testers_run": [{"type": "idor"}]})
        p.on_tool_event("note_finding",
                        {"endpoint": "https://app.test/api/users/123",
                         "suspected_class": "idor"},
                        {"noted": True, "state": "noticed"})
        item = p.registry.find_node("GET /api/users/123", "idor")
        assert item.status == WorkStatus.VALIDATING

    def test_verify_confirmed_drives_filed(self):
        p = self._planner()
        p.on_tool_event("dispatch_testers",
                        {"raw_request": "GET /api/users/123 HTTP/1.1"},
                        {"mode": "dispatched", "testers_run": [{"type": "idor"}]})
        p.on_tool_event("note_finding",
                        {"endpoint": "https://app.test/api/users/123",
                         "suspected_class": "idor"},
                        {"noted": True, "state": "noticed"})
        p.on_tool_event("verify_finding",
                        {"endpoint": "https://app.test/api/users/123",
                         "suspected_class": "idor"},
                        {"verdict": "confirmed", "poc": {}})
        item = p.registry.find_node("GET /api/users/123", "idor")
        assert item.status == WorkStatus.FILED

    def test_verify_refuted_marks_refuted(self):
        p = self._planner()
        p.on_tool_event("dispatch_testers",
                        {"raw_request": "GET /api/users/123 HTTP/1.1"},
                        {"mode": "dispatched", "testers_run": [{"type": "idor"}]})
        p.on_tool_event("note_finding",
                        {"endpoint": "/api/users/123", "suspected_class": "idor"},
                        {"noted": True, "state": "noticed"})
        p.on_tool_event("verify_finding",
                        {"endpoint": "/api/users/123", "suspected_class": "idor"},
                        {"verdict": "refuted", "poc": {}})
        item = p.registry.find_node("/api/users/123", "idor")
        assert item.status == WorkStatus.REFUTED
        # And replanning works: tick must not raise on the refuted node
        p.tick(budget_summary={"max_agent_turns": 50, "agent_turns": 10})

    def test_unplanned_finding_is_ignored_gracefully(self):
        p = self._planner()
        p.on_tool_event("note_finding",
                        {"endpoint": "https://app.test/zzz", "suspected_class": "xss"},
                        {"noted": True, "state": "noticed"})
        assert len(p.registry) >= 1  # node not fabricated

    def test_invariants_hold_after_lifecycle(self):
        p = self._planner()
        p.on_tool_event("dispatch_testers",
                        {"raw_request": "GET /api/users/123 HTTP/1.1"},
                        {"mode": "dispatched", "testers_run": [{"type": "idor"}]})
        p.assert_invariants()
        p.on_tool_event("note_finding",
                        {"endpoint": "/api/users/123", "suspected_class": "idor"},
                        {"noted": True, "state": "noticed"})
        p.on_tool_event("verify_finding",
                        {"endpoint": "/api/users/123", "suspected_class": "idor"},
                        {"verdict": "confirmed", "poc": {}})
        p.assert_invariants()


class TestOutcomeAwarePenalty(unittest.TestCase):
    def test_confirmed_strongest_penalty(self):
        w = _world_with_endpoint()
        w.add_test_record("GET /api/users/123", "idor", "confirmed")
        p = Planner(w)
        item = p.score_branch("GET /api/users/123", "idor")
        assert item.score < 0.15  # confirmed = 0.1x multiplier

    def test_blocked_waf_moderate_penalty(self):
        w = _world_with_endpoint()
        w.add_test_record("GET /api/users/123", "injection", "blocked_waf")
        p = Planner(w)
        item = p.score_branch("GET /api/users/123", "injection")
        fresh = Planner(_world_with_endpoint()).score_branch("GET /api/users/123", "injection")
        assert item.score < fresh.score * 0.5

    def test_partial_signal_mild_penalty(self):
        w = _world_with_endpoint()
        w.add_test_record("GET /api/users/123", "idor", "partial_signal")
        p = Planner(w)
        item = p.score_branch("GET /api/users/123", "idor")
        fresh = Planner(_world_with_endpoint()).score_branch("GET /api/users/123", "idor")
        assert item.score > fresh.score * 0.5  # not too harsh

    def test_no_signal_standard_penalty(self):
        w = _world_with_endpoint()
        w.add_test_record("GET /api/users/123", "idor", "no_signal")
        p = Planner(w)
        item = p.score_branch("GET /api/users/123", "idor")
        fresh = Planner(_world_with_endpoint()).score_branch("GET /api/users/123", "idor")
        assert abs(item.score - fresh.score * 0.35) < 0.05

    def test_error_weakest_penalty(self):
        w = _world_with_endpoint()
        w.add_test_record("GET /api/users/123", "idor", "error")
        p = Planner(w)
        item = p.score_branch("GET /api/users/123", "idor")
        fresh = Planner(_world_with_endpoint()).score_branch("GET /api/users/123", "idor")
        assert item.score > fresh.score * 0.7

    def test_best_outcome_wins(self):
        """Multiple records: the strongest penalty (lowest multiplier) wins."""
        w = _world_with_endpoint()
        w.add_test_record("GET /api/users/123", "idor", "error")       # 0.9
        w.add_test_record("GET /api/users/123", "idor", "confirmed")   # 0.1
        p = Planner(w)
        item = p.score_branch("GET /api/users/123", "idor")
        assert item.score < 0.15  # confirmed dominates

    def test_confirmed_reason_text(self):
        w = _world_with_endpoint()
        w.add_test_record("GET /api/users/123", "idor", "confirmed")
        p = Planner(w)
        item = p.score_branch("GET /api/users/123", "idor")
        assert any("CONFIRMED" in r for r in item.reasons)

    def test_backward_compat_tested_techniques(self):
        """Old-style tested_techniques still works when no ledger records."""
        w = _world_with_endpoint()
        w.tested_techniques.add("GET /api/users/123:idor")
        p = Planner(w)
        item = p.score_branch("GET /api/users/123", "idor")
        assert any("already tested" in r for r in item.reasons)


if __name__ == "__main__":
    unittest.main()
