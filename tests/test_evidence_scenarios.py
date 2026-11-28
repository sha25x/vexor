"""Evidence-anchored scenario proposal tests."""
import json
import unittest
from vexor.planner import Planner, _CATEGORY_PRIOR
from vexor.world_model import WorldModel


class MockLLM:
    def __init__(self, text="{}"):
        self.text = text
        self.calls = 0
        self.last_prompt = ""

    def _invoke(self, messages=None, system=None, max_tokens=None):
        self.calls += 1
        if messages:
            self.last_prompt = str(messages)
        return {"content": [{"type": "text", "text": self.text}]}


class TestEvidenceInPrompt(unittest.TestCase):
    def test_prompt_contains_observations(self):
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /api/users/123")
        w.add_fact("endpoint", "GET /api/users/123", "status=200", confidence=0.8)
        w.add_test_record("GET /api/users/123", "idor", "no_signal",
                          insight="authz enforced")
        llm = MockLLM(text='{"GET /api/users/123|idor": ["probe negative id"]}')
        p = Planner(w, llm=llm)
        plan = p.build_plan()
        p.propose_scenarios(plan)
        assert llm.calls > 0, "LLM should have been called"
        assert "Observations" in llm.last_prompt or "observation" in llm.last_prompt.lower()

    def test_prompt_contains_tested_outcomes(self):
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /api/users/123")
        w.add_test_record("GET /api/users/123", "idor", "blocked_waf")
        llm = MockLLM(text='{}')
        p = Planner(w, llm=llm)
        plan = p.build_plan()
        p.propose_scenarios(plan)
        assert llm.calls > 0
        assert "Already tested" in llm.last_prompt or "blocked_waf" in llm.last_prompt

    def test_prompt_contains_untested_classes(self):
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /api/users/123")
        w.add_test_record("GET /api/users/123", "idor", "no_signal")
        llm = MockLLM(text='{}')
        p = Planner(w, llm=llm)
        plan = p.build_plan()
        p.propose_scenarios(plan)
        assert llm.calls > 0
        assert "Untested" in llm.last_prompt or "untested" in llm.last_prompt.lower()


class TestCacheInvalidation(unittest.TestCase):
    def test_new_evidence_triggers_new_call(self):
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /api/users/123")
        llm = MockLLM(text='{}')
        p = Planner(w, llm=llm)
        plan = p.build_plan()
        p.propose_scenarios(plan)
        calls_1 = llm.calls
        # Add new evidence — cache should invalidate
        w.add_test_record("GET /api/users/123", "idor", "blocked_waf")
        plan2 = p.build_plan()
        p.propose_scenarios(plan2)
        assert llm.calls > calls_1, "New evidence should invalidate LLM cache"


if __name__ == "__main__":
    unittest.main()
