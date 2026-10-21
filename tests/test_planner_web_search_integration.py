"""Tests for planner web research used to inform scenario proposals."""

import unittest

from tests.test_planner import _world_with_endpoint
from vexor.planner import Planner


class TestWebSearchIntegration(unittest.TestCase):
    def test_search_results_are_included_in_llm_scenario_prompt(self):
        class CapturingLLM:
            def __init__(self):
                self.calls = 0
                self.prompt = ""

            def _invoke(self, messages=None, **_kwargs):
                self.calls += 1
                self.prompt = messages[0]["content"]
                return {"content": [{
                    "type": "text",
                    "text": '{"GET /api/users/123|idor": ["Check advisory-specific behavior"]}',
                }]}

        llm = CapturingLLM()
        calls = []

        def web_search(params):
            calls.append(params)
            return {"results": [{
                "title": "CVE-2024-1234 Flask session issue",
                "url": "https://example.test/advisory",
                "snippet": "Affected versions allow session confusion",
            }]}

        world = _world_with_endpoint()
        world.technologies = ["Flask 2.0"]
        planner = Planner(world, llm=llm, web_search=web_search)
        plan = planner.build_plan()
        planner.propose_scenarios(plan)

        self.assertEqual(len(calls), 1)
        self.assertIn("Flask 2.0", calls[0]["query"])
        self.assertIn("CVE-2024-1234 Flask session issue", llm.prompt)
        self.assertEqual(llm.calls, 1)
        branch = next(b for b in plan if b.category == "idor")
        self.assertTrue(any("advisory-specific" in item for item in branch.scenarios))

    def test_duplicate_search_results_are_removed_from_research_context(self):
        class CapturingLLM:
            def __init__(self):
                self.prompt = ""

            def _invoke(self, messages=None, **kwargs):
                self.prompt = messages[0]["content"]
                return {"content": [{"type": "text", "text": "{}"}]}

        duplicate = {
            "title": "Same advisory",
            "url": "https://example.test/advisory",
            "snippet": "Same summary",
        }
        llm = CapturingLLM()
        world = _world_with_endpoint()
        world.technologies = ["Flask 2.0"]
        planner = Planner(
            world,
            llm=llm,
            web_search=lambda _params: {"results": [duplicate, duplicate]},
        )
        planner.propose_scenarios(planner.build_plan())

        self.assertEqual(llm.prompt.count("Same advisory"), 1)

    def test_search_failure_keeps_catalog_and_calls_llm(self):
        class CapturingLLM:
            def __init__(self):
                self.calls = 0

            def _invoke(self, **_kwargs):
                self.calls += 1
                return {"content": [{"type": "text", "text": "{}"}]}

        llm = CapturingLLM()
        world = _world_with_endpoint()
        world.technologies = ["Flask 2.0"]
        planner = Planner(
            world,
            llm=llm,
            web_search=lambda _params: (_ for _ in ()).throw(RuntimeError("offline")),
        )
        plan = planner.build_plan()
        planner.propose_scenarios(plan)

        self.assertEqual(llm.calls, 1)
        self.assertTrue(all(branch.scenarios for branch in plan))


if __name__ == "__main__":
    unittest.main()
