"""Tests for vexor.budget.ExecutionBudget."""

import unittest

from vexor.budget import ExecutionBudget, BudgetExhausted


class TestExecutionBudget(unittest.TestCase):

    def test_agent_turn_limit_raises(self):
        b = ExecutionBudget(max_agent_turns=2)
        b.consume_agent_turn()
        b.consume_agent_turn()
        with self.assertRaises(BudgetExhausted):
            b.consume_agent_turn()

    def test_http_limit_raises(self):
        b = ExecutionBudget(max_http_requests=1)
        b.consume_http_request()
        with self.assertRaises(BudgetExhausted):
            b.consume_http_request()

    def test_deadline_expired_raises(self):
        b = ExecutionBudget(max_duration_seconds=0)
        with self.assertRaises(BudgetExhausted):
            b.check_deadline()

    def test_subagent_spawn_denied_at_capacity(self):
        b = ExecutionBudget(max_parallel_tasks=1)
        self.assertTrue(b.can_spawn_subagent())
        b.register_subagent()
        self.assertFalse(b.can_spawn_subagent())
        b.release_subagent()
        self.assertTrue(b.can_spawn_subagent())

    def test_cancel_sets_stop_reason(self):
        b = ExecutionBudget()
        self.assertIsNone(b.stop_reason)
        b.cancel()
        self.assertEqual(b.stop_reason, "cancelled")

    def test_summary_includes_all_counters(self):
        b = ExecutionBudget(max_agent_turns=10, max_http_requests=20)
        b.consume_agent_turn()
        b.consume_http_request()
        b.consume_http_request()
        s = b.summary
        self.assertEqual(s["agent_turns"], 1)
        self.assertEqual(s["max_agent_turns"], 10)
        self.assertEqual(s["http_requests"], 2)
        self.assertEqual(s["max_http_requests"], 20)
        self.assertIn("elapsed_seconds", s)
        self.assertIn("stop_reason", s)
        self.assertIn("active_subagents", s)
        self.assertIn("max_parallel_tasks", s)
        self.assertIn("max_duration_seconds", s)

    def test_zero_limit_immediately_exhausts(self):
        b = ExecutionBudget(max_agent_turns=0)
        with self.assertRaises(BudgetExhausted):
            b.consume_agent_turn()
        self.assertEqual(b.stop_reason, "budget_exhausted")


    def test_subagent_turn_limit_raises(self):
        b = ExecutionBudget(max_subagent_turns=2)
        b.consume_subagent_turn()
        b.consume_subagent_turn()
        with self.assertRaises(BudgetExhausted):
            b.consume_subagent_turn()
        self.assertEqual(b.stop_reason, "budget_exhausted")

    def test_report_includes_budget_summary(self):
        """Gate 2: final report includes budget info."""
        from vexor.reporter import generate_report_tool

        mem = {}
        class FakeSession:
            def get_vulnerabilities(self): return []
            def memory_read(self, k): return mem.get(k)
            def memory_list(self): return list(mem.keys())

        b = ExecutionBudget(max_agent_turns=10, max_http_requests=50)
        b.consume_agent_turn()
        b.consume_http_request()

        result = generate_report_tool(
            session=FakeSession(), target="app.test.local",
            formats=["json"], budget=b,
        )
        self.assertEqual(result["status"], "success")
        self.assertIsNotNone(result["summary"]["budget"])
        self.assertEqual(result["summary"]["budget"]["agent_turns"], 1)
        self.assertEqual(result["summary"]["budget"]["http_requests"], 1)


if __name__ == "__main__":
    unittest.main()
