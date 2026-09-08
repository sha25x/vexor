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


if __name__ == "__main__":
    unittest.main()
