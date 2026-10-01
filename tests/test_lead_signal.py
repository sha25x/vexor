"""Tests for lead-signal extraction, planner boost, and secondary fixes."""
import unittest

from vexor.tools import _response_is_interesting
from vexor.planner import Planner, _ep_path, WorkStatus
from vexor.world_model import WorldModel
from vexor.findings import FindingStore, FindingStatus


# ── _response_is_interesting ──────────────────────────────────────────────

class TestResponseIsInteresting(unittest.TestCase):
    def test_500_is_interesting(self):
        assert _response_is_interesting(500, "Internal Server Error")

    def test_503_is_interesting(self):
        assert _response_is_interesting(503, "")

    def test_200_boring(self):
        assert not _response_is_interesting(200, "<html>Hello</html>")

    def test_200_with_sql_error(self):
        assert _response_is_interesting(200,
            "You have an error in your SQL syntax near 'x' at line 1")

    def test_200_with_python_traceback(self):
        assert _response_is_interesting(200,
            "Traceback (most recent call last):\n  File ...")

    def test_200_with_java_stack(self):
        assert _response_is_interesting(200,
            "at com.example.Handler.process(Handler.java:42)")

    def test_200_with_etc_passwd(self):
        assert _response_is_interesting(200,
            "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")

    def test_200_with_path_disclosure(self):
        assert _response_is_interesting(200,
            "Failed to open /etc/nginx/conf.d/default.conf")

    def test_200_with_php_fatal(self):
        assert _response_is_interesting(200,
            "Fatal error: Uncaught Exception in /var/www/html/index.php on line 42")

    def test_200_with_node_stack(self):
        assert _response_is_interesting(200,
            "at processTicksAndRejections (internal/process/task_queues.js:95:5)")

    def test_404_plain_not_interesting(self):
        assert not _response_is_interesting(404, "Not Found")

    def test_empty_body_not_interesting(self):
        assert not _response_is_interesting(200, "")


# ── Planner lead boost ───────────────────────────────────────────────────

class TestLeadBoost(unittest.TestCase):
    def test_lead_fact_boosts_score(self):
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /api/download")
        w.add_endpoint("GET /api/users")
        p = Planner(w)
        before = p.score_branch("GET /api/download", "injection")

        # Simulate: http_request returned interesting result
        w.add_fact("lead", "GET /api/download",
                   "interesting response: status=500", confidence=0.6)
        after = p.score_branch("GET /api/download", "injection")

        assert after.score > before.score
        assert any("interesting" in r for r in after.reasons)

    def test_no_lead_no_boost(self):
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /api/users")
        p = Planner(w)
        b = p.score_branch("GET /api/users", "idor")
        assert not any("interesting" in r for r in b.reasons)

    def test_lead_appears_in_plan_text(self):
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /api/download")
        w.add_fact("lead", "GET /api/download",
                   "interesting response: status=500", confidence=0.6)
        p = Planner(w)
        result = p.tick(iteration=1, budget_summary={
            "max_agent_turns": 25, "agent_turns": 3})
        assert "interesting" in result.render.lower()

    def test_lead_endpoint_ranks_above_plain(self):
        """Lead endpoint should rank higher than a similar endpoint without lead."""
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /api/search")
        w.add_endpoint("GET /api/status")
        w.add_fact("lead", "GET /api/search",
                   "interesting response: status=500", confidence=0.6)
        p = Planner(w)
        plan = p.build_plan()
        search_items = [b for b in plan if "search" in b.endpoint]
        status_items = [b for b in plan if "status" in b.endpoint]
        if search_items and status_items:
            # At least one search branch should outscore all status branches
            assert max(b.score for b in search_items) > max(b.score for b in status_items)


# ── _tested_penalty format normalization ─────────────────────────────────

class TestTestedPenaltyNormalization(unittest.TestCase):
    def test_full_url_matches_method_path(self):
        """tested_techniques with full URL should match METHOD /path endpoint."""
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /api/download")
        # This is what log_candidate_finding writes:
        w.tested_techniques.add("http://localhost:3000/api/download:injection")
        p = Planner(w)
        b = p.score_branch("GET /api/download", "injection")
        assert any("already tested" in r for r in b.reasons)

    def test_same_format_still_works(self):
        """Existing same-format matching still works."""
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /api/users")
        w.tested_techniques.add("GET /api/users:idor")
        p = Planner(w)
        b = p.score_branch("GET /api/users", "idor")
        assert any("already tested" in r for r in b.reasons)


# ── Finding status matches evidence ──────────────────────────────────────

class TestFindingStatusFromEvidence(unittest.TestCase):
    def test_default_status_is_candidate(self):
        store = FindingStore()
        f = store.log_candidate(dict(
            title="test", severity_estimate="high",
            endpoint="https://app.test/x", attack_vector="xss",
            baseline_receipt_id="r1", test_receipt_id="r2",
            baseline_excerpt="normal", test_excerpt="payload",
            observable_difference="different",
            replay_request={"method": "GET", "url": "https://app.test/x"},
            task_id="t1",
        ))
        assert f.status == FindingStatus.CANDIDATE


# ── _note_finding respects evidence_verdict ──────────────────────────────

class TestNoteFindingSuspected(unittest.TestCase):
    def test_note_without_proof_stays_validating(self):
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /api/vuln")
        p = Planner(w)
        # Simulate dispatch_testers creating a DISPATCHED item
        from vexor.planner import WorkItem
        p.registry.upsert(WorkItem(
            endpoint="GET /api/vuln", category="injection",
            status=WorkStatus.DISPATCHED, dispatch_count=1))
        # A bare note_finding documents but does not prove — stays VALIDATING
        p.on_tool_event("note_finding",
                        {"endpoint": "GET /api/vuln", "suspected_class": "injection"},
                        {"noted": True, "state": "noticed"})
        item = p.registry.get("GET /api/vuln|injection")
        assert item.status == WorkStatus.VALIDATING  # NOT FILED

    def test_verify_confirmed_goes_to_filed(self):
        w = WorldModel(target="app.test")
        w.add_endpoint("GET /api/vuln")
        p = Planner(w)
        from vexor.planner import WorkItem
        p.registry.upsert(WorkItem(
            endpoint="GET /api/vuln", category="injection",
            status=WorkStatus.DISPATCHED, dispatch_count=1))
        p.on_tool_event("note_finding",
                        {"endpoint": "GET /api/vuln", "suspected_class": "injection"},
                        {"noted": True, "state": "noticed"})
        p.on_tool_event("verify_finding",
                        {"endpoint": "GET /api/vuln", "suspected_class": "injection"},
                        {"verdict": "confirmed", "poc": {}})
        item = p.registry.get("GET /api/vuln|injection")
        assert item.status == WorkStatus.FILED


if __name__ == "__main__":
    unittest.main()
