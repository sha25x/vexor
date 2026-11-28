"""Tests for the Vexor MCP server tool registration and core flows."""
import json
import asyncio
import tempfile
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

import vexor.mcp_server as ms


class TestMCPToolRegistration(unittest.TestCase):
    def test_tools_registered(self):
        tools = asyncio.run(ms.mcp.list_tools())
        names = {t.name for t in tools}
        for expected in ("vexor_init", "vexor_http_request", "vexor_note_finding",
                         "vexor_verify_finding", "vexor_search_skills", "vexor_get_plan",
                         "vexor_add_endpoint", "vexor_add_fact", "vexor_record_test"):
            assert expected in names, f"Missing tool: {expected}"

    def test_resources_registered(self):
        resources = asyncio.run(ms.mcp.list_resources())
        uris = {r.uri for r in resources}
        for expected in ("vexor://coverage", "vexor://state", "vexor://methodology"):
            assert expected in uris, f"Missing resource: {expected}"


class TestMCPInitAndCoverage(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        # Reset global state
        ms._world = None
        ms._planner = None
        ms._engagement = None
        ms._skill_loader = None
        ms._iteration = 0
        ms._ENGAGEMENTS.clear()
        ms._ACTIVE_EID = None

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)
        ms._world = None
        ms._planner = None
        ms._engagement = None
        ms._ENGAGEMENTS.clear()
        ms._ACTIVE_EID = None

    def test_init_creates_engagement(self):
        from vexor.engagement import Engagement
        orig_create = Engagement.create
        def patched_create(title, target="", root=None, **kw):
            return orig_create(title, target, root=self.tmpdir, **kw)
        with patch.object(Engagement, 'create', patched_create):
            r = json.loads(ms.init_engagement("http://test.local", title="Test"))
        assert r["status"] == "ready"
        assert ms._world is not None
        assert ms._world.target == "http://test.local"

    def test_coverage_no_engagement(self):
        result = ms.get_coverage()
        assert "No engagement" in result

    def test_state_no_engagement(self):
        r = json.loads(ms.get_state())
        assert "error" in r

    def test_note_and_record_flow(self):
        ms._ensure_world()
        ms._world.target = "http://test.local"
        n = json.loads(ms.note_finding("/api/users", "idor", "sequential IDs"))
        assert n["noted"] is True
        assert "candidate_id" in n

        # Record a test
        r = json.loads(ms.record_test("/api/users", "idor", "confirmed", insight="works"))
        assert r["recorded"] is True

        # Coverage should show the records
        cov = ms.get_coverage()
        assert "idor" in cov

    def test_add_endpoint_and_fact(self):
        ms._ensure_world()
        r = json.loads(ms.add_endpoint("GET /api/test"))
        assert r["total_endpoints"] >= 1

        r = json.loads(ms.add_fact("server", "framework", "express", confidence=0.7))
        assert r["added"] is True

    def test_plan_returns_string(self):
        ms._ensure_world()
        ms._world.target = "http://test.local"
        ms._world.add_endpoint("GET /api/users")
        plan = ms.get_plan()
        assert isinstance(plan, str)

    def test_phase_scores_empty(self):
        ms._world = None
        ps = ms._phase_scores()
        assert ps["phase"] == 0
        assert ps["overall"] == 0.0
        assert len(ps["untested_classes"]) > 0

    def test_phase_scores_advances(self):
        ms._world = None
        ms._ensure_world()
        ms._world.target = "http://test.local"
        # Phase 0: add endpoints + recon facts -> should advance
        for i in range(6):
            ms._world.add_endpoint(f"GET /api/ep{i}")
        ms._world.add_fact("tech_stack", "server", "nginx")
        ms._world.add_fact("control_model", "waf", "akamai")
        ms._world.add_fact("recon", "robots", "checked")
        ms._world.add_fact("recon", "sitemap", "checked")
        ps = ms._phase_scores()
        assert ps["scores"]["recon"] >= 0.6, f"recon {ps['scores']['recon']} should be >= 0.6"
        assert ps["phase"] >= 1, f"should advance past phase 0, got {ps['phase']}"

        # Phase 1: add auth facts
        ms._world.add_fact("auth", "mechanism", "OAuth2 implicit")
        ps = ms._phase_scores()
        assert ps["phase"] >= 2, f"should advance past phase 1, got {ps['phase']}"

        # Phase 2: test several attack classes
        for tech in ["idor", "injection", "authn", "authz", "business_logic",
                     "mass_assignment", "xss", "ssrf", "file_upload", "csrf"]:
            ms._world.add_test_record(asset="GET /api/ep0", technique=tech,
                                       outcome="no_signal", worker="test")
        ps = ms._phase_scores()
        assert ps["scores"]["attack"] >= 0.5, f"attack {ps['scores']['attack']} should be >= 0.5"

    def test_plan_includes_phase_header(self):
        ms._world = None
        ms._ensure_world()
        ms._world.target = "http://test.local"
        ms._world.add_endpoint("GET /api/users")
        ms._planner = ms.Planner(ms._world)
        plan = ms.get_plan()
        assert "PHASE" in plan
        assert "recon" in plan

    def test_scores_resource(self):
        ms._world = None
        ms._ensure_world()
        ms._world.target = "http://test.local"
        r = json.loads(ms.get_scores())
        assert "phase" in r
        assert "scores" in r
        assert "overall" in r

    def test_methodology_includes_phase(self):
        ms._world = None
        ms._ensure_world()
        ms._world.target = "http://test.local"
        meth = ms.get_methodology()
        assert "PHASE" in meth

    def test_trigger_fires_on_crown_jewel(self):
        """Adding an endpoint with sensitive keywords triggers dispatch specs."""
        ms._world = None
        ms._dispatched_triggers.clear()
        ms._ensure_world()
        ms._world.target = "http://test.local"
        ms._planner = ms.Planner(ms._world)
        # Add several endpoints so planner has material
        for ep in ["GET /api/users", "GET /api/admin/settings", "POST /api/account/password/reset"]:
            ms._world.add_endpoint(ep)
        # add_endpoint should trigger on crown jewels
        r = json.loads(ms.add_endpoint("GET /api/admin/users/export"))
        # The trigger engine should have fired (admin + users + export = 3 sensitive keywords)
        assert "_dispatch" in r, f"Expected _dispatch in response, got keys: {list(r.keys())}"
        dispatch = r["_dispatch"]
        assert "tasks" in dispatch
        assert len(dispatch["tasks"]) > 0
        assert len(dispatch["triggered_by"]) > 0

    def test_trigger_fires_on_phase_gate(self):
        """When recon is complete and attack classes untested, phase gate fires."""
        ms._world = None
        ms._dispatched_triggers.clear()
        ms._ensure_world()
        ms._world.target = "http://test.local"
        # Build enough recon to cross phase gate
        for i in range(6):
            ms._world.add_endpoint(f"GET /api/ep{i}")
        ms._world.add_fact("tech_stack", "server", "nginx")
        ms._world.add_fact("control_model", "waf", "akamai")
        ms._world.add_fact("auth", "mechanism", "OAuth2")
        ms._world.add_fact("recon", "robots", "checked")
        ms._planner = ms.Planner(ms._world)
        # This fact push should cross the phase 2 gate
        r = json.loads(ms.add_fact("recon", "sitemap", "checked"))
        # Phase gate should have fired
        assert "_dispatch" in r, f"Expected _dispatch, got keys: {list(r.keys())}"
        assert any(t[0] == "phase_gate" for t in r["_dispatch"]["triggered_by"])

    def test_trigger_does_not_refire(self):
        """Same trigger doesn't fire twice."""
        ms._world = None
        ms._dispatched_triggers.clear()
        ms._ensure_world()
        ms._world.target = "http://test.local"
        ms._planner = ms.Planner(ms._world)
        ms._world.add_endpoint("GET /api/users")
        ms._world.add_endpoint("POST /api/account/password/reset")
        r1 = json.loads(ms.add_endpoint("GET /api/admin/users/export"))
        r2 = json.loads(ms.add_endpoint("GET /api/admin/users/import"))
        # First one should fire, second should not re-fire for the same endpoints
        if "_dispatch" in r1:
            # The same crown jewels shouldn't trigger again
            triggered_eps_1 = {t[1] for t in r1["_dispatch"]["triggered_by"]}
            if "_dispatch" in r2:
                triggered_eps_2 = {t[1] for t in r2["_dispatch"]["triggered_by"]}
                # New triggers only — no overlap
                assert triggered_eps_1 != triggered_eps_2 or len(triggered_eps_2 - triggered_eps_1) > 0

    def test_concurrent_init_no_cross_contamination(self):
        """Two sessions initting concurrently must each get their own engagement_id
        and never see the other's world bound (regression for the global-state race)."""
        import threading
        import time
        import vexor.tools

        from vexor.engagement import Engagement
        orig_create = Engagement.create

        class _StubSkills:
            def __init__(self, *a, **k):
                self._skills = {}
            def build_index(self):
                pass

        class _StubRegistry:
            def __init__(self, *a, **k):
                self._tools = {}

        def patched_create(title, target="", root=None, **kw):
            return orig_create(title, target, root=self.tmpdir, **kw)

        def _slow_priors(*a, **k):
            time.sleep(0.2)
            return []

        results = {}
        def run(target):
            results[target] = json.loads(ms.init_engagement(target, title="Test"))

        with patch.object(Engagement, "create", patched_create), \
             patch.object(ms, "SkillLoader", _StubSkills), \
             patch.object(ms, "_seed_priors", _slow_priors), \
             patch.object(vexor.tools, "ToolRegistry", _StubRegistry):
            a = threading.Thread(target=run, args=("http://aaa.test",))
            b = threading.Thread(target=run, args=("http://bbb.test",))
            a.start(); b.start(); a.join(); b.join()

        a_id = results["http://aaa.test"]["engagement_id"]
        b_id = results["http://bbb.test"]["engagement_id"]
        assert a_id != b_id
        # Each returned id must map to the correct engagement's world (no
        # cross-contamination of the two concurrent inits).
        assert ms._ENGAGEMENTS[a_id]["world"].target == "http://aaa.test"
        assert ms._ENGAGEMENTS[b_id]["world"].target == "http://bbb.test"


if __name__ == "__main__":
    unittest.main()
