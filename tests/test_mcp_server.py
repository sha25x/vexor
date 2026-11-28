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

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)
        ms._world = None
        ms._planner = None
        ms._engagement = None

    def test_init_creates_engagement(self):
        from vexor.engagement import Engagement
        orig_create = Engagement.create
        def patched_create(title, target="", root=None):
            return orig_create(title, target, root=self.tmpdir)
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


if __name__ == "__main__":
    unittest.main()
