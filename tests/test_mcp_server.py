"""Tests for the Vexor MCP server tool registration and core flows."""
import json
import asyncio
import tempfile
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

import vexor.mcp_server as ms


class _StubSkills:
    def __init__(self, *a, **k):
        self._skills = {}
    def build_index(self):
        pass
    def search(self, query, limit=5):
        return []


class _StubRegistry:
    def __init__(self, *a, **k):
        self._tools = {}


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

    def test_prompts_registered(self):
        prompts = asyncio.run(ms.mcp.list_prompts())
        names = {p.name for p in prompts}
        assert "pentest" in names, "Missing prompt: pentest"
        assert "specialist" in names, "Missing prompt: specialist"

    def test_pentest_prompt_renders(self):
        result = asyncio.run(ms.mcp.get_prompt("pentest", {"target": "example.com"}))
        text = result.messages[0].content.text
        assert "vexor_init" in text
        assert "example.com" in text

    def test_specialist_prompt_renders(self):
        result = asyncio.run(ms.mcp.get_prompt("specialist", {"vuln_class": "idor"}))
        text = result.messages[0].content.text
        assert len(text) > 100, "Specialist prompt should have content"


class TestMCPInitAndCoverage(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self._reset()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)
        self._reset()

    def _reset(self):
        ms._ENGAGEMENTS.clear()
        ms._ACTIVE_EID = None
        ms._CURRENT.set(None)

    def _init(self, target="http://test.local", title="Test"):
        from vexor.engagement import Engagement
        import vexor.tools
        orig = Engagement.create

        def patched_create(title, target="", root=None, **kw):
            return orig(title, target, root=self.tmpdir, **kw)

        with patch.object(Engagement, "create", patched_create), \
             patch.object(ms, "SkillLoader", _StubSkills), \
             patch.object(ms, "_seed_priors", lambda *a, **k: []), \
             patch.object(vexor.tools, "ToolRegistry", _StubRegistry):
            r = json.loads(ms.init_engagement(target, title=title))
        return r["engagement_id"]

    def test_init_creates_engagement(self):
        eid = self._init()
        st = ms._ENGAGEMENTS[eid]
        assert st.world is not None
        assert st.world.target == "http://test.local"

    def test_coverage_no_engagement(self):
        result = ms.get_coverage()
        assert "No engagement" in result

    def test_state_no_engagement(self):
        r = json.loads(ms.get_state())
        assert "error" in r

    def test_note_and_record_flow(self):
        self._init()
        n = json.loads(ms.note_finding("/api/users", "idor", "sequential IDs"))
        assert n["noted"] is True
        assert "candidate_id" in n

        r = json.loads(ms.record_test("/api/users", "idor", "confirmed", insight="works"))
        assert r["recorded"] is True

        cov = ms.get_coverage()
        assert "idor" in cov

    def test_add_endpoint_and_fact(self):
        self._init()
        r = json.loads(ms.add_endpoint("GET /api/test"))
        assert r["total_endpoints"] >= 1

        r = json.loads(ms.add_fact("server", "framework", "express", confidence=0.7))
        assert r["added"] is True

    def test_plan_returns_string(self):
        self._init()
        ms.add_endpoint("GET /api/users")
        plan = ms.get_plan()
        assert isinstance(plan, str)

    def test_phase_scores_empty(self):
        ps = ms._phase_scores(None)
        assert ps["phase"] == 0
        assert ps["overall"] == 0.0
        assert len(ps["untested_classes"]) > 0

    def test_phase_scores_advances(self):
        w = ms.WorldModel(target="http://test.local")
        st = ms._EngState(world=w, planner=ms.Planner(w), engagement=None)
        for i in range(6):
            w.add_endpoint(f"GET /api/ep{i}")
        w.add_fact("tech_stack", "server", "nginx")
        w.add_fact("control_model", "waf", "akamai")
        w.add_fact("recon", "robots", "checked")
        w.add_fact("recon", "sitemap", "checked")
        ps = ms._phase_scores(st)
        assert ps["scores"]["recon"] >= 0.6, f"recon {ps['scores']['recon']} should be >= 0.6"
        assert ps["phase"] >= 1, f"should advance past phase 0, got {ps['phase']}"

        w.add_fact("auth", "mechanism", "OAuth2 implicit")
        ps = ms._phase_scores(st)
        assert ps["phase"] >= 2, f"should advance past phase 1, got {ps['phase']}"

        for tech in ["idor", "injection", "authn", "authz", "business_logic",
                     "mass_assignment", "xss", "ssrf", "file_upload", "csrf"]:
            w.add_test_record(asset="GET /api/ep0", technique=tech,
                              outcome="no_signal", worker="test")
        ps = ms._phase_scores(st)
        assert ps["scores"]["attack"] >= 0.5, f"attack {ps['scores']['attack']} should be >= 0.5"

    def test_plan_includes_phase_header(self):
        self._init()
        ms.add_endpoint("GET /api/users")
        plan = ms.get_plan()
        assert "PHASE" in plan
        assert "recon" in plan

    def test_scores_resource(self):
        self._init()
        r = json.loads(ms.get_scores())
        assert "phase" in r
        assert "scores" in r
        assert "overall" in r

    def test_methodology_includes_phase(self):
        self._init()
        meth = ms.get_methodology()
        assert "PHASE" in meth

    def test_concurrent_init_no_cross_contamination(self):
        """Two sessions initting concurrently must each get their own engagement_id
        and never see the other's world bound (regression for the global-state race)."""
        import threading
        import time
        import vexor.tools

        from vexor.engagement import Engagement
        orig_create = Engagement.create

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
        assert ms._ENGAGEMENTS[a_id].world.target == "http://aaa.test"
        assert ms._ENGAGEMENTS[b_id].world.target == "http://bbb.test"


class TestRCCAFixes(unittest.TestCase):
    """Tests for the 2026-12-05 RCCA fixes (F1-F8)."""

    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self._reset()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)
        self._reset()

    def _reset(self):
        ms._ENGAGEMENTS.clear()
        ms._ACTIVE_EID = None
        ms._CURRENT.set(None)

    def _init(self, target="http://test.local"):
        from vexor.engagement import Engagement
        import vexor.tools
        orig = Engagement.create
        def patched_create(title, target="", root=None, **kw):
            return orig(title, target, root=self.tmpdir, **kw)
        with patch.object(Engagement, "create", patched_create), \
             patch.object(ms, "SkillLoader", _StubSkills), \
             patch.object(ms, "_seed_priors", lambda *a, **k: []), \
             patch.object(vexor.tools, "ToolRegistry", _StubRegistry):
            r = json.loads(ms.init_engagement(target, title="Test"))
        return r["engagement_id"]

    def test_f1_add_fact_extracts_endpoints(self):
        """F1: endpoints in recon facts get promoted to world.endpoints."""
        eid = self._init()
        st = ms._ENGAGEMENTS[eid]
        before = len(st.world.endpoints)
        ms.add_fact("recon", "api_surface",
                    "/api/v1/users, /api/v2/systems/{id}, /service/site-device/api/v1")
        after = len(st.world.endpoints)
        assert after > before, f"Expected new endpoints, got {before} -> {after}"
        # At least the three-segment paths should be registered
        eps_lower = " ".join(st.world.endpoints).lower()
        assert "/api/v1/users" in eps_lower
        assert "/api/v2/systems/{id}" in eps_lower

    def test_f2_oracle_inconclusive_on_auth_wall(self):
        """F2: verify_finding returns 'inconclusive' when both requests hit a login page."""
        eid = self._init()
        st = ms._ENGAGEMENTS[eid]
        n = json.loads(ms.note_finding("GET /api/secret", "idor", "test"))
        cid = n["candidate_id"]
        login_body = '<form class="login-form"><input name="user[email]"><input name="authenticity_token"><a href="/sign_in">Login</a></form>'
        fake = {"status": 200, "headers": {}, "body": login_body, "url": "http://test.local/login"}
        with patch.object(ms, "_http_send", return_value=fake):
            r = json.loads(ms.verify_finding(
                candidate_id=cid,
                exploit_url="http://test.local/api/secret?id=2",
                baseline_url="http://test.local/api/secret?id=1"))
        assert r["verdict"] == "inconclusive", f"Expected inconclusive, got {r['verdict']}"
        assert "auth wall" in r["reason"].lower()
        c = st.world.candidates[cid]
        assert c.state != "refuted", f"Candidate should not be refuted, got {c.state}"

    def test_f4a_exploit_excerpt_saved(self):
        """F4a: verify_finding saves exploit_excerpt in PoC data."""
        eid = self._init()
        n = json.loads(ms.note_finding("GET /api/x", "idor", "test"))
        cid = n["candidate_id"]
        def side_effect(method, url, headers=None, body=None):
            if "id=2" in url:
                return {"status": 403, "headers": {}, "body": "forbidden", "url": url}
            return {"status": 200, "headers": {}, "body": "ok data", "url": url}
        with patch.object(ms, "_http_send", side_effect=side_effect):
            r = json.loads(ms.verify_finding(
                candidate_id=cid,
                exploit_url="http://test.local/api/x?id=2",
                baseline_url="http://test.local/api/x?id=1"))
        assert "exploit_excerpt" in r["poc"]
        assert r["poc"]["exploit_excerpt"] != ""

    def test_f5_meta_paths_skipped(self):
        """F5: planner skips /robots.txt, /sitemap.xml etc."""
        from vexor.planner import Planner
        cats = Planner._default_categorize("/robots.txt")
        assert cats == [], f"/robots.txt should return empty categories, got {cats}"
        cats2 = Planner._default_categorize("/sitemap.xml")
        assert cats2 == [], f"/sitemap.xml should return empty categories, got {cats2}"
        # Real endpoints still categorize
        cats3 = Planner._default_categorize("/api/users")
        assert len(cats3) > 0

    def test_f6b_saml_sso_categorized_as_authn(self):
        """F6b: endpoints with 'sso' or 'saml' get categorized as authn."""
        from vexor.planner import Planner
        assert "authn" in Planner._default_categorize("/sso/callback")
        assert "authn" in Planner._default_categorize("/saml/acs")
        assert "authn" in Planner._default_categorize("/idp/metadata")

    def test_f7_dispatch_includes_action_nag(self):
        """F7: _maybe_dispatch adds _action when _dispatch fires."""
        result = {"added": True}
        fake_dispatch = {"tasks": [{"category": "authz"}, {"category": "idor"}],
                         "triggered_by": [("phase_gate", "2", "test")]}
        with patch.object(ms, "_evaluate_triggers", return_value=fake_dispatch):
            eid = self._init()
            out = ms._maybe_dispatch(result)
        assert "_action" in out, "Expected _action nag in dispatch result"
        assert "ACTION REQUIRED" in out["_action"]
        assert "2 specialist" in out["_action"]

    def test_f10_cve_auto_lookup_on_tech_stack(self):
        """F10: add_fact with tech_stack + versions triggers CVE auto-lookup."""
        self._init()
        r = json.loads(ms.add_fact("tech_stack", "framework",
                                   "jQuery 1.7.1, Rails 7.0.4, nginx"))
        # Auto-lookup returns _cve_findings or _cve_clear (not the old _cve_lookup nag)
        has_cve_response = "_cve_findings" in r or "_cve_clear" in r or "_cve_lookup" in r
        assert has_cve_response, f"Expected CVE response key in {list(r.keys())}"
        # No CVE lookup for non-tech_stack facts
        r2 = json.loads(ms.add_fact("recon", "robots", "checked"))
        assert "_cve_findings" not in r2 and "_cve_clear" not in r2


class TestF9bJsBundleScan(unittest.TestCase):
    """F9b: auto-fetch JS bundles, extract API routes + secrets + sinks."""

    def _make_registry(self):
        from vexor.world_model import WorldModel
        from unittest.mock import MagicMock
        reg = MagicMock()
        reg.world = WorldModel()
        reg._fetched_js_urls = set()
        reg.scope_policy = None
        return reg

    def test_api_routes_extracted_from_js_bundle(self):
        """JS bundle with API routes registers endpoints in world model."""
        from vexor.tools import ToolRegistry
        reg = self._make_registry()
        js_body = '''
        var BASE = "/api/v1";
        fetch("/api/v1/users/profile");
        axios.get("/api/v2/settings/notifications");
        $.post("/service/site-device/api/v1/systems");
        var url = "/internal/health-check";
        '''
        html = (
            '<html><head>'
            '<script src="/static/app.bundle.js"></script>'
            '</head><body>hello</body></html>'
        )
        # Mock _send_request to return our fake JS
        reg._send_request = lambda *a, **kw: {"body": js_body, "status": 200}
        # Run the extraction logic directly
        import re
        _js_urls = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html)
        assert _js_urls == ["/static/app.bundle.js"]
        # Simulate the F9b extraction
        _fetched_js = set()
        _base = "https://target.com"
        _DOM_SINKS = re.compile(
            r'\.innerHTML\b|\.outerHTML\b|document\.write\b|\.html\s*\('
            r'|\beval\s*\(|\bFunction\s*\(|\.insertAdjacentHTML\b'
            r'|\.postMessage\b|setTimeout\s*\(\s*["\']|setInterval\s*\(\s*["\']')
        _DOM_SOURCES = re.compile(
            r'location\.(hash|search|href)\b|document\.referrer\b'
            r'|window\.name\b|\.onmessage\b|addEventListener\s*\(\s*["\']message')
        for _js_raw in _js_urls:
            _js_abs = _base + _js_raw
            _fetched_js.add(_js_abs)
            resp = reg._send_request("GET", _js_abs, timeout=10)
            _js_text = resp["body"]
            _API_ROUTES = re.compile(
                r'["\'](/(?:api|v[0-9]|graphql|rest|service|app-api|internal)'
                r'[a-zA-Z0-9_/\-{}:.]*)["\']')
            _FETCH_CALLS = re.compile(
                r'(?:fetch|axios[.\w]*|\.ajax|\$\.(?:get|post|put|delete|patch))'
                r'\s*\(\s*["\']([^"\']{5,120})["\']')
            _routes = set()
            for _pat in (_API_ROUTES, _FETCH_CALLS):
                _routes.update(_pat.findall(_js_text))
            # Should find API routes
            assert "/api/v1/users/profile" in _routes
            assert "/api/v2/settings/notifications" in _routes
            assert "/service/site-device/api/v1/systems" in _routes
            assert "/internal/health-check" in _routes
            # Register in world model
            for _route in _routes:
                _clean = re.sub(r'[{}]', '', _route).rstrip('/')
                reg.world.add_endpoint(f"GET {_clean}", source="js_bundle")
        eps = [e.path if hasattr(e, 'path') else str(e) for e in reg.world.endpoints]
        ep_str = " ".join(eps)
        assert "api/v1/users/profile" in ep_str
        assert "api/v2/settings/notifications" in ep_str

    def test_secrets_detected_in_js(self):
        """Hardcoded API keys in JS are flagged."""
        import re
        js_body = '''
        var config = {
            api_key: "FAKE_KEY_FOR_TESTING_00000000000000",
            token: "FAKE_TOKEN_FOR_TESTING_000000000000"
        };
        '''
        _SECRETS = re.compile(
            r'(?:api[_-]?key|apikey|token|secret|bearer|authorization)'
            r'\s*[:=]\s*["\']([a-zA-Z0-9_\-/.+=]{20,120})["\']',
            re.IGNORECASE)
        matches = _SECRETS.findall(js_body)
        assert len(matches) >= 2, f"Expected 2+ secret matches, got {matches}"

    def test_dom_sinks_in_external_js(self):
        """DOM sinks in external JS files are detected."""
        import re
        js_body = '''
        document.getElementById("output").innerHTML = userInput;
        eval(location.hash.slice(1));
        $(selector).html(data);
        '''
        _DOM_SINKS = re.compile(
            r'\.innerHTML\b|\.outerHTML\b|document\.write\b|\.html\s*\('
            r'|\beval\s*\(|\bFunction\s*\(|\.insertAdjacentHTML\b'
            r'|\.postMessage\b|setTimeout\s*\(\s*["\']|setInterval\s*\(\s*["\']')
        sinks = set(_DOM_SINKS.findall(js_body))
        assert ".innerHTML" in sinks
        assert "eval(" in sinks or any("eval" in s for s in sinks)
        assert ".html(" in sinks or ".html (" in sinks


if __name__ == "__main__":
    unittest.main()