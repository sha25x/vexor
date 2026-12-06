"""Tests for the 4 orchestrator intelligence fixes in mcp_server.py."""
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

import vexor.mcp_server as ms
from vexor.world_model import WorldModel


def _reset():
    ms._ENGAGEMENTS.clear()
    ms._ACTIVE_EID = None
    ms._CURRENT.set(None)


def _make_state(target="https://target.test"):
    w = WorldModel(target=target)
    return ms._EngState(world=w, planner=ms.Planner(w), engagement=None,
                        min_request_interval=0.0)


def _register_state(st, eid="test-eng"):
    ms._ENGAGEMENTS[eid] = st
    ms._ACTIVE_EID = eid


class TestWafFingerprint(unittest.TestCase):
    def setUp(self):
        _reset()
        self.st = _make_state()

    def tearDown(self):
        _reset()

    def test_akamai_detected_from_server_header(self):
        ms._fingerprint_and_enforce(self.st, 200, {"server": "AkamaiGHost"}, "x.test")
        facts = {k: f for k, f in self.st.world.facts.items() if f.category == "control_model"}
        assert any("akamai" in f.value.lower() for f in facts.values()), \
            f"control_model facts: {list(facts.values())}"
        assert self.st.min_request_interval >= 2.0

    def test_akamai_detected_from_cookie(self):
        ms._fingerprint_and_enforce(self.st, 200, {"server": "webserver",
                                                   "set-cookie": "ak_bmsc=abc; Path=/"}, "x.test")
        assert self.st.min_request_interval >= 2.0

    def test_no_fingerprint_on_plain_server(self):
        ms._fingerprint_and_enforce(self.st, 200, {"server": "Caddy"}, "plain.test")
        assert self.st.min_request_interval == 0.0
        assert "plain.test" not in self.st.fingerprinted_hosts

    def test_fingerprints_once_per_host(self):
        ms._fingerprint_and_enforce(self.st, 200, {"server": "AkamaiGHost"}, "x.test")
        before = len(self.st.world.facts)
        ms._fingerprint_and_enforce(self.st, 200, {"server": "AkamaiGHost"}, "x.test")
        assert len(self.st.world.facts) == before

    def test_backoff_on_consecutive_waf_blocks(self):
        self.st.min_request_interval = 2.0
        for _ in range(4):
            ms._fingerprint_and_enforce(self.st, 403, {"server": "AkamaiGHost"}, "x.test")
        assert self.st.min_request_interval >= 4.0

    def test_success_resets_block_counter(self):
        self.st.min_request_interval = 2.0
        self.st.consecutive_blocks = 4
        ms._fingerprint_and_enforce(self.st, 200, {"server": "AkamaiGHost"}, "x.test")
        assert self.st.consecutive_blocks == 0


class TestIsWafBlock(unittest.TestCase):
    def test_403_from_akamai(self):
        assert ms._is_waf_block(403, {"server": "AkamaiGHost"})

    def test_403_from_origin_not_waf(self):
        assert not ms._is_waf_block(403, {"server": "webserver"})

    def test_200_not_block(self):
        assert not ms._is_waf_block(200, {"server": "AkamaiGHost"})


class TestPlaybook(unittest.TestCase):
    def setUp(self):
        _reset()
        self.st = _make_state()
        _register_state(self.st)

    def tearDown(self):
        _reset()

    def test_playbook_in_resource(self):
        text = ms.get_methodology()
        assert "Phase 0" in text
        assert "PASSIVE RECON" in text
        assert "robots.txt" in text and ".map" in text
        assert "HARD RULES" in text

    def test_playbook_shows_waf_when_fingerprinted(self):
        self.st.world.add_fact("control_model", "waf_edge_target.test", '{"vendors":["akamai"]}', 0.9)
        text = ms.get_methodology()
        assert "waf_edge_target.test" in text

    def test_playbook_shows_throttle(self):
        self.st.min_request_interval = 4.0
        text = ms.get_methodology()
        assert "4" in text and "throttle" in text.lower()

    def test_no_world_returns_hint(self):
        _reset()
        assert "vexor_init" in ms.get_methodology()


class TestBrowserToolRegistration(unittest.TestCase):
    def test_browser_tools_registered(self):
        import asyncio
        tools = asyncio.run(ms.mcp.list_tools())
        names = {t.name for t in tools}
        for t in ("vexor_browser_launch", "vexor_browser_navigate", "vexor_browser_auth",
                  "vexor_browser_execute", "vexor_browser_requests",
                  "vexor_browser_cookies", "vexor_browser_close"):
            assert t in names, f"missing: {t}"


class TestPriorSeeding(unittest.TestCase):
    def setUp(self):
        _reset()
        self.tmpdir = Path(tempfile.mkdtemp())
        self.learned = self.tmpdir / ".vexor-skills" / "skill" / "LEARNED"
        self.learned.mkdir(parents=True)

    def tearDown(self):
        _reset()
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _write_skill(self, cls, slug, tags):
        d = self.learned / cls / slug
        d.mkdir(parents=True, exist_ok=True)
        (d / "SKILL.md").write_text(
            f"---\nfingerprint_tags: [{','.join(repr(t) for t in tags)}]\n---\nBody.")

    def test_matching_fingerprint_seeds_prior(self):
        self._write_skill("idor", "resource-pattern", ["test.local"])
        world = WorldModel(target="https://test.local")
        seeded = ms._seed_priors("https://test.local", self.tmpdir / ".vexor-skills", world)
        assert any("idor" in s for s in seeded), f"seeded: {seeded}"
        priors = [f for f in world.facts.values() if f.category == "prior"]
        assert priors and priors[0].confidence == 0.6

    def test_no_learned_dir_returns_empty(self):
        (self.learned).rmdir()
        world = WorldModel(target="https://x.test")
        assert ms._seed_priors("https://x.test", self.tmpdir / ".vexor-skills", world) == []

    def test_pending_skills_not_seeded(self):
        d = self.learned / ".pending" / "idor" / "x"
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text("---\nfingerprint_tags: ['test.local']\n---\n")
        world = WorldModel(target="https://test.local")
        assert ms._seed_priors("https://test.local", self.tmpdir / ".vexor-skills", world) == []

    def test_host_mismatch_not_seeded(self):
        self._write_skill("idor", "other", ["other.example"])
        world = WorldModel(target="https://test.local")
        assert ms._seed_priors("https://test.local", self.tmpdir / ".vexor-skills", world) == []


class TestRegistryBridge(unittest.TestCase):
    """The fix that turned Vexor-MCP from a subset into the full engine."""

    def setUp(self):
        _reset()
        self.tmpdir = Path(tempfile.mkdtemp())

    def tearDown(self):
        _reset()
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _init_with_tmp_root(self):
        from vexor.engagement import Engagement
        orig = Engagement.create
        def patched(title, target="", scope=None, root=None, **kw):
            return orig(title, target, scope=scope, root=self.tmpdir)
        with _patch_create(patched):
            return json.loads(ms.init_engagement("https://test.local", title="BridgeTest"))

    def test_registry_initialized_after_init(self):
        r = self._init_with_tmp_root()
        assert r.get("registry_tools", 0) > 0, f"registry not built: {r}"
        assert ms._ENGAGEMENTS[r["engagement_id"]].registry is not None
        tools = ms._ENGAGEMENTS[r["engagement_id"]].registry._tools
        for name in ("dispatch_testers", "parallel_recon", "bash", "think",
                     "memory_write", "http_request", "note_finding", "verify_finding",
                     "web_search", "webfetch", "spawn_parallel_agents", "generate_report"):
            assert name in tools, f"missing from registry: {name}"

    def test_dispatch_testers_delegate_errors_without_raw_request(self):
        self._init_with_tmp_root()
        out = json.loads(ms.dispatch_testers(raw_request=""))
        assert "error" in out

    def test_vexor_tool_unknown_tool_errors(self):
        self._init_with_tmp_root()
        out = json.loads(ms.vexor_tool("nope_does_not_exist", {}))
        assert "error" in out

    def test_vexor_tool_memory_flows_through(self):
        self._init_with_tmp_root()
        w = json.loads(ms.vexor_tool("memory_write", {"key": "probe_x", "value": "hello"}))
        r = json.loads(ms.vexor_tool("memory_read", {"key": "probe_x"}))
        assert "hello" in json.dumps([w, r]), f"write={w} read={r}"

    def test_registry_catalog_resource(self):
        self._init_with_tmp_root()
        cat = json.loads(ms.get_registry_catalog())
        assert "dispatch_testers" in cat
        assert "input_schema" in cat["dispatch_testers"]

    def test_dispatch_testers_plan_mode_no_llm(self):
        """mode='plan' returns task specs without any LLM call."""
        self._init_with_tmp_root()
        raw = "GET /api/users/123 HTTP/1.1\r\nHost: test.local\r\n\r\n"
        out = json.loads(ms.dispatch_testers(raw_request=raw, mode="plan"))
        assert out.get("mode") == "plan", f"unexpected: {out}"
        assert out["tasks"], "plan mode must return tasks"
        first = out["tasks"][0]
        for key in ("id", "name", "target", "objective", "system_prompt"):
            assert key in first, f"missing: {key}"
        assert first["system_prompt"], "plan mode must carry the specialist prompt"

    def test_dispatch_testers_local_llm_requires_real_key(self):
        """mode='local_llm' errors loudly if no real API key is configured."""
        import os
        self._init_with_tmp_root()
        old = {k: os.environ.pop(k, None) for k in
               ("OPENROUTER_API_KEY", "OPENAI_API_KEY", "VEXOR_LLM_PROVIDER",
                "VEXOR_LLM_BASE_URL", "OPENAI_BASE_URL", "LLM_MODEL",
                "VEXOR_ALLOW_LOCAL_SUBAGENTS")}
        try:
            raw = "GET /api/users/1 HTTP/1.1\r\nHost: test.local\r\n\r\n"
            out = json.loads(ms.dispatch_testers(raw_request=raw, mode="local_llm"))
            # No provider key set → must error, never silently use a local model
            assert "error" in out, f"should error without key: {out}"
            assert "OPENROUTER_API_KEY" in out["error"] or "OPENAI_API_KEY" in out["error"]
        finally:
            for k, v in old.items():
                if v is not None:
                    os.environ[k] = v

    def test_dispatch_testers_local_llm_blocks_ollama_by_default(self):
        """local_llm refuses when the env points at an Ollama local endpoint."""
        import os
        self._init_with_tmp_root()
        olds = {k: os.environ.pop(k, None) for k in ("VEXOR_ALLOW_LOCAL_SUBAGENTS",)}
        os.environ["VEXOR_LLM_BASE_URL"] = "http://localhost:11434/v1"
        os.environ["OPENAI_API_KEY"] = "ollama"
        try:
            # "idor" on a numeric-ID path triggers the heuristic, so we reach
            # the local-LLM gate (a request with no applicable testers exits early).
            raw = "GET /api/users/123 HTTP/1.1\r\nHost: test.local\r\n\r\n"
            out = json.loads(ms.dispatch_testers(raw_request=raw, mode="local_llm"))
            assert "error" in out
            assert "Local models" in out["error"] or "Ollama" in out["error"]
        finally:
            os.environ.pop("VEXOR_LLM_BASE_URL", None)
            os.environ.pop("OPENAI_API_KEY", None)
            for k, v in olds.items():
                if v is not None:
                    os.environ[k] = v


from unittest.mock import patch as _patch

class TestEngagementConcurrency(unittest.TestCase):
    """Generation guard + atomic writes + scope persistence — the three race fixes."""

    def setUp(self):
        _reset()
        self.tmpdir = Path(tempfile.mkdtemp())

    def tearDown(self):
        _reset()
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_scope_persisted_to_engagement_json(self):
        from vexor.engagement import Engagement
        eng = Engagement.create("ScopeTest", target="https://x.test",
                                scope=["x.test", "sub.x.test"], root=self.tmpdir)
        loaded = json.loads((eng.root / "engagement.json").read_text(encoding="utf-8"))
        assert loaded["scope"] == ["x.test", "sub.x.test"]

    def test_atomic_write_no_partial_files(self):
        """A killed writer leaves no torn world.json."""
        from vexor.engagement import Engagement
        eng = Engagement.create("Atomic", root=self.tmpdir)
        tmp_world = eng.root / "world.json.tmp"
        tmp_world.write_text('{"endpoints": []}', encoding="utf-8")  # stale temp
        (eng.root / "world.json").write_text(
            json.dumps({"_generation": 3, "endpoints": ["a"]}), encoding="utf-8")
        loaded = eng.load_world()
        assert loaded["endpoints"] == ["a"] and loaded["_generation"] == 3

    def test_generation_conflict_merges_instead_of_rejecting(self):
        """save_world must merge when disk generation is ahead, not crash."""
        from vexor.engagement import Engagement
        eng = Engagement.create("Guard", root=self.tmpdir)
        eng._world_generation = 5
        (eng.root / "world.json").write_text(
            json.dumps({"_generation": 6, "endpoints": ["GET /disk"],
                        "facts": {"a:1": {"value": "from_disk"}}}),
            encoding="utf-8")
        # Should merge, not raise
        eng.save_world({"endpoints": ["GET /ours"], "facts": {"b:2": {"value": "from_us"}}})
        result = eng.load_world()
        assert "GET /disk" in result["endpoints"]
        assert "GET /ours" in result["endpoints"]
        assert "a:1" in result["facts"]
        assert "b:2" in result["facts"]

    def test_generation_increments(self):
        from vexor.engagement import Engagement
        eng = Engagement.create("Gen", root=self.tmpdir)
        eng.save_world({"endpoints": []})
        assert eng.load_world()["_generation"] == 1
        eng.save_world({"endpoints": ["a"]})
        assert eng.load_world()["_generation"] == 2

    def test_resume_restores_persisted_scope(self):
        from vexor.engagement import Engagement, load_engagement
        eng = Engagement.create("ResumeScope", target="https://x.test",
                                scope=["x.test", "api.x.test"], root=self.tmpdir)
        loaded = load_engagement(eng.info.id, root=self.tmpdir)
        assert loaded is not None and loaded.info.scope == ["x.test", "api.x.test"]


class _patch_create:
    """Patch Engagement.create for the duration of init_engagement only."""
    def __init__(self, patched):
        self.patched = patched
        self.p = None
    def __enter__(self):
        from vexor.engagement import Engagement
        self.p = _patch.object(Engagement, 'create', self.patched)
        self.p.__enter__()
        return self.p
    def __exit__(self, *args):
        return self.p.__exit__(*args)


class TestOrchestratorNags(unittest.TestCase):
    """Tests for push-based orchestrator discipline signals."""

    def setUp(self):
        _reset()
        self.st = _make_state()
        _register_state(self.st)
        ms._CURRENT.set(self.st)

    def tearDown(self):
        _reset()

    def test_verify_nag_fires_at_two_unverified(self):
        w = self.st.world
        n1 = w._add_node("endpoint", "/api/a", source="test")
        w.add_candidate("idor", n1, claim="test1")
        # 1 candidate — no nag
        result = ms._maybe_dispatch({})
        assert "_verify_nag" not in result, result
        # 2 candidates — nag fires
        n2 = w._add_node("endpoint", "/api/b", source="test")
        w.add_candidate("xss", n2, claim="test2")
        result = ms._maybe_dispatch({})
        assert "_verify_nag" in result, result
        assert "2 unverified" in result["_verify_nag"]

    def test_verify_nag_clears_after_confirmation(self):
        w = self.st.world
        for ep, cls in [("/a", "idor"), ("/b", "xss")]:
            n = w._add_node("endpoint", ep, source="test")
            w.add_candidate(cls, n, claim="test")
        # Both unverified — nag
        assert "_verify_nag" in ms._maybe_dispatch({})
        # Walk lifecycle: noticed → triaged → verifying → confirmed
        for cid in list(w.candidates):
            w.transition_candidate(cid, "triaged", why="test")
            w.transition_candidate(cid, "verifying", why="test")
            w.transition_candidate(cid, "confirmed", why="test")
        assert "_verify_nag" not in ms._maybe_dispatch({})

    def test_coverage_heartbeat_on_5th_request(self):
        self.st.http_request_count = 4
        result = ms._maybe_dispatch({})
        assert "_coverage" not in result
        self.st.http_request_count = 5
        result = ms._maybe_dispatch({})
        assert "_coverage" in result
        assert "Phase" in result["_coverage"]

    def test_coverage_not_on_non_5th(self):
        for n in (1, 2, 3, 4, 6, 7):
            self.st.http_request_count = n
            result = ms._maybe_dispatch({})
            assert "_coverage" not in result, f"unexpected heartbeat on request {n}"

    def test_init_returns_workflow_rules(self):
        assert "vexor_http_request" in ms._MCP_WORKFLOW_RULES
        assert "vexor_verify_finding" in ms._MCP_WORKFLOW_RULES


if __name__ == "__main__":
    unittest.main()
