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
    ms._world = None
    ms._planner = None
    ms._engagement = None
    ms._session = None
    ms._consecutive_blocks = 0
    ms._waf_fingerprinted = False
    ms._FINGERPRINTED_HOSTS.clear()
    ms._MIN_REQUEST_INTERVAL = 0.0
    ms._last_request_at = 0.0


class TestWafFingerprint(unittest.TestCase):
    def setUp(self):
        _reset()
        ms._ensure_world()
        ms._world.target = "https://target.test"

    def tearDown(self):
        _reset()

    def test_akamai_detected_from_server_header(self):
        ms._fingerprint_and_enforce(200, {"server": "AkamaiGHost"}, "x.test")
        facts = {k: f for k, f in ms._world.facts.items() if f.category == "control_model"}
        assert any("akamai" in f.value.lower() for f in facts.values()), \
            f"control_model facts: {list(f.values())}"
        assert ms._MIN_REQUEST_INTERVAL >= 2.0

    def test_akamai_detected_from_cookie(self):
        ms._waf_fingerprinted = False
        ms._FINGERPRINTED_HOSTS.clear()
        ms._world.facts.clear()
        ms._MIN_REQUEST_INTERVAL = 0.0
        ms._fingerprint_and_enforce(200, {"server": "webserver",
                                          "set-cookie": "ak_bmsc=abc; Path=/"}, "x.test")
        assert ms._MIN_REQUEST_INTERVAL >= 2.0

    def test_no_fingerprint_on_plain_server(self):
        ms._fingerprint_and_enforce(200, {"server": "Caddy"}, "plain.test")
        assert ms._MIN_REQUEST_INTERVAL == 0.0
        assert "plain.test" not in ms._FINGERPRINTED_HOSTS

    def test_fingerprints_once_per_host(self):
        ms._fingerprint_and_enforce(200, {"server": "AkamaiGHost"}, "x.test")
        before = len(ms._world.facts)
        ms._fingerprint_and_enforce(200, {"server": "AkamaiGHost"}, "x.test")
        assert len(ms._world.facts) == before

    def test_backoff_on_consecutive_waf_blocks(self):
        ms._MIN_REQUEST_INTERVAL = 2.0
        for _ in range(4):
            ms._fingerprint_and_enforce(403, {"server": "AkamaiGHost"}, "x.test")
        assert ms._MIN_REQUEST_INTERVAL >= 4.0

    def test_success_resets_block_counter(self):
        ms._MIN_REQUEST_INTERVAL = 2.0
        ms._consecutive_blocks = 4
        ms._fingerprint_and_enforce(200, {"server": "AkamaiGHost"}, "x.test")
        assert ms._consecutive_blocks == 0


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
        ms._ensure_world()
        ms._world.target = "https://target.test"

    def tearDown(self):
        _reset()

    def test_playbook_in_resource(self):
        text = ms.get_methodology()
        assert "Phase 0" in text
        assert "PASSIVE RECON" in text
        assert "robots.txt" in text and ".map" in text
        assert "HARD RULES" in text

    def test_playbook_shows_waf_when_fingerprinted(self):
        ms._world.add_fact("control_model", "waf_edge_target.test", '{"vendors":["akamai"]}', 0.9)
        text = ms.get_methodology()
        assert "waf_edge_target.test" in text

    def test_playbook_shows_throttle(self):
        ms._MIN_REQUEST_INTERVAL = 4.0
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
        ms._ensure_world()
        seeded = ms._seed_priors("https://test.local", self.tmpdir / ".vexor-skills")
        assert any("idor" in s for s in seeded), f"seeded: {seeded}"
        priors = [f for f in ms._world.facts.values() if f.category == "prior"]
        assert priors and priors[0].confidence == 0.6

    def test_no_learned_dir_returns_empty(self):
        (self.learned).rmdir()
        assert ms._seed_priors("https://x.test", self.tmpdir / ".vexor-skills") == []

    def test_pending_skills_not_seeded(self):
        d = self.learned / ".pending" / "idor" / "x"
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text("---\nfingerprint_tags: ['test.local']\n---\n")
        ms._ensure_world()
        assert ms._seed_priors("https://test.local", self.tmpdir / ".vexor-skills") == []

    def test_host_mismatch_not_seeded(self):
        self._write_skill("idor", "other", ["other.example"])
        ms._ensure_world()
        assert ms._seed_priors("https://test.local", self.tmpdir / ".vexor-skills") == []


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
        assert ms._registry is not None
        tools = ms._registry._tools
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

    def test_generation_guard_detects_concurrent_bump(self):
        """save_world must refuse to clobber a newer disk generation."""
        from vexor.engagement import Engagement
        eng = Engagement.create("Guard", root=self.tmpdir)
        eng._world_generation = 5
        (eng.root / "world.json").write_text(
            json.dumps({"_generation": 6}), encoding="utf-8")
        with self.assertRaises(RuntimeError) as ctx:
            eng.save_world({"endpoints": []})
        assert "concurrent writers" in str(ctx.exception)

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


if __name__ == "__main__":
    unittest.main()
