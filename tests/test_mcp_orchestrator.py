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


if __name__ == "__main__":
    unittest.main()
