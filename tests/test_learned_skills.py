"""Tests for learned skill writer -- cross-engagement knowledge."""
import os
import shutil
import tempfile
import unittest
from unittest.mock import MagicMock

# Set skills dir to temp before importing
_tmpdir = tempfile.mkdtemp()
os.environ["VEXOR_SKILLS_DIR"] = _tmpdir

import vexor.learned_skill_writer as lsw
from vexor.learned_skill_writer import maybe_write, _generalize, _LEARNED_ROOT, promote, list_pending


def _make_candidate(state="confirmed", vuln_class="idor", claim="BOLA on user endpoint",
                    verification=None):
    c = MagicMock()
    c.state = state
    c.vuln_class = vuln_class
    c.claim = claim
    c.verification = verification if verification is not None else {
        "poc": {"oracle": "diff", "exploit_request": {"method": "GET", "url": "https://target.com/api/users/2"}},
        "reason": "exploit differs from baseline (status 200->200) and reproduces"
    }
    c.evidence_refs = ["r-001"]
    return c


class TestGeneralization(unittest.TestCase):
    def test_strips_hostname(self):
        text = "Found on https://api.example-corp.com:8443/users"
        result = _generalize(text)
        assert "example-corp.com" not in result
        assert "<TARGET_URL>" in result

    def test_strips_ipv4(self):
        text = "Server at 192.168.1.100:3000 responded"
        result = _generalize(text)
        assert "192.168.1.100" not in result
        assert "<TARGET_IP>" in result

    def test_strips_jwt(self):
        text = "Token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        result = _generalize(text)
        assert "eyJ" not in result
        assert "<JWT_TOKEN>" in result

    def test_strips_uuid(self):
        text = "User ID: 550e8400-e29b-41d4-a716-446655440000"
        result = _generalize(text)
        assert "550e8400" not in result


class TestGating(unittest.TestCase):
    def setUp(self):
        if _LEARNED_ROOT.exists():
            shutil.rmtree(_LEARNED_ROOT)

    def test_only_confirmed_writes(self):
        for state in ("noticed", "triaged", "verifying", "refuted", "saturated"):
            c = _make_candidate(state=state)
            result = maybe_write(c, "test-engagement")
            assert result is None, f"state={state} should not write"

    def test_confirmed_writes_file(self):
        c = _make_candidate(state="confirmed")
        result = maybe_write(c, "test-engagement")
        assert result is not None
        assert os.path.exists(result)
        content = open(result).read()
        assert "confirmed" in content
        assert "idor" in content

    def test_no_poc_skips(self):
        c = _make_candidate(verification={})
        result = maybe_write(c, "test-engagement")
        assert result is None


class TestDedupe(unittest.TestCase):
    def setUp(self):
        if _LEARNED_ROOT.exists():
            shutil.rmtree(_LEARNED_ROOT)

    def test_second_write_bumps_count(self):
        c = _make_candidate()
        path1 = maybe_write(c, "eng-1")
        assert path1 is not None
        content1 = open(path1).read()
        assert "verified_count: 1" in content1

        path2 = maybe_write(c, "eng-2")
        assert path2 is not None
        content2 = open(path2).read()
        assert "verified_count: 2" in content2

    def test_no_duplicate_files(self):
        c = _make_candidate()
        maybe_write(c, "eng-1")
        maybe_write(c, "eng-2")
        count = sum(1 for _ in _LEARNED_ROOT.rglob("SKILL.md"))
        assert count == 1


class TestGeneralizedOutput(unittest.TestCase):
    def setUp(self):
        if _LEARNED_ROOT.exists():
            shutil.rmtree(_LEARNED_ROOT)

    def test_no_target_in_output(self):
        c = _make_candidate(
            claim="BOLA on https://api.target.com/users/123",
            verification={
                "poc": {"oracle": "diff",
                        "exploit_request": {"method": "GET", "url": "https://api.target.com/users/2"}},
                "reason": "confirmed on https://api.target.com with bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.rg"
            })
        path = maybe_write(c, "eng-1")
        assert path is not None
        content = open(path).read()
        assert "api.target.com" not in content
        assert "eyJ" not in content


class TestPendingGate(unittest.TestCase):
    def setUp(self):
        if _LEARNED_ROOT.exists():
            shutil.rmtree(_LEARNED_ROOT)
        self._orig = lsw._AUTO_PROMOTE
        lsw._AUTO_PROMOTE = False

    def tearDown(self):
        lsw._AUTO_PROMOTE = self._orig

    def test_writes_to_pending(self):
        c = _make_candidate()
        path = maybe_write(c, "eng-1")
        assert path is not None
        assert ".pending" in path

    def test_list_pending(self):
        c = _make_candidate()
        maybe_write(c, "eng-1")
        pending = list_pending()
        assert len(pending) == 1
        assert pending[0]["vuln_class"] == "idor"

    def test_promote_moves_to_live(self):
        c = _make_candidate()
        maybe_write(c, "eng-1")
        pending = list_pending()
        slug = pending[0]["slug"]
        new_path = promote(slug, "idor")
        assert new_path is not None
        assert ".pending" not in new_path
        assert os.path.exists(new_path)
        assert list_pending() == []

    def test_promote_missing_returns_none(self):
        assert promote("nonexistent", "idor") is None


class TestSkillLoaderIntegration(unittest.TestCase):
    def setUp(self):
        if _LEARNED_ROOT.exists():
            shutil.rmtree(_LEARNED_ROOT)
        self._orig = lsw._AUTO_PROMOTE
        lsw._AUTO_PROMOTE = True

    def tearDown(self):
        lsw._AUTO_PROMOTE = self._orig

    def test_written_skill_findable_by_loader(self):
        from vexor.skill_loader import SkillLoader
        c = _make_candidate()
        path = maybe_write(c, "test-eng")
        assert path is not None

        loader = SkillLoader(_LEARNED_ROOT)
        count = loader.build_index()
        assert count >= 1

        results = loader.search("idor")
        assert len(results) >= 1
        assert any("idor" in (s.tags or []) for s in results)


if __name__ == "__main__":
    unittest.main()
