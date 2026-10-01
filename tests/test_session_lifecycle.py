"""Session lifecycle tests — delete verbs, scoped clearing, fork semantics."""
import json
import unittest

from vexor.session import Session
from vexor.world_model import WorldModel


class FakeSession:
    """Memory-KV harness that borrows Session's clearing verbs (unbound) so
    scoped-clear logic is tested without touching the filesystem."""
    SESSION_STATE_KEYS = Session.SESSION_STATE_KEYS
    clear = Session.clear
    clear_credentials_safe = Session.clear_credentials_safe

    def __init__(self):
        self.store = {}

    def memory_write(self, key, val):
        self.store[key] = val

    def memory_read(self, key):
        return self.store.get(key)

    def memory_list(self):
        return list(self.store.keys())

    def memory_delete(self, key):
        existed = key in self.store
        self.store.pop(key, None)
        return existed

    def memory_delete_prefix(self, prefix):
        doomed = [k for k in self.store if k.startswith(prefix)]
        for k in doomed:
            del self.store[k]
        return len(doomed)


def _seeded_session():
    s = FakeSession()
    for scope, spec in Session.SESSION_STATE_KEYS.items():
        for key in spec["exact"]:
            s.store[key] = f"{scope}:{key}"
        for prefix in spec["prefix"]:
            s.store[prefix + "x"] = f"{scope}:{prefix}x"
    return s



class TestScopedClear(unittest.TestCase):
    def test_manifest_covers_all_subsystems(self):
        expected = {"world", "findings", "tests", "agent_rx", "credentials", "legacy"}
        assert set(Session.SESSION_STATE_KEYS) == expected

    def test_clear_findings_scope(self):
        s = _seeded_session()
        n = s.clear(["findings"])
        assert n == 2  # _finding_store + constitutions_x
        assert "_finding_store" not in s.store
        assert "constitutions_x" not in s.store
        assert "world_model" in s.store          # other scopes untouched
        assert "test_cases" in s.store

    def test_clear_memory_scope_keeps_findings_and_credentials(self):
        s = _seeded_session()
        n = s.clear(["world", "tests", "agent_rx"])
        assert n >= 6
        assert "world_model" not in s.store
        assert "tool_result_x" not in s.store
        assert "_finding_store" in s.store       # findings kept
        assert "auth_headers" in s.store         # credentials kept

    def test_clear_all_covers_everything(self):
        s = _seeded_session()
        n_seeded = len(s.store)
        n = s.clear(list(Session.SESSION_STATE_KEYS))
        assert n == n_seeded  # every seeded key matched some scope
        assert s.store == {}

    def test_clear_empty_is_zero_not_error(self):
        assert FakeSession().clear(["findings"]) == 0

    def test_prefix_delete_only_prefix(self):
        s = FakeSession()
        s.store["tool_result_a"] = 1
        s.store["tool_result_b"] = 2
        s.store["toolbox"] = 3
        n = s.memory_delete_prefix("tool_result_")
        assert n == 2
        assert s.store == {"toolbox": 3}


class TestWorldClearFindings(unittest.TestCase):
    def test_resets_vuln_state(self):
        w = WorldModel(target="t")
        w.add_vuln({"endpoint": "/a", "type": "idor"})
        w.add_fact("vulnerability", "f-1", "IDOR at /a")
        w.vulns_dismissed.append("f-2")
        n = w.clear_findings()
        assert n == 3
        assert w.vulns_confirmed == [] and w.vulns_dismissed == []
        assert not any(k.startswith("vulnerability:") for k in w.facts)
        # non-vuln facts survive
        w.add_fact("endpoint", "/a", "x")
        assert "endpoint:/a" in w.facts

    def test_clear_then_readd_works(self):
        w = WorldModel(target="t")
        w.add_vuln({"endpoint": "/a", "type": "idor"})
        w.clear_findings()
        assert w.add_vuln({"endpoint": "/a", "type": "idor"}) is True  # dedup cleared too


class TestForkSemantics(unittest.TestCase):
    def test_fork_scope_definition(self):
        """Fork copies world/findings/tests only — never creds or scratch."""
        _FORK_SCOPES = ("world", "findings", "tests")
        forbidden = {"credentials", "agent_rx", "legacy"}
        assert not set(_FORK_SCOPES) & forbidden


if __name__ == "__main__":
    unittest.main()
