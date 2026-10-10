"""SQLite catalog — round-trip + migration-from-blobs.

The catalog is a *rebuildable index* over the per-session JSON folders, so the
checks that matter are: (1) writes read back, (2) project/archive filtering is
correct, (3) status/findings mutate in place, (4) a blob dir migrates in
idempotently without a directory walk leaking across projects.
"""
import json
import tempfile
import unittest
from pathlib import Path

from vexor.catalog import Catalog


class TestCatalogRoundTrip(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.cat = Catalog(Path(self._tmp.name) / "catalog.db")

    def tearDown(self):
        self.cat.close()
        self._tmp.cleanup()

    def test_upsert_list_and_project_filter(self):
        self.cat.upsert_session("s1", "proj-a", title="first", target="http://x")
        self.cat.upsert_session("s2", "proj-a", title="second")
        self.cat.upsert_session("s3", "proj-b", title="other")
        assert len(self.cat.list_sessions()) == 3
        assert len(self.cat.list_sessions(project_id="proj-a")) == 2
        assert self.cat.get_session_row("s1")["target"] == "http://x"
        assert {p["id"] for p in self.cat.list_projects()} == {"proj-a", "proj-b"}

    def test_upsert_is_update_not_duplicate(self):
        self.cat.upsert_session("s1", "proj-a", title="v1")
        self.cat.upsert_session("s1", "proj-a", title="v2", findings_count=3)
        rows = self.cat.list_sessions(project_id="proj-a")
        assert len(rows) == 1
        assert rows[0]["title"] == "v2"
        assert rows[0]["findings_count"] == 3

    def test_status_and_findings_mutate(self):
        self.cat.upsert_session("s1", "proj-a")
        self.cat.set_status("s1", "running")
        assert self.cat.get_session_row("s1")["status"] == "running"
        self.cat.set_findings("s1", 7)
        assert self.cat.get_session_row("s1")["findings_count"] == 7

    def test_invalid_status_rejected(self):
        self.cat.upsert_session("s1", "proj-a")
        with self.assertRaises(ValueError):
            self.cat.set_status("s1", "bogus")

    def test_archive_and_delete(self):
        self.cat.upsert_session("s1", "proj-a")
        self.cat.upsert_session("s2", "proj-a")
        self.cat.archive("s2")
        assert len(self.cat.list_sessions(project_id="proj-a")) == 1
        assert len(self.cat.list_sessions(project_id="proj-a", include_archived=True)) == 2
        self.cat.delete("s1")
        assert self.cat.get_session_row("s1") is None

    def test_ordering_newest_first(self):
        self.cat.upsert_session("old", "p", updated_at=100.0)
        self.cat.upsert_session("new", "p", updated_at=200.0)
        ids = [r["id"] for r in self.cat.list_sessions(project_id="p")]
        assert ids == ["new", "old"]


class TestMigrateFromDir(unittest.TestCase):
    def _blob(self, root, sid, project, title, archived=False, vulns=None, target=None):
        d = root / sid
        (d / "vulnerabilities").mkdir(parents=True)
        info = {
            "id": sid, "project_id": project, "title": title,
            "time_created": 1.0, "time_updated": 2.0,
            "time_archived": 9.0 if archived else None,
        }
        (d / "info.json").write_text(json.dumps(info))
        if vulns is not None:
            (d / "vulnerabilities" / "state.json").write_text(json.dumps(vulns))
        if target is not None:
            (d / "memory.json").write_text(json.dumps({"target": target}))

    def test_migrate_is_idempotent_and_scoped(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            sessions = tmp / "sessions"
            sessions.mkdir()
            self._blob(sessions, "s1", "proj-a", "one",
                       vulns={"v1": {}, "v2": {}}, target="http://t")
            self._blob(sessions, "s2", "proj-b", "two", archived=True)

            cat = Catalog(tmp / "catalog.db")
            n1 = cat.migrate_from_dir(sessions)
            n2 = cat.migrate_from_dir(sessions)  # idempotent: no duplicates
            assert n1 == 2 and n2 == 2
            assert len(cat.list_sessions(include_archived=True)) == 2

            s1 = cat.get_session_row("s1")
            assert s1["findings_count"] == 2
            assert s1["target"] == "http://t"
            assert s1["dir"].replace("\\", "/").endswith("/s1")
            # archived blob is filtered out of the default listing
            assert len(cat.list_sessions()) == 1
            cat.close()

    def test_migrate_missing_dir_is_noop(self):
        with tempfile.TemporaryDirectory() as tmp:
            cat = Catalog(Path(tmp) / "catalog.db")
            assert cat.migrate_from_dir(Path(tmp) / "nope") == 0
            cat.close()


if __name__ == "__main__":
    unittest.main()
