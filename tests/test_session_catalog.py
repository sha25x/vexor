"""SessionManager now indexes through the catalog instead of walking dirs.

Checks the behaviours that the swap must preserve: create is listed, listing is
project-scoped and newest-first, remove drops it, and a session that exists on
disk but predates the catalog is picked up by the one-shot migrate on init.
"""
import json
import tempfile
import unittest
from pathlib import Path

from vexor.session import SessionManager, SessionInfo, Session


class TestSessionManagerCatalog(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.palace = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _mgr(self, project="proj-a"):
        return SessionManager(self.palace, project=project)

    def test_create_list_get_remove_roundtrip(self):
        mgr = self._mgr()
        s = mgr.create_session(title="first")
        listed = list(mgr.list_sessions())
        assert [i.id for i in listed] == [s.info.id]
        assert mgr.get_session(s.info.id).info.title == "first"
        assert mgr.remove_session(s.info.id) is True
        assert list(mgr.list_sessions()) == []

    def test_listing_is_project_scoped(self):
        self._mgr("proj-a").create_session(title="a")
        self._mgr("proj-b").create_session(title="b")
        a = list(self._mgr("proj-a").list_sessions())
        assert len(a) == 1 and a[0].title == "a"

    def test_newest_first(self):
        mgr = self._mgr()
        s1 = mgr.create_session(title="old")
        s2 = mgr.create_session(title="new")
        # bump s2's updated time in both blob and index
        s2.info.time_updated = s1.info.time_updated + 1000
        (self.palace / "sessions" / s2.info.id / "info.json").write_text(
            json.dumps({k: v for k, v in vars(s2.info).items()})
        )
        mgr.catalog.upsert_session(s2.info.id, mgr.project,
                                   updated_at=s2.info.time_updated)
        ids = [i.id for i in mgr.list_sessions()]
        assert ids[0] == s2.info.id

    def test_migrate_picks_up_preexisting_blob(self):
        # A session folder written before any catalog exists.
        sid = "session_123_abcd1234"
        d = self.palace / "sessions" / sid
        d.mkdir(parents=True)
        info = SessionInfo(id=sid, slug="x", project_id="proj-a",
                           directory=str(d), title="legacy")
        (d / "info.json").write_text(json.dumps(vars(info)))

        mgr = self._mgr("proj-a")  # first build → one-shot migrate
        listed = list(mgr.list_sessions())
        assert [i.id for i in listed] == [sid]

    def test_archived_filtered_from_blob(self):
        mgr = self._mgr()
        s = mgr.create_session(title="done")
        s.archive()  # writes time_archived into the blob only
        assert list(mgr.list_sessions(archived=False)) == []
        assert len(list(mgr.list_sessions(archived=True))) == 1


if __name__ == "__main__":
    unittest.main()
