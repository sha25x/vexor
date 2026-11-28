"""Tests for engagement folder persistence."""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from vexor.engagement import Engagement, list_engagements, load_engagement
from vexor.world_model import WorldModel


class TestEngagementLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_create_and_load(self):
        eng = Engagement.create("Test App", target="http://test.local", root=self.tmpdir)
        assert eng.info.title == "Test App"
        assert eng.info.target == "http://test.local"
        assert (eng.root / "engagement.json").exists()

        # Reload
        eng2 = load_engagement(eng.info.id, root=self.tmpdir)
        assert eng2 is not None
        assert eng2.info.title == "Test App"

    def test_world_roundtrip(self):
        eng = Engagement.create("Test", root=self.tmpdir)
        w = WorldModel(target="http://test.local")
        w.add_endpoint("GET /api/users")
        w.add_test_record("GET /api/users", "idor", "no_signal", insight="authz enforced")
        eng.save_world(w.to_dict())

        loaded = eng.load_world()
        w2 = WorldModel.from_dict(loaded)
        assert len(w2.test_ledger) == 1
        assert w2.test_ledger[0].insight == "authz enforced"

    def test_receipt_roundtrip(self):
        eng = Engagement.create("Test", root=self.tmpdir)
        eng.save_receipt("r-0001", {"method": "GET", "url": "/api/users", "status": 200})
        loaded = eng.load_receipt("r-0001")
        assert loaded["status"] == 200

    def test_messages_append(self):
        eng = Engagement.create("Test", root=self.tmpdir)
        eng.append_message("user", "test endpoint")
        eng.append_message("assistant", "testing /api/users")
        msgs = eng.load_messages()
        assert len(msgs) == 2
        assert msgs[0]["role"] == "user"

    def test_memory_kv(self):
        eng = Engagement.create("Test", root=self.tmpdir)
        eng.memory_write("target", "http://test.local")
        eng.memory_write("auth_token", "bearer xyz")
        assert eng.memory_read("target") == "http://test.local"

        # Reload and verify persistence
        eng2 = Engagement(eng.root)
        assert eng2.memory_read("target") == "http://test.local"

    def test_list_engagements(self):
        Engagement.create("App1", root=self.tmpdir)
        Engagement.create("App2", root=self.tmpdir)
        listing = list_engagements(root=self.tmpdir)
        assert len(listing) == 2

    def test_fork(self):
        eng = Engagement.create("Original", root=self.tmpdir)
        eng.memory_write("key", "value")
        eng.save_world({"target": "test"})

        forked = eng.fork("Forked Copy")
        assert forked.info.title == "Forked Copy"
        assert forked.memory_read("key") == "value"
        assert forked.load_world()["target"] == "test"

    def test_delete(self):
        eng = Engagement.create("ToDelete", root=self.tmpdir)
        root = eng.root
        assert root.exists()
        eng.delete()
        assert not root.exists()

    def test_secret_hygiene(self):
        """Env var values must never land on disk."""
        os.environ["VEXOR_TEST_SECRET"] = "hunter2_secret_value"
        try:
            eng = Engagement.create("SecretTest", root=self.tmpdir)
            eng.memory_write("note", "logged in with VEXOR_TEST_SECRET")
            eng.save_world(WorldModel(target="test").to_dict())
            eng.append_message("user", "use the credential")

            # Walk every file — assert secret VALUE never appears
            for f in eng.root.rglob("*"):
                if f.is_file():
                    content = f.read_bytes()
                    assert b"hunter2_secret_value" not in content, \
                        f"Secret value leaked to {f}"
        finally:
            del os.environ["VEXOR_TEST_SECRET"]


if __name__ == "__main__":
    unittest.main()
