"""Tests for SafeSessionWriter atomic persistence."""

import json
import os
import stat
import sys
import tempfile
import threading
import unittest

from vexor.safe_session import SafeSessionWriter


class TestSessionIntegrity(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.path = os.path.join(self.tmpdir, "session.json")

    def tearDown(self):
        # restore dir permissions in case test 3 left it read-only
        os.chmod(self.tmpdir, stat.S_IRWXU)
        for f in os.listdir(self.tmpdir):
            fp = os.path.join(self.tmpdir, f)
            try:
                os.unlink(fp)
            except OSError:
                pass
        os.rmdir(self.tmpdir)

    # ------------------------------------------------------------------
    # 1. Five concurrent writes via update() — all entries retained
    # ------------------------------------------------------------------
    def test_concurrent_updates_all_retained(self):
        writer = SafeSessionWriter(self.path)
        writer.write({"entries": {}})

        def add_entry(i):
            def fn(state):
                state.setdefault("entries", {})[f"key_{i}"] = i
                return state
            writer.update(fn)

        threads = [threading.Thread(target=add_entry, args=(i,)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        result = writer.read()
        for i in range(5):
            self.assertIn(f"key_{i}", result["entries"])

    # ------------------------------------------------------------------
    # 2. Five concurrent candidate-like dict additions — valid JSON
    # ------------------------------------------------------------------
    def test_concurrent_candidate_dicts(self):
        writer = SafeSessionWriter(self.path)
        writer.write({"candidates": {}})

        def add_candidate(i):
            def fn(state):
                state["candidates"][f"cand_{i}"] = {
                    "name": f"Candidate {i}",
                    "severity": "high",
                    "endpoint": f"/api/v1/resource/{i}",
                }
                return state
            writer.update(fn)

        threads = [threading.Thread(target=add_candidate, args=(i,)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # File must be valid JSON
        with open(self.path) as f:
            result = json.load(f)
        self.assertEqual(len(result["candidates"]), 5)
        for i in range(5):
            self.assertIn(f"cand_{i}", result["candidates"])

    # ------------------------------------------------------------------
    # 3. Write fails before rename — prior state remains readable
    # ------------------------------------------------------------------
    def test_failed_write_preserves_prior_state(self):
        writer = SafeSessionWriter(self.path)
        original = {"status": "ok", "version": 1}
        writer.write(original)

        # Make the directory read-only so mkstemp fails
        os.chmod(self.tmpdir, stat.S_IRUSR | stat.S_IXUSR)

        with self.assertRaises(OSError):
            writer.write({"status": "corrupted"})

        # Restore so we can read
        os.chmod(self.tmpdir, stat.S_IRWXU)
        result = writer.read()
        self.assertEqual(result, original)

    # ------------------------------------------------------------------
    # 4. Reload after concurrent writes — all IDs and records intact
    # ------------------------------------------------------------------
    def test_reload_after_concurrent_writes(self):
        writer = SafeSessionWriter(self.path)
        writer.write({"records": {}})

        def add_record(i):
            def fn(state):
                rid = f"rec_{i:04d}"
                state["records"][rid] = {"id": rid, "value": i * 10}
                return state
            writer.update(fn)

        threads = [threading.Thread(target=add_record, args=(i,)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Fresh reader — simulates process reload
        reader = SafeSessionWriter(self.path)
        result = reader.read()
        for i in range(5):
            rid = f"rec_{i:04d}"
            self.assertIn(rid, result["records"])
            self.assertEqual(result["records"][rid]["id"], rid)

    # ------------------------------------------------------------------
    # 5. Concurrent duplicate key writes — no corruption
    # ------------------------------------------------------------------
    def test_concurrent_duplicate_key_no_corruption(self):
        writer = SafeSessionWriter(self.path)
        writer.write({"counter": 0})

        def bump(i):
            def fn(state):
                state["counter"] = i  # last-writer-wins is fine
                state[f"writer_{i}"] = True
                return state
            writer.update(fn)

        threads = [threading.Thread(target=bump, args=(i,)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        with open(self.path) as f:
            result = json.load(f)  # must be valid JSON — no corruption

        # counter is one of 0..4 (last writer wins)
        self.assertIn(result["counter"], list(range(5)))
        # all writer flags present (each update is serialized by lock)
        for i in range(5):
            self.assertTrue(result.get(f"writer_{i}"), f"writer_{i} missing")


if __name__ == "__main__":
    unittest.main()
