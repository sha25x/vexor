"""Tests for durable receipt persistence via engagement folders."""
import shutil
import tempfile
import unittest
from pathlib import Path

from vexor.engagement import Engagement


class TestDurableReceipts(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_capture_persist_read(self):
        eng = Engagement.create("Receipt Test", root=self.tmpdir)
        receipt = {"method": "GET", "url": "http://test.local/api/users/1",
                   "status": 200, "headers": {"Content-Type": "application/json"},
                   "body": '{"id": 1, "name": "alice"}'}
        eng.save_receipt("r-0001", receipt)

        # File exists on disk
        assert (eng.root / "receipts" / "r-0001.json").exists()

        # Reload from disk
        loaded = eng.load_receipt("r-0001")
        assert loaded["status"] == 200
        assert "alice" in loaded["body"]

    def test_missing_receipt_returns_none(self):
        eng = Engagement.create("Test", root=self.tmpdir)
        assert eng.load_receipt("nonexistent") is None

    def test_many_receipts(self):
        eng = Engagement.create("Test", root=self.tmpdir)
        for i in range(100):
            eng.save_receipt(f"r-{i:04d}", {"url": f"/ep{i}", "status": 200})
        assert eng.load_receipt("r-0050")["url"] == "/ep50"
        assert eng.load_receipt("r-0099")["url"] == "/ep99"


if __name__ == "__main__":
    unittest.main()
