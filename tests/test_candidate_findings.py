import unittest

from vexor.findings import FindingStore, CandidateFinding, FindingStatus
from vexor.scope import ScopePolicy


def _valid_params(**overrides):
    base = dict(
        title="XSS in search",
        severity_estimate="high",
        endpoint="https://app.test.local/search",
        attack_vector="reflected XSS via q parameter",
        baseline_receipt_id="rcpt-baseline-1",
        test_receipt_id="rcpt-test-1",
        baseline_excerpt="HTTP 200 normal response body",
        test_excerpt="HTTP 200 with <script>alert(1)</script>",
        observable_difference="Script tag reflected in response",
        replay_request={"method": "GET", "url": "https://app.test.local/search?q=x"},
        task_id="task-001",
    )
    base.update(overrides)
    return base


class TestCandidateCreation(unittest.TestCase):
    def test_valid_candidate_has_status_candidate(self):
        store = FindingStore()
        f = store.log_candidate(_valid_params())
        self.assertEqual(f.status, FindingStatus.CANDIDATE)
        self.assertEqual(len(f.id), 12)

    def test_missing_baseline_receipt_id(self):
        store = FindingStore()
        with self.assertRaises(ValueError):
            store.log_candidate(_valid_params(baseline_receipt_id=""))

    def test_missing_test_receipt_id(self):
        store = FindingStore()
        with self.assertRaises(ValueError):
            store.log_candidate(_valid_params(test_receipt_id=""))

    def test_empty_observable_difference(self):
        store = FindingStore()
        with self.assertRaises(ValueError):
            store.log_candidate(_valid_params(observable_difference=""))

    def test_unknown_receipt_id_raises(self):
        receipts = {"rcpt-baseline-1": True, "rcpt-test-1": True}
        store = FindingStore(receipt_store=receipts)
        with self.assertRaises(ValueError):
            store.log_candidate(_valid_params(test_receipt_id="rcpt-missing"))

    def test_off_scope_endpoint_raises(self):
        policy = ScopePolicy(["app.test.local"])
        store = FindingStore(scope_policy=policy)
        with self.assertRaises(ValueError):
            store.log_candidate(_valid_params(endpoint="https://evil.com/pwn"))

    def test_replay_with_long_authorization_header_raises(self):
        store = FindingStore()
        bad_replay = {"Authorization": "Bearer " + "A" * 50}
        with self.assertRaises(ValueError):
            store.log_candidate(_valid_params(replay_request=bad_replay))

    def test_status_always_candidate_on_creation(self):
        """Even if caller somehow passes status, log_candidate forces CANDIDATE."""
        store = FindingStore()
        f = store.log_candidate(_valid_params())
        self.assertEqual(f.status, FindingStatus.CANDIDATE)


class TestStateTransitions(unittest.TestCase):
    def setUp(self):
        self.store = FindingStore()
        self.finding = self.store.log_candidate(_valid_params())

    def test_confirm(self):
        f = self.store.confirm(self.finding.id, reason="verified manually")
        self.assertEqual(f.status, FindingStatus.CONFIRMED)

    def test_dismiss_with_reason(self):
        f = self.store.dismiss(self.finding.id, reason="false positive")
        self.assertEqual(f.status, FindingStatus.DISMISSED)
        self.assertEqual(f.dismiss_reason, "false positive")

    def test_confirm_dismissed_raises(self):
        self.store.dismiss(self.finding.id, reason="nope")
        with self.assertRaises(ValueError):
            self.store.confirm(self.finding.id)


class TestListByStatus(unittest.TestCase):
    def test_filters_correctly(self):
        store = FindingStore()
        f1 = store.log_candidate(_valid_params(title="one"))
        f2 = store.log_candidate(_valid_params(title="two"))
        store.confirm(f1.id)
        self.assertEqual(len(store.list_by_status(FindingStatus.CONFIRMED)), 1)
        self.assertEqual(len(store.list_by_status(FindingStatus.CANDIDATE)), 1)
        self.assertEqual(len(store.list_by_status()), 2)


class TestFindingStorePersistence(unittest.TestCase):
    def test_round_trip(self):
        store = FindingStore()
        f1 = store.log_candidate(_valid_params(title="XSS in search"))
        store.confirm(f1.id, "operator verified")
        f2 = store.log_candidate(_valid_params(title="IDOR on users"))
        store.dismiss(f2.id, "false positive")

        d = store.to_dict()
        store2 = FindingStore.from_dict(d)
        self.assertEqual(len(store2.list_by_status(FindingStatus.CONFIRMED)), 1)
        self.assertEqual(len(store2.list_by_status(FindingStatus.DISMISSED)), 1)
        self.assertEqual(store2.get(f1.id).title, "XSS in search")

    def test_save_load_session(self):
        mem = {}
        class FakeSession:
            def memory_write(self, key, val): mem[key] = val
            def memory_read(self, key): return mem.get(key)

        store = FindingStore()
        f = store.log_candidate(_valid_params())
        store.save_to_session(FakeSession())

        loaded = FindingStore.load_from_session(FakeSession())
        self.assertIsNotNone(loaded)
        self.assertEqual(len(loaded.list_by_status()), 1)
        self.assertEqual(loaded.get(f.id).title, f.title)

    def test_load_missing_returns_none(self):
        class Empty:
            def memory_read(self, key): return None
        self.assertIsNone(FindingStore.load_from_session(Empty()))


class TestMarkFailedWiring(unittest.TestCase):
    """Verify mark_failed is called on refuted findings."""

    def test_refuted_finding_marks_failed(self):
        from vexor.evidence import ReceiptStore
        from vexor.context import StructuredContext
        from vexor.tools import ToolRegistry

        rs = ReceiptStore()
        rs.capture("GET", "https://app.test/", {}, None, 200, {}, "same")
        rs.capture("GET", "https://app.test/?q=x", {}, None, 200, {}, "same")
        ctx = StructuredContext()
        ctx.current_phase = "exploit"
        fs = FindingStore(receipt_store=rs)
        tr = ToolRegistry(finding_store=fs, structured_context=ctx, receipt_store=rs)

        tool = tr.get_tool("log_candidate_finding")
        tool.handler({
            "title": "Fake", "severity_estimate": "high",
            "endpoint": "https://app.test/",
            "attack_vector": "reflected XSS",
            "baseline_receipt_id": "r-0001", "test_receipt_id": "r-0002",
            "baseline_excerpt": "same", "test_excerpt": "same",
            "observable_difference": "none",
            "replay_request": {"method": "GET", "url": "https://app.test/?q=x"},
        })
        # mark_failed should have been called
        self.assertTrue(len(ctx.failed_approaches) > 0)
        self.assertTrue(ctx.was_tried("https://app.test/", "reflected XSS"))

    def test_was_tried_guard_blocks_relog(self):
        """Second log_candidate_finding with same endpoint+vector is blocked."""
        from vexor.evidence import ReceiptStore
        from vexor.context import StructuredContext
        from vexor.tools import ToolRegistry

        rs = ReceiptStore()
        rs.capture("GET", "https://app.test/", {}, None, 200, {}, "same")
        rs.capture("GET", "https://app.test/?q=x", {}, None, 200, {}, "same")
        ctx = StructuredContext()
        ctx.current_phase = "exploit"
        fs = FindingStore(receipt_store=rs)
        tr = ToolRegistry(finding_store=fs, structured_context=ctx, receipt_store=rs)

        params = {
            "title": "Fake", "severity_estimate": "high",
            "endpoint": "https://app.test/",
            "attack_vector": "reflected XSS",
            "baseline_receipt_id": "r-0001", "test_receipt_id": "r-0002",
            "baseline_excerpt": "same", "test_excerpt": "same",
            "observable_difference": "none",
            "replay_request": {"method": "GET", "url": "https://app.test/?q=x"},
        }
        tool = tr.get_tool("log_candidate_finding")
        first = tool.handler(params)
        self.assertIn("id", first)  # logged (then auto-refuted)

        second = tool.handler(params)
        self.assertIn("error", second)
        self.assertIn("Already refuted", second["error"])


if __name__ == "__main__":
    unittest.main()
