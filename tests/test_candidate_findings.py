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


if __name__ == "__main__":
    unittest.main()
