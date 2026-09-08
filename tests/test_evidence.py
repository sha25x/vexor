import unittest

from vexor.evidence import ReceiptStore, Receipt, check_evidence_discipline, EvidenceVerdict


def _make_receipt(store, status=200, body="OK", method="GET", url="https://app.test/api",
                  headers=None, req_body=None):
    rid = store.capture(method=method, url=url, request_headers=headers or {},
                        request_body=req_body, status=status,
                        response_headers={}, response_body=body)
    return store.get(rid)


class TestReceiptStore(unittest.TestCase):
    def test_capture_and_get(self):
        store = ReceiptStore()
        rid = store.capture("GET", "https://app.test/", {}, None, 200, {}, "hello")
        assert rid == "r-0001"
        r = store.get(rid)
        assert r is not None
        assert r.status == 200
        assert r.response_body == "hello"

    def test_contains(self):
        store = ReceiptStore()
        rid = store.capture("GET", "https://app.test/", {}, None, 200, {}, "x")
        assert rid in store
        assert "r-9999" not in store

    def test_eviction(self):
        store = ReceiptStore(max_receipts=3)
        for i in range(5):
            store.capture("GET", f"https://app.test/{i}", {}, None, 200, {}, f"body{i}")
        assert len(store) == 3
        # Oldest should be gone
        assert store.get("r-0001") is None
        assert store.get("r-0005") is not None

    def test_body_capped(self):
        store = ReceiptStore()
        big_body = "x" * 50000
        rid = store.capture("GET", "https://app.test/", {}, None, 200, {}, big_body)
        assert len(store.get(rid).response_body) == 20000


class TestReceiptProperties(unittest.TestCase):
    def test_is_empty(self):
        store = ReceiptStore()
        r = _make_receipt(store, body="")
        assert r.is_empty is True
        r2 = _make_receipt(store, body="content")
        assert r2.is_empty is False

    def test_looks_blocked_cloudflare(self):
        store = ReceiptStore()
        r = _make_receipt(store, status=403, body="<html>Just a moment... Checking your browser</html>")
        assert r.looks_blocked is True

    def test_looks_blocked_normal_403(self):
        store = ReceiptStore()
        r = _make_receipt(store, status=403, body="Forbidden: insufficient permissions")
        assert r.looks_blocked is False

    def test_body_hash_deterministic(self):
        store = ReceiptStore()
        r1 = _make_receipt(store, body="same")
        r2 = _make_receipt(store, body="same")
        assert r1.body_hash == r2.body_hash


class TestEvidenceDiscipline(unittest.TestCase):
    def test_empty_test_body_refuted(self):
        store = ReceiptStore()
        baseline = _make_receipt(store, status=200, body="normal response")
        test = _make_receipt(store, body="")
        v = check_evidence_discipline(baseline, test)
        assert v.status == "refuted"
        assert "empty" in v.reason

    def test_waf_blocked_refuted(self):
        store = ReceiptStore()
        baseline = _make_receipt(store, status=200, body="normal")
        test = _make_receipt(store, status=403, body="Just a moment... Checking your browser")
        v = check_evidence_discipline(baseline, test)
        assert v.status == "refuted"
        assert "WAF" in v.reason

    def test_no_difference_refuted(self):
        store = ReceiptStore()
        baseline = _make_receipt(store, body="same response")
        test = _make_receipt(store, body="same response")
        v = check_evidence_discipline(baseline, test)
        assert v.status == "refuted"
        assert "no observable difference" in v.reason

    def test_status_differential_suspected(self):
        store = ReceiptStore()
        baseline = _make_receipt(store, status=401, body="unauthorized")
        test = _make_receipt(store, status=200, body='{"user":"admin"}')
        v = check_evidence_discipline(baseline, test)
        assert v.status == "suspected"
        assert "baseline=401 test=200" in v.reason

    def test_full_protocol_confirmed(self):
        store = ReceiptStore()
        baseline = _make_receipt(store, status=401, body="unauthorized")
        test = _make_receipt(store, status=200, body='{"user":"admin","token":"abc"}')

        call_count = [0]
        def replay_fn(method, url, headers, body):
            call_count[0] += 1
            if call_count[0] == 1:
                # Negative control: should match baseline
                return _make_receipt(store, status=401, body="unauthorized")
            else:
                # Positive replays: should match test
                return _make_receipt(store, status=200, body='{"user":"admin","token":"abc"}')

        v = check_evidence_discipline(baseline, test, replay_fn=replay_fn)
        assert v.status == "confirmed"
        assert call_count[0] == 3
        assert v.negative_control is not None
        assert v.replay_1 is not None
        assert v.replay_2 is not None

    def test_flaky_replay_refuted(self):
        store = ReceiptStore()
        baseline = _make_receipt(store, status=401, body="unauthorized")
        test = _make_receipt(store, status=200, body='{"user":"admin"}')

        call_count = [0]
        def replay_fn(method, url, headers, body):
            call_count[0] += 1
            if call_count[0] == 1:
                return _make_receipt(store, status=401, body="unauthorized")
            elif call_count[0] == 2:
                return _make_receipt(store, status=200, body='{"user":"admin"}')
            else:
                # Flaky: third call returns different status
                return _make_receipt(store, status=500, body="server error")

        v = check_evidence_discipline(baseline, test, replay_fn=replay_fn)
        assert v.status == "refuted"
        assert "flaky" in v.reason.lower()

    def test_unstable_negative_control_suspected(self):
        store = ReceiptStore()
        baseline = _make_receipt(store, status=401, body="unauthorized")
        test = _make_receipt(store, status=200, body='{"user":"admin"}')

        def replay_fn(method, url, headers, body):
            # Negative control returns different status than baseline
            return _make_receipt(store, status=500, body="error")

        v = check_evidence_discipline(baseline, test, replay_fn=replay_fn)
        assert v.status == "suspected"
        assert "unstable" in v.reason.lower()


class TestReceiptStoreWithFindingStore(unittest.TestCase):
    """Verify FindingStore validates receipt IDs against ReceiptStore."""

    def test_finding_store_validates_receipt_ids(self):
        from vexor.findings import FindingStore
        store = ReceiptStore()
        rid1 = store.capture("GET", "https://app.test/", {}, None, 200, {}, "baseline")
        rid2 = store.capture("GET", "https://app.test/?q=x", {}, None, 200, {}, "test")

        fs = FindingStore(receipt_store=store)
        f = fs.log_candidate({
            "title": "XSS",
            "severity_estimate": "high",
            "endpoint": "https://app.test/",
            "attack_vector": "reflected XSS",
            "baseline_receipt_id": rid1,
            "test_receipt_id": rid2,
            "baseline_excerpt": "normal",
            "test_excerpt": "script tag",
            "observable_difference": "script reflected",
            "replay_request": {"method": "GET", "url": "https://app.test/?q=x"},
        })
        assert f.status.value == "candidate"

    def test_finding_store_rejects_unknown_receipt(self):
        from vexor.findings import FindingStore
        store = ReceiptStore()
        fs = FindingStore(receipt_store=store)
        with self.assertRaises(ValueError) as cm:
            fs.log_candidate({
                "title": "XSS",
                "severity_estimate": "high",
                "endpoint": "https://app.test/",
                "attack_vector": "reflected XSS",
                "baseline_receipt_id": "r-9999",
                "test_receipt_id": "r-9998",
                "baseline_excerpt": "normal",
                "test_excerpt": "test",
                "observable_difference": "diff",
                "replay_request": {"method": "GET", "url": "https://app.test/"},
            })
        assert "not found" in str(cm.exception)


class TestReportSeparatesFindings(unittest.TestCase):
    """Gate 3: report separates confirmed/candidate/dismissed sections."""

    def test_format_findings_markdown_three_sections(self):
        from vexor.reporter import format_findings_markdown

        confirmed = [{"severity": "high", "title": "SQLi", "endpoint": "/api",
                       "attack_vector": "union", "observable_difference": "db dump",
                       "baseline_receipt_id": "r-1", "test_receipt_id": "r-2"}]
        candidates = [{"severity": "medium", "title": "XSS", "endpoint": "/search",
                        "observable_difference": "reflected"}]
        dismissed = [{"title": "FP", "dismiss_reason": "false positive"}]

        md = format_findings_markdown(confirmed, candidates, dismissed)
        self.assertIn("## Confirmed Findings", md)
        self.assertIn("## Candidate Findings", md)
        self.assertIn("## Dismissed Findings", md)
        # Confirmed appears before candidates
        self.assertLess(md.index("Confirmed"), md.index("Candidate"))
        # Candidates before dismissed
        self.assertLess(md.index("Candidate"), md.index("Dismissed"))


if __name__ == "__main__":
    unittest.main()
