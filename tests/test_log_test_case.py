"""Tests for log_test_case anti-hallucination: receipt_id required for pass/fail."""
import unittest
from vexor.tools import ToolRegistry
from vexor.evidence import ReceiptStore


class TestLogTestCase(unittest.TestCase):
    def setUp(self):
        self.rs = ReceiptStore()
        self.tr = ToolRegistry(config={}, receipt_store=self.rs)
        self.tool = self.tr.get_tool("log_test_case")

    def test_pass_without_receipt_flagged_unverified(self):
        result = self.tool.handler({"name": "IDOR test", "category": "idor", "status": "pass"})
        self.assertTrue(result["logged"])
        self.assertIn("UNVERIFIED", result.get("warning", ""))

    def test_pass_with_valid_receipt_verified(self):
        rid = self.rs.capture(method="GET", url="https://app.test/api",
                              request_headers={}, request_body=None,
                              status=200, response_headers={}, response_body="ok")
        result = self.tool.handler({"name": "Auth test", "category": "auth",
                                    "status": "pass", "receipt_id": rid})
        self.assertTrue(result["logged"])
        # No session so we get "No session" warning, but NOT "UNVERIFIED"
        self.assertNotIn("UNVERIFIED", result.get("warning", ""))

    def test_fail_with_fake_receipt_rejected(self):
        result = self.tool.handler({"name": "XSS test", "category": "xss",
                                    "status": "fail", "receipt_id": "r-fake"})
        self.assertIn("error", result)
        self.assertIn("not found", result["error"])

    def test_running_status_no_receipt_required(self):
        result = self.tool.handler({"name": "SQLi test", "category": "sqli", "status": "running"})
        self.assertTrue(result["logged"])
        self.assertNotIn("UNVERIFIED", result.get("warning", ""))

    def test_actual_status_auto_filled_from_receipt(self):
        rid = self.rs.capture(method="GET", url="https://app.test/api",
                              request_headers={}, request_body=None,
                              status=403, response_headers={}, response_body="forbidden")
        result = self.tool.handler({"name": "Authz test", "category": "access_control",
                                    "status": "pass", "receipt_id": rid,
                                    "expected_status": 403})
        self.assertTrue(result["logged"])


if __name__ == "__main__":
    unittest.main()
