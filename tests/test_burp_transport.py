"""Tests for Burp MCP transport with fallback to requests lib.

Covers:
- _probe_burp returns False when Burp is not running
- _send_request falls back to make_request when Burp is unavailable
- _send_request uses Burp when available and falls back on Burp failure
- burp_send_request tool parses raw HTTP and falls back correctly
- http_request tool routes through _send_request
"""
import json
import unittest
from unittest.mock import patch, MagicMock

from vexor.tools import ToolRegistry


class TestBurpProbe(unittest.TestCase):
    def test_probe_returns_false_when_burp_not_running(self):
        """Default: no Burp running on 127.0.0.1:9876."""
        tr = ToolRegistry(config={})
        self.assertFalse(tr._burp_available)

    @patch("vexor.tools.make_request")
    def test_probe_returns_true_when_burp_responds(self, mock_req):
        mock_req.return_value = {"status": 200, "body": "ok", "url": "http://127.0.0.1:9876"}
        tr = ToolRegistry.__new__(ToolRegistry)
        tr._burp_url = "http://127.0.0.1:9876"
        self.assertTrue(tr._probe_burp())


class TestSendRequest(unittest.TestCase):
    def test_fallback_when_burp_unavailable(self):
        """When _burp_available is False, _send_request delegates to make_request."""
        tr = ToolRegistry(config={})
        self.assertFalse(tr._burp_available)
        with patch("vexor.tools.make_request") as mock_req:
            mock_req.return_value = {"status": 200, "headers": {}, "body": "ok", "url": "https://app.test/"}
            result = tr._send_request("GET", "https://app.test/")
            self.assertEqual(result["status"], 200)
            # make_request called with the URL directly (not via Burp)
            mock_req.assert_called_once()
            args = mock_req.call_args
            self.assertEqual(args[1]["url"], "https://app.test/")

    @patch("vexor.tools.make_request")
    def test_uses_burp_when_available(self, mock_req):
        """When Burp is available, _send_request routes through Burp MCP."""
        # First call: Burp MCP POST returns a valid response
        burp_response = json.dumps({"statusCode": 200, "headers": {}, "response": "burp-ok"})
        mock_req.return_value = {"status": 200, "headers": {}, "body": burp_response, "url": "http://127.0.0.1:9876/mcp/tools/call"}

        tr = ToolRegistry.__new__(ToolRegistry)
        tr._burp_url = "http://127.0.0.1:9876"
        tr._burp_available = True

        result = tr._send_via_burp("GET", "https://app.test/api", {}, None, 30)
        self.assertIsNotNone(result)
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["via"], "burp")

    @patch("vexor.tools.make_request")
    def test_burp_failure_falls_back(self, mock_req):
        """When Burp was available but fails mid-request, falls back to direct."""
        # First call: Burp MCP is unreachable (status=0)
        # Second call: direct request succeeds
        mock_req.side_effect = [
            {"status": 0, "error": "Connection refused", "url": "http://127.0.0.1:9876/mcp/tools/call"},
            {"status": 200, "headers": {}, "body": "direct-ok", "url": "https://app.test/"},
        ]

        tr = ToolRegistry.__new__(ToolRegistry)
        tr._burp_url = "http://127.0.0.1:9876"
        tr._burp_available = True

        result = tr._send_request("GET", "https://app.test/")
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["body"], "direct-ok")
        # Burp should now be marked unavailable
        self.assertFalse(tr._burp_available)


class TestBurpSendRequestFallback(unittest.TestCase):
    @patch("vexor.tools.make_request")
    def test_raw_request_parsed_and_sent_on_fallback(self, mock_req):
        """When Burp is unavailable, burp_send_request parses the raw HTTP and sends via requests."""
        mock_req.return_value = {"status": 200, "headers": {}, "body": "fallback-ok", "url": "https://app.test:443/login"}

        tr = ToolRegistry(config={})
        tr._burp_available = False  # Force fallback path

        tool = tr.get_tool("burp_send_request")
        result = tool.handler({
            "content": "POST /login HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/json\r\n\r\n{\"user\":\"admin\"}",
            "target_hostname": "app.test",
            "target_port": 443,
            "uses_https": True,
        })
        self.assertNotIn("error", result)
        self.assertEqual(result.get("via"), "fallback")
        self.assertIn("message", result)
        # Verify the request was made with parsed method and URL
        call_args = mock_req.call_args
        self.assertEqual(call_args[1]["method"], "POST")
        self.assertIn("/login", call_args[1]["url"])


if __name__ == "__main__":
    unittest.main()
