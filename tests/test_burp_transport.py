"""Tests for Burp MCP-over-SSE transport with fallback to requests lib.

Covers:
- _probe_burp detects SSE endpoint event via raw socket
- _send_request falls back to make_request when Burp is unavailable
- _send_via_burp returns None on socket failure (triggers fallback)
- burp_send_request tool parses raw HTTP and falls back correctly
"""
import json
import unittest
from unittest.mock import patch, MagicMock

from vexor.tools import ToolRegistry


class TestBurpProbe(unittest.TestCase):
    @patch("socket.create_connection")
    def test_probe_returns_false_on_connection_refused(self, mock_conn):
        mock_conn.side_effect = ConnectionRefusedError("refused")
        tr = ToolRegistry.__new__(ToolRegistry)
        tr._burp_url = "http://127.0.0.1:19876"  # unlikely port
        self.assertFalse(tr._probe_burp())

    @patch("socket.create_connection")
    def test_probe_returns_true_on_valid_sse(self, mock_conn):
        sock = MagicMock()
        sock.recv.return_value = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"
            b"event: endpoint\ndata: ?sessionId=abc-123\n\n"
        )
        mock_conn.return_value = sock
        tr = ToolRegistry.__new__(ToolRegistry)
        tr._burp_url = "http://127.0.0.1:9876"
        self.assertTrue(tr._probe_burp())

    @patch("socket.create_connection")
    def test_probe_returns_false_on_non_sse(self, mock_conn):
        sock = MagicMock()
        sock.recv.return_value = b"HTTP/1.1 200 OK\r\n\r\n{\"hello\":\"world\"}"
        mock_conn.return_value = sock
        tr = ToolRegistry.__new__(ToolRegistry)
        tr._burp_url = "http://127.0.0.1:9876"
        self.assertFalse(tr._probe_burp())


class TestSendRequest(unittest.TestCase):
    def test_fallback_when_burp_unavailable(self):
        """When _burp_available is False, _send_request delegates to make_request."""
        tr = ToolRegistry.__new__(ToolRegistry)
        tr._burp_url = "http://127.0.0.1:19876"
        tr._burp_available = False
        with patch("vexor.tools.make_request") as mock_req:
            mock_req.return_value = {"status": 200, "headers": {}, "body": "ok", "url": "https://app.test/"}
            result = tr._send_request("GET", "https://app.test/")
            self.assertEqual(result["status"], 200)
            mock_req.assert_called_once()

    @patch("socket.create_connection")
    def test_send_via_burp_returns_none_on_socket_error(self, mock_conn):
        """Socket failure in _send_via_burp returns None so caller falls back."""
        mock_conn.side_effect = ConnectionRefusedError("refused")
        tr = ToolRegistry.__new__(ToolRegistry)
        tr._burp_url = "http://127.0.0.1:9876"
        tr._burp_available = True
        result = tr._send_via_burp("GET", "https://app.test/api", {}, None, 5)
        self.assertIsNone(result)

    def test_send_request_falls_back_when_burp_returns_none(self):
        """_send_request falls back to make_request when _send_via_burp returns None."""
        tr = ToolRegistry.__new__(ToolRegistry)
        tr._burp_url = "http://127.0.0.1:9876"
        tr._burp_available = True
        with patch.object(tr, "_send_via_burp", return_value=None):
            with patch("vexor.tools.make_request") as mock_req:
                mock_req.return_value = {"status": 200, "headers": {}, "body": "fallback", "url": "https://app.test/"}
                result = tr._send_request("GET", "https://app.test/")
                self.assertEqual(result["status"], 200)
                self.assertEqual(result["body"], "fallback")


class TestBurpSendRequestFallback(unittest.TestCase):
    @patch("vexor.tools.make_request")
    def test_raw_request_parsed_and_sent_on_fallback(self, mock_req):
        """When Burp is unavailable, burp_send_request parses the raw HTTP and sends via requests."""
        mock_req.return_value = {"status": 200, "headers": {}, "body": "fallback-ok", "url": "https://app.test:443/login"}

        tr = ToolRegistry(config={})
        tr._burp_available = False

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
        call_args = mock_req.call_args
        self.assertEqual(call_args[1]["method"], "POST")
        self.assertIn("/login", call_args[1]["url"])


if __name__ == "__main__":
    unittest.main()
