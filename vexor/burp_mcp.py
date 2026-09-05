#!/usr/bin/env python3
"""
Burp MCP Client for ***REMOVED***

Connects to Burp Suite's MCP Server (SSE endpoint at http://127.0.0.1:9876)
to interact with Burp programmatically.

Features:
- Get proxy history
- Get sitemap
- Send to Scanner/Repeater/Intruder
- Get scan issues
- Perform active/passive scans

Requires: Burp Suite with MCP Server extension enabled

Usage:
    from burp_mcp import BurpMCP
    
    burp = BurpMCP()
    
    # Get proxy history
    history = burp.get_proxy_history()
    
    # Get scan issues
    issues = burp.get_scan_issues()
    
    # Send request to scanner
    burp.send_to_scanner(request_data)
"""

import json
import requests
from typing import Optional, List, Dict, Any
from dataclasses import dataclass

# Default Burp MCP SSE endpoint
BURP_MCP_URL = "http://127.0.0.1:9876"


@dataclass
class BurpRequest:
    """Represents a request from Burp proxy history."""
    id: int
    method: str
    url: str
    host: str
    path: str
    status_code: int
    request: str
    response: str
    timestamp: str = ""
    

@dataclass
class BurpIssue:
    """Represents a scan issue from Burp Scanner."""
    name: str
    severity: str
    confidence: str
    url: str
    description: str
    remediation: str = ""
    issue_type: str = ""


class BurpMCP:
    """
    Client for Burp Suite MCP Server.
    
    Connects to Burp's SSE MCP endpoint to:
    - Retrieve proxy history
    - Get sitemap entries
    - Access scanner issues
    - Send requests to Scanner/Repeater/Intruder
    """
    
    def __init__(self, base_url: str = BURP_MCP_URL):
        self.base_url = base_url.rstrip('/')
        self.session = requests.Session()
        self._connected = False
    
    def _call_tool(self, tool_name: str, arguments: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Call a Burp MCP tool.
        
        The MCP server exposes tools via POST to /mcp/tools/{tool_name}
        """
        url = f"{self.base_url}/mcp/tools/call"
        
        payload = {
            "name": tool_name,
            "arguments": arguments or {}
        }
        
        try:
            resp = self.session.post(
                url,
                json=payload,
                headers={"Content-Type": "application/json"},
                timeout=30
            )
            
            if resp.status_code == 200:
                return resp.json()
            else:
                return {"error": f"HTTP {resp.status_code}: {resp.text[:200]}"}
                
        except requests.exceptions.ConnectionError:
            return {"error": f"Cannot connect to Burp MCP at {self.base_url}. Is Burp running with MCP extension enabled?"}
        except Exception as e:
            return {"error": str(e)}
    
    def _list_tools(self) -> List[Dict[str, Any]]:
        """List available MCP tools from Burp."""
        url = f"{self.base_url}/mcp/tools/list"
        
        try:
            resp = self.session.get(url, timeout=10)
            if resp.status_code == 200:
                return resp.json().get("tools", [])
            return []
        except:
            return []
    
    # ========================================================================
    # Connection
    # ========================================================================
    
    def connect(self) -> bool:
        """Test connection to Burp MCP server."""
        try:
            resp = self.session.get(f"{self.base_url}/mcp/tools/list", timeout=5)
            self._connected = resp.status_code == 200
            return self._connected
        except:
            self._connected = False
            return False
    
    def is_connected(self) -> bool:
        """Check if connected to Burp."""
        return self._connected
    
    def get_status(self) -> Dict[str, Any]:
        """Get Burp MCP server status."""
        if not self.connect():
            return {
                "connected": False,
                "error": f"Cannot connect to {self.base_url}"
            }
        
        tools = self._list_tools()
        return {
            "connected": True,
            "url": self.base_url,
            "tools_available": len(tools),
            "tools": [t.get("name") for t in tools]
        }
    
    # ========================================================================
    # Proxy History
    # ========================================================================
    
    def get_proxy_history(
        self, 
        host_filter: str = None,
        limit: int = 100,
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        """
        Get requests from Burp proxy history.
        
        Args:
            host_filter: Filter by host (e.g., "example.com")
            limit: Max results
            offset: Pagination offset
            
        Returns:
            List of proxy history entries
        """
        args = {
            "limit": limit,
            "offset": offset
        }
        if host_filter:
            args["host"] = host_filter
        
        result = self._call_tool("proxy_history", args)
        
        if "error" in result:
            print(f"Burp MCP Error: {result['error']}")
            return []
        
        return result.get("history", result.get("content", []))
    
    def get_proxy_history_by_url(self, url_pattern: str) -> List[Dict[str, Any]]:
        """Get proxy history filtered by URL pattern."""
        args = {"urlPattern": url_pattern}
        result = self._call_tool("proxy_history", args)
        return result.get("history", result.get("content", []))
    
    # ========================================================================
    # Sitemap
    # ========================================================================
    
    def get_sitemap(self, host: str = None) -> List[Dict[str, Any]]:
        """
        Get sitemap entries from Burp.
        
        Args:
            host: Filter by host
            
        Returns:
            List of sitemap entries
        """
        args = {}
        if host:
            args["host"] = host
        
        result = self._call_tool("sitemap", args)
        return result.get("entries", result.get("content", []))
    
    # ========================================================================
    # Scanner
    # ========================================================================
    
    def get_scan_issues(
        self, 
        host: str = None,
        severity: str = None
    ) -> List[Dict[str, Any]]:
        """
        Get scan issues from Burp Scanner.
        
        Args:
            host: Filter by host
            severity: Filter by severity (High, Medium, Low, Info)
            
        Returns:
            List of scan issues
        """
        args = {}
        if host:
            args["host"] = host
        if severity:
            args["severity"] = severity
        
        result = self._call_tool("scan_issues", args)
        
        if "error" in result:
            print(f"Burp MCP Error: {result['error']}")
            return []
        
        return result.get("issues", result.get("content", []))
    
    def send_to_scanner(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        Send a request to Burp Scanner for active scanning.
        
        Args:
            request: Request dict with method, url, headers, body
            
        Returns:
            Scan result or error
        """
        return self._call_tool("active_scan", {"request": request})
    
    def passive_scan(self, request: Dict[str, Any], response: Dict[str, Any]) -> Dict[str, Any]:
        """Run passive scan on request/response pair."""
        return self._call_tool("passive_scan", {
            "request": request,
            "response": response
        })
    
    # ========================================================================
    # Repeater
    # ========================================================================
    
    def send_to_repeater(
        self, 
        request: str,
        host: str,
        port: int = 443,
        https: bool = True,
        tab_name: str = None
    ) -> Dict[str, Any]:
        """
        Send a request to Burp Repeater.
        
        Args:
            request: Raw HTTP request string
            host: Target host
            port: Target port
            https: Use HTTPS
            tab_name: Name for the Repeater tab
            
        Returns:
            Result or error
        """
        args = {
            "request": request,
            "host": host,
            "port": port,
            "useHttps": https
        }
        if tab_name:
            args["tabCaption"] = tab_name
        
        return self._call_tool("send_to_repeater", args)
    
    # ========================================================================
    # Intruder
    # ========================================================================
    
    def send_to_intruder(
        self,
        request: str,
        host: str,
        port: int = 443,
        https: bool = True,
        payload_positions: List[int] = None
    ) -> Dict[str, Any]:
        """
        Send a request to Burp Intruder.
        
        Args:
            request: Raw HTTP request string
            host: Target host
            port: Target port
            https: Use HTTPS
            payload_positions: List of positions for payloads
            
        Returns:
            Result or error
        """
        args = {
            "request": request,
            "host": host,
            "port": port,
            "useHttps": https
        }
        if payload_positions:
            args["payloadPositions"] = payload_positions
        
        return self._call_tool("send_to_intruder", args)
    
    # ========================================================================
    # Request/Response Utilities
    # ========================================================================
    
    def make_request(
        self,
        method: str,
        url: str,
        headers: Dict[str, str] = None,
        body: str = None
    ) -> Dict[str, Any]:
        """
        Make an HTTP request through Burp.
        
        The request will appear in Burp's proxy history.
        """
        args = {
            "method": method,
            "url": url,
            "headers": headers or {},
        }
        if body:
            args["body"] = body
        
        return self._call_tool("http_request", args)
    
    def get_response_for_request(self, request_id: int) -> Dict[str, Any]:
        """Get the response for a specific request ID from proxy history."""
        return self._call_tool("get_response", {"requestId": request_id})
    
    # ========================================================================
    # Scope
    # ========================================================================
    
    def add_to_scope(self, url: str) -> Dict[str, Any]:
        """Add a URL to Burp's target scope."""
        return self._call_tool("add_to_scope", {"url": url})
    
    def is_in_scope(self, url: str) -> bool:
        """Check if a URL is in Burp's target scope."""
        result = self._call_tool("is_in_scope", {"url": url})
        return result.get("inScope", False)
    
    # ========================================================================
    # Convenience Methods
    # ========================================================================
    
    def get_all_hosts(self) -> List[str]:
        """Get all unique hosts from proxy history."""
        history = self.get_proxy_history(limit=1000)
        hosts = set()
        for entry in history:
            host = entry.get("host") or entry.get("url", "").split("/")[2] if "://" in entry.get("url", "") else ""
            if host:
                hosts.add(host)
        return sorted(hosts)
    
    def search_history(self, query: str) -> List[Dict[str, Any]]:
        """Search proxy history by keyword."""
        result = self._call_tool("search_proxy_history", {"query": query})
        return result.get("results", [])
    
    def export_issues_markdown(self, host: str = None) -> str:
        """Export scan issues as markdown."""
        issues = self.get_scan_issues(host=host)
        
        if not issues:
            return "No issues found."
        
        lines = ["# Burp Scanner Issues\n"]
        
        # Group by severity
        by_severity = {"High": [], "Medium": [], "Low": [], "Information": []}
        for issue in issues:
            sev = issue.get("severity", "Information")
            if sev in by_severity:
                by_severity[sev].append(issue)
            else:
                by_severity["Information"].append(issue)
        
        for severity in ["High", "Medium", "Low", "Information"]:
            if by_severity[severity]:
                lines.append(f"\n## {severity} ({len(by_severity[severity])})\n")
                for issue in by_severity[severity]:
                    lines.append(f"### {issue.get('name', 'Unknown')}")
                    lines.append(f"**URL:** {issue.get('url', 'N/A')}")
                    lines.append(f"**Confidence:** {issue.get('confidence', 'N/A')}")
                    if issue.get('description'):
                        lines.append(f"\n{issue['description'][:500]}")
                    lines.append("")
        
        return "\n".join(lines)


# ============================================================================
# CLI for Testing
# ============================================================================

if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="Burp MCP Client")
    parser.add_argument("command", choices=["status", "history", "issues", "sitemap", "hosts"])
    parser.add_argument("--host", help="Filter by host")
    parser.add_argument("--url", default=BURP_MCP_URL, help="Burp MCP URL")
    parser.add_argument("--limit", type=int, default=20, help="Max results")
    
    args = parser.parse_args()
    
    burp = BurpMCP(args.url)
    
    if args.command == "status":
        status = burp.get_status()
        print(f"Connected: {status.get('connected')}")
        if status.get('connected'):
            print(f"URL: {status.get('url')}")
            print(f"Tools: {status.get('tools_available')}")
            for tool in status.get('tools', []):
                print(f"  - {tool}")
        else:
            print(f"Error: {status.get('error')}")
    
    elif args.command == "history":
        history = burp.get_proxy_history(host_filter=args.host, limit=args.limit)
        print(f"Proxy History ({len(history)} entries):\n")
        for entry in history[:args.limit]:
            method = entry.get('method', '?')
            url = entry.get('url', '?')[:60]
            status = entry.get('statusCode', '?')
            print(f"  [{status}] {method} {url}")
    
    elif args.command == "issues":
        issues = burp.get_scan_issues(host=args.host)
        print(f"Scan Issues ({len(issues)}):\n")
        for issue in issues:
            sev = issue.get('severity', '?')
            name = issue.get('name', '?')
            url = issue.get('url', '?')[:50]
            print(f"  [{sev}] {name}")
            print(f"         {url}\n")
    
    elif args.command == "sitemap":
        sitemap = burp.get_sitemap(host=args.host)
        print(f"Sitemap ({len(sitemap)} entries):\n")
        for entry in sitemap[:args.limit]:
            print(f"  {entry.get('url', '?')}")
    
    elif args.command == "hosts":
        hosts = burp.get_all_hosts()
        print(f"Hosts in proxy history ({len(hosts)}):\n")
        for host in hosts:
            print(f"  {host}")
