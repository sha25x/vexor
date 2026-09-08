#!/usr/bin/env python3
"""
Vexor Tool System - Claude Tool Use Protocol Implementation

Implements the full tool system for the Vexor security agent:
- Tool dataclass with Bedrock Messages API format conversion
- Built-in security testing tools (bash, http_request, report_vulnerability, etc.)
- Tool registry and execution framework

Based on ***REMOVED*** TypeScript implementation, adapted for Python/Bedrock.

Usage:
    from tools import ToolRegistry, Tool
    
    registry = ToolRegistry(session=session, skill_loader=skill_loader)
    tools = registry.get_tools()
    
    # Execute a tool
    result = registry.execute_tool("bash", {"command": "nmap -sV target.com"})
"""

import json
import os
import re
import ssl
import subprocess
import urllib.request
import urllib.error
import urllib.parse
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any, Callable, Union
from enum import Enum

try:
    from .scope import ScopePolicy
except ImportError:
    from scope import ScopePolicy

try:
    from .findings import FindingStore, CandidateFinding, FindingStatus
except ImportError:
    try:
        from findings import FindingStore, CandidateFinding, FindingStatus
    except ImportError:
        FindingStore = None

try:
    from .credentials import CredentialStore, redact_dict
except ImportError:
    try:
        from credentials import CredentialStore, redact_dict
    except ImportError:
        CredentialStore = None
        redact_dict = None


# ============================================================================
# Tool Dataclass
# ============================================================================

@dataclass
class Tool:
    """
    Tool definition for Claude tool use.
    
    Matches the Bedrock Messages API tool format.
    """
    name: str
    description: str
    input_schema: Dict[str, Any]
    handler: Optional[Callable[[Dict[str, Any]], Any]] = None
    
    def to_bedrock_format(self) -> Dict[str, Any]:
        """Convert to Bedrock Messages API tool format."""
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema
        }


# ============================================================================
# Tool Descriptions (from ***REMOVED*** .txt files)
# ============================================================================

BASH_DESCRIPTION = """Execute a shell command on the system.

IMPORTANT: You have FULL access to run any command. Use this for:
- Security scanning (nmap, nikto, nuclei, sqlmap, etc.)
- Network reconnaissance (curl, wget, dig, whois)
- File operations (cat, grep, find, ls)
- System commands (ps, netstat, whoami)

Parameters:
- command: The shell command to execute
- timeout: Optional timeout in milliseconds (default: 120000, max: 300000)
- workdir: Working directory for the command (default: current directory)
- description: Brief description of what this command does (5-10 words)

The command runs in a bash shell. Output is captured and returned.
Long-running commands will be terminated after the timeout.

Examples:
- nmap -sV -p- target.com
- curl -X POST https://target/api -d '{"test": "value"}'
- sqlmap -u "https://target/page?id=1" --batch
- nikto -h https://target
"""

HTTP_REQUEST_DESCRIPTION = """Send an HTTP request to test an endpoint.

Use this for:
- Testing for vulnerabilities (SQLi, XSS, IDOR, etc.)
- Verifying authentication/authorization
- Exploring API endpoints
- Capturing baseline responses for comparison

Parameters:
- method: HTTP method (GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD)
- url: Full URL to request
- headers: Request headers as key-value pairs (optional)
- body: Request body for POST/PUT/PATCH (optional)
- credential_id: Credential ID to use for authentication headers (optional)
- follow_redirects: Whether to follow redirects (default: true)
- timeout: Request timeout in seconds (default: 30)

Returns the response status, headers, and body.
"""

REPORT_VULNERABILITY_DESCRIPTION = """Record a security vulnerability found during analysis.

You MUST evaluate severity like an experienced bug bounty triager — based on REAL attacker impact, not theoretical risk.

## Severity Assignment Rules

### CRITICAL — Immediate full compromise
- Unauthenticated Remote Code Execution (RCE)
- SQL injection leading to database dump with sensitive data
- Authentication bypass granting admin access
- SSRF reaching cloud metadata (169.254.169.254)

### HIGH — Significant impact, exploitable
- Stored XSS stealing session cookies
- IDOR allowing read/write of other users' sensitive data
- Exploitable SQL injection (limited scope)
- Privilege escalation from user to admin
- JWT algorithm confusion attacks

### MEDIUM — Moderate impact, conditional
- Reflected XSS requiring user interaction
- CSRF on state-changing actions
- IDOR on semi-sensitive data
- Open redirect that can be chained

### LOW — Minor impact, hardening issue
- Missing security headers
- CORS misconfiguration (no sensitive data)
- Username enumeration
- Cookie without Secure/HttpOnly flag

### INFO — Informational, no direct impact
- Server version disclosure
- Missing best practices on static content

## 3-Gate Confirmation Protocol (MANDATORY)

Before reporting, you MUST complete:
1. **Gate 1 — Baseline**: Execute request with benign parameter. Capture response.
2. **Gate 2 — Exploit**: Execute the attack payload. Capture response.
3. **Gate 3 — Diff**: Compare baseline vs exploit. A valid finding requires MEASURABLE difference.

If diff is "both return 200" or "both return same error" — do NOT report.

Include baseline request/response, exploit request/response, and diff in the `poc` field.
"""

WEB_SESSION_CONTEXT_DESCRIPTION = """Get the current web application context for this session.

Returns discovered information about:
- Credentials: Authentication tokens and their claims
- Roles: User roles and hierarchy
- Objects: Data entities and their fields
- Functions: Endpoint-to-function mappings
- Vulnerabilities: Last 30 reported findings (check before reporting to avoid duplicates)
- Requests: Analyzed endpoints summary (optional)

Use this to understand the application architecture before planning tests.
"""

SKILL_DESCRIPTION = """Manage and load specialized security skills with context-efficient lazy loading.

Actions:
  load    - Load a skill into context (requires skill name)
  unload  - Remove a skill from context to free tokens
  search  - Search skills by keyword, tech stack, CWE, or category
  chain   - Analyze current findings for kill chain opportunities
  suggest - Get next-step skill suggestions based on findings
  list    - Show all available skills or currently loaded skills

7,600+ skills available from OWASP WSTG, CIS Benchmarks, NIST, MITRE ATT&CK.

Use "search" to find relevant skills for your current test.
Examples:
- search query="sql injection"
- search cwe="CWE-89"
- search tech=["nodejs", "express"]
- search category="input-validation"
- load name="wstg-inpv-05-sql-injection"
- chain findings=[{"skill_id": "wstg-inpv-05", "severity": "high"}]
- suggest findings=[{"skill_id": "wstg-inpv-05", "cwe_id": "CWE-89"}]
"""

WEBFETCH_DESCRIPTION = """Fetch content from a URL.

Use this to:
- Read documentation
- Fetch API responses
- Get web page content

Parameters:
- url: The URL to fetch (must start with http:// or https://)
- format: Output format - "text", "markdown", or "html" (default: markdown)
- timeout: Request timeout in seconds (default: 30, max: 120)

Returns the content in the requested format. HTML is converted to markdown by default.
"""

MEMORY_DESCRIPTION = """Store and retrieve information in session memory.

Actions:
- write: Store information with a key
- read: Retrieve information by key
- search: Search memory by query
- list: List all memory keys

Use this to remember important findings, patterns, or context across the conversation.
"""

WEB_GET_REQUEST_DETAIL_DESCRIPTION = """Get detailed information for a specific HTTP request by ID.

Returns the full HTTP request including headers, body, and response data for a single endpoint.

Use this when you need to examine a specific request in detail (e.g., to analyze parameters for testing).
Set include_ui_context to true to also get UI form context (field names, types, hidden params) — useful for mass assignment and injection testing.
For overview of all requests, use web_get_session_context with include: ["requests"]."""

WEB_GET_VULNERABILITIES_DESCRIPTION = """Get vulnerabilities reported in this session.

Returns the last 30 vulnerabilities by default. Use this to:
- Check existing findings before reporting a new vulnerability (avoid duplicates)
- Review current session findings by severity or status

Always call this (or web_get_session_context) before calling report_vulnerability."""

WEB_GET_VULN_DETAIL_DESCRIPTION = """Get full details for one or more reported vulnerabilities by ID.

Use this after web_get_vulnerabilities to inspect specific findings in full detail,
including PoC, steps to reproduce, business impact, and recommendation.

Maximum 10 IDs per call."""

WEB_UPDATE_CREDENTIAL_CLAIMS_DESCRIPTION = """Link an existing credential to a discovered role.

IMPORTANT: You CANNOT create new credentials. Credentials are managed by the browser extension only.

Use this tool when:
- You identify the role associated with a credential (from JWT claims, response data, etc.)
- You want to link a credential to a discovered role

The credential MUST already exist in the session (created by the browser extension).
If the credential_id is not found or belongs to a different session, the operation will fail."""

BURP_IMPORT_DESCRIPTION = """Import HTTP requests from Burp Suite proxy history into the current session for vulnerability analysis.

Requires a Burp Suite MCP server or REST API to be connected. Reads intercepted proxy history and feeds each request into the ingest pipeline for automatic analysis by the proxy-analyzer and vulnerability testers.

Use this instead of manual request capture — Burp Suite acts as the traffic source. The user browses the target through Burp's proxy, and this tool imports what was captured.

Optionally filter by regex to scope the import to specific hosts or paths."""

BURP_SEND_REQUEST_DESCRIPTION = """Send an HTTP request through Burp Suite and return the response.

Requires Burp Suite to be connected. The request is logged in Burp's proxy history for manual inspection by the pentester. Prefer this over bash/curl when Burp is available."""


# ============================================================================
# Tool Registry
# ============================================================================

class ToolRegistry:
    """
    Registry of available tools for the security agent.
    
    Provides:
    - Tool definitions for Claude tool_use
    - Tool execution with handlers
    - Session and skill loader integration
    """
    
    def __init__(self, session=None, skill_loader=None, config=None, scope_policy=None, budget=None,
                 finding_store=None, credential_store=None):
        self.session = session
        self.skill_loader = skill_loader
        self.config = config or {}
        self.scope_policy = scope_policy  # ScopePolicy instance, None = no enforcement
        self.budget = budget  # ExecutionBudget instance, None = no enforcement
        self.finding_store = finding_store  # FindingStore instance, None = legacy mode
        self.credential_store = credential_store  # CredentialStore instance, None = no redaction
        
        # Audit log for scope denials and budget events
        self.audit_log: List[Dict[str, Any]] = []
        
        # Loaded skills context
        self._loaded_skills: Dict[str, str] = {}
        
        # Memory store
        self._memory: Dict[str, Any] = {}
        
        # Build tools
        self._tools = self._build_tools()
    
    def _check_scope(self, url: str, operation: str) -> Optional[Dict[str, Any]]:
        """Check URL against scope policy. Returns error dict if blocked, None if allowed."""
        if not self.scope_policy:
            return None
        decision = self.scope_policy.validate_url(url)
        if not decision.allowed:
            event = {"operation": operation, "host": decision.host, "reason": decision.reason, "url": url}
            self.audit_log.append(event)
            return {"error": f"SCOPE BLOCKED: {decision.reason}", "host": decision.host, "url": url}
        return None
    
    def _check_http_budget(self, operation: str) -> Optional[Dict[str, Any]]:
        """Consume an HTTP request from the budget. Returns error dict if exhausted."""
        if not self.budget:
            return None
        try:
            self.budget.consume_http_request()
        except Exception:
            return {"error": "BUDGET EXHAUSTED: HTTP request limit reached", "operation": operation}
        return None
    
    def get_tools(self) -> List[Tool]:
        """Get all available tools."""
        return list(self._tools.values())
    
    def get_tool(self, name: str) -> Optional[Tool]:
        """Get a specific tool by name."""
        return self._tools.get(name)
    
    def get_tools_for_bedrock(self) -> List[Dict[str, Any]]:
        """Get tools in Bedrock Messages API format."""
        return [t.to_bedrock_format() for t in self._tools.values()]
    
    def execute_tool(self, name: str, params: Dict[str, Any]) -> Any:
        """Execute a tool by name with given parameters."""
        tool = self._tools.get(name)
        if not tool:
            raise ValueError(f"Unknown tool: {name}")
        if not tool.handler:
            raise ValueError(f"Tool {name} has no handler")
        result = tool.handler(params)
        # Redact secrets from tool output before returning to LLM context
        if self.credential_store and redact_dict and isinstance(result, dict):
            result = redact_dict(result, self.credential_store)
        return result
    
    def _build_tools(self) -> Dict[str, Tool]:
        """Build all available tools."""
        tools = {}
        
        # Core tools
        tools["bash"] = self._build_bash_tool()
        tools["http_request"] = self._build_http_request_tool()
        # If FindingStore is wired, replace direct vuln reporting with candidate-only tool
        if self.finding_store:
            tools["log_candidate_finding"] = self._build_log_candidate_finding_tool()
        else:
            tools["report_vulnerability"] = self._build_report_vulnerability_tool()
        tools["web_get_session_context"] = self._build_session_context_tool()
        tools["webfetch"] = self._build_webfetch_tool()
        
        # Web architecture tools
        tools["web_write_role"] = self._build_web_write_role_tool()
        tools["web_write_object"] = self._build_web_write_object_tool()
        tools["web_write_object_value"] = self._build_web_write_object_value_tool()
        tools["web_write_function"] = self._build_web_write_function_tool()
        tools["web_add_credential"] = self._build_web_add_credential_tool()
        
        # Skill tools
        if self.skill_loader:
            tools["skill"] = self._build_skill_tool()
        
        # Memory tools
        tools["memory_write"] = self._build_memory_write_tool()
        tools["memory_read"] = self._build_memory_read_tool()
        tools["memory_search"] = self._build_memory_search_tool()
        tools["memory_list"] = self._build_memory_list_tool()
        
        # VulnTester dispatch tool (orchestrates specialized security testers)
        tools["dispatch_testers"] = self._build_dispatch_testers_tool()
        
        # Additional web tools from ***REMOVED***
        tools["web_get_request_detail"] = self._build_web_get_request_detail_tool()
        tools["web_get_vulnerabilities"] = self._build_web_get_vulnerabilities_tool()
        tools["web_get_vuln_detail"] = self._build_web_get_vuln_detail_tool()
        tools["web_update_credential_claims"] = self._build_web_update_credential_claims_tool()
        
        # Burp Suite integration tools
        tools["burp_import_history"] = self._build_burp_import_tool()
        tools["burp_send_request"] = self._build_burp_send_request_tool()
        
        # Strategic brain tool - threat modeling and engagement planning
        tools["think"] = self._build_think_tool()
        
        # Parallel recon tool - runs multiple recon tasks simultaneously
        tools["parallel_recon"] = self._build_parallel_recon_tool()
        
        # Spawn parallel sub-agents tool
        tools["spawn_parallel_agents"] = self._build_spawn_parallel_agents_tool()
        
        # Report generation tool
        tools["generate_report"] = self._build_generate_report_tool()
        
        # Log potential finding for Assessor review (legacy path when no FindingStore)
        if not self.finding_store:
            tools["log_potential_finding"] = self._build_log_potential_finding_tool()
        
        # Log test case for tracking
        tools["log_test_case"] = self._build_log_test_case_tool()
        
        # Web search tool - search the internet for security research, CVEs, exploit techniques
        tools["web_search"] = self._build_web_search_tool()
        
        # Browser automation tools for DPoP/SSO testing
        tools["browser_launch"] = self._build_browser_launch_tool()
        tools["browser_navigate"] = self._build_browser_navigate_tool()
        tools["browser_auth"] = self._build_browser_auth_tool()
        tools["browser_dpop_sign"] = self._build_browser_dpop_sign_tool()
        tools["browser_storage"] = self._build_browser_storage_tool()
        tools["browser_execute"] = self._build_browser_execute_tool()
        tools["browser_close"] = self._build_browser_close_tool()
        
        # Browser interaction tools for app testing
        tools["browser_click"] = self._build_browser_click_tool()
        tools["browser_fill"] = self._build_browser_fill_tool()
        tools["browser_type"] = self._build_browser_type_tool()
        tools["browser_press"] = self._build_browser_press_tool()
        tools["browser_content"] = self._build_browser_content_tool()
        tools["browser_screenshot"] = self._build_browser_screenshot_tool()
        tools["browser_wait"] = self._build_browser_wait_tool()
        
        return tools
    
    # ========================================================================
    # Bash Tool
    # ========================================================================
    
    def _build_bash_tool(self) -> Tool:
        """Build the bash/exec_command tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            command = params.get("command", "")
            timeout_ms = params.get("timeout", 120000)
            workdir = params.get("workdir", os.getcwd())
            description = params.get("description", "Execute command")
            
            if not command:
                return {"error": "No command provided", "exit_code": 1}
            
            timeout_sec = min(timeout_ms / 1000, 300)  # Max 5 minutes
            
            # Worker isolation: route through Docker worker when enabled
            use_worker = self.config.get("use_worker", False)
            if use_worker:
                try:
                    from worker import run_in_worker
                except ImportError:
                    from vexor.worker import run_in_worker
                
                worker_env = {}
                # Pass only credential env vars if credential_store is configured
                if self.credential_store:
                    for cid in self.credential_store.list_ids():
                        ref = self.credential_store.get(cid)
                        if ref and ref.env_var and os.environ.get(ref.env_var):
                            worker_env[ref.env_var] = os.environ[ref.env_var]
                
                result = run_in_worker(
                    command,
                    timeout=int(timeout_sec),
                    env=worker_env if worker_env else None,
                )
                output = result.stdout
                if result.stderr:
                    output += "\n" + result.stderr if output else result.stderr
                return {
                    "output": output or "(no output)",
                    "exit_code": result.exit_code,
                    "description": description,
                    "worker_id": result.action_id,
                    "timed_out": result.timed_out,
                }
            
            # Host fallback: direct execution (legacy / operator-directed)
            try:
                result = subprocess.run(
                    command,
                    shell=True,
                    capture_output=True,
                    text=True,
                    timeout=timeout_sec,
                    cwd=workdir,
                    env={**os.environ}
                )
                
                output = result.stdout
                if result.stderr:
                    output += "\n" + result.stderr if output else result.stderr
                
                # Truncate very long output
                if len(output) > 50000:
                    output = output[:50000] + f"\n\n... (truncated, {len(output)} total chars)"
                
                return {
                    "output": output or "(no output)",
                    "exit_code": result.returncode,
                    "description": description
                }
                
            except subprocess.TimeoutExpired:
                return {
                    "output": f"Command timed out after {timeout_sec}s",
                    "exit_code": -1,
                    "timed_out": True
                }
            except Exception as e:
                return {
                    "output": f"Error: {str(e)}",
                    "exit_code": -1,
                    "error": str(e)
                }
        
        return Tool(
            name="bash",
            description=BASH_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "The shell command to execute"
                    },
                    "timeout": {
                        "type": "number",
                        "description": "Timeout in milliseconds (default: 120000, max: 300000)"
                    },
                    "workdir": {
                        "type": "string",
                        "description": "Working directory for the command"
                    },
                    "description": {
                        "type": "string",
                        "description": "Brief description of what this command does"
                    }
                },
                "required": ["command", "description"]
            },
            handler=handler
        )
    
    # ========================================================================
    # HTTP Request Tool
    # ========================================================================
    
    def _build_http_request_tool(self) -> Tool:
        """Build the HTTP request tool with credential support."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            method = params.get("method", "GET").upper()
            url = params.get("url", "")
            headers = params.get("headers", {})
            body = params.get("body")
            credential_id = params.get("credential_id")
            follow_redirects = params.get("follow_redirects", True)
            timeout = params.get("timeout", 30)
            
            if not url:
                return {"error": "No URL provided"}
            
            # Scope check before any transport
            scope_err = self._check_scope(url, "http_request")
            if scope_err:
                return scope_err
            
            # Budget check before any transport
            budget_err = self._check_http_budget("http_request")
            if budget_err:
                return budget_err
            
            # Merge credential headers
            final_headers = dict(headers)
            if credential_id:
                # MVP path: resolve from CredentialStore (env-var based, no plaintext in session)
                if self.credential_store:
                    try:
                        cred_headers = self.credential_store.resolve_headers(credential_id)
                        final_headers.update(cred_headers)
                    except RuntimeError:
                        pass  # env var not set — proceed without auth
                # Legacy path: resolve from session
                elif self.session:
                    cred = self.session.get_credential(credential_id)
                    if cred:
                        final_headers.update(cred.headers)
            
            # Build request
            data = body.encode() if body else None
            req = urllib.request.Request(
                url,
                data=data,
                headers=final_headers,
                method=method
            )
            
            # SSL context (allow self-signed for testing)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            
            try:
                # Always use scope-aware redirect handler when policy is active
                if self.scope_policy:
                    redirect_handler = ScopeAwareRedirectHandler(self.scope_policy, self.audit_log)
                    opener = urllib.request.build_opener(
                        urllib.request.HTTPSHandler(context=ctx),
                        redirect_handler if follow_redirects else NoRedirectHandler()
                    )
                elif follow_redirects:
                    opener = urllib.request.build_opener(
                        urllib.request.HTTPSHandler(context=ctx)
                    )
                else:
                    opener = urllib.request.build_opener(
                        urllib.request.HTTPSHandler(context=ctx),
                        NoRedirectHandler()
                    )
                
                with opener.open(req, timeout=timeout) as response:
                    response_body = response.read().decode('utf-8', errors='ignore')
                    
                    # Truncate large responses
                    if len(response_body) > 20000:
                        response_body = response_body[:20000] + "\n... (truncated)"
                    
                    return {
                        "status": response.status,
                        "headers": dict(response.headers),
                        "body": response_body,
                        "url": response.url
                    }
                    
            except urllib.error.HTTPError as e:
                error_body = ""
                try:
                    error_body = e.read().decode('utf-8', errors='ignore')
                except:
                    pass
                
                return {
                    "status": e.code,
                    "headers": dict(e.headers) if e.headers else {},
                    "body": error_body,
                    "url": url,
                    "error": str(e)
                }
            except Exception as e:
                return {
                    "status": 0,
                    "error": str(e),
                    "url": url
                }
        
        return Tool(
            name="http_request",
            description=HTTP_REQUEST_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "method": {
                        "type": "string",
                        "enum": ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"],
                        "description": "HTTP method"
                    },
                    "url": {
                        "type": "string",
                        "description": "Full URL to request"
                    },
                    "headers": {
                        "type": "object",
                        "description": "Request headers as key-value pairs"
                    },
                    "body": {
                        "type": "string",
                        "description": "Request body for POST/PUT/PATCH"
                    },
                    "credential_id": {
                        "type": "string",
                        "description": "Credential ID to use for authentication"
                    },
                    "follow_redirects": {
                        "type": "boolean",
                        "description": "Whether to follow redirects (default: true)"
                    },
                    "timeout": {
                        "type": "number",
                        "description": "Request timeout in seconds (default: 30)"
                    }
                },
                "required": ["method", "url"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Report Vulnerability Tool
    # ========================================================================
    
    def _build_report_vulnerability_tool(self) -> Tool:
        """Build the vulnerability reporting tool with 3-gate protocol."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.session:
                return {"error": "No active session"}
            
            # Validate required fields
            if not params.get("title"):
                return {"error": "Title is required"}
            if not params.get("severity"):
                return {"error": "Severity is required"}
            if not params.get("description"):
                return {"error": "Description is required"}
            
            # Add vulnerability (with dedup)
            result = self.session.add_vulnerability({
                "severity": params.get("severity"),
                "title": params.get("title"),
                "description": params.get("description"),
                "cwe_id": params.get("cwe_id"),
                "endpoint": params.get("endpoint"),
                "attack_vector": params.get("attack_vector"),
                "file": params.get("file"),
                "line_start": params.get("line_start"),
                "line_end": params.get("line_end"),
                "steps_to_reproduce": params.get("steps_to_reproduce"),
                "business_impact": params.get("business_impact"),
                "recommendation": params.get("recommendation"),
                "poc": params.get("poc"),
                "status": params.get("status", "open")
            })
            
            if result.get("duplicate"):
                return {
                    "duplicate": True,
                    "message": f"Duplicate detected: this finding already exists as {result.get('existing_id')}. Not recorded again.",
                    "existing_id": result.get("existing_id")
                }
            
            return {
                "recorded": True,
                "id": result.get("id"),
                "severity": result.get("severity"),
                "title": result.get("title"),
                "message": f"Vulnerability recorded: [{result.get('severity').upper()}] {result.get('title')}"
            }
        
        return Tool(
            name="report_vulnerability",
            description=REPORT_VULNERABILITY_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"],
                        "description": "Severity rating based on real impact"
                    },
                    "title": {
                        "type": "string",
                        "description": "Short, specific title including affected endpoint"
                    },
                    "description": {
                        "type": "string",
                        "description": "Detailed description of the vulnerability"
                    },
                    "cwe_id": {
                        "type": "string",
                        "description": "CWE ID if applicable (e.g., CWE-89)"
                    },
                    "endpoint": {
                        "type": "string",
                        "description": "Normalized endpoint path (e.g., GET /api/users/{id})"
                    },
                    "attack_vector": {
                        "type": "string",
                        "enum": ["path_parameter", "query_param", "request_body", "header", "cookie", "other"],
                        "description": "Where in the request the vulnerability was exploited"
                    },
                    "file": {
                        "type": "string",
                        "description": "Path to the affected file (for code vulns)"
                    },
                    "line_start": {
                        "type": "integer",
                        "description": "Start line number"
                    },
                    "line_end": {
                        "type": "integer",
                        "description": "End line number"
                    },
                    "steps_to_reproduce": {
                        "type": "string",
                        "description": "Numbered steps to reproduce"
                    },
                    "business_impact": {
                        "type": "string",
                        "description": "Real impact on the business"
                    },
                    "recommendation": {
                        "type": "string",
                        "description": "Specific fix recommendation"
                    },
                    "poc": {
                        "type": "string",
                        "description": "Proof of concept: (1) baseline request/response, (2) exploit request/response, (3) diff"
                    },
                    "status": {
                        "type": "string",
                        "enum": ["open", "fixed", "ignored"],
                        "description": "Status (default: open)"
                    }
                },
                "required": ["severity", "title", "description"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Candidate Finding Tool (MVP Gate 3)
    # ========================================================================
    
    def _build_log_candidate_finding_tool(self) -> Tool:
        """Build the evidence-backed candidate finding tool.
        
        The LLM can ONLY create candidate findings. It cannot confirm them.
        Confirmation requires explicit operator action via /confirm <id>.
        """
        
        LOG_CANDIDATE_DESC = """Log a candidate security finding with evidence.

You MUST provide:
- title, severity_estimate, endpoint, attack_vector
- baseline_receipt_id: ID of the normal/baseline HTTP receipt
- test_receipt_id: ID of the exploit/test HTTP receipt
- baseline_excerpt: relevant part of baseline response
- test_excerpt: relevant part of test response
- observable_difference: what changed between baseline and test
- replay_request: dict with method, url, headers, body for replay
- credential_id: reference ID (NOT the secret itself)

The finding is created as a CANDIDATE. Only the operator can confirm or dismiss it.
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.finding_store:
                return {"error": "FindingStore not configured"}
            try:
                finding = self.finding_store.log_candidate(params)
                return {
                    "logged": True,
                    "id": finding.id,
                    "status": finding.status.value,
                    "title": finding.title,
                    "message": f"Candidate logged: [{finding.severity_estimate}] {finding.title}. Awaiting operator review."
                }
            except ValueError as e:
                return {"error": f"Candidate rejected: {e}"}
        
        return Tool(
            name="log_candidate_finding",
            description=LOG_CANDIDATE_DESC,
            input_schema={
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Short, specific title"},
                    "severity_estimate": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"],
                        "description": "Estimated severity"
                    },
                    "endpoint": {"type": "string", "description": "Affected endpoint"},
                    "attack_vector": {"type": "string", "description": "Attack vector used"},
                    "baseline_receipt_id": {"type": "string", "description": "Receipt ID of baseline request"},
                    "test_receipt_id": {"type": "string", "description": "Receipt ID of test/exploit request"},
                    "baseline_excerpt": {"type": "string", "description": "Relevant excerpt from baseline response"},
                    "test_excerpt": {"type": "string", "description": "Relevant excerpt from test response"},
                    "observable_difference": {"type": "string", "description": "What changed between baseline and test"},
                    "replay_request": {
                        "type": "object",
                        "description": "Replay data: {method, url, headers, body}. Use credential_id, NOT secret values."
                    },
                    "credential_id": {"type": "string", "description": "Credential reference ID (not the secret)"},
                    "task_id": {"type": "string", "description": "Task/subtask ID"}
                },
                "required": ["title", "severity_estimate", "endpoint", "attack_vector",
                             "baseline_receipt_id", "test_receipt_id",
                             "baseline_excerpt", "test_excerpt", "observable_difference",
                             "replay_request"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Web Session Context Tool
    # ========================================================================
    
    def _build_session_context_tool(self) -> Tool:
        """Build the session context retrieval tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.session:
                return {
                    "status": "no_session",
                    "error": "No active session",
                    "action_required": "Session will be auto-created on first command. Proceed with your testing."
                }
            
            include = params.get("include", [
                "credentials", "roles", "objects", "functions", "vulnerabilities"
            ])
            
            context = {}
            
            if "credentials" in include:
                creds = list(self.session.credentials.values())
                context["credentials"] = {
                    "count": len(creds),
                    "items": [
                        {
                            "id": c.id,
                            "label": c.label,
                            "headers": list(c.headers.keys()),
                            "role_id": c.role_id
                        }
                        for c in creds
                    ]
                }
            
            if "roles" in include:
                roles = list(self.session.roles.values())
                context["roles"] = {
                    "count": len(roles),
                    "items": [
                        {"id": r.id, "name": r.name, "level": r.level}
                        for r in roles
                    ]
                }
            
            if "objects" in include:
                objs = list(self.session.objects.values())
                context["objects"] = {
                    "count": len(objs),
                    "items": [
                        {
                            "id": o.id,
                            "name": o.name,
                            "fields": o.fields,
                            "sensitive_fields": o.sensitive_fields
                        }
                        for o in objs
                    ]
                }
            
            if "functions" in include:
                funcs = list(self.session.functions.values())
                context["functions"] = {
                    "count": len(funcs),
                    "items": [
                        {
                            "id": f.id,
                            "endpoint": f.endpoint,
                            "method": f.method,
                            "action_type": f.action_type
                        }
                        for f in funcs
                    ]
                }
            
            if "vulnerabilities" in include:
                vulns = self.session.get_vulnerabilities()
                last_30 = vulns[:30]
                context["vulnerabilities"] = {
                    "count": len(vulns),
                    "items": [
                        {
                            "id": v.id,
                            "severity": v.severity,
                            "title": v.title,
                            "endpoint": v.endpoint,
                            "status": v.status
                        }
                        for v in last_30
                    ]
                }
            
            if "requests" in include:
                reqs = list(self.session.requests.values())
                context["requests"] = {
                    "count": len(reqs),
                    "items": [
                        {
                            "id": r.id,
                            "method": r.method,
                            "path": r.normalized_path,
                            "status": r.response_status
                        }
                        for r in reqs[:50]
                    ]
                }
            
            # Build summary
            total_creds = len(self.session.credentials)
            total_roles = len(self.session.roles)
            total_objects = len(self.session.objects)
            total_functions = len(self.session.functions)
            total_vulns = len(self.session.vulnerabilities)
            total_reqs = len(self.session.requests)
            
            context["summary"] = {
                "total_credentials": total_creds,
                "total_roles": total_roles,
                "total_objects": total_objects,
                "total_functions": total_functions,
                "total_vulnerabilities": total_vulns,
                "total_requests": total_reqs
            }
            
            # Check if session is empty (no data discovered yet)
            is_empty = (total_creds + total_roles + total_objects + 
                       total_functions + total_vulns + total_reqs) == 0
            
            if is_empty:
                context["status"] = "session_empty"
                context["guidance"] = (
                    "Session exists but no data discovered yet. "
                    "DO NOT call this tool again expecting data to appear. "
                    "START RECONNAISSANCE: Use bash for nmap/dig/whois/subfinder, "
                    "http_request to probe endpoints, or webfetch to read docs. "
                    "Data will populate as you discover credentials, roles, objects, and vulnerabilities."
                )
            else:
                context["status"] = "session_active"
            
            return context
        
        return Tool(
            name="web_get_session_context",
            description=WEB_SESSION_CONTEXT_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "include": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["credentials", "roles", "objects", "functions", "vulnerabilities", "requests"]
                        },
                        "description": "Sections to include (default: all except requests)"
                    }
                }
            },
            handler=handler
        )
    
    # ========================================================================
    # Web Architecture Tools
    # ========================================================================
    
    def _build_web_write_role_tool(self) -> Tool:
        """Build tool for recording discovered roles."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.session:
                return {"error": "No active session"}
            
            role = self.session.add_role({
                "name": params.get("name"),
                "level": params.get("level"),
                "permissions": params.get("permissions", [])
            })
            
            return {"recorded": True, "id": role.id, "name": role.name}
        
        return Tool(
            name="web_write_role",
            description="Record a discovered user role in the application.",
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Role name (e.g., admin, user, guest)"},
                    "level": {"type": "integer", "description": "Privilege level (higher = more access)"},
                    "permissions": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of permissions"
                    }
                },
                "required": ["name"]
            },
            handler=handler
        )
    
    def _build_web_write_object_tool(self) -> Tool:
        """Build tool for recording discovered data objects."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.session:
                return {"error": "No active session"}
            
            obj = self.session.add_object({
                "name": params.get("name"),
                "fields": params.get("fields", []),
                "sensitive_fields": params.get("sensitive_fields", [])
            })
            
            return {"recorded": True, "id": obj.id, "name": obj.name}
        
        return Tool(
            name="web_write_object",
            description="Record a discovered data entity/object in the application.",
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Object name (e.g., User, Order, Product)"},
                    "fields": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of fields"
                    },
                    "sensitive_fields": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Fields containing sensitive data (e.g., password, ssn, credit_card)"
                    }
                },
                "required": ["name"]
            },
            handler=handler
        )
    
    def _build_web_write_object_value_tool(self) -> Tool:
        """Build tool for recording object ID values for IDOR testing."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.session:
                return {"error": "No active session"}
            
            val = self.session.add_object_value({
                "object_id": params.get("object_id"),
                "field": params.get("field", "id"),
                "value": params.get("value"),
                "credential_id": params.get("credential_id")
            })
            
            return {"recorded": True, "id": val.id}
        
        return Tool(
            name="web_write_object_value",
            description="Record a discovered object ID value for IDOR testing.",
            input_schema={
                "type": "object",
                "properties": {
                    "object_id": {"type": "string", "description": "Object type this value belongs to"},
                    "field": {"type": "string", "description": "Field name (e.g., id, user_id)"},
                    "value": {"type": "string", "description": "The actual value discovered"},
                    "credential_id": {"type": "string", "description": "Credential that owns this value"}
                },
                "required": ["object_id", "field", "value", "credential_id"]
            },
            handler=handler
        )
    
    def _build_web_write_function_tool(self) -> Tool:
        """Build tool for recording discovered endpoint functions."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.session:
                return {"error": "No active session"}
            
            func = self.session.add_function({
                "endpoint": params.get("endpoint"),
                "method": params.get("method"),
                "action_type": params.get("action_type"),
                "description": params.get("description")
            })
            
            return {"recorded": True, "id": func.id}
        
        return Tool(
            name="web_write_function",
            description="Record what an endpoint does (CRUD action).",
            input_schema={
                "type": "object",
                "properties": {
                    "endpoint": {"type": "string", "description": "Normalized endpoint path (e.g., /api/users/{id})"},
                    "method": {"type": "string", "description": "HTTP method"},
                    "action_type": {
                        "type": "string",
                        "enum": ["create", "read", "update", "delete"],
                        "description": "What this endpoint does"
                    },
                    "description": {"type": "string", "description": "Human-readable description"}
                },
                "required": ["endpoint", "method", "action_type"]
            },
            handler=handler
        )
    
    def _build_web_add_credential_tool(self) -> Tool:
        """Build tool for adding credentials."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.session:
                return {"error": "No active session"}
            
            cred = self.session.add_credential({
                "label": params.get("label"),
                "headers": params.get("headers", {}),
                "role_id": params.get("role_id")
            })
            
            return {"recorded": True, "id": cred.id, "label": cred.label}
        
        return Tool(
            name="web_add_credential",
            description="Add a credential for testing (e.g., from captured auth headers).",
            input_schema={
                "type": "object",
                "properties": {
                    "label": {"type": "string", "description": "Human-readable label (e.g., admin-user, guest)"},
                    "headers": {
                        "type": "object",
                        "description": "Auth headers as key-value pairs (e.g., {\"Authorization\": \"Bearer xxx\"})"
                    },
                    "role_id": {"type": "string", "description": "Link to a discovered role"}
                },
                "required": ["label", "headers"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Webfetch Tool
    # ========================================================================
    
    def _build_webfetch_tool(self) -> Tool:
        """Build the web fetch tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            url = params.get("url", "")
            format_type = params.get("format", "markdown")
            timeout = min(params.get("timeout", 30), 120)
            
            if not url.startswith("http://") and not url.startswith("https://"):
                return {"error": "URL must start with http:// or https://"}
            
            # Scope check before any transport
            scope_err = self._check_scope(url, "webfetch")
            if scope_err:
                return scope_err
            
            # Budget check before any transport
            budget_err = self._check_http_budget("webfetch")
            if budget_err:
                return budget_err
            
            headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
            }
            
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            
            try:
                req = urllib.request.Request(url, headers=headers)
                opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
                
                with opener.open(req, timeout=timeout) as response:
                    content = response.read().decode('utf-8', errors='ignore')
                    content_type = response.headers.get('content-type', '')
                    
                    # Truncate large content
                    if len(content) > 100000:
                        content = content[:100000] + "\n... (truncated)"
                    
                    # Convert HTML to text if requested
                    if format_type in ["text", "markdown"] and "text/html" in content_type:
                        content = _html_to_text(content)
                    
                    return {
                        "content": content,
                        "url": response.url,
                        "content_type": content_type,
                        "status": response.status
                    }
                    
            except Exception as e:
                return {"error": str(e), "url": url}
        
        return Tool(
            name="webfetch",
            description=WEBFETCH_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL to fetch"},
                    "format": {
                        "type": "string",
                        "enum": ["text", "markdown", "html"],
                        "description": "Output format (default: markdown)"
                    },
                    "timeout": {"type": "number", "description": "Timeout in seconds (default: 30)"}
                },
                "required": ["url"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Skill Tool
    # ========================================================================
    
    def _build_skill_tool(self) -> Tool:
        """Build the skill management tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            action = params.get("action", "load")
            
            if action == "list":
                if params.get("loaded"):
                    # List loaded skills
                    if not self._loaded_skills:
                        return {"message": "No skills currently loaded.", "loaded": [], "token_estimate": 0}
                    # Estimate tokens
                    tokens = sum(len(c) // 4 for c in self._loaded_skills.values())
                    return {
                        "message": f"{len(self._loaded_skills)} skills loaded ({tokens} estimated tokens)",
                        "loaded": list(self._loaded_skills.keys()),
                        "token_estimate": tokens
                    }
                else:
                    # List all available skills
                    if not self.skill_loader:
                        return {"error": "Skill loader not available"}
                    stats = self.skill_loader.get_stats()
                    categories = self.skill_loader.list_categories()[:20]
                    return {
                        "total_skills": stats.get("total_skills", 0),
                        "by_type": stats.get("by_type", {}),
                        "categories_sample": categories,
                        "message": f"{stats.get('total_skills', 0)} skills available. Use search to find specific skills."
                    }
            
            elif action == "search":
                if not self.skill_loader:
                    return {"error": "Skill loader not available"}
                
                query = params.get("query", "")
                cwe = params.get("cwe")
                tech = params.get("tech", [])
                category = params.get("category")
                limit = params.get("limit", 20)
                
                if cwe:
                    results = self.skill_loader.search_by_cwe(cwe)
                elif tech and isinstance(tech, list) and len(tech) > 0:
                    # Search by first tech, then filter
                    results = []
                    for t in tech:
                        results.extend(self.skill_loader.search_by_tech(t))
                    # Dedupe
                    seen = set()
                    unique = []
                    for r in results:
                        if r.name not in seen:
                            seen.add(r.name)
                            unique.append(r)
                    results = unique[:limit]
                elif category:
                    results = self.skill_loader.search_by_category(category)
                elif query:
                    results = self.skill_loader.search(query, limit=limit)
                else:
                    return {"error": "Provide query, cwe, tech, or category parameter"}
                
                return {
                    "count": len(results),
                    "results": [
                        {
                            "name": s.name,
                            "description": s.description[:100] if s.description else "",
                            "skill_type": s.skill_type,
                            "cwe_ids": getattr(s, 'cwe_ids', []),
                            "tech_stack": getattr(s, 'tech_stack', [])
                        }
                        for s in results[:limit]
                    ]
                }
            
            elif action == "load":
                name = params.get("name")
                if not name:
                    return {"error": "Skill name required for load action"}
                
                if not self.skill_loader:
                    return {"error": "Skill loader not available"}
                
                # Check if already loaded
                if name in self._loaded_skills:
                    return {
                        "already_loaded": True,
                        "name": name,
                        "message": f"Skill '{name}' is already loaded. Use unload first if you want to reload."
                    }
                
                skill = self.skill_loader.load(name)
                if not skill:
                    # Suggest similar skills
                    similar = self.skill_loader.search(name, limit=5)
                    suggestions = [s.name for s in similar] if similar else []
                    return {
                        "error": f"Skill '{name}' not found",
                        "suggestions": suggestions
                    }
                
                self._loaded_skills[name] = skill.content
                tokens = len(skill.content) // 4
                
                # Get chain info
                chains = skill.chains_with if skill.chains_with else []
                
                # Build response with skill content and metadata
                skill_dir = str(skill.path.parent) if skill.path else ""
                
                return {
                    "loaded": True,
                    "name": skill.name,
                    "skill_type": skill.skill_type,
                    "token_estimate": tokens,
                    "chains_with": chains,
                    "cwe_ids": skill.cwe_ids,
                    "tech_stack": skill.tech_stack,
                    "base_directory": skill_dir,
                    "content": skill.content if skill.content else "",
                }
            
            elif action == "unload":
                name = params.get("name")
                if not name:
                    return {"error": "Skill name required for unload action"}
                
                if name in self._loaded_skills:
                    tokens = len(self._loaded_skills[name]) // 4
                    del self._loaded_skills[name]
                    return {"unloaded": True, "name": name, "tokens_freed": tokens}
                return {"message": f"Skill '{name}' was not loaded"}
            
            elif action == "chain":
                # Analyze findings for kill chain opportunities
                findings = params.get("findings", [])
                if not findings:
                    return {"error": "Findings required for chain analysis"}
                
                if not self.skill_loader:
                    return {"error": "Skill loader not available"}
                
                # Build kill chain analysis
                chains = []
                for finding in findings:
                    skill_id = finding.get("skill_id", "")
                    if not skill_id:
                        continue
                    
                    skill = self.skill_loader.get_skill(skill_id)
                    if skill and skill.chains_with:
                        for target in skill.chains_with:
                            target_skill = self.skill_loader.get_skill(target)
                            boost = skill.severity_boost.get(target, "related") if skill.severity_boost else "related"
                            chains.append({
                                "from": skill_id,
                                "to": target,
                                "boost": boost,
                                "target_description": target_skill.description[:80] if target_skill else ""
                            })
                
                if not chains:
                    return {"message": "No kill chain opportunities found for current findings.", "chains": []}
                
                return {
                    "message": f"{len(chains)} kill chain opportunities found",
                    "chains": chains
                }
            
            elif action == "suggest":
                # Get next-step skill suggestions based on findings
                findings = params.get("findings", [])
                if not findings:
                    return {"error": "Findings required for suggestions"}
                
                if not self.skill_loader:
                    return {"error": "Skill loader not available"}
                
                suggestions = []
                suggested = set()
                loaded = set(self._loaded_skills.keys())
                
                for finding in findings:
                    skill_id = finding.get("skill_id", "")
                    cwe_id = finding.get("cwe_id")
                    tech_stack = finding.get("tech_stack", [])
                    
                    # Suggest chained skills
                    if skill_id:
                        skill = self.skill_loader.get_skill(skill_id)
                        if skill and skill.chains_with:
                            for target in skill.chains_with:
                                if target not in suggested and target not in loaded:
                                    suggested.add(target)
                                    boost = skill.severity_boost.get(target, "related") if skill.severity_boost else "related"
                                    target_skill = self.skill_loader.get_skill(target)
                                    suggestions.append({
                                        "name": target,
                                        "reason": f"chains with {skill_id}" if boost == "related" else boost,
                                        "priority": "high" if boost != "related" else "medium",
                                        "description": target_skill.description[:80] if target_skill else ""
                                    })
                    
                    # Suggest by CWE
                    if cwe_id:
                        cwe_skills = self.skill_loader.search_by_cwe(cwe_id)[:3]
                        for s in cwe_skills:
                            if s.name not in suggested and s.name not in loaded:
                                suggested.add(s.name)
                                suggestions.append({
                                    "name": s.name,
                                    "reason": f"matches CWE: {cwe_id}",
                                    "priority": "medium",
                                    "description": s.description[:80] if s.description else ""
                                })
                    
                    # Suggest by tech stack
                    if tech_stack:
                        for tech in tech_stack[:2]:
                            tech_skills = self.skill_loader.search_by_tech(tech)[:2]
                            for s in tech_skills:
                                if s.name not in suggested and s.name not in loaded:
                                    suggested.add(s.name)
                                    suggestions.append({
                                        "name": s.name,
                                        "reason": f"matches tech: {tech}",
                                        "priority": "low",
                                        "description": s.description[:80] if s.description else ""
                                    })
                
                # Sort by priority
                priority_order = {"high": 0, "medium": 1, "low": 2}
                suggestions.sort(key=lambda x: priority_order.get(x.get("priority", "low"), 2))
                
                if not suggestions:
                    return {"message": "No additional skills suggested for current findings.", "suggestions": []}
                
                return {
                    "message": f"{len(suggestions)} skills suggested",
                    "suggestions": suggestions[:20]
                }
            
            return {"error": f"Unknown action: {action}"}
        
        return Tool(
            name="skill",
            description=SKILL_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["load", "unload", "search", "chain", "suggest", "list"],
                        "description": "Action to perform"
                    },
                    "name": {"type": "string", "description": "Skill name (for load/unload)"},
                    "query": {"type": "string", "description": "Search query"},
                    "cwe": {"type": "string", "description": "CWE ID filter (e.g., CWE-89)"},
                    "tech": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Tech stack filter"
                    },
                    "category": {"type": "string", "description": "Category filter (e.g., input-validation)"},
                    "limit": {"type": "integer", "description": "Max results (default: 20)"},
                    "loaded": {"type": "boolean", "description": "For list: only show loaded skills"},
                    "findings": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "skill_id": {"type": "string"},
                                "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                                "cwe_id": {"type": "string"},
                                "tech_stack": {"type": "array", "items": {"type": "string"}}
                            }
                        },
                        "description": "Current findings (for chain/suggest actions)"
                    }
                },
                "required": ["action"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Memory Tools - Uses Session's ***REMOVED*** memory
    # ========================================================================
    
    def _build_memory_write_tool(self) -> Tool:
        """Build memory write tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            key = params.get("key")
            value = params.get("value")
            
            if not key:
                return {"error": "Key is required"}
            
            # Use session's memory if available (persisted to ***REMOVED***)
            if self.session:
                success = self.session.memory_write(key, value)
                return {"stored": success, "key": key, "persistent": True}
            
            # Fallback to in-memory (non-persistent)
            self._memory[key] = {
                "value": value,
                "time": datetime.now().isoformat()
            }
            return {"stored": True, "key": key, "persistent": False, "warning": "No session - memory will not persist"}
        
        return Tool(
            name="memory_write",
            description="Store information in session memory for later retrieval. Persists across sessions when session is active.",
            input_schema={
                "type": "object",
                "properties": {
                    "key": {"type": "string", "description": "Memory key"},
                    "value": {"description": "Value to store (string, object, or array)"}
                },
                "required": ["key", "value"]
            },
            handler=handler
        )
    
    def _build_memory_read_tool(self) -> Tool:
        """Build memory read tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            key = params.get("key")
            
            if not key:
                return {"error": "Key is required"}
            
            # Use session's memory if available
            if self.session:
                value = self.session.memory_read(key)
                if value is not None:
                    return {"found": True, "key": key, "value": value}
                return {"found": False, "key": key}
            
            # Fallback to in-memory
            if key not in self._memory:
                return {"found": False, "key": key}
            
            entry = self._memory[key]
            return {
                "found": True,
                "key": key,
                "value": entry["value"],
                "stored_at": entry["time"]
            }
        
        return Tool(
            name="memory_read",
            description="Retrieve information from session memory.",
            input_schema={
                "type": "object",
                "properties": {
                    "key": {"type": "string", "description": "Memory key to retrieve"}
                },
                "required": ["key"]
            },
            handler=handler
        )
    
    def _build_memory_search_tool(self) -> Tool:
        """Build memory search tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            query = params.get("query", "").lower()
            
            # Use session's memory search if available
            if self.session:
                results = self.session.memory_search(query)
                return {
                    "count": len(results),
                    "results": results[:20]
                }
            
            # Fallback to in-memory search
            results = []
            for key, entry in self._memory.items():
                value_str = json.dumps(entry["value"]) if not isinstance(entry["value"], str) else entry["value"]
                if query in key.lower() or query in value_str.lower():
                    results.append({
                        "key": key,
                        "value": entry["value"],
                        "stored_at": entry["time"]
                    })
            
            return {
                "count": len(results),
                "results": results[:20]
            }
        
        return Tool(
            name="memory_search",
            description="Search session memory by keyword.",
            input_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Search query"}
                },
                "required": ["query"]
            },
            handler=handler
        )
    
    def _build_memory_list_tool(self) -> Tool:
        """Build memory list tool - shows all available memory keys."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            # Use session's memory if available
            if self.session:
                keys = self.session.memory_list()
                if not keys:
                    return {
                        "count": 0,
                        "keys": [],
                        "message": "Memory is empty. Use memory_write to store findings."
                    }
                
                # Return keys grouped by prefix for easier navigation
                grouped = {}
                for key in keys:
                    prefix = key.split('_')[0] if '_' in key else 'other'
                    if prefix not in grouped:
                        grouped[prefix] = []
                    grouped[prefix].append(key)
                
                return {
                    "count": len(keys),
                    "keys": keys,
                    "grouped": grouped,
                    "message": f"{len(keys)} memory entries available. Use memory_read with a specific key to retrieve data."
                }
            
            # Fallback to in-memory
            keys = list(self._memory.keys())
            if not keys:
                return {
                    "count": 0,
                    "keys": [],
                    "message": "Memory is empty (no session attached)."
                }
            
            return {
                "count": len(keys),
                "keys": keys,
                "message": f"{len(keys)} memory entries (in-memory only, not persisted)."
            }
        
        return Tool(
            name="memory_list",
            description="List all available memory keys. Use this FIRST to see what data exists before calling memory_read or memory_search. Critical for resuming work from a previous session.",
            input_schema={
                "type": "object",
                "properties": {}
            },
            handler=handler
        )
    
    # ========================================================================
    # Think Tool - Strategic Brain for Pentest Engagement
    # ========================================================================
    
    def _build_think_tool(self) -> Tool:
        """Build the strategic thinking tool - drives deep investigation, not checklists."""
        
        THINK_DESCRIPTION = """Strategic analysis brain that understands the application and drives deep investigation.

NOT a checklist generator. This tool:
1. Builds an APPLICATION MODEL from all gathered intel
2. Forms HYPOTHESES about what might be vulnerable based on the specific app
3. Identifies INVESTIGATION DEPTH - what's been probed superficially vs deeply
4. Recommends SKILLS to load for the specific tech/vulnerability type
5. Suggests the SINGLE MOST PROMISING next investigation (not a laundry list)

WHEN TO USE:
- After discovering something interesting - "I found X, what does this mean?"
- When stuck - "I've tried Y, what am I missing?"
- To go deeper - "I found a token, what can I do with it?"
- Before giving up - "Is there another angle?"

PARAMETERS:
- observation: What you just discovered or tried (REQUIRED)
- question: Specific question to answer (optional)

The tool returns:
- app_model: Understanding of the application (tech stack, architecture, data flows)
- hypothesis: Theory about what might be vulnerable and WHY
- depth_assessment: What's been tested superficially vs thoroughly
- next_investigation: ONE specific deep-dive action (not a checklist)
- skill_recommendation: Specific skill to load for this investigation
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            observation = params.get("observation", "")
            question = params.get("question", "")
            
            if not observation and not question:
                return {"error": "Provide an observation or question. What did you find? What are you stuck on?"}
            
            # 1. BUILD APPLICATION MODEL from memory - FILTERED BY CURRENT TARGET
            app_model = {
                "tech_stack": [],
                "architecture": "unknown",
                "auth_mechanism": "unknown",
                "data_entities": [],
                "api_style": "unknown",
                "interesting_findings": [],
                "current_target": None
            }
            
            all_memory = {}
            current_target = None
            if self.session:
                # First, get the current target
                current_target = self.session.memory_read("target")
                if current_target:
                    app_model["current_target"] = current_target
                
                keys = self.session.memory_list()
                for key in keys:
                    val = self.session.memory_read(key)
                    if val:
                        all_memory[key] = val
            
            # Filter memory to only entries relevant to current target
            # Skip entries that reference other domains/targets
            filtered_memory = {}
            target_domain = None
            if current_target:
                # Extract domain from target (e.g., "***REMOVED***" from "https://***REMOVED***")
                import re
                match = re.search(r'(?:https?://)?([^/]+)', str(current_target))
                if match:
                    target_domain = match.group(1).lower()
            
            for key, value in all_memory.items():
                val_str = json.dumps(value) if not isinstance(value, str) else value
                val_lower = val_str.lower()
                key_lower = key.lower()
                
                # Skip if key explicitly references a different target
                # e.g., "magento_*" keys when target is ***REMOVED***
                if target_domain:
                    # Check if key or value references another known platform/domain
                    other_platforms = ["magento", "wordpress", "drupal", "shopify", "woocommerce"]
                    is_other_platform = any(p in key_lower for p in other_platforms)
                    
                    # Only skip if it's clearly about another platform AND doesn't mention current target
                    if is_other_platform and target_domain not in val_lower:
                        continue
                
                filtered_memory[key] = value
            
            # Analyze FILTERED memory to build app model
            for key, value in filtered_memory.items():
                val_str = json.dumps(value) if not isinstance(value, str) else value
                val_lower = val_str.lower()
                
                # Detect tech stack - only from filtered memory
                if "magento" in val_lower:
                    if "Magento" not in app_model["tech_stack"]:
                        app_model["tech_stack"].append("Magento")
                    app_model["architecture"] = "e-commerce"
                if "react" in val_lower or "angular" in val_lower or "vue" in val_lower:
                    app_model["architecture"] = "SPA"
                if "graphql" in val_lower:
                    app_model["api_style"] = "GraphQL"
                if "rest" in val_lower or "/api/" in val_lower:
                    app_model["api_style"] = "REST"
                if "bearer" in val_lower or "jwt" in val_lower:
                    app_model["auth_mechanism"] = "Bearer/JWT"
                if "oauth" in val_lower:
                    app_model["auth_mechanism"] = "OAuth"
                if "dpop" in val_lower:
                    app_model["auth_mechanism"] = "DPoP"
                if "token" in key.lower() or "secret" in key.lower() or "key" in key.lower():
                    app_model["interesting_findings"].append(key)
                
                # Extract tech indicators
                for tech in ["php", "java", "node", "python", "ruby", "asp.net", "wordpress", "drupal", "laravel", "spring", "express", "django", "rails", "***REMOVED***", "solar", "enlighten"]:
                    if tech in val_lower and tech.title() not in app_model["tech_stack"]:
                        app_model["tech_stack"].append(tech.title())
            
            # 2. FORM HYPOTHESIS based on observation + app model
            hypothesis = None
            investigation_angle = None
            skill_to_load = None
            
            obs_lower = observation.lower()
            
            # Magento-specific hypotheses
            if "magento" in str(app_model["tech_stack"]).lower() or "magento" in obs_lower:
                if "token" in obs_lower or "bearer" in obs_lower:
                    hypothesis = {
                        "theory": "Hardcoded Magento REST API token may grant access to admin-level operations",
                        "why": "Magento REST API tokens can have store-level or admin-level scope. A leaked token could allow: reading customer data, modifying orders, accessing admin endpoints, or even RCE via Magento's admin features.",
                        "evidence_needed": [
                            "Test token scope: GET /rest/V1/store/storeConfigs (store info)",
                            "Test customer access: GET /rest/V1/customers/search (requires admin scope)",
                            "Test order access: GET /rest/V1/orders (requires sales scope)",
                            "Test admin endpoints: GET /rest/V1/modules (admin only)",
                            "Check for write access: Can you POST/PUT to any endpoint?"
                        ],
                        "worst_case": "Full admin API access leading to customer data breach or RCE"
                    }
                    investigation_angle = "Systematically test this token against Magento REST API endpoints to determine its scope. Start with read endpoints, then try write operations."
                    skill_to_load = "wstg-athz-02-privilege-escalation"
                elif "api" in obs_lower:
                    hypothesis = {
                        "theory": "Magento API may have exposed endpoints without proper authentication",
                        "why": "Magento has hundreds of REST/GraphQL endpoints. Misconfigured ACLs can expose sensitive operations.",
                        "evidence_needed": [
                            "Enumerate available endpoints via GraphQL introspection",
                            "Check /rest/V1/directory/countries (should be public)",
                            "Check /rest/V1/customers/me (should require auth)",
                            "Look for swagger/openapi docs at /rest/default/schema"
                        ]
                    }
                    investigation_angle = "Map all accessible API endpoints and test auth requirements on each."
                    skill_to_load = "wstg-conf-05-enumerate-interfaces"
            
            # Token/secret hypotheses (generic)
            elif "token" in obs_lower or "secret" in obs_lower or "key" in obs_lower or "bearer" in obs_lower:
                hypothesis = {
                    "theory": "Leaked credential may provide unauthorized access to protected resources",
                    "why": "Hardcoded tokens in JS/configs are often: (1) more privileged than intended, (2) not rotated, (3) shared across environments",
                    "evidence_needed": [
                        "Identify what API/service this token authenticates to",
                        "Test the token's scope - what operations does it allow?",
                        "Check if token works across environments (prod/staging)",
                        "Look for more tokens in similar locations"
                    ],
                    "worst_case": "Admin-level access to backend systems"
                }
                investigation_angle = "Determine exactly what this token grants access to. Don't just confirm it works - map its full capabilities."
                skill_to_load = "wstg-athz-02-privilege-escalation"
            
            # JS/frontend secrets
            elif "js" in obs_lower or "javascript" in obs_lower or "source" in obs_lower:
                hypothesis = {
                    "theory": "Frontend code may expose sensitive backend details, API keys, or business logic flaws",
                    "why": "SPAs often bundle: API endpoints, auth tokens, feature flags, debug code, internal URLs",
                    "evidence_needed": [
                        "Search for api_key, apiKey, secret, token, password patterns",
                        "Look for environment configs (dev URLs, debug flags)",
                        "Find all API endpoint references",
                        "Check for source maps (.map files)"
                    ]
                }
                investigation_angle = "Systematically extract and test every secret/endpoint found in JS files."
                skill_to_load = "wstg-info-05-content-discovery"
            
            # Auth-related observations
            elif any(x in obs_lower for x in ["login", "auth", "session", "cookie", "jwt"]):
                hypothesis = {
                    "theory": "Authentication mechanism may have implementation flaws",
                    "why": "Auth is complex and often has: weak token generation, missing validation, bypass paths",
                    "evidence_needed": [
                        "Analyze token structure (JWT? Opaque? Session ID?)",
                        "Test token validation (tamper with claims, check signature)",
                        "Look for auth bypass paths (direct object access, path manipulation)",
                        "Check session handling (fixation, concurrent sessions)"
                    ]
                }
                investigation_angle = "Deeply analyze the auth mechanism. Don't just check 'does login work' - understand HOW it works and find the gap."
                skill_to_load = "wstg-athn-01-credentials-transport"
            
            # Default hypothesis if nothing specific matches
            if not hypothesis:
                hypothesis = {
                    "theory": f"The observation '{observation[:100]}...' may indicate a security-relevant finding",
                    "why": "Need more context to form a specific theory",
                    "evidence_needed": [
                        "Understand what this component does in the application",
                        "Identify trust boundaries it crosses",
                        "Look for related findings in memory"
                    ]
                }
                investigation_angle = "Gather more context about this finding before proceeding."
            
            # 3. ASSESS INVESTIGATION DEPTH (using filtered memory)
            depth_assessment = {
                "superficially_tested": [],
                "deeply_investigated": [],
                "not_yet_explored": []
            }
            
            # Check what's in FILTERED memory to assess depth
            for key in filtered_memory.keys():
                key_lower = key.lower()
                if "probe" in key_lower or "check" in key_lower or "test" in key_lower:
                    # Determine if it was deep or superficial based on value size/complexity
                    val = filtered_memory[key]
                    val_str = json.dumps(val) if not isinstance(val, str) else val
                    if len(val_str) > 500:  # Substantial findings = deep
                        depth_assessment["deeply_investigated"].append(key)
                    else:
                        depth_assessment["superficially_tested"].append(key)
            
            # Suggest unexplored areas based on app model AND current target
            if "Magento" in app_model["tech_stack"]:
                possible_areas = ["magento_admin_api", "magento_graphql", "magento_customer_data", "magento_payment_flow", "magento_extensions"]
                for area in possible_areas:
                    if not any(area in k.lower() for k in filtered_memory.keys()):
                        depth_assessment["not_yet_explored"].append(area)
            
            # Add target-specific unexplored areas
            if target_domain and "***REMOVED***" in target_domain:
                ***REMOVED*** = ["enlighten_api", "solar_monitoring", "installer_portal", "homeowner_auth", "device_provisioning"]
                for area in ***REMOVED***:
                    if not any(area in k.lower() for k in filtered_memory.keys()):
                        depth_assessment["not_yet_explored"].append(area)
            
            # 4. SKILL RECOMMENDATION
            skill_recommendation = None
            if skill_to_load and self.skill_loader:
                # Check if skill exists
                skill = self.skill_loader.get_skill(skill_to_load)
                if skill:
                    skill_recommendation = {
                        "name": skill_to_load,
                        "reason": f"Directly relevant to investigating: {hypothesis.get('theory', 'this finding')[:50]}",
                        "load_command": f'skill action="load" name="{skill_to_load}"'
                    }
                else:
                    # Search for alternative
                    if "magento" in obs_lower:
                        results = self.skill_loader.search("magento", limit=3) if self.skill_loader else []
                    elif "token" in obs_lower or "auth" in obs_lower:
                        results = self.skill_loader.search("authentication bypass", limit=3) if self.skill_loader else []
                    else:
                        results = self.skill_loader.search(observation[:30], limit=3) if self.skill_loader else []
                    
                    if results:
                        skill_recommendation = {
                            "name": results[0].name,
                            "reason": "Related to your current investigation",
                            "alternatives": [s.name for s in results[1:3]]
                        }
            
            # 5. BUILD RESPONSE
            response = {
                "app_model": app_model,
                "hypothesis": hypothesis,
                "depth_assessment": {
                    "message": f"Deeply tested: {len(depth_assessment['deeply_investigated'])}, Superficial: {len(depth_assessment['superficially_tested'])}, Unexplored: {len(depth_assessment['not_yet_explored'])}",
                    "superficial": depth_assessment["superficially_tested"][:5],
                    "unexplored": depth_assessment["not_yet_explored"][:5]
                },
                "next_investigation": {
                    "action": investigation_angle or "Gather more context about this finding",
                    "why_this": "This is the highest-value next step based on your observation",
                    "go_deep": True,
                    "checklist_mode": False  # Explicitly NOT checklist mode
                }
            }
            
            # 6. SUGGEST WEB SEARCHES for knowledge gaps
            search_suggestions = []
            
            # Based on tech stack found
            for tech in app_model.get("tech_stack", []):
                tech_lower = tech.lower()
                search_suggestions.append({
                    "query": f"{tech} CVE security vulnerabilities 2024 2025",
                    "why": f"Find known vulnerabilities for {tech}"
                })
            
            # Based on hypothesis
            if hypothesis:
                theory = hypothesis.get("theory", "").lower()
                if "token" in theory or "api key" in theory:
                    search_suggestions.append({
                        "query": "exploit leaked API token privilege escalation",
                        "why": "Learn token exploitation techniques"
                    })
                if "aes" in theory or "encryption" in theory or "decrypt" in theory:
                    search_suggestions.append({
                        "query": "client-side AES encryption bypass attack",
                        "why": "Find techniques to exploit weak client-side crypto"
                    })
                if "magento" in theory:
                    search_suggestions.append({
                        "query": "Magento 2.4 REST API exploitation RCE",
                        "why": "Find Magento-specific attack vectors"
                    })
            
            # Based on observation keywords
            obs_lower = observation.lower()
            if "jwt" in obs_lower:
                search_suggestions.append({"query": "JWT none algorithm attack bypass", "why": "JWT exploitation techniques"})
            if "graphql" in obs_lower:
                search_suggestions.append({"query": "GraphQL introspection attack exploitation", "why": "GraphQL security testing"})
            if "source map" in obs_lower:
                search_suggestions.append({"query": "webpack source map secrets extraction", "why": "Extract secrets from source maps"})
            if "bolt" in obs_lower or "payment" in obs_lower:
                search_suggestions.append({"query": "Bolt payment API security vulnerabilities", "why": "Payment integration security"})
            
            # Dedupe and limit
            seen_queries = set()
            unique_suggestions = []
            for s in search_suggestions:
                if s["query"] not in seen_queries:
                    seen_queries.add(s["query"])
                    unique_suggestions.append(s)
            
            if unique_suggestions:
                response["search_suggestions"] = {
                    "message": "Use web_search to fill knowledge gaps:",
                    "queries": unique_suggestions[:4]  # Max 4 suggestions
                }
            
            if skill_recommendation:
                response["skill_recommendation"] = skill_recommendation
            
            if question:
                response["question_response"] = f"Analyzing: {question}"
            
            # Store this thinking session
            if self.session:
                self.session.memory_write(f"think_{datetime.now().strftime('%H%M%S')}", {
                    "observation": observation[:200],
                    "hypothesis": hypothesis.get("theory", "")[:200] if hypothesis else "",
                    "next_action": investigation_angle[:200] if investigation_angle else ""
                })
            
            return response
        
        return Tool(
            name="think",
            description=THINK_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "observation": {
                        "type": "string",
                        "description": "What you just discovered, tried, or are stuck on. Be specific."
                    },
                    "question": {
                        "type": "string",
                        "description": "Specific question to answer (optional)"
                    }
                },
                "required": ["observation"]
            },
            handler=handler
        )
    
    # ========================================================================
    # VulnTester Dispatch Tool
    # ========================================================================
    
    def _build_dispatch_testers_tool(self) -> Tool:
        """Build the vulnerability tester dispatch tool."""
        
        DISPATCH_DESCRIPTION = """Dispatch specialized vulnerability testers to analyze an HTTP request.

This tool orchestrates the 8 specialized VulnTesterAgents from ***REMOVED***:
- idor: Tests for Insecure Direct Object References via ID manipulation
- authz: Tests authorization bypass and privilege escalation
- injection: Tests SQLi, XSS, NoSQLi, SSTI, XXE, Command Injection
- authn: Tests authentication bypass, JWT flaws, session attacks
- ssrf: Tests Server-Side Request Forgery via URL parameters
- mass_assignment: Tests field injection in POST/PUT/PATCH bodies
- business_logic: Tests race conditions, price manipulation, workflow bypass
- file_attacks: Tests file upload vulnerabilities, path traversal

Parameters:
- raw_request: The raw HTTP request to test (full request with headers)
- response: Optional captured response for analysis
- credential_id: Optional credential ID used for this request
- testers: Optional list of specific testers to run (default: auto-select based on request)

The tool automatically analyzes the request and selects appropriate testers based on:
- Path patterns (IDs present → idor, authz)
- HTTP method (POST/PUT → mass_assignment, business_logic)
- Headers (JWT → authn, URL params → ssrf)
- Content type (multipart → file_attacks)
- Parameter names (search → injection)
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            raw_request = params.get("raw_request", "")
            response = params.get("response")
            credential_id = params.get("credential_id")
            specified_testers = params.get("testers", [])
            
            if not raw_request:
                return {"error": "raw_request is required"}
            
            # Try to use the full agent orchestrator if available
            try:
                from agents import WebProxyOrchestrator
                from llm import BedrockLLM, create_llm
                
                # Create orchestrator with session
                llm = create_llm()
                orchestrator = WebProxyOrchestrator(
                    llm=llm,
                    session=self.session,
                    skill_loader=self.skill_loader
                )
                
                # Process the request
                result = orchestrator.process_request(
                    raw_request=raw_request,
                    response=response,
                    credential_id=credential_id
                )
                
                return result
                
            except ImportError:
                # Fallback: just analyze and return recommended testers
                return self._analyze_request_for_testers(raw_request, specified_testers)
            except Exception as e:
                return {"error": f"Dispatch failed: {str(e)}"}
        
        return Tool(
            name="dispatch_testers",
            description=DISPATCH_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "raw_request": {
                        "type": "string",
                        "description": "Raw HTTP request to test (full request with headers and body)"
                    },
                    "response": {
                        "type": "string",
                        "description": "Optional captured HTTP response"
                    },
                    "credential_id": {
                        "type": "string",
                        "description": "Credential ID used for this request"
                    },
                    "testers": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["idor", "authz", "injection", "authn", "ssrf", "mass_assignment", "business_logic", "file_attacks"]
                        },
                        "description": "Specific testers to run (default: auto-select)"
                    }
                },
                "required": ["raw_request"]
            },
            handler=handler
        )
    
    def _analyze_request_for_testers(self, raw_request: str, specified_testers: List[str] = None) -> Dict[str, Any]:
        """Analyze request and recommend testers (fallback when full orchestrator unavailable)."""
        if specified_testers:
            return {
                "mode": "manual",
                "testers_to_run": specified_testers,
                "message": f"Specified {len(specified_testers)} testers to run"
            }
        
        # Parse request
        lines = raw_request.strip().split('\n')
        first_line = lines[0] if lines else ""
        parts = first_line.split(' ')
        method = parts[0] if parts else "GET"
        path = parts[1] if len(parts) > 1 else "/"
        
        # Extract headers and body
        headers_str = ""
        body = ""
        in_body = False
        for line in lines[1:]:
            if line.strip() == "":
                in_body = True
                continue
            if in_body:
                body += line + "\n"
            else:
                headers_str += line + "\n"
        
        headers_lower = headers_str.lower()
        body_lower = body.lower()
        path_lower = path.lower()
        
        recommended = []
        reasons = []
        
        # Check patterns
        has_numeric_id = bool(re.search(r'/\d+', path))
        has_uuid = bool(re.search(r'/[a-f0-9-]{36}', path_lower))
        has_auth = 'authorization' in headers_lower or 'cookie' in headers_lower
        has_jwt = 'bearer eyj' in headers_lower
        is_auth_endpoint = any(x in path_lower for x in ['/login', '/auth', '/token', '/register', '/password'])
        has_file_upload = 'multipart/form-data' in headers_lower
        has_url_param = any(x in path_lower or x in body_lower for x in ['url=', 'redirect=', 'callback=', 'webhook='])
        is_financial = any(x in body_lower for x in ['amount', 'price', 'total', 'balance', 'payment'])
        has_search = any(x in path_lower for x in ['search=', 'q=', 'filter=', 'query='])
        
        if has_numeric_id or has_uuid:
            recommended.append("idor")
            reasons.append("ID in path detected")
        
        if has_auth:
            recommended.append("authz")
            reasons.append("Auth headers present")
        
        if method in ['POST', 'PUT', 'PATCH'] or has_search or '?' in path:
            recommended.append("injection")
            reasons.append("Input parameters detected")
        
        if is_auth_endpoint or has_jwt:
            recommended.append("authn")
            reasons.append("Auth endpoint/JWT detected")
        
        if has_url_param:
            recommended.append("ssrf")
            reasons.append("URL parameter detected")
        
        if method in ['POST', 'PUT', 'PATCH'] and body:
            recommended.append("mass_assignment")
            reasons.append("Body with modifying method")
        
        if is_financial:
            recommended.append("business_logic")
            reasons.append("Financial fields detected")
        
        if has_file_upload:
            recommended.append("file_attacks")
            reasons.append("File upload detected")
        
        return {
            "mode": "auto",
            "testers_to_run": recommended,
            "reasons": reasons,
            "request_analysis": {
                "method": method,
                "path": path,
                "has_auth": has_auth,
                "has_body": bool(body.strip())
            },
            "message": f"Recommended {len(recommended)} testers based on request analysis"
        }
    
    # ========================================================================
    # Web Request Detail Tool
    # ========================================================================
    
    def _build_web_get_request_detail_tool(self) -> Tool:
        """Build tool for getting detailed request information."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.session:
                return {"error": "No active session"}
            
            request_id = params.get("request_id")
            if not request_id:
                return {"error": "request_id is required"}
            
            include_ui_context = params.get("include_ui_context", False)
            
            req = self.session.get_request_by_id(request_id)
            if not req:
                return {"error": f"Request with ID '{request_id}' not found in session context."}
            
            detail = {
                "id": req.id,
                "method": req.method,
                "normalized_path": req.normalized_path,
                "raw_request": req.raw_request or "",
                "status": req.status,
                "credential_id": req.credential_id,
                "body_hash": req.body_hash,
                "query_hash": req.query_hash,
                "response": {
                    "status": req.response_status,
                    "content_type": req.response_content_type,
                    "size": req.response_size,
                    "processed": req.processed_response,
                },
                "time_created": req.time_created,
            }
            
            # Access context fields
            if req.trigger_element:
                detail["trigger_element"] = req.trigger_element
            if req.element_roles:
                detail["element_roles"] = req.element_roles
            if req.page_url:
                detail["page_url"] = req.page_url
            if req.page_visited_by:
                detail["page_visited_by"] = req.page_visited_by
            
            # UI context if requested and available
            if include_ui_context and hasattr(req, 'ui_context') and req.ui_context:
                detail["ui_context"] = req.ui_context
            
            return detail
        
        return Tool(
            name="web_get_request_detail",
            description=WEB_GET_REQUEST_DETAIL_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "request_id": {
                        "type": "string",
                        "description": "The ID of the request to retrieve"
                    },
                    "include_ui_context": {
                        "type": "boolean",
                        "description": "Include UI form context (fields, hidden params) if available. Default: false"
                    }
                },
                "required": ["request_id"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Web Get Vulnerabilities Tool
    # ========================================================================
    
    def _build_web_get_vulnerabilities_tool(self) -> Tool:
        """Build tool for getting vulnerabilities with filtering."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.session:
                return {"error": "No active session"}
            
            severity = params.get("severity")
            status = params.get("status")
            limit = params.get("limit", 30)
            
            vulns = self.session.get_vulnerabilities(severity=severity, status=status)
            
            items = vulns[:limit]
            
            return {
                "total": len(vulns),
                "returned": len(items),
                "items": [
                    {
                        "id": v.id,
                        "severity": v.severity,
                        "title": v.title,
                        "endpoint": v.endpoint,
                        "attack_vector": v.attack_vector,
                        "status": v.status,
                        "cwe_id": v.cwe_id,
                    }
                    for v in items
                ]
            }
        
        return Tool(
            name="web_get_vulnerabilities",
            description=WEB_GET_VULNERABILITIES_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"],
                        "description": "Filter by severity. Omit to return all severities."
                    },
                    "status": {
                        "type": "string",
                        "enum": ["open", "fixed", "ignored"],
                        "description": "Filter by status. Omit to return all statuses."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of results to return (default: 30, max: 100)"
                    }
                }
            },
            handler=handler
        )
    
    # ========================================================================
    # Web Get Vulnerability Detail Tool
    # ========================================================================
    
    def _build_web_get_vuln_detail_tool(self) -> Tool:
        """Build tool for getting full vulnerability details."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.session:
                return {"error": "No active session"}
            
            ids = params.get("ids", [])
            if not ids:
                return {"error": "ids array is required"}
            
            if len(ids) > 10:
                return {"error": "Maximum 10 IDs per call"}
            
            id_set = set(ids)
            found = []
            
            for vuln_id in ids:
                vuln = self.session.get_vulnerability_detail(vuln_id)
                if vuln:
                    found.append({
                        "id": vuln.id,
                        "severity": vuln.severity,
                        "title": vuln.title,
                        "description": vuln.description,
                        "endpoint": vuln.endpoint,
                        "attack_vector": vuln.attack_vector,
                        "cwe_id": vuln.cwe_id,
                        "steps_to_reproduce": vuln.steps_to_reproduce,
                        "business_impact": vuln.business_impact,
                        "recommendation": vuln.recommendation,
                        "poc": vuln.poc,
                        "status": vuln.status,
                        "file": vuln.file,
                        "line_start": vuln.line_start,
                        "line_end": vuln.line_end,
                    })
            
            found_ids = {v["id"] for v in found}
            missing = [i for i in ids if i not in found_ids]
            
            result = {
                "found": len(found),
                "items": found
            }
            if missing:
                result["missing"] = missing
            
            return result
        
        return Tool(
            name="web_get_vuln_detail",
            description=WEB_GET_VULN_DETAIL_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Array of vulnerability IDs to retrieve (max 10)"
                    }
                },
                "required": ["ids"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Web Update Credential Claims Tool
    # ========================================================================
    
    def _build_web_update_credential_claims_tool(self) -> Tool:
        """Build tool for linking credentials to roles."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.session:
                return {"error": "No active session"}
            
            credential_id = params.get("credential_id")
            role_name = params.get("role_name")
            role_level = params.get("role_level")
            
            if not credential_id:
                return {"error": "credential_id is required"}
            if not role_name:
                return {"error": "role_name is required"}
            
            # Verify credential exists
            cred = self.session.get_credential(credential_id)
            if not cred:
                return {
                    "error": f"Credential {credential_id} does not exist. Credentials can only be created by the browser extension.",
                    "updated": False
                }
            
            # Create or get role
            existing_role = None
            for r in self.session.roles.values():
                if r.name == role_name:
                    existing_role = r
                    break
            
            if existing_role:
                role = existing_role
                # Update level if provided
                if role_level is not None and role.level != role_level:
                    role.level = role_level
            else:
                role = self.session.add_role({
                    "name": role_name,
                    "level": role_level
                })
            
            # Link credential to role
            self.session.link_credential_to_role(credential_id, role.id)
            
            return {
                "updated": True,
                "credential_id": credential_id,
                "label": cred.label,
                "role_linked": role_name,
                "role_id": role.id,
                "role_level": role.level
            }
        
        return Tool(
            name="web_update_credential_claims",
            description=WEB_UPDATE_CREDENTIAL_CLAIMS_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "credential_id": {
                        "type": "string",
                        "description": "The ID of the existing credential to update"
                    },
                    "role_name": {
                        "type": "string",
                        "description": "Name of the role to link to this credential"
                    },
                    "role_level": {
                        "type": "integer",
                        "description": "Hierarchy level of the role (higher = more privileges)"
                    }
                },
                "required": ["credential_id", "role_name"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Burp Import Tool
    # ========================================================================
    
    def _build_burp_import_tool(self) -> Tool:
        """Build tool for importing Burp Suite proxy history via MCP."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            host_filter = params.get("host_filter")
            count = params.get("count", 50)
            offset = params.get("offset", 0)
            
            # Use MCP endpoint (port 9876)
            burp_mcp_url = os.environ.get("BURP_MCP_URL", "http://127.0.0.1:9876")
            
            try:
                import urllib.request
                import urllib.error
                
                # MCP tool call format
                call_url = f"{burp_mcp_url}/mcp/tools/call"
                
                payload = json.dumps({
                    "name": "proxy_history",
                    "arguments": {
                        "limit": count,
                        "offset": offset,
                        **({"host": host_filter} if host_filter else {})
                    }
                }).encode()
                
                req = urllib.request.Request(call_url, data=payload, method='POST')
                req.add_header('Content-Type', 'application/json')
                req.add_header('Accept', 'application/json')
                
                with urllib.request.urlopen(req, timeout=30) as response:
                    data = json.loads(response.read())
                    
                    if "error" in data:
                        return {"error": data["error"]}
                    
                    entries = data.get("history", data.get("content", []))
                    
                    imported = 0
                    for entry in entries:
                        try:
                            raw_request = entry.get("request", "")
                            response_text = entry.get("response", "")
                            
                            if raw_request and self.session:
                                # Parse basic info from raw request
                                lines = raw_request.split('\n')
                                first_line = lines[0] if lines else ""
                                parts = first_line.split(' ')
                                method = parts[0] if parts else "GET"
                                path = parts[1] if len(parts) > 1 else "/"
                                
                                self.session.add_request({
                                    "method": method,
                                    "normalized_path": path,
                                    "raw_request": raw_request,
                                    "processed_response": response_text[:10000] if response_text else None,
                                    "response_status": entry.get("statusCode", entry.get("status_code")),
                                    "response_content_type": entry.get("contentType", entry.get("content_type")),
                                    "host": entry.get("host", ""),
                                    "url": entry.get("url", ""),
                                })
                                imported += 1
                        except Exception:
                            pass
                    
                    return {
                        "imported": imported,
                        "total_available": len(entries),
                        "message": f"Imported {imported} request(s) from Burp proxy history via MCP."
                    }
                    
            except urllib.error.URLError as e:
                return {
                    "error": f"Burp MCP server not available at {burp_mcp_url}",
                    "message": "Make sure Burp Suite is running with the MCP extension enabled on port 9876.",
                    "details": str(e)
                }
            except Exception as e:
                return {
                    "error": f"Failed to import from Burp MCP: {str(e)}"
                }
        
        return Tool(
            name="burp_import_history",
            description=BURP_IMPORT_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "host_filter": {
                        "type": "string",
                        "description": "Filter by host (e.g., 'api.example.com'). Omit to import all."
                    },
                    "count": {
                        "type": "integer",
                        "description": "Maximum number of history entries to import. Default 50."
                    },
                    "offset": {
                        "type": "integer",
                        "description": "Offset for pagination. Default 0."
                    }
                }
            },
            handler=handler
        )
    
    # ========================================================================
    # Burp Send Request Tool
    # ========================================================================
    
    def _build_burp_send_request_tool(self) -> Tool:
        """Build tool for sending requests through Burp Suite via MCP."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            content = params.get("content", "")
            target_hostname = params.get("target_hostname", "")
            target_port = params.get("target_port", 443)
            uses_https = params.get("uses_https", True)
            
            if not content:
                return {"error": "content (raw HTTP request) is required"}
            if not target_hostname:
                return {"error": "target_hostname is required"}
            
            # Scope check on the Burp target hostname
            if self.scope_policy:
                decision = self.scope_policy.validate_host(target_hostname)
                if not decision.allowed:
                    event = {"operation": "burp_send_request", "host": decision.host, "reason": decision.reason}
                    self.audit_log.append(event)
                    return {"error": f"SCOPE BLOCKED: {decision.reason}", "host": decision.host}
            
            # Use MCP endpoint (port 9876)
            burp_mcp_url = os.environ.get("BURP_MCP_URL", "http://127.0.0.1:9876")
            
            try:
                import urllib.request
                import urllib.error
                
                # MCP tool call format
                call_url = f"{burp_mcp_url}/mcp/tools/call"
                
                payload = json.dumps({
                    "name": "http_request",
                    "arguments": {
                        "request": content,
                        "host": target_hostname,
                        "port": target_port,
                        "useHttps": uses_https
                    }
                }).encode()
                
                req = urllib.request.Request(call_url, data=payload, method='POST')
                req.add_header('Content-Type', 'application/json')
                req.add_header('Accept', 'application/json')
                
                with urllib.request.urlopen(req, timeout=60) as response:
                    result = json.loads(response.read())
                    
                    if "error" in result:
                        return {"error": result["error"]}
                    
                    return {
                        "status": result.get("statusCode", result.get("status_code")),
                        "response": result.get("response", ""),
                        "headers": result.get("headers", {}),
                        "message": f"Request sent through Burp MCP to {target_hostname}"
                    }
                    
            except urllib.error.URLError as e:
                # Suggest fallback
                return {
                    "error": f"Burp MCP server not available at {burp_mcp_url}",
                    "message": "Burp Suite MCP is not connected. Use http_request or bash/curl as fallback.",
                    "details": str(e)
                }
            except Exception as e:
                return {
                    "error": f"Failed to send through Burp MCP: {str(e)}"
                }
        
        return Tool(
            name="burp_send_request",
            description=BURP_SEND_REQUEST_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "content": {
                        "type": "string",
                        "description": "Raw HTTP request (request line + headers + optional body, separated by CRLF)"
                    },
                    "target_hostname": {
                        "type": "string",
                        "description": "Target hostname (e.g. api.example.com)"
                    },
                    "target_port": {
                        "type": "integer",
                        "description": "Target port. Default 443."
                    },
                    "uses_https": {
                        "type": "boolean",
                        "description": "Whether to use HTTPS. Default true."
                    }
                },
                "required": ["content", "target_hostname"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Parallel Recon Tool - Runs multiple recon tasks simultaneously
    # ========================================================================
    
    def _build_parallel_recon_tool(self) -> Tool:
        """Build tool for running parallel reconnaissance tasks."""
        
        PARALLEL_RECON_DESCRIPTION = """Run multiple reconnaissance tasks in parallel for faster results.

This tool executes multiple bash commands simultaneously and returns all results.
Use this for initial recon to gather information 3-5x faster than sequential execution.

Pre-built task sets:
- dns_full: dig (all record types) + host + nslookup + whois
- subdomain_enum: subfinder + amass + crt.sh lookup
- port_scan: nmap common ports + service detection + scripts
- web_recon: whatweb + curl headers + robots.txt + sitemap
- js_analysis: Extract JS files, grep for secrets/APIs
- full_recon: Combines dns_full + subdomain_enum + port_scan

Or provide custom commands array for specific tasks.

Parameters:
- target: Domain/IP to recon (REQUIRED)
- task_set: Pre-built task set name (optional)
- commands: Custom array of bash commands (optional, use {target} placeholder)
- timeout: Per-command timeout in seconds (default: 120)

Results are automatically saved to session memory.
"""
        
        import concurrent.futures
        import subprocess
        
        def run_command(cmd: str, timeout: int = 120) -> Dict[str, Any]:
            """Run a single command and return result."""
            try:
                result = subprocess.run(
                    cmd,
                    shell=True,
                    capture_output=True,
                    text=True,
                    timeout=timeout
                )
                return {
                    "command": cmd,
                    "success": result.returncode == 0,
                    "output": result.stdout[:10000],
                    "error": result.stderr[:2000] if result.stderr else None,
                    "return_code": result.returncode
                }
            except subprocess.TimeoutExpired:
                return {
                    "command": cmd,
                    "success": False,
                    "output": "",
                    "error": f"Command timed out after {timeout}s",
                    "return_code": -1
                }
            except Exception as e:
                return {
                    "command": cmd,
                    "success": False,
                    "output": "",
                    "error": str(e),
                    "return_code": -1
                }
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            target = params.get("target", "").strip()
            task_set = params.get("task_set", "")
            custom_commands = params.get("commands", [])
            timeout = params.get("timeout", 120)
            
            if not target:
                return {"error": "target is required"}
            
            # Scope check: verify target is in scope before recon
            scope_err = self._check_scope(f"https://{target}/", "parallel_recon")
            if scope_err:
                return scope_err
            
            # Validate target doesn't have shell injection
            if any(c in target for c in [';', '|', '&', '`', '$', '(', ')', '{', '}']):
                return {"error": "Invalid characters in target"}
            
            # Pre-built task sets
            task_sets = {
                "dns_full": [
                    f"dig {target} ANY +noall +answer",
                    f"dig {target} A +short",
                    f"dig {target} AAAA +short",
                    f"dig {target} MX +short",
                    f"dig {target} TXT +short",
                    f"dig {target} NS +short",
                    f"host {target}",
                    f"nslookup {target}",
                ],
                "subdomain_enum": [
                    f"subfinder -d {target} -silent 2>/dev/null || echo 'subfinder not installed'",
                    f"curl -s 'https://crt.sh/?q=%25.{target}&output=json' | jq -r '.[].name_value' 2>/dev/null | sort -u | head -50",
                    f"dig {target} ANY +short",
                ],
                "port_scan": [
                    f"nmap -sV -sC -T4 --top-ports 100 {target} 2>/dev/null || echo 'nmap not available'",
                ],
                "web_recon": [
                    f"curl -sI https://{target} | head -30",
                    f"curl -sI http://{target} | head -30",
                    f"curl -s https://{target}/robots.txt | head -50",
                    f"curl -s https://{target}/sitemap.xml | head -50",
                    f"whatweb -q https://{target} 2>/dev/null || echo 'whatweb not installed'",
                ],
                "js_analysis": [
                    f"curl -s https://{target} | grep -oE 'src=\"[^\"]+\\.js[^\"]*\"' | head -20",
                    f"curl -s https://{target} | grep -oE \"src='[^']+\\.js[^']*'\" | head -20",
                    f"curl -s https://{target} | grep -oiE '(api[_-]?key|apikey|secret|token|password)[\"\\']?\\s*[:=]\\s*[\"\\'][^\"\\']+'",
                ],
                "full_recon": [
                    f"dig {target} ANY +noall +answer",
                    f"dig {target} A +short",
                    f"dig {target} MX +short",
                    f"dig {target} TXT +short",
                    f"host {target}",
                    f"subfinder -d {target} -silent 2>/dev/null | head -30",
                    f"curl -s 'https://crt.sh/?q=%25.{target}&output=json' | jq -r '.[].name_value' 2>/dev/null | sort -u | head -30",
                    f"curl -sI https://{target} | head -20",
                    f"curl -s https://{target}/robots.txt | head -30",
                    f"nmap -sV -T4 --top-ports 20 {target} 2>/dev/null || echo 'nmap not available'",
                ],
            }
            
            # Get commands to run
            commands = []
            if task_set and task_set in task_sets:
                commands = task_sets[task_set]
            elif custom_commands:
                # Replace {target} placeholder in custom commands
                commands = [cmd.replace("{target}", target) for cmd in custom_commands]
            else:
                # Default to full_recon
                commands = task_sets["full_recon"]
            
            # Run all commands in parallel
            results = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(commands), 10)) as executor:
                future_to_cmd = {executor.submit(run_command, cmd, timeout): cmd for cmd in commands}
                for future in concurrent.futures.as_completed(future_to_cmd):
                    results.append(future.result())
            
            # Aggregate results
            successful = [r for r in results if r["success"]]
            failed = [r for r in results if not r["success"]]
            
            # Save to session memory
            if self.session:
                try:
                    memory_key = f"parallel_recon_{target.replace('.', '_')}_{datetime.now().strftime('%H%M%S')}"
                    self.session.memory_write(memory_key, json.dumps({
                        "target": target,
                        "task_set": task_set or "custom",
                        "timestamp": datetime.now().isoformat(),
                        "successful_commands": len(successful),
                        "failed_commands": len(failed),
                        "results_summary": [r["output"][:500] for r in successful]
                    }))
                except:
                    pass
            
            return {
                "target": target,
                "task_set": task_set or "custom",
                "total_commands": len(commands),
                "successful": len(successful),
                "failed": len(failed),
                "results": results,
                "summary": {
                    "commands_run": [r["command"] for r in results],
                    "errors": [{"cmd": r["command"], "error": r["error"]} for r in failed] if failed else []
                }
            }
        
        return Tool(
            name="parallel_recon",
            description=PARALLEL_RECON_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Target domain or IP address"
                    },
                    "task_set": {
                        "type": "string",
                        "enum": ["dns_full", "subdomain_enum", "port_scan", "web_recon", "js_analysis", "full_recon"],
                        "description": "Pre-built task set to run"
                    },
                    "commands": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Custom bash commands (use {target} as placeholder)"
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout per command in seconds (default: 120)"
                    }
                },
                "required": ["target"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Spawn Parallel Sub-Agents Tool
    # ========================================================================
    
    def _build_spawn_parallel_agents_tool(self) -> Tool:
        """Build tool to spawn parallel sub-agents for independent tasks."""
        
        SPAWN_AGENTS_DESCRIPTION = """Spawn multiple parallel sub-agents to work on independent tasks simultaneously.

Each sub-agent runs its own autonomous LLM loop with full tool access.
Use this when you have X independent tasks that can run in parallel.

WHEN TO USE:
- Initial reconnaissance (DNS, subdomains, ports, web fingerprinting all at once)
- Multiple endpoints to test for different vulnerability types
- Different aspects of the target to investigate simultaneously

PARAMETERS:
- target: The target domain/IP (REQUIRED)
- tasks: Array of task definitions, each with:
  - name: Short identifier (e.g., "dns_recon", "js_analysis")
  - objective: What the sub-agent should accomplish
  - constraints: Optional array of constraints/rules
  - max_iterations: Optional max LLM iterations (default 15)
- use_defaults: If true, uses pre-built pentest task set (dns, subdomains, web, js_secrets, ports)
- max_concurrent: Max agents running at once (default 5)

EXAMPLE - Custom tasks:
{
  "target": "example.com",
  "tasks": [
    {"name": "api_enum", "objective": "Find and document all API endpoints"},
    {"name": "auth_test", "objective": "Test authentication mechanisms"},
    {"name": "secrets_scan", "objective": "Search for hardcoded secrets in JS"}
  ]
}

EXAMPLE - Default pentest tasks:
{
  "target": "example.com",
  "use_defaults": true
}

Results from all agents are saved to session memory and aggregated in the response.
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            target = params.get("target", "").strip()
            custom_tasks = params.get("tasks", [])
            use_defaults = params.get("use_defaults", False)
            max_concurrent = params.get("max_concurrent", 5)
            
            if not target:
                return {"error": "target is required"}
            
            # Validate target
            if any(c in target for c in [';', '|', '&', '`', '$']):
                return {"error": "Invalid characters in target"}
            
            # Budget gate: check if we can spawn more parallel tasks
            if self.budget:
                if not self.budget.can_spawn_subagent():
                    return {"error": "BUDGET EXHAUSTED: parallel task limit reached"}
            
            # Scope-check each task's target
            for task in custom_tasks:
                if self.scope_policy and task.get("target"):
                    scope_err = self._check_scope(f"https://{task['target']}/", "spawn_parallel_agents")
                    if scope_err:
                        return {"error": f"Task '{task.get('name', 'unnamed')}' target out of scope: {scope_err['host']}"}
            
            try:
                from subagent import SubAgentOrchestrator, SubAgentTask
                from llm import create_llm
                
                # Get or create LLM
                llm = create_llm()
                
                # Create orchestrator - pass self (ToolRegistry) for tool access
                orchestrator = SubAgentOrchestrator(
                    llm=llm,
                    tool_registry=self,
                    session=self.session
                )
                
                # Build tasks
                tasks = None
                if not use_defaults and custom_tasks:
                    import uuid
                    tasks = [
                        SubAgentTask(
                            id=str(uuid.uuid4()),
                            name=t.get("name", f"task_{i}"),
                            objective=t.get("objective", "Complete the assigned task"),
                            target=target,
                            constraints=t.get("constraints", [f"Only operate on {target}"]),
                            max_iterations=t.get("max_iterations", 15)
                        )
                        for i, t in enumerate(custom_tasks)
                    ]
                
                # Register subagent slots with budget
                if self.budget:
                    self.budget.register_subagent()
                
                # Run the parallel agents
                # We need to handle both cases: running in async context or not
                import asyncio
                
                async def run_orchestrator():
                    return await orchestrator.run_parallel_tasks(target, tasks, max_concurrent)
                
                # Check if we're in an async context
                try:
                    loop = asyncio.get_running_loop()
                    # We're in an async context - create a new thread to run this
                    import concurrent.futures
                    with concurrent.futures.ThreadPoolExecutor() as executor:
                        future = executor.submit(asyncio.run, run_orchestrator())
                        results = future.result(timeout=900)  # 15 min timeout
                except RuntimeError:
                    # No running loop - we can use asyncio.run directly
                    results = asyncio.run(run_orchestrator())
                
                # Release subagent slots
                if self.budget:
                    for _ in results:
                        self.budget.release_subagent()
                
                # Format results
                summary = {
                    "target": target,
                    "total_agents": len(results),
                    "completed": 0,
                    "failed": 0,
                    "total_findings": 0,
                    "agents": []
                }
                
                for task_id, result in results.items():
                    agent_summary = {
                        "name": result.task_name,
                        "status": result.status.value,
                        "iterations": result.iterations,
                        "duration_seconds": round(result.duration_seconds, 2),
                        "findings_count": len(result.findings),
                        "error": result.error
                    }
                    summary["agents"].append(agent_summary)
                    
                    if result.status.value == "completed":
                        summary["completed"] += 1
                    elif result.status.value == "failed":
                        summary["failed"] += 1
                    
                    summary["total_findings"] += len(result.findings)
                
                return summary
                
            except ImportError as e:
                return {"error": f"SubAgent module not available: {e}"}
            except Exception as e:
                import traceback
                log.error(f"spawn_parallel_agents error: {traceback.format_exc()}")
                return {"error": f"Failed to spawn agents: {str(e)}"}
        
        return Tool(
            name="spawn_parallel_agents",
            description=SPAWN_AGENTS_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Target domain or IP address"
                    },
                    "tasks": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string", "description": "Task identifier"},
                                "objective": {"type": "string", "description": "What to accomplish"},
                                "constraints": {"type": "array", "items": {"type": "string"}},
                                "max_iterations": {"type": "integer", "description": "Max LLM iterations"}
                            },
                            "required": ["name", "objective"]
                        },
                        "description": "Array of task definitions"
                    },
                    "use_defaults": {
                        "type": "boolean",
                        "description": "Use pre-built pentest tasks (dns, subdomains, web, js_secrets, ports)"
                    },
                    "max_concurrent": {
                        "type": "integer",
                        "description": "Maximum concurrent agents (default 5)"
                    }
                },
                "required": ["target"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Log Potential Finding Tool - For Assessor Review
    # ========================================================================
    
    def _build_log_potential_finding_tool(self) -> Tool:
        """Build tool to log potential findings for Assessor review."""
        
        LOG_FINDING_DESCRIPTION = """Log a potential security finding for Assessor review.

DO NOT use report_vulnerability for unconfirmed findings. Use THIS tool instead.

The Assessor agent will review your findings and decide:
- FILE: Confirmed vulnerability → report it
- DISMISS: False positive → archive it
- INVESTIGATE: Need more evidence → sends probe back to you

WHEN TO USE:
- Found something suspicious but not 100% certain it's exploitable
- Found hardcoded secrets but haven't verified they're valid
- Discovered interesting behavior that needs deeper investigation
- Any potential vulnerability BEFORE the 3-gate confirmation

PARAMETERS:
- type: Category (hardcoded_secret, sqli, xss, idor, ssrf, auth_bypass, info_disclosure, etc.)
- summary: Brief description (1-2 sentences)
- evidence: Raw evidence (file content, response snippet, etc.)
- source: Where found (file path, endpoint, URL)
- severity_guess: Your initial severity estimate (optional)
- context: Additional context as key-value pairs (optional)

The Assessor runs periodically to review accumulated findings.
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            finding_type = params.get("type", "unknown")
            summary = params.get("summary", "")
            evidence = params.get("evidence", "")
            source = params.get("source", "")
            severity_guess = params.get("severity_guess")
            context = params.get("context")
            
            if not summary:
                return {"error": "summary is required"}
            if not evidence:
                return {"error": "evidence is required - include what you found"}
            if not source:
                return {"error": "source is required - where did you find this?"}
            
            # Generate finding ID
            finding_id = f"finding_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{finding_type[:10]}"
            
            # Build finding object
            finding = {
                "id": finding_id,
                "type": finding_type,
                "summary": summary,
                "evidence": evidence[:5000],  # Truncate very long evidence
                "source": source,
                "iteration": getattr(self, '_current_iteration', 0),
                "timestamp": datetime.now().isoformat(),
                "severity_guess": severity_guess,
                "context": context,
                "verdict": None,  # Assessor will fill this
                "verdict_reason": None,
                "probe_id": None
            }
            
            # Store in session memory
            if self.session:
                # Get existing findings
                findings = self.session.memory_read("potential_findings") or []
                
                # Check for duplicate (same source + type within last 10 findings)
                for existing in findings[-10:]:
                    if existing.get("source") == source and existing.get("type") == finding_type:
                        if existing.get("summary", "")[:50] == summary[:50]:
                            return {
                                "logged": False,
                                "duplicate": True,
                                "existing_id": existing.get("id"),
                                "message": "Similar finding already logged. Assessor will review."
                            }
                
                # Add new finding
                findings.append(finding)
                self.session.memory_write("potential_findings", findings)
                
                # Count pending findings
                pending_count = sum(1 for f in findings if not f.get("verdict"))
                
                return {
                    "logged": True,
                    "id": finding_id,
                    "type": finding_type,
                    "pending_review": pending_count,
                    "message": f"Finding logged for Assessor review. {pending_count} findings pending."
                }
            
            # No session - store in tool memory (non-persistent)
            if not hasattr(self, '_pending_findings'):
                self._pending_findings = []
            self._pending_findings.append(finding)
            
            return {
                "logged": True,
                "id": finding_id,
                "warning": "No session - finding stored in memory only (not persistent)"
            }
        
        return Tool(
            name="log_potential_finding",
            description=LOG_FINDING_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "type": {
                        "type": "string",
                        "description": "Finding category (hardcoded_secret, sqli, xss, idor, ssrf, auth_bypass, info_disclosure, rce, etc.)"
                    },
                    "summary": {
                        "type": "string",
                        "description": "Brief description of the potential finding"
                    },
                    "evidence": {
                        "type": "string",
                        "description": "Raw evidence (file content, response, command output)"
                    },
                    "source": {
                        "type": "string",
                        "description": "Where this was found (file path, endpoint, URL)"
                    },
                    "severity_guess": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"],
                        "description": "Your initial severity estimate"
                    },
                    "context": {
                        "type": "object",
                        "description": "Additional context as key-value pairs"
                    }
                },
                "required": ["type", "summary", "evidence", "source"]
            },
            handler=handler
        )

    # ========================================================================
    # Log Test Case Tool - For Test Tracking
    # ========================================================================
    
    def _build_log_test_case_tool(self) -> Tool:
        """Build tool to log test cases for tracking."""
        
        LOG_TEST_DESCRIPTION = """Log a test case with its execution status.

Use this to document what you're testing and the result. Failed tests should
be followed up with log_potential_finding or report_vulnerability.

PARAMETERS:
- name: Short test name (e.g., "IDOR on /api/users/{id}")
- category: Test category (auth, idor, xss, sqli, ssrf, csrf, access_control, injection, crypto, config)
- status: pending | running | pass | fail | skipped
- endpoint: The endpoint/file being tested (optional)
- notes: Additional notes about the test (optional)

WORKFLOW:
1. Log test as 'running' when you start
2. Update to 'pass' or 'fail' when complete
3. If 'fail' → log_potential_finding with the evidence

This helps track test coverage and results.
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            name = params.get("name", "")
            category = params.get("category", "other")
            status = params.get("status", "pending")
            endpoint = params.get("endpoint")
            notes = params.get("notes")
            
            if not name:
                return {"error": "name is required"}
            
            if status not in ("pending", "running", "pass", "fail", "skipped"):
                return {"error": "status must be: pending, running, pass, fail, or skipped"}
            
            # Generate test case ID
            tc_id = f"tc_{datetime.now().strftime('%H%M%S')}_{category[:5]}"
            
            test_case = {
                "id": tc_id,
                "name": name,
                "category": category,
                "status": status,
                "endpoint": endpoint,
                "notes": notes,
                "timestamp": datetime.now().isoformat(),
            }
            
            if self.session:
                test_cases = self.session.memory_read("test_cases") or []
                
                # Check if updating existing test (same name)
                for i, tc in enumerate(test_cases):
                    if tc.get("name") == name:
                        test_cases[i] = {**tc, **test_case, "id": tc["id"]}
                        self.session.memory_write("test_cases", test_cases)
                        return {"updated": True, "id": tc["id"], "status": status}
                
                test_cases.append(test_case)
                self.session.memory_write("test_cases", test_cases)
                
                # Count stats
                stats = {
                    "total": len(test_cases),
                    "pass": sum(1 for t in test_cases if t.get("status") == "pass"),
                    "fail": sum(1 for t in test_cases if t.get("status") == "fail"),
                    "pending": sum(1 for t in test_cases if t.get("status") in ("pending", "running")),
                }
                
                return {"logged": True, "id": tc_id, "stats": stats}
            
            return {"logged": True, "id": tc_id, "warning": "No session"}
        
        return Tool(
            name="log_test_case",
            description=LOG_TEST_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Short test name"
                    },
                    "category": {
                        "type": "string",
                        "enum": ["auth", "idor", "xss", "sqli", "ssrf", "csrf", "access_control", "injection", "crypto", "config", "other"],
                        "description": "Test category"
                    },
                    "status": {
                        "type": "string",
                        "enum": ["pending", "running", "pass", "fail", "skipped"],
                        "description": "Test status"
                    },
                    "endpoint": {
                        "type": "string",
                        "description": "Endpoint or file being tested"
                    },
                    "notes": {
                        "type": "string",
                        "description": "Additional notes"
                    }
                },
                "required": ["name", "category", "status"]
            },
            handler=handler
        )

    # ========================================================================
    # Report Generation Tool
    # ========================================================================
    
    def _build_generate_report_tool(self) -> Tool:
        """Build tool for generating pentest reports."""
        
        REPORT_DESCRIPTION = """Generate a professional penetration test report.

Creates detailed reports in multiple formats (Markdown, JSON, HTML) with:
- Executive summary
- Vulnerability details with severity ratings
- Proof of Concept (PoC) code and exploit examples
- CWE/OWASP classification
- Remediation recommendations
- Reconnaissance data summary

PARAMETERS:
- target: Target domain/IP (REQUIRED)
- title: Report title (optional)
- formats: Array of formats to generate: ["md", "json", "html"] (default: all)
- include_recon: Include reconnaissance data (default: true)

The report is saved to ~/.vexor/reports/ and the path is returned.

WHEN TO USE:
- After completing a pentest engagement
- To document findings with proper PoCs
- To generate client-ready deliverables
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            target = params.get("target", "").strip()
            title = params.get("title")
            formats = params.get("formats", ["md", "json", "html"])
            include_recon = params.get("include_recon", True)
            
            if not target:
                return {"error": "target is required"}
            
            try:
                from reporter import ReportGenerator, generate_report_tool
                
                # Use the reporter module
                result = generate_report_tool(
                    session=self.session,
                    target=target,
                    formats=formats,
                    finding_store=self.finding_store,
                    budget=self.budget,
                    credential_store=self.credential_store,
                )
                
                return result
                
            except ImportError as e:
                return {"error": f"Reporter module not available: {e}"}
            except Exception as e:
                return {"error": f"Report generation failed: {str(e)}"}
        
        return Tool(
            name="generate_report",
            description=REPORT_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Target domain or IP address"
                    },
                    "title": {
                        "type": "string",
                        "description": "Custom report title"
                    },
                    "formats": {
                        "type": "array",
                        "items": {"type": "string", "enum": ["md", "json", "html"]},
                        "description": "Output formats (default: all)"
                    },
                    "include_recon": {
                        "type": "boolean",
                        "description": "Include recon data in report (default: true)"
                    }
                },
                "required": ["target"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Web Search Tool - Search the internet for security research
    # ========================================================================
    
    def _build_web_search_tool(self) -> Tool:
        """Build web search tool for security research, CVEs, exploit techniques."""
        
        WEB_SEARCH_DESCRIPTION = """Search the internet for security research, CVEs, exploit techniques, and documentation.

USE THIS TOOL to fill knowledge gaps during investigation. Examples:
- "Magento 2.4 CVE RCE" - find known vulnerabilities for the target platform
- "exploit hardcoded AES key client-side" - find attack techniques
- "Bolt payment API security vulnerabilities" - research third-party integrations
- "CWE-321 hardcoded cryptographic key exploitation" - understand vulnerability classes
- "numverify API abuse" - research specific services found during recon

The tool uses DuckDuckGo or Google (fallback) to search and returns:
- Search result titles and URLs
- Snippets with relevant context
- Option to fetch full content from specific URLs

WHEN TO USE:
- Found unfamiliar technology → search for its known vulnerabilities
- Discovered a potential vuln → search for exploitation techniques
- Need to understand a CWE → search for examples and impact
- Found third-party service → search for its security issues
- Stuck on how to proceed → search for similar pentest writeups

Parameters:
- query: Search query (required, max 200 chars)
- num_results: Number of results to return (default: 5, max: 10)
- fetch_url: Optional URL to fetch full content from (use after seeing search results)
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            query = params.get("query", "").strip()
            num_results = min(params.get("num_results", 5), 10)
            fetch_url = params.get("fetch_url")
            
            # If fetch_url provided, just fetch that URL's content
            if fetch_url:
                return self._fetch_url_content(fetch_url)
            
            if not query:
                return {"error": "Query is required"}
            
            if len(query) > 200:
                query = query[:200]
            
            # Try DuckDuckGo HTML search first (no API key needed)
            results = self._search_duckduckgo(query, num_results)
            
            if not results:
                # Fallback to Google Custom Search if configured
                google_api_key = os.environ.get("GOOGLE_API_KEY")
                google_cx = os.environ.get("GOOGLE_CX")
                if google_api_key and google_cx:
                    results = self._search_google(query, num_results, google_api_key, google_cx)
            
            if not results:
                # Last resort: use SearXNG if available
                searxng_url = os.environ.get("SEARXNG_URL")
                if searxng_url:
                    results = self._search_searxng(query, num_results, searxng_url)
            
            if not results:
                return {
                    "error": "Search failed - no results or search backends unavailable",
                    "query": query,
                    "suggestion": "Try using bash with 'curl' to search manually, or use webfetch on known documentation URLs"
                }
            
            # Store search in memory for reference
            if self.session:
                try:
                    self.session.memory_write(
                        f"search_{datetime.now().strftime('%H%M%S')}",
                        {"query": query, "result_count": len(results), "top_result": results[0].get("title", "")}
                    )
                except:
                    pass
            
            return {
                "query": query,
                "result_count": len(results),
                "results": results,
                "tip": "Use fetch_url parameter to get full content from any result URL"
            }
        
        return Tool(
            name="web_search",
            description=WEB_SEARCH_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Search query (max 200 characters)"
                    },
                    "num_results": {
                        "type": "integer",
                        "description": "Number of results to return (default: 5, max: 10)"
                    },
                    "fetch_url": {
                        "type": "string",
                        "description": "URL to fetch full content from (use after seeing search results)"
                    }
                },
                "required": ["query"]
            },
            handler=handler
        )
    
    def _search_duckduckgo(self, query: str, num_results: int) -> List[Dict[str, str]]:
        """Search using DuckDuckGo HTML (no API key needed)."""
        try:
            # Use DuckDuckGo HTML search
            encoded_query = urllib.parse.quote_plus(query)
            url = f"https://html.duckduckgo.com/html/?q={encoded_query}"
            
            headers = {
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
            }
            
            req = urllib.request.Request(url, headers=headers)
            ctx = ssl.create_default_context()
            
            with urllib.request.urlopen(req, timeout=15, context=ctx) as response:
                html = response.read().decode('utf-8', errors='ignore')
            
            results = []
            
            # Parse DuckDuckGo HTML results
            # Results are in <a class="result__a" href="...">title</a>
            # Snippets are in <a class="result__snippet">...</a>
            
            # Find all result blocks
            result_pattern = re.compile(
                r'<a[^>]*class="result__a"[^>]*href="([^"]*)"[^>]*>([^<]*)</a>.*?'
                r'<a[^>]*class="result__snippet"[^>]*>([^<]*)</a>',
                re.DOTALL | re.IGNORECASE
            )
            
            matches = result_pattern.findall(html)
            
            for match in matches[:num_results]:
                href, title, snippet = match
                # DuckDuckGo wraps URLs - extract actual URL
                if href.startswith("//duckduckgo.com/l/?uddg="):
                    # Extract actual URL from redirect
                    actual_url = urllib.parse.unquote(href.split("uddg=")[1].split("&")[0])
                else:
                    actual_url = href
                
                if actual_url and title.strip():
                    results.append({
                        "title": title.strip(),
                        "url": actual_url,
                        "snippet": snippet.strip() if snippet else ""
                    })
            
            # If regex didn't work, try simpler pattern
            if not results:
                # Look for result__url patterns
                url_pattern = re.compile(r'<a[^>]*class="result__url"[^>]*href="([^"]*)"[^>]*>([^<]*)</a>', re.IGNORECASE)
                title_pattern = re.compile(r'<a[^>]*class="result__a"[^>]*>([^<]*)</a>', re.IGNORECASE)
                
                urls = url_pattern.findall(html)
                titles = title_pattern.findall(html)
                
                for i, (url_match, title) in enumerate(zip(urls, titles)):
                    if i >= num_results:
                        break
                    href = url_match[0] if isinstance(url_match, tuple) else url_match
                    results.append({
                        "title": title.strip() if isinstance(title, str) else title[0].strip(),
                        "url": href,
                        "snippet": ""
                    })
            
            # Clean up URLs - extract actual URL from DuckDuckGo redirects
            for r in results:
                url = r.get("url", "")
                if "//duckduckgo.com/l/?uddg=" in url:
                    try:
                        # Extract the actual URL
                        encoded_url = url.split("uddg=")[1].split("&")[0]
                        r["url"] = urllib.parse.unquote(encoded_url)
                    except:
                        pass
                elif url.startswith("//"):
                    r["url"] = "https:" + url
            
            return results
            
        except Exception as e:
            # Log but don't fail - will try fallback
            return []
    
    def _search_google(self, query: str, num_results: int, api_key: str, cx: str) -> List[Dict[str, str]]:
        """Search using Google Custom Search API."""
        try:
            encoded_query = urllib.parse.quote_plus(query)
            url = f"https://www.googleapis.com/customsearch/v1?key={api_key}&cx={cx}&q={encoded_query}&num={num_results}"
            
            req = urllib.request.Request(url)
            ctx = ssl.create_default_context()
            
            with urllib.request.urlopen(req, timeout=15, context=ctx) as response:
                data = json.loads(response.read().decode('utf-8'))
            
            results = []
            for item in data.get("items", [])[:num_results]:
                results.append({
                    "title": item.get("title", ""),
                    "url": item.get("link", ""),
                    "snippet": item.get("snippet", "")
                })
            
            return results
            
        except Exception:
            return []
    
    def _search_searxng(self, query: str, num_results: int, searxng_url: str) -> List[Dict[str, str]]:
        """Search using SearXNG instance."""
        try:
            encoded_query = urllib.parse.quote_plus(query)
            url = f"{searxng_url}/search?q={encoded_query}&format=json"
            
            req = urllib.request.Request(url)
            req.add_header("Accept", "application/json")
            ctx = ssl.create_default_context()
            
            with urllib.request.urlopen(req, timeout=15, context=ctx) as response:
                data = json.loads(response.read().decode('utf-8'))
            
            results = []
            for item in data.get("results", [])[:num_results]:
                results.append({
                    "title": item.get("title", ""),
                    "url": item.get("url", ""),
                    "snippet": item.get("content", "")
                })
            
            return results
            
        except Exception:
            return []
    
    def _fetch_url_content(self, url: str) -> Dict[str, Any]:
        """Fetch and extract content from a URL."""
        if not url.startswith("http://") and not url.startswith("https://"):
            return {"error": "URL must start with http:// or https://"}
        
        try:
            headers = {
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
            }
            
            req = urllib.request.Request(url, headers=headers)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            
            with urllib.request.urlopen(req, timeout=30, context=ctx) as response:
                content = response.read().decode('utf-8', errors='ignore')
                content_type = response.headers.get('content-type', '')
            
            # Convert HTML to text
            if "text/html" in content_type:
                content = _html_to_text(content)
            
            # Truncate if too long
            if len(content) > 50000:
                content = content[:50000] + "\n\n... (truncated)"
            
            return {
                "url": url,
                "content_type": content_type,
                "content": content,
                "length": len(content)
            }
            
        except Exception as e:
            return {
                "url": url,
                "error": f"Failed to fetch: {str(e)}"
            }
    
    # ========================================================================
    # Browser Automation Tools (DPoP/SSO Testing)
    # ========================================================================
    
    def _build_browser_launch_tool(self) -> Tool:
        """Build browser launch tool."""
        
        BROWSER_LAUNCH_DESCRIPTION = """Launch a browser for DPoP/SSO testing.

This tool launches a real Chromium browser that you can use to:
1. Authenticate to apps with SSO/DPoP (manual login)
2. Capture DPoP key pairs created during auth
3. Sign arbitrary DPoP proofs using the captured keys (Oracle Attack)
4. Access cookies, localStorage, sessionStorage

The browser stays open across tool calls, maintaining auth state.

PARAMETERS:
- headless: Run without UI (default: false - you need UI for manual login)
- proxy: Optional proxy URL (e.g., "http://127.0.0.1:8080" to route through Burp)

WHEN TO USE:
- Testing DPoP-protected APIs (need browser's crypto to sign proofs)
- SSO flows that can't be captured via Burp
- Apps with anti-bot protections
- When you need to maintain authenticated browser state

WORKFLOW:
1. browser_launch → Opens browser
2. browser_navigate url="https://app.com/login" → Go to login page
3. browser_auth → Wait for manual authentication
4. browser_dpop_sign method="GET" url="https://api.com/resource" → Sign DPoP proof
5. Use the proof in http_request tool
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            headless = params.get("headless", False)
            proxy = params.get("proxy")
            
            from browser import get_browser, run_browser_async
            
            browser = get_browser()
            browser.headless = headless
            
            return run_browser_async(browser.launch(proxy=proxy))
        
        return Tool(
            name="browser_launch",
            description=BROWSER_LAUNCH_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "headless": {
                        "type": "boolean",
                        "description": "Run without UI (default: false)"
                    },
                    "proxy": {
                        "type": "string",
                        "description": "Proxy URL (e.g., http://127.0.0.1:8080 for Burp)"
                    }
                }
            },
            handler=handler
        )
    
    def _build_browser_navigate_tool(self) -> Tool:
        """Build browser navigation tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            url = params.get("url", "")
            wait_for = params.get("wait_for", "networkidle")
            
            if not url:
                return {"error": "url is required"}
            
            # Scope check before navigation
            scope_err = self._check_scope(url, "browser_navigate")
            if scope_err:
                return scope_err
            
            from browser import get_browser, run_browser_async
            
            browser = get_browser()
            if not browser.state.launched:
                return {"error": "Browser not launched. Call browser_launch first."}
            
            return run_browser_async(browser.navigate(url, wait_for))
        
        return Tool(
            name="browser_navigate",
            description="Navigate the browser to a URL. Use after browser_launch.",
            input_schema={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL to navigate to"
                    },
                    "wait_for": {
                        "type": "string",
                        "enum": ["load", "domcontentloaded", "networkidle"],
                        "description": "Wait condition (default: networkidle)"
                    }
                },
                "required": ["url"]
            },
            handler=handler
        )
    
    def _build_browser_auth_tool(self) -> Tool:
        """Build browser auth waiting tool."""
        
        BROWSER_AUTH_DESCRIPTION = """Wait for user to complete authentication in the browser.

The browser window is visible so the user can:
1. Enter username/password
2. Complete MFA (TOTP, SMS, push)
3. Handle SSO redirects (SAML, OIDC)
4. Approve consent screens

After auth completes, this tool:
- Captures all cookies (including httpOnly)
- Extracts localStorage and sessionStorage
- Identifies auth tokens (Bearer, JWT, etc.)
- Searches for DPoP keys

PARAMETERS:
- indicator_selector: CSS selector that appears after login (e.g., ".dashboard", "#user-menu")
- indicator_url_pattern: URL pattern that indicates success (e.g., "/dashboard", "/home")
- timeout: Max seconds to wait (default: 300 = 5 minutes)

TIP: Use one of the indicators so the tool knows when auth is complete.
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            selector = params.get("indicator_selector")
            url_pattern = params.get("indicator_url_pattern")
            timeout = params.get("timeout", 300)
            
            from browser import get_browser, run_browser_async
            
            browser = get_browser()
            if not browser.state.launched:
                return {"error": "Browser not launched. Call browser_launch first."}
            
            async def wait_auth():
                result = await browser.wait_for_auth(
                    indicator_selector=selector,
                    indicator_url_pattern=url_pattern,
                    timeout=timeout
                )
                
                # Also search for DPoP keys
                dpop_result = await browser.find_dpop_key()
                if dpop_result.get("likely_location"):
                    result["dpop"] = dpop_result
                
                return result
            
            return run_browser_async(wait_auth())
        
        return Tool(
            name="browser_auth",
            description=BROWSER_AUTH_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "indicator_selector": {
                        "type": "string",
                        "description": "CSS selector that appears after successful auth"
                    },
                    "indicator_url_pattern": {
                        "type": "string",
                        "description": "URL pattern indicating auth success (e.g., /dashboard)"
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Max seconds to wait (default: 300)"
                    }
                }
            },
            handler=handler
        )
    
    def _build_browser_dpop_sign_tool(self) -> Tool:
        """Build DPoP signing tool (Oracle Attack)."""
        
        DPOP_SIGN_DESCRIPTION = """Sign a DPoP proof using the browser's crypto (Oracle Attack).

This is the key capability for DPoP testing. The browser holds a non-extractable
private key, but we can still USE it to sign arbitrary proofs by calling
crypto.subtle.sign() through the page context.

HOW IT WORKS:
1. User authenticates → browser creates DPoP key pair
2. The private key is stored with extractable=false (can't export)
3. But we CAN call sign() with the key handle
4. We generate a DPoP proof for ANY method+URL combination
5. The resource server accepts it because the signature is valid

PARAMETERS:
- method: HTTP method (GET, POST, PUT, DELETE, etc.) — REQUIRED
- url: Target URL for the proof — REQUIRED
- access_token: Optional access token (creates 'ath' claim for token binding)
- nonce: Optional server nonce (from DPoP-Nonce header)

RETURNS:
- dpop_proof: The signed JWT to use in the DPoP header
- usage: How to use it in requests

EXAMPLE:
1. Sign proof: browser_dpop_sign method="GET" url="https://api.example.com/users"
2. Use in request: http_request method="GET" url="https://api.example.com/users" headers={"DPoP": "<proof>"}
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            method = params.get("method", "")
            url = params.get("url", "")
            access_token = params.get("access_token")
            nonce = params.get("nonce")
            
            if not method:
                return {"error": "method is required (GET, POST, etc.)"}
            if not url:
                return {"error": "url is required"}
            
            from browser import get_browser, run_browser_async
            
            browser = get_browser()
            if not browser.state.launched:
                return {"error": "Browser not launched. Call browser_launch first."}
            
            async def sign():
                # First try to find the key if not already found
                if not browser.state.dpop_key_location:
                    await browser.find_dpop_key()
                
                return await browser.sign_dpop_proof(
                    method=method,
                    url=url,
                    access_token=access_token,
                    nonce=nonce
                )
            
            return run_browser_async(sign())
        
        return Tool(
            name="browser_dpop_sign",
            description=DPOP_SIGN_DESCRIPTION,
            input_schema={
                "type": "object",
                "properties": {
                    "method": {
                        "type": "string",
                        "description": "HTTP method (GET, POST, PUT, DELETE, etc.)"
                    },
                    "url": {
                        "type": "string",
                        "description": "Target URL for the DPoP proof"
                    },
                    "access_token": {
                        "type": "string",
                        "description": "Access token to bind (creates 'ath' claim)"
                    },
                    "nonce": {
                        "type": "string",
                        "description": "Server nonce from DPoP-Nonce header"
                    }
                },
                "required": ["method", "url"]
            },
            handler=handler
        )
    
    def _build_browser_storage_tool(self) -> Tool:
        """Build browser storage access tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            storage_type = params.get("type", "all")
            domain = params.get("domain")
            
            from browser import get_browser, run_browser_async
            
            browser = get_browser()
            if not browser.state.launched:
                return {"error": "Browser not launched. Call browser_launch first."}
            
            async def get_storage():
                result = {}
                
                if storage_type in ["all", "cookies"]:
                    cookies = await browser.get_cookies(domain)
                    result["cookies"] = cookies
                
                if storage_type in ["all", "localStorage", "sessionStorage"]:
                    storage = await browser.get_storage()
                    if storage_type == "all":
                        result["localStorage"] = storage.get("localStorage", {})
                        result["sessionStorage"] = storage.get("sessionStorage", {})
                    elif storage_type == "localStorage":
                        result["localStorage"] = storage.get("localStorage", {})
                    elif storage_type == "sessionStorage":
                        result["sessionStorage"] = storage.get("sessionStorage", {})
                
                return result
            
            return run_browser_async(get_storage())
        
        return Tool(
            name="browser_storage",
            description="Get browser storage (cookies, localStorage, sessionStorage). Use after authentication to capture tokens.",
            input_schema={
                "type": "object",
                "properties": {
                    "type": {
                        "type": "string",
                        "enum": ["all", "cookies", "localStorage", "sessionStorage"],
                        "description": "Storage type to retrieve (default: all)"
                    },
                    "domain": {
                        "type": "string",
                        "description": "Filter cookies by domain"
                    }
                }
            },
            handler=handler
        )
    
    def _build_browser_execute_tool(self) -> Tool:
        """Build browser JavaScript execution tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            script = params.get("script", "")
            
            if not script:
                return {"error": "script is required"}
            
            from browser import get_browser, run_browser_async
            
            browser = get_browser()
            if not browser.state.launched:
                return {"error": "Browser not launched. Call browser_launch first."}
            
            return run_browser_async(browser.execute_js(script))
        
        return Tool(
            name="browser_execute",
            description="Execute JavaScript in the browser page context. Use for custom extraction or manipulation.",
            input_schema={
                "type": "object",
                "properties": {
                    "script": {
                        "type": "string",
                        "description": "JavaScript code to execute (can be async)"
                    }
                },
                "required": ["script"]
            },
            handler=handler
        )
    
    def _build_browser_close_tool(self) -> Tool:
        """Build browser close tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            from browser import get_browser, run_browser_async
            
            browser = get_browser()
            result = run_browser_async(browser.close())
            
            # Reset the global instance
            import browser as browser_module
            browser_module._browser_instance = None
            
            return result
        
        return Tool(
            name="browser_close",
            description="Close the browser and release resources. Call when done with browser testing.",
            input_schema={
                "type": "object",
                "properties": {}
            },
            handler=handler
        )
    
    def _build_browser_click_tool(self) -> Tool:
        """Build browser click tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            selector = params.get("selector", "")
            if not selector:
                return {"error": "selector is required"}
            
            from browser import get_browser, run_browser_async
            browser = get_browser()
            if not browser.state.launched:
                return {"error": "Browser not launched"}
            
            return run_browser_async(browser.click(selector))
        
        return Tool(
            name="browser_click",
            description="Click an element in the browser by CSS selector. Examples: '#submit', 'button.login', '[data-testid=\"login\"]'",
            input_schema={
                "type": "object",
                "properties": {
                    "selector": {
                        "type": "string",
                        "description": "CSS selector for the element to click"
                    }
                },
                "required": ["selector"]
            },
            handler=handler
        )
    
    def _build_browser_fill_tool(self) -> Tool:
        """Build browser fill tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            selector = params.get("selector", "")
            value = params.get("value", "")
            if not selector:
                return {"error": "selector is required"}
            
            from browser import get_browser, run_browser_async
            browser = get_browser()
            if not browser.state.launched:
                return {"error": "Browser not launched"}
            
            return run_browser_async(browser.fill(selector, value))
        
        return Tool(
            name="browser_fill",
            description="Fill an input field with text (clears existing content first). Use for forms, search boxes, etc.",
            input_schema={
                "type": "object",
                "properties": {
                    "selector": {
                        "type": "string",
                        "description": "CSS selector for the input field"
                    },
                    "value": {
                        "type": "string",
                        "description": "Text to fill in the field"
                    }
                },
                "required": ["selector", "value"]
            },
            handler=handler
        )
    
    def _build_browser_type_tool(self) -> Tool:
        """Build browser type tool (keystroke simulation)."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            selector = params.get("selector", "")
            text = params.get("text", "")
            if not selector or not text:
                return {"error": "selector and text are required"}
            
            from browser import get_browser, run_browser_async
            browser = get_browser()
            if not browser.state.launched:
                return {"error": "Browser not launched"}
            
            return run_browser_async(browser.type_text(selector, text))
        
        return Tool(
            name="browser_type",
            description="Type text into an element by simulating keystrokes (doesn't clear existing content). Slower but more realistic than fill.",
            input_schema={
                "type": "object",
                "properties": {
                    "selector": {
                        "type": "string",
                        "description": "CSS selector for the element"
                    },
                    "text": {
                        "type": "string",
                        "description": "Text to type"
                    }
                },
                "required": ["selector", "text"]
            },
            handler=handler
        )
    
    def _build_browser_press_tool(self) -> Tool:
        """Build browser key press tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            key = params.get("key", "")
            selector = params.get("selector")
            if not key:
                return {"error": "key is required"}
            
            from browser import get_browser, run_browser_async
            browser = get_browser()
            if not browser.state.launched:
                return {"error": "Browser not launched"}
            
            return run_browser_async(browser.press_key(key, selector))
        
        return Tool(
            name="browser_press",
            description="Press a keyboard key. Keys: Enter, Tab, Escape, ArrowUp, ArrowDown, Backspace, etc.",
            input_schema={
                "type": "object",
                "properties": {
                    "key": {
                        "type": "string",
                        "description": "Key to press (Enter, Tab, Escape, ArrowDown, etc.)"
                    },
                    "selector": {
                        "type": "string",
                        "description": "Optional: CSS selector to focus first"
                    }
                },
                "required": ["key"]
            },
            handler=handler
        )
    
    def _build_browser_content_tool(self) -> Tool:
        """Build browser content extraction tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            from browser import get_browser, run_browser_async
            browser = get_browser()
            if not browser.state.launched:
                return {"error": "Browser not launched"}
            
            return run_browser_async(browser.get_page_content())
        
        return Tool(
            name="browser_content",
            description="Get the current page content: title, URL, visible text, and interactive elements (buttons, links, inputs) with their selectors.",
            input_schema={
                "type": "object",
                "properties": {}
            },
            handler=handler
        )
    
    def _build_browser_screenshot_tool(self) -> Tool:
        """Build browser screenshot tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            path = params.get("path")
            
            from browser import get_browser, run_browser_async
            browser = get_browser()
            if not browser.state.launched:
                return {"error": "Browser not launched"}
            
            return run_browser_async(browser.screenshot(path))
        
        return Tool(
            name="browser_screenshot",
            description="Take a screenshot of the current browser page. Saved to ~/.vexor/screenshots/ by default.",
            input_schema={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Optional: custom path for screenshot"
                    }
                }
            },
            handler=handler
        )
    
    def _build_browser_wait_tool(self) -> Tool:
        """Build browser wait for selector tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            selector = params.get("selector", "")
            timeout = params.get("timeout", 30000)
            if not selector:
                return {"error": "selector is required"}
            
            from browser import get_browser, run_browser_async
            browser = get_browser()
            if not browser.state.launched:
                return {"error": "Browser not launched"}
            
            return run_browser_async(browser.wait_for_selector(selector, timeout))
        
        return Tool(
            name="browser_wait",
            description="Wait for an element to appear on the page. Use before clicking elements that load dynamically.",
            input_schema={
                "type": "object",
                "properties": {
                    "selector": {
                        "type": "string",
                        "description": "CSS selector to wait for"
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Max milliseconds to wait (default: 30000)"
                    }
                },
                "required": ["selector"]
            },
            handler=handler
        )


# ============================================================================
# Helper Classes
# ============================================================================

class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Handler that doesn't follow redirects."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ScopeAwareRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only when the destination is in scope."""

    def __init__(self, scope_policy, audit_log):
        self._scope = scope_policy
        self._audit = audit_log

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        decision = self._scope.validate_redirect(req.full_url, newurl)
        if not decision.allowed:
            self._audit.append({
                "operation": "redirect_blocked",
                "host": decision.host,
                "reason": decision.reason,
                "from_url": req.full_url,
                "to_url": newurl,
            })
            return None  # stop redirect chain
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _html_to_text(html: str) -> str:
    """Simple HTML to text conversion."""
    # Remove script and style elements
    html = re.sub(r'<script[^>]*>.*?</script>', '', html, flags=re.DOTALL | re.IGNORECASE)
    html = re.sub(r'<style[^>]*>.*?</style>', '', html, flags=re.DOTALL | re.IGNORECASE)
    
    # Convert common elements
    html = re.sub(r'<br\s*/?\s*>', '\n', html, flags=re.IGNORECASE)
    html = re.sub(r'</?p[^>]*>', '\n', html, flags=re.IGNORECASE)
    html = re.sub(r'</?div[^>]*>', '\n', html, flags=re.IGNORECASE)
    html = re.sub(r'<h[1-6][^>]*>(.*?)</h[1-6]>', r'\n## \1\n', html, flags=re.DOTALL | re.IGNORECASE)
    html = re.sub(r'<li[^>]*>(.*?)</li>', r'- \1\n', html, flags=re.DOTALL | re.IGNORECASE)
    
    # Remove remaining tags
    html = re.sub(r'<[^>]+>', '', html)
    
    # Decode entities
    html = html.replace('&nbsp;', ' ')
    html = html.replace('&lt;', '<')
    html = html.replace('&gt;', '>')
    html = html.replace('&amp;', '&')
    html = html.replace('&quot;', '"')
    
    # Clean up whitespace
    html = re.sub(r'\n\s*\n', '\n\n', html)
    html = re.sub(r' +', ' ', html)
    
    return html.strip()


# ============================================================================
# CLI for Testing
# ============================================================================

if __name__ == "__main__":
    print("Vexor Tool System")
    print("=" * 50)
    
    # Create registry without session
    registry = ToolRegistry()
    
    print(f"\nAvailable tools ({len(registry.get_tools())}):")
    for tool in registry.get_tools():
        print(f"  - {tool.name}")
    
    print("\nBedrock format for bash tool:")
    bash_tool = registry.get_tool("bash")
    if bash_tool:
        print(json.dumps(bash_tool.to_bedrock_format(), indent=2))
    
    # Test bash tool
    print("\n\nTesting bash tool:")
    result = registry.execute_tool("bash", {
        "command": "echo 'Hello from Vexor!'",
        "description": "Test echo command"
    })
    print(f"Result: {result}")
