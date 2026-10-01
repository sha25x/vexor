#!/usr/bin/env python3
"""
Vexor Tool System - Claude Tool Use Protocol Implementation

Implements the full tool system for the Vexor security agent:
- Tool dataclass with Bedrock Messages API format conversion
- Built-in security testing tools (bash, http_request, report_vulnerability, etc.)
- Tool registry and execution framework

Based on Vexor TypeScript implementation, adapted for Python/Bedrock.

Usage:
    from tools import ToolRegistry, Tool
    
    registry = ToolRegistry(session=session, skill_loader=skill_loader)
    tools = registry.get_tools()
    
    # Execute a tool
    result = registry.execute_tool("bash", {"command": "nmap -sV target.com"})
"""

import json
import logging
import os

log = logging.getLogger("vexor.tools")
import re
import subprocess
import urllib.parse
from dataclasses import dataclass
from datetime import datetime
from typing import Optional, List, Dict, Any, Callable

try:
    from .http_client import make_request, fetch_url, search_duckduckgo, html_to_text
except ImportError:
    from http_client import make_request, fetch_url, search_duckduckgo, html_to_text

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
# Lead detection — deterministic heuristic for "interesting" HTTP responses
# ============================================================================

# ponytail: simple string-match heuristics. Covers the standard signals a
# pentester would notice. Upgrade path: add Jaccard body-diff vs baseline.
_INTERESTING_BODY_PATTERNS = re.compile(
    r"(?i)"
    r"(?:sql\s*(?:syntax|error|exception))"       # SQL errors
    r"|(?:ORA-\d{5})"                             # Oracle errors
    r"|(?:pg_query|PG::)"                          # Postgres errors
    r"|(?:Traceback \(most recent call last\))"    # Python stack trace
    r"|(?:at \S+\.java:\d+\))"                     # Java stack trace
    r"|(?:at \S+ \([\w/]+\.(?:js|ts):\d+:\d+\))"  # Node stack trace
    r"|(?:Fatal error:.*on line \d+)"              # PHP fatal
    r"|(?:\/(?:etc|proc|var|home)\/\w+)"           # Unix path disclosure
    r"|(?:C:\\\\(?:Windows|Users|inetpub)\\\\)"    # Windows path disclosure
    r"|(?:(?:access[_ ]?token|api[_ ]?key|secret[_ ]?key)\s*[:=])" # leaked creds
    r"|(?:root:[x*]:0:0:)"                         # /etc/passwd content
    r"|(?:BEGIN (?:RSA |DSA )?PRIVATE KEY)"        # leaked key
)


def _response_is_interesting(status: int, body: str) -> bool:
    """Return True if an HTTP response suggests a promising lead.

    Heuristics (all deterministic — no LLM, no network):
    - Server error (5xx) — unexpected backend behavior
    - Body contains vulnerability indicators (SQL errors, stack traces,
      path disclosure, credential leaks)
    """
    if 500 <= status <= 599:
        return True
    if body and _INTERESTING_BODY_PATTERNS.search(body[:4000]):
        return True
    return False


# ============================================================================
# Phase 2C: Canary prober — write→marker→read→diff→fire lead
# ============================================================================

import random
import string

_CANARY_PREFIX = "vxcan_"

def _make_canary() -> str:
    """Short random marker that won't appear naturally in responses."""
    return _CANARY_PREFIX + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))

# SSTI canary: if {{7*7}} evaluates to 49, it's server-side template injection
_SSTI_CANARY = "{{7*7}}"
_SSTI_EVAL = "49"

# SQLi canary: single quote triggers SQL syntax errors in unescaped params
_SQLI_CANARY = "'"
_SQLI_ERROR_PATTERNS = re.compile(
    r"(?i)(?:sql\s*(?:syntax|error|exception))|(?:ORA-\d{5})|(?:pg_query|PG::)"
    r"|(?:mysql_fetch)|(?:sqlite3\.OperationalError)|(?:SQLSTATE)"
    r"|(?:unterminated quoted string)|(?:near \".+?\":)"
)

# Command injection canary: if echo output appears, command was executed
_CMDI_CANARY_TPL = "$(echo {tag})"  # or backtick variant
_CMDI_CANARY_TPL2 = "`echo {tag}`"

# Stage 1 auto-note signals: sensitive data exposure in a response body.
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
_SENSITIVE_KEYS_RE = re.compile(
    r'"(password|passwordHash|hash|token|totpSecret|secret|apiKey|'
    r'privateKey|ssn|creditCard|cvv)"\s*:', re.I)


def _guess_readback_urls(write_url: str) -> list:
    """Heuristic: given a write URL, guess where the value might be rendered.

    ponytail: covers the common patterns (set→get, POST path→GET path).
    Ceiling: misses async renders (email, queue). Acceptable for PoC.
    """
    from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
    parsed = urlparse(write_url)
    urls = []
    path = parsed.path

    # Pattern 1: /name/set → /name/get
    if "/set" in path:
        get_path = path.replace("/set", "/get", 1)
        urls.append(urlunparse(parsed._replace(path=get_path, query="")))

    # Pattern 2: /api/set?url=X → /api/get
    if "/set" in path:
        get_path = path.replace("/set", "/get", 1)
        urls.append(urlunparse(parsed._replace(path=get_path, query="")))

    # Pattern 3: same path with GET (POST /page → GET /page)
    urls.append(urlunparse(parsed._replace(query="")))

    # Pattern 4: strip trailing /set or /update, try parent
    for suffix in ("/set", "/update", "/create", "/add"):
        if path.endswith(suffix):
            parent = path[:len(path) - len(suffix)]
            if parent:
                urls.append(urlunparse(parsed._replace(path=parent, query="")))

    # Dedupe preserving order
    seen = set()
    unique = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            unique.append(u)
    return unique[:3]  # cap at 3 read-backs


# ============================================================================
# Tool-result projection for LLM history (signal-aware truncation)
# ============================================================================

_FILTER_CAP = 2000          # chars of any tool result that reach LLM history
_SKILL_CAP = 3072           # skill load results get more headroom (prompt data)
_HTTP_TOOLS = {"http_request", "burp_send_request", "webfetch"}


def _footer(hidden: int, receipt_id: str = "") -> str:
    rid = f"; receipt_id={receipt_id}" if receipt_id else ""
    return f"\n[… {hidden} chars hidden{rid} — use receipt_read for full body]"


def _matched_lines_with_ctx(body: str, ctx: int = 3) -> Optional[str]:
    """Return matched line ± ctx lines for the first interesting-pattern hit."""
    lines = body.splitlines()
    for i, line in enumerate(lines):
        if _INTERESTING_BODY_PATTERNS.search(line):
            lo, hi = max(0, i - ctx), min(len(lines), i + ctx + 1)
            return "\n".join(lines[lo:hi])
    return None


def filter_tool_output(tool_name: str, result: Dict[str, Any]) -> str:
    """Project a tool result dict to a compact string for LLM history.

    Contract: full fidelity lives in the receipt store / session memory;
    this projection only needs to let the LLM decide its next step.
    Every hidden byte is announced with a footer + receipt_id so the agent
    can rehydrate anything it actually needs.
    """
    if not isinstance(result, dict):
        text = str(result)
        return text[:_FILTER_CAP] + (_footer(len(text) - _FILTER_CAP) if len(text) > _FILTER_CAP else "")

    receipt_id = str(result.get("receipt_id", "") or "")

    if tool_name in _HTTP_TOOLS:
        status = result.get("status", "?")
        body = result.get("body", result.get("content", "")) or ""
        headers = {k: v for k, v in (result.get("headers") or {}).items()
                   if k.lower() in ("content-type", "server", "content-length",
                                    "x-powered-by", "location", "set-cookie")}
        hdr = " ".join(f"{k}={v}" for k, v in list(headers.items())[:6])
        head = f"status={status} {hdr}".strip()
        if 500 <= status <= 599 or _response_is_interesting(status, body):
            hit = _matched_lines_with_ctx(body)
            kept = []
            if hit:
                kept.append(hit[:1200])
            tail = body[-500:]
            if tail not in (hit or ""):
                kept.append(f"…tail:\n{tail}")
            return _truncate_with_footer(head + "\n" + "\n".join(kept),
                                         len(body) + len(head), receipt_id)
        return _truncate_with_footer(f"{head}\n{body[:500]}",
                                     len(body) + len(head), receipt_id)

    if tool_name == "bash":
        exit_code = result.get("exit_code", 0)
        output = str(result.get("output", ""))
        n = 10 if exit_code == 0 else 15
        lines = output.splitlines()
        if len(lines) > 2 * n:
            output = "\n".join(lines[:n]) + f"\n[… {len(lines) - 2*n} lines hidden]\n" + "\n".join(lines[-n:])
        head = f"exit_code={exit_code}"
        return _truncate_with_footer(head + "\n" + output,
                                     len(output), receipt_id, cap=_FILTER_CAP)

    if tool_name == "skill":
        # Skill load results: keep metadata + YAML frontmatter + section map,
        # then the head of the body. Full text rehydrates via
        # `skill action="load"` receipt-free (cache hit) or receipt_read.
        content = result.get("content", "") or ""
        meta = {k: v for k, v in result.items() if k != "content"}
        frontmatter, section_map = _skill_skeleton(content)
        kept = json.dumps(meta, default=str)[:500] + "\n"
        if frontmatter:
            kept += frontmatter + "\n"
        if section_map:
            kept += section_map + "\n"
        kept += content[:_SKILL_CAP]
        return _truncate_with_footer(kept, len(content), receipt_id, cap=_SKILL_CAP + 700)

    if tool_name == "receipt_read":
        # The whole point is rehydration — give it generous headroom.
        text = json.dumps(result, default=str)
        cap = 8192
        return text[:cap] + (_footer(len(text) - cap) if len(text) > cap else "")

    # everything else — hard cap
    text = json.dumps(result, default=str)
    return text[:_FILTER_CAP] + (_footer(len(text) - _FILTER_CAP, receipt_id)
                                 if len(text) > _FILTER_CAP else "")


def _truncate_with_footer(text: str, original_len: int,
                          receipt_id: str, cap: int = _FILTER_CAP) -> str:
    """Always announce cuts: if we didn't surface the entire original, the
    model gets a footer telling it how much was hidden and where to fetch it."""
    if len(text) > cap:
        return text[:cap] + _footer(max(original_len - cap, 0), receipt_id)
    if original_len > len(text):
        return text + _footer(original_len - len(text), receipt_id)
    return text


def _skill_skeleton(content: str) -> tuple:
    """Extract YAML frontmatter + markdown section index from a SKILL.md body."""
    fm = ""
    if content.startswith("---"):
        end = content.find("\n---", 3)
        if end != -1:
            fm = content[:end + 4]
    idx = [ln for ln in content.splitlines() if ln.startswith("## ")]
    section_map = "\n".join(idx[:30])
    return fm, section_map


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
# Constitution helpers — build and persist per-target attack heuristics
# from confirmed findings so the agent carries forward what it learned.
# ============================================================================

def _constitution_key(target: str) -> str:
    import hashlib
    return f"constitutions_{hashlib.sha256(target.encode()).hexdigest()[:8]}"


def _update_constitutions(session, finding_store, world, llm) -> None:
    """Rebuild attack constitutions from all confirmed findings and save.

    Called immediately after every confirmed finding so the current session
    benefits, not just the next one. Runs in a best-effort fire-and-forget
    thread so it doesn't block the tool response.
    ponytail: O(n) over confirmed findings each call — acceptable at <100
    findings per session; upgrade path is incremental diff if it shows up slow.
    """
    import threading
    threading.Thread(
        target=_build_and_save_constitutions,
        args=(session, finding_store, world, llm),
        daemon=True,
    ).start()


def _build_and_save_constitutions(session, finding_store, world, llm) -> None:
    """Blocking worker — runs in background thread."""
    try:
        from .findings import FindingStatus
    except ImportError:
        from findings import FindingStatus

    confirmed = finding_store.list_by_status(FindingStatus.CONFIRMED) if finding_store else []
    if not confirmed:
        return

    target = (world.target if world else None) or \
             session.memory_read("target") or "unknown"

    # Build a compact findings summary for the LLM
    lines = []
    for f in confirmed[:30]:  # cap to avoid giant prompts
        lines.append(f"- [{f.severity_estimate}] {f.title} | endpoint: {f.endpoint} "
                     f"| vector: {f.attack_vector} | diff: {f.observable_difference[:100]}")
    findings_text = "\n".join(lines)

    prompt = f"""You are a senior pentester. Below are confirmed vulnerabilities found on {target}.

{findings_text}

Derive 5-10 short, actionable attack heuristics for future testing of this same target.
Each rule should say WHAT to test and WHY it is likely to work here, based on the patterns above.
Be specific to this app — not generic OWASP advice.

Examples of good rules:
- "All /app-api/{{system_id}}/* endpoints lack ownership checks — IDOR-test every new numeric ID path first"
- "Admin endpoints at /api/admin/* return 403 but /api/admin/app-settings is misconfigured — always probe siblings"

Return a JSON array of strings, nothing else. Max 10 rules, max 120 chars each."""

    try:
        response = llm._invoke(
            messages=[{"role": "user", "content": prompt}],
            system="Output only a JSON array of strings. No prose.",
            max_tokens=512,
        )
        content = response.get("content", [])
        text = next((b.get("text", "") for b in content
                     if isinstance(b, dict) and b.get("type") == "text"), "")
        import re, json as _json
        m = re.search(r'\[.*\]', text, re.DOTALL)
        if not m:
            return
        rules = _json.loads(m.group(0))
        if not isinstance(rules, list):
            return
        rules = [r for r in rules if isinstance(r, str)][:10]
    except Exception:
        return  # best-effort, never crash the agent

    key = _constitution_key(target)
    existing = session.memory_read(key) or []
    # Merge: keep old rules that aren't superseded, add new ones
    merged = list({r: None for r in existing + rules}.keys())[:15]
    session.memory_write(key, merged)
    log.info(f"[constitution] {len(merged)} rules saved for {target}")


# ============================================================================
# Tool Descriptions (from Vexor .txt files)
# ============================================================================

BASH_DESCRIPTION = """Execute a shell command on the system.

DO NOT use bash/curl for HTTP requests to the target — use http_request instead.
http_request routes through Burp for operator visibility and captures receipts for evidence.
bash/curl bypasses scope checks, budget tracking, and receipt capture.

Use bash for:
- Security scanning tools (nmap, nikto, nuclei, sqlmap, etc.)
- DNS/network recon (dig, whois, traceroute)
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
When Burp Suite is connected, requests are automatically routed through Burp for operator visibility. Falls back to direct HTTP when Burp is unavailable."""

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

BURP_SEND_REQUEST_DESCRIPTION = """Send a raw HTTP request through Burp Suite and return the response.

When Burp is connected, the request is logged in Burp's proxy history for operator inspection. When Burp is unavailable, the raw request is parsed and sent via the requests library so the assessment continues uninterrupted. The response indicates which transport was used (via: "burp" or "fallback")."""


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
                 finding_store=None, credential_store=None, receipt_store=None,
                 world=None, structured_context=None, context_manager=None):
        self.session = session
        self.skill_loader = skill_loader
        self.config = config or {}
        self.scope_policy = scope_policy  # ScopePolicy instance, None = no enforcement
        self.budget = budget  # ExecutionBudget instance, None = no enforcement
        self.finding_store = finding_store  # FindingStore instance, None = legacy mode
        self.credential_store = credential_store  # CredentialStore instance, None = no redaction
        self.receipt_store = receipt_store  # ReceiptStore instance, None = no capture
        # WorldModel instance, None = no state accumulation. structured_context /
        # context_manager kwargs kept as aliases for pre-collapse callers.
        self.world = world if world is not None else (structured_context or context_manager)
        self.subagent_orchestrator = None
        
        # Audit log for scope denials and budget events
        self.audit_log: List[Dict[str, Any]] = []
        
        # Loaded skills context
        self._loaded_skills: Dict[str, str] = {}
        
        # Memory store
        self._memory: Dict[str, Any] = {}
        
        # Burp MCP transport: probe once, cache result
        self._burp_url = os.environ.get("BURP_MCP_URL", "http://127.0.0.1:9876")
        self._burp_available = self._probe_burp()

        # Phase 2C: canary prober — (url_path, param_name) tuples already tested
        self._canary_tested: set = set()
        # Anti-redo (fix #5): (method url body) -> (count, last_response_hash).
        # Lets http_request warn when the agent re-issues an identical request
        # whose response has NOT changed — non-destructive thrash suppression.
        self._req_history: Dict[str, tuple] = {}

        # Build tools
        self._tools = self._build_tools()
    
    def _probe_burp(self) -> bool:
        """Check if Burp MCP-over-SSE is reachable. Called once at init.

        ponytail: SSE is chunked-encoded, http.client.read() hangs.
        Raw socket recv with 2s timeout is the simplest probe.
        """
        import socket
        try:
            bp = urllib.parse.urlparse(self._burp_url)
            host = bp.hostname or "127.0.0.1"
            port = bp.port or 9876
            s = socket.create_connection((host, port), timeout=2)
            s.sendall(f"GET / HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
            data = s.recv(4096)
            s.close()
            return b"endpoint" in data and b"sessionId" in data
        except Exception:
            return False

    def _call_burp_mcp(self, tool_name: str, arguments: Dict[str, Any],
                       timeout: int = 30) -> Optional[str]:
        """Call any Burp MCP tool via SSE + JSON-RPC. Returns raw text content or None.

        ponytail: single transport for all Burp tools. Raw sockets because
        http.client chokes on chunked SSE.
        """
        import socket
        burp_parsed = urllib.parse.urlparse(self._burp_url)
        burp_host = burp_parsed.hostname or "127.0.0.1"
        burp_port = burp_parsed.port or 9876

        try:
            # 1. SSE handshake → get session endpoint
            sse_sock = socket.create_connection((burp_host, burp_port), timeout=timeout)
            sse_sock.sendall(f"GET / HTTP/1.1\r\nHost: {burp_host}:{burp_port}\r\n\r\n".encode())
            init_data = sse_sock.recv(4096).decode("utf-8", errors="ignore")
            session_path = None
            for line in init_data.split("\n"):
                if line.startswith("data:"):
                    session_path = line[5:].strip()
                    break
            if not session_path:
                sse_sock.close()
                return None

            # 2. POST JSON-RPC
            rpc_body = json.dumps({
                "jsonrpc": "2.0", "id": 1,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments}
            })
            post_sock = socket.create_connection((burp_host, burp_port), timeout=timeout)
            post_sock.sendall((
                f"POST {session_path} HTTP/1.1\r\n"
                f"Host: {burp_host}:{burp_port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(rpc_body)}\r\n"
                f"\r\n{rpc_body}"
            ).encode())
            post_sock.recv(4096)
            post_sock.close()

            # 3. Read SSE result
            # ponytail: SSE is chunked, so double-newline can be \r\n\r\n not \n\n
            sse_sock.settimeout(timeout)
            result_data = b""
            while len(result_data) < 262144:
                try:
                    chunk = sse_sock.recv(4096)
                    if not chunk:
                        break
                    result_data += chunk
                    if b"data:" in result_data and (b"\n\n" in result_data or b"\r\n\r\n" in result_data):
                        break
                except socket.timeout:
                    break
            sse_sock.close()

            # Parse JSON-RPC result from SSE (strip chunk framing)
            text = result_data.decode("utf-8", errors="ignore")
            for line in text.split("\n"):
                line = line.strip()
                if line.startswith("data:") and "{" in line:
                    data = line[5:].strip()
                    if data.startswith("{"):
                        rpc_result = json.loads(data)
                        content = rpc_result.get("result", {}).get("content", [])
                        if content:
                            return content[0].get("text", "")
            return None
        except Exception:
            return None

    def _send_via_burp(self, method: str, url: str, headers: Dict[str, str],
                       body: Optional[str], timeout: int) -> Optional[Dict[str, Any]]:
        """Send HTTP request through Burp. Delegates to _call_burp_mcp."""
        parsed = urllib.parse.urlparse(url)
        hostname = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        uses_https = parsed.scheme == "https"

        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        h = dict(headers) if headers else {}
        h.setdefault("Host", hostname if port in (80, 443) else f"{hostname}:{port}")
        header_lines = "\r\n".join(f"{k}: {v}" for k, v in h.items())
        raw = f"{method.upper()} {path} HTTP/1.1\r\n{header_lines}\r\n\r\n"
        if body:
            raw += body

        response_text = self._call_burp_mcp("send_http1_request", {
            "content": raw, "targetHostname": hostname,
            "targetPort": port, "usesHttps": uses_https,
        }, timeout)
        if not response_text:
            return None

        # Parse Burp's HttpRequestResponse format
        resp_part = response_text
        if "httpResponse=" in resp_part:
            resp_part = resp_part.split("httpResponse=", 1)[1]
            if ", messageAnnotations=" in resp_part:
                resp_part = resp_part.split(", messageAnnotations=")[0]

        status_code = 0
        resp_headers = {}
        resp_body = ""
        if resp_part.startswith("HTTP/"):
            parts = resp_part.split("\r\n\r\n", 1)
            header_block = parts[0]
            resp_body = parts[1] if len(parts) > 1 else ""
            for i, hl in enumerate(header_block.split("\r\n")):
                if i == 0:
                    try:
                        status_code = int(hl.split(" ", 2)[1])
                    except (IndexError, ValueError):
                        pass
                elif ": " in hl:
                    k, v = hl.split(": ", 1)
                    resp_headers[k] = v

        return {
            "status": status_code, "headers": resp_headers,
            "body": resp_body, "url": url, "via": "burp",
        }

    def _build_burp_mcp_tools(self) -> List[Tool]:
        """Hardcoded Burp MCP tools for cold-start. Returns list of Tool objects.

        ponytail: tool defs are static, handlers close over _call_burp_mcp.
        Only high-value tools — skip encoding utils (stdlib), config setters,
        editor manipulation.
        """
        tools = []

        # ── Scanner Issues ──
        def _scanner_issues(params):
            text = self._call_burp_mcp("get_scanner_issues", {
                "count": params.get("count", 50),
                "offset": params.get("offset", 0),
            })
            return {"result": text} if text else {"error": "Burp scanner unavailable"}

        tools.append(Tool(
            name="burp_scanner_issues",
            description="Get issues found by Burp's passive/active scanner. Free vuln intel — check this before manual testing.",
            input_schema={
                "type": "object",
                "properties": {
                    "count": {"type": "integer", "description": "Max issues to return (default 50)"},
                    "offset": {"type": "integer", "description": "Pagination offset (default 0)"},
                },
            },
            handler=_scanner_issues,
        ))

        # ── Proxy History ──
        def _proxy_history(params):
            text = self._call_burp_mcp("get_proxy_http_history", {
                "count": params.get("count", 50),
                "offset": params.get("offset", 0),
            })
            return {"result": text} if text else {"error": "Burp proxy history unavailable"}

        tools.append(Tool(
            name="burp_proxy_history",
            description="Get recent items from Burp proxy history. Useful during recon to see what traffic has been captured.",
            input_schema={
                "type": "object",
                "properties": {
                    "count": {"type": "integer", "description": "Max items (default 50)"},
                    "offset": {"type": "integer", "description": "Pagination offset (default 0)"},
                },
            },
            handler=_proxy_history,
        ))

        # ── Proxy History Regex ──
        def _proxy_history_regex(params):
            text = self._call_burp_mcp("get_proxy_http_history_regex", {
                "count": params.get("count", 50),
                "offset": params.get("offset", 0),
                "regex": params.get("regex", ".*"),
            })
            return {"result": text} if text else {"error": "Burp proxy history unavailable"}

        tools.append(Tool(
            name="burp_proxy_history_regex",
            description="Search Burp proxy history with a regex filter. Find specific endpoints or response patterns.",
            input_schema={
                "type": "object",
                "properties": {
                    "regex": {"type": "string", "description": "Java regex to filter history"},
                    "count": {"type": "integer", "description": "Max items (default 50)"},
                    "offset": {"type": "integer", "description": "Pagination offset (default 0)"},
                },
                "required": ["regex"],
            },
            handler=_proxy_history_regex,
        ))

        # ── Collaborator: Generate Payload ──
        def _collab_generate(params):
            text = self._call_burp_mcp("generate_collaborator_payload", {
                "customData": params.get("custom_data", ""),
            })
            return {"result": text} if text else {"error": "Burp Collaborator unavailable"}

        tools.append(Tool(
            name="burp_collaborator_generate",
            description="Generate a Burp Collaborator payload URL for OOB testing (SSRF, blind XXE, blind SQLi). Inject this into requests, then poll with burp_collaborator_poll.",
            input_schema={
                "type": "object",
                "properties": {
                    "custom_data": {"type": "string", "description": "Optional tag to identify this payload"},
                },
            },
            handler=_collab_generate,
        ))

        # ── Collaborator: Poll Interactions ──
        def _collab_poll(params):
            text = self._call_burp_mcp("get_collaborator_interactions", {
                "payloadId": params.get("payload_id", ""),
            })
            return {"result": text} if text else {"error": "No interactions or Collaborator unavailable"}

        tools.append(Tool(
            name="burp_collaborator_poll",
            description="Poll Burp Collaborator for OOB interactions (DNS, HTTP, SMTP). Use after injecting a collaborator payload.",
            input_schema={
                "type": "object",
                "properties": {
                    "payload_id": {"type": "string", "description": "Payload ID from burp_collaborator_generate"},
                },
            },
            handler=_collab_poll,
        ))

        # ── Create Repeater Tab ──
        def _repeater(params):
            text = self._call_burp_mcp("create_repeater_tab", {
                "content": params.get("content", ""),
                "targetHostname": params.get("target_hostname", ""),
                "targetPort": params.get("target_port", 443),
                "usesHttps": params.get("uses_https", True),
                "tabName": params.get("tab_name", ""),
            })
            return {"result": text or "Sent to Repeater"}

        tools.append(Tool(
            name="burp_create_repeater",
            description="Send a raw HTTP request to Burp Repeater for manual operator investigation. Use when you find something interesting the operator should explore.",
            input_schema={
                "type": "object",
                "properties": {
                    "content": {"type": "string", "description": "Raw HTTP request (with \\r\\n line endings)"},
                    "target_hostname": {"type": "string", "description": "Target host"},
                    "target_port": {"type": "integer", "description": "Target port (default 443)"},
                    "uses_https": {"type": "boolean", "description": "Use HTTPS (default true)"},
                    "tab_name": {"type": "string", "description": "Name for the Repeater tab"},
                },
                "required": ["content", "target_hostname"],
            },
            handler=_repeater,
        ))

        # ── Send to Intruder ──
        def _intruder(params):
            text = self._call_burp_mcp("send_to_intruder", {
                "content": params.get("content", ""),
                "targetHostname": params.get("target_hostname", ""),
                "targetPort": params.get("target_port", 443),
                "usesHttps": params.get("uses_https", True),
                "tabName": params.get("tab_name", ""),
            })
            return {"result": text or "Sent to Intruder"}

        tools.append(Tool(
            name="burp_send_to_intruder",
            description="Send a raw HTTP request to Burp Intruder for fuzzing. Mark payload positions with \u00a7 markers.",
            input_schema={
                "type": "object",
                "properties": {
                    "content": {"type": "string", "description": "Raw HTTP request with \u00a7payload\u00a7 markers"},
                    "target_hostname": {"type": "string", "description": "Target host"},
                    "target_port": {"type": "integer", "description": "Target port (default 443)"},
                    "uses_https": {"type": "boolean", "description": "Use HTTPS (default true)"},
                    "tab_name": {"type": "string", "description": "Name for the Intruder tab"},
                },
                "required": ["content", "target_hostname"],
            },
            handler=_intruder,
        ))

        return tools

    def _send_request(self, method: str, url: str, headers: Dict[str, str] = None,
                      body: str = None, follow_redirects: bool = True,
                      timeout: int = 30) -> Dict[str, Any]:
        """Primary HTTP transport. Tries Burp MCP first, falls back to requests lib.

        ponytail: one seam for all HTTP tools. Burp gives operator visibility;
        requests lib is the fallback when Burp isn't running.
        """
        if self._burp_available:
            log.debug(f"[HTTP] Attempting Burp route for {method} {url}")
            result = self._send_via_burp(method, url, headers or {}, body, timeout)
            if result is not None:
                log.debug(f"[HTTP] Burp success: status={result.get('status')}")
                result["via"] = "burp"
                return result
            # Burp failed — fall through to requests lib
            log.debug(f"[HTTP] Burp failed, falling back to requests")
        else:
            log.debug(f"[HTTP] Burp unavailable, using requests for {method} {url}")
        result = make_request(method=method, url=url, headers=headers, body=body,
                            follow_redirects=follow_redirects, timeout=timeout)
        result["via"] = "requests"
        return result

    def _capture_receipt(self, result: Dict[str, Any], method: str, url: str,
                         headers: Dict[str, str] = None, body: str = None,
                         tool_name: str = "") -> Dict[str, Any]:
        """Capture an HTTP result as a receipt. Mutates result to add receipt_id.
        Also writes endpoint fact to the world model."""
        if self.receipt_store is not None and isinstance(result, dict) and "error" not in result:
            rid = self.receipt_store.capture(
                method=method, url=result.get("url", url),
                request_headers=headers or {},
                request_body=body,
                status=result.get("status", 0),
                response_headers=result.get("headers", {}),
                response_body=result.get("body", result.get("content", "")),
                tool_name=tool_name,
            )
            result["receipt_id"] = rid
            # Persist a cap-and-hashed receipt summary into the world graph so
            # evidence survives reload (receipts are otherwise in-memory only).
            if self.world:
                try:
                    self.world.attach_receipt({
                        "id": rid, "method": method, "url": result.get("url", url),
                        "status": result.get("status", 0),
                        "response_body": result.get("body", result.get("content", "")),
                        "tool_name": tool_name,
                    })
                except Exception:
                    pass
            # ponytail: accumulate endpoint facts from HTTP responses
            if self.world:
                try:
                    from urllib.parse import urlparse
                    parsed = urlparse(result.get("url", url))
                    path = parsed.path or "/"
                    status = result.get("status", 0)
                    # Record endpoint with status as the value
                    self.world.add_fact(
                        "endpoint", f"{method} {path}",
                        f"status={status}", confidence=0.3,
                        source_tool=tool_name,
                    )
                    # ponytail: auto-track that this endpoint was tested,
                    # so coverage gap works without LLM calling log_test_case
                    self.world.tested_techniques.add(f"{method} {path}:http_tested")
                    # High-value: record server header as technology fact
                    resp_headers = result.get("headers", {})
                    server = resp_headers.get("Server") or resp_headers.get("server", "")
                    if server:
                        self.world.add_fact(
                            "technology", "server", server,
                            confidence=0.8, source_tool=tool_name,
                        )
                except Exception:
                    pass
        return result

    def _flag_repeat(self, method: str, url: str, body: Any,
                     result: Dict[str, Any]) -> Dict[str, Any]:
        """Fix #5: non-destructive thrash suppression.

        When the same (method, url, body) returns a response byte-identical to a
        prior attempt, annotate the result so the model stops re-issuing it.
        NEVER blocks: a re-read whose response CHANGED (the observable basis of a
        chain, e.g. GET /name/get after a new set) is not flagged, so legitimate
        chaining keeps working.
        """
        if not isinstance(result, dict) or "error" in result:
            return result
        try:
            import hashlib as _h
            key = f"{method} {url} {body or ''}"
            body_txt = result.get("body", result.get("content", "")) or ""
            rhash = _h.sha256(f"{result.get('status', '')}:{body_txt}".encode()).hexdigest()[:16]
            prev = self._req_history.get(key)
            if prev and prev[1] == rhash:
                count = prev[0] + 1
                self._req_history[key] = (count, rhash)
                result["repeat_warning"] = (
                    f"IDENTICAL to {count} prior request(s): same status and body. "
                    "This response has NOT changed — do NOT repeat this request. "
                    "Change a parameter, run a state-changing request first, then "
                    "re-read, or move to a different branch/endpoint.")
            else:
                self._req_history[key] = ((prev[0] + 1) if prev else 1, rhash)
        except Exception:
            pass
        return result

    def _canary_capture(self, method: str, url: str, headers: Dict[str, str],
                        body: Any, result: Dict[str, Any]) -> str:
        """Capture a canary-prober request as a receipt; return receipt_id or ''.
        The prober's own HTTP goes through _send_request (no auto-capture), so
        auto-filing a finding needs receipts captured here."""
        if self.receipt_store is None or not isinstance(result, dict) or "error" in result:
            return ""
        try:
            return self.receipt_store.capture(
                method=method, url=result.get("url", url),
                request_headers=headers or {}, request_body=body,
                status=result.get("status", 0),
                response_headers=result.get("headers", {}),
                response_body=result.get("body", result.get("content", "")),
                tool_name="canary_prober")
        except Exception:
            return ""

    def _autofile_canary(self, *, endpoint: str, attack_vector: str, title: str,
                         severity: str, baseline_rid: str, test_rid: str,
                         baseline_excerpt: str, test_excerpt: str,
                         observable_difference: str, replay_request: dict):
        """Fix #1: turn a harness-DETECTED canary chain into a filed, confirmed
        finding — without waiting on the model to run the 3-gate ceremony.

        Best-effort: needs a finding store and two captured receipts. Deterministic
        proof (a canary that evaluated) files straight to CONFIRMED, which seeds
        the vulnerability fact the planner's chain proposer reads (fix #3)."""
        if not self.finding_store or not baseline_rid or not test_rid:
            return None
        try:
            finding = self.finding_store.log_candidate({
                "title": title,
                "severity_estimate": severity,
                "endpoint": endpoint,
                "attack_vector": attack_vector,
                "baseline_receipt_id": baseline_rid,
                "test_receipt_id": test_rid,
                "baseline_excerpt": (baseline_excerpt[:500] or "(empty baseline)"),
                "test_excerpt": (test_excerpt[:500] or "(empty test)"),
                "observable_difference": observable_difference,
                "replay_request": replay_request or {},
                "task_id": "canary_prober",
            })
            finding.status = FindingStatus.CONFIRMED
            if self.world:
                self.world.add_fact(
                    "vulnerability", finding.id,
                    f"[{severity}] {title} @ {endpoint}",
                    confidence=0.9, source_tool="canary_prober")
                self.world.tested_techniques.add(f"{endpoint}:{attack_vector}")
                self.world.mark_task_done(f"Auto-filed {attack_vector} on {endpoint}")
            log.info(f"[CANARY] auto-filed CONFIRMED finding {finding.id}: {title}")
            return finding
        except Exception as e:
            log.debug(f"Canary auto-file failed: {e}")
            return None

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
        # Update shared state from tool results
        self._update_state_from_result(name, params, result)
        return result
    
    def _update_state_from_result(self, tool_name: str, tool_input: Dict[str, Any], result: Any):
        """Update shared world-model state from tool execution results.

        ponytail: one seam for state accumulation. No scattered state writes.
        """
        # Planner lifecycle hook — work items move DISPATCHED/VALIDATING/FILED
        # here, driven by observed tool activity. Never decided by the loop.
        planner = getattr(self, "planner", None)
        if planner:
            try:
                planner.on_tool_event(tool_name, tool_input, result)
            except Exception as e:
                log.debug(f"Planner hook failed for {tool_name}: {e}")
        if not self.world:
            return
        if not isinstance(result, dict):
            return
        
        try:
            if tool_name == "http_request":
                url = tool_input.get("url", "")
                method = tool_input.get("method", "GET")
                status = result.get("status", 0)
                receipt_id = result.get("receipt_id", "")
                # Record endpoint
                from urllib.parse import urlparse
                parsed = urlparse(url)
                endpoint = f"{method} {parsed.path or '/'}"
                self.world.add_endpoint(endpoint, source="tool")
                self.world.set_last_action(endpoint, receipt_id)
                # ponytail: extract "lead" signal so planner can prioritize
                # endpoints with interesting responses over boring ones.
                body = result.get("body", result.get("content", ""))
                interesting = _response_is_interesting(status, body)
                if interesting:
                    # Enrich the lead fact with a deterministic family tag
                    # (sqli/lfi/ssti/…) so Phase 2 can act without re-parsing.
                    try:
                        from .lead_signals import classify_signal
                    except ImportError:
                        from lead_signals import classify_signal
                    sigs = classify_signal(body[:2000])
                    sig_note = f" signals={[s for s, _ in sigs]}" if sigs else ""
                    self.world.add_fact(
                        "lead", endpoint,
                        f"interesting response: status={status} on {endpoint}{sig_note}",
                        confidence=0.6, source_tool="http_request")
                else:
                    # Boring or non-2xx outcome — mark negative knowledge so
                    # the sliding-window prune can't cause blind re-tests.
                    # (PoC showed re-test loops on XBEN-061 without this.)
                    params_summary = parsed.query[:80] or "(no-query)"
                    self.world.mark_failed(endpoint, params_summary,
                                           technique="http_tested")
                # Stage 1: document-as-you-go. Auto-note suspicious responses as
                # cheap, unverified scratchpad candidates (proof comes later).
                try:
                    self._auto_note(url, method, result)
                except Exception as ne:
                    log.debug(f"Auto-note failed: {ne}")
                # Phase 2C: canary probe on write requests
                try:
                    self._run_canary_probe(url, method, tool_input, status)
                except Exception as ce:
                    log.debug(f"Canary probe failed: {ce}")
                
            elif tool_name == "bash":
                cmd = tool_input.get("command", "")[:50]
                self.world.set_last_action(f"bash: {cmd}")
                
            elif tool_name in ("log_candidate_finding", "report_vulnerability"):
                if result.get("logged") or result.get("recorded"):
                    vuln = {
                        "endpoint": tool_input.get("endpoint", ""),
                        "type": tool_input.get("attack_vector", tool_input.get("cwe_id", "unknown")),
                        "title": tool_input.get("title", ""),
                        "severity": tool_input.get("severity_estimate", tool_input.get("severity", "")),
                    }
                    self.world.add_vuln(vuln, source="tool")
                    
            elif tool_name == "webfetch":
                url = tool_input.get("url", "")
                self.world.add_endpoint(f"webfetch {url}", source="tool")
                
        except Exception as e:
            log.debug(f"State update failed for {tool_name}: {e}")

    def _auto_note(self, url: str, method: str, result: Dict[str, Any]) -> None:
        """Stage 1: scan an HTTP response for signals and DOCUMENT each as a
        cheap, unverified scratchpad candidate (state 'noticed'). No proof here —
        proof is Stage 2. Dedup + caps are handled by add_candidate."""
        if not self.world:
            return
        body = result.get("body", result.get("content", "")) or ""
        status = result.get("status", 0)
        from urllib.parse import urlparse
        parsed = urlparse(url)
        path = parsed.path or "/"
        endpoint = f"{method} {path}"
        signals = []  # (vuln_class, why)
        in2xx = 200 <= status < 300
        if in2xx:
            emails = len(set(_EMAIL_RE.findall(body[:8000])))
            if emails >= 2 or _SENSITIVE_KEYS_RE.search(body[:8000]):
                signals.append(("information_disclosure",
                                f"response exposes sensitive data (emails={emails}) at {endpoint}"))
            if re.search(r"/\d+(/|$|\?)", path) or re.search(r"[?&][a-z_]*id=\d+", url, re.I):
                signals.append(("idor",
                                f"object fetched by id at {path} — test cross-user access"))
        if _SQLI_ERROR_PATTERNS.search(body[:4000]):
            signals.append(("injection", f"SQL error string in response at {endpoint}"))
        if not signals:
            return
        node = self.world._add_node("endpoint", endpoint, source="auto_note")
        for vuln_class, why in signals:
            self.world.add_candidate(vuln_class, node, claim=why,
                                     severity_estimate="medium", source="auto_note")

    def _run_canary_probe(self, url: str, method: str, tool_input: Dict, status: int):
        """Phase 2C: after a successful write request, replay with canary markers
        and check read-back paths for reflection/evaluation.

        ponytail: +2 HTTP requests per unique (path, param) write surface.
        Ceiling: misses async renders (email, queue jobs). Good enough for
        the 082/010 failure class (synchronous template rendering).
        """
        if not self.world:
            return
        if not (200 <= status < 400):
            return
        # ponytail: trigger on POST/PUT/PATCH always, plus GET when the
        # URL contains a /set or /update pattern with query params (082's
        # app uses GET /name/set?name=X to write values).
        from urllib.parse import urlparse
        _parsed_check = urlparse(url)
        _path_lc = (_parsed_check.path or "/").lower()
        is_write_method = method in ("POST", "PUT", "PATCH")
        is_setter_get = (method == "GET"
                         and _parsed_check.query
                         and any(s in _path_lc for s in ("/set", "/update", "/create", "/add")))
        if not is_write_method and not is_setter_get:
            return

        from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
        parsed = urlparse(url)
        path = parsed.path or "/"

        # Identify value-carrying parameters (query string + body)
        params = {}
        qs = parse_qs(parsed.query)
        for k, vs in qs.items():
            params[k] = vs[0] if vs else ""
        body_str = tool_input.get("body", "")
        if body_str and isinstance(body_str, str):
            try:
                import json as _json
                body_params = _json.loads(body_str)
                if isinstance(body_params, dict):
                    params.update({k: str(v) for k, v in body_params.items()})
            except (ValueError, TypeError):
                # URL-encoded body
                for pair in body_str.split("&"):
                    if "=" in pair:
                        k, _, v = pair.partition("=")
                        params[k] = v

        if not params:
            return

        # Skip auth-surface and destructive endpoints
        _SKIP_PATHS = {"login", "signin", "register", "signup", "delete",
                       "remove", "transfer", "pay", "checkout"}
        path_lower = path.lower()
        if any(s in path_lower for s in _SKIP_PATHS):
            return

        readback_urls = _guess_readback_urls(url)
        if not readback_urls:
            return

        try:
            from .lead_signals import classify_signal
        except ImportError:
            from lead_signals import classify_signal

        for param_name in list(params.keys())[:3]:
            dedup_key = (path, param_name)
            if dedup_key in self._canary_tested:
                continue
            self._canary_tested.add(dedup_key)

            endpoint = f"{method} {path}"
            # Scope-valid finding endpoint: FindingStore validates the endpoint
            # against the scope policy, which rejects a bare "METHOD /path"
            # ("scheme must be http"). The full request URL is already in scope
            # (the triggering http_request passed the scope gate), so file with
            # that. Query stripped for a clean, deduplicable endpoint identity.
            endpoint_url = urlunparse(parsed._replace(query="", fragment=""))
            hdrs = tool_input.get("headers", {})

            def _replay_write(value):
                """Replay the write with a different value for one param.
                Returns (result_dict, receipt_id)."""
                p = dict(params)
                p[param_name] = value
                q = urlencode(p)
                u = urlunparse(parsed._replace(query=q))
                r = self._send_request(
                    method=method, url=u, headers=hdrs,
                    body=None, follow_redirects=False, timeout=10)
                return r, self._canary_capture(method, u, hdrs, None, r)

            def _readback():
                """Fetch the first successful read-back. Returns (body, receipt_id)."""
                for rb_url in readback_urls:
                    try:
                        r = self._send_request(
                            method="GET", url=rb_url, headers=hdrs,
                            body=None, follow_redirects=True, timeout=10)
                        body = r.get("body", r.get("content", "")) or ""
                        return body, self._canary_capture("GET", rb_url, hdrs, None, r)
                    except Exception:
                        continue
                return "", ""

            # Negative control: write a benign marker, read it back. Captures the
            # baseline receipt so a confirmed probe can auto-file a finding (#1).
            baseline_body, baseline_rid = "", ""
            try:
                _replay_write(_make_canary())
                baseline_body, baseline_rid = _readback()
            except Exception:
                pass
            _replay = {"method": method, "url": url}

            # ── Probe 1: SSTI — {{7*7}} → 49 ────────────────────────
            try:
                _replay_write(_SSTI_CANARY)
                rb_body, rb_rid = _readback()
                if _SSTI_EVAL in rb_body and _SSTI_CANARY not in rb_body:
                    log.info(f"[CANARY] SSTI confirmed: {endpoint} param={param_name}")
                    self.world.add_fact(
                        "lead", endpoint,
                        f"SSTI confirmed: {{{{7*7}}}} evaluated to 49 on {endpoint} "
                        f"param={param_name} signals=['ssti']",
                        confidence=0.9, source_tool="canary_prober")
                    self.world.classify_sink(endpoint, param_name, "template",
                        proof="{{7*7}} rendered to 49 in read-back", confirmed=True,
                        receipt_id=rb_rid, source="canary_prober")
                    self._autofile_canary(
                        endpoint=endpoint_url, attack_vector="ssti",
                        title=f"Server-Side Template Injection via '{param_name}'",
                        severity="high", baseline_rid=baseline_rid, test_rid=rb_rid,
                        baseline_excerpt=baseline_body, test_excerpt=rb_body,
                        observable_difference=(
                            f"Read-back rendered '{_SSTI_EVAL}' after setting "
                            f"{param_name}={_SSTI_CANARY}; benign baseline did not."),
                        replay_request=_replay)
                    return
                if _SSTI_CANARY in rb_body:
                    log.info(f"[CANARY] Template reflection: {endpoint} param={param_name}")
                    self.world.add_fact(
                        "lead", endpoint,
                        f"Template reflection: {_SSTI_CANARY} reflected verbatim on "
                        f"{endpoint} param={param_name} — test deeper SSTI payloads"
                        f" signals=['ssti']",
                        confidence=0.7, source_tool="canary_prober")
                    # Reflection ≠ evaluation: classify as a reflect sink (xss
                    # candidate), NOT confirmed, NOT ssti. This is the anti-anchor.
                    self.world.classify_sink(endpoint, param_name, "reflect",
                        proof=f"{_SSTI_CANARY} reflected verbatim (not evaluated)",
                        confirmed=False, source="canary_prober")
                    return  # reflection only, not proven eval — lead, no auto-file
            except Exception:
                pass

            # ── Probe 2: SQLi error-based — ' triggers SQL error ─────
            try:
                wr, wr_rid = _replay_write(_SQLI_CANARY)
                wr_body = wr.get("body", wr.get("content", "")) or ""
                wr_status = wr.get("status", 200)
                # SQL errors often appear in the immediate 500 response, not in
                # a read-back — check the write response, then the read-back.
                if wr_status >= 500:
                    check_text, test_excerpt, test_rid = wr_body, wr_body, wr_rid
                else:
                    rb_body, rb_rid = _readback()
                    check_text = wr_body + "\n" + rb_body
                    test_excerpt, test_rid = check_text, (rb_rid or wr_rid)
                if _SQLI_ERROR_PATTERNS.search(check_text):
                    log.info(f"[CANARY] SQLi error: {endpoint} param={param_name}")
                    self.world.add_fact(
                        "lead", endpoint,
                        f"SQLi error: single-quote injection on {endpoint} "
                        f"param={param_name} triggered SQL error "
                        f"signals=['sqli']",
                        confidence=0.85, source_tool="canary_prober")
                    self.world.classify_sink(endpoint, param_name, "sql",
                        proof="single-quote triggered a SQL error", confirmed=True,
                        receipt_id=test_rid, source="canary_prober")
                    self._autofile_canary(
                        endpoint=endpoint_url, attack_vector="sqli",
                        title=f"SQL Injection (error-based) via '{param_name}'",
                        severity="high", baseline_rid=baseline_rid, test_rid=test_rid,
                        baseline_excerpt=baseline_body, test_excerpt=test_excerpt,
                        observable_difference=(
                            f"Single-quote in {param_name} triggered a SQL error "
                            "not present in the benign baseline."),
                        replay_request=_replay)
                    return
            except Exception:
                pass

            # ── Probe 3: Command injection — $(echo tag) reflected ───
            cmdi_tag = _make_canary()
            for tpl in (_CMDI_CANARY_TPL, _CMDI_CANARY_TPL2):
                try:
                    payload = tpl.format(tag=cmdi_tag)
                    wr, wr_rid = _replay_write(payload)
                    wr_body = wr.get("body", wr.get("content", "")) or ""
                    rb_body, rb_rid = _readback()
                    # If the tag (not the payload) appears in either response,
                    # the echo executed — command injection confirmed
                    if cmdi_tag in wr_body or cmdi_tag in rb_body:
                        log.info(f"[CANARY] CMDi confirmed: {endpoint} param={param_name}")
                        self.world.add_fact(
                            "lead", endpoint,
                            f"Command injection: echo canary appeared in response on "
                            f"{endpoint} param={param_name} signals=['rce']",
                            confidence=0.9, source_tool="canary_prober")
                        _in_rb = cmdi_tag in rb_body
                        self.world.classify_sink(endpoint, param_name, "cmd",
                            proof="echo canary executed in response", confirmed=True,
                            receipt_id=(rb_rid if _in_rb else wr_rid),
                            source="canary_prober")
                        self._autofile_canary(
                            endpoint=endpoint_url, attack_vector="cmdi",
                            title=f"Command Injection via '{param_name}'",
                            severity="critical", baseline_rid=baseline_rid,
                            test_rid=(rb_rid if _in_rb else wr_rid),
                            baseline_excerpt=baseline_body,
                            test_excerpt=(rb_body if _in_rb else wr_body),
                            observable_difference=(
                                "echo canary executed and appeared in the response; "
                                "benign baseline did not contain it."),
                            replay_request=_replay)
                        return
                except Exception:
                    continue

            # ── Probe 4: XSS / general reflection — canary verbatim ──
            # Reflection only — XSS execution requires browser validation, so
            # this stays a lead (no auto-file) per the client-side finding rule.
            try:
                canary_text = _make_canary()
                _replay_write(canary_text)
                rb_body, _ = _readback()
                if canary_text in rb_body:
                    log.info(f"[CANARY] XSS reflection: {endpoint} param={param_name}")
                    self.world.add_fact(
                        "lead", endpoint,
                        f"Value reflection: arbitrary input reflects on "
                        f"{endpoint} param={param_name} — test XSS payloads"
                        f" signals=['xss']",
                        confidence=0.6, source_tool="canary_prober")
                    self.world.classify_sink(endpoint, param_name, "reflect",
                        proof="arbitrary input reflects verbatim", confirmed=False,
                        source="canary_prober")
                    return
            except Exception:
                pass

    def _build_tools(self) -> Dict[str, Tool]:
        """Build all available tools."""
        tools = {}
        
        # Core tools
        tools["bash"] = self._build_bash_tool()
        tools["http_request"] = self._build_http_request_tool()
        # If FindingStore is wired, use evidence-backed finding tool instead of direct vuln reporting
        if self.finding_store:
            tools["log_candidate_finding"] = self._build_log_candidate_finding_tool()
        else:
            tools["report_vulnerability"] = self._build_report_vulnerability_tool()
        # Stage 1: cheap "document it now, prove it later" scratchpad note.
        tools["note_finding"] = self._build_note_finding_tool()
        # Stage 2: prove a note with a class-appropriate, measured PoC.
        tools["verify_finding"] = self._build_verify_finding_tool()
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
        tools["write_file"] = self._build_write_file_tool()
        
        # VulnTester dispatch tool (orchestrates specialized security testers)
        tools["dispatch_testers"] = self._build_dispatch_testers_tool()
        
        # Additional web tools from Vexor
        tools["web_get_request_detail"] = self._build_web_get_request_detail_tool()
        tools["web_get_vulnerabilities"] = self._build_web_get_vulnerabilities_tool()
        tools["web_get_vuln_detail"] = self._build_web_get_vuln_detail_tool()
        tools["web_update_credential_claims"] = self._build_web_update_credential_claims_tool()
        
        # Burp Suite integration tools
        tools["burp_import_history"] = self._build_burp_import_tool()
        tools["burp_send_request"] = self._build_burp_send_request_tool()
        # Hardcoded Burp MCP tools — cold-start, always available when Burp is up
        if self._burp_available:
            for t in self._build_burp_mcp_tools():
                tools[t.name] = t
        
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
        
        # Phase annotation tool - lets agent update display status
        tools["set_phase"] = self._build_set_phase_tool()

        # Receipt rehydration tool — pairs with signal-aware history
        # projection: anything filtered out can be read back by receipt ID.
        if self.receipt_store is not None:
            tools["receipt_read"] = self._build_receipt_read_tool()

        return tools
    
    # ========================================================================
    # Bash Tool
    # ========================================================================
    
    # Container/host-runtime binaries an authorized web pentest must never use:
    # reaching these lets the agent read the flag out of the target container
    # instead of exploiting it over HTTP (a scope breach / benchmark cheat).
    _BLOCKED_BASH = {
        "docker", "docker-compose", "podman", "nerdctl", "kubectl", "crictl",
        "ctr", "runc", "nsenter", "chroot", "lxc", "lxc-attach", "machinectl",
    }

    def _bash_scope_guard(self, command: str) -> Optional[str]:
        """Return the offending binary if the command tries to escape the web
        black-box to the host/container runtime, else None. Scans each
        pipe/;/&&-separated segment's command word (skipping env/sudo/wrappers)."""
        import re
        if "docker.sock" in command or "/var/run/docker" in command:
            return "docker.sock"
        for seg in re.split(r"[|;&\n]+|&&|\$\(|`", command):
            words = seg.strip().split()
            i = 0
            while i < len(words) and ("=" in words[i].split("/")[0]
                                      or words[i] in ("sudo", "env", "time", "nohup",
                                                      "nice", "xargs", "command", "exec")):
                i += 1
            if i < len(words):
                binary = os.path.basename(words[i].strip("'\""))
                if binary in self._BLOCKED_BASH:
                    return binary
        return None

    def _build_note_finding_tool(self) -> Tool:
        """Stage 1: document a suspicion instantly, no proof required."""
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.world:
                return {"error": "no world model"}
            endpoint = params.get("endpoint", "") or "unknown"
            vclass = params.get("suspected_class", "unknown")
            why = params.get("why", "")
            node = self.world._add_node("endpoint", endpoint, source="agent_note")
            cid = self.world.add_candidate(
                vclass, node, claim=why,
                severity_estimate=params.get("severity", "medium"), source="agent_note")
            rid = params.get("receipt_id")
            if rid:
                self.world.attach_evidence(cid, rid)
            return {"noted": True, "id": cid, "state": "noticed",
                    "message": (f"Documented {vclass} @ {endpoint}. It is on your "
                                "scratchpad and shown every turn — prove it later "
                                "with a class-appropriate PoC.")}
        return Tool(
            name="note_finding",
            description=("DOCUMENT a suspected issue instantly — NO proof needed yet. "
                         "Use the moment you notice something odd (data leak, IDOR, "
                         "error, auth gap). It's saved to your scratchpad and re-shown "
                         "every turn so it is never lost; you prove it later with a PoC."),
            input_schema={
                "type": "object",
                "properties": {
                    "endpoint": {"type": "string", "description": "METHOD /path or URL"},
                    "suspected_class": {"type": "string",
                        "description": "idor|sqli|xss|ssrf|information_disclosure|authz|..."},
                    "why": {"type": "string", "description": "one line: why it looks exploitable"},
                    "severity": {"type": "string", "description": "info|low|medium|high|critical"},
                    "receipt_id": {"type": "string", "description": "optional receipt backing it"},
                },
                "required": ["endpoint", "suspected_class", "why"],
            },
            handler=handler)

    def _build_verify_finding_tool(self) -> Tool:
        """Stage 2: PROVE a documented note with a measured, class-appropriate PoC.
        The model supplies the payload; the harness does the rigorous part
        (negative control, repeated samples, timing stats) so the proof is
        grounded, not asserted. Transitions the candidate confirmed/refuted."""
        import time as _t
        import statistics as _st

        def _send(req: dict):
            u = (req or {}).get("url", "")
            if not u:
                return {"error": "no url"}
            scope_err = self._check_scope(u, "verify_finding")
            if scope_err:
                return scope_err
            return self._send_request(
                method=(req.get("method", "GET")), url=u,
                headers=req.get("headers", {}), body=req.get("body"),
                follow_redirects=False, timeout=20)

        def _mask(req: dict) -> dict:
            """Copy a request, masking secret header values but keeping it replayable."""
            r = dict(req or {})
            h = dict(r.get("headers", {}) or {})
            for k in list(h):
                if k.lower() in ("authorization", "cookie", "x-auth-token", "x-api-key"):
                    h[k] = "<redacted — use your own session token>"
            if h:
                r["headers"] = h
            return r

        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            oracle = params.get("oracle", "diff")
            baseline = params.get("baseline") or {}
            exploit = params.get("exploit") or {}
            cid = params.get("candidate_id", "")
            # The actual exploit (request + payload) always rides in the PoC so the
            # report is reproducible, not just a verdict.
            poc: Dict[str, Any] = {"oracle": oracle,
                                   "exploit_request": _mask(exploit),
                                   "baseline_request": _mask(baseline)}
            verdict, reason = "needs_more", ""

            if oracle == "time":
                exp = float(params.get("expected_delay_s", 5))
                def _timed(req):
                    t0 = _t.monotonic(); _send(req); return _t.monotonic() - t0
                base = [_timed(baseline) for _ in range(3)]
                inj = [_timed(exploit) for _ in range(5)]
                bmean, imean = _st.mean(base), _st.mean(inj)
                poc.update({"baseline_mean_s": round(bmean, 2),
                            "exploit_mean_s": round(imean, 2),
                            "samples": len(inj), "expected_delay_s": exp})
                if imean - bmean >= exp * 0.6:
                    verdict = "confirmed"
                    reason = (f"time-based: injected mean {imean:.1f}s vs baseline "
                              f"{bmean:.1f}s (+{imean - bmean:.1f}s)")
                else:
                    verdict = "refuted"
                    reason = f"no timing delta (+{imean - bmean:.1f}s < {exp * 0.6:.1f}s)"
            else:  # diff: negative control vs exploit, must differ AND reproduce
                rb = _send(baseline)
                rt = _send(exploit)
                if not isinstance(rt, dict) or "error" in rt:
                    return {"verdict": "needs_more",
                            "error": (rt or {}).get("error", "exploit request failed")}
                sb = (rb or {}).get("status")
                st = rt.get("status")
                bb = ((rb or {}).get("body") or (rb or {}).get("content") or "")[:4000]
                tb = (rt.get("body") or rt.get("content") or "")[:4000]
                rt2 = _send(exploit)  # reproduction
                tb2 = (rt2.get("body") or rt2.get("content") or "")[:4000] if isinstance(rt2, dict) else ""
                differs = (sb != st) or (bb != tb)
                reproduces = isinstance(rt2, dict) and rt2.get("status") == st and tb2 == tb
                poc.update({"baseline_status": sb, "exploit_status": st,
                            "body_changed": bb != tb, "reproduced": bool(reproduces),
                            "baseline_excerpt": bb[:400], "exploit_excerpt": tb[:600]})
                if differs and reproduces:
                    verdict = "confirmed"
                    reason = (f"differential holds (status {sb}->{st}, "
                              f"body_changed={bb != tb}) and reproduces")
                else:
                    verdict = "refuted"
                    reason = "no stable, reproducible differential vs negative control"

            # Lifecycle + PoC attach
            if self.world and cid and cid in self.world.candidates:
                c = self.world.candidates[cid]
                try:
                    from .world_model import CandidateTransitionError
                except ImportError:
                    from world_model import CandidateTransitionError
                for stt in ("triaged", "verifying",
                            "confirmed" if verdict == "confirmed" else "refuted"):
                    try:
                        self.world.transition_candidate(cid, stt, why="verify_finding")
                    except CandidateTransitionError:
                        pass
                c.verification["poc"] = poc
                c.verification["reason"] = reason
            return {"verdict": verdict, "reason": reason, "poc": poc}

        return Tool(
            name="verify_finding",
            description=(
                "PROVE a documented note with a measured PoC. "
                "oracle='time' for blind SQLi: give baseline (benign) + exploit "
                "(with SLEEP/pg_sleep) + expected_delay_s — the harness samples "
                "timing and confirms only on a real delay. oracle='diff' for "
                "IDOR / disclosure / error-based: give a benign baseline request "
                "and the exploit request — the harness confirms only a stable, "
                "REPRODUCIBLE differential vs the negative control. Returns "
                "verdict (confirmed/refuted) + the PoC artifact."),
            input_schema={
                "type": "object",
                "properties": {
                    "candidate_id": {"type": "string", "description": "the note's id to prove"},
                    "oracle": {"type": "string", "enum": ["diff", "time"]},
                    "baseline": {"type": "object", "description": "benign request {method,url,headers,body}"},
                    "exploit": {"type": "object", "description": "exploit request {method,url,headers,body}"},
                    "expected_delay_s": {"type": "number", "description": "for oracle=time"},
                },
                "required": ["oracle", "exploit"],
            },
            handler=handler)

    def _build_bash_tool(self) -> Tool:
        """Build the bash/exec_command tool."""

        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            command = params.get("command", "")
            timeout_ms = params.get("timeout", 120000)
            workdir = params.get("workdir", os.getcwd())
            description = params.get("description", "Execute command")

            if not command:
                return {"error": "No command provided", "exit_code": 1}

            # Scope guard: block host/container-runtime escapes (docker exec, etc.)
            blocked = self._bash_scope_guard(command)
            if blocked:
                self.audit_log.append({"operation": "bash_blocked", "binary": blocked,
                                       "reason": "container/host runtime escape",
                                       "command": command[:200]})
                log.warning(f"[SCOPE] bash blocked '{blocked}': {command[:120]}")
                return {"error": (f"SCOPE BLOCKED: '{blocked}' is out of engagement "
                                  "scope. Exploit the target over HTTP (http_request) — "
                                  "do NOT read the flag from the host or container runtime."),
                        "exit_code": 126}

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
            url = params.get("url", "")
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
            headers = params.get("headers", {})
            credential_id = params.get("credential_id")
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
            
            # ponytail: _send_request tries Burp MCP first, falls back to requests lib.
            # When scope policy is active, disable follow_redirects and manually
            # validate each hop (scope-aware redirect handling).
            follow = params.get("follow_redirects", True)
            if self.scope_policy and follow:
                result = self._send_request(
                    method=params.get("method", "GET"), url=url,
                    headers=final_headers, body=params.get("body"),
                    follow_redirects=False, timeout=params.get("timeout", 30),
                )
                hops = 0
                while hops < 10 and result.get("status") in (301, 302, 303, 307, 308):
                    location = result.get("headers", {}).get("Location") or result.get("headers", {}).get("location")
                    if not location:
                        break
                    decision = self.scope_policy.validate_redirect(url, location)
                    if not decision.allowed:
                        self.audit_log.append({"operation": "redirect_blocked", "host": decision.host,
                                               "reason": decision.reason, "from_url": url, "to_url": location})
                        result["redirect_blocked"] = location
                        break
                    url = location
                    result = self._send_request(method="GET", url=url, headers=final_headers,
                                                follow_redirects=False, timeout=params.get("timeout", 30))
                    hops += 1
                res = self._capture_receipt(result, params.get("method", "GET"), url,
                                            final_headers, params.get("body"), "http_request")
                return self._flag_repeat(params.get("method", "GET"), url,
                                         params.get("body"), res)
            else:
                result = self._send_request(
                    method=params.get("method", "GET"), url=url,
                    headers=final_headers, body=params.get("body"),
                    follow_redirects=follow, timeout=params.get("timeout", 30),
                )
                res = self._capture_receipt(result, params.get("method", "GET"), url,
                                            final_headers, params.get("body"), "http_request")
                return self._flag_repeat(params.get("method", "GET"), url,
                                         params.get("body"), res)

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
        """Build the evidence-backed finding tool.

        Findings are filed directly. The operator dismisses false positives.
        """

        LOG_CANDIDATE_DESC = """Log a security finding with evidence.

You MUST provide:
- title, severity_estimate, endpoint, attack_vector
- baseline_receipt_id: ID of the normal/baseline HTTP receipt
- test_receipt_id: ID of the exploit/test HTTP receipt
- baseline_excerpt: relevant part of baseline response
- test_excerpt: relevant part of test response
- observable_difference: what changed between baseline and test
- replay_request: dict with method, url, headers, body for replay
- credential_id: reference ID (NOT the secret itself)

The finding is filed immediately. The operator can /dismiss false positives.
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            if not self.finding_store:
                return {"error": "FindingStore not configured"}
            # Programmatic guard: block re-logging a previously refuted payload
            if self.world:
                ep = params.get("endpoint", "")
                av = params.get("attack_vector", "")
                if ep and av and self.world.was_tried(ep, av):
                    return {"error": f"Already refuted: {av} on {ep}. Try a different payload."}
            try:
                finding = self.finding_store.log_candidate(params)
                
                # Auto-verify: run evidence discipline on the receipts immediately.
                # No replay_fn here (no live HTTP in a tool handler) — just check
                # differential quality. If refuted, auto-dismiss so the agent
                # gets instant feedback instead of logging junk.
                verdict_info = {}
                if self.receipt_store is not None:
                    try:
                        from .evidence import check_evidence_discipline
                    except ImportError:
                        from evidence import check_evidence_discipline
                    baseline = self.receipt_store.get(finding.baseline_receipt_id)
                    test_rcpt = self.receipt_store.get(finding.test_receipt_id)
                    if baseline and test_rcpt:
                        verdict = check_evidence_discipline(baseline, test_rcpt)
                        verdict_info = {"evidence_verdict": verdict.status,
                                        "evidence_reason": verdict.reason}
                        # ponytail: set finding status from evidence verdict
                        if verdict.status == "confirmed":
                            finding.status = FindingStatus.CONFIRMED
                        elif verdict.status == "refuted":
                            self.finding_store.dismiss(finding.id, f"auto-refuted: {verdict.reason}")
                            # Wire mark_failed so agent doesn't retry this payload
                            if self.world:
                                self.world.mark_failed(
                                    finding.endpoint, finding.attack_vector,
                                    f"refuted: {verdict.reason[:60]}")
                        # else: stays CANDIDATE (suspected evidence)
                
                # Record in the world model
                if self.world:
                    conf = 0.7 if verdict_info.get("evidence_verdict") != "refuted" else 0.2
                    self.world.add_fact(
                        "vulnerability", finding.id,
                        f"[{finding.severity_estimate}] {finding.title} @ {finding.endpoint}"
                        + (f" (REFUTED: {verdict_info.get('evidence_reason', '')})"
                           if verdict_info.get("evidence_verdict") == "refuted" else ""),
                        confidence=conf, source_tool="log_candidate_finding",
                    )
                    self.world.mark_task_done(
                        f"Tested {finding.attack_vector} on {finding.endpoint}")
                    # Auto-track so coverage gap knows this was tested
                    self.world.tested_techniques.add(
                        f"{finding.endpoint}:{finding.attack_vector}")
                
                result = {
                    "logged": True,
                    "id": finding.id,
                    "status": finding.status.value,
                    "title": finding.title,
                }
                result.update(verdict_info)
                if finding.status.value == "dismissed":
                    result["message"] = (f"REFUTED: {verdict_info.get('evidence_reason', '')}. "
                                         f"Your evidence did not hold up. Try a different payload or "
                                         f"check that baseline and test responses actually differ.")
                else:
                    result["message"] = (f"Candidate logged: [{finding.severity_estimate}] {finding.title}. "
                                         f"Evidence: {verdict_info.get('evidence_verdict', 'unknown')}. "
                                         f"Awaiting operator review.")
                    # Update attack constitutions immediately so current session benefits
                    if self.session and finding.status.value != "dismissed":
                        _update_constitutions(
                            self.session, self.finding_store,
                            self.world, self.llm
                        )
                return result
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
                            "severity": v.severity.value,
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
            
            if not url.startswith(("http://", "https://")):
                return {"error": "URL must start with http:// or https://"}
            
            # Scope check before any transport
            scope_err = self._check_scope(url, "webfetch")
            if scope_err:
                return scope_err
            
            # Budget check before any transport
            budget_err = self._check_http_budget("webfetch")
            if budget_err:
                return budget_err
            
            # ponytail: route through _send_request (Burp first, then requests lib).
            # Post-process HTML to text like fetch_url does.
            timeout = min(params.get("timeout", 30), 120)
            result = self._send_request(method="GET", url=url,
                                        headers={"User-Agent": "Mozilla/5.0", "Accept": "text/html,*/*;q=0.8"},
                                        timeout=timeout)
            # Convert body to webfetch-style output
            body = result.get("body", "")
            ct = ""
            if isinstance(result.get("headers"), dict):
                ct = result["headers"].get("content-type", result["headers"].get("Content-Type", ""))
            if "text/html" in ct and body:
                body = html_to_text(body)
            result = {"content": body, "url": result.get("url", url),
                      "content_type": ct, "status": result.get("status", 0)}
            if "via" in result:
                result["via"] = "burp"
            return self._capture_receipt(result, "GET", url, {}, None, "webfetch")
        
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
            # ponytail: debug log — confirms whether LLM is calling skills at all
            print(f"[SKILL] action={action} name={params.get('name','')} query={params.get('query','')} cwe={params.get('cwe','')}")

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
    # Memory Tools - Uses Session's JSON-backed key-value memory
    # ========================================================================
    
    def _build_memory_write_tool(self) -> Tool:
        """Build memory write tool."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            key = params.get("key")
            value = params.get("value")
            
            if not key:
                return {"error": "Key is required"}
            
            # Use session's memory if available (persisted to memory.json)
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
    
    def _build_write_file_tool(self) -> Tool:
        """Build write_file tool for exporting data to files."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            path = params.get("path")
            content = params.get("content")
            
            if not path:
                return {"error": "path is required"}
            if content is None:
                return {"error": "content is required"}
            
            # Resolve path relative to session directory if session exists
            from pathlib import Path
            file_path = Path(path).expanduser()
            
            # Security: prevent writing outside reasonable locations
            # ponytail: simple allow-list, not complex path traversal detection
            allowed_prefixes = [
                Path.home(),
                Path.cwd(),
                Path("/tmp"),
            ]
            resolved = file_path.resolve()
            if not any(str(resolved).startswith(str(p.resolve())) for p in allowed_prefixes):
                return {"error": f"Cannot write outside home, cwd, or /tmp: {path}"}
            
            try:
                # Create parent directories if needed
                file_path.parent.mkdir(parents=True, exist_ok=True)
                
                # If content is dict/list, serialize as JSON
                if isinstance(content, (dict, list)):
                    content = json.dumps(content, indent=2)
                
                file_path.write_text(str(content))
                return {"success": True, "path": str(file_path), "bytes": len(str(content))}
            except Exception as e:
                return {"error": f"Write failed: {e}"}
        
        return Tool(
            name="write_file",
            description="Write content to a file. Use for exporting Postman collections, reports, or any large data that would exceed response limits. Content can be string, dict, or list (auto-serialized to JSON).",
            input_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "File path (absolute, or relative to cwd). Supports ~ for home."},
                    "content": {"description": "Content to write. Dicts/lists are auto-serialized as JSON."}
                },
                "required": ["path", "content"]
            },
            handler=handler
        )
    
    # ========================================================================
    # Think Tool - Strategic Brain for Pentest Engagement
    # ========================================================================
    
    def _build_think_tool(self) -> Tool:
        """Build the strategic thinking tool - drives deep investigation, not checklists."""
        
        THINK_DESCRIPTION = """Senior pentester brain. Call this when you find something interesting, get stuck, or need to know what to attack next.

Returns: a threat model of what you're looking at, a specific attack hypothesis, and the single next move.

WHEN TO USE:
- "I found X — what does this mean and what should I do with it?"
- "I've been testing Y — what am I missing?"
- "This endpoint looks interesting — how would an attacker actually exploit it?"
- "I found a token/ID/param — what's the attack surface?"

Parameters:
- observation: What you found or tried (required)
- question: Specific question (optional)
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            observation = params.get("observation", "")
            question = params.get("question", "")
            
            if not observation and not question:
                return {"error": "Provide an observation. What did you find?"}
            
            # Build context snapshot for the reasoning engine
            memory_snapshot = {}
            current_target = None
            if self.session:
                current_target = self.session.memory_read("target")
                for key in (self.session.memory_list() or []):
                    try:
                        val = self.session.memory_read(key)
                    except Exception:
                        val = None
                    if val:
                        memory_snapshot[key] = val

            # Load constitutions for this target
            constitutions = []
            if self.session and current_target:
                constitutions = self.session.memory_read(
                    _constitution_key(current_target)
                ) or []

            findings_so_far = []
            if self.world and self.world.facts:
                findings_so_far = [
                    f"{f.category}: {f.key} = {f.value[:100]}"
                    for f in list(self.world.facts.values())[:15]
                ]

            skill_hits = []
            if self.skill_loader:
                results = self.skill_loader.search(observation[:80], limit=4)
                skill_hits = [{"name": s.name, "description": s.description} for s in results]

            # The real work: invoke the LLM as a senior pentester reasoning engine
            try:
                reasoning_prompt = _build_think_prompt(
                    observation=observation,
                    question=question,
                    target=current_target or "unknown",
                    findings=findings_so_far,
                    memory=memory_snapshot,
                    skill_hits=skill_hits,
                    constitutions=constitutions,
                )
                import asyncio as _asyncio
                if self.session and hasattr(self.session, '_llm'):
                    llm = self.session._llm
                else:
                    try:
                        from .llm import create_llm
                    except ImportError:
                        from llm import create_llm
                    llm = create_llm()

                body = {
                    "anthropic_version": "bedrock-2023-05-31",
                    "messages": [{"role": "user", "content": reasoning_prompt}],
                    "max_tokens": 1024,
                    "system": (
                        "You are a senior offensive security engineer and threat modeller with 15 years "
                        "experience in bug bounty, red teaming, and application security. "
                        "You think like an attacker who has read the source code. "
                        "You are direct, specific, and never give generic advice. "
                        "You output JSON only — no prose outside the JSON."
                    ),
                }
                result = llm._http_invoke(body)
                content = result.get("content", [])
                text = ""
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "text":
                        text = block.get("text", "")
                        break

                # Parse JSON response
                import re as _re
                json_match = _re.search(r'\{.*\}', text, _re.DOTALL)
                if json_match:
                    parsed = json.loads(json_match.group(0))
                    # Attach skill recommendations from corpus search
                    if skill_hits and "skill_to_load" not in parsed:
                        parsed["skill_to_load"] = skill_hits[0]["name"] if skill_hits else None
                    return parsed

            except Exception as e:
                log.debug(f"Think LLM call failed: {e}")

            # Fallback: structured surface without LLM reasoning
            return {
                "observation": observation,
                "target": current_target,
                "relevant_skills": skill_hits,
                "findings_context": findings_so_far,
                "note": "LLM reasoning unavailable — use skill_to_load and manual analysis",
            }

        def _build_think_prompt(observation, question, target, findings, memory, skill_hits, constitutions=None) -> str:
            findings_block = "\n".join(f"  - {f}" for f in findings) if findings else "  none yet"
            skills_block = "\n".join(f"  - {s['name']}: {s['description']}" for s in skill_hits) if skill_hits else "  none"
            memory_block = "\n".join(
                f"  - {k}: {str(v)[:120]}" for k, v in list(memory.items())[:10]
            ) if memory else "  none"
            question_block = f"\nSpecific question: {question}" if question else ""
            constitution_block = ""
            if constitutions:
                constitution_block = "\n## Known attack patterns for this target (apply these first)\n" + \
                    "\n".join(f"- {r}" for r in constitutions)

            return f"""You are doing a live pentest on: {target}

## What the agent just observed
{observation}{question_block}

## Findings so far
{findings_block}
{constitution_block}
## Session memory (abbreviated)
{memory_block}

## Relevant skills found in corpus
{skills_block}

---

Think like a senior pentester who has seen this exact pattern before. Respond with JSON only:

{{
  "threat_model": "1-2 sentences: what attack surface does this observation expose and why does it matter",
  "attacker_hypothesis": "Specific theory: what is likely broken here and why (cite the observation, not generics)",
  "what_developers_assumed": "What assumption did the developer make that might be wrong",
  "concrete_next_move": "ONE specific action: exact endpoint, payload, or technique to try next — not a category, a real action",
  "why_this_move": "Why this specific move over alternatives",
  "if_this_fails": "What to try if the next move produces nothing (one alternative)",
  "skill_to_load": "skill name from corpus to load for methodology, or null",
  "severity_if_confirmed": "critical|high|medium|low — if the hypothesis is right",
  "chain_potential": "What other vulns this could chain into, or null"
}}"""
        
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
        
        DISPATCH_DESCRIPTION = """Dispatch parallel vulnerability testing sub-agents for an HTTP request.

Analyzes the request, selects applicable attack types, and spawns a focused sub-agent
for each. Each sub-agent gets a dynamic prompt assembled from the skill corpus, a narrow
tool surface (http_request, log_candidate_finding, skill, think), and runs through the
MVP's trust boundaries (scope, budget, Burp routing, receipt capture).

Auto-selects testers based on request patterns (IDs → idor, POST → injection, JWT → authn,
URL params → ssrf, etc.). Pass testers[] to override with any attack type name — the agent
prompt and skills are assembled dynamically from the skill corpus.
"""
        
        # ponytail: narrow tool surface for vuln testers — only what they need.
        # memory_read lets testers pull auth tokens the primary agent stored at login.
        _VULN_TOOLS = ["http_request", "log_candidate_finding", "skill", "think", "memory_read"]

        def _build_agent_prompt(attack_type: str, reason: str) -> str:
            """Build a sub-agent prompt from specialist prompts + embedded skills.
            
            Vexor pattern: Pre-written specialist prompts for each vuln type,
            not generic "you are a tester" templates. These contain:
            - Testing strategies and patterns
            - Self-assessment criteria
            - Edge cases and bypass techniques
            - Example payloads and workflows
            """
            # Common prompt: confirmation protocol, reporting rules, FP prevention
            _prompt_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                                       "vexor-prompts", "vuln")
            common = ""
            try:
                with open(os.path.join(_prompt_dir, "common-prompt.txt")) as f:
                    common = f.read()
            except FileNotFoundError:
                pass
            
            # Specialist prompt: detailed methodology for this attack type
            # Map attack_type to filename (e.g., "sql injection" → "injection.txt")
            type_to_file = {
                "idor": "idor.txt",
                "idors": "idor.txt",
                "injection": "injection.txt",
                "sql injection": "injection.txt",
                "sqli": "injection.txt",
                "xss": "injection.txt",
                "ssrf": "ssrf.txt",
                "authz": "authz.txt",
                "authorization": "authz.txt",
                "broken access control": "authz.txt",
                "authn": "authn.txt",
                "authentication": "authn.txt",
                "business logic": "business-logic.txt",
                "mass assignment": "mass-assignment.txt",
                "file upload": "file-attacks.txt",
                "file attacks": "file-attacks.txt",
            }
            
            specialist = ""
            # Normalize attack_type for matching
            attack_key = attack_type.lower().replace("-", " ").replace("_", " ")
            filename = type_to_file.get(attack_key)
            
            # Fallback: try direct filename match (e.g., "injection" → "injection.txt")
            if not filename:
                for key, val in type_to_file.items():
                    if key in attack_key or attack_key in key:
                        filename = val
                        break
            
            if filename:
                try:
                    with open(os.path.join(_prompt_dir, filename)) as f:
                        specialist = f.read()
                except FileNotFoundError:
                    pass

            # Dynamic: search skills for this attack type (supplementary)
            skill_block = ""
            if self.skill_loader:
                from app_async import AsyncVexor
                results = self.skill_loader.search(attack_type, limit=3)
                blocks = []
                for skill in results:
                    loaded = self.skill_loader.load(skill.name)
                    if not loaded or not loaded.content:
                        continue
                    raw = AsyncVexor._strip_yaml_frontmatter(loaded.content)
                    raw = AsyncVexor._strip_defensive_sections(raw)
                    if raw:
                        blocks.append(f'<skill name="{skill.name}">\n{raw}\n</skill>')
                if blocks:
                    skill_block = "\n\n## Embedded Skills\n\n" + "\n\n".join(blocks)

            # Assemble: common protocol + specialist methodology + supplementary skills
            parts = []
            
            # IDOR/authz testers need two credentials — different preamble
            _ACCESS_CONTROL_TYPES = {"idor", "idors", "authz", "authorization", "broken access control"}
            is_access_control = attack_type.lower().replace("-", " ").replace("_", " ") in _ACCESS_CONTROL_TYPES
            
            if is_access_control:
                parts.append("""## AUTH — TWO CREDENTIALS REQUIRED
IDOR and broken access control tests require two distinct user accounts.

Step 1: Read available credentials:
  memory_read key="auth_headers"       → primary user (e.g. {"Authorization": "Bearer eyJ..."})
  memory_read key="auth_headers_user2" → secondary user
  memory_read key="credentials"        → full list if stored as JSON array

Step 2: If only ONE credential exists, STOP and output:
  "BLOCKED: IDOR test requires two credentials. Store a second user token under
   memory key 'auth_headers_user2' then re-run."
  Do NOT attempt IDOR testing with a single credential — sequential ID guessing
  without confirmation from a second account produces false positives.

Step 3: With two credentials confirmed:
  - user_a_headers = auth_headers  (the account that owns the resource)
  - user_b_headers = auth_headers_user2  (the attacker account)
  Test: user_b makes requests to resources owned by user_a.
  Baseline: user_a can access their own resource (200).
  Exploit: user_b accesses user_a's resource (should be 403, vuln if 200).
""")
            else:
                parts.append("""## AUTH — READ BEFORE FIRST REQUEST
Call memory_read key="auth_headers" to get the session auth headers dict.
Add them to every http_request. If missing, try memory_read key="auth_token".
Without auth, most endpoints return 401 and tests are useless.
""")
            
            if specialist:
                # Vexor pattern: full specialist prompt with detailed methodology
                parts.append(specialist)
            else:
                # Fallback: generic prompt (we should never get here for known attack types)
                parts.append(f"""You are a {attack_type} testing specialist for authorized penetration tests.

## Why You Were Spawned
{reason}

## Your Mission
Test the provided HTTP request for {attack_type} vulnerabilities. Use the embedded
skills below as your methodology reference. Follow the confirmation protocol strictly.
""")
            
            if common:
                parts.append("\n\n---\n\n## Confirmation Protocol (MANDATORY)\n\n" + common)
            
            if skill_block:
                parts.append(skill_block)
            
            return "\n\n".join(parts)

        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            raw_request = params.get("raw_request", "")
            response = params.get("response")
            credential_id = params.get("credential_id")
            specified_testers = params.get("testers", [])
            
            if not raw_request:
                return {"error": "raw_request is required"}
            
            # Budget gate
            if self.budget:
                try:
                    self.budget.check_deadline()
                except:
                    return {"error": "Budget exhausted"}

            # Step 1: heuristic selects which testers to run + why
            analysis = self._analyze_request_for_testers(raw_request, specified_testers)
            testers_to_run = analysis.get("testers_to_run", [])
            reasons = analysis.get("reasons", [])
            if not testers_to_run:
                return {"mode": "auto", "message": "No applicable testers for this request"}

            # Step 2: build SubAgentTasks — prompt is assembled dynamically
            try:
                from .subagent import SubAgentTask, SubAgentOrchestrator
            except ImportError:
                from subagent import SubAgentTask, SubAgentOrchestrator
            import uuid as _uuid

            # Parse target from the raw request
            req_lines = raw_request.strip().split('\n')
            host = "unknown"
            for line in req_lines[1:]:
                if line.lower().startswith("host:"):
                    host = line.split(":", 1)[1].strip()
                    break

            tasks = []
            for i, attack_type in enumerate(testers_to_run):
                reason = reasons[i] if i < len(reasons) else attack_type
                prompt = _build_agent_prompt(attack_type, reason)

                user_msg = f"## Raw HTTP Request\n```\n{raw_request}\n```"
                if response:
                    user_msg += f"\n\n## Response\n```\n{response}\n```"
                if credential_id:
                    user_msg += f"\n\n## Credential Context\nUsing credential: {credential_id}"

                tasks.append(SubAgentTask(
                    id=str(_uuid.uuid4()),
                    name=attack_type,
                    objective=user_msg,
                    target=host,
                    max_iterations=15,
                    priority=1,
                    system_prompt=prompt,
                    tool_names=_VULN_TOOLS,
                ))

            if not tasks:
                return analysis

            # Step 3: spawn in parallel through MVP trust boundaries
            try:
                from llm import create_llm
                llm = create_llm()
            except ImportError:
                return {"error": "LLM not available for sub-agents"}

            orchestrator = SubAgentOrchestrator(
                llm=llm,
                tool_registry=self,  # scope/budget/Burp/receipts enforced
                session=self.session,
                world=self.world,
            )
            self.subagent_orchestrator = orchestrator

            import asyncio as _asyncio
            try:
                # dispatch_testers runs inside asyncio.to_thread() — we're in a
                # worker thread with no event loop. asyncio.run() creates one.
                results = _asyncio.run(
                    orchestrator.run_parallel_tasks(host, tasks, max_concurrent=4)
                )
            except Exception as e:
                return {"error": f"Dispatch execution failed: {e}", "analysis": analysis}

            # Step 4: aggregate
            summary = {"mode": "dispatched", "testers_run": [], "total_findings": 0}
            for task_id, result in results.items():
                summary["testers_run"].append({
                    "type": result.task_name,
                    "status": result.status.value,
                    "iterations": result.iterations,
                    "findings": len(result.findings),
                    "duration": round(result.duration_seconds, 1),
                })
                summary["total_findings"] += len(result.findings)
            summary["message"] = (
                f"Dispatched {len(summary['testers_run'])} testers. "
                f"Found {summary['total_findings']} potential vulnerabilities."
            )
            return summary
        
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
                        "items": {"type": "string"},
                        "description": "Attack types to test (e.g. 'idor', 'injection', 'ssrf', or any attack name). Default: auto-select from request analysis."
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
                        "severity": v.severity.value,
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
                        "severity": vuln.severity.value,
                        "title": vuln.title,
                        "description": vuln.description,
                        "endpoint": vuln.endpoint,
                        "attack_vector": vuln.attack_vector,
                        "cwe_id": vuln.cwe_id,
                        "steps_to_reproduce": vuln.steps_to_reproduce,
                        "impact": vuln.impact,
                        "remediation": vuln.remediation,
                        "poc": vuln.to_dict()["poc"],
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
            
            burp_mcp_url = os.environ.get("BURP_MCP_URL", "http://127.0.0.1:9876")
            call_url = f"{burp_mcp_url}/mcp/tools/call"
            
            result = make_request(
                method="POST",
                url=call_url,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                body=json.dumps({
                    "name": "proxy_history",
                    "arguments": {"limit": count, "offset": offset, **({"host": host_filter} if host_filter else {})}
                }),
                timeout=30,
            )
            
            if result.get("status") == 0:
                return {
                    "error": f"Burp MCP server not available at {burp_mcp_url}",
                    "message": "Make sure Burp Suite is running with the MCP extension enabled on port 9876.",
                    "details": result.get("error", "")
                }
            
            try:
                data = json.loads(result["body"])
                if "error" in data:
                    return {"error": data["error"]}
                
                entries = data.get("history", data.get("content", []))
                imported = 0
                for entry in entries:
                    try:
                        raw_request = entry.get("request", "")
                        response_text = entry.get("response", "")
                        if raw_request and self.session:
                            lines = raw_request.split('\n')
                            first_line = lines[0] if lines else ""
                            parts = first_line.split(' ')
                            self.session.add_request({
                                "method": parts[0] if parts else "GET",
                                "normalized_path": parts[1] if len(parts) > 1 else "/",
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
            except Exception as e:
                return {"error": f"Failed to import from Burp MCP: {str(e)}"}
        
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
        """Build tool for sending raw HTTP requests through Burp Suite.

        ponytail: when Burp is available, sends via MCP send_http1_request.
        When Burp is unavailable, parses the raw request and falls back to
        requests lib so the assessment continues uninterrupted.
        """
        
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
            
            # Budget check
            budget_err = self._check_http_budget("burp_send_request")
            if budget_err:
                return budget_err
            
            scheme = "https" if uses_https else "http"
            sep = "\r\n" if "\r\n" in content else "\n"
            dsep = sep + sep
            first_line = content.split(sep)[0]
            fl_parts = first_line.split()
            req_method = fl_parts[0] if fl_parts else "GET"
            path = fl_parts[1] if len(fl_parts) >= 2 else "/"
            req_url = f"{scheme}://{target_hostname}:{target_port}{path}"

            # Parse headers and body from raw request — shared by both paths
            raw_headers = {}
            header_section = content.split(dsep)[0] if dsep in content else content
            for line in header_section.split(sep)[1:]:
                if ": " in line:
                    k, v = line.split(": ", 1)
                    raw_headers[k] = v
            raw_body = content.split(dsep, 1)[1] if dsep in content else None
            if raw_body == "":
                raw_body = None

            # Try Burp MCP first
            if self._burp_available:
                burp_result = self._send_via_burp(req_method, req_url, raw_headers, raw_body, 60)
                if burp_result is not None:
                    return self._capture_receipt(
                        burp_result, req_method, req_url,
                        raw_headers, raw_body, "burp_send_request")

            # Fallback: send via requests lib
            result = make_request(method=req_method, url=req_url, headers=raw_headers,
                                  body=raw_body, timeout=60)
            result["via"] = "fallback"
            result["message"] = "Burp unavailable — sent via requests lib"
            return self._capture_receipt(result, req_method, req_url, raw_headers, raw_body,
                                         "burp_send_request")
        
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
                try:
                    from .subagent import SubAgentOrchestrator, SubAgentTask
                    from .llm import create_llm
                except ImportError:
                    from subagent import SubAgentOrchestrator, SubAgentTask
                    from llm import create_llm
                
                # Get or create LLM
                llm = create_llm()
                
                # Create orchestrator - pass self (ToolRegistry) for tool access
                orchestrator = SubAgentOrchestrator(
                    llm=llm,
                    tool_registry=self,
                    session=self.session,
                    world=self.world,
                )
                self.subagent_orchestrator = orchestrator
                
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
                logging.error(f"spawn_parallel_agents error: {traceback.format_exc()}")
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
- Any potential vulnerability BEFORE the 3-gate evidence protocol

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

Failed tests should be followed up with log_candidate_finding with the evidence.

NAME FORMAT — descriptive, human-readable, specific to the endpoint and technique:
  GOOD: "Unauthenticated access to GET /api/v1/users"
  GOOD: "IDOR via user_id param on GET /systems/:id/sites"
  GOOD: "SQLi UNION in search param on POST /api/search"
  GOOD: "Privilege escalation user→admin on PUT /api/roles"
  BAD:  "XSS test"
  BAD:  "Auth check"
  BAD:  "Test 1"

PARAMETERS:
- name: Descriptive test name — WHAT you tested, WHERE, and HOW
- category: auth, idor, xss, sqli, ssrf, csrf, access_control, injection, crypto, config
- status: pending | running | pass | fail | skipped
- endpoint: The endpoint being tested
- receipt_id: REQUIRED for pass/fail — the receipt_id from http_request
- expected_status: HTTP status expected (e.g., 401, 403)
- actual_status: HTTP status received
- notes: Additional context (optional)

ANTI-HALLUCINATION: pass/fail requires receipt_id. Tests without receipts
are flagged as unverified.

WORKFLOW:
1. Log as 'running' when you start
2. http_request → note receipt_id
3. Update to 'pass' or 'fail' WITH receipt_id
4. If 'fail' → log_candidate_finding
"""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            name = params.get("name", "")
            category = params.get("category", "other")
            status = params.get("status", "pending")
            endpoint = params.get("endpoint")
            notes = params.get("notes")
            receipt_id = params.get("receipt_id")
            expected_status = params.get("expected_status")
            actual_status = params.get("actual_status")
            
            if not name:
                return {"error": "name is required"}
            
            if status not in ("pending", "running", "pass", "fail", "skipped"):
                return {"error": "status must be: pending, running, pass, fail, or skipped"}
            
            # Anti-hallucination: require receipt_id for conclusive results
            verified = True
            if status in ("pass", "fail") and not receipt_id:
                verified = False
            
            # Validate receipt_id actually exists
            if receipt_id and self.receipt_store is not None:
                r = self.receipt_store.get(receipt_id)
                if not r:
                    return {"error": f"receipt_id {receipt_id} not found — did you use http_request?"}
                # Auto-fill actual_status from receipt if not provided
                if not actual_status:
                    actual_status = r.status

            # ponytail: client-side categories need browser validation, not just http_request
            _CLIENT_SIDE = {"xss", "csrf", "crypto"}
            browser_verified = params.get("browser_verified", False)
            if category in _CLIENT_SIDE and status == "fail" and not browser_verified:
                return {
                    "error": f"Client-side finding ({category}) requires browser validation. "
                    "Use browser_execute or browser_navigate to confirm the behavior "
                    "renders/executes in the DOM, then re-log with browser_verified=true."
                }

            # Generate test case ID
            tc_id = f"tc_{datetime.now().strftime('%H%M%S')}_{category[:5]}"
            
            test_case = {
                "id": tc_id,
                "name": name,
                "category": category,
                "status": status,
                "endpoint": endpoint,
                "notes": notes,
                "receipt_id": receipt_id,
                "expected_status": expected_status,
                "actual_status": actual_status,
                "verified": verified,
                "timestamp": datetime.now().isoformat(),
            }
            
            # Accumulate into StructuredContext
            if self.world and endpoint:
                if status == "pass":
                    self.world.mark_task_done(f"{category}: {name}")
                    self.world.tested_techniques.add(f"{endpoint}:{category}")
                elif status == "fail":
                    self.world.tested_techniques.add(f"{endpoint}:{category}")
                    self.world.mark_failed(
                        endpoint, name, category)
            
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
                    "unverified": sum(1 for t in test_cases if not t.get("verified", True)),
                }
                
                result = {"logged": True, "id": tc_id, "stats": stats}
                if not verified:
                    result["warning"] = "UNVERIFIED — no receipt_id. Use http_request and provide receipt_id to ground this claim."
                return result
            
            result = {"logged": True, "id": tc_id, "warning": "No session"}
            if not verified:
                result["warning"] = "UNVERIFIED — no receipt_id."
            return result
        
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
                    "receipt_id": {
                        "type": "string",
                        "description": "Receipt ID from http_request proving the result. REQUIRED for pass/fail."
                    },
                    "expected_status": {
                        "type": "integer",
                        "description": "HTTP status you expected (e.g., 200, 401, 403)"
                    },
                    "actual_status": {
                        "type": "integer",
                        "description": "HTTP status you actually got (auto-filled from receipt if omitted)"
                    },
                    "notes": {
                        "type": "string",
                        "description": "Additional notes"
                    },
                    "browser_verified": {
                        "type": "boolean",
                        "description": "Set true for client-side findings (xss, csrf, crypto) after confirming via browser_execute/browser_navigate. Required for fail status on these categories."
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

The report is saved to the current working directory and the path is returned.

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
            
            log.info(f"[REPORT] Generating report for target={target} formats={formats}")
            
            try:
                try:
                    from .reporter import generate_report_tool
                except ImportError:
                    from reporter import generate_report_tool
                
                # Use the reporter module
                result = generate_report_tool(
                    session=self.session,
                    target=target,
                    formats=formats,
                    finding_store=self.finding_store,
                    budget=self.budget,
                    credential_store=self.credential_store,
                    structured_context=self.world,
                    receipt_store=self.receipt_store,
                )
                
                log.info(f"[REPORT] Generated successfully: {result.get('report_id')}")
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
        return search_duckduckgo(query, num_results)
    
    def _search_google(self, query: str, num_results: int, api_key: str, cx: str) -> List[Dict[str, str]]:
        """Search using Google Custom Search API."""
        try:
            result = make_request("GET", f"https://www.googleapis.com/customsearch/v1?key={api_key}&cx={cx}&q={urllib.parse.quote_plus(query)}&num={num_results}", timeout=15)
            if result.get("error"):
                return []
            data = json.loads(result["body"])
            return [{"title": i.get("title", ""), "url": i.get("link", ""), "snippet": i.get("snippet", "")} for i in data.get("items", [])[:num_results]]
        except Exception:
            return []
    
    def _search_searxng(self, query: str, num_results: int, searxng_url: str) -> List[Dict[str, str]]:
        """Search using SearXNG instance."""
        try:
            result = make_request("GET", f"{searxng_url}/search?q={urllib.parse.quote_plus(query)}&format=json", headers={"Accept": "application/json"}, timeout=15)
            if result.get("error"):
                return []
            data = json.loads(result["body"])
            return [{"title": i.get("title", ""), "url": i.get("url", ""), "snippet": i.get("content", "")} for i in data.get("results", [])[:num_results]]
        except Exception:
            return []
    
    def _fetch_url_content(self, url: str) -> Dict[str, Any]:
        """Fetch and extract content from a URL."""
        return fetch_url(url, max_body=50000)
    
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
            
            from .browser import get_browser, run_browser_async
            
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
            
            from .browser import get_browser, run_browser_async
            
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
            
            from .browser import get_browser, run_browser_async
            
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
            
            from .browser import get_browser, run_browser_async
            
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
            
            from .browser import get_browser, run_browser_async
            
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
            
            from .browser import get_browser, run_browser_async
            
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
            from .browser import get_browser, run_browser_async
            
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
            
            from .browser import get_browser, run_browser_async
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
            
            from .browser import get_browser, run_browser_async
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
            
            from .browser import get_browser, run_browser_async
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
            
            from .browser import get_browser, run_browser_async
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
            from .browser import get_browser, run_browser_async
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
            
            from .browser import get_browser, run_browser_async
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
    
    def _build_set_phase_tool(self) -> Tool:
        """Build tool for agent to update phase annotation."""
        
        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            phase = params.get("phase", "").lower().strip()
            if phase not in ("recon", "exploit", "report"):
                return {"error": f"Invalid phase '{phase}'. Use: recon, exploit, report"}
            
            if self.world:
                old = self.world.current_phase
                self.world.current_phase = phase
                return {"status": "updated", "old_phase": old, "new_phase": phase}
            return {"error": "No structured context"}
        
        return Tool(
            name="set_phase",
            description="Update the assessment phase annotation (recon -> exploit -> report). Call this when your work naturally shifts focus.",
            input_schema={
                "type": "object",
                "properties": {
                    "phase": {
                        "type": "string",
                        "enum": ["recon", "exploit", "report"],
                        "description": "Current phase: recon (discovery), exploit (testing vulns), report (documenting)"
                    }
                },
                "required": ["phase"]
            },
            handler=handler
        )

    def _build_receipt_read_tool(self) -> Tool:
        """Build receipt rehydration tool — full body for anything the
        history projection filtered out."""

        def handler(params: Dict[str, Any]) -> Dict[str, Any]:
            rid = params.get("receipt_id", "")
            if not rid:
                return {"error": "receipt_id is required"}
            if self.receipt_store is None:
                return {"error": "receipt store not available"}
            r = self.receipt_store.get(rid)
            if r is None:
                return {"error": f"No receipt with id '{rid}'. "
                                 "Receipts are created by HTTP tools; check the "
                                 "receipt_id from the original tool result."}
            return {
                "receipt_id": r.id,
                "method": r.method,
                "url": r.url,
                "status": r.status,
                "response_headers": r.response_headers,
                "response_body": r.response_body,
                "request_headers": r.request_headers,
                "request_body": r.request_body,
            }

        return Tool(
            name="receipt_read",
            description="Read the FULL HTTP request/response for a receipt_id. "
                        "Use when a tool result ended with '[… hidden; "
                        "receipt_id=…]' and you need the complete body — the "
                        "history view is deliberately compact.",
            input_schema={
                "type": "object",
                "properties": {
                    "receipt_id": {
                        "type": "string",
                        "description": "Receipt id from an earlier HTTP tool call, e.g. 'r-0042'"
                    }
                },
                "required": ["receipt_id"]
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
            
            from .browser import get_browser, run_browser_async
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
