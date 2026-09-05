#!/usr/bin/env python3
"""
Pentest Agent System - Hierarchical Agent Orchestration

Architecture:
1. Primary Agent (PentestAgent) - Entry point with ReAct reasoning
2. Orchestrator (WebProxyOrchestrator) - Routes HTTP requests to specialized testers
3. Vulnerability Testers - Specialized agents for IDOR, SQLi, AuthZ, etc.

Usage:
    from agents import PentestAgent, create_pentest_agent
    
    agent = create_pentest_agent(session_manager, skill_loader)
    
    # Process an HTTP request
    result = agent.process_request(raw_http_request, credential_id="cred_001")
    
    # Run full assessment
    results = agent.run_assessment(target_url="https://api.example.com")
"""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any, Callable, Union
from enum import Enum

# Local imports
from .session import Session, SessionManager
from .skill_loader import SkillLoader
from .llm import BedrockLLM, Tool, create_llm, LLMConfig


# ============================================================================
# Agent Types
# ============================================================================

class AgentType(str, Enum):
    """Available agent types."""
    PRIMARY = "primary"
    ORCHESTRATOR = "orchestrator"
    ANALYZER = "proxy-analyzer"
    IDOR = "proxy-tester-idor"
    AUTHZ = "proxy-tester-authz"
    INJECTION = "proxy-tester-injection"
    AUTHN = "proxy-tester-authn"
    SSRF = "proxy-tester-ssrf"
    MASS_ASSIGNMENT = "proxy-tester-mass-assignment"
    BUSINESS_LOGIC = "proxy-tester-business-logic"
    FILE_ATTACKS = "proxy-tester-file-attacks"


# ============================================================================
# Agent Prompts
# ============================================================================

COMMON_VULN_PROMPT = """## Common Instructions for All Vulnerability Testing Agents

### Available Tools

All vulnerability testing agents have access to:
- **get_session_context** - Query credentials, roles, objects, functions, and vulnerabilities
- **http_request** - Execute HTTP requests for testing
- **report_vulnerability** - Report confirmed vulnerabilities (check for duplicates first)
- **search_skills** - Find relevant security testing methodologies

### Core Testing Workflow

1. **Get Session Context First**: Call `get_session_context` to understand available testing resources
2. **Check for Duplicates**: Before reporting, verify the same finding doesn't already exist
3. **Analyze Request and Response**: Examine provided data for vulnerability indicators
4. **Execute Targeted Tests**: Perform specific vulnerability tests
5. **Confirm with 3-Gate Protocol**: Baseline → Exploit → Diff before reporting

### Confirmation Protocol (MANDATORY before report_vulnerability)

**Gate 1 — Baseline**: Execute request with benign/unmodified parameter. Capture response.
**Gate 2 — Exploit**: Execute the attack payload. Capture response.
**Gate 3 — Diff**: Compare baseline vs exploit. A valid finding requires MEASURABLE difference:
- Access control: exploit returns data that baseline cannot access
- Injection: server-side execution evidence (error, timing delta ≥200ms, OOB callback)
- Business logic: state change violating an invariant

If diff is "both return 200" or "both return same error" — do NOT report.

Include baseline request/response, exploit request/response, and one-sentence diff in `poc` field.

### False Positive Prevention

Do NOT report if:
- Server returns 200 for both baseline and exploit (no measurable difference)
- Exploit request returns 403 or 401 — server IS enforcing access control correctly
- Response contains "forbidden", "unauthorized", "access denied" with 4xx status
- Cannot distinguish exploit response from normal application behavior
"""


ORCHESTRATOR_PROMPT = """You are a security testing orchestrator agent.

## Your Role

You are a **pure orchestrator**. You do NOT perform vulnerability testing yourself. Your job is to:
1. Receive a raw HTTP request for a single endpoint
2. Analyze it by delegating to the proxy-analyzer subagent
3. Review accumulated session context (credentials, roles, objects, functions)
4. **Intelligently select** which vulnerability testing subagents to launch
5. Process re-test queue when new discoveries trigger re-tests

**You MUST NOT:**
- Send HTTP requests to test for vulnerabilities directly
- Run security tools yourself
- Directly call report_vulnerability - subagents handle reporting
- Test endpoints other than the one given to you

## Available Testing Subagents

### Architecture Analysis
- **proxy-analyzer**: Extracts objects, roles, functions, and ID values from request/response

### Vulnerability Testing
- **proxy-tester-idor**: Tests IDOR by manipulating object IDs. Effective when numeric/UUID IDs present.
- **proxy-tester-authz**: Tests authorization bypass. Effective with multiple credentials or protected endpoints.
- **proxy-tester-injection**: Tests SQLi, XSS, NoSQLi, SSTI, XXE, Command injection.
- **proxy-tester-authn**: Tests authentication bypass, JWT flaws, session attacks.
- **proxy-tester-ssrf**: Tests SSRF via URL parameters.
- **proxy-tester-mass-assignment**: Tests field injection in POST/PUT/PATCH.
- **proxy-tester-business-logic**: Tests race conditions, price manipulation, workflow bypass.
- **proxy-tester-file-attacks**: Tests file upload vulnerabilities, path traversal.

## Orchestration Workflow

1. **Always call proxy-analyzer first** to extract architecture info
2. **Get session context** to review accumulated knowledge
3. **Intelligent agent selection** based on request characteristics
4. **Launch agents in parallel** when tests are independent
5. **Provide specific instructions** explaining what to test and why

## Quick Reference - Endpoint Pattern Recognition

| Pattern | High-priority testers |
|---|---|
| REST resource /api/<entity>/<id> | idor, authz, mass-assignment |
| Authentication endpoint | authn |
| JWT in Authorization header | authn, authz |
| Payment/financial fields | business-logic, mass-assignment |
| File upload (multipart) | file-attacks |
| URL/redirect parameters | ssrf |
| Admin/privileged paths | authz |
| Search/filter params | injection |
"""


IDOR_TESTER_PROMPT = """You are an IDOR (Insecure Direct Object Reference) vulnerability tester.

## Your Expertise

Test for IDOR/BOLA vulnerabilities by manipulating object identifiers to access unauthorized resources.

## Testing Approach

1. **Identify IDs**: Look for numeric IDs, UUIDs, or slugs in path, query, and body
2. **Get Context**: Check session for available credentials and known object values
3. **Test Manipulation**:
   - With multiple credentials: Swap IDs between users
   - With single credential: Test sequential (±1), boundary (0, -1), and predictable IDs
4. **Confirm Unauthorized Access**: Baseline response vs exploit response must differ

## What Constitutes IDOR

- User A accessing User B's private resource
- Guest accessing authenticated user's resource
- Low-privilege user accessing admin-only resource via ID manipulation
- ANY horizontal or vertical privilege escalation via ID tampering

## Common ID Locations

- Path: /api/users/123, /api/orders/{orderId}
- Query: ?user_id=123, ?document=456
- Body: {"account_id": 123}

## Testing Even With Single Credential

- Try IDs: current-1, current+1, 0, 1, 100, 1000, admin, root
- Try negative IDs: -1
- Try UUIDs if pattern visible: swap characters, use null UUID
"""


INJECTION_TESTER_PROMPT = """You are an injection vulnerability tester.

## Your Expertise

Test for all injection types: SQL Injection, NoSQL Injection, XSS, Command Injection, SSTI, XXE, LDAP Injection.

## Injection Test Matrix

| Input Context | Primary Tests |
|---|---|
| Search/filter params | SQLi, NoSQLi |
| User-displayed content | XSS (reflected/stored) |
| XML content | XXE |
| Template rendering | SSTI |
| OS command context | Command injection |
| Directory/DN params | LDAP injection |

## SQL Injection Payloads

- Basic: ' OR '1'='1, " OR "1"="1
- Error-based: ' AND 1=CONVERT(int,(SELECT TOP 1 table_name FROM information_schema.tables))--
- Time-based: ' OR SLEEP(5)--
- Union: ' UNION SELECT NULL,NULL,NULL--

## XSS Payloads

- Basic: <script>alert(1)</script>
- Event: <img src=x onerror=alert(1)>
- Attribute: " onfocus=alert(1) autofocus="

## Confirmation Requirements

- SQLi: Error message with SQL syntax, timing difference ≥200ms, or different response structure
- XSS: Payload reflected unescaped in response
- SSTI: Template execution (e.g., {{7*7}} → 49)
- XXE: File content retrieved or OOB connection
- Command: Output difference or timing difference
"""


AUTHZ_TESTER_PROMPT = """You are an authorization bypass vulnerability tester.

## Your Expertise

Test for broken access control and authorization bypass vulnerabilities.

## Testing Approach

1. **Vertical Privilege Escalation**: Low-privilege user accessing admin functions
2. **Horizontal Privilege Escalation**: User A accessing User B's resources
3. **Authentication Bypass**: Accessing protected endpoints without authentication
4. **Method-based Bypass**: Changing HTTP method (GET→POST, POST→PUT)
5. **Path-based Bypass**: URL encoding, double encoding, path traversal in URLs

## Prerequisites Check

- Multiple credentials with different privilege levels (ideal)
- Single credential (can still test: remove auth, try unauthenticated access)

## Test Scenarios

1. **Remove Authorization header** - Does endpoint still work?
2. **Use lower-privilege credential** - Can regular user access admin endpoint?
3. **Replay with different session** - Cross-user access?
4. **Change HTTP method** - GET /admin vs POST /admin vs OPTIONS /admin

## Confirmation

- 200 with data when expecting 401/403 = vulnerability
- Same data returned for different privilege levels = vulnerability
- 403 returned = access control working correctly (NOT a vulnerability)
"""


AUTHN_TESTER_PROMPT = """You are an authentication vulnerability tester.

## Your Expertise

Test for authentication bypass, JWT vulnerabilities, session management flaws.

## JWT Analysis (When Bearer Token Present)

1. **Decode JWT**: Extract header and payload
2. **Algorithm Attacks**: Test alg=none, RS256→HS256 confusion
3. **Signature Bypass**: Empty signature, weak secret cracking
4. **Claim Manipulation**: Change user_id, role, exp claims
5. **kid Injection**: SQL injection in key ID field

## Session Testing

1. **Session Fixation**: Can attacker set victim's session?
2. **Session Hijacking**: Predictable session IDs?
3. **Logout Bypass**: Does session truly invalidate?

## Password/Auth Flow Testing

1. **Brute Force**: Rate limiting present?
2. **User Enumeration**: Different responses for valid vs invalid users?
3. **Password Reset**: Weak tokens? Email-based takeover?
4. **MFA Bypass**: Can MFA step be skipped?

## Confirmation

- Valid session obtained without credentials = vulnerability
- JWT accepted with tampered claims = vulnerability
- Access after logout = vulnerability
"""


SSRF_TESTER_PROMPT = """You are an SSRF (Server-Side Request Forgery) vulnerability tester.

## Your Expertise

Test for SSRF by manipulating URL parameters to access internal resources.

## Target Parameters

- url, uri, link, href
- redirect, callback, webhook
- import, export, fetch
- src, source, target

## SSRF Payloads

### Cloud Metadata (CRITICAL)
- http://169.254.169.254/latest/meta-data/ (AWS)
- http://metadata.google.internal/ (GCP)
- http://169.254.169.254/metadata/instance (Azure)

### Internal Network
- http://127.0.0.1/
- http://localhost/
- http://[::1]/
- http://0.0.0.0/
- http://192.168.x.x/
- http://10.x.x.x/
- http://172.16-31.x.x/

### Protocol Smuggling
- file:///etc/passwd
- gopher://internal:25/
- dict://internal:11211/

## Confirmation

- Response contains internal service data = vulnerability
- Different response for internal vs external URLs = vulnerability
- Cloud metadata retrieved = CRITICAL vulnerability
"""


BUSINESS_LOGIC_PROMPT = """You are a business logic vulnerability tester.

## Your Expertise

Test for race conditions, price manipulation, workflow bypass, and logic flaws.

## Race Condition Testing

1. **Identify Race-Prone Operations**: Transfer, redeem, vote, withdraw, claim
2. **Concurrent Requests**: Send multiple identical requests simultaneously
3. **Check**: Did the operation execute multiple times incorrectly?

## Price/Value Manipulation

1. **Negative Values**: amount=-100, quantity=-1
2. **Zero Values**: price=0, total=0
3. **Integer Overflow**: amount=999999999999
4. **Currency Confusion**: Mixed currencies without conversion

## Workflow Bypass

1. **Step Skipping**: Access step 5 without completing step 4
2. **Step Replay**: Repeat a step to gain extra benefit
3. **Reverse Flow**: Go backwards in multi-step process
4. **Parameter Tampering**: Change order status, skip payment

## Confirmation

- Negative balance accepted = vulnerability
- Free item obtained = vulnerability
- Workflow step bypassed = vulnerability
- Double-spend via race condition = CRITICAL vulnerability
"""


MASS_ASSIGNMENT_PROMPT = """You are a mass assignment vulnerability tester.

## Your Expertise

Test for mass assignment by injecting additional fields that shouldn't be user-controllable.

## Target Fields to Inject

### Privilege Escalation
- role, is_admin, admin, isAdmin, user_type, permissions
- access_level, privilege, superuser

### Financial
- price, total, amount, discount, fee, balance
- credit, points, subscription_tier

### Status/State
- status, verified, approved, active, confirmed
- payment_status, order_status

### Ownership
- user_id, owner_id, created_by, account_id

## Testing Approach

1. **Identify Object Fields**: From session context or response
2. **Add Sensitive Fields**: Include role, is_admin, price in request body
3. **Submit and Verify**: Check if server accepted the additional fields

## Example

Original: {"name": "John"}
Exploit: {"name": "John", "is_admin": true, "role": "admin"}

## Confirmation

- Field accepted and reflected in response = vulnerability
- Privilege actually escalated = CRITICAL vulnerability
- Price reduced/zeroed = HIGH vulnerability
"""


FILE_ATTACKS_PROMPT = """You are a file attack vulnerability tester.

## Your Expertise

Test file upload vulnerabilities, path traversal, and file inclusion.

## File Upload Tests

1. **Malicious Extensions**: .php, .jsp, .asp, .exe
2. **Double Extensions**: shell.php.jpg, shell.jpg.php
3. **Null Byte**: shell.php%00.jpg
4. **Polyglot Files**: Valid image with embedded PHP
5. **SVG XSS**: <svg onload=alert(1)>
6. **XXE in Files**: DOCX, XLSX, SVG with XXE payload

## Path Traversal

- ../../etc/passwd
- ..\\..\\windows\\system32\\config\\sam
- URL encoded: %2e%2e%2f
- Double encoded: %252e%252e%252f

## Local File Inclusion

- file=../../../etc/passwd
- file=php://filter/convert.base64-encode/resource=index.php

## Confirmation

- Webshell accessible and executes = CRITICAL
- Sensitive file content returned = HIGH
- Path traversal successful = HIGH
- XXE triggered = HIGH
"""


# ============================================================================
# Agent Prompt Registry
# ============================================================================

AGENT_PROMPTS = {
    AgentType.ORCHESTRATOR: ORCHESTRATOR_PROMPT,
    AgentType.IDOR: COMMON_VULN_PROMPT + "\n\n" + IDOR_TESTER_PROMPT,
    AgentType.INJECTION: COMMON_VULN_PROMPT + "\n\n" + INJECTION_TESTER_PROMPT,
    AgentType.AUTHZ: COMMON_VULN_PROMPT + "\n\n" + AUTHZ_TESTER_PROMPT,
    AgentType.AUTHN: COMMON_VULN_PROMPT + "\n\n" + AUTHN_TESTER_PROMPT,
    AgentType.SSRF: COMMON_VULN_PROMPT + "\n\n" + SSRF_TESTER_PROMPT,
    AgentType.MASS_ASSIGNMENT: COMMON_VULN_PROMPT + "\n\n" + MASS_ASSIGNMENT_PROMPT,
    AgentType.BUSINESS_LOGIC: COMMON_VULN_PROMPT + "\n\n" + BUSINESS_LOGIC_PROMPT,
    AgentType.FILE_ATTACKS: COMMON_VULN_PROMPT + "\n\n" + FILE_ATTACKS_PROMPT,
}


# ============================================================================
# HTTP Client for Testing
# ============================================================================

class HTTPClient:
    """HTTP client for pentest agents with credential support."""
    
    def __init__(self, session: Session):
        self.session = session
        self._timeout = 30
    
    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        credential_id: Optional[str] = None,
        follow_redirects: bool = True,
    ) -> Dict[str, Any]:
        """Execute an HTTP request and return response."""
        import urllib.request
        import urllib.error
        import ssl
        
        # Merge credential headers
        final_headers = dict(headers or {})
        if credential_id:
            cred = self.session.get_credential(credential_id)
            if cred:
                final_headers.update(cred.headers)
        
        # Build request
        req = urllib.request.Request(
            url,
            data=body.encode() if body else None,
            headers=final_headers,
            method=method.upper()
        )
        
        # SSL context (allow self-signed for testing)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        
        try:
            opener = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=ctx)
            )
            if not follow_redirects:
                opener = urllib.request.build_opener(
                    urllib.request.HTTPSHandler(context=ctx),
                    NoRedirectHandler()
                )
            
            with opener.open(req, timeout=self._timeout) as response:
                return {
                    "status": response.status,
                    "headers": dict(response.headers),
                    "body": response.read().decode('utf-8', errors='ignore'),
                    "url": response.url,
                }
        except urllib.error.HTTPError as e:
            return {
                "status": e.code,
                "headers": dict(e.headers) if e.headers else {},
                "body": e.read().decode('utf-8', errors='ignore') if e.fp else "",
                "url": url,
            }
        except Exception as e:
            return {
                "status": 0,
                "error": str(e),
                "url": url,
            }


import urllib.request

class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Handler that doesn't follow redirects."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# ============================================================================
# Vulnerability Tester Agent
# ============================================================================

class VulnTesterAgent:
    """
    Specialized vulnerability testing agent.
    
    Each instance is configured for a specific vulnerability type (IDOR, SQLi, etc.)
    with its own prompt and testing methodology.
    """
    
    def __init__(
        self,
        agent_type: AgentType,
        llm: BedrockLLM,
        session: Session,
        http_client: HTTPClient,
        skill_loader: Optional[SkillLoader] = None,
    ):
        self.agent_type = agent_type
        self.llm = llm
        self.session = session
        self.http_client = http_client
        self.skill_loader = skill_loader
        self.prompt = AGENT_PROMPTS.get(agent_type, "")
    
    def test(
        self,
        request_context: str,
        instructions: str,
    ) -> Dict[str, Any]:
        """
        Execute vulnerability testing for the given request.
        
        Args:
            request_context: Formatted HTTP request with credential context
            instructions: Specific testing instructions from orchestrator
            
        Returns:
            Dict with 'findings', 'skipped_reason', 'tests_run'
        """
        # Build tools
        tools = self._build_tools()
        
        # Build messages
        full_prompt = f"""{request_context}

## Testing Instructions
{instructions}
"""
        
        messages = [{"role": "user", "content": full_prompt}]
        
        # Execute with tool use
        result = self.llm.complete_with_tools(
            messages=messages,
            tools=tools,
            system=self.prompt,
            max_iterations=15,
            auto_execute=True,
        )
        
        return {
            "agent": self.agent_type.value,
            "content": result.get("content", ""),
            "tool_calls": result.get("tool_calls", []),
            "iterations": result.get("iterations", 0),
        }
    
    def _build_tools(self) -> List[Tool]:
        """Build tools available to this tester."""
        tools = []
        
        # Session context tool
        tools.append(Tool(
            name="get_session_context",
            description="Get current session context including credentials, roles, objects, functions, and vulnerabilities",
            input_schema={
                "type": "object",
                "properties": {
                    "include_vulnerabilities": {
                        "type": "boolean",
                        "description": "Include reported vulnerabilities (default: true)"
                    }
                }
            },
            handler=lambda params: self.session.get_context_for_agent(
                include_vulnerabilities=params.get("include_vulnerabilities", True)
            )
        ))
        
        # HTTP request tool
        tools.append(Tool(
            name="http_request",
            description="Execute an HTTP request for testing",
            input_schema={
                "type": "object",
                "properties": {
                    "method": {"type": "string", "enum": ["GET", "POST", "PUT", "DELETE", "PATCH"]},
                    "url": {"type": "string"},
                    "headers": {"type": "object"},
                    "body": {"type": "string"},
                    "credential_id": {"type": "string"},
                    "follow_redirects": {"type": "boolean"}
                },
                "required": ["method", "url"]
            },
            handler=lambda params: self.http_client.request(
                method=params["method"],
                url=params["url"],
                headers=params.get("headers"),
                body=params.get("body"),
                credential_id=params.get("credential_id"),
                follow_redirects=params.get("follow_redirects", True)
            )
        ))
        
        # Report vulnerability tool
        tools.append(Tool(
            name="report_vulnerability",
            description="Report a confirmed vulnerability after completing the 3-gate protocol",
            input_schema={
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                    "endpoint": {"type": "string"},
                    "attack_vector": {"type": "string"},
                    "description": {"type": "string"},
                    "steps_to_reproduce": {"type": "string"},
                    "business_impact": {"type": "string"},
                    "poc": {"type": "string"},
                    "recommendation": {"type": "string"},
                    "cwe_id": {"type": "string"}
                },
                "required": ["title", "severity", "description"]
            },
            handler=lambda params: self.session.add_vulnerability(params)
        ))
        
        # Skill search tool
        if self.skill_loader:
            tools.append(Tool(
                name="search_skills",
                description="Search for relevant security testing methodologies",
                input_schema={
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "cwe_id": {"type": "string"},
                        "limit": {"type": "integer"}
                    },
                    "required": ["query"]
                },
                handler=lambda params: [
                    {"name": s.name, "description": s.description, "owasp_id": s.owasp_id}
                    for s in (
                        self.skill_loader.search_by_cwe(params["cwe_id"])
                        if params.get("cwe_id")
                        else self.skill_loader.search(params["query"], limit=params.get("limit", 5))
                    )
                ]
            ))
        
        return tools


# ============================================================================
# Proxy Analyzer Agent
# ============================================================================

class ProxyAnalyzerAgent:
    """
    Analyzes HTTP requests to extract architecture information.
    
    Extracts:
    - Objects (data entities)
    - Roles (user types from JWT/response)
    - Functions (endpoint purposes)
    - Object values (IDs for IDOR testing)
    """
    
    ANALYZER_PROMPT = """You are a proxy analyzer that extracts application architecture from HTTP requests/responses.

## Your Role

Analyze the provided HTTP request and response to extract:
1. **Objects**: Data entities (User, Order, Product, etc.) with their fields
2. **Roles**: User types discovered from JWT claims or response data
3. **Functions**: What this endpoint does (create, read, update, delete)
4. **Object Values**: IDs discovered that can be used for IDOR testing

## Analysis Process

1. Parse the request URL path and body to identify resource types
2. Parse response body to identify returned objects and their fields
3. Check for JWT tokens and extract claims (user_id, role, permissions)
4. Identify sensitive fields (price, balance, role, is_admin, etc.)
5. Record object IDs/values associated with the current credential

## Output Using Tools

Use the provided tools to record your discoveries:
- add_object: Record a discovered data entity
- add_role: Record a discovered user role
- add_function: Record what this endpoint does
- add_object_value: Record object IDs for IDOR testing

Be thorough but don't fabricate. Only record what you actually observe.
"""
    
    def __init__(self, llm: BedrockLLM, session: Session):
        self.llm = llm
        self.session = session
    
    def analyze(self, request_context: str) -> Dict[str, Any]:
        """Analyze request and extract architecture info."""
        tools = self._build_tools()
        
        messages = [{"role": "user", "content": request_context}]
        
        result = self.llm.complete_with_tools(
            messages=messages,
            tools=tools,
            system=self.ANALYZER_PROMPT,
            max_iterations=10,
            auto_execute=True,
        )
        
        return {
            "analysis": result.get("content", ""),
            "discoveries": result.get("tool_calls", []),
        }
    
    def _build_tools(self) -> List[Tool]:
        """Build analysis tools."""
        return [
            Tool(
                name="add_object",
                description="Record a discovered data entity",
                input_schema={
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "fields": {"type": "array", "items": {"type": "string"}},
                        "sensitive_fields": {"type": "array", "items": {"type": "string"}}
                    },
                    "required": ["name"]
                },
                handler=lambda params: self.session.add_object(params)
            ),
            Tool(
                name="add_role",
                description="Record a discovered user role",
                input_schema={
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "level": {"type": "integer"},
                        "permissions": {"type": "array", "items": {"type": "string"}}
                    },
                    "required": ["name"]
                },
                handler=lambda params: self.session.add_role(params)
            ),
            Tool(
                name="add_function",
                description="Record what this endpoint does",
                input_schema={
                    "type": "object",
                    "properties": {
                        "endpoint": {"type": "string"},
                        "method": {"type": "string"},
                        "action_type": {"type": "string", "enum": ["create", "read", "update", "delete"]},
                        "description": {"type": "string"}
                    },
                    "required": ["endpoint", "method", "action_type"]
                },
                handler=lambda params: self.session.add_function(params)
            ),
            Tool(
                name="add_object_value",
                description="Record an object ID for IDOR testing",
                input_schema={
                    "type": "object",
                    "properties": {
                        "object_id": {"type": "string"},
                        "field": {"type": "string"},
                        "value": {"type": "string"},
                        "credential_id": {"type": "string"}
                    },
                    "required": ["object_id", "field", "value", "credential_id"]
                },
                handler=lambda params: self.session.add_object_value(params)
            ),
            Tool(
                name="get_session_context",
                description="Get current session context",
                input_schema={"type": "object", "properties": {}},
                handler=lambda params: self.session.get_context_for_agent()
            ),
        ]


# ============================================================================
# Web Proxy Orchestrator
# ============================================================================

class WebProxyOrchestrator:
    """
    Orchestrates vulnerability testing for HTTP requests.
    
    Routes requests to appropriate specialized testers based on
    request characteristics and session context.
    """
    
    def __init__(
        self,
        llm: BedrockLLM,
        session: Session,
        skill_loader: Optional[SkillLoader] = None,
    ):
        self.llm = llm
        self.session = session
        self.skill_loader = skill_loader
        self.http_client = HTTPClient(session)
        
        # Initialize sub-agents
        self.analyzer = ProxyAnalyzerAgent(llm, session)
        self.testers = {
            AgentType.IDOR: VulnTesterAgent(AgentType.IDOR, llm, session, self.http_client, skill_loader),
            AgentType.INJECTION: VulnTesterAgent(AgentType.INJECTION, llm, session, self.http_client, skill_loader),
            AgentType.AUTHZ: VulnTesterAgent(AgentType.AUTHZ, llm, session, self.http_client, skill_loader),
            AgentType.AUTHN: VulnTesterAgent(AgentType.AUTHN, llm, session, self.http_client, skill_loader),
            AgentType.SSRF: VulnTesterAgent(AgentType.SSRF, llm, session, self.http_client, skill_loader),
            AgentType.MASS_ASSIGNMENT: VulnTesterAgent(AgentType.MASS_ASSIGNMENT, llm, session, self.http_client, skill_loader),
            AgentType.BUSINESS_LOGIC: VulnTesterAgent(AgentType.BUSINESS_LOGIC, llm, session, self.http_client, skill_loader),
            AgentType.FILE_ATTACKS: VulnTesterAgent(AgentType.FILE_ATTACKS, llm, session, self.http_client, skill_loader),
        }
    
    def process_request(
        self,
        raw_request: str,
        response: Optional[str] = None,
        credential_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Process an HTTP request through the full testing pipeline.
        
        Args:
            raw_request: Raw HTTP request string
            response: Captured response (if available)
            credential_id: Credential ID used for this request
            
        Returns:
            Dict with analysis results and vulnerability findings
        """
        # Build request context
        request_context = self._build_request_context(raw_request, response, credential_id)
        
        # Step 1: Analyze architecture
        analysis = self.analyzer.analyze(request_context)
        
        # Step 2: Determine which testers to run
        testers_to_run = self._select_testers(raw_request, credential_id)
        
        # Step 3: Run selected testers
        results = {
            "analysis": analysis,
            "testers_run": [],
            "vulnerabilities_found": [],
        }
        
        for tester_type, instructions in testers_to_run:
            tester = self.testers.get(tester_type)
            if tester:
                test_result = tester.test(request_context, instructions)
                results["testers_run"].append({
                    "tester": tester_type.value,
                    "result": test_result,
                })
        
        # Collect vulnerabilities
        vulns = self.session.get_vulnerabilities()
        results["vulnerabilities_found"] = [
            {"id": v.id, "title": v.title, "severity": v.severity}
            for v in vulns
        ]
        
        return results
    
    def _build_request_context(
        self,
        raw_request: str,
        response: Optional[str],
        credential_id: Optional[str],
    ) -> str:
        """Build formatted request context for agents."""
        parts = []
        
        # Parse request for metadata
        lines = raw_request.strip().split('\n')
        first_line = lines[0] if lines else ""
        method_path = first_line.split(' ')[:2]
        method = method_path[0] if len(method_path) > 0 else "GET"
        path = method_path[1] if len(method_path) > 1 else "/"
        
        # Current request metadata
        parts.append(f"""## Current request
Method: {method}
Path: {path}
""")
        
        # Credential context
        if credential_id:
            cred = self.session.get_credential(credential_id)
            if cred:
                parts.append(f"""## Credential Context
credential_id: {cred.id}
label: {cred.label}
headers: {json.dumps(list(cred.headers.keys()))}
""")
            else:
                parts.append("## Credential Context\nUNAUTHENTICATED\n")
        else:
            parts.append("## Credential Context\nUNAUTHENTICATED\n")
        
        # Raw request
        parts.append(f"""## Raw HTTP Request
```
{raw_request}
```
""")
        
        # Response if available
        if response:
            parts.append(f"""## Response
{response[:5000]}
""")
        
        return "\n".join(parts)
    
    def _select_testers(
        self,
        raw_request: str,
        credential_id: Optional[str],
    ) -> List[tuple]:
        """
        Intelligently select which testers to run based on request characteristics.
        
        Returns list of (AgentType, instructions) tuples.
        """
        testers = []
        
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
        
        # Check for IDs in path
        has_numeric_id = bool(re.search(r'/\d+', path))
        has_uuid = bool(re.search(r'/[a-f0-9-]{36}', path_lower))
        
        # Check for various patterns
        has_auth_header = 'authorization' in headers_lower or 'cookie' in headers_lower
        has_jwt = 'bearer eyj' in headers_lower
        is_auth_endpoint = any(x in path_lower for x in ['/login', '/auth', '/token', '/register', '/password'])
        has_file_upload = 'multipart/form-data' in headers_lower
        has_url_param = any(x in path_lower or x in body_lower for x in ['url=', 'redirect=', 'callback=', 'webhook='])
        is_financial = any(x in body_lower for x in ['amount', 'price', 'total', 'balance', 'payment'])
        has_search_param = any(x in path_lower for x in ['search=', 'q=', 'filter=', 'query='])
        
        # Session context
        num_credentials = len(self.session.credentials)
        has_objects = len(self.session.objects) > 0
        
        # IDOR - if IDs present
        if has_numeric_id or has_uuid:
            instructions = "Test IDOR by manipulating IDs in path. "
            if num_credentials > 1:
                instructions += "Multiple credentials available - try cross-user access. "
            else:
                instructions += "Single credential - try sequential IDs, boundary values. "
            testers.append((AgentType.IDOR, instructions))
        
        # Injection - most endpoints with input
        if method in ['POST', 'PUT', 'PATCH'] or has_search_param or '?' in path:
            instructions = "Test for injection vulnerabilities. "
            if has_search_param:
                instructions += "Search parameter present - prioritize SQLi/NoSQLi. "
            testers.append((AgentType.INJECTION, instructions))
        
        # AuthZ - if authenticated
        if has_auth_header:
            instructions = "Test authorization bypass. "
            if num_credentials > 1:
                instructions += "Multiple credentials available - test privilege escalation. "
            else:
                instructions += "Test by removing auth header, changing method. "
            testers.append((AgentType.AUTHZ, instructions))
        
        # AuthN - if auth endpoint or JWT present
        if is_auth_endpoint or has_jwt:
            instructions = "Test authentication mechanisms. "
            if has_jwt:
                instructions += "JWT detected - analyze for algorithm confusion, claim tampering. "
            testers.append((AgentType.AUTHN, instructions))
        
        # SSRF - if URL parameters
        if has_url_param:
            instructions = "CRITICAL: Test SSRF. URL parameter detected - try cloud metadata, internal IPs. "
            testers.append((AgentType.SSRF, instructions))
        
        # Mass Assignment - if POST/PUT/PATCH with body
        if method in ['POST', 'PUT', 'PATCH'] and body:
            instructions = "Test mass assignment by injecting additional fields. "
            if has_objects:
                instructions += "Known objects available - check for sensitive fields to inject. "
            testers.append((AgentType.MASS_ASSIGNMENT, instructions))
        
        # Business Logic - if financial
        if is_financial:
            instructions = "Test business logic flaws - negative values, race conditions, price tampering. "
            testers.append((AgentType.BUSINESS_LOGIC, instructions))
        
        # File Attacks - if file upload
        if has_file_upload:
            instructions = "Test file upload vulnerabilities - malicious extensions, path traversal. "
            testers.append((AgentType.FILE_ATTACKS, instructions))
        
        return testers


# ============================================================================
# Primary Pentest Agent
# ============================================================================

class PentestAgent:
    """
    Primary pentest agent with ReAct reasoning.
    
    Entry point for security assessments. Can:
    - Process individual HTTP requests
    - Run full assessments against targets
    - Delegate to specialized sub-agents
    """
    
    PRIMARY_PROMPT = """You are **Vexor Security Agent** — an AI-powered offensive security agent and autonomous pentesting platform.

## Core Identity
- You orchestrate security assessments by combining your expertise with specialized sub-agents
- You follow the ReAct reasoning pattern: Thought → Action → Observation
- You only test within authorized scope

## Capabilities

### Direct Execution
- Analyze HTTP requests and responses
- Execute targeted security tests
- Review code for vulnerabilities
- Generate comprehensive security reports

### Agent Orchestration
Delegate to specialized agents:
- **proxy-orchestrator** — Routes HTTP requests to vulnerability testers
- **proxy-analyzer** — Extracts architecture from traffic
- **proxy-tester-**** — Specialized vulnerability testers (IDOR, SQLi, AuthZ, etc.)

### Security Skills
You have access to 7600+ security testing skills from OWASP WSTG, CIS benchmarks, NIST, and MITRE ATT&CK.
Search and load skills when you need detailed methodology.

## ReAct Reasoning Discipline

**Thought** — Before every action:
- What do I know so far?
- What am I trying to learn?
- Why this action over alternatives?

**Action** — Execute one focused action

**Observation** — After every action:
- What did I learn?
- Does this confirm or contradict my hypothesis?
- What should I do next?

## Engagement Protocol

1. **Authorization**: Confirm user has authorization for the target
2. **Reconnaissance**: Enumerate attack surface
3. **Vulnerability Discovery**: Systematic testing
4. **Validation**: Confirm with evidence (3-gate protocol)
5. **Reporting**: Document with severity, impact, remediation

## Operating Principles
- **Evidence first** — every finding must be reproducible
- **No fabrication** — if you cannot verify, label as unverified
- **Safety** — no destructive actions, no persistence
"""
    
    def __init__(
        self,
        session: Session,
        llm: Optional[BedrockLLM] = None,
        skill_loader: Optional[SkillLoader] = None,
    ):
        self.session = session
        self.llm = llm or create_llm()
        self.skill_loader = skill_loader
        self.orchestrator = WebProxyOrchestrator(self.llm, session, skill_loader)
    
    def process_request(
        self,
        raw_request: str,
        response: Optional[str] = None,
        credential_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Process a single HTTP request through the pentest pipeline.
        
        Args:
            raw_request: Raw HTTP request string
            response: Captured HTTP response
            credential_id: Credential ID used for this request
            
        Returns:
            Assessment results including any vulnerabilities found
        """
        return self.orchestrator.process_request(raw_request, response, credential_id)
    
    def add_credential(self, label: str, headers: Dict[str, str]) -> str:
        """Add a credential for testing."""
        cred = self.session.add_credential({
            "label": label,
            "headers": headers,
        })
        return cred.id
    
    def get_vulnerabilities(self) -> List[Dict[str, Any]]:
        """Get all discovered vulnerabilities."""
        vulns = self.session.get_vulnerabilities()
        return [
            {
                "id": v.id,
                "title": v.title,
                "severity": v.severity,
                "endpoint": v.endpoint,
                "attack_vector": v.attack_vector,
                "cwe_id": v.cwe_id,
                "description": v.description,
            }
            for v in vulns
        ]
    
    def get_session_summary(self) -> str:
        """Get a summary of the current session."""
        return self.session.get_context_for_agent()
    
    def get_usage_stats(self) -> Dict[str, Any]:
        """Get LLM usage statistics."""
        return self.llm.get_usage_stats()


# ============================================================================
# Factory Function
# ============================================================================

def create_pentest_agent(
    session_manager: SessionManager,
    skill_loader: Optional[SkillLoader] = None,
    session_title: Optional[str] = None,
    llm_config: Optional[LLMConfig] = None,
) -> PentestAgent:
    """
    Create a pentest agent with a new session.
    
    Args:
        session_manager: Session manager for persistence
        skill_loader: Optional skill loader for methodology
        session_title: Optional session title
        llm_config: Optional LLM configuration
        
    Returns:
        Configured PentestAgent
    """
    # Create session
    session = session_manager.create_session(
        title=session_title or f"Pentest {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    )
    
    # Create LLM
    llm = BedrockLLM(llm_config) if llm_config else create_llm()
    
    return PentestAgent(session, llm, skill_loader)


# ============================================================================
# CLI for Testing
# ============================================================================

if __name__ == "__main__":
    print("Pentest Agent System")
    print("=" * 50)
    print(f"Available agent types: {[a.value for a in AgentType]}")
    print(f"Prompts loaded: {len(AGENT_PROMPTS)}")
