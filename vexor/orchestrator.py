#!/usr/bin/env python3
"""
Pentest Orchestrator - Intelligent Agent Dispatch

Ported from ***REMOVED***'s proxy-agent orchestrator:
1. Receives HTTP request for an endpoint
2. Delegates to proxy-analyzer for architecture extraction
3. Reviews session context
4. Intelligently selects vulnerability testing agents
5. Dispatches agents in parallel
6. Collects and reports findings

This is the brain that decides WHICH agents to run based on request characteristics.
"""

import re
import json
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime

from agents import Agent, get_agent, get_tester_agents, AGENTS
from web_session import WebSession, Vulnerability, Request


@dataclass
class AgentDispatch:
    """A dispatch instruction for a testing agent."""
    agent_name: str
    priority: str  # high, medium, low
    reason: str
    instructions: str


@dataclass
class OrchestratorResult:
    """Result from orchestrator processing a request."""
    request_id: str
    endpoint: str
    dispatched_agents: List[str]
    findings: List[Dict[str, Any]]
    analysis_summary: str


class PentestOrchestrator:
    """
    Intelligent orchestrator for vulnerability testing.
    
    Like ***REMOVED***'s proxy-agent, this:
    1. Analyzes request characteristics
    2. Reviews session context
    3. Selects appropriate testing agents
    4. Provides context-aware instructions
    """
    
    def __init__(self, session: WebSession, skill_loader=None, sbot_client=None):
        self.session = session
        self.skill_loader = skill_loader
        self.sbot = sbot_client
    
    def analyze_request(self, request: Request) -> Dict[str, Any]:
        """
        Analyze request to determine which agents to dispatch.
        
        Returns analysis with:
        - Input surface (params, body, headers)
        - Identifiers present
        - Endpoint purpose
        - Recommended agents
        """
        analysis = {
            "method": request.method,
            "path": request.path,
            "normalized_path": request.normalized_path,
            "has_body": bool(request.body),
            "content_type": request.headers.get("Content-Type", ""),
            "has_auth": "Authorization" in request.headers or "Cookie" in request.headers,
            "input_surface": [],
            "identifiers": [],
            "endpoint_signals": [],
        }
        
        # Analyze input surface
        if "?" in request.path:
            analysis["input_surface"].append("query_params")
        if request.body:
            analysis["input_surface"].append("request_body")
            if "application/json" in analysis["content_type"]:
                analysis["input_surface"].append("json_body")
            elif "multipart/form-data" in analysis["content_type"]:
                analysis["input_surface"].append("file_upload")
            elif "application/xml" in analysis["content_type"]:
                analysis["input_surface"].append("xml_body")
        
        # Find identifiers
        # Numeric IDs in path
        numeric_ids = re.findall(r'/(\d+)(?=/|$|\?)', request.path)
        if numeric_ids:
            analysis["identifiers"].extend([("path_id", id_) for id_ in numeric_ids])
        
        # UUIDs
        uuids = re.findall(
            r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
            request.path + (request.body or ""),
            re.IGNORECASE
        )
        if uuids:
            analysis["identifiers"].extend([("uuid", u) for u in uuids])
        
        # Detect endpoint signals
        path_lower = request.path.lower()
        
        # Authentication endpoints
        if any(p in path_lower for p in ["/login", "/auth", "/oauth", "/token", "/sso", "/register"]):
            analysis["endpoint_signals"].append("authentication")
        
        # Admin/privileged endpoints
        if any(p in path_lower for p in ["/admin", "/manage", "/internal", "/system"]):
            analysis["endpoint_signals"].append("privileged")
        
        # Financial endpoints
        if any(p in path_lower for p in ["/payment", "/checkout", "/order", "/cart", "/transaction", "/transfer"]):
            analysis["endpoint_signals"].append("financial")
        
        # File operations
        if any(p in path_lower for p in ["/upload", "/download", "/file", "/attachment", "/export", "/import"]):
            analysis["endpoint_signals"].append("file_operation")
        
        # Search/filter
        if any(p in path_lower for p in ["/search", "/filter", "/query"]) or "q=" in request.path:
            analysis["endpoint_signals"].append("search")
        
        # URL/redirect params
        if any(p in request.path.lower() for p in ["url=", "redirect=", "callback=", "webhook=", "link="]):
            analysis["endpoint_signals"].append("url_param")
        
        # GraphQL
        if "/graphql" in path_lower:
            analysis["endpoint_signals"].append("graphql")
        
        return analysis
    
    def select_agents(self, analysis: Dict[str, Any]) -> List[AgentDispatch]:
        """
        Select which agents to dispatch based on analysis.
        
        This implements ***REMOVED***'s intelligent selection logic.
        """
        dispatches = []
        
        # Always dispatch proxy-analyzer first
        dispatches.append(AgentDispatch(
            agent_name="proxy-analyzer",
            priority="high",
            reason="Extract architecture (objects, roles, functions)",
            instructions="Analyze this request to extract objects, roles, functions, and ID values."
        ))
        
        # IDOR testing - if identifiers present
        if analysis["identifiers"]:
            id_types = [t for t, _ in analysis["identifiers"]]
            dispatches.append(AgentDispatch(
                agent_name="proxy-tester-idor",
                priority="high",
                reason=f"Identifiers found: {', '.join(id_types)}",
                instructions=f"Test IDOR by manipulating these IDs: {analysis['identifiers'][:5]}. "
                            f"Try sequential IDs, boundary values (0, -1, 999999), and cross-user access."
            ))
        
        # Injection testing - if input surface exists
        if analysis["input_surface"]:
            dispatches.append(AgentDispatch(
                agent_name="proxy-tester-injection",
                priority="high" if "search" in analysis["endpoint_signals"] else "medium",
                reason=f"Input surface: {', '.join(analysis['input_surface'])}",
                instructions=f"Test injection on {', '.join(analysis['input_surface'])}. "
                            f"Prioritize SQLi for database operations, XSS for reflected content."
            ))
        
        # AuthZ testing - if authenticated request
        if analysis["has_auth"]:
            priority = "high" if "privileged" in analysis["endpoint_signals"] else "medium"
            dispatches.append(AgentDispatch(
                agent_name="proxy-tester-authz",
                priority=priority,
                reason="Authenticated endpoint" + (" (privileged)" if "privileged" in analysis["endpoint_signals"] else ""),
                instructions="Test authorization bypass: remove auth header, use different credential, "
                            "test vertical privilege escalation if admin endpoint."
            ))
        
        # Authentication testing - if auth endpoint
        if "authentication" in analysis["endpoint_signals"]:
            dispatches.append(AgentDispatch(
                agent_name="proxy-tester-authn",
                priority="high",
                reason="Authentication endpoint detected",
                instructions="Test authentication bypass, JWT flaws (if JWT present), "
                            "brute force protection, session management."
            ))
        
        # Business logic - if financial or workflow
        if "financial" in analysis["endpoint_signals"]:
            dispatches.append(AgentDispatch(
                agent_name="proxy-tester-business-logic",
                priority="high",
                reason="Financial operation detected",
                instructions="Test price manipulation, negative amounts, race conditions, "
                            "integer overflow. Check if payment can be bypassed."
            ))
        
        # Mass assignment - if POST/PUT/PATCH with body
        if analysis["method"] in ["POST", "PUT", "PATCH"] and analysis["has_body"]:
            dispatches.append(AgentDispatch(
                agent_name="proxy-tester-mass-assignment",
                priority="medium",
                reason=f"{analysis['method']} with body",
                instructions="Test mass assignment by injecting sensitive fields: "
                            "role, is_admin, price, status, owner_id."
            ))
        
        # SSRF - if URL params
        if "url_param" in analysis["endpoint_signals"]:
            dispatches.append(AgentDispatch(
                agent_name="proxy-tester-ssrf",
                priority="high",
                reason="URL parameter detected",
                instructions="Test SSRF with: localhost, 127.0.0.1, 169.254.169.254 (cloud metadata), "
                            "internal IPs (192.168.x.x, 10.x.x.x)."
            ))
        
        # File attacks - if file operation or upload
        if "file_operation" in analysis["endpoint_signals"] or "file_upload" in analysis["input_surface"]:
            dispatches.append(AgentDispatch(
                agent_name="proxy-tester-file-attacks",
                priority="high",
                reason="File operation detected",
                instructions="Test path traversal (../../../etc/passwd), "
                            "file upload bypass (extension, content-type, magic bytes)."
            ))
        
        # GraphQL specific testing
        if "graphql" in analysis["endpoint_signals"]:
            # Add specific instructions for GraphQL
            for d in dispatches:
                if d.agent_name == "proxy-tester-idor":
                    d.instructions += " For GraphQL, test BOLA on resolver arguments."
                if d.agent_name == "proxy-tester-injection":
                    d.instructions += " Test GraphQL introspection, batch queries, deep nesting DoS."
        
        return dispatches
    
    def build_agent_prompt(
        self,
        agent: Agent,
        dispatch: AgentDispatch,
        request: Request,
        context: Dict[str, Any]
    ) -> str:
        """Build the full prompt for an agent including request and context."""
        
        # Build credential context
        cred_context = "## Credential Context\n"
        if request.credential_id and request.credential_id in self.session.credentials:
            cred = self.session.credentials[request.credential_id]
            cred_context += f"credential_id: {cred.id}\n"
            cred_context += f"label: {cred.label}\n"
            cred_context += f"headers: {json.dumps({k: v[:30]+'...' for k, v in cred.headers.items()})}\n"
            if cred.claims:
                cred_context += f"claims: {json.dumps(cred.claims)}\n"
        else:
            cred_context += "UNAUTHENTICATED\n"
        
        # Build raw request
        raw_request = f"## Raw HTTP Request\n```\n{request.raw_request}\n```\n"
        
        # Build response
        response_section = "## Response\n"
        if request.response_status:
            response_section += f"[Status: {request.response_status}"
            if request.response_headers:
                ct = request.response_headers.get("Content-Type", "unknown")
                response_section += f", Type: {ct}"
            response_section += "]\n"
            if request.response_body:
                body = request.response_body
                if len(body) > 5000:
                    body = body[:5000] + "\n[TRUNCATED]"
                response_section += f"{body}\n"
        else:
            response_section += "(No response captured)\n"
        
        # Build session context
        session_context = "## Session Context\n"
        session_context += f"Credentials: {context['summary']['total_credentials']}\n"
        session_context += f"Roles: {context['summary']['total_roles']}\n"
        session_context += f"Objects: {context['summary']['total_objects']}\n"
        session_context += f"Existing vulnerabilities: {context['summary']['total_vulnerabilities']}\n"
        
        if context['vulnerabilities']['items']:
            session_context += "\nRecent vulnerabilities (check for duplicates):\n"
            for v in context['vulnerabilities']['items'][-10:]:
                session_context += f"- [{v['severity']}] {v['title']} at {v['endpoint']}\n"
        
        # Build full prompt
        full_prompt = f"""## Current Request
method: {request.method}
path: {request.normalized_path}
id: {request.id}

{cred_context}

{raw_request}

{response_section}

{session_context}

## Your Task
{dispatch.instructions}

---

{agent.prompt}
"""
        
        # Add embedded skills if agent has them
        if agent.skills and self.skill_loader:
            skills_section = "\n## Embedded Skill References\n"
            for skill_name in agent.skills:
                skill = self.skill_loader.load(skill_name)
                if skill and skill.content:
                    # Strip defensive sections for testers
                    content = self._strip_defensive_sections(skill.content)
                    if content:
                        skills_section += f"\n<skill name=\"{skill_name}\">\n{content[:3000]}\n</skill>\n"
            
            full_prompt += skills_section
        
        return full_prompt
    
    def _strip_defensive_sections(self, content: str) -> str:
        """Strip remediation/defensive sections from skill content."""
        for heading in ["Remediation", "Risk Assessment", "CWE Categories", "References", "Checklist"]:
            pattern = rf'(^|\n)## {heading}[\s\S]*?(?=\n## (?!{heading})|$)'
            content = re.sub(pattern, '', content)
        return content.strip()
    
    def process_request(
        self,
        method: str,
        path: str,
        raw_request: str,
        headers: Dict[str, str],
        body: str = None,
        credential_id: str = None,
        response_status: int = None,
        response_headers: Dict[str, str] = None,
        response_body: str = None,
    ) -> OrchestratorResult:
        """
        Process a request through the orchestrator.
        
        1. Add request to session
        2. Analyze request characteristics
        3. Select agents
        4. Dispatch agents (via S-Bot)
        5. Collect findings
        """
        # Add request to session
        request = self.session.add_request(
            method=method,
            path=path,
            raw_request=raw_request,
            headers=headers,
            body=body,
            credential_id=credential_id,
            response_status=response_status,
            response_headers=response_headers,
            response_body=response_body,
        )
        
        # Analyze request
        analysis = self.analyze_request(request)
        
        # Select agents
        dispatches = self.select_agents(analysis)
        
        # Get session context
        context = self.session.get_context()
        
        findings = []
        dispatched_agents = []
        
        # Dispatch each agent
        for dispatch in dispatches:
            agent = get_agent(dispatch.agent_name)
            if not agent:
                continue
            
            dispatched_agents.append(dispatch.agent_name)
            
            # Build prompt
            prompt = self.build_agent_prompt(agent, dispatch, request, context)
            
            # Call S-Bot
            if self.sbot:
                response = self.sbot.call(prompt, inject_context=False)
                
                # Parse findings from response
                agent_findings = self._parse_findings(response, dispatch.agent_name)
                
                # Add to session
                for f in agent_findings:
                    vuln, is_duplicate = self.session.add_vulnerability(**f)
                    if vuln and not is_duplicate:
                        findings.append(vuln.to_full_dict())
        
        # Build summary
        summary = f"Processed {method} {path}\n"
        summary += f"Dispatched {len(dispatched_agents)} agents: {', '.join(dispatched_agents)}\n"
        summary += f"Found {len(findings)} vulnerabilities"
        
        return OrchestratorResult(
            request_id=request.id,
            endpoint=f"{method} {path}",
            dispatched_agents=dispatched_agents,
            findings=findings,
            analysis_summary=summary,
        )
    
    def _parse_findings(self, response: str, agent_name: str) -> List[Dict[str, Any]]:
        """Parse vulnerability findings from agent response."""
        findings = []
        
        # Look for VULNERABILITY FOUND blocks
        vuln_pattern = r'VULNERABILITY FOUND:(.*?)(?=VULNERABILITY FOUND:|$)'
        matches = re.findall(vuln_pattern, response, re.DOTALL)
        
        for match in matches:
            finding = self._parse_single_finding(match)
            if finding:
                findings.append(finding)
        
        # Also check for structured finding blocks
        finding_blocks = re.findall(r'```finding\s*\n(.*?)```', response, re.DOTALL)
        for block in finding_blocks:
            finding = self._parse_structured_finding(block)
            if finding:
                findings.append(finding)
        
        return findings
    
    def _parse_single_finding(self, text: str) -> Optional[Dict[str, Any]]:
        """Parse a single finding from text."""
        finding = {}
        
        patterns = {
            "title": r'Title:\s*(.+)',
            "severity": r'Severity:\s*(\w+)',
            "endpoint": r'Endpoint:\s*(.+)',
            "attack_vector": r'Attack Vector:\s*(\w+)',
            "cwe_id": r'CWE:\s*(CWE-\d+)',
            "evidence": r'Evidence:\s*(.+)',
            "payload": r'Payload:\s*(.+)',
            "steps_to_reproduce": r'Steps to Reproduce:(.*?)(?=Business Impact:|Recommendation:|POC:|$)',
            "business_impact": r'Business Impact:\s*(.+)',
            "recommendation": r'Recommendation:\s*(.+)',
            "poc": r'POC:\s*(.+)',
        }
        
        for key, pattern in patterns.items():
            match = re.search(pattern, text, re.IGNORECASE | re.DOTALL)
            if match:
                value = match.group(1).strip()
                if key == "steps_to_reproduce":
                    value = value.strip()
                finding[key] = value
        
        if "title" in finding and "severity" in finding:
            # Set defaults
            finding.setdefault("description", finding.get("title", ""))
            finding.setdefault("endpoint", "unknown")
            finding.setdefault("attack_vector", "other")
            finding.setdefault("evidence", "")
            return finding
        
        return None
    
    def _parse_structured_finding(self, block: str) -> Optional[Dict[str, Any]]:
        """Parse a structured finding block."""
        finding = {}
        
        for line in block.split("\n"):
            if ":" in line:
                key, value = line.split(":", 1)
                key = key.strip().lower().replace(" ", "_")
                value = value.strip()
                
                if key == "title":
                    finding["title"] = value
                elif key == "severity":
                    finding["severity"] = value.lower()
                elif key == "endpoint":
                    finding["endpoint"] = value
                elif key in ["attack_vector", "vector"]:
                    finding["attack_vector"] = value.lower()
                elif key == "cwe":
                    finding["cwe_id"] = value
                elif key == "evidence":
                    finding["evidence"] = value
                elif key == "payload":
                    finding["payload"] = value
                elif key == "description":
                    finding["description"] = value
                elif key == "recommendation":
                    finding["recommendation"] = value
        
        if "title" in finding:
            finding.setdefault("severity", "medium")
            finding.setdefault("description", finding.get("title", ""))
            finding.setdefault("endpoint", "unknown")
            finding.setdefault("attack_vector", "other")
            finding.setdefault("evidence", "")
            return finding
        
        return None
