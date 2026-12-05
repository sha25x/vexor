"""Vexor Testers MCP — one tool per technique, no internal LLM.

Each test_* tool returns a specialist prompt + constraints for the host LLM.
test_report / defense_report validate results and emit write_instructions.
"""
import json
import os
import sys
from typing import Any

from mcp.server.mcpserver import MCPServer

from .prompts import load_prompt, VALID_TECHNIQUES, _MAX_REQUESTS, _BLUE_TEAM_PROMPT
from .validation import validate_test_report, validate_defense_report

mcp = MCPServer(
    name="vexor-testers",
    description="Specialist persona factory + result validation for security testing",
    version="1.0.0",
)

_ALLOWED_TOOLS = [
    "vexor_http_request", "vexor_note_finding", "vexor_verify_finding",
    "vexor_record_test", "vexor_search_skills",
]
_BLUE_ALLOWED = ["vexor_get_plan", "vexor_search_skills", "vexor_add_fact"]

# In-memory accumulator per engagement for test_summary (invariant T5: stateless between test_* calls)
_results: dict[str, list[dict]] = {}


def _test_tool(technique: str, endpoint: str, engagement_id: str,
               url: str = "", method: str = "GET", headers: dict | None = None,
               body: str | None = None, context: str = "") -> str:
    """Shared handler for all test_* tools."""
    try:
        prompt = load_prompt(technique)
    except (ValueError, FileNotFoundError) as e:
        return json.dumps({"error": str(e)})

    return json.dumps({
        "technique": technique,
        "prompt": prompt,
        "allowed_tools": _ALLOWED_TOOLS,
        "objective": f"Test {technique} on {method} {endpoint}. {context}".strip(),
        "stop_conditions": [
            "All test variations exhausted with no differential response",
            "Confirmed finding via vexor_verify_finding",
            "5+ consecutive identical responses (no signal)",
        ],
        "report_with": "test_report",
        "max_requests": _MAX_REQUESTS.get(technique, 15),
    })


# --- Red team tools (one per technique) ---

@mcp.tool(name="test_idor", description="Test IDOR vulnerabilities on an endpoint. Returns specialist prompt for the host LLM.")
def test_idor(endpoint: str, engagement_id: str, url: str = "", method: str = "GET",
              headers: dict | None = None, body: str | None = None, context: str = "") -> str:
    return _test_tool("idor", endpoint, engagement_id, url, method, headers, body, context)

@mcp.tool(name="test_injection", description="Test injection vulnerabilities (SQLi, NoSQLi, XSS, SSTI, XXE, command injection).")
def test_injection(endpoint: str, engagement_id: str, url: str = "", method: str = "GET",
                   headers: dict | None = None, body: str | None = None, context: str = "") -> str:
    return _test_tool("injection", endpoint, engagement_id, url, method, headers, body, context)

@mcp.tool(name="test_authz", description="Test authorization vulnerabilities (vertical/horizontal priv-esc, method override).")
def test_authz(endpoint: str, engagement_id: str, url: str = "", method: str = "GET",
               headers: dict | None = None, body: str | None = None, context: str = "") -> str:
    return _test_tool("authz", endpoint, engagement_id, url, method, headers, body, context)

@mcp.tool(name="test_authn", description="Test authentication vulnerabilities (bypass, session attacks, credential stuffing).")
def test_authn(endpoint: str, engagement_id: str, url: str = "", method: str = "GET",
               headers: dict | None = None, body: str | None = None, context: str = "") -> str:
    return _test_tool("authn", endpoint, engagement_id, url, method, headers, body, context)

@mcp.tool(name="test_ssrf", description="Test SSRF vulnerabilities (URL params to internal networks, cloud metadata).")
def test_ssrf(endpoint: str, engagement_id: str, url: str = "", method: str = "GET",
              headers: dict | None = None, body: str | None = None, context: str = "") -> str:
    return _test_tool("ssrf", endpoint, engagement_id, url, method, headers, body, context)

@mcp.tool(name="test_business_logic", description="Test business logic flaws (price manipulation, workflow bypass, race conditions).")
def test_business_logic(endpoint: str, engagement_id: str, url: str = "", method: str = "GET",
                        headers: dict | None = None, body: str | None = None, context: str = "") -> str:
    return _test_tool("business_logic", endpoint, engagement_id, url, method, headers, body, context)

@mcp.tool(name="test_mass_assignment", description="Test mass assignment (extra field injection: role, is_admin, price).")
def test_mass_assignment(endpoint: str, engagement_id: str, url: str = "", method: str = "GET",
                         headers: dict | None = None, body: str | None = None, context: str = "") -> str:
    return _test_tool("mass_assignment", endpoint, engagement_id, url, method, headers, body, context)

@mcp.tool(name="test_file_attacks", description="Test file attack vulnerabilities (upload bypass, path traversal, LFI, zip slip).")
def test_file_attacks(endpoint: str, engagement_id: str, url: str = "", method: str = "GET",
                      headers: dict | None = None, body: str | None = None, context: str = "") -> str:
    return _test_tool("file_attacks", endpoint, engagement_id, url, method, headers, body, context)

@mcp.tool(name="test_jwt", description="Test JWT vulnerabilities (alg:none, RS256-to-HS256, kid injection, exp bypass).")
def test_jwt(endpoint: str, engagement_id: str, url: str = "", method: str = "GET",
             headers: dict | None = None, body: str | None = None, context: str = "") -> str:
    return _test_tool("jwt", endpoint, engagement_id, url, method, headers, body, context)

@mcp.tool(name="test_graphql", description="Test GraphQL vulnerabilities (introspection, deep nesting, BOLA on resolvers).")
def test_graphql(endpoint: str, engagement_id: str, url: str = "", method: str = "GET",
                 headers: dict | None = None, body: str | None = None, context: str = "") -> str:
    return _test_tool("graphql", endpoint, engagement_id, url, method, headers, body, context)

@mcp.tool(name="test_race_condition", description="Test race condition vulnerabilities (TOCTOU, concurrent requests, double-spend).")
def test_race_condition(endpoint: str, engagement_id: str, url: str = "", method: str = "GET",
                        headers: dict | None = None, body: str | None = None, context: str = "") -> str:
    return _test_tool("race_condition", endpoint, engagement_id, url, method, headers, body, context)


# --- Blue team ---

@mcp.tool(name="analyze_defenses", description="Analyze test results to model security controls and predict bypasses. Returns blue-team prompt.")
def analyze_defenses(engagement_id: str, ledger_summary: str = "", facts: str = "") -> str:
    return json.dumps({
        "technique": "defense_analysis",
        "prompt": _BLUE_TEAM_PROMPT,
        "allowed_tools": _BLUE_ALLOWED,
        "objective": f"Model defenses from test evidence. Ledger: {ledger_summary[:500]}. Facts: {facts[:500]}",
        "report_with": "defense_report",
    })


# --- Result collection ---

@mcp.tool(name="test_report", description="Submit test results for validation. Returns write_instructions for the host to execute against Vexor MCP.")
def test_report(engagement_id: str, technique: str, endpoint: str,
                findings: list | None = None, negatives: list | None = None,
                coverage: dict | None = None) -> str:
    data = {
        "engagement_id": engagement_id,
        "technique": technique,
        "endpoint": endpoint,
        "findings": findings or [],
        "negatives": negatives or [],
        "coverage": coverage or {},
    }
    result = validate_test_report(data)
    if result["accepted"]:
        _results.setdefault(engagement_id, []).append({
            "technique": technique, "endpoint": endpoint,
            "findings": len(data["findings"]), "negatives": len(data["negatives"]),
        })
    return json.dumps(result)


@mcp.tool(name="defense_report", description="Submit blue-team defense analysis results.")
def defense_report(engagement_id: str, control_model: list | None = None,
                   hypotheses: list | None = None,
                   suggested_tests: list | None = None) -> str:
    data = {
        "engagement_id": engagement_id,
        "control_model": control_model or [],
        "hypotheses": hypotheses or [],
        "suggested_tests": suggested_tests or [],
    }
    return json.dumps(validate_defense_report(data))


@mcp.tool(name="test_summary", description="Get aggregated test results across all techniques for an engagement.")
def test_summary(engagement_id: str) -> str:
    entries = _results.get(engagement_id, [])
    techniques = {}
    for e in entries:
        t = e["technique"]
        if t not in techniques:
            techniques[t] = {"endpoints_tested": 0, "findings": 0, "negatives": 0}
        techniques[t]["endpoints_tested"] += 1
        techniques[t]["findings"] += e["findings"]
        techniques[t]["negatives"] += e["negatives"]
    return json.dumps({
        "engagement_id": engagement_id,
        "techniques_tested": len(techniques),
        "total_endpoints": sum(t["endpoints_tested"] for t in techniques.values()),
        "total_findings": sum(t["findings"] for t in techniques.values()),
        "total_negatives": sum(t["negatives"] for t in techniques.values()),
        "per_technique": techniques,
    })


def main():
    """Entry point: python -m vexor_testers.server"""
    mcp.run()


if __name__ == "__main__":
    main()
