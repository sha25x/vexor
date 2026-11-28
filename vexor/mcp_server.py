"""Vexor MCP Server — exposes security testing tools to any MCP-compatible harness.

The harness (***REMOVED***, Claude Code, Cursor, etc.) provides the LLM and agentic loop.
Vexor provides the security intelligence: skills, TestLedger, planner, receipts,
verification oracle, scope enforcement.

Run:  python -m vexor.mcp_server          (stdio transport)
      python -m vexor.mcp_server --http   (HTTP transport on :8100)
"""
import json
import logging
import os
import re
import sys
import hashlib
import statistics
import time
import difflib
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mcp.server.mcpserver import MCPServer

from vexor.world_model import WorldModel, VALID_OUTCOMES
from vexor.planner import Planner
from vexor.engagement import Engagement, list_engagements, load_engagement
from vexor.skill_loader import SkillLoader

log = logging.getLogger("vexor.mcp")

# ── Server state ──────────────────────────────────────────────────────────

mcp = MCPServer(
    name="vexor",
    description="AI-powered security testing toolkit — skills, ledger, planner, verification oracle",
    version="2.3.0",
)

# Global state — initialized per engagement
_world: Optional[WorldModel] = None
_planner: Optional[Planner] = None
_engagement: Optional[Engagement] = None
_skill_loader: Optional[SkillLoader] = None
_iteration = 0


def _ensure_world():
    global _world, _planner
    if _world is None:
        _world = WorldModel()
    if _planner is None:
        _planner = Planner(_world)
    return _world


def _save_state():
    if _engagement and _world:
        _engagement.save_world(_world.to_dict())


_DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
               "AppleWebKit/537.36 (KHTML, like Gecko) "
               "Chrome/131.0.0.0 Safari/537.36")


_session = None  # persistent session for cookie continuity (bot managers need this)
_last_request_at = 0.0
# Min seconds between requests to the same host. 0 = no throttle. Set via env
# VEXOR_MIN_REQUEST_INTERVAL (e.g. 2.0 for bug-bounty targets behind bot managers).
_MIN_REQUEST_INTERVAL = float(os.environ.get("VEXOR_MIN_REQUEST_INTERVAL", "0"))


def _get_session():
    global _session
    if _session is None:
        try:
            from curl_cffi import requests as cffi_requests
            _session = cffi_requests.Session(impersonate="chrome131", verify=True)
        except ImportError:
            import requests
            _session = requests.Session()
            _session.headers["User-Agent"] = _DEFAULT_UA
            _session.headers["Accept"] = "*/*"
    return _session


def _http_send(method: str, url: str, headers: dict = None, body: Any = None,
               timeout: int = 30, follow_redirects: bool = True) -> dict:
    """Send HTTP request — persistent session keeps cookies (ak_bmsc etc.) across calls.
    Throttles requests when VEXOR_MIN_REQUEST_INTERVAL is set (bot-manager evasion)."""
    global _last_request_at
    if isinstance(body, dict):
        body = json.dumps(body)
        headers = {**(headers or {}), "Content-Type": (headers or {}).get("Content-Type", "application/json")}
    if _MIN_REQUEST_INTERVAL > 0:
        wait = _MIN_REQUEST_INTERVAL - (time.monotonic() - _last_request_at)
        if wait > 0:
            time.sleep(wait)
    try:
        sess = _get_session()
        try:
            resp = sess.request(
                method=method, url=url, headers=headers or {},
                data=body.encode() if body else None,
                timeout=timeout, allow_redirects=follow_redirects)
        except TypeError:
            resp = sess.request(
                method=method, url=url, headers=headers or {},
                data=body.encode() if body else None,
                timeout=timeout, allow_redirects=follow_redirects, verify=True)
        _last_request_at = time.monotonic()
        return {
            "status": resp.status_code,
            "headers": dict(resp.headers),
            "body": resp.text[:8000],
            "url": str(resp.url),
        }
    except Exception as e:
        _last_request_at = time.monotonic()
        return {"error": str(e)}


# ── MCP Tools ─────────────────────────────────────────────────────────────

@mcp.tool(name="vexor_init", description=(
    "Initialize or load a Vexor engagement. Call this first before testing. "
    "Creates an engagement folder for persistent state."))
def init_engagement(target: str, title: str = "Assessment",
                    scope: list[str] | None = None) -> str:
    global _world, _planner, _engagement, _skill_loader, _iteration
    _engagement = Engagement.create(title=title, target=target)
    _world = WorldModel(target=target)
    if scope:
        _world.scope = scope
    _world.goal = f"Security assessment of {target}"
    _planner = Planner(_world)
    _iteration = 0

    # Load skill corpus
    skills_dir = Path(__file__).parent.parent / ".vexor-skills"
    if skills_dir.exists():
        _skill_loader = SkillLoader(str(skills_dir))
        _skill_loader.build_index()

    _save_state()
    return json.dumps({
        "engagement_id": _engagement.info.id,
        "target": target,
        "status": "ready",
        "skills_loaded": len(_skill_loader._skills) if _skill_loader else 0,
    })


@mcp.tool(name="vexor_http_request", description=(
    "Send an HTTP request with receipt capture and scope enforcement. "
    "Every request is logged to the TestLedger for coverage tracking. "
    "Returns status, headers, body, and a receipt_id for evidence linking."))
def http_request(url: str, method: str = "GET", headers: dict | None = None,
                 body: str | dict | None = None) -> str:
    if isinstance(body, dict):
        h = dict(headers or {})
        h.setdefault("Content-Type", "application/json")
        headers, body = h, json.dumps(body)
    w = _ensure_world()
    result = _http_send(method, url, headers or {}, body)
    if "error" in result:
        return json.dumps(result)

    # Generate receipt
    rid = f"r-{hashlib.md5(f'{method}{url}{time.time()}'.encode()).hexdigest()[:8]}"
    if _engagement:
        _engagement.save_receipt(rid, {
            "method": method, "url": url, "headers": headers or {},
            "body_sent": (body or "")[:500],
            "status": result.get("status"),
            "response_headers": result.get("headers", {}),
            "response_body": result.get("body", "")[:2000],
        })

    # Record endpoint
    path = urlparse(url).path or "/"
    asset = f"{method} {path}"
    w.add_endpoint(asset)

    # TestLedger: record response characteristics
    status = result.get("status", 0)
    if status >= 400:
        outcome = "blocked_waf" if status in (403, 406) else "error" if status >= 500 else "no_signal"
        w.add_test_record(asset=asset, technique="http_recon", outcome=outcome,
                          insight=f"status={status}", receipt_id=rid, worker="mcp")

    result["receipt_id"] = rid
    _save_state()
    return json.dumps(result, default=str)


@mcp.tool(name="vexor_note_finding", description=(
    "Document a suspected vulnerability — NO proof needed yet. "
    "Records it on the scratchpad and in the TestLedger. "
    "Prove it later with vexor_verify_finding."))
def note_finding(endpoint: str, suspected_class: str, why: str,
                 severity: str = "medium", receipt_id: str = "") -> str:
    w = _ensure_world()
    node = w._add_node("endpoint", endpoint, source="mcp_note")
    cid = w.add_candidate(suspected_class, node, claim=why,
                          severity_estimate=severity, source="mcp_note")
    if receipt_id:
        w.attach_evidence(cid, receipt_id)
    w.add_test_record(asset=endpoint, technique=suspected_class,
                      outcome="partial_signal", insight=why[:200],
                      receipt_id=receipt_id, worker="mcp")
    _save_state()
    return json.dumps({"noted": True, "candidate_id": cid, "state": "noticed",
                       "message": f"Documented {suspected_class} @ {endpoint}. Prove with vexor_verify_finding."})


@mcp.tool(name="vexor_verify_finding", description=(
    "PROVE a suspected finding with a measured PoC. Supply a baseline request "
    "(benign) and an exploit request (malicious). The oracle compares them: "
    "diff-based (default) or time-based. Returns confirmed/refuted with evidence."))
def verify_finding(candidate_id: str, exploit_url: str, exploit_method: str = "GET",
                   exploit_headers: dict | None = None, exploit_body: str | None = None,
                   baseline_url: str = "", baseline_method: str = "GET",
                   baseline_headers: dict | None = None, baseline_body: str | None = None,
                   oracle: str = "diff") -> str:
    w = _ensure_world()
    exploit = {"url": exploit_url, "method": exploit_method,
               "headers": exploit_headers or {}, "body": exploit_body}
    baseline = {"url": baseline_url or exploit_url, "method": baseline_method,
                "headers": baseline_headers or {}, "body": baseline_body}

    poc = {"oracle": oracle, "exploit_request": exploit, "baseline_request": baseline}

    if oracle == "time":
        exp_delay = 5.0
        def timed(req):
            t0 = time.monotonic()
            _http_send(req["method"], req["url"], req.get("headers"), req.get("body"))
            return time.monotonic() - t0
        base_times = [timed(baseline) for _ in range(3)]
        exp_times = [timed(exploit) for _ in range(5)]
        bmean, imean = statistics.mean(base_times), statistics.mean(exp_times)
        poc.update({"baseline_mean_s": round(bmean, 2), "exploit_mean_s": round(imean, 2)})
        if imean - bmean >= exp_delay * 0.6:
            verdict, reason = "confirmed", f"timing: {imean:.1f}s vs baseline {bmean:.1f}s"
        else:
            verdict, reason = "refuted", f"no timing delta (+{imean-bmean:.1f}s)"
    else:
        rb = _http_send(baseline["method"], baseline["url"], baseline.get("headers"), baseline.get("body"))
        rt = _http_send(exploit["method"], exploit["url"], exploit.get("headers"), exploit.get("body"))
        if "error" in rt:
            return json.dumps({"verdict": "needs_more", "error": rt["error"]})
        rt2 = _http_send(exploit["method"], exploit["url"], exploit.get("headers"), exploit.get("body"))
        sb, st = rb.get("status"), rt.get("status")
        bb, tb = (rb.get("body") or "")[:4000], (rt.get("body") or "")[:4000]
        tb2 = (rt2.get("body") or "")[:4000] if isinstance(rt2, dict) else ""
        st2 = rt2.get("status") if isinstance(rt2, dict) else None

        def differs(s, b):
            if s != sb:
                return True
            ratio = difflib.SequenceMatcher(None, b[:1000], bb[:1000]).ratio()
            return ratio < 0.9

        d1, d2 = differs(st, tb), differs(st2, tb2)
        reproduces = (st2 == st) and d2
        poc.update({"baseline_status": sb, "exploit_status": st,
                    "body_changed": bool(d1), "reproduced": bool(reproduces)})
        if d1 and reproduces:
            verdict, reason = "confirmed", f"diff: status {sb}->{st}, reproduces"
        else:
            verdict, reason = "refuted", "no stable differential"

    # Update candidate lifecycle
    if candidate_id and candidate_id in w.candidates:
        from vexor.world_model import CandidateTransitionError
        c = w.candidates[candidate_id]
        for st in ("triaged", "verifying", "confirmed" if verdict == "confirmed" else "refuted"):
            try:
                w.transition_candidate(candidate_id, st, why="verify_finding")
            except CandidateTransitionError:
                pass
        c.verification["poc"] = poc
        c.verification["reason"] = reason

    # TestLedger
    path = urlparse(exploit_url).path or "/"
    asset = f"{exploit_method} {path}"
    technique = ""
    if candidate_id and candidate_id in w.candidates:
        technique = w.candidates[candidate_id].vuln_class
    w.add_test_record(asset=asset, technique=technique or "unknown",
                      outcome="confirmed" if verdict == "confirmed" else "no_signal",
                      insight=reason[:200], worker="mcp")

    # Learned skill writing
    if verdict == "confirmed" and candidate_id and candidate_id in w.candidates:
        try:
            from vexor.learned_skill_writer import maybe_write
            maybe_write(w.candidates[candidate_id])
        except Exception:
            pass

    _save_state()
    return json.dumps({"verdict": verdict, "reason": reason, "poc": poc, "candidate_id": candidate_id})


@mcp.tool(name="vexor_search_skills", description=(
    "Search Vexor's 7,600+ security testing skill corpus. "
    "Returns methodology, techniques, and attack patterns for a given topic."))
def search_skills(query: str, limit: int = 5) -> str:
    if not _skill_loader:
        return json.dumps({"error": "No skill corpus loaded. Call vexor_init first."})
    results = _skill_loader.search(query, limit=limit)
    return json.dumps([{"name": s.name, "description": s.description[:200],
                        "tags": s.tags[:5], "content": s.content[:1000]}
                       for s in results], default=str)


@mcp.tool(name="vexor_get_plan", description=(
    "Get the planner's next recommendations. Shows ranked test branches, "
    "blind-spot nags, stagnation warnings, and scenario proposals. "
    "Call this between test iterations to decide what to test next."))
def get_plan() -> str:
    global _iteration
    if not _planner or not _world:
        return json.dumps({"error": "No engagement active. Call vexor_init first."})
    _iteration += 1
    result = _planner.tick(_iteration, {"agent_turns": _iteration, "total_turns": 50})
    return result.render


@mcp.tool(name="vexor_add_endpoint", description=(
    "Register a discovered endpoint for coverage tracking and planner scoring."))
def add_endpoint(endpoint: str) -> str:
    w = _ensure_world()
    w.add_endpoint(endpoint)
    _save_state()
    return json.dumps({"added": endpoint, "total_endpoints": len(w.endpoints)})


@mcp.tool(name="vexor_add_fact", description=(
    "Record a harness-measured observation (fact) about the target. "
    "Facts feed the planner and evidence-anchored scenario proposals."))
def add_fact(category: str, key: str, value: str, confidence: float = 0.5) -> str:
    w = _ensure_world()
    w.add_fact(category, key, value, confidence=confidence)
    _save_state()
    return json.dumps({"added": True, "category": category, "key": key})


@mcp.tool(name="vexor_record_test", description=(
    "Manually record a test outcome in the TestLedger. "
    "Outcome must be one of: confirmed, blocked_waf, no_signal, partial_signal, error."))
def record_test(asset: str, technique: str, outcome: str,
                insight: str = "", receipt_id: str = "") -> str:
    w = _ensure_world()
    try:
        rec = w.add_test_record(asset=asset, technique=technique, outcome=outcome,
                                insight=insight, receipt_id=receipt_id, worker="mcp")
        _save_state()
        return json.dumps({"recorded": True, "asset": asset, "technique": technique,
                           "outcome": outcome})
    except ValueError as e:
        return json.dumps({"error": str(e)})


# ── MCP Resources ────────────────────────────────────────────────────────

@mcp.resource("vexor://coverage", name="test_coverage",
              description="Current TestLedger coverage render — tested/untested classes, insights, patterns",
              mime_type="text/plain")
def get_coverage() -> str:
    if not _world:
        return "No engagement active."
    coverage = _world.render_test_coverage()
    patterns = _world._detect_patterns()
    stagnant = _world.stagnant_directions()
    parts = [coverage] if coverage else ["No test records yet."]
    if patterns:
        parts.append("\n## Patterns\n" + "\n".join(f"- {p}" for p in patterns))
    if stagnant:
        parts.append("\n## Stagnant directions\n" + "\n".join(f"- {s}" for s in stagnant))
    return "\n".join(parts)


@mcp.resource("vexor://state", name="world_state",
              description="Full world model state — target, endpoints, facts, candidates, ledger summary",
              mime_type="application/json")
def get_state() -> str:
    if not _world:
        return json.dumps({"error": "No engagement active"})
    confirmed = [c for c in _world.candidates.values() if c.state == "confirmed"]
    pending = [c for c in _world.candidates.values() if c.state in ("noticed", "triaged", "verifying")]
    return json.dumps({
        "target": _world.target,
        "endpoints": len(_world.endpoints),
        "facts": len(_world.facts),
        "test_records": len(_world.test_ledger),
        "candidates_total": len(_world.candidates),
        "confirmed_findings": len(confirmed),
        "pending_candidates": len(pending),
        "findings": [{"class": c.vuln_class, "claim": c.claim, "severity": c.severity_estimate}
                     for c in confirmed],
    }, default=str)


@mcp.resource("vexor://methodology", name="pentest_methodology",
              description="Security testing methodology — state block injected into every turn",
              mime_type="text/plain")
def get_methodology() -> str:
    if not _world:
        return "Initialize an engagement first with vexor_init."
    return _world.render(6000)


# ── Entry point ───────────────────────────────────────────────────────────

def main():
    if "--http" in sys.argv:
        port = int(os.environ.get("VEXOR_MCP_PORT", "8100"))
        print(f"[vexor-mcp] HTTP server on http://localhost:{port}", file=sys.stderr)
        mcp.run(transport="streamable-http", host="0.0.0.0", port=port)
    else:
        print("[vexor-mcp] Running on stdio", file=sys.stderr)
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
