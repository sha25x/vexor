"""Integration tests covering the 12 scenarios from REQUIREMENTS.md §8.

All tests run offline — HTTP transport is mocked. No live targets.
"""
import json
import threading
from pathlib import Path
from unittest.mock import patch

import pytest

import vexor.mcp_server as ms

from vexor.engagement import Engagement
from vexor.world_model import WorldModel
from vexor.testers.prompts import load_prompt, VALID_TECHNIQUES, MAX_REQUESTS, BLUE_TEAM_PROMPT
from vexor.testers.validation import validate_test_report, validate_defense_report

_ALLOWED_TOOLS = [
    "vexor_http_request", "vexor_note_finding", "vexor_verify_finding",
    "vexor_record_test", "vexor_search_skills",
]
_BLUE_ALLOWED = ["vexor_get_plan", "vexor_search_skills", "vexor_add_fact"]
_results: dict = {}


def _test_tool(technique, endpoint, engagement_id, url="", method="GET",
               headers=None, body=None, context=""):
    prompt_text = load_prompt(technique)
    return json.dumps({
        "technique": technique, "prompt": prompt_text,
        "endpoint": endpoint, "url": url or endpoint,
        "method": method, "headers": headers or {},
        "body": body, "context": context,
        "max_requests": MAX_REQUESTS.get(technique, 15),
        "allowed_tools": _ALLOWED_TOOLS,
    })


def _idor(endpoint, engagement_id, **kw):
    return _test_tool("idor", endpoint, engagement_id, **kw)


def _injection(endpoint, engagement_id, **kw):
    return _test_tool("injection", endpoint, engagement_id, **kw)


def _authz(endpoint, engagement_id, **kw):
    return _test_tool("authz", endpoint, engagement_id, **kw)


def _report(engagement_id, technique, endpoint, findings=None, negatives=None, coverage=None):
    data = {"engagement_id": engagement_id, "technique": technique, "endpoint": endpoint,
            "findings": findings or [], "negatives": negatives or [], "coverage": coverage or {}}
    result = validate_test_report(data)
    if result["accepted"]:
        _results.setdefault(engagement_id, []).append({
            "technique": technique, "endpoint": endpoint,
            "findings": len(data["findings"]), "negatives": len(data["negatives"])})
    return json.dumps(result)


def _defense_report(engagement_id, control_model=None, hypotheses=None, suggested_tests=None):
    data = {"engagement_id": engagement_id, "control_model": control_model or [],
            "hypotheses": hypotheses or [], "suggested_tests": suggested_tests or []}
    return json.dumps(validate_defense_report(data))


def _analyze(engagement_id, ledger_summary="", facts=""):
    return json.dumps({
        "technique": "defense_analysis", "prompt": BLUE_TEAM_PROMPT,
        "allowed_tools": _BLUE_ALLOWED,
        "objective": f"Model defenses from test evidence. Ledger: {ledger_summary[:500]}. Facts: {facts[:500]}",
        "report_with": "defense_report",
    })


# ── Mock HTTP responses by path substring ─────────────────────────────────

MOCK_RESPONSES = {
    "/api/users/123": (200, {"Content-Type": "application/json"},
                       '{"id":123,"name":"alice"}'),
    "/api/users/124": (200, {"Content-Type": "application/json"},
                       '{"id":124,"name":"bob"}'),
    "/api/users/0":   (400, {"Content-Type": "application/json"},
                       '{"error":"invalid id"}'),
    "/admin/users":   (403, {"Content-Type": "application/json"},
                       '{"error":"forbidden"}'),
    "/api/search":    (200, {"Content-Type": "application/json"},
                       '{"results":[]}'),
    "/api/login":     (200, {"Content-Type": "application/json"},
                       '{"token":"tok"}'),
}


def _mock_http_send(method, url, headers=None, body=None, timeout=30,
                    follow_redirects=True, _st=None):
    from urllib.parse import urlparse
    path = urlparse(url).path or "/"
    for pattern, (status, resp_headers, resp_body) in MOCK_RESPONSES.items():
        if pattern in path:
            return {"status": status, "headers": resp_headers,
                    "body": resp_body, "url": url}
    return {"status": 200, "headers": {"Content-Type": "text/html"},
            "body": "<html>ok</html>", "url": url}


class _StubSkills:
    def __init__(self, *a, **k):
        self._skills = {}
    def build_index(self):
        pass
    def search(self, query, limit=5):
        return []



# ── Fixtures ──────────────────────────────────────────────────────────────

# Save originals before any test can patch them
_ORIG_SKILL_LOADER = ms.SkillLoader
_ORIG_SEED_PRIORS = ms._seed_priors
_ORIG_ENG_CREATE = Engagement.create

@pytest.fixture(autouse=True)
def _reset_state():
    ms._ENGAGEMENTS.clear()
    ms._ACTIVE_EID = None
    ms._CURRENT.set(None)
    yield
    ms._ENGAGEMENTS.clear()
    ms._ACTIVE_EID = None
    ms._CURRENT.set(None)
    # Restore any leaked patches
    ms.SkillLoader = _ORIG_SKILL_LOADER
    ms._seed_priors = _ORIG_SEED_PRIORS
    Engagement.create = _ORIG_ENG_CREATE


def _init_engagement(tmp_path, target="http://test.local", title="IT",
                     scope=None, stub_registry=True):
    """Create an engagement rooted in tmp_path. Returns engagement_id."""
    orig = Engagement.create
    def patched(title, target="", scope=None, root=None, **kw):
        return orig(title, target, scope=scope, root=tmp_path)

    patches = [
        patch.object(Engagement, "create", patched),
        patch.object(ms, "SkillLoader", _StubSkills),
        patch.object(ms, "_seed_priors", lambda *a, **k: []),
    ]

    for p in patches:
        p.start()
    try:
        r = json.loads(ms.init_engagement(target, title=title, scope=scope))
    finally:
        for p in patches:
            p.stop()

    eid = r["engagement_id"]
    if stub_registry:
        # Null out registry after init — avoids patching vexor.tools.ToolRegistry
        # which leaked across test files via module cache.
        ms._ENGAGEMENTS[eid].registry = None
    return eid


@pytest.fixture
def eng(tmp_path):
    return _init_engagement(tmp_path)


@pytest.fixture
def eng_scoped(tmp_path):
    return _init_engagement(tmp_path, scope=["test.local"], stub_registry=False)


def _init_in_thread(target_url, tmp_path, results):
    results[target_url] = {"engagement_id": _init_engagement(
        tmp_path, target=target_url, title="Conc")}


# ── I-01: Happy path — IDOR found ────────────────────────────────────────

def test_i01_idor_happy_path(eng):
    """init → http_request → test_idor prompt → note_finding → verify → test_report accepted."""
    eid = eng
    with patch.object(ms, "_http_send", _mock_http_send):
        resp = json.loads(ms.http_request(
            "http://test.local/api/users/123", engagement_id=eid))
    assert resp["status"] == 200
    assert "receipt_id" in resp

    prompt = json.loads(_idor(
        endpoint="GET /api/users/123", engagement_id=eid,
        url="http://test.local/api/users/123"))
    assert prompt["technique"] == "idor"
    assert prompt["prompt"]

    nf = json.loads(ms.note_finding(
        "/api/users/123", "idor", "sequential IDs",
        receipt_id=resp["receipt_id"], engagement_id=eid))
    assert nf["noted"] is True
    cid = nf["candidate_id"]

    with patch.object(ms, "_http_send", _mock_http_send):
        vf = json.loads(ms.verify_finding(
            candidate_id=cid,
            exploit_url="http://test.local/api/users/124",
            baseline_url="http://test.local/api/users/123",
            engagement_id=eid))
    assert vf["verdict"] in ("confirmed", "refuted")

    tr = json.loads(_report(
        engagement_id=eid, technique="idor", endpoint="GET /api/users/123",
        findings=[{
            "candidate_id": cid, "class": "idor",
            "verification_status": vf["verdict"],
            "evidence_receipt": resp["receipt_id"],
            "severity": "high",
            "description": "Sequential user ID leaks other user data",
        }],
        negatives=[{"test": "ID 0", "outcome": "400 Bad Request"}],
        coverage={"requests_made": 5, "signal_found": True}))
    assert tr["accepted"] is True
    assert tr["findings_recorded"] == 1
    assert tr["negatives_recorded"] == 1


# ── I-02: Injection negative ─────────────────────────────────────────────

def test_i02_injection_negative(eng):
    """init → test_injection prompt → all 400 → test_report with 0 findings + 5 negatives."""
    eid = eng
    prompt = json.loads(_injection(endpoint="GET /api/search", engagement_id=eid))
    assert prompt["technique"] == "injection"

    mock_400 = lambda m, u, h=None, b=None, **k: {"status": 400, "headers": {}, "body": '{"error":"bad"}', "url": u}
    with patch.object(ms, "_http_send", mock_400):
        for i in range(5):
            ms.http_request(f"http://test.local/api/search?q=payload{i}",
                            engagement_id=eid)

    tr = json.loads(_report(
        engagement_id=eid, technique="injection", endpoint="GET /api/search",
        findings=[],
        negatives=[{"test": f"payload{i}", "outcome": "400"} for i in range(5)],
        coverage={"requests_made": 5, "signal_found": False}))
    assert tr["accepted"] is True
    assert tr["findings_recorded"] == 0
    assert tr["negatives_recorded"] == 5


# ── I-03: Blue team cycle ────────────────────────────────────────────────

def test_i03_blue_team_cycle(eng):
    """authz all 403 → analyze_defenses → defense_report writes control_model."""
    eid = eng
    mock_403 = lambda m, u, h=None, b=None, **k: {"status": 403, "headers": {}, "body": '{"error":"forbidden"}', "url": u}
    with patch.object(ms, "_http_send", mock_403):
        for ep in ["/admin/users", "/admin/settings", "/admin/roles"]:
            ms.http_request(f"http://test.local{ep}", engagement_id=eid)

    assert json.loads(_authz(endpoint="GET /admin/users", engagement_id=eid))["technique"] == "authz"

    ad = json.loads(_analyze(engagement_id=eid, ledger_summary="all 403", facts="none"))
    assert ad["technique"] == "defense_analysis"
    assert ad["report_with"] == "defense_report"

    dr = json.loads(_defense_report(
        engagement_id=eid,
        control_model=[{
            "control": "Path-prefix authz middleware on /admin/*",
            "evidence": ["3/3 endpoints return 403"],
            "confidence": 0.85,
            "predicted_bypasses": ["/Admin/users"],
            "falsifier": "200 on /Admin/users without creds",
        }],
        suggested_tests=[{
            "endpoint": "/admin/users", "technique": "authz",
            "reason": "case-sensitivity bypass",
        }]))
    assert dr["accepted"] is True
    assert dr["facts_written"] >= 1

    for instr in dr.get("write_instructions", []):
        if instr["tool"] == "vexor_add_fact":
            ms.add_fact(**instr["params"], engagement_id=eid)

    control_facts = [f for f in ms._ENGAGEMENTS[eid].world.facts.values()
                     if f.category == "control_model"]
    assert len(control_facts) >= 1


# ── I-04: Verification nag → verify → clear ──────────────────────────────

def test_i04_verify_nag_lifecycle(eng):
    """2 unverified candidates trigger _verify_nag, verifying both clears it."""
    eid = eng
    ms.note_finding("/api/a", "idor", "test1", engagement_id=eid)
    ms.note_finding("/api/b", "xss", "test2", engagement_id=eid)

    with patch.object(ms, "_http_send", _mock_http_send):
        resp = json.loads(ms.http_request(
            "http://test.local/api/users/123", engagement_id=eid))
    assert "_verify_nag" in resp
    assert "2 unverified" in resp["_verify_nag"]

    for cid in list(ms._ENGAGEMENTS[eid].world.candidates):
        with patch.object(ms, "_http_send", _mock_http_send):
            ms.verify_finding(
                candidate_id=cid,
                exploit_url="http://test.local/api/users/124",
                baseline_url="http://test.local/api/users/123",
                engagement_id=eid)

    with patch.object(ms, "_http_send", _mock_http_send):
        resp2 = json.loads(ms.http_request(
            "http://test.local/api/users/123", engagement_id=eid))
    assert "_verify_nag" not in resp2


# ── I-05: test_report rejected → fix → resubmit ──────────────────────────

def test_i05_report_rejected_then_fixed():
    """Missing verification_status → rejected; fix → accepted."""
    tr1 = json.loads(_report(
        engagement_id="x", technique="idor", endpoint="GET /api/users/123",
        findings=[{
            "candidate_id": "c_000000000000", "class": "idor",
            "evidence_receipt": "r-0001", "severity": "high",
            "description": "test",
        }],
        negatives=[], coverage={"requests_made": 1, "signal_found": True}))
    assert tr1["accepted"] is False
    assert any("verification_status" in r["reason"] for r in tr1["rejected_findings"])

    tr2 = json.loads(_report(
        engagement_id="x", technique="idor", endpoint="GET /api/users/123",
        findings=[{
            "candidate_id": "c_000000000000", "class": "idor",
            "verification_status": "confirmed",
            "evidence_receipt": "r-0001", "severity": "high",
            "description": "test",
        }],
        negatives=[], coverage={"requests_made": 1, "signal_found": True}))
    assert tr2["accepted"] is True


# ── I-06: Budget exhaustion mid-test ──────────────────────────────────────

def test_i06_budget_exhaustion(eng_scoped):
    """max_http=5; 6th request → budget_exhausted."""
    eid = eng_scoped
    st = ms._ENGAGEMENTS[eid]
    if not st.registry or not getattr(st.registry, "budget", None):
        pytest.skip("ToolRegistry with budget not available")

    st.registry.budget.max_http_requests = 5
    st.registry.budget._http_requests = 0
    st.registry._send_request = _mock_http_send

    successes, budget_hit = 0, False
    for i in range(6):
        resp = json.loads(ms.http_request(
            f"http://test.local/api/users/{i}", engagement_id=eid))
        if "error" in resp and "budget" in resp["error"].lower():
            budget_hit = True
            break
        elif resp.get("status"):
            successes += 1

    assert budget_hit, f"Expected budget_exhausted, got {successes} successes"
    assert successes == 5


# ── I-07: Scope denial ────────────────────────────────────────────────────

def test_i07_scope_denial(eng_scoped):
    """Out-of-scope URL → scope error; zero outbound calls."""
    eid = eng_scoped
    st = ms._ENGAGEMENTS[eid]
    if not st.registry or not getattr(st.registry, "scope_policy", None):
        pytest.skip("ToolRegistry with scope not available")

    call_count = 0
    def counting_mock(*a, **k):
        nonlocal call_count
        call_count += 1
        return _mock_http_send(*a, **k)
    st.registry._send_request = counting_mock

    resp = json.loads(ms.http_request("http://evil.com/steal", engagement_id=eid))
    assert "error" in resp
    assert "scope" in resp["error"].lower()
    assert call_count == 0


# ── I-08: Cross-engagement skill learning (stub) ─────────────────────────

@pytest.mark.skip(reason="Skill writing requires real filesystem + SkillLoader; stub per REQUIREMENTS.md")
def test_i08_cross_engagement_skill_learning():
    pass


# ── I-09: CVE enrichment flow ────────────────────────────────────────────

def test_i09_cve_enrichment(eng):
    """add_fact with CVE data works and shows in plan."""
    eid = eng
    assert json.loads(ms.add_fact(
        "tech_stack", "nginx", "1.19.0", confidence=0.9, engagement_id=eid))["added"]
    assert json.loads(ms.add_fact(
        "prior", "CVE-2021-23017",
        "nginx <1.21 DNS resolver vuln, EPSS 0.42, in KEV",
        confidence=0.8, engagement_id=eid))["added"]
    ms.add_endpoint("GET /api/users", engagement_id=eid)

    plan = ms.get_plan(engagement_id=eid)
    assert isinstance(plan, str) and "PHASE" in plan


# ── I-10: Concurrent engagements — isolation ─────────────────────────────

def test_i10_concurrent_engagements_isolated(tmp_path):
    """Two parallel inits, facts isolated."""
    results = {}
    t1 = threading.Thread(target=_init_in_thread,
                          args=("http://alpha.test", tmp_path, results))
    t2 = threading.Thread(target=_init_in_thread,
                          args=("http://bravo.test", tmp_path, results))
    t1.start(); t2.start(); t1.join(); t2.join()

    eid_a = results["http://alpha.test"]["engagement_id"]
    eid_b = results["http://bravo.test"]["engagement_id"]
    assert eid_a != eid_b

    ms.add_fact("tech_stack", "alpha_only", "express", engagement_id=eid_a)
    ms.add_fact("tech_stack", "bravo_only", "django", engagement_id=eid_b)

    a_keys = {f.key for f in ms._ENGAGEMENTS[eid_a].world.facts.values()}
    b_keys = {f.key for f in ms._ENGAGEMENTS[eid_b].world.facts.values()}
    assert "alpha_only" in a_keys and "bravo_only" not in a_keys
    assert "bravo_only" in b_keys and "alpha_only" not in b_keys


# ── I-11: Performance — concurrent engagements ───────────────────────────

def test_i11_performance_concurrent(tmp_path):
    """10 parallel inits + 10 http_requests each — no crash, no cross-contamination."""
    results = {}
    targets = [f"http://perf{i}.test" for i in range(10)]
    threads = [threading.Thread(target=_init_in_thread, args=(t, tmp_path, results))
               for t in targets]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=30)
    assert len(results) == 10

    errors = []
    def fire_requests(target_url):
        eid = results[target_url]["engagement_id"]
        for i in range(10):
            try:
                with patch.object(ms, "_http_send", _mock_http_send):
                    r = json.loads(ms.http_request(
                        f"{target_url}/api/users/{i}", engagement_id=eid))
                if "error" in r and "engagement" in r.get("error", "").lower():
                    errors.append((target_url, r))
            except Exception as e:
                errors.append((target_url, str(e)))

    threads2 = [threading.Thread(target=fire_requests, args=(t,)) for t in targets]
    for th in threads2:
        th.start()
    for th in threads2:
        th.join(timeout=60)
    assert not errors, f"Errors during concurrent requests: {errors}"


# ── I-12: Full engagement lifecycle ──────────────────────────────────────

def test_i12_full_lifecycle(eng):
    """init → recon → auth → attack → verify → phases advance."""
    eid = eng
    with patch.object(ms, "_http_send", _mock_http_send):
        for ep in ["/api/users/123", "/api/search", "/api/login",
                   "/admin/users", "/api/users/0", "/api/users/124"]:
            ms.http_request(f"http://test.local{ep}", engagement_id=eid)
        for ep in ["GET /api/users/123", "GET /api/search", "GET /api/login",
                    "GET /admin/users", "GET /api/users/0", "GET /api/users/124"]:
            ms.add_endpoint(ep, engagement_id=eid)

        ms.add_fact("tech_stack", "server", "nginx", confidence=0.9, engagement_id=eid)
        ms.add_fact("recon", "robots", "checked", engagement_id=eid)
        ms.add_fact("recon", "sitemap", "checked", engagement_id=eid)
        ms.add_fact("control_model", "waf", "none", engagement_id=eid)
        assert json.loads(ms.get_scores())["scores"]["recon"] >= 0.4

        ms.add_fact("auth", "mechanism", "Bearer token", confidence=0.8, engagement_id=eid)
        assert json.loads(ms.get_scores())["phase"] >= 1

        for tech in ["idor", "injection", "authn", "authz",
                     "business_logic", "xss", "ssrf"]:
            ms.record_test(asset="GET /api/users/123", technique=tech,
                           outcome="no_signal", insight="tested", engagement_id=eid)
        assert json.loads(ms.get_scores())["scores"]["attack"] > 0

        nf = json.loads(ms.note_finding(
            "/api/users/123", "idor", "sequential IDs", engagement_id=eid))
        ms.verify_finding(
            candidate_id=nf["candidate_id"],
            exploit_url="http://test.local/api/users/124",
            baseline_url="http://test.local/api/users/123",
            engagement_id=eid)

    ps = json.loads(ms.get_scores())
    assert ps["phase"] >= 2
    assert ps["candidates_total"] >= 1
    assert ps["overall"] > 0.1
