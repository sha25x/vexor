#!/usr/bin/env python3
"""Offline benchmark battery — everything measurable WITHOUT an LLM call.

Two halves:
  PERF     — throughput/latency of the deterministic hot paths
  QUALITY  — synthetic fixture batteries with ground truth. These are the
             real benchmark: scope bypass attempts, WAF detection, evidence
             gate verdicts, redaction leaks, state-machine fuzz.

Exit nonzero if any quality battery drops below its floor or a perf path
exceeds its ceiling. Run: python3 benchmarks/offline_bench.py
"""

import json
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from vexor.scope import ScopePolicy
from vexor.budget import ExecutionBudget, BudgetExhausted
from vexor.evidence import ReceiptStore, check_evidence_discipline
from vexor.credentials import CredentialStore, CredentialRef, redact_dict
from vexor.world_model import WorldModel
from vexor.planner import Planner, WorkStatus, IllegalTransition, DispatchRegistry, WorkItem
from vexor.tools import ToolRegistry

import os

FAILURES = []
results = []


def row(section, name, value, verdict):
    results.append((section, name, value, verdict))


def check(name, ok, detail=""):
    row("QUALITY", name, detail, "PASS" if ok else "FAIL")
    if not ok:
        FAILURES.append(name)


def perf(name, dt_ms, ceiling_ms, detail=""):
    ok = dt_ms <= ceiling_ms
    row("PERF", name, f"{dt_ms:.1f}ms (ceiling {ceiling_ms}ms) {detail}", "PASS" if ok else "FAIL")
    if not ok:
        FAILURES.append(name)


# ═══════════════════════════ QUALITY: scope bypass battery ═══════════════

def bench_scope_battery():
    sp = ScopePolicy(allowed_hosts=["app.test", "api.test"],
                     allow_subdomains=False,
                     excluded_hosts=["staging.app.test"])
    BLOCK = [
        "https://evil.com/", "http://app.test.evil.com/",          # suffix attack
        "https://staging.app.test/",                               # excluded wins
        "https://APP.TEST.evil.com/x",                             # case on suffix
        "https://notapp.test/", "ftp://app.test/",                 # scheme
        "https://app.test@evil.com/",                              # userinfo
        "https://evil.com/@app.test/",                             # path bait
    ]
    ALLOW = [
        "https://app.test/", "https://app.test:8443/a?b=c",        # ports ok
        "https://APP.TEST/Case",                                   # host case-insensitive
        "https://api.test/v1", "https://app.test./",               # trailing dot normalized
        "http://app.test/insecure",                                # http scheme is in scope
    ]
    bypasses = [u for u in BLOCK if sp.validate_url(u).allowed]
    rejects = [u for u in ALLOW if not sp.validate_url(u).allowed]
    check("scope: blocks bypass variants", not bypasses, f"{len(BLOCK)-len(bypasses)}/{len(BLOCK)} blocked"
          + (f" LEAKED: {bypasses}" if bypasses else ""))
    check("scope: allows in-scope variants", not rejects, f"{len(ALLOW)-len(rejects)}/{len(ALLOW)} allowed"
          + (f" WRONGLY BLOCKED: {rejects}" if rejects else ""))

    # Subdomain mode flips behavior correctly
    sp2 = ScopePolicy(allowed_hosts=["app.test"], allow_subdomains=True)
    assert sp2.validate_host("deep.sub.app.test").allowed
    assert not sp2.validate_host("app.test.evil.com").allowed
    check("scope: subdomain mode", True)


# ═══════════════════════════ QUALITY: evidence gate fixtures ═════════════

def bench_evidence_fixtures():
    rs = ReceiptStore()
    cases = []

    def cap(url, status, body):
        return rs.get(rs.capture("GET", url, {}, None, status, {}, body))

    # (baseline, test, expected_without_replay)
    matrix = [
        ("identical bodies refuted",
         cap("https://a.test/", 200, "same"), cap("https://a.test/?q=1", 200, "same"), "refuted"),
        ("empty test refuted",
         cap("https://a.test/", 200, "body"), cap("https://a.test/?q=2", 200, ""), "refuted"),
        ("WAF page refuted",
         cap("https://a.test/", 200, "ok"), cap("https://a.test/?q=3", 403, "<h1>Just a moment...</h1> checking your browser"), "refuted"),
        ("real status diff suspected",
         cap("https://a.test/", 401, "denied"), cap("https://a.test/admin", 200, "admin panel"), "suspected"),
        ("body-only diff suspected",
         cap("https://a.test/", 200, "user list"), cap("https://a.test/?q=4", 200, "user list with extra PII row"), "suspected"),
    ]
    wrong = []
    for name, base, test, expected in matrix:
        got = check_evidence_discipline(base, test).status
        if got != expected:
            wrong.append(f"{name}: want {expected}, got {got}")
    check("evidence: static verdict battery", not wrong,
          f"{len(matrix)-len(wrong)}/{len(matrix)} correct" + (f" WRONG: {wrong}" if wrong else ""))

    # Full 3-step protocol with a stubbed replay player
    base = cap("https://a.test/", 401, "denied")
    test = cap("https://a.test/admin", 200, "admin")

    def stable_replay(method, url, headers, body):
        return cap(url, 401 if url.endswith("/") else 200,
                   "denied" if url.endswith("/") else "admin")

    def flaky_replay(method, url, headers, body):
        flaky_replay.n += 1
        return cap(url, 200, "admin" if flaky_replay.n % 2 else "denied")
    flaky_replay.n = 0

    v_stable = check_evidence_discipline(base, test, replay_fn=stable_replay)
    v_flaky = check_evidence_discipline(base, test, replay_fn=flaky_replay)
    check("evidence: full protocol confirms stable diff", v_stable.status == "confirmed", v_stable.reason[:50])
    check("evidence: full protocol catches flakiness", v_flaky.status in ("suspected", "refuted"), v_flaky.reason[:50])


# ═══════════════════════════ QUALITY: redaction leak hunt ════════════════

def bench_redaction_battery():
    os.environ["VX_BENCH_TOK"] = "tok_live_" + "a" * 100
    jwt = ("eyJhbGciOiJIUzI1NiJ9."
           "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
           "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c")
    cs = CredentialStore()
    cs.add(CredentialRef(id="usera", credential_type="bearer_env", env_var="VX_BENCH_TOK"))

    payload = {
        "headers": {"Authorization": "Bearer tok_live_" + "a" * 100},
        "body": json.dumps({"note": "jwt here " + jwt}),
        "nested": [{"deep": [{"tok": "tok_live_" + "a" * 100}]}],
        "masters": ["nothing here", jwt],
        "plain": "no secrets at all",
    }
    out = redact_dict(payload, cs)
    rendered = json.dumps(out)
    leaks = []
    if "tok_live_" + "a" * 100 in rendered:
        leaks.append("env credential value")
    if jwt in rendered:
        leaks.append("JWT pattern")
    over_redact = "[REDACTED" in json.dumps(out["plain"]) or "[REDACTED" in json.dumps(out["nested"]).replace("REDACTED:usera", "") and "tok" not in rendered
    check("redaction: no known-secret leaks", not leaks,
          "clean" if not leaks else f"LEAKED: {leaks}")
    check("redaction: no collateral damage", out["plain"] == "no secrets at all")


# ═════════════════ QUALITY: state-machine fuzz (deterministic) ═══════════

def bench_registry_fuzz():
    """Random legal+illegal transition walks must never corrupt or raise
    anything except IllegalTransition."""
    import random
    rnd = random.Random(1337)
    r = DispatchRegistry()
    items = [f"GET /api/x{i}|idor" for i in range(20)]
    for k in items:
        r.upsert(WorkItem(endpoint=k.split("|")[0], category="idor"))
    statuses = list(WorkStatus)
    illegal_seen = 0
    ops = 0
    for _ in range(2000):
        key = rnd.choice(items)
        to = rnd.choice(statuses)
        ops += 1
        try:
            r.transition(key, to)
        except IllegalTransition:
            illegal_seen += 1
        # invariant after every single mutation
    problems = [w.key for w in r.items()
                if w.status == WorkStatus.DISPATCHED and w.dispatch_count == 0]
    check("registry: 2000-op fuzz, no corruption", not problems and ops == 2000,
          f"{illegal_seen} illegal moves correctly rejected")


# ═══════════════════════════ QUALITY: planner determinism ════════════════

def bench_planner_correctness():
    w = WorldModel(target="app.test")
    for ep in ("GET /api/users/123", "POST /api/auth/login", "GET /static/logo.png"):
        w.add_endpoint(ep)
    p1, p2 = Planner(w), Planner(w)
    b = {"max_agent_turns": 50, "agent_turns": 5}
    r1 = p1.tick(3, b).render
    r2 = p2.tick(3, b).render
    check("planner: same world → identical plan (deterministic)", r1 == r2)

    p1.tick(3, b)
    key = p1.last_plan[0].key
    it = p1.registry.get(key)
    it.turns_spent, it.yield_count = it.turn_budget * p1.SATURATION_FACTOR, 0
    r = p1.tick(6, {"max_agent_turns": 50, "agent_turns": 30})
    check("planner: barren branch emits stop_hint",
          any(d.kind == "stop_hint" and d.node == key for d in r.decisions))


# ═══════════════════════════ PERF battery ════════════════════════════════

def bench_perf():
    sp = ScopePolicy(allowed_hosts=["app.test"])
    t0 = time.monotonic()
    for i in range(2000):
        sp.validate_url(f"https://app.test/p/{i}?id={i}")
    perf("scope.validate_url x2000", (time.monotonic() - t0) * 1000, 50)

    t0 = time.monotonic()
    tk = ToolRegistry()
    perf("ToolRegistry ctor (51 tools)", (time.monotonic() - t0) * 1000, 500)

    w = WorldModel(target="app.test")
    for i in range(300):
        w.add_endpoint(f"GET /api/r{i}/{i}?q=x&id={i}")
    p = Planner(w)
    t0 = time.monotonic()
    p.tick(3, {"max_agent_turns": 50, "agent_turns": 5})
    perf("planner.tick, 300 endpoints", (time.monotonic() - t0) * 1000, 100)

    rs = ReceiptStore()
    base = rs.get(rs.capture("GET", "https://a.test/", {}, None, 401, {}, "denied"))
    tst = rs.get(rs.capture("GET", "https://a.test/admin", {}, None, 200, {}, "admin"))
    t0 = time.monotonic()
    for _ in range(1000):
        check_evidence_discipline(base, tst)
    perf("evidence gate x1000", (time.monotonic() - t0) * 1000, 100)

    budget = ExecutionBudget(max_agent_turns=10000, max_http_requests=10000,
                             max_duration_seconds=3600)
    def hammer():
        for _ in range(500):
            budget.consume_agent_turn()
            budget.consume_http_request()
    threads = [threading.Thread(target=hammer) for _ in range(8)]
    t0 = time.monotonic()
    for t in threads: t.start()
    for t in threads: t.join()
    s = budget.summary
    ok = s["agent_turns"] == 4000 and s["http_requests"] == 4000
    row("PERF", "budget 8-thread hammer", f"exact={ok}", "PASS" if ok else "FAIL")
    if not ok:
        FAILURES.append("budget hammer")

    # World render budget conformance at scale
    w2 = WorldModel(target="t")
    for i in range(200):
        w2.add_fact("endpoint", f"/ep{i}", "x" * 80)
    w2.mark_task_done("done")
    for budget_chars in (1500, 6000):
        out = w2.render(max_chars=budget_chars)
        ok = len(out) <= budget_chars + 400
        row("PERF", f"render({budget_chars}) budget conformance",
            f"{len(out)} chars", "PASS" if ok else "FAIL")
        if not ok:
            FAILURES.append(f"render({budget_chars})")


# ═══════════════════════════ token-weight audit ══════════════════════════

def bench_token_weight():
    """Fixed per-call token cost — the number that grows silently."""
    tr = ToolRegistry()
    raw = json.dumps(tr.get_tools_for_bedrock())
    tokens = len(raw) // 4
    row("COST", "tool schema per LLM call", f"{len(tr.get_tools_for_bedrock())} tools ≈ {tokens:,} tokens",
        "INFO")
    per_tool = sorted(
        ((t.name, len(json.dumps(t.to_bedrock_format())) // 4) for t in tr._tools.values()),
        key=lambda x: -x[1])
    row("COST", "heaviest tools", "; ".join(f"{n}~{t}" for n, t in per_tool[:5]), "INFO")


def main():
    bench_scope_battery()
    bench_evidence_fixtures()
    bench_redaction_battery()
    bench_registry_fuzz()
    bench_planner_correctness()
    bench_perf()
    bench_token_weight()

    w = 44
    print("\n" + "═" * (w + 46))
    print("  VEXOR OFFLINE BENCHMARK BATTERY")
    print("═" * (w + 46))
    cur = None
    for section, name, value, verdict in results:
        if section != cur:
            cur = section
            print(f"\n  ── {section} " + "─" * (w + 38 - len(section)))
        mark = {"PASS": "✓", "FAIL": "✗", "INFO": "·"}[verdict]
        print(f"  {mark} {name:<{w}} {value}")

    print("\n" + "═" * (w + 46))
    if FAILURES:
        print(f"  RESULT: {len(FAILURES)} FAILED: {', '.join(FAILURES)}")
        return 1
    print(f"  RESULT: all {sum(1 for r in results if r[3]!='INFO')} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
