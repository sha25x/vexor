"""Gate 1 — SkillRouter eval: surface → relevant executable skill in top-3,
0 defensive skills, fast. Runs against the real .vexor-skills corpus."""
import time
from pathlib import Path

import pytest

from vexor.skill_loader import SkillLoader
from vexor.skill_router import SkillRouter

SKILL_DIR = Path(__file__).parent.parent / ".vexor-skills" / "skill"

# (vuln_class, {acceptable skill-id prefixes in top-3}) — ground truth from
# lead_signals.SIGNAL_TO_SKILLS tier-1 (the curated surface→skill mapping).
EVAL = [
    ("sqli",   {"wstg-inpv-05"}),
    ("injection", {"wstg-inpv-05"}),
    ("ssti",   {"wstg-inpv-18"}),
    ("rce",    {"wstg-inpv-12"}),
    ("cmdi",   {"wstg-inpv-12"}),
    ("xss",    {"wstg-inpv-01", "wstg-inpv-02", "wstg-clnt-01"}),
    ("idor",   {"wstg-authz-01", "wstg-authz-02", "wstg-authz-04"}),
    ("authz",  {"wstg-authz-01", "wstg-authz-02", "wstg-authz-04"}),
    ("lfi",    {"wstg-authz-01", "wstg-inpv-11"}),
    ("path",   {"wstg-authz-01", "wstg-conf-06", "wstg-inpv-11"}),
    ("information_disclosure", {"wstg-errh-02", "wstg-errh-01", "wstg-conf-05"}),
    ("default_credentials", {"wstg-athn-09", "wstg-athn-07"}),
]


@pytest.fixture(scope="module")
def router():
    loader = SkillLoader(SKILL_DIR)
    loader.build_index()
    return SkillRouter(loader)


def test_gate1_top3_relevance(router):
    """≥80% of eval pairs return a relevant skill in the top-3."""
    hits = 0
    misses = []
    for vuln_class, accept in EVAL:
        names = [n.lower() for n in router.match_names(vuln_class=vuln_class, k=3)]
        if any(any(n.startswith(p) for p in accept) for n in names):
            hits += 1
        else:
            misses.append((vuln_class, names))
    rate = hits / len(EVAL)
    assert rate >= 0.80, f"top-3 relevance {rate:.0%} < 80%; misses={misses}"


def test_gate1_no_defensive_skills(router):
    """0 defensive (CIS/NIST) skills in any result."""
    for vuln_class, _ in EVAL:
        for s in router.match(vuln_class=vuln_class, k=5):
            assert not (s.is_cis or s.is_nist), f"defensive skill leaked: {s.name}"


def test_gate1_latency(router):
    """< 50 ms per call (indexed, semantic off)."""
    router.match(vuln_class="sqli")  # warm
    t0 = time.monotonic()
    for _ in range(20):
        router.match(vuln_class="idor", endpoint="GET /api/Users/1", tech=["nodejs"])
    per_call_ms = (time.monotonic() - t0) / 20 * 1000
    assert per_call_ms < 50, f"{per_call_ms:.1f} ms/call ≥ 50 ms"


def test_gate1_tech_match_nonempty_offensive(router):
    """Tech fingerprint alone yields offensive skills."""
    res = router.match(vuln_class="injection", tech=["mysql"], k=3)
    assert res and all(s.is_wstg or s.is_mitre for s in res)
