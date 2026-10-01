"""Tests for the typed observation graph + candidate ledger on WorldModel.

Covers the three benchmark-driven decisions:
  - candidates back the lifecycle (not a separate FindingStore gate)
  - receipts/candidates persist (round-trip + migration)
  - promotion is CLASSIFIER-GATED (observation stays an observation; a sink's
    classification decides the vuln_class — reflection never auto-becomes SSTI)
"""
import json
import pytest

from vexor.world_model import (
    WorldModel, Node, Candidate, CANDIDATE_STATES, CandidateTransitionError,
)


# ── nodes / edges ──────────────────────────────────────────────────────────

def test_node_dedup_and_update():
    w = WorldModel("http://t")
    a = w._add_node("endpoint", "GET /x", label="first")
    b = w._add_node("endpoint", "GET /x", label="second", confidence=0.9)
    assert a == b                      # same key → same id
    assert len(w.nodes) == 1
    assert w.nodes[a].label == "second"
    assert w.nodes[a].confidence == 0.9


def test_edge_requires_existing_nodes_and_dedup():
    w = WorldModel("http://t")
    n1 = w._add_node("input", "i1")
    assert w.add_edge(n1, "missing", "flows_to") is None   # dst doesn't exist
    n2 = w._add_node("sink", "s1")
    e1 = w.add_edge(n1, n2, "flows_to")
    e2 = w.add_edge(n1, n2, "flows_to")
    assert e1 == e2 and len(w.edges) == 1
    assert n2 in w.neighbors(n1, "flows_to")


# ── classifier-gated promotion (Decision 3) ────────────────────────────────

def test_observe_never_creates_candidate():
    w = WorldModel("http://t")
    w.observe("interesting: {{7*7}} reflected verbatim")
    assert any(n.kind == "observation" for n in w.nodes.values())
    assert len(w.candidates) == 0      # observation alone is NOT a candidate


def test_lead_fact_is_observation_not_candidate():
    w = WorldModel("http://t")
    w.add_fact("lead", "GET /name/set", "Template reflection — test SSTI")
    assert len(w.candidates) == 0
    assert any(n.kind == "observation" for n in w.nodes.values())


def test_classify_sink_sets_correct_vuln_class():
    """eval sink → cmdi candidate, NOT xss/ssti. This is the anti-anchor fix."""
    w = WorldModel("http://t")
    w.classify_sink("GET /app", "name", "eval", proof="7**7 -> 823543")
    cands = list(w.candidates.values())
    assert len(cands) == 1
    assert cands[0].vuln_class == "cmdi"       # eval → cmdi, not the reflected-SSTI guess
    assert any(n.kind == "sink" and n.attrs["sink_type"] == "eval"
               for n in w.nodes.values())


# ── candidate lifecycle ─────────────────────────────────────────────────────

def test_candidate_lifecycle_legal_path():
    w = WorldModel("http://t")
    s = w._add_node("sink", "s")
    cid = w.add_candidate("cmdi", s, claim="rce")
    assert w.candidates[cid].state == "noticed"
    for nxt in ("triaged", "verifying", "confirmed"):
        w.transition_candidate(cid, nxt)
    assert w.candidates[cid].state == "confirmed"


def test_candidate_illegal_transition_raises():
    w = WorldModel("http://t")
    s = w._add_node("sink", "s")
    cid = w.add_candidate("cmdi", s)
    with pytest.raises(CandidateTransitionError):
        w.transition_candidate(cid, "confirmed")   # noticed → confirmed is illegal


def test_candidate_transition_idempotent():
    w = WorldModel("http://t")
    s = w._add_node("sink", "s")
    cid = w.add_candidate("cmdi", s)
    assert w.transition_candidate(cid, "noticed").state == "noticed"  # no-op, no raise


def test_confirmed_candidate_syncs_legacy_vulns():
    w = WorldModel("http://t")
    s = w._add_node("sink", "GET /app#name:eval")
    cid = w.add_candidate("cmdi", s, claim="rce via name")
    for nxt in ("triaged", "verifying", "confirmed"):
        w.transition_candidate(cid, nxt)
    # legacy list stays in sync so render()/export still works
    assert any(v.get("type") == "cmdi" for v in w.vulns_confirmed)


# ── chaining is a traversal (no dedicated chainer) ──────────────────────────

def test_find_chains_input_to_sink():
    w = WorldModel("http://t")
    w.classify_sink("GET /app", "name", "eval")
    chains = w.find_chains()
    assert chains, "expected at least one input→sink chain"
    # every chain ends at a sink node
    for path in chains:
        assert w.nodes[path[-1]].kind == "sink"


# ── existing API populates the graph (call sites don't move) ────────────────

def test_add_endpoint_and_vuln_mirror_into_graph():
    w = WorldModel("http://t")
    w.add_endpoint("GET /a")
    assert any(n.kind == "endpoint" and n.key == "GET /a" for n in w.nodes.values())
    w.add_vuln({"endpoint": "GET /a", "type": "idor", "title": "IDOR", "severity": "high"})
    cand = [c for c in w.candidates.values() if c.vuln_class == "idor"]
    assert cand and cand[0].state == "confirmed"


def test_add_vuln_from_candidate_source_no_recursion():
    """transition→add_vuln(source='candidate') must not re-create a candidate."""
    w = WorldModel("http://t")
    before = len(w.candidates)
    w.add_vuln({"endpoint": "/x", "type": "sqli"}, source="candidate")
    assert len(w.candidates) == before   # guarded


# ── persistence + migration ─────────────────────────────────────────────────

def test_graph_roundtrip():
    w = WorldModel("http://t")
    w.classify_sink("GET /app", "name", "eval")
    w.attach_receipt({"id": "r1", "method": "GET", "url": "http://t/app",
                      "status": 200, "response_body": "x" * 5000})
    d = json.loads(json.dumps(w.to_dict(), default=str))
    w2 = WorldModel.from_dict(d)
    assert len(w2.nodes) == len(w.nodes)
    assert len(w2.candidates) == len(w.candidates)
    assert "r1" in w2.receipts
    assert len(w2.receipts["r1"]["excerpt"]) <= w2.MAX_RECEIPT_BODY  # cap-and-hash
    # adjacency rebuilt → traversal still works
    assert w2.find_chains()


def test_migration_from_v1_blob():
    """A v1 blob (no 'nodes') backfills the graph from legacy fields."""
    v1 = {
        "version": 1, "target": "http://t",
        "endpoints": ["GET /a", "GET /b"],
        "facts": {"technology:server": {"category": "technology", "key": "server",
                                        "value": "nginx", "confidence": 0.8,
                                        "source_tool": "", "timestamp": ""}},
        "vulns_confirmed": [{"endpoint": "GET /a", "type": "idor", "title": "IDOR",
                             "severity": "high"}],
    }
    w = WorldModel.from_dict(v1)
    assert any(n.kind == "endpoint" for n in w.nodes.values())
    assert any(n.kind == "technology" for n in w.nodes.values())
    conf = [c for c in w.candidates.values() if c.state == "confirmed"]
    assert conf and conf[0].vuln_class == "idor"


# ── bounding / eviction (anti-explosion) ────────────────────────────────────

def test_node_eviction_keeps_exempt_kinds():
    w = WorldModel("http://t")
    w.MAX_NODES = 5                      # shadow for the test
    w._add_node("sink", "critical-sink", confidence=0.95)   # exempt
    for i in range(20):
        w._add_node("observation", f"obs{i}", confidence=0.1)
    assert len(w.nodes) <= 5
    assert any(n.kind == "sink" for n in w.nodes.values())  # exempt survived
