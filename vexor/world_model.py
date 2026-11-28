"""Unified world model — single source of truth for assessment state.

Collapses the old StructuredContext (context.py: LLM-context accumulation)
and ContextManager/StructuredState (context_manager.py: inter-agent
coordination + compaction) into ONE object. Both drained the same well —
target, phase, endpoints, failures — into two session keys that could drift.

Now: one dataclass, one canonical session key ("world_model") with rolling
backups, and migration readers for the legacy keys so existing sessions
load cleanly.

Projections (the world model never leaves this module; callers render views):
  render(max_chars)           → token-budgeted block for LLM injection
  build_context_for_subagent  → lighter block for sub-agent prompts
  get_known_state_summary     → cheap dict view for sub-agent drift check

ponytail: no DB, no event sourcing. Dataclass + JSON + one RLock.
Persistence rides the existing session.memory_* KV (SQLite backend).
"""

import asyncio
import hashlib
import json
import logging
import threading
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

log = logging.getLogger("vexor.world")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Fact:
    """A discovered piece of intelligence about the target."""
    category: str       # "endpoint", "auth", "technology", "vulnerability", "config"
    key: str            # unique within category, e.g. "/api/v1/users"
    value: str          # what we learned
    confidence: float = 0.5  # 0.0-1.0
    source_tool: str = ""
    timestamp: str = field(default_factory=_now)


# ── Typed observation graph (additive layer over the legacy fields) ─────────
#
# Nodes/edges/candidates are the "centralized solution": chaining is a path
# query over edges, not a dedicated feature; a finding is a candidate that
# reached `confirmed`; nothing needs a heavy "file" step to be remembered.
# Legacy facts/endpoints/vulns are kept in sync so existing call sites and the
# render() projection don't move.

@dataclass
class Node:
    id: str
    kind: str                        # endpoint|input|sink|artifact|observation|technology|identity
    key: str                         # canonical identity within kind (dedup)
    label: str = ""
    attrs: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.5
    source: str = ""
    created_at: str = field(default_factory=_now)
    updated_at: str = field(default_factory=_now)


@dataclass
class Edge:
    id: str
    src: str
    dst: str
    kind: str                        # has_input|flows_to|controls|exploits|enables|evidences|refutes|tested
    attrs: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.5
    created_at: str = field(default_factory=_now)


@dataclass
class Candidate:
    """A potential issue — the always-visible staging space. A candidate in
    state 'confirmed' IS a finding (exported at report time)."""
    id: str
    state: str                       # see CANDIDATE_STATES
    vuln_class: str                  # idor|sqli|cmdi|ssti|ssrf|authz|xss|lfi|...
    target_node: str                 # node id this candidate is about
    claim: str = ""
    severity_estimate: str = "info"
    verification: Dict[str, Any] = field(default_factory=dict)  # {method, marker, oracle_ref, negative_control_ref}
    evidence_refs: List[str] = field(default_factory=list)       # receipt ids + observation node ids
    score: float = 0.0
    turns_spent: float = 0.0
    yield_count: float = 0.0
    dismiss_reason: Optional[str] = None
    created_at: str = field(default_factory=_now)
    updated_at: str = field(default_factory=_now)


CANDIDATE_STATES = ("noticed", "triaged", "verifying", "confirmed", "refuted", "saturated")

VALID_OUTCOMES = frozenset({"confirmed", "blocked_waf", "no_signal", "partial_signal", "error"})


@dataclass
class TestRecord:
    """A harness-measured test outcome. outcome and insight MUST come from
    harness code, not LLM assertions (the harness-asserts rule)."""
    asset: str           # endpoint key, e.g. "GET /api/users/123"
    technique: str       # sqli, idor, xss, ssti, ssrf, authz, ...
    outcome: str         # one of VALID_OUTCOMES
    insight: str         # harness-derived: "WAF page signature", "timing 50ms delta"
    receipt_id: str      # link into ReceiptStore for rehydration
    worker: str          # "master" | "subagent:idor:0" | "lead:sqli"
    timestamp: str = field(default_factory=_now)

# Lifecycle aligned 1:1 with planner.WorkStatus. confirmed is terminal;
# refuted/saturated can re-plan back to triaged with a new angle.
_CANDIDATE_LEGAL = {
    "noticed":   {"triaged", "saturated", "refuted"},
    "triaged":   {"verifying", "saturated", "noticed"},
    "verifying": {"confirmed", "refuted", "triaged"},
    "confirmed": set(),
    "refuted":   {"triaged"},
    "saturated": {"triaged"},
}

# sink_type (what a canary proved) → the vuln_class a candidate gets. This is
# the classifier gate: an observation only becomes a candidate once a sink is
# classified, which is what stops the "reflection → assume SSTI" anchor.
_SINK_TO_VULN = {
    "eval": "cmdi", "cmd": "cmdi", "template": "ssti", "sql": "sqli",
    "render": "ssti", "redirect": "ssrf", "file": "lfi", "parse": "injection",
    "reflect": "xss",   # reflection alone → xss candidate (needs browser oracle)
}


_DEFAULT_TAXONOMY = frozenset({
    "idor", "authz", "injection", "authn", "ssrf",
    "mass_assignment", "business_logic", "file_upload", "xss", "csrf",
})


class CandidateTransitionError(RuntimeError):
    pass


class WorldModel:
    """All assessment state for one engagement, shared by master + sub-agents."""

    MAX_ENDPOINTS = 100
    MAX_FAILED_ATTEMPTS = 50
    MAX_TECHNOLOGIES = 30
    # Graph caps (anti-explosion); sink/artifact/identity nodes are eviction-exempt.
    MAX_NODES = 400
    MAX_EDGES = 800
    MAX_CANDIDATES = 80
    MAX_RECEIPTS = 200
    MAX_RECEIPT_BODY = 2000
    _EVICT_EXEMPT_KINDS = {"sink", "artifact", "identity"}
    BACKUP_COUNT = 3
    SESSION_KEY = "world_model"
    # ponytail: compact earlier to keep context lean. 50K leaves headroom for
    # tools (~15K) + system (~3K) + response.
    TOKEN_THRESHOLD = 50_000

    def __init__(self, session=None, target: str = "", goal: str = ""):
        self.session = session
        self._lock = threading.RLock()

        # Identity
        self.session_id = ""
        self.target = target
        self.goal = goal
        self.scope: List[str] = []

        # Progress
        self.current_phase = "recon"  # recon | exploit | report
        self.current_goal = ""

        # Knowledge (facts are confidence-scored; lists are append-only deduped)
        self.facts: Dict[str, Fact] = {}
        self.endpoints: List[str] = []
        self.technologies: List[str] = []
        self.credentials: List[str] = []

        # Findings
        self.vulns_confirmed: List[Dict] = []
        self.vulns_dismissed: List[str] = []

        # Negative knowledge
        self.failed_approaches: Set[str] = set()   # sha256 hashes of endpoint:payload
        self.failed_attempts: List[str] = []       # human-readable failures
        self.tested_techniques: Set[str] = set()   # "endpoint:technique" pairs
        self.test_ledger: List[TestRecord] = []
        self.completed_tasks: List[str] = []

        # Sub-agent coordination
        self.pending_tasks: List[Dict] = []
        self.flags_for_review: List[str] = []

        # Compaction summary (was a separate session key; now lives here)
        self.summary = ""

        # Metadata
        self.last_action = ""
        self.last_receipt = ""
        self.last_updated = ""
        self.endpoints_archived = 0

        self._max_facts = 200
        self._max_completed = 50
        self._compaction_disabled = False

        # ── Typed observation graph (additive) ──
        self.nodes: Dict[str, Node] = {}
        self.edges: Dict[str, Edge] = {}
        self.candidates: Dict[str, Candidate] = {}
        self.receipts: Dict[str, Dict] = {}      # cap-and-hashed receipt summaries (persisted)
        self._out: Dict[str, List[str]] = {}     # adjacency src → edge ids (rebuilt on load)
        self._in: Dict[str, List[str]] = {}      # adjacency dst → edge ids

        self._endpoint_set: Set[str] = set()
        self._vuln_keys: Set[str] = set()
        self._active_subagents = 0

        if target and not self.scope:
            self.scope = [target]

    # ── Facts (ex-StructuredContext) ─────────────────────────────────────

    def add_fact(self, category: str, key: str, value: str,
                 confidence: float = 0.5, source_tool: str = "") -> bool:
        """Add or update a fact. Returns True if new or upgraded."""
        with self._lock:
            fkey = f"{category}:{key}"
            existing = self.facts.get(fkey)
            if existing and existing.confidence >= confidence:
                return False
            self.facts[fkey] = Fact(category=category, key=key, value=value,
                                    confidence=confidence, source_tool=source_tool)
            # ponytail: evict lowest-confidence facts if over limit
            if len(self.facts) > self._max_facts:
                worst = min(self.facts, key=lambda k: self.facts[k].confidence)
                del self.facts[worst]
            # Keep the canonical endpoints list in step with endpoint facts
            if category == "endpoint":
                self.add_endpoint(key, source="fact")
            # Mirror into the typed graph (additive). Leads become observations,
            # NOT candidates — promotion is classifier-gated (classify_sink).
            if category == "technology":
                self._add_node("technology", key, value, confidence=confidence, source=source_tool)
            elif category == "lead":
                self.observe(value, source=source_tool, confidence=confidence)
            elif category in ("auth", "credential"):
                self._add_node("identity", key, value, confidence=confidence, source=source_tool)
            return True

    # ── Negative knowledge / coverage ────────────────────────────────────

    def mark_failed(self, endpoint: str, payload: str, technique: str = "") -> None:
        """Record a failed approach so it's not retried."""
        h = hashlib.sha256(f"{endpoint}:{payload}".encode()).hexdigest()[:16]
        with self._lock:
            self.failed_approaches.add(h)
            if technique:
                self.tested_techniques.add(f"{endpoint}:{technique}")

    def was_tried(self, endpoint: str, payload: str) -> bool:
        h = hashlib.sha256(f"{endpoint}:{payload}".encode()).hexdigest()[:16]
        return h in self.failed_approaches

    def mark_task_done(self, task: str) -> None:
        with self._lock:
            if task not in self.completed_tasks:
                self.completed_tasks.append(task)
                if len(self.completed_tasks) > self._max_completed:
                    self.completed_tasks = self.completed_tasks[-self._max_completed:]

    # ── TestLedger — structured test memory ──────────────────────────────

    def add_test_record(self, asset: str, technique: str, outcome: str,
                        insight: str = "", receipt_id: str = "",
                        worker: str = "master") -> TestRecord:
        """Record a harness-measured test outcome. Validates outcome strictly."""
        if outcome not in VALID_OUTCOMES:
            raise ValueError(f"Invalid outcome {outcome!r}, must be one of {VALID_OUTCOMES}")
        with self._lock:
            rec = TestRecord(asset=asset, technique=technique, outcome=outcome,
                             insight=insight, receipt_id=receipt_id, worker=worker)
            self.test_ledger.append(rec)
            # Backward compat: also populate the flat set (other code reads it)
            self.tested_techniques.add(f"{asset}:{technique}")
            return rec

    def stagnant_directions(self) -> List[str]:
        """Technique/endpoint pairs attempted >=3 times with no confirmed."""
        from collections import Counter
        tried, won = Counter(), set()
        for r in self.test_ledger:
            fp = f"{r.asset}:{r.technique}"
            tried[fp] += 1
            if r.outcome == "confirmed":
                won.add(fp)
        return [fp for fp, n in tried.items() if n >= 3 and fp not in won]

    def render_test_coverage(self, taxonomy: set = None, max_chars: int = 800) -> str:
        """Render ledger as compressed coverage block for LLM injection.

        Rules:
        - Coverage tails: "12 of 12 tested (33 untested)" — never bare universal claims
        - Confirmed evicts: insights derive ONLY from non-confirmed records;
          confirmed shown as EXCEPTION
        - UNTESTED explicit for taxonomy items with 0 records
        """
        taxonomy = taxonomy or _DEFAULT_TAXONOMY
        if not self.test_ledger:
            untested = sorted(taxonomy)
            if untested:
                return "## Test Coverage (0 endpoints)\nUNTESTED: " + ", ".join(untested)
            return ""

        total_endpoints = max(len(self.endpoints), len({r.asset for r in self.test_ledger}))
        tested_assets = {r.asset for r in self.test_ledger}

        # Group by technique
        by_tech: Dict[str, List[TestRecord]] = {}
        for r in self.test_ledger:
            by_tech.setdefault(r.technique, []).append(r)

        lines = [f"## Test Coverage ({len(tested_assets)}/{total_endpoints} endpoints)"]

        for tech in sorted(by_tech):
            records = by_tech[tech]
            confirmed = [r for r in records if r.outcome == "confirmed"]
            non_confirmed = [r for r in records if r.outcome != "confirmed"]
            tested_count = len({r.asset for r in records})
            untested_count = total_endpoints - tested_count

            # Build insight from non-confirmed records only (confirmed eviction rule)
            insights = [r.insight for r in non_confirmed if r.insight]
            seen: Set[str] = set()
            unique_insights: List[str] = []
            for ins in insights:
                if ins not in seen:
                    seen.add(ins)
                    unique_insights.append(ins)

            parts = [f"- {tech}: {tested_count}/{total_endpoints}."]
            if unique_insights:
                parts.append(f"{tested_count} of {tested_count} tested: {'; '.join(unique_insights[:3])}")
                if untested_count > 0:
                    parts.append(f"({untested_count} untested)")

            for c in confirmed:
                parts.append(f"EXCEPTION: {c.asset} ({c.receipt_id} CONFIRMED)")

            lines.append(" ".join(parts))

        # UNTESTED classes
        tested_techs = set(by_tech.keys())
        for cls in sorted(taxonomy - tested_techs):
            lines.append(f"- {cls}: 0/{total_endpoints} UNTESTED")

        return "\n".join(lines)

    def _detect_patterns(self) -> List[str]:
        """Detect attack surface patterns from the ledger. ~30 lines."""
        patterns = []
        import re as _re

        # Numeric ID endpoints → IDOR surface
        numeric_eps = [ep for ep in self.endpoints if _re.search(r'/\d+', ep)]
        if len(numeric_eps) >= 3:
            patterns.append(f"IDOR enumeration surface: {len(numeric_eps)} endpoints with numeric IDs")

        # User-data endpoints → access control surface
        _user_kw = {"user", "account", "profile", "admin", "org", "tenant"}
        user_eps = [ep for ep in self.endpoints if any(k in ep.lower() for k in _user_kw)]
        if len(user_eps) >= 2:
            patterns.append(f"Access control surface: {len(user_eps)} user-data endpoints")

        # WAF blocks across endpoints
        waf_records = [r for r in self.test_ledger if r.outcome == "blocked_waf"]
        if len(waf_records) >= 3:
            waf_eps = {r.asset for r in waf_records}
            patterns.append(f"WAF present on {len(waf_eps)} endpoints — adapt payloads, don't retry")

        # Hunt-the-exception: uniform no_signal + <50% coverage
        by_tech_insight: Dict[str, List[TestRecord]] = {}
        for r in self.test_ledger:
            if r.outcome == "no_signal" and r.insight:
                by_tech_insight.setdefault(f"{r.technique}:{r.insight}", []).append(r)
        total = max(len(self.endpoints), 1)
        for key, recs in by_tech_insight.items():
            if len(recs) >= 5 and len(recs) / total < 0.5:
                tested_assets = {r.asset for r in recs}
                untested = [ep for ep in self.endpoints if ep not in tested_assets]
                if untested:
                    tech = key.split(":")[0]
                    patterns.append(
                        f"Uniform {tech} enforcement on {len(recs)}/{total} tested — "
                        f"hunt the exception: {', '.join(untested[:5])}")

        return patterns

    # ── Shared state writes (ex-ContextManager) ──────────────────────────

    def _is_in_scope(self, url_or_endpoint: str) -> bool:
        if not self.scope:
            return True
        # ponytail: path-only endpoints (e.g., "GET /api/users") are always in-scope
        if not url_or_endpoint.startswith(("http://", "https://")):
            return True
        target = self.target.lower()
        check = url_or_endpoint.lower()
        if target and target in check:
            return True
        return any(allowed.lower() in check for allowed in self.scope)

    def add_endpoint(self, endpoint: str, source: str = "master") -> bool:
        with self._lock:
            if not self._is_in_scope(endpoint):
                log.warning(f"[{source}] Rejected out-of-scope: {endpoint}")
                return False
            if endpoint in self._endpoint_set:
                return False
            self._endpoint_set.add(endpoint)
            self.endpoints.append(endpoint)
            if len(self.endpoints) > self.MAX_ENDPOINTS:
                self._compact_endpoints()
            self._add_node("endpoint", endpoint, source=source)  # mirror into graph
            return True

    def add_endpoints(self, endpoints: List[str], source: str = "master") -> int:
        return sum(1 for ep in endpoints if self.add_endpoint(ep, source))

    def add_vuln(self, vuln: Dict, source: str = "master") -> bool:
        with self._lock:
            key = f"{vuln.get('endpoint', '')}:{vuln.get('type', '')}"
            if key in self._vuln_keys:
                log.info(f"[{source}] Duplicate vuln skipped: {key}")
                return False
            self._vuln_keys.add(key)
            self.vulns_confirmed.append(vuln)
            log.info(f"[{source}] Vuln added: {key}")
            # Mirror into the graph as a confirmed candidate. Guard against the
            # re-entry from transition_candidate(confirmed), which calls add_vuln
            # with source="candidate" purely to sync this legacy list.
            if source != "candidate":
                ep = vuln.get("endpoint", "") or vuln.get("type", "") or key
                node = self._add_node("endpoint", ep, source=source)
                cid = self.add_candidate(
                    vuln.get("type", "") or "unknown", node,
                    claim=vuln.get("title", ""),
                    severity_estimate=vuln.get("severity", "info"), source=source)
                c = self.candidates.get(cid)
                if c:
                    c.state = "confirmed"  # legacy intake is already proven
            return True

    def add_technology(self, tech: str) -> bool:
        with self._lock:
            if tech in self.technologies:
                return False
            self.technologies.append(tech)
            if len(self.technologies) > self.MAX_TECHNOLOGIES:
                self.technologies = self.technologies[-self.MAX_TECHNOLOGIES:]
            return True

    def add_failed_attempt(self, attempt: str):
        with self._lock:
            self.failed_attempts.append(attempt)
            if len(self.failed_attempts) > self.MAX_FAILED_ATTEMPTS:
                self.failed_attempts = self.failed_attempts[-self.MAX_FAILED_ATTEMPTS:]

    def clear_findings(self) -> int:
        """Purge findings state in the live model (vulns + vulnerability facts).
        Paired with session.clear(['findings']) so disk and memory agree."""
        with self._lock:
            n = len(self.vulns_confirmed) + len(self.vulns_dismissed)
            self.vulns_confirmed = []
            self.vulns_dismissed = []
            doomed = [k for k in self.facts if k.startswith("vulnerability:")]
            for k in doomed:
                del self.facts[k]
            self._vuln_keys = set()
            return n + len(doomed)

    def flag_for_review(self, question: str, source: str = "subagent"):
        with self._lock:
            self.flags_for_review.append(f"[{source}] {question}")

    def set_phase(self, phase: str, goal: str = ""):
        with self._lock:
            self.current_phase = phase
            if goal:
                self.current_goal = goal

    def set_last_action(self, action: str, receipt: str = ""):
        with self._lock:
            self.last_action = action
            if receipt:
                self.last_receipt = receipt

    def _compact_endpoints(self):
        """Archive old endpoints, keep recent."""
        keep = self.MAX_ENDPOINTS // 2
        archived = self.endpoints[:-keep]
        self.endpoints = self.endpoints[-keep:]
        self.endpoints_archived += len(archived)
        if self.session:
            try:
                existing = self.session.memory_read("endpoints_archive") or "[]"
                existing_list = json.loads(existing) if isinstance(existing, str) else existing
                existing_list.extend(archived)
                self.session.memory_write("endpoints_archive", json.dumps(existing_list))
            except Exception:
                pass
        log.info(f"Archived {len(archived)} endpoints")

    # ── Sub-agent coordination ───────────────────────────────────────────

    def register_subagent(self, task_id: str, task_name: str):
        with self._lock:
            self._active_subagents += 1
            self.pending_tasks.append({
                "id": task_id, "name": task_name,
                "status": "running", "started": datetime.now().isoformat()
            })

    def complete_subagent(self, task_id: str, status: str = "completed"):
        with self._lock:
            self._active_subagents = max(0, self._active_subagents - 1)
            for t in self.pending_tasks:
                if t.get("id") == task_id:
                    t["status"] = status
                    t["finished"] = datetime.now().isoformat()

    def has_active_subagents(self) -> bool:
        return self._active_subagents > 0

    def get_known_state_summary(self) -> Dict:
        """Quick read for sub-agents — no lock needed, stale is OK."""
        return {
            "endpoints": set(self.endpoints),
            "vulns": {f"{v.get('endpoint', '')}:{v.get('type', '')}" for v in self.vulns_confirmed},
            "technologies": set(self.technologies),
            "failed": set(self.failed_attempts),
        }

    # ── Typed observation graph ──────────────────────────────────────────

    @staticmethod
    def _mk_id(prefix: str, *parts: str) -> str:
        h = hashlib.sha256("|".join(parts).encode()).hexdigest()[:12]
        return f"{prefix}_{h}"

    def _add_node(self, kind: str, key: str, label: str = "",
                  attrs: Optional[Dict] = None, confidence: float = 0.5,
                  source: str = "") -> str:
        """Insert or update a node (dedup by kind+key). Returns node id."""
        with self._lock:
            nid = self._mk_id("n", kind, key)
            cur = self.nodes.get(nid)
            if cur is None:
                self.nodes[nid] = Node(id=nid, kind=kind, key=key, label=label or key,
                                       attrs=attrs or {}, confidence=confidence, source=source)
                self._evict_nodes()
            else:
                if label:
                    cur.label = label
                if attrs:
                    cur.attrs.update(attrs)
                cur.confidence = max(cur.confidence, confidence)
                cur.updated_at = _now()
            return nid

    def add_edge(self, src: str, dst: str, kind: str,
                 attrs: Optional[Dict] = None, confidence: float = 0.5) -> Optional[str]:
        with self._lock:
            if src not in self.nodes or dst not in self.nodes:
                return None
            eid = self._mk_id("e", src, kind, dst)
            cur = self.edges.get(eid)
            if cur is None:
                self.edges[eid] = Edge(id=eid, src=src, dst=dst, kind=kind,
                                       attrs=attrs or {}, confidence=confidence)
                self._out.setdefault(src, []).append(eid)
                self._in.setdefault(dst, []).append(eid)
                self._evict_edges()
            else:
                if attrs:
                    cur.attrs.update(attrs)
                cur.confidence = max(cur.confidence, confidence)
            return eid

    def observe(self, text: str, receipt_id: str = "", source: str = "",
                confidence: float = 0.4) -> str:
        """Zero-ceremony intake: record a raw suspicion/anomaly. Observations
        are NEVER auto-promoted to candidates — that gate is classify_sink()."""
        key = hashlib.sha256(text.encode()).hexdigest()[:16]
        nid = self._add_node("observation", key, label=text[:160],
                             attrs={"receipt_id": receipt_id}, confidence=confidence,
                             source=source)
        return nid

    def add_input(self, endpoint: str, param: str, location: str = "query",
                  source: str = "") -> str:
        ep_node = self._add_node("endpoint", endpoint, source=source)
        in_node = self._add_node("input", f"{endpoint}#{param}@{location}",
                                 label=f"{param} ({location}) on {endpoint}",
                                 attrs={"param": param, "location": location}, source=source)
        self.add_edge(ep_node, in_node, "has_input")
        return in_node

    def classify_sink(self, endpoint: str, param: str, sink_type: str,
                      proof: str = "", confidence: float = 0.8,
                      location: str = "query", source: str = "",
                      confirmed: bool = False, receipt_id: str = "") -> str:
        """Record a CLASSIFIED behavior and promote a correctly-typed candidate.
        This is the classifier gate (Decision 3): a candidate only exists once a
        sink is classified, so 'reflection' never becomes an SSTI candidate by
        default — it becomes whatever the probe actually proved.

        confirmed=True advances the candidate through the guarded lifecycle to
        'confirmed' with the proof attached (used when the probe is a
        deterministic oracle: {{7*7}}→49, SQL error, cmdi echo)."""
        in_node = self.add_input(endpoint, param, location, source=source)
        sink_node = self._add_node("sink", f"{endpoint}#{param}:{sink_type}",
                                   label=f"{sink_type} sink on {endpoint} via {param}",
                                   attrs={"sink_type": sink_type, "proof": proof[:300]},
                                   confidence=confidence, source=source)
        self.add_edge(in_node, sink_node, "flows_to",
                      attrs={"transform": sink_type}, confidence=confidence)
        vuln_class = _SINK_TO_VULN.get(sink_type, "injection")
        cid = self.add_candidate(
            vuln_class, sink_node,
            claim=f"{sink_type} sink reachable via {param} on {endpoint}",
            severity_estimate="high", source=source,
            verification={"method": "in_band_diff", "marker": proof[:80]})
        if receipt_id:
            self.attach_evidence(cid, receipt_id)
        if confirmed:
            for st in ("triaged", "verifying", "confirmed"):
                try:
                    self.transition_candidate(cid, st, why="canary oracle")
                except CandidateTransitionError:
                    break
        return sink_node

    def add_candidate(self, vuln_class: str, target_node: str, claim: str = "",
                      severity_estimate: str = "info",
                      verification: Optional[Dict] = None, source: str = "") -> str:
        """Create or refresh a candidate (dedup by target_node+vuln_class)."""
        with self._lock:
            cid = self._mk_id("c", target_node, vuln_class)
            cur = self.candidates.get(cid)
            if cur is None:
                self.candidates[cid] = Candidate(
                    id=cid, state="noticed", vuln_class=vuln_class,
                    target_node=target_node, claim=claim,
                    severity_estimate=severity_estimate, verification=verification or {})
                self.add_edge(cid, target_node, "exploits") if target_node in self.nodes else None
                self._evict_candidates()
            else:
                if claim:
                    cur.claim = claim
                if verification:
                    cur.verification.update(verification)
                cur.updated_at = _now()
            return cid

    def transition_candidate(self, cid: str, to_state: str, why: str = "") -> Candidate:
        """Guarded lifecycle transition (same discipline as planner.DispatchRegistry)."""
        with self._lock:
            c = self.candidates.get(cid)
            if c is None:
                raise CandidateTransitionError(f"unknown candidate {cid}")
            if to_state == c.state:
                return c  # idempotent re-tick
            if to_state not in _CANDIDATE_LEGAL.get(c.state, set()):
                raise CandidateTransitionError(
                    f"{cid}: {c.state} → {to_state} is illegal")
            c.state = to_state
            c.updated_at = _now()
            # Keep the legacy vuln lists in sync so render()/exports still work.
            if to_state == "confirmed":
                tgt = self.nodes.get(c.target_node)
                ep = (tgt.attrs.get("endpoint") if tgt else "") or (tgt.key if tgt else "")
                self.add_vuln({"endpoint": ep, "type": c.vuln_class,
                               "title": c.claim, "severity": c.severity_estimate},
                              source="candidate")
            return c

    def attach_evidence(self, cid: str, ref: str, refutes: bool = False) -> None:
        with self._lock:
            c = self.candidates.get(cid)
            if c and ref not in c.evidence_refs:
                c.evidence_refs.append(ref)

    def attach_receipt(self, receipt: Dict) -> str:
        """Persist a cap-and-hashed receipt summary (fixes ephemerality).
        Full-fidelity bodies for candidate-linked receipts are a ReceiptStore
        sidecar concern (Decision 2) handled outside this blob."""
        with self._lock:
            rid = receipt.get("id") or self._mk_id("r", receipt.get("url", ""),
                                                    str(receipt.get("status", "")))
            body = str(receipt.get("response_body", receipt.get("body", "")) or "")
            self.receipts[rid] = {
                "id": rid, "method": receipt.get("method", ""),
                "url": receipt.get("url", ""), "status": receipt.get("status", 0),
                "excerpt": body[:self.MAX_RECEIPT_BODY],
                "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
                "tool_name": receipt.get("tool_name", ""), "timestamp": _now(),
            }
            if len(self.receipts) > self.MAX_RECEIPTS:
                for k in list(self.receipts)[:len(self.receipts) - self.MAX_RECEIPTS]:
                    del self.receipts[k]
            return rid

    # ── Graph queries (chaining is a traversal, not a feature) ────────────

    def neighbors(self, node_id: str, kind: Optional[str] = None,
                  direction: str = "out") -> List[str]:
        ids = self._out.get(node_id, []) if direction == "out" else self._in.get(node_id, [])
        out = []
        for eid in ids:
            e = self.edges.get(eid)
            if not e or (kind and e.kind != kind):
                continue
            out.append(e.dst if direction == "out" else e.src)
        return out

    def find_chains(self, max_depth: int = 4) -> List[List[str]]:
        """Paths from a controllable input/artifact to a sink, following
        controls/flows_to edges. Each path is a potential vuln chain — the
        planner reads these; there is no dedicated chainer."""
        chain_edges = {"controls", "flows_to"}
        sinks = {n.id for n in self.nodes.values() if n.kind == "sink"}
        starts = [n.id for n in self.nodes.values() if n.kind in ("input", "artifact")]
        paths: List[List[str]] = []
        for start in starts:
            stack = [(start, [start])]
            while stack:
                cur, path = stack.pop()
                if len(path) > max_depth:
                    continue
                for eid in self._out.get(cur, []):
                    e = self.edges.get(eid)
                    if not e or e.kind not in chain_edges or e.dst in path:
                        continue
                    npath = path + [e.dst]
                    if e.dst in sinks and len(npath) >= 2:
                        paths.append(npath)
                    stack.append((e.dst, npath))
        return paths

    # ── Eviction (bounded; anti-explosion) ────────────────────────────────

    def _evict_nodes(self) -> None:
        if len(self.nodes) <= self.MAX_NODES:
            return
        victims = sorted(
            (n for n in self.nodes.values() if n.kind not in self._EVICT_EXEMPT_KINDS),
            key=lambda n: n.confidence)
        for n in victims[:len(self.nodes) - self.MAX_NODES]:
            self.nodes.pop(n.id, None)

    def _evict_edges(self) -> None:
        if len(self.edges) <= self.MAX_EDGES:
            return
        for eid in list(self.edges)[:len(self.edges) - self.MAX_EDGES]:
            e = self.edges.pop(eid, None)
            if e:
                if eid in self._out.get(e.src, []):
                    self._out[e.src].remove(eid)
                if eid in self._in.get(e.dst, []):
                    self._in[e.dst].remove(eid)

    def _evict_candidates(self) -> None:
        if len(self.candidates) <= self.MAX_CANDIDATES:
            return
        victims = sorted(
            (c for c in self.candidates.values() if c.state != "confirmed"),
            key=lambda c: c.score)
        for c in victims[:len(self.candidates) - self.MAX_CANDIDATES]:
            self.candidates.pop(c.id, None)

    def _rebuild_adjacency(self) -> None:
        self._out, self._in = {}, {}
        for e in self.edges.values():
            self._out.setdefault(e.src, []).append(e.id)
            self._in.setdefault(e.dst, []).append(e.id)

    # ── Projections ──────────────────────────────────────────────────────

    def render(self, max_chars: int = 6000) -> str:
        """Token-budgeted block for LLM injection (critical info first)."""
        with self._lock:
            sections: List[str] = []
            budget = max_chars

            if self.summary:
                cont = f"## Session Continuation\n{self.summary}"
                sections.append(cont)
                budget -= len(cont)

            header = (f"## Assessment Context\nTarget: {self.target}\n"
                      f"Goal: {self.goal}\nPhase: {self.current_phase}")
            sections.append(header)
            budget -= len(header)

            high_cats = {"vulnerability", "auth", "credential", "confirmed"}
            high_facts = sorted(
                [f for f in self.facts.values() if f.category in high_cats],
                key=lambda f: -f.confidence)
            if high_facts:
                lines = ["### Critical Findings"]
                for f in high_facts[:20]:
                    line = f"- [{f.category}] {f.key}: {f.value} (conf={f.confidence:.1f})"
                    if budget - len(line) < 500:
                        break
                    lines.append(line)
                    budget -= len(line)
                lines.append("DO NOT re-test these. They are already proven.")
                sections.append("\n".join(lines))

            other_facts = sorted(
                [f for f in self.facts.values() if f.category not in high_cats],
                key=lambda f: -f.confidence)
            if other_facts:
                lines = ["### Discovered Intelligence"]
                for f in other_facts[:30]:
                    line = f"- [{f.category}] {f.key}: {f.value}"
                    if budget - len(line) < 300:
                        break
                    lines.append(line)
                    budget -= len(line)
                sections.append("\n".join(lines))

            if self.completed_tasks:
                done = "\n".join(f"- {t}" for t in self.completed_tasks[-15:])
                block = f"### Completed ({len(self.completed_tasks)} tasks)\n{done}"
                if budget - len(block) > 200:
                    sections.append(block)
                    budget -= len(block)

            # Structured test coverage (TestLedger replaces flat tested_techniques dump)
            coverage = self.render_test_coverage()
            if coverage and budget - len(coverage) > 0:
                sections.append(coverage)
                budget -= len(coverage)

            # Attack surface patterns
            patterns = self._detect_patterns()
            if patterns:
                pat_block = "### Patterns\n" + "\n".join(f"- {p}" for p in patterns)
                if budget - len(pat_block) > 0:
                    sections.append(pat_block)
                    budget -= len(pat_block)

            if self.flags_for_review:
                flags = "\n".join(f"- {f}" for f in self.flags_for_review[-5:])
                sections.append(f"## Needs Review\n{flags}")

            return "\n\n".join(sections)

    def render_graph_md(self, max_chars: int = 1800) -> str:
        """MD projection of the candidate ledger + available chains — the
        actionable view injected into the LLM turn. Store structured, show MD."""
        with self._lock:
            if not self.candidates and not self.nodes:
                return ""
            lines: List[str] = []
            confirmed = [c for c in self.candidates.values() if c.state == "confirmed"]
            pending = [c for c in self.candidates.values()
                       if c.state in ("noticed", "triaged", "verifying")]
            if confirmed:
                lines.append(f"### Confirmed findings ({len(confirmed)}) — "
                             "do NOT re-prove; CHAIN from these")
                for c in confirmed[:10]:
                    tgt = self.nodes.get(c.target_node)
                    where = tgt.label if tgt else c.target_node
                    lines.append(f"- [{c.severity_estimate}] {c.vuln_class}: {c.claim or where}")
            if pending:
                lines.append(f"### Candidates to verify ({len(pending)}) — "
                             "highest-signal first")
                for c in sorted(pending, key=lambda c: -c.score)[:10]:
                    tgt = self.nodes.get(c.target_node)
                    where = tgt.label if tgt else c.target_node
                    method = c.verification.get("method", "pick an oracle")
                    lines.append(f"- [{c.state}] {c.vuln_class} @ {where} — verify via {method}")
            chains = self.find_chains()
            if chains:
                lines.append(f"### Chains available ({len(chains)}) — a controllable "
                             "input reaches a sink; assemble + verify")
                for path in chains[:5]:
                    labels = [self.nodes[n].label for n in path if n in self.nodes]
                    lines.append("- " + " → ".join(labels))
            return "\n".join(lines)[:max_chars]

    def build_context_for_llm(self) -> str:
        """Compact state block used when messages are reset after compaction."""
        with self._lock:
            return self.render(max_chars=6000)

    def build_context_for_subagent(self, task_objective: str) -> str:
        """Lighter context for sub-agents."""
        with self._lock:
            return f"""## Session State
Target: {self.target}
Phase: {self.current_phase}
Known endpoints: {len(self.endpoints)}
Vulns found: {len(self.vulns_confirmed)}
Technologies: {', '.join(self.technologies[:10]) or 'unknown'}

## Your Task
{task_objective}

DON'T re-discover what's known. Build on existing findings."""

    # ── Token budgeting + compaction ─────────────────────────────────────

    @staticmethod
    def estimate_tokens(system: str, messages: list, tools: list) -> int:
        """Rough token estimate BEFORE an LLM call.

        ponytail: caps per-message content at 2000 chars so transient skill
        injections (~35K) don't falsely trigger compaction every 3 iters.
        """
        tools_text = json.dumps(tools, default=str)
        msgs_text = ""
        for m in messages:
            content = m.get("content", "")
            if isinstance(content, list):
                for block in content:
                    if isinstance(block, dict):
                        t = block.get("text") or block.get("content") or ""
                        msgs_text += str(t)[:2000]
            else:
                msgs_text += str(content)[:2000]
        return (len(system) + len(msgs_text) + len(tools_text)) // 3

    def should_compact(self, current_tokens: int) -> bool:
        if self.has_active_subagents():
            return False
        if self._compaction_disabled:
            return False
        return current_tokens > self.TOKEN_THRESHOLD

    async def compact(self, llm, messages: list) -> str:
        """Summarize recent conversation; structured state survives untouched."""
        with self._lock:
            if self.has_active_subagents():
                log.warning("Cannot compact — sub-agents active")
                return self.summary
            state_json = json.dumps(self.to_dict(), default=str)[:8000]

        log.info(f"Compacting {len(messages)} messages")
        recent = self._format_messages_for_summary(messages[-15:])
        prompt = f"""Summarize this pentest session for continuation (MAX 200 words).

State (preserved separately, don't repeat):
{state_json}

Recent conversation:
{recent}

Include: 1) What's completed 2) What's in progress 3) Next steps
DO NOT list endpoints/vulns — they're in state."""

        try:
            response = await self._call_llm_for_summary(llm, prompt)
            self.summary = response
            self._compaction_disabled = False
            self.save()
            return self.summary
        except Exception as e:
            log.error(f"Compaction failed: {e}")
            self._compaction_disabled = True  # don't retry — avoid infinite loop
            self.summary = "Session continued. Check state for findings."
            return self.summary

    def _format_messages_for_summary(self, messages: list) -> str:
        lines = []
        for m in messages:
            role = m.get("role", "?")
            content = m.get("content", "")
            if isinstance(content, list):
                parts = []
                for block in content:
                    if isinstance(block, dict):
                        if block.get("type") == "text":
                            parts.append(block.get("text", "")[:200])
                        elif block.get("type") == "tool_result":
                            parts.append(f"[tool_result: {len(str(block.get('content', '')))} chars]")
                        elif block.get("type") == "tool_use":
                            parts.append(f"[tool: {block.get('name', '?')}]")
                content = " ".join(parts)
            if len(content) > 300:
                content = content[:300] + "..."
            lines.append(f"{role}: {content}")
        return "\n".join(lines)

    async def _call_llm_for_summary(self, llm, prompt: str) -> str:
        # ponytail: use llm._invoke with proper signature, not raw body dict
        response = await asyncio.to_thread(
            llm._invoke,
            messages=[{"role": "user", "content": prompt}],
            system="Output only the summary, no preamble.",
            max_tokens=1024
        )
        content = response.get("content", [])
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                return block.get("text", "")
        return str(content)

    # ── Persistence ──────────────────────────────────────────────────────

    def to_dict(self) -> dict:
        return {
            "version": 2,
            "session_id": self.session_id,
            "target": self.target,
            "goal": self.goal,
            "scope": self.scope,
            "current_phase": self.current_phase,
            "current_goal": self.current_goal,
            "facts": {k: {"category": f.category, "key": f.key, "value": f.value,
                          "confidence": f.confidence, "source_tool": f.source_tool,
                          "timestamp": f.timestamp}
                      for k, f in self.facts.items()},
            "endpoints": self.endpoints,
            "technologies": self.technologies,
            "credentials": self.credentials,
            "vulns_confirmed": self.vulns_confirmed,
            "vulns_dismissed": self.vulns_dismissed,
            "failed_approaches": list(self.failed_approaches),
            "failed_attempts": self.failed_attempts,
            "tested_techniques": list(self.tested_techniques),
            "test_ledger": [asdict(r) for r in self.test_ledger],
            "completed_tasks": self.completed_tasks,
            "pending_tasks": self.pending_tasks,
            "flags_for_review": self.flags_for_review,
            "summary": self.summary,
            "last_action": self.last_action,
            "last_receipt": self.last_receipt,
            "last_updated": self.last_updated,
            "endpoints_archived": self.endpoints_archived,
            # Typed observation graph
            "nodes": {nid: asdict(n) for nid, n in self.nodes.items()},
            "edges": {eid: asdict(e) for eid, e in self.edges.items()},
            "candidates": {cid: asdict(c) for cid, c in self.candidates.items()},
            "receipts": self.receipts,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "WorldModel":
        w = cls(
            target=d.get("target", ""),
            goal=d.get("goal", ""),
        )
        w.session_id = d.get("session_id", "")
        w.scope = d.get("scope", []) or ([w.target] if w.target else [])
        w.current_phase = d.get("current_phase", d.get("phase", "recon"))
        w.current_goal = d.get("current_goal", "")
        for k, fd in d.get("facts", {}).items():
            w.facts[k] = Fact(**fd)
        w.endpoints = d.get("endpoints", [])
        w.technologies = d.get("technologies", [])
        w.credentials = d.get("credentials", [])
        w.vulns_confirmed = d.get("vulns_confirmed", [])
        w.vulns_dismissed = d.get("vulns_dismissed", [])
        w.failed_approaches = set(d.get("failed_approaches", []))
        w.failed_attempts = d.get("failed_attempts", [])
        w.tested_techniques = set(d.get("tested_techniques", []))
        for rd in d.get("test_ledger", []):
            try:
                w.test_ledger.append(TestRecord(**rd))
            except TypeError:
                pass  # skip malformed records from older formats
        w.completed_tasks = d.get("completed_tasks", [])
        w.pending_tasks = d.get("pending_tasks", [])
        w.flags_for_review = d.get("flags_for_review", [])
        w.summary = d.get("summary", "")
        w.last_action = d.get("last_action", "")
        w.last_receipt = d.get("last_receipt", "")
        w.last_updated = d.get("last_updated", "")
        w.endpoints_archived = d.get("endpoints_archived", 0)
        # Typed observation graph (v2). Older blobs have none → migrate below.
        for nid, nd in d.get("nodes", {}).items():
            try:
                w.nodes[nid] = Node(**nd)
            except TypeError:
                pass
        for eid, ed in d.get("edges", {}).items():
            try:
                w.edges[eid] = Edge(**ed)
            except TypeError:
                pass
        for cid, cd in d.get("candidates", {}).items():
            try:
                w.candidates[cid] = Candidate(**cd)
            except TypeError:
                pass
        w.receipts = d.get("receipts", {}) or {}
        w._rebuild_adjacency()
        w._rebuild_dedup_sets()
        if not w.nodes and (w.endpoints or w.vulns_confirmed or w.facts):
            w._migrate_legacy_to_graph()
        return w

    def _migrate_legacy_to_graph(self) -> None:
        """Backfill the typed graph from legacy fields (v1 blobs / migrated
        StructuredContext). Idempotent: dedup keys mean re-running is a no-op."""
        for ep in list(self.endpoints):
            self._add_node("endpoint", ep, source="migration")
        for f in list(self.facts.values()):
            if f.category == "technology":
                self._add_node("technology", f.key, f.value, source="migration")
            elif f.category == "lead":
                self.observe(f.value, source="migration", confidence=f.confidence)
            elif f.category in ("auth", "credential"):
                self._add_node("identity", f.key, f.value, source="migration")
        for v in list(self.vulns_confirmed):
            ep = v.get("endpoint", "") or v.get("type", "") or "unknown"
            node = self._add_node("endpoint", ep, source="migration")
            cid = self.add_candidate(v.get("type", "") or "unknown", node,
                                     claim=v.get("title", ""),
                                     severity_estimate=v.get("severity", "info"),
                                     source="migration")
            c = self.candidates.get(cid)
            if c:
                c.state = "confirmed"

    def _rebuild_dedup_sets(self):
        with self._lock:
            self._endpoint_set = set(self.endpoints)
            self._vuln_keys = {
                f"{v.get('endpoint', '')}:{v.get('type', '')}"
                for v in self.vulns_confirmed
            }

    def _write_blob(self, session) -> None:
        session.memory_write(self.SESSION_KEY, json.dumps(self.to_dict(), default=str))

    def save(self):
        """Save canonical key with rolling backups. No-op without a session."""
        if not self.session:
            return
        with self._lock:
            self.last_updated = datetime.now().isoformat()
            session = self.session
            # Rotate backups: v2→v3, v1→v2, current→v1
            for i in range(self.BACKUP_COUNT - 1, 0, -1):
                try:
                    old_data = session.memory_read(f"{self.SESSION_KEY}_v{i}")
                    if old_data:
                        session.memory_write(f"{self.SESSION_KEY}_v{i+1}", old_data)
                except Exception:
                    pass
            try:
                current = session.memory_read(self.SESSION_KEY)
                if current:
                    session.memory_write(f"{self.SESSION_KEY}_v1", current)
            except Exception:
                pass
            self._write_blob(session)

    def save_to_session(self, session) -> None:
        """Persist to a specific session's memory (no backups — cheap sync path)."""
        try:
            self._write_blob(session)
        except Exception:
            pass

    @classmethod
    def load_from_session(cls, session) -> Optional["WorldModel"]:
        """Load canonical state, migrating legacy StructuredContext/StructuredState
        keys on first encounter. Returns None if nothing exists."""
        try:
            raw = session.memory_read(cls.SESSION_KEY)
            if raw:
                w = cls.from_dict(json.loads(raw) if isinstance(raw, str) else raw)
                w.session = session
                return w
        except Exception:
            pass

        # Legacy migration: context.py (_structured_context) + context_manager.py
        # (structured_state + compaction_summary). Merge both wells.
        try:
            sc_raw = session.memory_read("_structured_context")
            ss_raw = session.memory_read("structured_state")
            summary = session.memory_read("compaction_summary") or ""
            if not sc_raw and not ss_raw:
                return None

            merged: Dict[str, Any] = {}
            if ss_raw:
                ss = json.loads(ss_raw) if isinstance(ss_raw, str) else ss_raw
                merged.update(ss)
                if "phase" in ss:  # StructuredState.phase → current_phase
                    merged.setdefault("current_phase", ss["phase"])
            if sc_raw:
                sc = json.loads(sc_raw) if isinstance(sc_raw, str) else sc_raw
                # StructuredContext wins on conflicts for knowledge fields
                for key in ("target", "goal", "current_phase", "failed_approaches",
                            "tested_techniques", "completed_tasks"):
                    if sc.get(key):
                        merged[key] = sc[key]
                merged_facts = merged.setdefault("facts", {})
                for k, fd in (sc.get("facts") or {}).items():
                    merged_facts.setdefault(k, fd)
            if summary:
                merged["summary"] = summary

            w = cls.from_dict(merged)
            w.session = session
            # Roll forward: canonical key exists from now on
            w.save_to_session(session)
            log.info("Migrated legacy structured state into world_model key")
            return w
        except Exception as e:
            log.debug(f"World model load/migration failed: {e}")
            return None

    def rollback(self, versions_back: int = 1) -> bool:
        """Restore a previous backup version."""
        if not self.session:
            return False
        try:
            backup = self.session.memory_read(f"{self.SESSION_KEY}_v{versions_back}")
            if backup:
                with self._lock:
                    restored = self.from_dict(json.loads(backup))
                    for key, val in restored.__dict__.items():
                        if not key.startswith("_") and key != "session":
                            setattr(self, key, val)
                    self.save()
                    log.info(f"Rolled back to version {versions_back}")
                    return True
        except Exception as e:
            log.error(f"Rollback failed: {e}")
        return False
