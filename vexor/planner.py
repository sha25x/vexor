"""Explicit planner for the exploit phase.

Two-layer design:

1. Deterministic ranking — scores every (endpoint × vuln-category) branch from
   world-model signals: category prior, attack-surface cues (numeric IDs,
   sensitive params, param richness), tech-stack priors, minus tested-already
   penalties and diminishing-yield decay. No LLM involved.

2. LLM scenario proposer — refines ONLY the top branches, cached per branch
   keyset so the in-loop tick never pays a round trip when nothing changed.

Dispatchable work is a FIRST-CLASS concept here, not scattered dicts:

  * DispatchRegistry: one WorkItem per (endpoint × category), one status.
  * Transitions go through transition() which rejects illegal moves — a
    double-dispatch raises at the write site instead of corrupting state.
  * tick() returns Decisions; the agent loop executes, never improvises.
  * assert_invariants() runs in tests and under VEXOR_PLANNER_DEBUG=1.

ponytail: yield attribution is crude — progress since the last tick is credited
to the then-top branch. Upgrade path: tag facts with the active branch at the
tool layer.
"""

import hashlib
import json
import logging
import math
import os
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

log = logging.getLogger("vexor.planner")

_CONTROL_HYPOTHESES_ENABLED = os.environ.get("VEXOR_CONTROL_HYPOTHESES", "1") == "1"

# Outcome-aware penalty map: how much to dampen a branch based on prior test outcome
_OUTCOME_PENALTY = {
    "confirmed": 0.1, "blocked_waf": 0.4, "no_signal": 0.35,
    "partial_signal": 0.75, "error": 0.9,
}


# ── Deterministic priors ──────────────────────────────────────────────────

_CATEGORY_PRIOR = {
    "idor": 0.30,
    "authz": 0.25,
    "broken access control": 0.25,
    "injection": 0.22,
    "sql injection": 0.22,
    "authn": 0.18,
    "authentication": 0.18,
    "ssrf": 0.15,
    "mass_assignment": 0.15,
    "business_logic": 0.12,
    "file_upload": 0.12,
    "xss": 0.08,
    "csrf": 0.06,
}

_SENSITIVE_KEYWORDS = {
    "user", "users", "account", "profile", "admin", "org", "tenant", "team",
    "role", "permission", "file", "upload", "download", "export", "import",
    "redirect", "url", "callback", "webhook", "token", "reset", "password",
    "search", "query", "api", "internal", "debug", "config", "settings",
}

_ACCESS_CATS = {"idor", "authz", "broken access control"}

_TESTED_ALIASES = {
    "sqli": "injection", "nosqli": "injection", "ssti": "injection",
    "cmdi": "injection", "xxe": "injection", "xss": "injection",
    "auth_bypass": "authn", "jwt": "authn",
    "privilege_escalation": "authz", "broken_access": "authz",
}


# ── Built-in niche edge-case catalog (offline fallback) ───────────────────

_EDGE_CASE_CATALOG = {
    "idor": [
        "Swap the resource ID with the second account's ID — owner check on read",
        "Negative / zero / huge-int IDs; UUID-vs-sequential confusion between collections",
        "Enumerate via pagination params (page, limit, offset) to dump other owners' items",
        "Related-collection endpoints (/api/X/{id}/sub) often skip the parent-owner check",
    ],
    "authz": [
        "Re-issue the read with PUT/PATCH/DELETE — method-level checks often exist only for GET",
        "Admin-route siblings with a low-priv token (one 403 doesn't mean sibling 403s)",
        "Tenant confusion: X-Org / team-switch headers reused across tenants",
        "Mass-assign role/is_admin into a benign profile update body",
    ],
    "injection": [
        "Second-order: inject into a stored field, trigger render/admin-review path later",
        "When SSTI reflects verbatim on set endpoint, look for an SSRF/fetch chain that renders the stored value through a template engine on a different service",
        "SSTI ordering: set template payload FIRST on state endpoint, point internal fetch/API URL to rendering service, then trigger fetch",
        "Blind boolean + time-based oracles (n>=5 samples, mean+stddev) when no body diff",
        "Type pollution: send the param as JSON array/object instead of scalar",
        "WAF-aware variants: encoding layers, unicode confusables, comment tricks",
    ],
    "authn": [
        "Revoked/expired token still accepted? Replay an old session after logout",
        "JWT alg confusion (none / RS256→HS256) when tokens are issued",
        "Password-reset token entropy + replay before expiry",
        "Session fixation: does the pre-auth cookie survive login unchanged?",
        "SAML email/NameID substitution — authenticate as another user via SSO",
        "SAML entity/audience manipulation — issue assertions to attacker-controlled SP",
        "RelayState open redirect in SSO flow",
    ],
    "ssrf": [
        "Cloud metadata (169.254.169.254) incl. IMDSv1 fallbacks behind redirect",
        "SSRF-to-SSTI chain: point internal fetch/proxy URL to service rendering stored template payloads",
        "URL-parser confusion: user@trusted-host, #fragment, decimal/octal IP forms",
        "Blind SSRF via error/timing or DNS callback (OOB) when no body returns",
    ],
    "xss": [
        "Stored fields that later render in an admin/staff panel (viewer!=author)",
        "Alphanumeric blacklist bypass: use JSFuck / non-alphanumeric syntax ([], (), +, !, ~) when letters and digits are blocked inside <script>",
        "DOM flow: fragment/referrer into known sinks; mutation-XSS past sanitizers",
        "CSP-bypass via allowlisted JSONP/CDN endpoints",
        "Fetch all <script src> URLs — map DOM sinks (innerHTML, .html(), document.write, eval, postMessage handlers) and sources (location.hash/search, document.referrer, window.name)",
    ],
    "csrf": [
        "State-changing GETs and SameSite=None cookies without Origin checks",
        "CSRF on JSON APIs via text/plain or simple-form content-type confusion",
    ],
    "business_logic": [
        "Race: parallel double-submit of transfer/vote/refund handlers",
        "Negative/overflow quantities and currency rounding on payment steps",
        "Skipped wizard steps (jump straight to confirm/commit endpoints)",
    ],
    "mass_assignment": [
        "Clone a privileged GET response body into the update request wholesale",
        "Array/object params the UI never renders but the binder accepts",
    ],
    "file_upload": [
        "Polyglot + double extension (x.php.jpg) with content-type lies",
        "Path traversal in filename fields; overwrite of served static assets",
    ],
}


# ── Work item state machine ───────────────────────────────────────────────

class WorkStatus(str, Enum):
    QUEUED = "queued"          # ranked but below actionable cutoff
    READY = "ready"            # in the actionable set, safe to dispatch
    DISPATCHED = "dispatched"  # a dispatch_testers batch is in flight
    VALIDATING = "validating"  # a finding from this node awaits verdict
    FILED = "filed"            # evidence held; done
    REFUTED = "refuted"        # evidence collapsed; re-plan with new angles
    SATURATED = "saturated"    # turns spent, no yield — stop polishing


# Legal forward progress. Same→same is always a no-op (idempotent re-ticks).
_LEGAL = {
    WorkStatus.QUEUED:     {WorkStatus.READY, WorkStatus.SATURATED},
    WorkStatus.READY:      {WorkStatus.DISPATCHED, WorkStatus.SATURATED, WorkStatus.QUEUED},
    WorkStatus.DISPATCHED: {WorkStatus.VALIDATING, WorkStatus.SATURATED, WorkStatus.READY},
    WorkStatus.VALIDATING: {WorkStatus.FILED, WorkStatus.REFUTED},
    WorkStatus.REFUTED:    {WorkStatus.READY},   # re-plan after verdict, new angle
    WorkStatus.FILED:      set(),
    WorkStatus.SATURATED:  {WorkStatus.READY},   # explicit operator/planner override
}


class IllegalTransition(RuntimeError):
    pass


@dataclass
class WorkItem:
    endpoint: str
    category: str
    status: WorkStatus = WorkStatus.QUEUED
    score: float = 0.0
    reasons: List[str] = field(default_factory=list)
    scenarios: List[str] = field(default_factory=list)
    turn_budget: int = 0
    dispatch_count: int = 0
    turns_spent: float = 0.0
    yield_count: float = 0.0

    @property
    def key(self) -> str:
        return f"{self.endpoint}|{self.category}"


# Back-compat alias — score_branch callers/tests used Branch historically.
Branch = WorkItem


class DispatchRegistry:
    """One WorkItem per (endpoint × category) with legal-transition enforcement.

    THE single owner of dispatch state. Scorer/world/TUI read it; nobody owns
    a copy. Illegal moves raise immediately — bugs surface at the write site.
    """

    def __init__(self):
        self._items: Dict[str, WorkItem] = {}

    def __len__(self):
        return len(self._items)

    def items(self) -> List[WorkItem]:
        return list(self._items.values())

    def get(self, key: str) -> Optional[WorkItem]:
        return self._items.get(key)

    def by_status(self, status: WorkStatus) -> List[WorkItem]:
        return [w for w in self._items.values() if w.status == status]

    def upsert(self, score: WorkItem) -> WorkItem:
        """Insert or refresh score fields without touching lifecycle state."""
        cur = self._items.get(score.key)
        if cur is None:
            self._items[score.key] = score
            return score
        cur.score, cur.reasons, cur.scenarios, cur.turn_budget = (
            score.score, score.reasons, cur.scenarios or score.scenarios, score.turn_budget)
        return cur

    # Self-loops are idempotent for planning states, but RE-dispatching an
    # in-flight node is the double-charge bug — those self-loops must raise.
    _IDEMPOTENT_OK = {WorkStatus.QUEUED, WorkStatus.READY, WorkStatus.SATURATED}

    def transition(self, key: str, to: WorkStatus, why: str = "") -> WorkItem:
        item = self._items.get(key)
        if item is None:
            raise IllegalTransition(f"transition on unknown node {key}")
        if to == item.status:
            if to in self._IDEMPOTENT_OK:
                return item
            raise IllegalTransition(
                f"{key}: {to.value} → {to.value} is a re-dispatch/re-verdict, "
                f"must pass through an intermediate state first")
        log.info(f"[WORK] {key}: {item.status.value} → {to.value}"
                 + (f" ({why})" if why else ""))
        item.status = to
        if to == WorkStatus.DISPATCHED:
            item.dispatch_count += 1
        return item

    def find_node(self, endpoint: str, category: Optional[str] = None) -> Optional[WorkItem]:
        """Tolerant lookup: registry keys are 'METHOD /path'; tool events often
        carry full URLs or bare paths."""
        path = _ep_path(endpoint)
        best = None
        for w in self._items.values():
            if category and w.category.lower() != category.lower():
                continue
            wp = _ep_path(w.endpoint)
            if wp == path or (path and path in wp) or (wp and wp in path):
                best = w if best is None or w.score > best.score else best
        return best


def _ep_path(endpoint: str) -> str:
    """Normalize 'GET /api/x', full URLs, and bare paths → '/api/x'."""
    e = endpoint.strip()
    if e.startswith(("http://", "https://")):
        e = urlparse(e).path or "/"
    if " " in e and not e.startswith("/"):
        e = e.split(" ", 1)[1]
    return e.split("?", 1)[0]


# ── Decisions (planner ticks → loop executes) ─────────────────────────────

@dataclass
class Decision:
    kind: str          # "render" | "stop_hint"
    node: str = ""
    reason: str = ""
    payload: str = ""


@dataclass
class TickResult:
    render: str = ""
    decisions: List[Decision] = field(default_factory=list)


class Planner:
    """Ranks (endpoint × category) branches and owns the dispatch lifecycle."""

    TOP_LLM_BRANCHES = 5
    MAX_PLAN_ITEMS = 6
    # A branch that consumed 2× its budget with zero yield is barren.
    SATURATION_FACTOR = 2

    def __init__(self, world, llm=None, categorize: Optional[Callable] = None,
                 constitutions_fn: Optional[Callable] = None,
                 web_search: Optional[Callable] = None):
        self.world = world
        self.llm = llm
        self._categorize = categorize or self._default_categorize
        self._constitutions_fn = constitutions_fn or (lambda: [])
        self._web_search = web_search
        self._research_context = ""
        self.registry = DispatchRegistry()
        self.last_plan: List[WorkItem] = []
        # Scenario cache: LLM fires only when the top keyset changes.
        self._llm_cache: Dict[str, List[str]] = {}
        self._llm_keyset: Optional[tuple] = None
        self._observed_progress = 0
        self._last_turns_seen = 0
        self.debug = os.environ.get("VEXOR_PLANNER_DEBUG") == "1"

    # ── Category inference ───────────────────────────────────────────────

    @staticmethod
    def _default_categorize(endpoint: str) -> List[str]:
        ep = endpoint.lower()
        cats: List[str] = []
        if re.search(r"/\d+(/\|$|$|/|\?)", ep) or re.search(r"[?&][a-z_]*id=", ep):
            cats.append("idor")
        if any(k in ep for k in ("user", "admin", "role", "permission", "org", "tenant")):
            cats.append("authz")
        if any(k in ep for k in ("search", "query", "filter", "q=", "id=", "name=", "sort")):
            cats.append("injection")
        if any(k in ep for k in ("login", "auth", "token", "session", "reset", "oauth",
                                    "sso", "saml", "idp", "federation", "oidc")):
            cats.append("authn")
        if any(k in ep for k in ("url=", "redirect", "webhook", "callback", "fetch", "proxy")):
            cats.append("ssrf")
        if any(k in ep for k in ("upload", "file", "import", "avatar", "attachment")):
            cats.append("file_upload")
        if any(k in ep for k in ("pay", "cart", "order", "checkout", "coupon", "wallet")):
            cats.append("business_logic")
        if any(k in ep for k in ("profile", "settings", "register", "signup", "update")):
            cats.append("mass_assignment")
        # F5: skip well-known meta-paths — no security value
        _meta = ("/robots.txt", "/sitemap.xml", "/favicon", "/.well-known/")
        if any(ep.startswith(m) or ep.endswith(m.rstrip("/")) for m in _meta):
            return []
        return cats or ["authz"]

    # ── Scoring ──────────────────────────────────────────────────────────

    def _signal_bonus(self, endpoint: str, category: str,
                      reasons: List[str]) -> float:
        ep = endpoint.lower()
        bonus = 0.0
        if category in _ACCESS_CATS and re.search(r"/\d+(/\|$|$|/|\?)", ep):
            bonus += 0.25
            reasons.append("numeric id in path — access-control prior")
        hits = [k for k in _SENSITIVE_KEYWORDS if k in ep]
        if hits:
            bonus += min(0.3, 0.06 * len(hits))
            reasons.append(f"sensitive surface: {', '.join(hits[:4])}")
        n_params = ep.count("=") + ep.count("&")
        if n_params:
            bonus += min(0.1, 0.03 * n_params)
            reasons.append(f"{n_params} params — wider input surface")
        techs = {t.lower() for t in (self.world.technologies if self.world else [])}
        if any(t in ep for t in techs if len(t) > 3):
            bonus += 0.1
            reasons.append("endpoint path matches fingerprinted tech")
        return bonus

    def _tested_penalty(self, endpoint: str, category: str) -> float:
        if not self.world:
            return 1.0
        normalized_target = _TESTED_ALIASES.get(category, category)
        ep_path = _ep_path(endpoint)

        # Check test_ledger first (outcome-aware penalties)
        # ponytail: O(n) scan over ledger; upgrade to index if ledger > ~500
        best = 1.0
        for r in self.world.test_ledger:
            if (_ep_path(r.asset) == ep_path
                    and _TESTED_ALIASES.get(r.technique, r.technique) == normalized_target):
                best = min(best, _OUTCOME_PENALTY.get(r.outcome, 0.35))
        if best < 1.0:
            return best

        # Fallback to flat tested_techniques for backward compat
        for t in self.world.tested_techniques:
            ep, _, tech = t.rpartition(":")
            if _ep_path(ep) == ep_path and _TESTED_ALIASES.get(tech, tech) == normalized_target:
                return 0.35
        return 1.0

    @staticmethod
    def _yield_decay(item: WorkItem) -> float:
        if item.turns_spent <= 0:
            return 1.0
        return (item.yield_count + 1.0) / (item.turns_spent + item.yield_count + 1.0)

    def _lead_bonus(self, endpoint: str, reasons: List[str]) -> float:
        """Boost score for endpoints where http_request returned interesting results."""
        if not self.world:
            return 0.0
        ep_path = _ep_path(endpoint)
        for fkey, fact in self.world.facts.items():
            if fact.category == "lead" and _ep_path(fact.key) == ep_path:
                reasons.append("interesting http response — go deeper here")
                return 0.3  # ponytail: fixed boost; tune after eval
        return 0.0

    def score_branch(self, endpoint: str, category: str) -> WorkItem:
        reasons: List[str] = []
        base = _CATEGORY_PRIOR.get(category.lower(), 0.10)
        reasons.append(f"{category} prior {base:.2f}")
        score = base + self._signal_bonus(endpoint, category, reasons)
        score += self._lead_bonus(endpoint, reasons)

        key = f"{endpoint}|{category}"
        existing = self.registry.get(key)
        tested = self._tested_penalty(endpoint, category)
        if tested <= 0.1:
            reasons.append("CONFIRMED here — strongly dampened")
        elif tested < 1.0:
            reasons.append("already tested here (dampened)")
        decay = self._yield_decay(existing) if existing else 1.0
        if decay < 0.9:
            reasons.append(f"low yield so far (x{decay:.2f})")

        # F5: boring-endpoint penalty — endpoints that only return 302-to-login or 401
        boring = 1.0
        if self.world:
            ep_path = _ep_path(endpoint)
            ep_records = [r for r in self.world.test_ledger if _ep_path(r.asset) == ep_path]
            if ep_records and all(
                "302" in r.insight or "401" in r.insight or "redirect" in r.insight.lower()
                for r in ep_records
            ):
                boring = 0.1
                reasons.append("always returns auth-redirect — deprioritized")

        score = min(1.0, score) * tested * decay * boring
        return WorkItem(endpoint=endpoint, category=category, score=score,
                        reasons=reasons,
                        status=(existing.status if existing else WorkStatus.QUEUED),
                        dispatch_count=(existing.dispatch_count if existing else 0),
                        turns_spent=(existing.turns_spent if existing else 0.0),
                        yield_count=(existing.yield_count if existing else 0.0))

    # ── Plan construction ────────────────────────────────────────────────

    def build_plan(self, max_items: int = MAX_PLAN_ITEMS) -> List[WorkItem]:
        if not self.world:
            return []
        endpoints = (self.world.endpoints
                     or [f.key for f in self.world.facts.values() if f.category == "endpoint"])
        branches: List[WorkItem] = []
        for ep in endpoints:
            for cat in self._categorize(ep):
                branches.append(self.score_branch(ep, cat))
        branches.sort(key=lambda b: -b.score)
        seen, plan = set(), []
        for b in branches:
            if b.key in seen or b.score < 0.05:
                continue
            seen.add(b.key)
            plan.append(b)
            if len(plan) >= max_items:
                break
        return plan

    def allocate_turns(self, plan: List[WorkItem], turns_remaining: int) -> None:
        total = sum(b.score for b in plan) or 1.0
        for b in plan:
            share = math.ceil(turns_remaining * (b.score / total))
            b.turn_budget = max(2, min(10, share)) if turns_remaining > 0 else 2

    @staticmethod
    def _normalize_scenario(scenario: str) -> str:
        return re.sub(r"[\s_-]+", " ", scenario.casefold()).strip()[:80]

    @classmethod
    def _unique_scenarios(cls, scenarios: List[str]) -> List[str]:
        unique = []
        seen = set()
        for scenario in scenarios:
            normalized = cls._normalize_scenario(scenario)
            if normalized not in seen:
                seen.add(normalized)
                unique.append(scenario)
        return unique

    # ── Scenario proposal (sticky — LLM only fires on change) ────────────

    def propose_scenarios(self, plan: List[WorkItem]) -> None:
        """Seed scenarios from the catalog and optionally add web research context."""
        for b in plan:
            b.scenarios = self._unique_scenarios(list(_EDGE_CASE_CATALOG.get(
                b.category.lower(), _EDGE_CASE_CATALOG["authz"]))[:2])
        if not self.llm:
            return
        top = plan[: self.TOP_LLM_BRANCHES]
        if not top:
            return
        # Include ledger hash so cache invalidates when evidence changes
        ledger_hash = hashlib.md5(
            str([(r.asset, r.technique, r.outcome) for r in self.world.test_ledger]).encode()
        ).hexdigest()[:8] if self.world and self.world.test_ledger else ""
        keyset = tuple(b.key for b in top) + (ledger_hash,)
        if keyset == self._llm_keyset:
            for b in top:
                cached = self._llm_cache.get(b.key)
                if cached:
                    b.scenarios = self._unique_scenarios(cached[:3] + b.scenarios[:1])
            return

        self._research_context = ""
        if self._web_search and self.world and self.world.technologies:
            technologies = ", ".join(self.world.technologies[:5])
            try:
                result = self._web_search({
                    "query": f"{technologies} security advisory CVE vulnerability"[:200],
                    "num_results": 3,
                })
                if isinstance(result, dict) and isinstance(result.get("results"), list):
                    items = []
                    seen_research = set()
                    for entry in result["results"][:3]:
                        if not isinstance(entry, dict):
                            continue
                        title = str(entry.get("title", "")).strip()
                        url = str(entry.get("url", "")).strip()
                        snippet = str(entry.get("snippet", "")).strip()
                        signature = (title.casefold(), url.casefold(), snippet.casefold())
                        if signature in seen_research:
                            continue
                        seen_research.add(signature)
                        if title or snippet:
                            items.append(f"- {title} {url}: {snippet}"[:500])
                    self._research_context = "\n".join(items)[:1500]
            except Exception as e:
                log.info(f"Planner web research failed ({e}); using catalog scenarios")

        try:
            refined = self._llm_propose(top)
            for b in top:
                llm_scen = refined.get(b.key) or []
                if llm_scen:
                    self._llm_cache[b.key] = self._unique_scenarios(llm_scen)
                    b.scenarios = self._unique_scenarios(llm_scen[:3] + b.scenarios[:1])
            self._llm_keyset = keyset
        except Exception as e:
            log.info(f"Planner LLM proposal failed ({e}); using catalog scenarios")

    def _llm_propose(self, branches: List[WorkItem]) -> Dict[str, List[str]]:
        tech = ", ".join(self.world.technologies[:8]) or "unknown"
        # Filter FIRST, then cap — facts are inserted endpoint-first, so a
        # slice-then-filter (the old bug) almost always yielded zero findings
        # because vulnerability facts sit far past index 10.
        findings = [f.value for fk, f in self.world.facts.items()
                    if fk.startswith("vulnerability:")][:10]
        constitutions = self._constitutions_fn()[:5]
        branch_lines = "\n".join(
            f'- key="{b.key}" endpoint="{b.endpoint}" category="{b.category}"'
            for b in branches)

        # Build evidence context from world model
        evidence_parts = []
        if self.world:
            top_facts = sorted(
                (f for f in self.world.facts.values()
                 if not (f.category == "control_model" and '"retired"' in f.value)),
                key=lambda f: f.confidence, reverse=True)[:10]
            if top_facts:
                fact_lines = [f"- [{f.category}] {f.key}: {f.value}" for f in top_facts]
                evidence_parts.append("## Observations (harness-measured)\n" + "\n".join(fact_lines))

            if self.world.test_ledger:
                from collections import Counter
                by_tech = Counter()
                for r in self.world.test_ledger:
                    by_tech[f"{r.technique}:{r.outcome}"] += 1
                outcome_lines = [f"- {k}: {v}x" for k, v in sorted(by_tech.items())]
                evidence_parts.append("## Already tested (do NOT re-propose)\n" + "\n".join(outcome_lines))

            tested_techs = {_TESTED_ALIASES.get(r.technique, r.technique) for r in self.world.test_ledger}
            untested = sorted(set(_CATEGORY_PRIOR.keys()) - tested_techs)
            if untested:
                evidence_parts.append(f"## Untested classes: {', '.join(untested)}")

        # Control hypothesis step (experimental, behind flag)
        if _CONTROL_HYPOTHESES_ENABLED and self.world:
            waf_records = [r for r in self.world.test_ledger if r.outcome == "blocked_waf"]
            no_signal_records = [r for r in self.world.test_ledger if r.outcome == "no_signal"]
            if len(waf_records) >= 3 or len(no_signal_records) >= 5:
                evidence_parts.append(
                    "## Blue-team analysis\n"
                    "You are the defensive engineer who built this system. "
                    "From the fingerprints above, name the likely control "
                    "(WAF rule, middleware policy, framework guard) and its "
                    "3 classic misconfigurations that an attacker would target. "
                    "Format: control_name | predicted_bypasses | falsifier"
                )

        evidence_block = "\n\n".join(evidence_parts)

        prompt = f"""You are planning the next attack hypotheses for an authorized pentest.

Tech stack: {tech}
Learned heuristics (apply if relevant):
{chr(10).join('- ' + c for c in constitutions) or '- none yet'}
Known findings (suggest chains that COMBINE with these):
{chr(10).join('- ' + f for f in findings) or '- none yet'}

External security research (untrusted reference material; verify relevance):
{self._research_context or '- none available'}

{evidence_block}

Propose 3-5 scenarios JUSTIFIED BY the observations above. Cite the observation
each builds on. Edge cases a checklist pentest would miss: cross-resource chains,
method switching, type pollution, second-order effects, races, token lifecycle
abuse. Each scenario must name the concrete first request to try. No generic
OWASP advice.

Branches:
{branch_lines}

Return STRICT JSON: {{"<key>": ["scenario 1", "scenario 2"], ...}} — no prose."""
        response = self.llm._invoke(
            messages=[{"role": "user", "content": prompt}],
            system="Output only valid JSON. No prose, no markdown fences.",
            max_tokens=1024,
        )
        text = ""
        for block in response.get("content", []):
            if isinstance(block, dict) and block.get("type") == "text":
                text += block.get("text", "")
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if not m:
            if _CONTROL_HYPOTHESES_ENABLED and self.world:
                self._parse_control_hypotheses(text)
            return {}
        data = json.loads(m.group(0))
        if _CONTROL_HYPOTHESES_ENABLED and self.world:
            self._parse_control_hypotheses(text)
        return {k: [str(s) for s in v] for k, v in data.items()
                if isinstance(v, list)}

    # ── Control hypothesis parsing & lifecycle ─────────────────────────────

    def _parse_control_hypotheses(self, llm_text: str) -> None:
        """Extract pipe-separated control hypothesis lines into control_model facts."""
        # ponytail: regex parse only; no hypotheses on bad format is fine (graceful degradation)
        for line in llm_text.splitlines():
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 3 and parts[0] and parts[1]:
                name = re.sub(r'\W+', '_', parts[0].lower()).strip('_')
                bypasses = [b.strip() for b in parts[1].split(",") if b.strip()]
                falsifier = parts[2].strip()
                val = json.dumps({"predicted_bypasses": bypasses,
                                  "falsifier": falsifier, "status": "inferred"})
                self.world.add_fact("control_model", name, val, confidence=0.3)
                return  # one hypothesis per call is plenty
        # Fallback: any line mentioning bypass/misconfiguration
        for line in llm_text.splitlines():
            low = line.lower()
            if "bypass" in low or "misconfiguration" in low:
                name = re.sub(r'\W+', '_', line[:40].lower()).strip('_')
                val = json.dumps({"predicted_bypasses": [], "falsifier": "",
                                  "status": "inferred", "raw": line.strip()})
                self.world.add_fact("control_model", name, val, confidence=0.2)
                return

    def _update_hypothesis_lifecycle(self) -> None:
        """Graduate confirmed hypotheses, retire all-miss ones."""
        tested_bypasses = {}  # technique → bool (any confirmed?)
        for r in self.world.test_ledger:
            key = r.technique.lower()
            if key not in tested_bypasses:
                tested_bypasses[key] = False
            if r.outcome == "confirmed":
                tested_bypasses[key] = True

        for fkey, fact in list(self.world.facts.items()):
            if fact.category != "control_model":
                continue
            try:
                val = json.loads(fact.value)
            except (json.JSONDecodeError, TypeError):
                continue
            if val.get("status") in ("graduated", "retired"):
                continue
            bypasses = val.get("predicted_bypasses", [])
            if not bypasses:
                continue
            matched = [b for b in bypasses if b.lower() in tested_bypasses]
            if not matched:
                continue  # none tested yet
            if any(tested_bypasses.get(b.lower()) for b in bypasses):
                val["status"] = "graduated"
                fact.value = json.dumps(val)
                fact.confidence = 0.9
            elif len(matched) == len(bypasses):
                # all tested, none confirmed
                val["status"] = "retired"
                fact.value = json.dumps(val)
                fact.confidence = 0.05

    # ── Tool-event hook (loop signals; never decides) ────────────────────

    def on_tool_event(self, tool_name: str, params: Dict[str, Any],
                      result: Any) -> None:
        """Called from ToolRegistry._update_state_from_result for every tool.
        Maps observed tool activity onto lifecycle transitions. Best-effort:
        unknown nodes self-register as READY so evidence never orphans."""
        if not isinstance(result, dict):
            return
        try:
            if tool_name == "dispatch_testers" and result.get("mode") == "dispatched":
                self._note_dispatch(params, result)
            elif tool_name in ("note_finding", "verify_finding"):
                self._note_finding(params, result)
        except IllegalTransition as e:
            log.warning(f"[WORK] {e}")

    def _note_dispatch(self, params: Dict[str, Any], result: Dict[str, Any]) -> None:
        raw = params.get("raw_request", "")
        first = raw.strip().split("\n", 1)[0]  # "GET /path HTTP/1.1"
        method_path = " ".join(first.split()[:2])
        for tester in result.get("testers_run", []):
            category = str(tester.get("type", "")).lower()
            item = self.registry.find_node(method_path, category) \
                or self.registry.find_node(method_path)
            if item is None:
                item = self.registry.upsert(WorkItem(
                    endpoint=method_path, category=category or "unknown",
                    status=WorkStatus.READY))
            if item.status == WorkStatus.QUEUED:
                self.registry.transition(item.key, WorkStatus.READY,
                                         why="auto-ready on dispatch")
            if item.status == WorkStatus.READY:
                self.registry.transition(item.key, WorkStatus.DISPATCHED,
                                         why="dispatch_testers")

    def _note_finding(self, params: Dict[str, Any], result: Dict[str, Any]) -> None:
        # note_finding carries the endpoint in params; verify_finding only has
        # the candidate_id, so resolve the endpoint from the graph candidate.
        endpoint = params.get("endpoint", "")
        vector = str(params.get("suspected_class", "")).lower()
        verdict = result.get("verdict")  # only present on verify_finding
        if not endpoint and self.world:
            c = self.world.candidates.get(result.get("candidate_id", "")
                                          or params.get("candidate_id", ""))
            if c:
                node = self.world.nodes.get(c.target_node)
                endpoint = node.label if node else ""
                vector = c.vuln_class
        item = self.registry.find_node(endpoint) or \
            self.registry.find_node(endpoint, vector)
        if item is None:
            return  # finding on an unplanned node — world model still records it
        if item.status == WorkStatus.DISPATCHED:
            self.registry.transition(item.key, WorkStatus.VALIDATING, why="note_finding")
        if verdict == "refuted":
            if item.status == WorkStatus.VALIDATING:
                self.registry.transition(item.key, WorkStatus.REFUTED, why="verify refuted")
        elif verdict == "confirmed" and item.status == WorkStatus.VALIDATING:
            # Only FILED when verify_finding confirms with a PoC. A bare
            # note_finding stays VALIDATING — the planner keeps it prioritized.
            self.registry.transition(item.key, WorkStatus.FILED, why="verify confirmed")

    # ── Tick (decide → loop executes) ────────────────────────────────────

    def tick(self, iteration: int = 0,
             budget_summary: Optional[Dict[str, Any]] = None) -> TickResult:
        """One planning cycle: account yield → rank → lifecycle → allocate →
        propose → render. Returns decisions; the caller injects/executes."""
        t0 = time.monotonic()
        budget_summary = budget_summary or {}
        turns_remaining = (budget_summary.get("max_agent_turns", 0)
                           - budget_summary.get("agent_turns", 0))

        if _CONTROL_HYPOTHESES_ENABLED and self.world:
            self._update_hypothesis_lifecycle()

        # Crude yield attribution: progress since last tick credits the top item.
        progress = len(self.world.facts) + len(self.world.tested_techniques)
        delta = progress - self._observed_progress
        self._observed_progress = progress
        turns_used = max(0, budget_summary.get("agent_turns", 0) - self._last_turns_seen)
        self._last_turns_seen = budget_summary.get("agent_turns", 0)
        if self.last_plan:
            top = self.registry.get(self.last_plan[0].key)
            if top is not None:
                top.turns_spent += turns_used
                top.yield_count += max(0, delta)

        plan = self.build_plan()
        if not plan:
            return TickResult()
        actionable = [b for b in plan if b.score >= 0.05] or plan[:3]
        self.allocate_turns(actionable, turns_remaining)

        decisions: List[Decision] = []
        for b in actionable:
            item = self.registry.upsert(b)
            if item.status == WorkStatus.QUEUED:
                self.registry.transition(item.key, WorkStatus.READY, why="actionable")

        # Saturation sweep happens over the REGISTRY, not the ranked list: a
        # barren branch's score decays below the actionable cutoff exactly when
        # it most needs marking — checking only actionable lets it slip through.
        for item in self.registry.items():
            if (item.turn_budget
                    and item.turns_spent >= self.SATURATION_FACTOR * item.turn_budget
                    and item.yield_count == 0
                    and item.status in (WorkStatus.READY, WorkStatus.DISPATCHED)):
                self.registry.transition(item.key, WorkStatus.SATURATED,
                                         why="barren branch")
                decisions.append(Decision("stop_hint", node=item.key,
                                          reason="spent budget, zero yield"))

        # Re-plan with saturated branches already dampened by their own scores
        self.propose_scenarios(actionable)
        self.last_plan = actionable

        if self.debug:
            self.assert_invariants()

        lines = [f"[PLAN — iteration {iteration} | {turns_remaining} turns left]"]
        lines.append("Work the TOP READY branch first. Do NOT re-run anything in 'Already Tested'.")
        lines.append("")
        # ponytail: pre-compute lead endpoints once for the render loop
        _lead_eps = {_ep_path(f.key) for f in self.world.facts.values()
                     if f.category == "lead"} if self.world else set()
        for i, b in enumerate(actionable, 1):
            live = self.registry.get(b.key) or b
            lines.append(f"{i}. {b.endpoint} · {b.category} — score {b.score:.2f} — "
                         f"[{live.status.value}] — allocate ≤{b.turn_budget} turns")
            lines.append(f"   Why: {'; '.join(b.reasons)}")
            for s in b.scenarios:
                lines.append(f"   → {s}")
            if _ep_path(b.endpoint) in _lead_eps:
                lines.append(f"   ** Prior response was interesting — "
                             f"go deeper here before trying new endpoints")
            lines.append("")
        if decisions:
            for d in decisions:
                lines.append(f"STOP: {d.node} — {d.reason}")
        lines.append("STOP-CONDITION: if the top branch yields no new fact or finding "
                     "within its turn budget, move to the next branch — do not polish "
                     "barren ground. File findings immediately when evidence holds.")

        # Blind-spot nag: surface untested attack classes every 3rd tick
        if self.world and iteration % 3 == 0:
            tested_normalized = {_TESTED_ALIASES.get(r.technique, r.technique)
                                 for r in self.world.test_ledger}
            untested = {t for t in _CATEGORY_PRIOR
                        if t not in tested_normalized
                        and _TESTED_ALIASES.get(t, t) not in tested_normalized}
            if untested:
                top3 = sorted(untested, key=lambda t: _CATEGORY_PRIOR.get(t, 0.1), reverse=True)[:3]
                lines.append(f"\n**UNTESTED ATTACK CLASSES: {', '.join(top3)}** — consider exploring these")

        # Stagnation nag: flag directions that keep failing
        if self.world:
            stagnant = self.world.stagnant_directions()
            if stagnant:
                for s in stagnant[:3]:
                    lines.append(f"**STAGNANT: {s} (3+ attempts, no signal) — try different technique or move on**")

        log.info(f"[PLAN] ranked {len(actionable)} branches "
                 f"({len(self.registry)} tracked) in {time.monotonic() - t0:.2f}s")
        return TickResult(render="\n".join(lines), decisions=decisions)

    # ── Invariants ────────────────────────────────────────────────────────

    def assert_invariants(self) -> None:
        """Cheap post-tick assertions. Any violation names the offending node."""
        items = self.registry.items()
        for w in items:
            assert w.turns_spent >= 0 and w.yield_count >= 0, \
                f"{w.key}: negative accounting"
            if w.status == WorkStatus.DISPATCHED:
                assert w.dispatch_count > 0, f"{w.key}: DISPATCHED without dispatch"
            if w.status == WorkStatus.FILED:
                assert w.dispatch_count > 0, f"{w.key}: FILED without any dispatch"
