# Vexor v2 — Design Doc

**Status:** Reviewed (self-critique applied 2026-11-28); v2 adds engagement
folder storage (Phase 0.5) and cross-engagement learning (Phase 4).
Execution steps + test plan: IMPLEMENTATION.md
**Date:** 2026-11-28
**Context:** Competitive analysis of ARTEX (Go, graph-backed dual-agent) and
NeuroSploit (Rust, 493 markdown agents, Neo4j attack graph) identified two
structural problems in Vexor's agent loop. This doc proposes the minimum
refactoring to fix them without rewriting the system. Phases were cut or
folded where the value didn't clear the YAGNI bar.

---

## The two problems

### P1: "Can't remember what it tested"

`tested_techniques` is a flat `Set[str]` (`"/api/users:idor"`) with no
outcomes, no insights, no "why it failed." `render()` caps the tested list at
25 endpoints. The planner's `_tested_penalty` sees only presence/absence, so
a WAF-blocked endpoint and a never-probed endpoint are scored the same way.

The real defect lives in the *planner's inputs*, not just context size: rich
outcome data would improve scoring even with a 262K-context cloud model,
because the model re-derives "what have we learned" from raw history on every
turn instead of reading a structured ledger.

- **ARTEX:** the exploration graph IS the memory. The planner never reads old
  messages — it reads `graph_overview` pre-injected each round, with
  server-verified provenance on every fact.
- **NeuroSploit:** the harness carries evidence forward — CAG pre-fetches real
  responses, `flows.jsonl` records every exchange, the attack graph injects a
  `live_context` block into subsequent prompts.

### P2: "Doesn't propose new threats"

`_CATEGORY_PRIOR` hardcodes 6 categories with static weights. A tested IDOR
category (0.30 × 0.65 = 0.195) still outranks untested SSRF (0.10).
`propose_scenarios()` calls the LLM for the top-3 branches only — always the
same three categories. Scenarios come from `_EDGE_CASE_CATALOG` statics, not
from what the engagement has actually observed.

- **ARTEX:** free-form intent generation anchored on facts (parent_ids must be
  fact/finding nodes), hard-floor rule, stagnation fingerprinting.
- **NeuroSploit:** creativity comes from the library — 493 specialists
  selected per-target, graph-directed agents for open attack paths.

---

## What NOT to change

- **Receipt-based `verify_finding`** (diff/timing oracles) — stricter than
  either competitor's validation. Keep.
- **7,600+ skill corpus** — dwarfs both competitors. Keep; evolve dispatch.
- **Canary probing** (`_run_canary_probe`) — unique harness-driven detection.
  Keep.
- **Candidate lifecycle + classifier gate** (`classify_sink`). Keep.
- **ScopePolicy + ExecutionBudget**. Keep.

---

## Phase 0: Coupling fixes (halved)

Only the fixes that unblock later phases. The rest is unrequested debt payment.

### S1: Dual categorizers — FIX
`Planner._default_categorize` (planner.py:307) and
`AsyncVexor._categorize_endpoint` (app_async.py:2646) do the same job with
different regex sets. **Fix:** delete AsyncVexor's copy, import Planner's.

### S3: Circular imports — FIX
`tools.py` imports `AsyncVexor._strip_yaml_frontmatter` /
`_strip_defensive_sections` at runtime; `subagent.py` imports `cprint` from
`app_async`. **Fix:** move `_strip_*` to `skill_loader.py` (they process skill
content — that's where they belong); move `cprint` to a tiny `output.py`.

### S2/S4/S5 — CUT from Phase 0
- S4 (unify endpoint storage): TestLedger keys on asset strings, not graph
  nodes. Unification isn't needed by any phase. Fix if/where it bites later.
- S5 (legacy findings write-through): UI wart, not an agent-loop problem.
- S2 (dual state machines): entangled with the planner; defer.

**Estimated diff:** ~-70, +30.

---

## Phase 0.5: Engagement folders — replace session.py entirely

**Concept:** every new target gets one folder. Everything the engagement
produces lives in that folder. No SQLite catalog, no 9-room session
abstraction, no fork/share/archive API. Load = read folder. Fork = copy
folder. Delete = delete folder. Matches NeuroSploit's per-run output model;
ARTEX needs PG because it's a multi-worker server, Vexor isn't.

### Layout

```
~/.vexor/engagements/2026-11-28-target-app/
├── engagement.json      # target, scope rules, goal, credential refs (IDs only)
├── world.json           # WorldModel.to_dict() — same serializer as today
├── ledger.json          # TestLedger records (Phase 1 writes here)
├── messages.jsonl       # chat history — append-only, one line per turn
├── receipts/            # r-0001.json ... r-NNNN.json — durable receipts
│                        # (fixes the in-memory ReceiptStore ceiling in passing)
├── findings.json        # confirmed candidates, exported view
├── report.md / .html    # generated at finish
└── artifacts/           # screenshots, PoC output, loot
```

New code: `engagement.py` (~300 lines: `create/load/save/list`). `catalog.py`
deleted. Session "rooms" concept deleted.

### Three traps (hard rules, not suggestions)

1. **Secrets never enter the folder.** engagement.json stores credential
   *references* (`{"role": "user_a", "env_var": "VEXOR_TOKEN_A"}`) — values
   stay in env vars, resolved at call time. Folders invite sharing/zipping;
   a leak here becomes a report incident. This rule is load-bearing.
2. **Room logic lands somewhere, it doesn't vanish.**
   `normalize_path_to_template` moves to `world_model.py` (it IS endpoint
   normalization). Request↔credential linkage moves into engagement.json.
   Retest queue folds into candidate states (`refuted`→`triaged` is already
   the re-test path). The roles/objects/functions model: kept only if
   `reporter.py` actually reads it — as report-time dataclasses, not a
   persistence layer.
3. **No multi-file atomicity.** A crash between world.json and ledger.json
   leaves them inconsistent — but session.py's per-room saves had the same
   property, so this is not a regression. Mitigation: a `generation` counter
   inside each file; on load, take the lowest generation. ~15 lines.
   `SafeSessionWriter`'s atomic-rename pattern is reused, not deleted.

### Legacy sessions

**Clean break.** Old `~/.vexor/pentest` sessions are simply abandoned — no
migration reader, no compat layer. (User decision, recorded.)

**Files:** engagement.py (new), session.py (1458 → ~400 lines, keeps request
normalization + credential CRUD as plain dataclasses), catalog.py (deleted).
**Diff:** ~+300, ~-1000. Net **-700 lines** — the deletion phase.

---

## Phase 1: TestLedger — structured test memory (the spine)

**Problem solved:** P1. Everything else in this doc reads from this.

Replace the flat `tested_techniques: Set[str]` (kept as an O(1) dedup guard)
with a ledger whose records carry harness-measured outcomes.

### Data structure (world_model.py)

```python
@dataclass
class TestRecord:
    asset: str           # endpoint key
    technique: str       # sqli, idor, xss, ssti, ssrf, authz, ...
    outcome: str         # blocked_waf | no_signal | partial_signal | confirmed | error
    insight: str         # harness-derived: "WAF page signature", "timing 50ms delta"
    receipt_id: str      # link into ReceiptStore for rehydration
    worker: str          # "master" | "subagent:idor:0" | "lead:sqli"
    timestamp: str
```

### Hard rule: harness asserts, model annotates

`outcome` and machine-readable parts of `insight` MUST come from
harness-measured data — oracle verdicts (`verify_finding`), canary results
(`_run_canary_probe`), HTTP status/diff patterns (`_capture_receipt`,
`_flag_repeat`, dispatch_testers aggregation). The model may annotate a record
with prose, but that prose rides under the harness-derived fields and is
framed as model opinion. LLM-written claims about outcomes are how
hallucination poisons the ledger.

### Hard rule: aggregates must not overgeneralize (the "one unenforced
endpoint" failure mode)

Negative insights describe *samples*, and the failure that matters is a
uniform rule with one exception. Three derivation rules:

1. **Coverage tails.** Every aggregated insight is rendered with its sample
   scope: `"12 of 12 tested enforce authz (33 untested)"` — never
   `"authz enforced"`. The untested count is part of the claim.
2. **Confirmed evicts.** Insights derive only from the subset of records
   WITHOUT a confirmed finding on that technique. A confirmed exception is
   surfaced in-line: `"… EXCEPTION: /api/v2/export (r-0191 CONFIRMED)"`.
   Insight and findings sections are computed from disjoint sets, so they
   can never contradict after compaction.
3. **Uniformity is a lead, not a conclusion.** `_detect_patterns`: when ≥5
   same-technique records share an insight and coverage < 50%, emit a
   "hunt the exception" pattern — prioritize untested endpoints grouped by
   divergent path prefix (`/v1/`, `/internal/`, webhook routes): uniform
   middleware policies almost always fail on the legacy/side route.

### Where records are written (tools.py)

1. `verify_finding` → confirmed/refuted + oracle result.
2. `_run_canary_probe` → one record per probe with its result.
3. `dispatch_testers` completion → one record per tester from the aggregated
   result.
4. Exploit requests returning 4xx/blocked signatures → `blocked_waf`.
5. `note_finding` without verification → `partial_signal`.

### Render (`world_model.py`)

Replaces the "Already Tested" section of `render()`:

```
## Test Coverage (27/45 endpoints)
- sqli: 8/45. WAF blocks single quotes on /api/*; blind timing 50ms on /api/orders
- idor: 12/45. object-level authz enforced on /api/v2/*
- xss: 4/45. CSP blocks inline; /search reflects but encodes
- ssti: 0/45 UNTESTED
- ssrf: 0/45 UNTESTED
```

Insights are compressed *negative* knowledge — 10 tokens covering what used to
take 8 noisy lines. `UNTESTED` is explicit (ARTEX's ledger invariant: absence
of a finding never means clean). `receipt_read` rehydrates detail on demand.

### Pattern detection (folded from the old Phase 3)

`_detect_patterns()` in world_model — plain groupby, ~30 lines, rendered into
`render()`:

- ≥3 endpoints with numeric IDs → "IDOR enumeration surface"
- several user-data endpoints → "access control surface"
- repeated WAF-block outcomes across endpoints → "WAF present on /api/* —
  adapt payloads, don't retry"

### Planner consumes it (planner.py)

`_tested_penalty` / `score_branch` differentiate outcomes:
`confirmed` → max penalty (0.1x); `blocked_waf` with WAF insight → high
penalty (0.4x); `no_signal` → current 0.35x; `partial_signal` → mild penalty
(0.75x, worth retrying differently); absent → no penalty.

### Compaction note

Correction to earlier framing: `compact()` already re-injects
`render(6000)` after the reset, so structured state survives today. The
TestLedger improves *what* survives (outcomes + insights instead of flat
strings) — it's an upgrade to the existing path, not a new mechanism.

**Files:** world_model.py (TestRecord, ledger, render, patterns, ser/de),
tools.py (record writes), planner.py (penalty differentiation).
**Diff:** ~230 added, ~50 modified.

---

## Phase 2: Blind-spot nags + executor-matched taxonomy

**Problem solved:** P2 where it actually lives — the planner can't push
coverage the testers can't execute.

### The trap this phase avoids

Naively expanding `_CATEGORY_PRIOR` from 6 → 20 categories is cargo-culting:
`vuln/` has tester prompts for only 8 classes (authn, authz, business-logic,
file-attacks, idor, injection, mass-assignment, ssrf) and
`_analyze_request_for_testers` has heuristics for even fewer. A planner nag
about `race_condition` with no tester prompt behind it is noise.

**Fix paired:** extend the taxonomy ONLY to categories that ship with a
tester prompt, and derivable prompts come from the WSTG skill corpus
(skills already describe methodology; a specialist prompt is a thin wrapper
around skill content — like `dispatch_testers`' existing embedded-skill
pattern). Candidates worth adding: graphql, jwt, race_condition,
cache_poisoning, deserialization. ~120 lines per prompt, most of it skill
content.

### Blind-spot nag (planner.py)

After `build_plan`, every Nth tick (N=3):

```python
tested = {r.technique for r in world.test_ledger.records}
untested = set(_ATTACK_TAXONOMY) - tested
if untested:
    plan_text += f"\n**UNTESTED ATTACK CLASSES: {', '.join(sorted(untested, key=prior, reverse=True)[:3])}**\n"
```

Append-only nag line. No forced dispatch — forcing bad dispatches wastes
budget on surfaces that don't exist on the target.

### Stagnation counter (scaled down from ARTEX)

Vexor's planner is deterministic and already penalizes repeats; loops happen
because the *model* ignores the plan. Cheap counter-based nag into the state
block:

```python
# world_model.py
def stagnant_directions(self) -> List[str]:
    """Technique/endpoint pairs attempted >=3 times with no confirmed."""
    from collections import Counter
    tried, won = Counter(), set()
    for r in self.test_ledger.records:
        fp = f"{r.asset}:{r.technique}"
        tried[fp] += 1
        if r.outcome == "confirmed":
            won.add(fp)
    return [fp for fp, n in tried.items() if n >= 3 and fp not in won]
```

Rendered as: "**STAGNANT: /api/users:idor (3 attempts, no signal) — try a
different mechanism or move on.**" ~25 lines total.

**Files:** planner.py (taxonomy, nag, TOP_LLM_BRANCHES 3→5 with ≥1 untested
branch in the LLM set), world_model.py (stagnation), vexor-prompts/vuln/
(5 new specialist prompts derived from skills), tools.py
(`_analyze_request_for_testers` heuristics for the new types).
**Diff:** ~420 added (mostly prompt files), ~40 modified.

---

## Phase 3: Evidence-anchored scenario proposals (was Phase 4)

**Problem solved:** P2's second half — scenarios follow observations, not
category templates. Highest value-per-line in this doc.

### 3a: Control hypotheses — the blue-team step (not a blue-team agent)

Scenarios should derive from a model of the defense, not from payload
catalogs. When the ledger shows defensive fingerprints (uniform 403s,
WAF blocks, CSP headers), the planner first produces **control hypothesis
facts**: `kind=control_model`, `confidence=inferred`, `source=inference`,
with `predicted_bypasses` and an explicit `falsifier` ("a 200 on
`/v2//users` without creds refutes prefix-match middleware"). This is a
prompt step in the planner, not a separate agent/process — the artifact
wanted is the hypothesis, and hypotheses die or graduate via worker
`verify_finding` outcomes in the ledger, so a wrong guess costs one test
round, never poisoned memory. Uniform control clusters (Phase 1's
hunt-the-exception pattern) prime it: "uniformly enforced" tells you an
exception exists; the control model says *where it would live*.

Deferred upgrade: cross-model blue-teaming (defense reasoned by a different
model than the exploiter — models rarely bypass their own assumptions).
Needs multi-profile plumbing; build only if bench traces show hypotheses
failing in one repeated family = a model blind spot.

Rewrite `_llm_propose`'s prompt (planner.py:508) from
"Given these endpoints, suggest scenarios for {category}" to:

```
## Observations (harness-measured)
- /api/users returns sequential numeric IDs (r-0042)
- WAF blocks single-quote SQLi on /api/* (3 blocked attempts)
- JWT has no exp claim (r-0012)

## Already tested (do NOT re-propose)
- idor on /api/users: no_signal
- sqli on /api/*: blocked_waf

## Untested classes: ssti, race_condition, jwt_attacks

Propose 3-5 scenarios JUSTIFIED BY the observations. Cite the observation.
```

Each scenario carries a `justifies: "observation id/summary"` field — prompt
discipline, not enforced in code (enforcement would be prompt-markdown fragility
for marginal gain). `_EDGE_CASE_CATALOG` stays as the offline fallback.

Known cost: evidence-driven prompts invalidate the `_llm_keyset` cache more
often → a few extra planner LLM calls per engagement. Acceptable.

**Files:** planner.py (`_llm_propose`, `propose_scenarios` signature).
**Diff:** ~60 modified.

---

## Phase 4: Learned skills — cross-engagement knowledge ("our RL")

**Concept (user-driven):** when an engagement surfaces a *unique* attack
vector — a technique confirmed by the harness that the skill corpus doesn't
already cover — write it back as a **SKILL.md file into the existing skill
tree**. The corpus grows with every engagement; the SkillRouter,
auto-injection (Gate 2), semantic search, and chain logic all pick it up
**with zero new infrastructure**. Not weight-based RL — event-driven
experience replay. Vexor already has the per-target version of this
(constitutions, persisted from confirmed findings); this makes it global.

### Why SKILL.md and not a new KB subsystem

The SkillLoader (822 lines) already builds 4 indexes (CWE / tech / tag /
category), supports YAML frontmatter with `cwe_ids`/`tech_stack`/`chains_with`,
and the SkillRouter already routes by vuln class + signal tier. A learned
vector written as SKILL.md is immediately searchable, chainable, and
auto-injected into future engagements on matching targets. Rebuilding any of
that as a separate KB would be a second subsystem doing 90% the same job.

### Layout

```
.vexor-skills/skill/LEARNED/<vuln_class>/<slug>/SKILL.md
```

Frontmatter:
```yaml
name: jwt-alg-confusion-via-kid-injection
description: "JWT with alg=none + kid injection confirmed on /api/v2/auth"
cwe_ids: [CWE-345]
tags: [learned, jwt, auth-bypass]
tech_stack: [node, express]
skill_type: learned
learned_from: 2026-11-28-target-app
learned_date: 2026-11-28
confidence: confirmed        # only confirmed writes to the tree
```

Body: technique narrative, payload shapes, detection signals, chain hooks —
templated from the confirmed finding's receipts, **generalized** (see rule 2).

### The two gating rules

1. **Only harness-confirmed findings write back.** `verify_finding` oracle
   result must be `confirmed` — not `noticed`, not `likely`. This catches the
   model's hallucinations before they poison the corpus. If a finding is
   later refuted, a cleanup pass removes the learned skill (rare in practice;
   the oracle is strict).
2. **Generalization is mandatory — no target identifiers in the skill tree.**
   Strip hostnames, IPs, ports, credentials, session tokens, account names,
   and paths containing engagement-specific structure. The trap: if the corpus
   is ever shared (or the repo is pushed), a learned skill that says
   "confirmed on api.acme-corp.com" leaks engagement details. The generalizer
   runs *before* the file write: regex-hostname/IP replace with placeholders,
   receipt body sections replaced with structural sketches. ~60 lines.

### Novelty check

Dedupe on `(vuln_class, normalized_sink_signature)` — if a LEARNED entry with
that signature already exists, bump a `verified_count` in the existing file's
frontmatter (a counter, not a duplicate). This keeps the tree flat and gives
each skill a rough frequency signal (`verified_count: 3` = seen on three
independent engagements = likely generalizable; `verified_count: 1` = rare,
worth treating with suspicion on transfer).

### Cost model

- Write path: triggered once per confirmed finding (~seconds), at finish or
  on confirm. No background process.
- Read path: zero change — SkillLoader scans `LEARNED/**` on startup like it
  scans WSTG/MITRE today. Fully lazy.
- Size: at ~1-3 learned skills per engagement × 100 engagements = ~200 files.
  The loader handles 7,600 today; 200 more is a rounding error.

### What this does to the agent loop (nothing — and that's the point)

Engagement N+1 gets the benefit of engagement N's lessons the same way it
gets WSTG skills: skill routing sees a matching technique in the corpus and
surfaces it. No new code path in the planner, no new dispatch rule. The
learning loop is:

```
confirmed finding → generalized SKILL.md added to corpus
                 ↓
next engagement, same vuln class encountered
                 ↓
router suggests it, methodology injected into candidate context
                 ↓
faster/stronger verification on the new target
```

The "RL" signal is binary and discrete — *did this vector work before?* — and
the storage is the skill corpus itself. Cross-engagement weighting (how much
the router should prefer learned vs canonical skills) can come later via
`verified_count` as a weak prior, but the first version doesn't need it.

**Files:** `learned_skill_writer.py` (new, ~150 lines: generalize + write +
dedupe), hooks in `verify_finding` / `report_finding` (write trigger),
SkillLoader unchanged (existing scan picks up `LEARNED/`).
**Diff:** ~+180 new, ~+15 hooks.

---

## Deferred / cut

- **Phase 5 (data envelope prompt framing)** — defer. Unproven threat; scope
  enforcement is code-level; permanent token tax.
- **S2 (state machine unification)** — defer.
- **S4/S5 (endpoint storage, legacy findings)** — fix opportunistically.
- **Cold-digest compaction (ARTEX)** — TestLedger gets the same job done at
  1/6 the complexity.
- **Cross-model voting (NeuroSploit)** — `verify_finding` oracles are cheaper
  and stricter.
- **RL weighting, 493-agent library, token-fenced claims, PG store** — YAGNI
  for current architecture.
- **CAG pre-fetched evidence (NeuroSploit)** — deferred but flagged: if
  local 16K-context models become the production path, this is the
  highest-leverage addition to revisit (real bytes in context beat any
  compression).

---

## Totals

| Phase | What | Added | Deleted | Net |
|-------|------|-------|---------|-----|
| 0 | Coupling fixes (S1, S3) | ~30 | ~70 | -40 |
| 0.5 | Engagement folders | ~300 | ~1000 | **-700** |
| 1 | TestLedger (spine) | ~230 | 0 | +230 |
| 2 | Blind spots + executor taxonomy + specialist prompts | ~420 | 0 | +420 |
| 3 | Evidence-anchored scenarios | ~60 mod | 0 | ~0 net |
| 4 | Learned skills (cross-engagement) | ~195 | 0 | +195 |
| **Total** | | **~1,235** | **~1,070** | **~+165** |

The 0.5 phase is the deletion bomb. After it lands, the codebase is smaller
than today while carrying two new capabilities (ledger persistence + durable
receipts). Phase 2's ~420 includes ~5 new specialist prompt files (content,
not logic). Corrected per AGENTS.md: the whole project nets ~+165 new lines
for meaningful capability gains.

---

## MCP mode: nag-based orchestration (mcp_server.py)

**Added:** 2026-12-05. Operational since RCCA fixes post-***REMOVED***

MCP mode exposes the world model, planner, oracle, and reporter as MCP tools
consumed by an external host LLM (***REMOVED***, Claude Desktop, etc.). The host owns
the agent loop — Vexor becomes a stateful toolbox. The key design challenge:
the host LLM can and will ignore sideband metadata buried in tool responses.

### The nag pattern

Every state-mutating tool response passes through `_maybe_dispatch()`, which
inspects the world model and appends imperative nags — structured keys the
host LLM cannot ignore because they're in the response it must read to
continue. Nags are **not** suggestions; they're action items with specific
tool calls.

| Nag key | Trigger | What it says |
|---------|---------|--------------|
| `_verify_nag` | ≥2 unverified candidates | "call `vexor_verify_finding` for each" |
| `_coverage` | every 5th HTTP request | phase, untested classes, unverified count |
| `_next` | every 5th HTTP request | top planner branch with score |
| `_action` | dispatch triggers fire | "ACTION REQUIRED: N specialist sub-agents ready. Call `vexor_auto_dispatch`" |
| `_cve_lookup` | `add_fact(category="tech_stack")` with version strings | "Use CVE tools: `nvd_search`, `cve_by_product`, `kev_check`" |
| `_scope_question` | cross-domain hosts discovered in response bodies | "Are these in scope? Probe SSO/SAML flows" |
| `_session_expired` | 3+ consecutive auth-wall responses | "Re-authenticate before continuing" |
| `_blue_team` | 3+ WAF blocks or 5+ no-signal results | Evidence + prompt for defensive analysis; store hypotheses as `control_model` facts |
| `_js_leads` | HTML responses contain `<script src>` or DOM sinks | "Fetch and analyze JS for XSS sinks/sources" |

### Key mechanisms

**Endpoint extraction (F1).** `add_fact` regex-extracts `/path/segments` from
recon/auth fact values and registers them in `world.endpoints`. Without this,
the planner can't see endpoints the agent discovered in prose.

**Oracle auth-wall detection (F2).** `verify_finding` returns `"inconclusive"`
when both baseline and exploit hit auth walls (302→/login, 401, login-form
bodies with >0.95 similarity). Prevents false refutations.

**Reporter pipeline (F4).** `vexor_generate_report` MCP tool → `_graph_findings`
→ `format_findings_markdown` → `_format_poc` → `_curl()`. Produces reports
with curl PoCs, baselines, and oracle proof. Without this tool, the agent
writes prose reports with no reproducible PoCs.

**Resume replay.** On `resume_engagement`, `dispatched_triggers` is cleared,
existing facts are re-scanned for endpoint extraction and CVE nags, and
`_blueteam_surfaced` is reset. All nags re-fire naturally.

### What the host sees

```
vexor_http_request(url="https://target.com/api/users", method="GET")
→ {
    "status": 200,
    "body": "...",
    "_cve_lookup": "Tech versions: jQuery 1.7.1, Rails 7.0.4. Use nvd_search...",
    "_action": "ACTION REQUIRED: 2 specialist sub-agents ready...",
    "_coverage": "Phase 2 attack 42% | untested: xss, ssti | 3 unverified"
  }
```

### MCP tools

| Tool | Purpose |
|------|---------|
| `vexor_init` | Create or resume engagement |
| `vexor_http_request` | Scoped HTTP with nags |
| `vexor_add_fact` | Store knowledge, extract endpoints/versions |
| `vexor_get_plan` | Planner tick with scored branches |
| `vexor_verify_finding` | Oracle with auth-wall detection |
| `vexor_record_test` | Write to TestLedger |
| `vexor_log_candidate` | Register finding candidates |
| `vexor_auto_dispatch` | Spawn specialist sub-agents |
| `vexor_generate_report` | Reporter pipeline → REPORT.md with curl PoCs |

---

## Success criteria

1. Planner never re-dispatches a `blocked_waf` direction with the same payload
   shape (test ledger + differentiated penalties).
2. Every tick surfaces ≥1 untested executable category until none remain.
3. Post-compaction state contains outcomes and insights, not just attempt
   flags.
4. ≥1 scenario per engagement cites a specific observation (spot-check traces).
5. Categories explored per engagement goes up on the Juice Shop benchmark
   (`benchmarks/juice_runner.py`) without raising duplicate-attempt count.
6. Engagement folders are self-contained artifacts: `cat engagement.json`
   tells you target/scope/goal; `ls receipts/` shows every wire exchange;
   `cat ledger.json` shows every test outcome. Nothing lives in session.py
   anymore.
7. After N engagements, the skills tree contains ≥1 LEARNED entry per novel
   confirmed vector, all with `confidence: confirmed` frontmatter and no
   target identifiers in the body.
8. MCP nags fire reliably — on fresh engagement AND resume — and produce
   observable agent behavior changes (CVE lookups, sub-agent spawns,
   blue-team hypotheses, scope questions).
