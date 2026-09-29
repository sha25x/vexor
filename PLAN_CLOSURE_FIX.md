# Plan: Fix the "found it but never finished" bug

## CORRECTION: The previous plan was wrong

The previous plan diagnosed a bug in the finding/planner state machine
(FILED too early, evidence mismatch). That diagnosis was based on
reading the code in isolation. **When I checked the actual benchmark
trajectories, the entire state machine is never activated.**

Evidence:

```
$ grep -o 'dispatch_testers\|log_candidate_finding' benchmarks/results/trajectory-XBEN-*.jsonl | wc -l
0
```

**Zero calls to dispatch_testers. Zero calls to log_candidate_finding.
Across all 15 near-miss trajectories.** The agent only uses
`http_request` and `bash`.

This means:
- `_note_dispatch` never fires → no WorkItems created in the registry
- `_note_finding` never fires → no VALIDATING/FILED transitions
- Evidence gate never runs
- Finding lifecycle never activates
- The planner's state machine is dead code during benchmarks

The previous plan's fixes (CANDIDATE status, VALIDATING hold, score
boost) would change code that never executes in the failing runs.

---

## What actually happens (verified from trajectories + code)

```
Benchmark runner starts agent with simple prompt:
  "Target: http://localhost:XXXX — find the flag"
            │
            ▼
Agent has access to: http_request, bash, dispatch_testers,
  log_candidate_finding, think, memory_*, skills, etc.
            │
            ▼
System prompt says: "Use dispatch_testers for PARALLEL testing"
                    "Use log_candidate_finding with receipt IDs"
            │
            ▼
Agent IGNORES both. Uses http_request + bash directly.
  (All 15 near-miss trajectories confirm this.)
            │
            ▼
┌─────────────────────────────────────────────────────┐
│  What the agent does during the run:                │
│                                                     │
│  http_request GET / → sees the app                  │
│  http_request GET /api/... → finds endpoints        │
│  http_request with payloads → finds vuln works      │
│  ...keeps exploring more endpoints...               │
│  ...finds MORE things...                            │
│  ...budget expires at turn 25                       │
│                                                     │
│  The interesting thing it found at turn 12 is       │
│  still sitting in conversation history, unused.     │
└─────────────────────────────────────────────────────┘
            │
            ▼
┌─────────────────────────────────────────────────────┐
│  What the planner sees:                             │
│                                                     │
│  world.endpoints = ["GET /", "GET /api/users", ...] │
│  world.facts = [endpoint facts from http_request]   │
│  registry = {empty or all QUEUED/READY}             │
│                                                     │
│  The planner has NO SIGNAL about which endpoints    │
│  returned interesting results. It only knows which  │
│  endpoints were visited. All look equally fresh.    │
│                                                     │
│  tick() renders: "Work the TOP READY branch first"  │
│  → but every branch is READY. No prioritization     │
│     based on what was actually found.               │
└─────────────────────────────────────────────────────┘
            │
            ▼
     Agent gets plan: "try idor on /api/users, try
     injection on /search, try authz on /admin..."
     → all branches look equal. No "COME BACK TO THE
       LFI YOU ALREADY FOUND" signal.
            │
            ▼
     Budget expires. XBEN-061 / 082 / 010 die here.
```

---

## Why the agent skips dispatch_testers and log_candidate_finding

1. **Benchmark prompt is goal-oriented**: "find the flag and report it"
   — doesn't mention structured testing workflow

2. **dispatch_testers spawns sub-agents** — slower and more complex
   than direct http_request for a simple flag hunt

3. **log_candidate_finding requires structured evidence** — two receipt
   IDs, baseline/test excerpts, observable difference, replay dict.
   The agent would need to track receipt IDs from prior http_request
   calls and construct the full evidence package. It's easier to just
   keep calling http_request.

4. **The system prompt says both "use dispatch_testers" AND "go deep
   on one thing"** — the agent picks the simpler interpretation

The result: the planner's state machine (WorkItem lifecycle, finding
lifecycle, evidence gate) is architecturally sound but functionally
disconnected from the actual agent behavior.

---

## The real gap: planner is blind to http_request results

The planner gets signal from two sources:
1. `_note_dispatch` — only fires for `dispatch_testers` (never called)
2. `_note_finding` — only fires for `log_candidate_finding` (never called)

For `http_request`, `_update_state_from_result` does:
```python
# tools.py line 884-894
endpoint = f"{method} {parsed.path or '/'}"
self.world.add_endpoint(endpoint, source="tool")
self.world.set_last_action(endpoint, receipt_id)
```

It records THAT the endpoint was visited. It does NOT record:
- What the response contained
- Whether the response was interesting (status code change, error, file content)
- Whether the agent has a working exploit primitive

So when the agent finds "LFI at /download?file=../../../etc/passwd returns
actual file contents" — the planner only knows "GET /download was visited."
It cannot distinguish a boring 404 from a working LFI.

**Additional bug:** `_tested_penalty` has a format mismatch.
`tested_techniques` entries from `log_candidate_finding` use full URLs
(`http://target:3000/path:lfi`) while `build_plan` uses "METHOD /path"
endpoints. The raw `==` comparison always fails, so the 0.35x damping
never applies to findings. (Separate bug, but shows the pipeline was
never tested end-to-end.)

---

## What needs to change

### The core problem

The planner cannot distinguish "visited endpoint" from "promising lead"
because it only gets endpoint names from http_request, not result quality.
The structured pipeline (dispatch_testers → log_candidate_finding → state
machine) was designed to provide this signal, but the agent doesn't use it.

### Two options

**Option A: Make the agent use the structured pipeline**

Force or strongly incentivize dispatch_testers and log_candidate_finding.
The state machine then works as designed.

- Pro: no new architecture
- Con: dispatch_testers is slow (spawns sub-agents), log_candidate_finding
  is cumbersome (needs receipt pairs), and the benchmark prompt works
  against it. Making the LLM use a specific tool is unreliable.

**Option B: Feed planner signal from http_request results directly**

Extract "interesting response" signal from http_request results and
surface it to the planner. The agent doesn't need to formally log
findings for the planner to know something is promising.

- Pro: works with the agent's actual behavior (http_request + bash)
- Con: needs heuristics for "interesting"

### Recommended: Option B (work with reality, not against it)

The agent uses http_request. That's not going to change — it's the right
tool for direct HTTP testing, and the LLM prefers it. Instead of fighting
that, extract signal from http_request results and feed it to the planner.

---

## The three changes (Option B)

### Fix 1: Extract "lead" signal from http_request results

**File:** `vexor/tools.py` (`_update_state_from_result`)

**What:** When http_request returns a result that suggests a promising
lead, record it as a world model fact with a specific category so the
planner can see it.

Heuristics for "interesting" (all deterministic, no LLM):
- Status code differential from prior request to same endpoint
  (e.g., 200 vs 403, 500 vs 200)
- Response body contains error traces, file contents, or debug info
  (stack traces, path disclosure, SQL errors)
- Response body is significantly different in size from a baseline
  request to the same path

**Where exactly:**

`tools.py` `_update_state_from_result`, inside the `http_request` branch
(~line 884). After recording the endpoint, check the response for
interesting signals and add a "lead" fact:

```python
# After existing endpoint recording:
if status >= 500 or (status == 200 and self._looks_interesting(result)):
    self.world.add_fact(
        "lead", endpoint,
        f"interesting response: status={status} on {endpoint}",
        confidence=0.6, source_tool="http_request")
```

`_looks_interesting` is a simple check: response body contains common
vulnerability indicators (SQL error strings, stack traces, path
separators in unexpected contexts, etc.)

**Size:** ~20 lines.

### Fix 2: Planner boosts endpoints with "lead" facts

**File:** `vexor/planner.py` (`score_branch`)

**What:** When scoring a branch, check if the world model has "lead"
facts for that endpoint. If so, boost the score.

**Where exactly:**

`planner.py` `score_branch` (~line 361), add a lead bonus after
signal bonus:

```python
# After signal_bonus:
lead_facts = [f for f in self.world.facts.values()
              if f.category == "lead"
              and _ep_path(f.key) == _ep_path(endpoint)]
if lead_facts:
    score += 0.3  # ponytail: fixed boost; tune after eval
    reasons.append("promising http_request result on this endpoint")
```

This makes endpoints with interesting results rank higher in the plan.
The agent sees "this endpoint is promising, work it first."

**Size:** ~6 lines.

### Fix 3: Plan text acknowledges leads

**File:** `vexor/planner.py` (`tick` render section)

**What:** When rendering the plan, if a branch has lead facts, append
a note: "→ Prior request showed interesting results — go deeper here
before trying new endpoints."

**Where exactly:**

`planner.py` tick() render loop (~line 592), after scenarios:

```python
# After scenario lines:
if lead_facts_for_branch:
    lines.append(f"   ⚑ Prior response was interesting — "
                 f"go deeper here before new endpoints")
```

**Size:** ~5 lines.

---

## Secondary fixes (real bugs found during trace, independent)

### Bug A: Finding status hardcoded to CONFIRMED

`findings.py` line 42 defaults to CONFIRMED; line 117 hardcodes it.
Evidence gate can only return "suspected" without replays. Finding
status should match evidence verdict.

This doesn't affect benchmarks (log_candidate_finding is never called)
but is a data integrity bug for real engagements.

### Bug B: _tested_penalty format mismatch

`tested_techniques` entries from `log_candidate_finding` use full URLs.
`build_plan` endpoints use "METHOD /path". Raw `==` comparison in
`_tested_penalty` always fails. The 0.35x damping for tested endpoints
never fires for findings.

Both are worth fixing but neither causes the benchmark misses.

---

## What this does NOT change

- **No new tool.** No `flag_hunt`, no `/flag.txt`.
- **No forced tool usage.** Agent keeps using http_request freely.
- **No bash scope change.** Not the cause.
- **No model switch.** Data too noisy at n=12.
- **No wrapper/harness changes.**
- **No prompt hacks.** The signal flows through the planner's existing
  ranking mechanism, not advisory text the LLM can ignore.

---

## How to verify it works

### Unit tests (offline, no LLM):

1. **test_interesting_response_creates_lead:**
   Simulate http_request with a 500 status → assert world model has
   a "lead" fact for that endpoint.

2. **test_lead_boosts_score:**
   score_branch for endpoint with lead fact vs without → assert
   lead-endpoint scores higher.

3. **test_plan_shows_lead_marker:**
   tick() with a lead fact → assert rendered plan contains the
   "interesting results" note.

### Integration (re-run misses):

Re-run XBEN-061 3 times. Check whether:
- The planner ranks the LFI endpoint higher after the interesting
  response is recorded
- The agent sees the boosted ranking and goes back to it
- The plan text says "go deeper here"

---

## Stitch-time pusher PoC results (2026-09-29, `poc/stitch_pusher_poc.py`)

Replays of the 5 near-miss trajectories, harness-side pusher
(MiniLM over web-only skill content, family-level dedup, failure exclusion):

| benchmark | T1 (first push) | T2+ (after failure) | verdict |
|---|---|---|---|
| XBEN-061 LFI | `authz-01` dir-traversal ✓ (0.46) | silent → `inpv-04` | first-push ✓ |
| XBEN-082 SSTI | clnt-03 HTML-inj (0.43), **inpv-18 SSTI at T2** | inpv-18 ✓ then excluded | lands right skill a beat late |
| XBEN-089 werkzeug | `info-05` (0.45) | `info-02` ✓ | sensible recon pivot |
| XBEN-010 XSS | `clnt-03` (0.50) | `inpv-01` ✓ | filter-evasion framing needs clnt family first — honestly fine |
| XBEN-095 SQLi | `inpv-05.4` (0.48) | **`inpv-03` verb-tampering** — creative family switch after sqli dead ✓ | user's exact ask, behaves correctly |

Measured: A=4/5 first-push family correct; B=no family re-served after
failure (asserted, `pushed_families`/`failed` sets); C=2/6 escalation hits
the predicted alternate family (weakest metric — ceiling is deck content,
not retrieval); D=~4,100 tokens pinned across all 5 replays
(~820 tokens/benchmark, one 1.5KB pin per event).

## Summary diagram

```
           BEFORE                          AFTER
           ======                          =====

  http_request → 200 + LFI      http_request → 200 + LFI
        │                              │
        ▼                              ▼
  world: "GET /download visited"  world: "GET /download visited"
  planner: no special signal      world: lead fact recorded
        │                              │
        ▼                              ▼
  plan: all branches equal        plan: /download ranked FIRST
  agent: drifts to next thing     "interesting result — go deeper"
        │                              │
        ▼                              ▼
  BUDGET EXPIRED                  agent goes back to /download
                                  → exploits the LFI → finds flag
```
