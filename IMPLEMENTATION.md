# Vexor v2 — Implementation Plan

Companion to DESIGN.md. Reordered by value-first: intelligence ships before
plumbing. One branch, one commit per phase (checkpoint = full test suite
green). Existing suite: `make test`
(`pytest tests/ -q --ignore=tests/test_pilot_juiceshop.py`).

---

## LLM budget constraint

All live testing uses the ARTEX OpenRouter credential:
- **Key:** `***REMOVED***`
- **Model:** `nvidia/nemotron-3-ultra-550b-a55b:free`
- **Base URL:** `https://openrouter.ai/api/v1`
- **Hard cap:** 50 requests/day (free tier, no credits purchased)
- **Rate limit:** 20 RPM

At 50 req/day, live Juice Shop runs must be **short and targeted** — not
full-surface scans. Plan accordingly:
- Unit/integration tests: mocked LLM (0 API calls)
- Smoke tests per phase: ≤10 API calls each (5 phases × 10 = 50/day max)
- Full benchmark run: only after all phases land, one day's budget

### Primary — OpenRouter (50 req/day, quality model)
```
VEXOR_LLM_PROVIDER=openai
VEXOR_LLM_MODEL=nvidia/nemotron-3-ultra-550b-a55b:free
VEXOR_LLM_BASE_URL=https://openrouter.ai/api/v1
VEXOR_LLM_API_KEY=***REMOVED***
```

### Backup — Ollama local (unlimited calls, weaker model)
```
VEXOR_LLM_PROVIDER=ollama
VEXOR_LLM_MODEL=qwen3:14b
VEXOR_LLM_BASE_URL=http://localhost:11434
```
Running: Qwen3-14B Q4_K_M (8.7GB), 58 tok/s gen / 142 tok/s prefill,
flash attention + Q8_0 KV cache on RTX 5070 Ti.

Use Ollama for:
- **Unlimited smoke/iteration runs** during development (no daily cap)
- **Unit test smoke runs** that need a real LLM but aren't quality-critical
- **Rapid planner iteration** — test whether the nag/ledger/scenario prompts
  parse correctly without burning OpenRouter quota

Use OpenRouter for:
- **Quality-gated smoke tests** (does the model actually produce good
  scenarios, not just parseable ones?)
- **Final per-phase validation** and benchmark runs
- **Any live engagement**

Switch by swapping `.env` values or passing `--provider ollama` at CLI.

---

## Execution order (reordered: intelligence first, plumbing second)

```
Phase 1 ──► Phase 0 ──► Phase 0.5 ──► Phase 2a ──► Phase 3a ──► Phase 2b ──► Phase 4 ──► Phase 3b
ledger      coupling    engagement    blind-spot   evidence     specialist   learned     control
(spine)     fixes       folders       nag only     prompt       prompts      skills      hypotheses
                                                   rewrite      (incremental)            (flagged)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
ships on existing session.py ──►  storage swap  ──►  coverage broadens ──►  compounds
```

---

## Phase 1 — TestLedger (FIRST — ships on existing session.py)

**Goal:** structured outcomes replace flat attempt strings. The spine.
Ships on existing `session.memory_*` backing — no storage rewrite needed.

### Steps

1. **`world_model.py`:**
   - `@dataclass TestRecord` (asset, technique, outcome, insight,
     receipt_id, worker, timestamp) + outcome validation:
     `outcome ∈ {confirmed, blocked_waf, no_signal, partial_signal, error}`
     — unknown values raise (harness-asserts rule: only harness code sets it)
   - `WorldModel.test_ledger: list[TestRecord]`, `add_test_record()`,
     `stagnant_directions()` (Counter, ≥3 tries, no confirmed)
   - `render_for_model(max_chars=800)` — per-technique counts + insights +
     explicit `UNTESTED` lines (taxonomy arg); coverage tails on aggregates
     (`"12 of 12 tested (33 untested)"`, never bare universal claims);
     confirmed findings evict from insight pool and show as `EXCEPTION:`
   - `_detect_patterns()` — numeric-ID fan-out, user-data endpoints,
     WAF-across-endpoints, hunt-the-exception (uniform control + <50%
     coverage → name divergent-prefix untested endpoints)
   - `render()` replaces the "Already Tested" dump with ledger output;
     append patterns section
   - serialize ledger in `to_dict` / `from_dict` (persists via existing
     `world.save()` → session memory KV, same as today)
2. **`tools.py` write points** (each ≤15 lines):
   - `verify_finding` → record with oracle verdict + receipt
   - `_run_canary_probe` → per-probe record
   - `_capture_receipt` → 4xx/WAF-signature responses during exploit-phase
     requests → `blocked_waf` / `error`
   - `note_finding` (unverified) → `partial_signal`
   - `dispatch_testers` aggregation → one record per tester run
3. **`planner.py`:** `_tested_penalty` becomes outcome-aware —
   confirmed→×0.1, blocked_waf→×0.4, no_signal→×0.35 (today's value),
   partial_signal→×0.75, absent→×1.0.

### Tests (0 API calls)

**New:** `tests/test_test_ledger.py`
- record → render shows technique counts, insight text, UNTESTED rows
- invalid outcome string raises (enforcement of harness-asserts rule)
- `stagnant_directions`: 3× same fingerprint no-win → flagged; with a
  confirmed → not flagged
- serialize/deserialize roundtrip through `to_dict`
- pattern detection: 3 numeric-ID endpoints → IDOR-surface pattern emitted
- **coverage tail:** 12 tested, insight rendered → output contains
  `"12 of 12"` AND `"(33 untested)"` — never a bare universal claim
- **confirmed evicts:** seed a confirmed record on one asset → insight
  regenerates WITHOUT that asset and WITH the `EXCEPTION:` line
- **hunt-the-exception:** 5 same-technique `no_signal` records + <50%
  coverage → pattern block names the untested divergent-prefix endpoints

**Updated:** `tests/test_planner.py` — penalty cases per outcome (5 quick
parametrized asserts).

### Smoke (≤10 API calls)

Spin up Juice Shop (`docker run --rm -d -p 3000:3000 bkimminich/juice-shop`),
run Vexor against it for ~8 turns with OpenRouter creds, verify state block
shows `## Test Coverage` with insights and UNTESTED rows.

### Gate

`make test` green. Smoke passes. `git commit`.

---

## Phase 0 — Coupling fixes

**Goal:** unblock clean diffs for Phase 0.5. Zero behavior change.

### Steps

1. **Move `_strip_yaml_frontmatter` / `_strip_defensive_sections`**
   - From: `app_async.py:2630, 2637`
   - To: `skill_loader.py` (module-level functions)
   - Update callers: `app_async.py`, `tools.py:3171`
2. **Move `cprint`/`mprint` to new `output.py`** (~20 lines)
   - Update callers: `subagent.py:28`, `tools.py`, `app_async.py`
3. **Delete `AsyncVexor._categorize_endpoint`** (app_async.py:2646)
   - Merge any unique patterns into `Planner._default_categorize`

### Tests (0 API calls)

- No new tests — existing suite is the regression check
- If regex sets merged: `test_categorize_unified` (≤20 lines)

### Gate

`make test` green. `git commit`.

---

## Phase 0.5 — Engagement folders replace sessions

**Goal:** one folder per engagement, delete session.py machinery.

### Steps

1. **New `engagement.py`** (~300 lines)
   - `Engagement` dataclass: id, root path, `engagement.json`
   - `create/save/load/list` — reuse `SafeSessionWriter` atomic rename;
     generation counter inside each JSON file
   - `list_engagements()` = `os.scandir` sorted desc
2. **Move domain logic out of session.py**
   - `normalize_path_to_template` → `world_model.py`
   - `Credential` → merge with `credentials.py`'s `CredentialRef`
   - Retest queue → deleted (candidate state transition covers it)
3. **Re-wire memory KV** — API surface unchanged, backing = engagement dict
4. **WorldModel persistence** → `engagement.save("world.json")`; delete
   legacy migration readers (clean break)
5. **Durable receipts** → `receipts/r-NNNN.json` on disk; fallback read
6. **messages.jsonl** — append-only, one JSON line per turn
7. **findings.json** — written at confirm-time + finish
8. **app_async glue** — `Engagement` replaces `SessionManager`/`Session`
9. **Delete `catalog.py`**

### Tests (0 API calls)

**New:** `tests/test_engagement.py`
- roundtrip: create → save world+ledger → load → deep-equality
- generation guard: corrupt gen 5 / gen 4 → load returns gen 4 state
- **secret hygiene:** env var `VEXOR_TEST_TOKEN=hunter2` → save → walk
  every file in folder → assert `b"hunter2"` in none
- list ordering

**New:** `tests/test_receipts_durable.py`
- capture → disk exists → evict from memory → `receipt_read` still works

**Deleted:** `test_catalog.py`, `test_session_catalog.py`,
`test_session_integrity.py`, `test_session_lifecycle.py`,
`test_sessions_dashboard.py`

**Ported:** `test_engagement_loading.py`, `test_tool_integration.py`,
`test_scratchpad.py`, `test_world_model.py`, `test_candidate_findings.py`

### Smoke (≤5 API calls)

REPL boot → `/engage` → new folder appears → 3-turn conversation →
Ctrl-C → restart → state restored from folder.

### Gate

`make test` green (with deleted test files removed). Smoke passes.
`git commit`.

---

## Phase 2a — Blind-spot nag + stagnation (nag only, no new prompts)

**Goal:** planner surfaces untested classes. Code-only, ~20 lines.

### Steps

1. In `planner.py tick()`, every 3rd tick: compute
   `untested = taxonomy - {r.technique for r in ledger}` → append
   `**UNTESTED: ...** (top 3 by prior)` to plan text
2. Append `stagnant_directions()` output when non-empty
3. `TOP_LLM_BRANCHES` 3→5; ≥1 untested-class branch in LLM scenario set

### Tests (0 API calls)

**New:** `tests/test_blind_spots.py`
- ledger with 4 techniques tested → nag lists only untested
- all tested → no nag
- untested branch forced into LLM set

### Gate

`make test` green. `git commit`.

---

## Phase 3a — Evidence-anchored prompt rewrite (no control hypotheses yet)

**Goal:** LLM scenario proposals cite observations, not category templates.

### Steps

1. **Rewrite `_llm_propose` prompt:** observations block (top facts +
   ledger insights), already-tested block (outcomes per class), untested
   list → "Propose 3-5 scenarios JUSTIFIED BY the observations. Cite
   the observation each builds on."
2. **Scenario schema** gains `justification: str` (prompt-level)
3. **Cache key** gains hash of ledger outcomes + top fact ids
4. `_EDGE_CASE_CATALOG` stays as offline fallback

### Tests (0 API calls)

**New:** `tests/test_evidence_scenarios.py`
- mock `llm._invoke` → capture prompt → assert observations block,
  ledger outcomes, untested list present
- cache: same evidence → 0 LLM calls; new record → 1 call

### Smoke (≤10 API calls)

~6-turn Juice Shop run, inspect planner traces: scenarios reference
specific observations.

### Gate

`make test` green. Smoke passes. `git commit`.

---

## Phase 2b — Specialist prompts (incremental, as gaps are felt)

**Goal:** pair taxonomy expansion with real executor prompts.

### Steps

1. Add specialist prompts ONE AT A TIME, starting with highest-value:
   `jwt.txt` → `graphql.txt` → `race-condition.txt` → others as needed
2. Each prompt: derived from matching WSTG skill, wrapped in existing
   format (mechanism → techniques → Proof → Pitfalls → chain hooks),
   appends `common-prompt.txt` Confirmation Protocol
3. Update `_analyze_request_for_testers` heuristics + `type_to_file`
   per prompt added
4. Expand `_ATTACK_TAXONOMY` per prompt added

### Tests (0 API calls)

**New:** `tests/test_specialist_prompts.py` (file-lint)
- each vuln/ prompt: exists, non-empty, has Proof + false-positive marker
- catches broken `type_to_file` mappings

### Gate

`make test` green per prompt added. `git commit` per batch.

---

## Phase 4 — Learned skills (cross-engagement)

**Goal:** confirmed novel vectors land in the skill tree.

### Steps

1. **New `learned_skill_writer.py`** (~150 lines)
   - `maybe_write(candidate, engagement_id)` — gate: `state=="confirmed"`
     AND harness oracle verdict confirmed
   - `_generalize(text)` — strip hostnames/IPs/ports/tokens/accounts
   - Dedupe on `(vuln_class, normalized_signature)` → bump
     `verified_count` on existing file
   - Write to `.vexor-skills/skill/LEARNED/<vuln_class>/<slug>/SKILL.md`
   - **Manual review gate for first N engagements:** write to
     `LEARNED/.pending/` first; operator promotes via
     `vexor learn promote <slug>`. Remove gate once generalizer is trusted.
2. **Hook:** `verify_finding` confirmed path → `maybe_write`
   (fire-and-forget, errors logged not raised)
3. **SkillLoader:** zero changes; add `LEARNED` to `_offensive()` filter

### Tests (0 API calls)

**New:** `tests/test_learned_skills.py`
- generalization: hostname, IPv4, JWT-shaped string → none survive
- gate: only `confirmed` candidates write; `noticed`/`refuted` → nothing
- dedupe: second same-signature → `verified_count: 2`, no new file
- end-to-end: write → `SkillLoader().build_index()` → findable by CWE;
  `SkillRouter.match` includes it

### Gate

`make test` green. `git commit`.

---

## Phase 3b — Control hypotheses (behind a flag, experimental)

**Goal:** defensive reasoning generates targeted bypass scenarios.

**Flag:** `VEXOR_CONTROL_HYPOTHESES=1` (off by default until validated)

### Steps

1. When ledger shows defensive fingerprints (≥5 uniform 4xx, WAF
   signatures, CSP) AND flag is on: inject blue-team instruction into
   planner prompt: "You are the defensive engineer. Name the likely
   control and its 3 classic misconfigurations."
2. Parse answer into `control_model` facts: `confidence=inferred`,
   `predicted_bypasses: [...]`, `falsifier: "..."`
3. Scenario proposer: "where a control hypothesis exists, attack its
   predicted_bypasses"
4. Hypothesis lifecycle: confirmed variant → graduates to observed;
   all variants no_signal → retired from active rendering

### Tests (0 API calls)

- mock LLM → seed 5 uniform-403 records → prompt contains
  defensive-engineer instruction; mocked answer parses into facts
- hypothesis lifecycle: confirmed → graduated; all-miss → retired

### Smoke (≤10 API calls)

One targeted Juice Shop run with flag on; inspect traces for
hypothesis → bypass → test cycle.

### Gate

`make test` green. Smoke passes. Keep flag off in default config
until ≥3 runs show useful hypotheses. `git commit`.

---

## API budget allocation

| Phase | Unit tests | Smoke | Total |
|-------|-----------|-------|-------|
| 1 (ledger) | 0 | ≤10 | 10 |
| 0 (coupling) | 0 | 0 | 0 |
| 0.5 (folders) | 0 | ≤5 | 5 |
| 2a (nag) | 0 | 0 | 0 |
| 3a (prompt) | 0 | ≤10 | 10 |
| 2b (prompts) | 0 | 0 | 0 |
| 4 (learned) | 0 | 0 | 0 |
| 3b (hypotheses) | 0 | ≤10 | 10 |
| Final bench | 0 | ≤15 | 15 |
| **Total** | **0** | **≤50** | **≤50** |

Fits in one day's free-tier budget if all smokes run on the same day.
Realistic: spread across 2-3 days, smoke only the phase you just landed.

---

## Commit summary (new order)

| Order | Phase | New files | Deleted files | Tests |
|-------|-------|-----------|---------------|-------|
| 1 | 1 (ledger) | test_test_ledger.py | — | +1 |
| 2 | 0 (coupling) | output.py | — | +0-1 |
| 3 | 0.5 (folders) | engagement.py + 2 test files | catalog.py + 5 tests | +2/−5 |
| 4 | 2a (nag) | test_blind_spots.py | — | +1 |
| 5 | 3a (prompt) | test_evidence_scenarios.py | — | +1 |
| 6 | 2b (prompts) | vuln/*.txt (incremental) + test_specialist_prompts.py | — | +1 |
| 7 | 4 (learned) | learned_skill_writer.py + test | — | +1 |
| 8 | 3b (hypotheses) | — | — | +tests in existing files |
