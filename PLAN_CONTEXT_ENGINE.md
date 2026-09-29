# Plan: Context Engine (Phase 1) and Harness-Driven Lead Exploitation (Phase 2)

Status: **proposed, for review** — no code written yet.

## Problem statement (what the data actually shows)

From `benchmarks/results/xbow-20260928-220733.json` (post lead-signal fix):

| Metric | Observed |
|---|---|
| Input tokens per run | 591K–800K (five benchmarks) |
| cache_read_tokens | **0, every run** — caching never engages |
| Tool results to main-loop LLM | capped at 2000 chars by existing `_truncate_for_history` (app_async.py:1429→1678) — dumb cap: no signal preservation, no head/tail, and **sub-agents bypass it entirely** (subagent.py:476 feeds `[:30000]` raw to their LLM) |
| Tool results to session memory | raw `[:30000]` dump (app_async.py:1362–1366) |
| Context digest cadence | `iteration % 3 == 0` — state injected every 3rd turn, **appended**, never replaced (app_async.py:1442–1467) |
| Dominant token driver | history accumulation + 51 tool schemas (~10K) + system prompt, all re-sent per turn with zero caching |
| Outcome | 010/061/082 = `agent_miss_budget`; 089/095 captured |

Two distinct problems:

1. **Context flooding**: ~24K average tokens per LLM call, recapped from scratch every turn, digests accumulating (i3, i6, i9, i12 all in history simultaneously). The model drowns in stale state.
2. **No follow-through enforcement**: the planner *suggests*, textually, and the model ignores it. We proved this: lead-signal boosting flipped 089/095 (model noticed), but 010/061/082 still drifted.

Phase 1 fixes problem 1. Phase 2 fixes problem 2 by having the **harness** spawn/focus exploitation, mirroring how Anthropic, OpenAI and Cognition structure agents (state-machine-orchestrated context windows, not LLM-chosen tool loops).

---

## Wiring map — which file, which function, which line

This is the ground truth: every component below names its file, the function it lives in or replaces, the callers it must not break, and the exact junction where it connects.

### Data flow today (verified by reading the code, not remembered)

```
run_agent loop (app_async.py:1217)
  │
  ├─ _invoke_llm(messages, system, tools)               app_async.py:1270
  │     system = _build_system_prompt()   ← built ONCE at line 1200, NEVER rebuilt
  │     tools  = get_tools_for_bedrock()  ← built ONCE at line 1199, NEVER rebuilt
  │     messages grow every turn, never pruned (50K-token compaction is the only exit)
  │
  ├─ tool executes → execute_tool(name, input)            tools.py:900
  │     └─ _update_state_from_result(...)                 tools.py:903
  │          http_request branch (tools.py:923–940):
  │            add_endpoint ✓  set_last_action ✓  lead fact ✓   mark_failed ✗ (the gap)
  │     └─ _capture_receipt → ReceiptStore.capture        tools.py:816 (full pre-truncation result)
  │
  ├─ execute_single_tool returns result                   app_async.py:1369–1373
  │     session.memory_write(tool_result_*) ← raw [:5000]  app_async.py:1362
  │
  ├─ _truncate_for_history(content, 2000)                 app_async.py:1429
  │     existing dumb cap — preserves receipt_id/status, blind-cuts body,
  │     zero signal awareness. THIS is the interceptor's seam.
  │
  ├─ stitch every 3rd turn: appends [CONTEXT DIGEST]      app_async.py:1442–1467
  │     accumulate-only; old digests stay in history forever
  │
  └─ _sanitize_messages → Bedrock                         app_async.py:1637, 1547

Sub-agent path (dispatch_testers → SubAgentRunner):
  SubAgentRunner._execute_tools_parallel                  subagent.py:434–476
    result fed to sub-agent LLM RAW at [:30000]           subagent.py:476 — NO truncation hook exists
  SubAgentRunner ↔ world_refresh every 3 iters            subagent.py:274 — separate messaging loop
```

### Phase 1 wiring

| # | Component | File & anchor | Seam — where it plugs in |
|---|---|---|---|
| 1A | Signal-aware interceptor | `vexor/tools.py` — new module-level `filter_tool_output(name, result_dict) -> str` next to `_response_is_interesting` (tools.py:85) | **Replaces the body of `_truncate_for_history`** (app_async.py:1678) — one-line internal swap keeps both existing call sites (1429 in main loop, and a new call added at subagent.py:476). Single function, single place, both loops. Input = parsed result dict (not string) so signal detection reuses `_INTERESTING_BODY_PATTERNS` directly. |
| 1A | `receipt_read` tool | `vexor/tools.py` — new `_build_receipt_read_tool`, registered alongside others in `get_tools_for_bedrock` (tools.py:997 region) | Reads `self.receipt_store.get(receipt_id)` — accessor already proven in evidence path (tools.py:4163). |
| 1B | Per-turn state message | `app_async.py` — replaces lines 1442–1467 wholesale | New method `_replace_state_message(messages, block)`: finds prior state msg by sentinel prefix `[STATE iter=`, splices in fresh one. Called every turn before `_invoke_llm` at app_async.py:1270. |
| 1B | Sliding window pruner | `app_async.py` — new `_prune_window(messages)` | Called inside `_replace_state_message`'s caller — order is: boundary check → steering → **prune+state** → invoke. Prune rule: walk `messages` backwards, keep last 5 (assistant,user) pairs counting tool_use/tool_result blocks as atomic units; stop at pair boundary, never mid-pair. |
| 1C | `mark_failed` on http path | `tools.py:936` — after the `_response_is_interesting` guard in `_update_state_from_result` | Adds ~4 lines: on non-interesting or non-2xx, `self.world.mark_failed(endpoint, params_summary, technique_from_url_params)`. Feeds existing "Already Tested" render (world_model.py:336) for free. |
| 1D | Every-turn tick | `app_async.py:1450` — the `tick` call moves from the stitch block into `_replace_state_message`'s caller | Planner `tick(iteration, budget)` now runs every loop iteration; its render goes into Buffer 1, replacing today's `%3` gate at line 1442. |
| 1E | Static/dynamic prompt split + cache point | `app_async.py:_build_system_prompt` (1860) + `_invoke_llm` (1634) | Split at line 1909 before `prompt_parts` assembly: everything target/session-specific (1866–1907) moves into Buffer 1's state block; the static remainder is hashed and rebuilt only if changed. `_invoke_llm` body gains `"system": [{"type":"text","text":static,"cache_control":{"type":"ephemeral"}}, {"type":"text","text":dynamic}]` — gated try/except with `llm._http_invoke` untouched for the non-Bedrock fallback path. |
| — | Sub-agent truncation sharing | `subagent.py:476` | Add: `content = filter_tool_output(tool_name, result)` — one line, the same function the main loop uses. Zero duplication, lazy rule upheld. |

### Phase 2 wiring

| # | Component | File & anchor | Seam — where it plugs in |
|---|---|---|---|
| 2A | Lead registry state | `world_model.py` — new fields on `WorldModel`: `active_lead`, `completed_leads` | Set/cleared from `app_async.py` only (single writer — avoids the threading mess of letting ToolRegistry reach upward). Persisted via existing `to_dict`/`from_dict` (world_model.py:493/523 show the pattern — add two keys, done). |
| 2A | Signal classifier + `SIGNAL_TO_SKILLS` | promote from `poc/stitch_pusher_v2.py` → `vexor/lead_signals.py` (new file, ~120 lines) | Called from `_update_state_from_result`'s lead branch (tools.py:936) to enrich the lead fact: `lead:<endpoint>` gets `signal=<type>` so app_async can read it without re-classifying. |
| 2B | Harness spawn point | `app_async.py` — immediately after tool execution batch, before next `_invoke_llm` (between lines 1435 and 1437) | New `_maybe_spawn_lead(tools_executed)` → builds `SubAgentTask` + `SubAgentOrchestrator` and starts it as a **background `asyncio.create_task`** (isolated parallel) — main loop keeps running. Sets `world.active_lead`. Auth-surface endpoints (login/session/token) instead `await` it inline (sequential fallback). Calls the orchestrator from the async main loop directly, bypassing the to_thread/`asyncio.run` nest that exists only because dispatch_testers is tool-shaped (tools.py:2904–2909 comment). **Smoke-test this call path first.** Dedupe guard keys off `(endpoint, signal, tier)`. |
| 2B | Endpoint reservation advisory | `app_async.py` — main-loop tool wrapper (execute_single_tool, line 1339 region) | After a main-loop tool returns, if it was `http_request` to a reserved endpoint, append `"[note] endpoint reserved by harness exploit sub-agent — work other branches"` to the filtered content string. Advisory, not a block; never applied to sub-agent loop calls. |
| 2B | TUI visibility of harness spawn | `app_async.py` + `vexor-tui/src/types.ts` + `tui.ts` | Two seams (see TUI section below): set `reg.subagent_orchestrator = orch` at spawn (tools.py:2901 does this for dispatch; harness spawn must do the same or agents panel stays blind), and include `active_lead` in `_build_state` (app_async.py:2852 dict) with matching `StateEvent.lead` field in types.ts. |
| 2B | `_build_agent_prompt` refactor | `tools.py:2689` closure → module-level `_agent_prompt_for(attack_type, reason, skill_loader)` | dispatch_testers passes through unchanged output; harness passes pinned playbook content once the `SIGNAL_TO_SKILLS` tier selects it. Byte-identical regression test harness for the closure's existing callers. |
| 2B | 6-iteration sub-agent cap | `SubAgentTask(max_iterations=6)` at spawn site | The 15-turn default in dispatch_testers (tools.py:2879) stays as-is for the LLM-initiated path; harness-initiated leads get the tighter bound. |
| 2C | Post-lead steering (+ TUI mirror) | `app_async.py` — `_steering_queue.put_nowait(...)` AND `cprint(...)` after sub-agent returns | Steering consumption at lines 1243–1265 injects it for the model; the cprint emits the same text to stdout → TUI log listener (app_async.py:2727–2730) shows the operator. Verified gap: steering alone never reaches the TUI. |
| 2D | Spawn gates (no magic cap — budget-gated) | `app_async.py` — guards inside `_maybe_spawn_lead` | Three gates, all on existing units: (1) concurrency = 1 active lead (`world.active_lead is None`); (2) sub-agent-turn headroom: `budget.max_subagent_turns - used >= 6` (the *sub-agent* pool — earlier wording incorrectly used `agent_turns_remaining`, which is the wrong counter since harness spawns consume `consume_subagent_turn`, budget.py:54); (3) `(endpoint, signal, tier)` dedupe. Under the default `max_subagent_turns=20` this naturally allows ≤3 sequential leads in a 25-turn benchmark — the "cap=4" effect without the constant, and no artificial cliff in longer real engagements. |

### TUI integration (verified against the real bridge + renderer)

The TUI is a Node subprocess (`vexor-tui/src/tui.ts`) reading NDJSON from `run_tui_bridge` in app_async.py:2703–2709 — exactly two channels, both already built:

| What the TUI shows | Where it comes from | Covered by this plan? |
|---|---|---|
| EXECUTION LOG lines | `cprint` → `set_output_listener` → `{"type":"log",...}` (app_async.py:73–82 listener, 2714–2730 bridge) | **Free** for Phase 1&2 — interceptor messages, lead spawns, tier advancement all surface if they call `cprint`. New code: Phase 2 lead events explicitly `cprint`ed. |
| Agent dots + AGENTS section dots (main + sub-agents) | `_build_state` reads `getattr(reg, 'subagent_orchestrator')` (app_async.py:2826–2830) — set ONLY by dispatch_testers at tools.py:2901 | **Gap found**: harness-initiated spawn must set `self.subagent_orchestrator = orchestrator` (same one-liner dispatch uses) or the lead sub-agent is invisible in the header. One line, same site as the spawn. |
| Cost panel `cached` tokens row | `cost["cache_read_tokens"]` already piped (types.ts:60 → tui.ts:353) | **Free** — when 1E lands, the row starts showing non-zero without any TUI code change. |
| Budget bars (turns/requests/time) | `budget.summary` via `_build_state` (app_async.py:2822) | **Free** — sub-agent turn consumption already shows up because the budget object is shared. |
| FINDINGS + `F n` badge | `finding_store.list_by_status()` → status field (app_async.py:2802–2813) | **Free** — CANDIDATE status already flows; renderer distinguishes only dismissed/approved (tui.ts:395) which is fine. |
| CONTEXT tab `techniques_tested`/`failed_approaches` | counts from world model (app_async.py:2847–2848) | **Free** — 1C's `mark_failed` wiring makes these counts actually move for http_request; no TUI change needed. |
| ACTIVE LEAD banner | nothing today | **One seam**: add `"lead": {"endpoint","signal","tier"}` to the `_build_state` dict + a 6-line renderer block in OVERVIEW tab. Explicitly minimal — no new tab. |

Total TUI-side code: one type field, ~15 lines in tui.ts, zero structural changes.

### Junctions that already exist and are REUSED, not rebuilt

- `_steering_queue` (app_async.py:1243) — agent-visible mandatory messages, no new channel.
- `_response_is_interesting` (tools.py:85) + lead fact write (tools.py:937) — the Phase 2 trigger is already wired; Phase 2 only upgrades what the fact *contains* (structured tuple vs. string) and who *acts on it*.
- `world.render(max_chars)` (world_model.py:~330) — Buffer 1's renderer already exists.
- `tick().decisions` (planner.py:634) — currently dropped on the floor (only `.render` consumed). Phase 2 makes `stop_hint` consumable, but that consumes the existing decision, it doesn't change the planner.
- Sub-agent orchestration (subagent.py + tools.py:2850–2919) — complete and tested; Phase 2 is a *caller*, not a rebuild.

### What each file diff should look like when we're done

| File | Phase 1 | Phase 2 |
|---|---|---|
| `vexor/tools.py` | +filter_tool_output, +receipt_read tool, +4 lines mark_failed, +signal field on lead fact | +_agent_prompt_for (moved closure) |
| `vexor/app_async.py` | +_replace_state_message, +_prune_window, −stitch block (1442–1467), prompt split, cache-control body | +lead registry accessors, +_maybe_spawn_lead, +reserved-endpoint advisory, +steering on return, +cprint of lead events for TUI, +lead field in `_build_state`, +`reg.subagent_orchestrator` one-liner |
| `vexor/world_model.py` | — | +active_lead/completed_leads fields + persistence |
| `vexor/subagent.py` | +1 line sharing the interceptor | — |
| `vexor/lead_signals.py` | (new, promoted PoC map) | (new, promoted PoC map) |
| `vexor/planner.py` | — | nothing — decisions consumed, planner untouched |
| `vexor/llm.py` | — | — |
| `vexor-tui/src/types.ts` | — | +Optional LeadInfo field on StateEvent |
| `vexor-tui/src/tui.ts` | — | +~15-line ACTIVE LEAD block in OVERVIEW |
| `benchmarks/*` | unchanged | unchanged |
| `vexor-tui/*` otherwise | **unchanged** — cprint bridge, budget/cost/context rows all flow without new code | — |

---

## Phase 1 — Context Engine (dual-buffer, interceptor, window)

Mechanical context management per `ai_harness_context_efficiency_guide.md` §§1–3. No behaviour changes to tool semantics; only what enters the LLM payload and when.

### 1A. Tool Result Interceptor (`filter_tool_output`)

One shared function in **tools.py** (next to `_response_is_interesting`, tools.py:85), operating on the parsed result **dict**, not the JSON string.

Call seam (main loop): the existing dumb `_truncate_for_history` cap (app_async.py:1678, invoked at 1429 for every tool result entering history) gets its internals replaced by a call to `filter_tool_output(tool_name, parsed_dict)`. Session-memory writes (app_async.py:1362) keep receiving the full result — those are disk, not tokens.

Call seam (sub-agents): add the same call at subagent.py:476, which today feeds `result_str[:30000]` raw to sub-agent LLM calls with no truncation at all.

World-model ingest order is unchanged and already correct: tools.py:900 runs `_update_state_from_result` on the full result *before* history truncation, and `_capture_receipt` (tools.py:816) already persists full bodies. The interceptor only changes what the *LLM* sees.

Rules (per tool type):

| Tool | Rule |
|---|---|
| `http_request` / `burp_send_request` / `webfetch` | Boring (2xx/3xx/404, no signal match): status + headers + first 500 chars body. Interesting (matches `_INTERESTING_BODY_PATTERNS` or 5xx): status + headers + **matched line with ±3 context lines** + body tail 500 chars. Never truncate past a matched lead line. |
| `bash` | exit 0 → `[exit 0, N lines hidden. Head/tail:]` head 10 + tail 10 lines. exit != 0 → stderr head 15 + tail 15. |
| everything else | hard cap 2 KB |

Cap: **2 KB per tool result** into *both* LLM loops. This is no change for the main loop (already 2000 chars) but reduces sub-agent payloads from ≤30 KB to ≤2 KB, and adds the signal-aware part the current cap lacks.

New tool: `receipt_read {receipt_id}` — returns full stored body (capped 8 KB). Closes the devil's-advocate hole: truncation without a rehydration path is irreversible data loss. Registered in ToolRegistry, ~30 lines, reuses `ReceiptStore.get` (proven at tools.py:4163).

### 1B. Dual-Buffer Message Assembly

Replace "append digest every 3 iterations" with:

- **Buffer 1 — pinned state block.** Rendered fresh **every turn** (not every 3): `world.render(max_chars=1200)` + planner `tick().render` + active-lead block (Phase 2 slot, empty in Phase 1). Injected as a **user message marked for replacement** — each iteration deletes the previous state message (tracked by index, not content matching) and inserts the new one in the same position.
- **Buffer 2 — sliding window.** `messages` hard-capped at last 5 turns = 10 message objects (assistant tool_use + user tool_result pairs). Pruned in `run_agent` before `_invoke_llm`. **Turn 0 user message (task + target) is exempt from pruning.**
- The existing `world.compact()` (TOKEN_THRESHOLD = 50K, world_model.py:54) becomes a last-resort failsafe; with 1A+1B it should effectively never fire under 25 turns. No changes to compaction logic itself.

### 1C. Negative-knowledge wiring for `http_request`

`mark_failed(endpoint, payload, technique)` (world_model.py:133) is only reached from `dispatch_testers`/`log_candidate_finding` paths (tools.py:1475, 4205). Direct `http_request` never populates it — which is exactly how the agent re-tests `GET /download?file=../../etc/passwd` variants on 061. Wire into `_update_state_from_result` (tools.py:923–940): for each http_request with a non-2xx or boring-body outcome, record `endpoint:param-name` in tested_techniques. This is what makes the sliding window in 1B safe: "already tried that exact thing" survives history pruning because it lives in the world model's "Already Tested" render section (world_model.py:336–341), not in deleted messages.

### 1D. Every-turn planner tick

Planner `tick()` currently runs on the %3 cadence and its output only reaches the model via the stitch digest. Move it into the per-turn state block (1B). Cost is trivial (<5 ms, regex + dict ops). The `%3` gating for digest injection disappears entirely. **Do not touch planner scoring/lead logic** — that's working code.

### 1E. Bedrock prompt caching

`_invoke_llm` (app_async.py:1634) builds one flat body. `system` becomes a list: `[{text: static_instructions, cache_control: ephemeral}, {text: dynamic_state, no cache}]`. Static half (persona, rules, target) must be byte-identical across turns — currently `_build_system_prompt` embeds session context and memory-key lists (lines 1866–1884) which change per turn; split it: static template + the dynamic parts move into Buffer 1. Expected effect: cache_read_tokens > 0, input cost per turn drops roughly in half even before 1A/1B savings. If the Bedrock/write-point format for this model id doesn't accept cache_control, gate behind a single try/except and log once — **never let caching crash the loop.**

### Phase 1 verification

- New unit tests (extend existing pytest suite, 220 currently green):
  - interceptor: boring 200 truncated, 500-with-SQL-error preserves matched line + tail, >2KB input produces ≤2KB output, receipt_id present in output;
  - `receipt_read` round-trips a stored body;
  - window pruner never orphans a tool_use without its tool_result (Bedrock rejects these — this is why we prune at pair granularity, and explicitly test an assistant message carrying 3 parallel tool_uses);
  - `mark_failed` triggered via `_update_state_from_result` for http_request path;
  - state message replacement: after N turns, exactly one `[STATE]` block exists in `messages`.
- Offline replay quality gate: run `benchmarks/offline_bench.py` (existing zero-cost suite) — must stay green.
- **Live verification needs working Bedrock auth** (last probe: `BEDROCK_API` key 403s, expired overnight 2026-09-28→29). On restored key: one 5-run xbow pass. Success = token telemetry visibly drops (expect ~60–80% per-turn input reduction, logged from `llm.py` usage fields), 089/095 remain captured (no regression), runtime per bench not materially degraded.

### Phase 1 — edge cases and expected failures

1. **Orphaned tool_use/tool_result pairs.** Bedrock 400s if a user message contains a tool_result for an id not in the immediately-preceding assistant tool_use. Pruning at message granularity (not pair granularity) will cause this. Mitigation: prune pairs; test with parallel tool calls (the loop supports them — app_async.py:1337 `EXECUTING N TOOL(S)`).
2. **Info loss from truncation breaks a real exploit.** Mitigations: receipt_read tool + matched-line preservation in interceptor + 500-char tail. Residual risk accepted; benchmark pass post-change is the check. If 089/095 regress post-change, the interceptor is where we look first.
3. **cache_control field rejected by model** → silent fallback, no crash; log a warning once.
4. **State message replacement misfires** if any code path mutates `messages` by append during the turn (steering at 1260–1265 does exactly this). Order of operations matters: prune → replace state → append steering. Enforced by making steering injection the last step before invoke, and the test in verification.
5. **Memory list hint in system prompt** (app_async.py:1874–1884) changes as memory grows → busts cache. Moves to Buffer 1. Deliberate.
6. **Subagents share `messages`?** subagent.py maintains its own per-task `messages` — the Interceptor must be the single shared function to avoid two copies of the rule. Confirm call sites in `SubAgentRunner` before finalizing.

---

## Phase 2 — Harness-Driven Lead Exploitation

Only starts after Phase 1 lands and the 5-bench baseline re-runs clean. This is the auto-follow-up: the harness, not the LLM, initiates exploitation of detected leads.

### 2A. Lead Lifecycle (new, ~150 lines in planner.py + app_async.py)

World model already records lead facts (`lead:<endpoint>`, tools.py:937–940 — shipped in the lead-signal commit). Phase 2 upgrades facts to structured state:

```
LeadRegistry (on AsyncVexor, not a new file — world model field):
  active_lead: {endpoint, signal_type, tier, receipts: [...], turns_spent}
  completed_leads: [(endpoint, signal_type, outcome)]
```

Signal classification reuses the PoC-verified deterministic regex table (`stitch_pusher_v2.py` `_SIGNAL_PATTERNS`, scored 5/5 first-push) — promoted from poc/ into `vexor/` with its tests, minus the embedding/scoring code (proven unnecessary, PoC v1 vs v2 write-up in `poc/`).

### 2B. Harness-Spawned Exploitation Sub-agent

Trigger: lead fires in `_update_state_from_result` AND no lead currently active AND budget remaining > threshold AND the (endpoint, signal, tier) tuple not in `completed_leads`.

The harness (app_async.py, between tool execution and next LLM call) directly constructs the existing `SubAgentOrchestrator` + `SubAgentTask` path (tools.py:2850–2919, subagent.py:672) — **without waiting for the LLM to call dispatch_testers**:

- `name = mapped attack type` (SQLi→injection.txt specialist prompt, etc. — the mapping table in `_build_dispatch_testers_tool` is reused, not duplicated: refactor `_build_agent_prompt` out of the closure into a module function both callers use).
- `tool_names = ["http_request", "log_candidate_finding", "skill", "think", "memory_read", "receipt_read"]` — the existing `_VULN_TOOLS` plus the new receipt_read.
- `system_prompt` = specialist prompt + common prompt + the pinned skill tier (first tier of `SIGNAL_TO_SKILLS[signal]`, tactically extracted ~1.5 KB — see 1A skill-carve-out below) + the raw interesting-response evidence that triggered it.
- `max_iterations = 6` (tighter than the 15 `dispatch_testers` uses — this is one lead, one playbook).
- **Isolated parallel**: the harness sub-agent runs as a background asyncio task while the main loop keeps working — the isolation unit is the **endpoint**, not a namespace. On spawn, `world.active_lead.endpoint` is reserved; `http_request` results to a reserved endpoint get an advisory annotation *appended* by the main-loop wrapper (never a hard block, never a changed schema): `"[note] endpoint reserved by harness exploit sub-agent — work other branches"`. Default off for sub-agents' own calls, which intentionally hit the reserved endpoint.
- **Sequential fallback for auth-surface only**: if the lead endpoint matches login/session/token patterns, the main loop pauses for the sub-agent's ≤6 iterations instead — concurrent hammering of the same auth surface risks lockouts/rate limits that poison both streams. One pattern check at spawn time, not a new state machine.

Exit: sub-agent finishes; its `log_candidate_finding` calls (or lack thereof) feed the existing planner `_note_finding` path. If nothing found → tier advance for (endpoint, signal), recorded in world model tested_techniques (`endpoint:skill-name` entries, world_model.py:139 — already keyed exactly this way) so both planner damping and post-compaction persistence work unchanged. Tier advance = **respawn with fresh snapshot** (per the immutability rule in the blackboard doc), never prompt-patching a running sub-agent.

### 2C. What the main-loop LLM sees during and after

- During lead: main loop keeps running its normal turns on non-reserved endpoints. The Buffer-1 state block gains an `ACTIVE LEAD` line (endpoint, signal, tier, iterations spent) so the model knows the endpoint is covered; reserved-endpoint requests get the advisory note appended to their tool result.
- On sub-agent completion: **two emissions** — (a) a steering message via `_steering_queue` (app_async.py:1243–1266) telling the model the outcome: `"LEAD RESOLVED/EXHAUSTED: {endpoint} — {finding filed | tier advanced | deck empty}. Receipt: {id}."`; and (b) the same text via `cprint` so the TUI operator sees it too — the steering queue alone is invisible to the TUI (verified: lines 1243–1265 inject without emitting).

### 2D. Cost circuit-breakers (devil's-advocate items built in, not after)

- **Budget-gated spawning, no magic cap**: spawn only when (1) no active lead, (2) sub-agent turn headroom ≥ 6 (`budget.max_subagent_turns - used >= 6` — the sub-agent pool, not agent turns), (3) `(endpoint, signal, tier)` not seen. Default budget of 20 sub-agent turns = naturally ≤3 sequential leads per benchmark, no cliff on longer engagements. When a gate blocks: pin skill into Buffer 1 as advisory-only, log via cprint (TUI-visible).
- **No spawn if endpoint already has an active/VALIDATING finding** (planner work-item state exists — reuse, don't re-derive).
- **No spawn if same (endpoint, signal) already exhausted all tiers.**
- Spawn only when `response_is_interesting` was true on the *actual response body* — never on planner recommendation alone.

### Phase 2 verification

- Unit tests: lead lifecycle transitions; spawn gating (each circuit-breaker gets a test); tier advancement on failure; the `_build_agent_prompt` refactor stays byte-identical output for dispatch_testers' existing callers (regression shield).
- Live: 5-benchmark set, target = 010/061/082 conversion without 089/095 regression. Measured against the same xbow runner, same model. **Also run Phase-1-only first** so Phase 2's delta is attributable (two runs cost ~$25 total at current pricing; report both).

### Phase 2 — edge cases and expected failures

1. **Spawn-storm on noisy endpoints**: an endpoint that 500s on every request fires a "lead" every hit. Mitigations: dedupe by (endpoint, signal, tier); sub-agent-turn headroom gate (see 2D); `completed_leads` persistence. Worst case remaining: budget gate stays closed, advisory-only = strictly better than today.
2. **Sub-agent drains the turn pool**: sub-agents consume `ExecutionBudget.consume_subagent_turn` (subagent.py:266 — shared budget already enforced, already separate from agent_turns). Guard requires ≥6 free sub-agent turns before spawning; with the 20-turn default that's 3 spawns max. Test covers the headroom check firing. Note the gate is on the sub-agent pool specifically — `agent_turns` are untouched by harness spawns because the orchestrator path never calls `consume_agent_turn`.
3. **Concurrent main+sub hammering the same endpoint family**: mitigated by the reservation advisory (2B) + spawn dedupe; auth-surface leads fall back to sequential because concurrent testers on login/session risk lockouts. Endpoint-scoped isolation, not namespace scoping — that matches how the target's shared state actually breaks, not how the doc abstractly models it.
4. **Signal misclassification** (regex table can't express e.g. WAF-blocked SSTI): degraded output = wrong playbook pinned for ≤6 turns, then tier advance. Bounded, logged, survivable — and the deterministic table beat embeddings 5/5 vs 3/5 precisely because it's wrong in predictable ways we can patch per benchmark observation.
5. **`asyncio.run()` nesting deadlocks**: sub-agent orchestration under `dispatch_testers` runs `asyncio.run()` inside a worker thread (tools.py:2904–2909) because the tool path has no live event loop. Harness-initiated spawn calls the orchestrator **from the main async loop** via `create_task` instead — no nested run — but this call-path divergence must be smoke-tested first (planned in Phase 2 wiring, row "Harness spawn point"), not assumed.
6. **Evidence pipeline**: sub-agent findings flow through `log_candidate_finding`'s evidence gate at CANDIDATE status (already fixed from CONFIRMED default). No re-litigation of the evidence bugs — the fixes are prerequisites already merged.
7. **Model refuses security tasks mid-flow in sub-agent context**: existing refusal logging catches it (app_async.py:1307); sub-agent prompts include the authorized-context preamble via common-prompt.txt. Watch bench logs for refusal lines.

---

## What this plan deliberately does NOT do

- No Laya (PoC showed corpus-metadata constraints, not model-quality ones, at embeddings 6/6 — and the deterministic map beat all retrievers 5/5+6/6).
- No new LLM dependency, no new embedding model, no training data collection.
- No tool-surface reduction for the main loop (51→5 debate): the PoC measured 7/14 top-1 retrieval as a librarian gate — not in the critical path. Context flood is contained by Phase 1's interceptor instead.
- No `/verify`-path work: it's a human REPL command only, already established as irrelevant to automated misses.
- No changes to the xbow benchmark wrappers.

## Explicit review questions for you

1. ✅ **Resolved** — 2B = **isolated parallel** (harness sub-agent runs concurrently, reserve its endpoint for it, advisory in main-loop tool results), with sequential fallback for auth-surface leads only. Per the blackboard doc analysis: Vexor already has the state board (world model) + pull path (memory_read in `_VULN_TOOLS`), so the missing piece was never the sync channel — it was endpoint reservation + snapshot-spawn discipline.
2. ✅ **Resolved** — no numeric cap. Gates use existing budget units only: one active lead, sub-agent-turn headroom ≥6 (on `consume_subagent_turn`'s own pool — harness spawns don't touch `agent_turns`), dedupe by (endpoint, signal, tier). Benchmarks net out to ~3 leads under the default 20-turn sub-agent budget; real engagements scale without a cliff.
3. ✅ **Resolved (devil's-advocate correction)**: the number was never the problem — the main loop already caps at 2000, and selection (not size) is where a regression lives. So: tool result size stays **2000 in main loop, reduced from ≤30 000 to 2000 in sub-agent loop**; the *content* changes to signal-aware selection inside the existing seam. And one rule added from the cap discussion: every truncated result ends with a `[… hidden; receipt_id=X]` footer so the LLM always knows something was cut and how to get it back via `receipt_read`.
4. ✅ **Resolved** — `SIGNAL_TO_SKILLS` lives in a new `vexor/lead_signals.py` (promoted from PoC, embedding-free), imported by planner/app_async. Planner stays free of security-domain tables.
4. **Rejected**: putting signal regexes / `SIGNAL_TO_SKILLS` in a separate `vexor/signals.py` vs. in planner.py. Planner.py feels right (it's planning input data, and planner already owns WorkItem lifecycle) but it makes planner.py the home of vaguely security-domain content again.
