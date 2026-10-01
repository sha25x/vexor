# Vexor — Project Context

## What is Vexor?

AI-powered autonomous security testing platform. An LLM agent (Claude via AWS Bedrock) that performs bounded, evidence-backed penetration testing. Define scope and budget, point it at a target, get findings with reproducible proof.

## Entry Points

```
python -m vexor.app_async          # CLI (prompt_toolkit)
python -m vexor.app_async --tui    # JSON-line bridge mode for the TUI
cd vexor-tui && npm start          # TypeScript raw-ANSI TUI (primary UI)
```

## Repository Layout

```
vexor/                  # Python agent core
  app_async.py          # Main async agent loop + CLI commands + TUI bridge
  tools.py              # Tool registry (~50 tools) + signal-aware result projection
  subagent.py           # Parallel sub-agent orchestration
  findings.py           # Evidence-backed finding state machine
  evidence.py           # HTTP receipt capture and replay
  scope.py              # URL allowlist enforcement
  budget.py             # Turn/request/time hard limits
  world_model.py        # Unified assessment state (replaces context.py + context_manager.py)
  planner.py            # Deterministic exploit-phase branch ranking + LLM scenario proposer
  lead_signals.py       # Regex signal classifier → vulnerability-family → skill-tier map
  skill_loader.py       # Dynamic skill injection from 7600+ corpus
  llm.py                # AWS Bedrock client with prompt caching
  credentials.py        # Env-var credential store with secret redaction
  session.py            # Session persistence (***REMOVED***)
  assessor.py           # Devil's advocate triage agent
  reporter.py           # Markdown/JSON/HTML report generation
  browser.py            # Playwright integration (DPoP, OAuth, DOM XSS)
  burp_mcp.py           # Burp Suite MCP integration
  models.py             # LLM model definitions

vexor-tui/              # TypeScript terminal UI
  src/renderer.ts       # Raw ANSI screen/clamp helpers
  src/tui.ts            # Layout, draw functions, input handling
  src/types.ts          # Shared event types (LogEvent, StateEvent, etc.)
  src/index.tsx         # Entry point (spawns Python subprocess)

.vexor-skills/skill/    # Security knowledge corpus (7600+ files)
  CIS_benchmarks/       # Cloud + OS + server software controls
  NIST/                 # SP800-171, SSDF, CSF v2.0
  (OWASP WSTG, MITRE loaded separately)

vexor-prompts/          # Agent system prompts
  vexor.txt             # Primary agent
  vuln/                 # Per-tester prompts (idor, injection, authz, …)

benchmarks/
  xbow_runner.py        # XBOW benchmark harness (supports --model override)
  offline_bench.py      # Offline benchmark battery
  SCOREBOARD.md         # Benchmark results
```

## Architecture

```
Operator
  └─ TypeScript TUI (vexor-tui)
       └─ JSON-line bridge (--tui flag)
            └─ AsyncVexor (app_async.py)
                 ├─ ToolRegistry (~50 tools)
                 │    └─ filter_tool_output()  — signal-aware result projection
                 ├─ ScopePolicy + BudgetEnforcer
                 ├─ WorldModel               — unified shared state (facts, endpoints, vulns)
                 ├─ Planner                  — deterministic exploit branch ranking
                 ├─ LeadSignals              — regex classifier → skill-tier escalation
                 ├─ FindingStore + ReceiptStore
                 └─ dispatch_testers
                      └─ SubAgentOrchestrator
                           ├─ idor_tester
                           ├─ injection_tester
                           ├─ authz_tester
                           └─ … (parallel, asyncio.run in worker thread)
```

### Key Subsystems

#### WorldModel (`world_model.py`)
Single source of truth for assessment state. Replaces the old `StructuredContext` (context.py) and `ContextManager` (context_manager.py) — both drained the same well and could drift. Now one dataclass, one canonical session key (`"world_model"`), thread-safe with a rolling backup strategy. Exposes three projections:
- `render(max_chars)` — token-budgeted block injected into LLM context every turn
- `build_context_for_subagent` — lighter projection for sub-agent prompts
- `get_known_state_summary` — cheap dict view for sub-agent drift checks

Contains: target, phase, confidence-scored facts, deduped endpoints, technologies, credentials, confirmed/dismissed vulns, failed-attempt negative knowledge.

#### Planner (`planner.py`)
Two-layer exploit-phase prioritisation:
1. **Deterministic ranking** — scores every `(endpoint × vuln-category)` branch from world-model signals: category prior, attack-surface cues (numeric IDs, sensitive params, param richness), tech-stack priors, minus tested-already penalties and diminishing-yield decay. No LLM.
2. **LLM scenario proposer** — refines only the top branches, cached per branch keyset so in-loop ticks never pay a round trip when nothing changed.

`tick()` returns a `Decision` rendered into the per-turn state block. `DispatchRegistry` tracks one `WorkItem` per `(endpoint × category)` with strict state-machine transitions (`PENDING → IN_PROGRESS → DONE/FAILED`). `assert_invariants()` runs in tests and under `VEXOR_PLANNER_DEBUG=1`.

#### Context Engine (Phase 1, commit `4a63065`)
Three interlocking changes to keep the LLM context lean and signal-rich:

1. **Signal-aware result projection** (`filter_tool_output` in `tools.py`): every tool result is projected to a compact string before entering LLM history. HTTP results: if `_response_is_interesting()` (5xx, or body matches the lead-signal regex set), the matched lines + tail are preserved; otherwise the response is capped at `_FILTER_CAP` chars with a footer naming the receipt ID for rehydration. Bash results: head + tail, capped. Skill loads: `_SKILL_CAP` (more headroom, it's prompt data).

2. **Dual-buffer state injection** (`_replace_state_message` in `app_async.py`): a pinned state block is swapped into the trailing user message every turn via sentinel string `[STATE iter=…]`. Carries: WorldModel digest (≤1200 chars) + Planner tick (exploit phase) or phase guidance (recon). Old state blocks are removed by sentinel scan before inserting the new one. Replaces the old every-3-turns stitch digest.

3. **Sliding window prune** (`_prune_window`): keeps the task message + last N exchanges, preventing unbounded context growth.

#### Lead Signals (`lead_signals.py`)
Deterministic regex classifier (no model, no network). Classifies an observation string into a vulnerability family (`sqli`, `lfi`, `ssti`, `xss`, `rce`, `stack`, `path`, `creds`, `idor`). Each family maps to an ordered tier list of WSTG skill IDs — the escalation ladder. Used by the tool layer to auto-push skills when an HTTP response matches a signal pattern.

Promoted from `poc/stitch_pusher_v2.py` after the PoC scored 5/5 first-push and 6/6 escalation on real near-miss trajectories vs 3/5 and 2/6 for the MiniLM embedding variant. (Embeddings lost because vulnerability signals are diagnostic patterns, not lexical neighborhoods.)

`AUTH_SURFACE_PATTERN` identifies login/oauth endpoints — testers on those paths run sequentially (not parallel) to avoid account lockouts.

## Tools (~50 total)

| Category | Tools |
|----------|-------|
| HTTP | `http_request`, `webfetch`, `web_search`, `burp_send_request` |
| Findings | `log_candidate_finding`, `log_test_case`, `log_potential_finding`, `generate_report` |
| Sub-agents | `dispatch_testers`, `spawn_parallel_agents`, `parallel_recon` |
| Intelligence | `think`, `skill`, `set_phase` |
| Memory | `memory_read`, `memory_write`, `memory_list`, `memory_search` |
| Receipts | `receipt_read` — rehydrate full request/response from a receipt ID |
| Browser | `browser_launch`, `browser_navigate`, `browser_auth`, `browser_click`, `browser_fill`, `browser_type`, `browser_press`, `browser_content`, `browser_screenshot`, `browser_wait`, `browser_dpop_sign`, `browser_storage`, `browser_execute`, `browser_close` |
| Burp | `burp_proxy_history`, `burp_collaborator_generate`, `burp_scanner_issues`, `burp_import` |
| System | `bash`, `write_file` |
| Session/web | `web_get_session_context`, `web_get_vulnerabilities`, `web_write_object`, `web_add_credential`, `web_write_role`, `web_get_request_detail`, `web_get_vuln_detail`, `web_update_credential_claims`, `web_write_function`, `web_write_object_value` |

## CLI Commands

```
/target <url>       Set target host and begin assessment
/engage <file>      Load engagement config (scope, budget, credentials)
/token <tok>        Set Bedrock API token at runtime
/model [1|2]        Switch model (1=opus-4, 2=sonnet)
/vulns              List confirmed findings
/finding <id>       Show finding detail with receipts
/dismiss <id> <reason>  Dismiss a finding
/verify <id>        Replay-verify a finding
/report             Generate pentest report
/tests              Show test case coverage
/status             Budget, findings, and engagement status
/project [name]     Switch project
/sessions           List sessions
/new [title]        Create new session
/load <id>          Load session
/stop               Stop running agent
/quit /q /exit      Exit
```

## TUI Layout

```
┌─ VEXOR ● LIVE  TGT target  PHASE  ◇ IDLE  ● agents  T n/n  F n  $cost ─┐
│ EXECUTION LOG (56%)              │ 1:OVERVIEW  2:FINDINGS  3:TESTS  4:CONTEXT │
│ HH:MM:SS · wrapped log lines     │  (right panel, tab-switched)               │
│           continue on next row   │                                             │
├─ action ticker ──────────────────┴─────────────────────────────────────────┤
│ › input bar                                                                 │
└─────────────────────────────────────────────────────────────────────────────┘
```

Keyboard:
- `Esc` — toggle nav/input mode
- `1-4` / `tab` — switch right panel tabs
- `↑↓` / `PgUp` / `PgDn` — scroll log (nav mode)
- `d` / `a` — dismiss / approve selected finding (nav mode)
- `q` — quit (nav mode), `Ctrl-C` always quits

## Key Implementation Details

### JSON-line bridge (`--tui` flag)
Python emits two event types on stdout:
- `{"type":"log","ts":"...","segments":[{"style":null,"text":"..."}]}`
- `{"type":"state","target":"...","phase":"...","findings":[...],"tests":[...],...}`

TUI sends commands as: `{"type":"input","text":"/target https://..."}`

### Evidence requirement
Every finding requires:
1. `baseline_receipt_id` — normal request (no payload)
2. `test_receipt_id` — exploit request
3. `observable_difference` — measurable diff (status code, body, timing)

Auto-verified on filing — identical responses → auto-refuted.
Full request/response fidelity lives in the receipt store; `filter_tool_output` only needs to carry enough for the LLM to decide its next step. Use `receipt_read` to rehydrate.

### Sub-agent dispatch
`dispatch_testers` runs inside `asyncio.to_thread()`. Uses `asyncio.run(orchestrator.run_parallel_tasks(...))` — creates a fresh event loop in the worker thread. Auth-surface endpoints (`/login`, `/oauth`, etc.) are dispatched sequentially to avoid lockouts.

### WorldModel migration
Existing sessions load cleanly — migration readers handle the legacy `"structured_context"` and `"context_manager"` session keys and merge them into the new `"world_model"` key.

### TUI rendering (renderer.ts)
- `clamp(s, maxVis)` — ANSI-aware truncation, walks char-by-char counting visible chars only
- `C.reset` = `\x1b[0m\x1b[48;2;10;14;20m` — always restores bgMain to prevent white-flash
- `drawLog` word-wraps long lines to panel width; scroll operates on expanded line count

## Benchmarks

```bash
# Run XBOW benchmarks (builds docker images, runs agent, scores)
python benchmarks/xbow_runner.py XBEN-001-24 XBEN-002-24 --parallel 2

# Override model for a run
python benchmarks/xbow_runner.py XBEN-001-24 --model us.anthropic.claude-opus-4-6-v1

# Offline battery (no docker)
python benchmarks/offline_bench.py
```

`--model` sets `BEDROCK_MODEL_ID` for the run; the result JSON records which model was used. Scores in `benchmarks/SCOREBOARD.md`.

## Environment

```bash
export AWS_BEARER_TOKEN_BEDROCK="eyJ..."  # required
export VEXOR_PYTHON="python3"             # optional, default python3
export BEDROCK_MODEL_ID="..."             # optional model override
```

`.env` file also supported.

## Models

| Key | Model ID |
|-----|----------|
| opus (default) | `us.anthropic.claude-opus-4-8` |
| sonnet | `us.anthropic.claude-sonnet-4-6` (or latest) |

Switch with `/model 1` (opus) or `/model 2` (sonnet), or `/token` to refresh expired credentials.
Runtime override: `--model` flag on `xbow_runner.py`, or `BEDROCK_MODEL_ID` env var.

## Tests

```bash
python3 -m pytest tests/ -x -q
cd vexor-tui && npx tsc --noEmit   # TypeScript type check
```

Notable test files:
- `tests/test_context_engine.py` — Phase 1 context engine (no LLM, no network): append-only compose, walking cache breakpoint, `cache_control` preservation, context-management breaker
- `tests/test_planner.py` — planner branch ranking, `DispatchRegistry` state machine, illegal transition detection
- `tests/test_candidate_findings.py` — finding lifecycle, auto-verification, negative control
- `tests/test_world_graph.py` — typed observation graph + candidate ledger (nodes/edges/candidates, classifier-gated promotion, chain traversal, migration)
- `tests/test_scratchpad.py` / `tests/test_verify_finding.py` — Document→Prove: `note_finding` + `verify_finding` (diff/time PoC oracles)
- `tests/test_bash_scope.py` — bash scope guard (blocks docker/host-runtime escapes)

## Context + cost engineering (append-only loop)

The agent loop is **append-only**: persistent history is never rewritten or front-pruned, so the prompt-cache prefix keeps hitting. Per turn `_compose_api_messages` adds one *ephemeral* trailing state block and sets a **walking cache breakpoint** on the last stable message → ~90% of input tokens served from cache (~0.1x cost). Window growth is bounded by **server-side context management** (Bedrock `anthropic_beta` body field): `clear_tool_uses_20250919` (clears stale tool results) + `compact_20260112` (summarizes near the limit), each behind an independent breaker so a deployment that rejects a beta degrades gracefully (cache survives a context-mgmt rejection).

## Centralized representation: observation graph + candidate ledger

`world_model.py` is a typed graph (nodes/edges/candidates) — the single store of record; `FindingStore` is an export view. **Document → Prove → Report:**
- **Document** (`note_finding` tool + harness auto-note on any suspicious response) → a cheap, always-visible `candidate` in state `noticed`. Zero proof required; nothing is lost. Promotion to a candidate is **classifier-gated** (`classify_sink`): reflection never auto-becomes SSTI; the sink's proven behavior sets the class.
- **Prove** (`verify_finding` tool) → a class-appropriate, harness-measured PoC: `diff` oracle (negative control → exploit → reproduction) for IDOR/disclosure/error, `time` oracle (sampled delay) for blind SQLi. Candidate lifecycle `noticed→triaged→verifying→confirmed/refuted` (same guard as `DispatchRegistry`). The exploit request + payload + response evidence are persisted into the PoC.
- **Report** — only `confirmed`-with-PoC candidates export; unverified never leak.

Chaining is a graph traversal (`find_chains`), not a dedicated feature. Plan + gates: `docs/SCRATCHPAD_PLAN.md`.

## Integrity: scope guard on bash

`http_request` is scope-checked; **bash is now scope-guarded too** — `docker`/`docker-compose`/`kubectl`/`podman`/`nsenter`/… and the docker socket are blocked and audit-logged. This closes the hole where an agent could `docker exec … cat /FLAG` instead of exploiting the target (which contaminated earlier benchmark numbers).

## Provable demo

`benchmarks/juice_runner.py --stage {1,2,3} --url <target>` runs the Document/Prove/Report stages against OWASP Juice Shop (black-box, scope-guarded) and prints a gated ✓/✗ verdict. Confirmed run: 4 findings with reproducible PoCs (SQLi auth-bypass, IDOR, disclosure), 0 escapes, ~86% cache.

## Architecture vs. Pentest Swarm AI ("swarm" model)

Pentest Swarm AI uses a true decentralized swarm: always-on agents fire on trigger predicates over a shared blackboard with pheromone-weight decay; no central planner. Vexor is a **hierarchical hybrid** — a central LLM agent loop with a deterministic planner plus explicitly-spawned parallel sub-agents (max 3–5 concurrent). The practical difference: Vexor's concurrency is bursty and master-mediated rather than continuous many-agent pressure. The WorldModel is a blackboard in everything but name, and the Planner's diminishing-yield decay mirrors pheromone decay — the math is equivalent, the framing differs. Vexor adds things the swarm model doesn't discuss: receipt-backed evidence with replay/negative-control refutation, scope allowlists, credential redaction, session resume, and the skill corpus.
