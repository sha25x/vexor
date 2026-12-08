# Vexor Architecture

AI-powered autonomous penetration testing agent with hierarchical sub-agent orchestration.

## Overview

Vexor is an MCP server (`mcp_server.py`) consumed by a host LLM. The host
owns the agent loop; Vexor provides the world model, planner, oracle, and
reporter as `vexor_*` tools with nag-based steering.

1. **MCP Server** — Stateful toolbox: HTTP, facts, planning, oracle, reporting, parallel scanning
2. **Internal Libraries** — `vexor.testers` (specialist prompts/validation) and `vexor.cve` (NVD/EPSS lookups), called in-process
3. **World Model** — Observation graph + candidate ledger + test ledger, with merge-on-save for parallel sub-agents
4. **Skills** — 7600+ security testing methodologies (WSTG, MITRE, CIS, NIST) injected dynamically

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              OPERATOR                                        │
│                                                                              │
│   • Defines scope (allowed_hosts)         • Reviews findings                 │
│   • Sets budget (turns, requests, time)   • Dismisses false positives        │
│   • Provides credentials                  • Generates reports                │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                          VEXOR PRIMARY AGENT                                 │
│                                                                              │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐        │
│  │   Scope     │  │   Budget    │  │   Skill     │  │  Context    │        │
│  │   Policy    │  │   Enforcer  │  │   Loader    │  │  Manager    │        │
│  └─────────────┘  └─────────────┘  └─────────────┘  └─────────────┘        │
│                                                                              │
│  Tools: http_request, bash, browser, memory, skill, think,                  │
│         log_candidate_finding, log_test_case, generate_report               │
│                                                                              │
│  Responsibilities:                                                           │
│  • Reconnaissance and endpoint discovery                                     │
│  • Attack surface mapping                                                    │
│  • Dispatching specialized sub-agents                                        │
│  • Coordinating parallel testing                                             │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                    ┌───────────────┼───────────────┐
                    │               │               │
                    ▼               ▼               ▼
┌───────────────────────┐ ┌───────────────────────┐ ┌───────────────────────┐
│    IDOR TESTER        │ │    INJECTION TESTER   │ │    AUTHZ TESTER       │
│                       │ │                       │ │                       │
│ • ID manipulation     │ │ • SQLi payloads       │ │ • Privilege escalation│
│ • Cross-user access   │ │ • NoSQLi patterns     │ │ • Role bypass         │
│ • UUID enumeration    │ │ • Command injection   │ │ • Horizontal access   │
│                       │ │                       │ │                       │
│ Skills: wstg-athz-04  │ │ Skills: wstg-inpv-05  │ │ Skills: wstg-athz-02  │
└───────────────────────┘ └───────────────────────┘ └───────────────────────┘
          │                         │                         │
          └─────────────────────────┼─────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                           FINDING STORE                                      │
│                                                                              │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐             │
│  │ Receipt Store   │  │ Auto-Verifier   │  │ Report Generator│             │
│  │                 │  │                 │  │                 │             │
│  │ • Baseline req  │  │ • Replay test   │  │ • Markdown      │             │
│  │ • Exploit req   │  │ • Neg control   │  │ • JSON          │             │
│  │ • Response diff │  │ • Refute/confirm│  │ • HTML          │             │
│  └─────────────────┘  └─────────────────┘  └─────────────────┘             │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Component Details

### Scope Policy (`scope.py`)

Enforces engagement boundaries:
- Validates every URL against `allowed_hosts`
- Blocks and audit-logs off-scope requests
- Supports subdomain wildcards
- Path-based exclusions

```python
scope = ScopePolicy(
    allowed_hosts=["app.example.com"],
    allow_subdomains=False,
    excluded_paths=["/admin/*"]
)
```

### Budget Enforcer (`budget.py`)

Hard limits on agent activity:
- `max_agent_turns` — Main agent iterations
- `max_http_requests` — Total HTTP calls
- `max_duration_seconds` — Wall-clock time
- `max_subagent_turns` — Per sub-agent limit
- `max_parallel_tasks` — Concurrent sub-agents

### Sub-Agent Orchestrator (`subagent.py`)

Parallel execution of specialized testers:

```python
orchestrator = SubAgentOrchestrator(
    llm=llm,
    tool_registry=registry,  # Same scope/budget enforcement
    context_manager=ctx_mgr  # Shared state
)

results = await orchestrator.run_parallel_tasks(
    target="https://app.example.com",
    tasks=[idor_task, sqli_task, authz_task],
    max_concurrent=3
)
```

### Context Manager (`context_manager.py`)

Shared state across all agents:
- Target and scope info
- Discovered endpoints (deduped)
- Confirmed vulnerabilities
- Failed approaches (don't retry)
- Sub-agent coordination

### Finding Store (`findings.py`)

Evidence-backed vulnerability tracking:

```
┌──────────┐    log_candidate    ┌───────────┐
│ Candidate │ ─────────────────▶ │ Confirmed │
└──────────┘                     └───────────┘
     │                                 │
     │ auto-refuted                    │ /dismiss
     ▼                                 ▼
┌──────────┐                     ┌───────────┐
│ Dismissed │ ◀───────────────── │ Dismissed │
└──────────┘                     └───────────┘
```

Required evidence:
- `baseline_receipt_id` — Normal request
- `test_receipt_id` — Exploit request  
- `observable_difference` — What changed

### Skill Loader (`skill_loader.py`)

Dynamic methodology injection:

```
.vexor-skills/
├── WEB/OWASP_WSTG_4.2/     # Web testing (150+ skills)
├── mitre_attack/            # ATT&CK techniques
├── CIS_benchmarks/          # Cloud/server hardening
└── NIST/                    # SP800-53, CSF controls
```

Skills are searched by:
- Vulnerability type (XSS, SQLi, IDOR)
- CWE ID
- OWASP test ID
- Free-text semantic search

## Data Flow

```
1. Operator sets /target https://app.example.com
                    │
                    ▼
2. Primary agent starts reconnaissance
   • Crawls, enumerates endpoints
   • Maps attack surface
   • Identifies test candidates
                    │
                    ▼
3. Dispatches sub-agents in parallel
   • IDOR tester for /api/users/{id}
   • SQLi tester for /api/search?q=
   • AuthZ tester for /api/admin/*
                    │
                    ▼
4. Sub-agents execute tests
   • Make baseline request (normal)
   • Make exploit request (payload)
   • Compare responses
                    │
                    ▼
5. Log findings with evidence
   • log_candidate_finding(
       baseline_receipt_id="r-001",
       test_receipt_id="r-002",
       observable_difference="Accessed other user's data"
     )
                    │
                    ▼
6. Auto-verification
   • Replay exploit request
   • Confirm differential still exists
   • Refute if responses identical
                    │
                    ▼
7. Operator reviews /vulns
   • Confirm real findings
   • /dismiss false positives
   • /report to generate output
```

## Trust Boundaries

| Boundary | Enforcement |
|----------|-------------|
| Scope | Every URL checked against allowlist before request |
| Budget | Turns/requests/time tracked; agent stops at limits |
| Evidence | Findings require receipt IDs with observable diff |
| Verification | Auto-replay confirms; identical responses = refuted |
| Redaction | Secrets scrubbed from receipts and reports |
| Isolation | Sub-agents share read-only context, write to central store |

## Burp Suite Integration

When Burp proxy is available:
- HTTP traffic routes through Burp for visibility
- Import existing Burp history for testing
- Collaborator payloads for OOB detection
- Scanner findings correlation

## MCP Mode (`mcp_server.py`)

Vexor runs as a single MCP server. The host LLM (Claude Desktop, etc.)
owns the agent loop. The world model, planner, oracle, reporter, specialist
testers, and CVE lookup are all exposed through one server process.

**Internal libraries (not separate servers):**
- `vexor.testers` — specialist prompts and result validation, imported directly
- `vexor.cve` — NVD/EPSS API client, called automatically on version discovery

**Parallel sub-agents:** `vexor_auto_dispatch` returns task specs. The host
spawns them in parallel. Each resumes the shared engagement. Merge-on-save
in `engagement.py` unions their findings instead of rejecting concurrent writes.

**Key difference from standalone:** the host LLM can ignore sideband metadata.
MCP mode solves this with **nags** — imperative action items appended to every
state-mutating tool response via `_maybe_dispatch()`.

```
Host LLM ──▶ vexor_http_request(url, method) ──▶ MCP Server
                                                      │
                                                      ├─ execute request
                                                      ├─ update world model
                                                      ├─ _maybe_dispatch():
                                                      │   ├─ _verify_nag    (unverified candidates)
                                                      │   ├─ _coverage      (phase + untested classes)
                                                      │   ├─ _next          (top planner branch)
                                                      │   ├─ _action        (specialist sub-agents ready)
                                                      │   ├─ _cve_lookup    (versioned tech → use CVE tools)
                                                      │   ├─ _scope_question (cross-domain leads)
                                                      │   ├─ _session_expired (3+ auth-wall hits)
                                                      │   ├─ _blue_team     (evidence for defensive analysis)
                                                      │   └─ _js_leads      (DOM sinks found in HTML)
                                                      │
                                                      ▼
Host LLM ◀── { status, body, _action, _cve_lookup, _coverage, ... }
```

**On resume:** `dispatched_triggers` is cleared, existing facts are re-scanned
for endpoints/versions, and all nags re-fire naturally.

### MCP Tools

| Tool | Purpose |
|------|---------|
| `vexor_init` | Create or resume engagement |
| `vexor_http_request` | Scoped HTTP with nags |
| `vexor_add_fact` | Store knowledge, extract endpoints/versions, auto-lookup CVEs |
| `vexor_inventory` | Full attack surface graph with mermaid diagram |
| `vexor_get_plan` | Planner tick with scored branches |
| `vexor_scan_endpoint` | Parallel canary scan (SQLi, SSTI, XSS, IDOR, authz, SSRF via asyncio.gather) |
| `vexor_verify_finding` | Oracle with auth-wall detection |
| `vexor_record_test` | Write to TestLedger |
| `vexor_test_report` | Submit and validate test results |
| `vexor_defense_report` | Submit blue-team defense analysis |
| `vexor_note_finding` | Document a suspected vulnerability |
| `vexor_auto_dispatch` | Spawn parallel specialist sub-agents (merge-safe) |
| `vexor_generate_report` | Reporter pipeline → REPORT.md with curl PoCs |

## File Structure

```
vexor/
├── mcp_server.py       # MCP entry point — tools, nags, oracle, dispatch, scan_endpoint
├── tools.py            # Tool registry (~50 tools)
├── testers/            # Internal library: specialist prompts + result validation
│   ├── prompts.py      # Load common + specialist .md prompts per technique
│   └── validation.py   # test_report / defense_report validators
├── cve/                # Internal library: NVD/EPSS lookups
│   └── nvd.py          # NVD API v2 client with rate limiting + EPSS batch
├── subagent.py         # Parallel sub-agent orchestration
├── planner.py          # Scored attack branches, blue-team hypotheses
├── reporter.py         # Report generation (curl PoCs, _graph_findings)
├── world_model.py      # Observation graph, candidates, test ledger
├── browser.py          # Playwright integration (DPoP, OAuth, DOM XSS)
├── scope.py            # URL allowlist enforcement
├── budget.py           # Resource limit tracking
├── engagement.py       # Engagement folder I/O + merge-on-save for parallel sub-agents
├── evidence.py         # HTTP receipt capture/replay
├── http_client.py      # HTTP client wrapper
├── skill_loader.py     # Dynamic skill injection
├── skill_router.py     # Skill routing by vuln class + signal tier
├── lead_signals.py     # Signal classification for skill dispatch
├── learned_skill_writer.py  # Cross-engagement skill learning
├── llm.py              # LLM client with prompt caching
├── credentials.py      # Env-var credential store with redaction
├── burp_mcp.py         # Burp Suite MCP integration
├── worker.py           # Docker-isolated tool execution
└── models.py           # LLM model/token definitions

vexor-prompts/
├── vexor.txt           # Primary agent system prompt
├── vuln/               # Vulnerability tester prompts
│   ├── idor.txt
│   ├── injection.txt
│   ├── authz.txt
│   └── ...
└── analyzer/           # Analysis agent prompts

.vexor-skills/
└── skill/
    ├── CIS_benchmarks/ # Cloud providers, OS, server software
    └── NIST/           # SP800-171, SSDF, CSF v2.0
```

## Context & Cost Engineering (append-only loop)

The primary agent loop is **append-only**: persistent message history is never
rewritten or front-pruned, so the Bedrock prompt-cache prefix keeps hitting.

- `_compose_api_messages` (app_async.py) adds one *ephemeral* trailing state
  block per turn and places a **walking cache breakpoint** on the last stable
  message — the whole stable history is served from cache (~0.1x input cost,
  measured ~90% hit rate), only the small volatile state is uncached.
- **Server-side context management** (beta, Bedrock `anthropic_beta` body field):
  `clear_tool_uses_20250919` (clears stale tool results, keeps reasoning) +
  `compact_20260112` (summarizes near the window limit). Two independent
  breakers: a context-mgmt rejection is dropped first so it never costs caching.

## Centralized Representation: Observation Graph + Candidate Ledger

`world_model.py` is a **typed graph** — the single store of record. `FindingStore`
is an export view over it.

- **Nodes** — endpoint · input · sink · artifact · observation · technology · identity
- **Edges** — has_input · flows_to · controls · exploits · enables · evidences · tested
- **Candidates** — the always-visible scratchpad; a candidate in state
  `confirmed` IS a finding. Lifecycle `noticed→triaged→verifying→confirmed/refuted`
  under the same guarded state machine as the planner's `DispatchRegistry`.
- Chaining is a **graph traversal** (`find_chains`), not a dedicated module.

### Document → Prove → Report
1. **Document** — `note_finding` (model) + harness auto-note on any suspicious
   response → a cheap `noticed` candidate. Promotion is **classifier-gated**
   (`classify_sink`): the sink's proven behavior sets the class (reflection
   never auto-becomes SSTI).
2. **Prove** — `verify_finding` runs a class-appropriate, harness-measured PoC:
   `diff` oracle (negative control → exploit → reproduction) or `time` oracle
   (sampled delay, blind SQLi). The exploit request + payload + response
   evidence are persisted into the PoC.
3. **Report** — only `confirmed`-with-PoC candidates export; unverified never leak.

Plan + promotion gates: `docs/SCRATCHPAD_PLAN.md`.

## Integrity: bash scope guard

`bash` is scope-guarded alongside `http_request`: container/host-runtime binaries
(`docker`, `docker-compose`, `kubectl`, `podman`, `nsenter`, …) and the docker
socket are blocked and audit-logged (exit 126). This closes the escape where an
agent reads the flag from the host/container instead of exploiting the target.

## Provable Demo

`benchmarks/juice_runner.py --stage {1,2,3}` runs Document/Prove/Report against
OWASP Juice Shop (black-box, scope-guarded) with gated ✓/✗ verdicts. Confirmed:
4 findings with reproducible PoCs, 0 escape attempts, ~86% cache.
