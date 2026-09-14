# Vexor Architecture

AI-powered autonomous penetration testing agent with hierarchical sub-agent orchestration.

## Overview

Vexor uses a **hierarchical agent orchestration** pattern:

1. **Primary Agent** — Handles user interaction, high-level strategy, tool execution
2. **Sub-Agents** — Specialized parallel testers for specific vulnerability classes
3. **Shared Context** — All agents share findings, endpoints, and credentials via ContextManager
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

## File Structure

```
vexor/
├── app_async.py        # Main entry, CLI, agent loop
├── vexor_tui.py        # Textual TUI dashboard
├── tools.py            # Tool registry (40+ tools)
├── subagent.py         # Parallel sub-agent orchestration
├── context_manager.py  # Shared state management
├── findings.py         # Evidence-backed finding store
├── evidence.py         # HTTP receipt capture/replay
├── scope.py            # URL allowlist enforcement
├── budget.py           # Resource limit tracking
├── skill_loader.py     # Dynamic skill injection
├── reporter.py         # Report generation
├── llm.py              # Bedrock LLM client
└── agents.py           # Agent prompts and types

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
    ├── WEB/            # OWASP WSTG
    ├── mitre_attack/   # ATT&CK framework
    ├── CIS_benchmarks/ # CIS controls
    └── NIST/           # NIST guidelines
```
