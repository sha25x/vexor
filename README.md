# Vexor

**AI-powered autonomous penetration testing agent.**

Vexor is an LLM-driven security assessment platform that performs bounded, evidence-backed vulnerability testing. Define scope and budget, point it at a target, and get findings with reproducible proof — not hallucinations.

---

## Features

- **Autonomous testing** — Discovers endpoints, maps attack surface, tests vulnerabilities without hand-holding
- **Evidence-backed findings** — Every finding requires a baseline receipt, an exploit receipt, and a measurable observable difference. Auto-verified on filing.
- **Attack constitutions** — Learns from confirmed findings and builds target-specific attack heuristics that persist across sessions
- **Scope enforcement** — Every HTTP request validated against host allowlist before it fires. Off-scope blocked and audit-logged.
- **Budget controls** — Hard caps on agent turns, HTTP requests, wall-clock time, and parallel sub-agents
- **Parallel sub-agents** — `dispatch_testers` spawns specialized agents (IDOR, SQLi, AuthZ, SSRF, etc.) concurrently. Each gets embedded skills and narrow tool surface.
- **Two-credential IDOR enforcement** — Access control testers block and surface a clear error if only one credential is available, preventing false positives from sequential ID guessing
- **7600+ security skills** — Dynamic injection from OWASP WSTG, MITRE ATT&CK, CIS Benchmarks, NIST. Loaded on-demand, never bulk-injected.
- **Think tool** — A second focused LLM call acting as a senior pentester brain. Returns structured threat model, concrete next move, severity estimate, and chain potential.
- **Burp Suite integration** — Routes traffic through Burp for operator visibility. Falls back to direct HTTP transparently.
- **Prompt caching** — System prompt and tool schemas cached server-side. ~90% input token savings after the first turn.
- **Raw ANSI TUI** — Terminal UI with live log (word-wrapped, scrollable), findings table, tests, context, and overview panels — theme-independent truecolor, no framework dependency

---

## Quick Start

```bash
# 1. Install Python dependencies
pip install -r requirements.txt

# 2. Set Bedrock credentials
export AWS_BEARER_TOKEN_BEDROCK="your-token"

# 3. Run the CLI directly
python -m vexor.app_async

# 4. Or run the TUI (recommended)
cd vexor-tui && npm install && npm start
```

---

## TUI

The TypeScript raw-ANSI TUI (`vexor-tui/`) is the primary interface. It spawns the Python agent as a subprocess over a JSON-line bridge and renders everything in a 3-pane terminal layout using direct truecolor escape codes — no framework, identical output on every modern terminal:

```
┌─ VEXOR ● LIVE  TGT target.example.com  EXPLOIT  ⬡ RUNNING  $0.0231 ────┐
│ EXECUTION LOG (56%)              │ 1:OVERVIEW  2:FINDINGS(4)  3:TESTS   │
│                                  │─────────────────────────────────────  │
│ 17:22:01 › /target https://…     │ ─ TARGET ──────────────────────────   │
│ 17:22:01 ► [tool] http_request   │   host  target.example.com            │
│ 17:22:04 · Vuln added: IDOR …    │   phase EXPLOIT                       │
│ 17:22:05 · Serial number was     │ ─ AGENTS ──────────────────────────   │
│           the default password   │   ⬡ main  running                     │
│           on firmware < 7.x      │   ✓ idor_tester  completed  3f        │
├─ Iteration 3 — scanning auth … ──┴─────────────────────────────────────  │
│ › input bar                                                               │
└───────────────────────────────────────────────────────────────────────── ┘
```

**Keyboard shortcuts:**
- `Esc` — toggle nav / input mode
- `1-4` / `tab` — switch right panel tabs (OVERVIEW, FINDINGS, TESTS, CONTEXT)
- `↑↓` / `PgUp` / `PgDn` — scroll log (nav mode only)
- `d` / `a` — dismiss / approve selected finding (nav mode, FINDINGS tab)
- `q` — quit (nav mode), `Ctrl-C` always quits

**Log panel** word-wraps long lines to the panel boundary — full agent responses are readable without horizontal scrolling. Press `Esc` then scroll up to review history.

---

## CLI Usage

```bash
python -m vexor.app_async

# Set target
vexor> /target https://app.example.com

# Load full engagement config (scope + budget + credentials)
vexor> /engage examples/engagement.yaml

# Check findings
vexor> /vulns

# Verify a finding with replay evidence
vexor> /verify f1a2b3c4d

# Generate report
vexor> /report

# Set Bedrock token at runtime
vexor> /token eyJ...

# Show status
vexor> /status
```

---

## Engagement Config

```yaml
engagement:
  id: my-assessment
  allowed_hosts:
    - app.example.com
    - api.example.com
  allow_subdomains: false

budget:
  max_agent_turns: 200
  max_http_requests: 2000
  max_duration_seconds: 7200
  max_parallel_tasks: 3

credentials:
  - id: user-a
    type: bearer_env       # bearer_env | cookie_env | header_env
    env_var: VEXOR_USER_A_TOKEN
    role: standard_user

  - id: admin
    type: bearer_env
    env_var: VEXOR_ADMIN_TOKEN
    role: admin
```

Set tokens as env vars on the server — values never stored in config or logs:
```bash
export VEXOR_USER_A_TOKEN="eyJ..."
export VEXOR_ADMIN_TOKEN="eyJ..."
```

---

## Architecture

```
┌────────────────────────────────────────────────────────────┐
│                      OPERATOR                               │
│  TUI  /  CLI  /  Engagement config  /  Report viewer       │
└───────────────────────────┬────────────────────────────────┘
                            │ JSON-line bridge (--tui mode)
                            │
┌───────────────────────────▼────────────────────────────────┐
│                    AsyncVexor (app_async.py)                │
│                                                             │
│  Agent loop  │  Session state  │  System prompt builder    │
│                                                             │
│  ┌──────────────────────────────────────────────────────┐  │
│  │                    ToolRegistry (50 tools)            │  │
│  │  http_request │ bash │ browser_* │ think │ skill     │  │
│  │  log_candidate_finding │ dispatch_testers │ set_phase │  │
│  └──────────────────────────────────────────────────────┘  │
│                                                             │
│  Scope Policy  │  Budget  │  CredentialStore               │
└──────┬──────────────────────────────────┬──────────────────┘
       │                                  │
       │ dispatch_testers                 │ state / findings
       │                                  │
┌──────▼──────────────────┐   ┌──────────▼────────────────┐
│  SubAgentOrchestrator   │   │  FindingStore              │
│                         │   │  ReceiptStore              │
│  idor_tester            │   │  StructuredContext         │
│  injection_tester  ─────┼──▶│  ContextManager           │
│  authz_tester           │   │  ConstitutionStore         │
│  ssrf_tester            │   └───────────────────────────┘
│  authn_tester           │
└─────────────────────────┘
         │
         ▼
   Target (HTTP/S)
   via Burp proxy or direct
```

---

## Key Components

| File | Description |
|------|-------------|
| `app_async.py` | Main agent loop, CLI commands, JSON-line TUI bridge |
| `tools.py` | Tool registry — 50 tools, including `dispatch_testers`, `think`, `set_phase` |
| `subagent.py` | Parallel sub-agent orchestration with per-agent prompts |
| `findings.py` | Evidence-backed finding state machine (confirmed → dismissed) |
| `evidence.py` | HTTP receipt capture, replay, and differential checking |
| `assessor.py` | Devil's advocate agent that reviews and triages findings |
| `scope.py` | Host/URL allowlist enforcement |
| `budget.py` | Turn, request, and time hard limits |
| `context.py` | `StructuredContext` — accumulated facts, techniques, tasks |
| `context_manager.py` | Thread-safe shared state across agents |
| `skill_loader.py` | Dynamic skill search and injection from 7600+ corpus |
| `llm.py` | AWS Bedrock LLM client with prompt caching |
| `credentials.py` | Env-var-backed credential store with secret redaction |
| `session.py` | Session persistence via ***REMOVED*** |
| `reporter.py` | Markdown / JSON / HTML report generation |
| `browser.py` | Playwright integration for DPoP, OAuth, DOM XSS |

---

## Tool Categories

| Category | Tools |
|----------|-------|
| HTTP | `http_request`, `webfetch`, `web_search`, `burp_send_request` |
| Findings | `log_candidate_finding`, `log_test_case`, `log_potential_finding`, `generate_report` |
| Sub-agents | `dispatch_testers`, `spawn_parallel_agents`, `parallel_recon` |
| Intelligence | `think`, `skill`, `set_phase` |
| Memory | `memory_read`, `memory_write`, `memory_list`, `memory_search` |
| Browser | `browser_launch`, `browser_navigate`, `browser_execute`, `browser_dpop_sign`, +5 more |
| Burp | `burp_proxy_history`, `burp_collaborator_generate`, `burp_scanner_issues`, +5 more |
| System | `bash`, `write_file` |
| Session | `web_get_session_context`, `web_get_vulnerabilities`, `web_write_object`, +5 more |

---

## Commands Reference

| Command | Description |
|---------|-------------|
| `/target <url>` | Set target host and start assessment |
| `/engage <file>` | Load engagement config (scope, budget, credentials) |
| `/token <tok>` | Set Bedrock API token at runtime |
| `/vulns` | List all findings |
| `/finding <id>` | Show full finding detail with receipts |
| `/dismiss <id> <reason>` | Dismiss a finding as false positive |
| `/verify <id>` | Replay-verify a finding |
| `/report` | Generate pentest report |
| `/tests` | Show test case coverage |
| `/status` | Show budget, findings, and engagement status |
| `/stop` | Stop running agent |
| `/help` | Show all commands |

---

## Trust Boundaries

| Boundary | Enforcement |
|----------|-------------|
| Scope | Every URL checked against host allowlist before request fires |
| Budget | Hard caps: turns, HTTP requests, wall-clock time, parallel agents |
| Evidence | Findings require baseline + exploit receipts with observable diff |
| Credentials | Stored as env vars only — never in session files, logs, or memory |
| Two-credential rule | IDOR/authz testers block with clear error if only one credential available |
| Verification | Auto-replay on filing; identical responses = auto-refuted |
| Redaction | Secrets scrubbed from all receipts and reports |

---

## Tests

```bash
python -m pytest tests/ -q
# 132 passed, 23 skipped
```

---

## License

MIT — see LICENSE.
