# Vexor

**AI-powered autonomous penetration testing agent with bounded execution and verified evidence.**

Vexor is an LLM-driven security assessment platform engineered to find, exploit, and prove vulnerabilities with reproducible evidence. It replaces guesswork and hallucinated reports with cryptographic HTTP receipts, deterministic canary probes, structured attack graphs, and automated replay verification.

---

## Highlights

- **Deterministic Canary Probing** — Automatically tests mutating requests for SSTI (`{{7*7}}`), error-based SQLi (`'`), command injection (`$(echo ...)`), and reflection (XSS canaries) on state writes without relying on LLM memory.
- **Harness-Driven Lead Exploitation** — Discovered leads trigger automated sub-agent dispatch with pinned OWASP WSTG playbooks and endpoint reservations.
- **Document → Prove → Report Pipeline** — Every finding requires a baseline receipt, an exploit receipt, and a measurable observable difference. Automated negative controls and replay verification refute false positives on filing.
- **Interactive Operator Console (`./vxr`)** — Claude-Code inspired terminal experience with live streaming, tool previews, permission prompts, and continuous token/cost telemetry.
- **SQLite Session Catalog (`~/.vexor/catalog.db`)** — Fast indexed project registry and `/sessions` management with instant session switching, forking, and resuming.
- **Unified World Model & Graph** — Maintains a single source of truth for endpoints, parameters, technologies, facts, and candidate findings across main and sub-agents.
- **7,600+ Security Skills** — On-demand dynamic skill injection across OWASP WSTG, MITRE ATT&CK, CIS Benchmarks, and NIST controls.
- **Enterprise Safety & Scope Enforcement** — Strict host allowlists, path exclusions, execution budgets (turns, HTTP calls, wall-clock time), secret redaction, and two-credential IDOR enforcement.
- **Prompt Caching & Cost Efficiency** — System prompts and tool schemas cached server-side for ~90% input token cost reduction, with live token accounting and dollar costs tracked per turn.

---

## End-to-End Workflow

```
   ┌────────────────────────────────────────────────────────┐
   │ 1. ENGAGEMENT DEFINITION                               │
   │    Define scope, budget, and credentials               │
   └──────────────────────────┬─────────────────────────────┘
                              │
                              ▼
   ┌────────────────────────────────────────────────────────┐
   │ 2. RECON & ATTACK SURFACE MAPPING                      │
   │    Discover endpoints, parameters, technologies        │
   │    Construct World Model graph                         │
   └──────────────────────────┬─────────────────────────────┘
                              │
                              ▼
   ┌────────────────────────────────────────────────────────┐
   │ 3. ACTIVE CANARY PROBING                               │
   │    Probe writes: SSTI ({{7*7}}) · SQLi (') · CMDi · XSS│
   │    Log diagnostic lead facts upon reflection / errors  │
   └──────────────────────────┬─────────────────────────────┘
                              │
                              ▼
   ┌────────────────────────────────────────────────────────┐
   │ 4. HARNESS LEAD SPAWNER & SUB-AGENTS                   │
   │    Reserve endpoint in World Model                     │
   │    Spawn parallel sub-agent with pinned WSTG playbook  │
   └──────────────────────────┬─────────────────────────────┘
                              │
                              ▼
   ┌────────────────────────────────────────────────────────┐
   │ 5. EVIDENCE CAPTURE & REPLAY VERIFICATION              │
   │    Baseline receipt + Exploit receipt + Observable diff│
   │    Negative controls & replay verification             │
   └──────────────────────────┬─────────────────────────────┘
                              │
                              ▼
   ┌────────────────────────────────────────────────────────┐
   │ 6. REPORTING & SESSION PERSISTENCE                     │
   │    Sanitize credentials & export Markdown/JSON/HTML    │
   │    Index metadata in SQLite catalog (~/.vexor)         │
   └────────────────────────────────────────────────────────┘
```

1. **Engagement & Target Setup**: Define scope hosts, path exclusions, budget limits, and authenticated roles via JSON/YAML or directly in the CLI.
2. **Autonomous Reconnaissance**: The primary agent crawls targets, maps query parameters and forms, and updates the typed World Model observation graph.
3. **Deterministic Canary Probing**: When write or parameter-setting requests succeed, the harness fires non-destructive canary payloads to verify evaluation and reflection paths immediately.
4. **Targeted Sub-Agent Exploitation**: Lead signals (e.g. `lead:ssti`, `lead:sqli`, `lead:rce`) are classified via deterministic diagnostic patterns. The harness automatically reserves the endpoint and spawns an isolated sub-agent loaded with pinned methodology skills.
5. **Document → Prove Verification**: Vulnerabilities are filed into the candidate ledger with dual HTTP receipts and observable deltas. The replay engine re-executes tests with negative controls to guarantee exploit stability.
6. **Reporting & Catalog Archiving**: Clean, sanitized pentest reports are compiled with full proof-of-concept curl commands, request/response evidence, and remediation guidance. Session metadata is indexed into `~/.vexor/catalog.db`.

---

## Quick Start

### 1. Installation

```bash
# Clone the repository
git clone https://github.com/Shaunak-Chatterjee/vexor.git
cd vexor

# Install dependencies
pip install -r requirements.txt
```

### 2. Configure Credentials

You can configure authentication interactively inside Vexor using `/auth`, or by setting environment variables in your `.env`:

**Option A — OpenRouter:**
```bash
export OPENROUTER_API_KEY="sk-or-v1-..."
export LLM_PROVIDER="openrouter"
# Optional model override (defaults to anthropic/claude-3.7-sonnet):
# export OPENROUTER_MODEL_ID="anthropic/claude-3.7-sonnet"
```

**Option B — AWS Bedrock:**
```bash
export AWS_BEARER_TOKEN_BEDROCK="your-bedrock-token"
# or BEDROCK_API="your-token"
```

You can also launch `./vxr` and type `/auth` to interactively choose between OpenRouter and AWS Bedrock.

### 3. Launch Vexor

Launch the interactive console using the `./vxr` launcher:

```bash
./vxr
```

Or target a specific project workspace:

```bash
./vxr --project my-assessment
```

---

## Operator Console (`./vxr`)

The operator interface provides an interactive, Claude-Code inspired terminal experience:

- **Live Tool Streaming & Body Preview** — See outgoing request payloads and incoming responses in real-time.
- **Interactive Permission Gate** — By default, asks before executing bash or state-mutating requests (`[y] approve once`, `[a] always allow`, `[n] deny`).
- **Telemetry Footer** — Real-time tracking of input/output tokens, server cache hit rate (`XX% cached`), and cumulative dollar spend per session.
- **Session Dashboard** — High-speed SQLite-backed `/sessions` view to inspect, resume, archive, or fork previous assessments.

### Key Commands Reference

| Command | Alias | Description |
|---------|-------|-------------|
| `/target <url>` | | Set target domain/URL and begin assessment |
| `/engage <file>` | `/engagement` | Load engagement config (scope, budget, credentials) |
| `/sessions` | | Open the interactive session dashboard |
| `/new [title]` | `/n` | Create a clean session |
| `/load <id>` | | Load a specific session by ID |
| `/session fork [id]` | | Clone a session with state (credentials excluded) |
| `/session archive [id]` | | Archive a session from active listings |
| `/vulns` | `/v`, `/findings` | List candidate, confirmed, and dropped findings |
| `/verify <id>` | | Re-run automated replay verification on a finding |
| `/report [target]` | | Generate pentest report (Markdown / JSON / HTML) |
| `/tests` | | Display test case coverage and methodology checklist |
| `/mode [name]` | | Cycle permission mode: `default`, `auto`, `plan`, `bypass` |
| `/status` | | Display current phase, budget usage, and findings tally |
| `/stop` | | Halt current running agent loop |
| `/verbose` | | Toggle full HTTP request/response bodies in transcript |
| `/auth` | | Select LLM vendor (OpenRouter or Bedrock) and set API key |
| `/token <tok>` | | Update Bedrock API token at runtime |
| `/help` | `/h`, `/?` | Show command reference |
| `/quit` | `/q`, `/exit` | Exit Vexor |

---

## Engagement Configuration

Engagements can be configured via YAML or JSON to define strict boundaries and multi-role testing credentials:

```yaml
engagement:
  id: enterprise-app-audit
  allowed_hosts:
    - app.example.com
    - api.example.com
  allow_subdomains: false
  excluded_paths:
    - /api/v1/billing/*
    - /admin/delete-account

budget:
  max_agent_turns: 100
  max_http_requests: 1000
  max_duration_seconds: 7200
  max_subagent_turns: 15
  max_parallel_tasks: 3

credentials:
  - id: user-alice
    type: bearer_env
    env_var: VEXOR_USER_ALICE_TOKEN
    role: standard_user

  - id: user-bob
    type: bearer_env
    env_var: VEXOR_USER_BOB_TOKEN
    role: standard_user

  - id: admin
    type: header_env
    env_var: VEXOR_ADMIN_API_KEY
    role: admin
```

Credentials are read strictly from environment variables at execution time and are scrubbed by `redact_secrets()` before appearing in transcripts, memory, or reports.

---

## Architecture & System Design

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              OPERATOR CONSOLE                               │
│        ./vxr  /  Slash Commands  /  /sessions Dashboard  /  Reports         │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
┌──────────────────────────────────────▼──────────────────────────────────────┐
│                    AsyncVexor Orchestrator (app_async.py)                   │
│                                                                             │
│  • Agent Main Loop                • World Model & Observation Graph         │
│  • Dynamic Planner (Phases)       • Prompt Cache & Dual-Buffer Window       │
│  • Permission Gate                • Live Token / Cost Telemetry             │
│                                                                             │
│  ┌───────────────────────────────────────────────────────────────────────┐  │
│  │                    ToolRegistry & Harness Probers                     │  │
│  │                                                                       │  │
│  │  http_request        bash              browser_*        think         │  │
│  │  canary_prober       lead_spawner      receipt_read     skill         │  │
│  │  log_candidate_find  dispatch_testers  verify_finding   generate_rep  │  │
│  └───────────────────────────────────────────────────────────────────────┘  │
└──────────┬───────────────────────────┬───────────────────────────┬──────────┘
           │                           │                           │
           │ Canary Leads              │ Parallel Tasks            │ State
           ▼                           ▼                           ▼
┌─────────────────────┐     ┌─────────────────────┐     ┌─────────────────────┐
│  Lead Classifier &  │     │   Sub-Agents Pool   │     │ Unified State Store │
│  Playbook Router    │     │   (subagent.py)     │     │                     │
│                     │────▶│                     │────▶│ • World Model       │
│ • SSTI / SQLi regex │     │ • SSTI Tester       │     │ • FindingStore      │
│ • Pinned WSTG skills│     │ • IDOR Tester       │     │ • ReceiptStore      │
│ • Endpoint locks    │     │ • Injection Tester  │     │ • SQLite Catalog    │
└─────────────────────┘     └─────────────────────┘     └─────────────────────┘
           │                           │
           └─────────────┬─────────────┘
                         │
                         ▼
                  Target Services
            Direct HTTP/S or Burp Proxy
```

### Core Components

| Module | Purpose |
|--------|---------|
| `vexor/app_async.py` | Primary async runtime, operator CLI, permission gate, and lead spawner |
| `vexor/world_model.py` | Unified observation graph: endpoints, parameters, technologies, facts, and candidates |
| `vexor/planner.py` | Dynamic strategy planner driving phases: Recon, Enumerate, Attack, Verify, Report |
| `vexor/lead_signals.py` | Deterministic regex-based diagnostic lead classification and skill mapping |
| `vexor/tools.py` | Security tool registry (50+ tools) and active canary probing engine |
| `vexor/subagent.py` | Parallel sub-agent runner with playbook pinning and turn budgets |
| `vexor/findings.py` | Finding lifecycle state machine (Candidate → Confirmed / Dismissed / Drop) |
| `vexor/evidence.py` | HTTP baseline/exploit receipt capture, response diffing, and replay verification |
| `vexor/scope.py` | Inviolable host allowlists, path exclusions, and audit logging |
| `vexor/budget.py` | Multi-dimensional execution bounds (turns, requests, sub-agents, time) |
| `vexor/credentials.py` | Secure environment-backed credential management with automatic secret scrubbing |
| `vexor/catalog.py` | Fast SQLite session catalog (`~/.vexor/catalog.db`) and project indexing |
| `vexor/reporter.py` | Pentest report compilation (Markdown, JSON, HTML) with reproducible PoCs |
| `vexor/skill_loader.py` | Dynamic search and retrieval over 7,600+ WSTG, CIS, MITRE, and NIST skills |

---

## Trust & Safety Boundaries

| Boundary | Enforcement Mechanism |
|----------|-----------------------|
| **Scope Protection** | Every outbound HTTP request is validated against the host allowlist before transmission; out-of-scope targets are aborted and audit-logged. |
| **Execution Budgets** | Hard limits on main turns, sub-agent turns, total HTTP requests, and wall-clock execution time. |
| **Receipt Proofs** | Findings cannot be filed as confirmed without paired baseline and exploit HTTP receipts showing an observable delta. |
| **Negative Controls** | Auto-verifier tests identical requests to confirm differential behavior and discard random application noise. |
| **Credential Hygiene** | Secrets exist only as env vars on the host. Receipts and reports redact passwords, API keys, and bearer tokens. |
| **Two-Credential Rule** | Horizontal and vertical access-control checks require at least two distinct user contexts to prevent false positives from unauthenticated enumeration. |

---

## Verification & Tests

Vexor contains comprehensive unit, integration, and offline benchmark suites:

```bash
# Run the full test suite
python3 -m pytest tests/ -q
# 349 passed

# Run offline benchmark verification
python3 benchmarks/offline_bench.py
```

---

## License

MIT — see [LICENSE](LICENSE).
