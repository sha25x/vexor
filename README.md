<div align="center">

# Vexor

**Your pentest buddy, right inside your existing AI harness.**

No subscription. No inference bill. No vendor lock-in. Plug into the LLM you already pay for
and get an autonomous penetration tester with verified findings and reproducible PoCs.

[![License](https://img.shields.io/github/license/sha25x/vexor?color=blue)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)
[![Tests](https://img.shields.io/badge/tests-450%2B%20passing-green)]()
[![Alpha](https://img.shields.io/badge/status-alpha-orange)]()

[Quick start](#quick-start) · [How it works](#how-it-works) · [Features](#features) · [Install guide](INSTALL.md) · [Contributing](CONTRIBUTING.md)

</div>

---

Every AI security tool today works the same way: pay a subscription, send your targets to their
cloud, let their LLM run inference on their dime. You're paying twice, once for the tool, once
for the tokens. And you're locked into their platform.

Vexor is a set of MCP servers. You plug it into the LLM you already have, Claude Desktop,
Cursor, Windsurf, VS Code, any MCP-compatible host, and it turns that into an autonomous
penetration tester. The LLM you're already paying for does the reasoning. Vexor adds the
security knowledge.

- **It tests, it doesn't chat.** A planner scores attack branches, dispatches specialist
  sub-agents, and steers the host LLM through nags embedded in tool responses. The loop
  keeps advancing until every attack class is covered or the budget is spent.
- **Findings with evidence, not prose.** An oracle replays requests with baselines and
  diffs the responses. Findings that can't be reproduced are marked inconclusive, not
  confirmed. Reports ship with curl commands you can paste and verify.
- **Autonomy with brakes.** Host allowlists, path exclusions, execution budgets, session
  expiry detection, secret redaction, and scope-expansion questions before touching new
  infrastructure.
- **Model-agnostic.** Works with any MCP host. Vexor never calls an LLM itself; the host
  owns the model, the context window, and the bill.

> **Alpha release.** Expect bugs, breaking changes, and incomplete features.
> Bug reports and contributions welcome.

---

## Quick start

```bash
git clone https://github.com/sha25x/vexor.git
cd vexor
pip install -r requirements.txt
pip install mcp PyYAML requests boto3 python-dotenv
```

Add Vexor to your MCP host config (e.g. `.mcp.json` or your host's equivalent):

```json
{
  "mcpServers": {
    "vexor": {
      "command": "python",
      "args": ["-m", "vexor.mcp_server"],
      "cwd": "/path/to/vexor",
      "env": { "PYTHONIOENCODING": "utf-8" }
    },
    "vexor-testers": {
      "command": "python",
      "args": ["-m", "vexor_testers.server"],
      "cwd": "/path/to/vexor",
      "env": { "PYTHONIOENCODING": "utf-8" }
    },
    "cve": {
      "command": "npx",
      "args": ["-y", "cve-mcp"]
    }
  }
}
```

Then just tell your LLM in plain language:

```
Run a full pentest on app.example.com. Include api.example.com in scope.
```

Vexor understands natural language. The host LLM translates your intent into the right
tool calls automatically.

> **First time?** [INSTALL.md](INSTALL.md) has configs for Claude Desktop, Cursor, Windsurf,
> VS Code + Continue, and generic harnesses, plus troubleshooting for common setup issues.

---

## How it works

### Three MCP servers, one security brain

Vexor exposes three stdio MCP servers. The host LLM calls them like any other tool.

| Server | Entry point | What it does |
|--------|-------------|--------------|
| **vexor** | `python -m vexor.mcp_server` | Core: world model, planner, oracle, scoped HTTP, reporting |
| **vexor-testers** | `python -m vexor_testers.server` | Specialist test prompts per vulnerability class (IDOR, injection, authz, authn, SSRF, business logic, mass assignment, file attacks) |
| **cve** | `npx -y cve-mcp` | CVE/NVD/EPSS/KEV lookups (third-party, optional) |

### The engagement loop

The host LLM drives the loop. Vexor steers it through nags, imperative action items embedded
in tool responses that tell the host what to do next. No custom agent framework required.

```mermaid
sequenceDiagram
  autonumber
  participant H as Host LLM
  participant V as Vexor MCP
  participant W as World Model
  participant O as Oracle
  participant R as Reporter

  H->>V: vexor_init(target, scope)
  V->>W: create engagement, seed world model
  V-->>H: engagement_id + _cve_lookup nag (if tech versions found)

  loop test cycle
    H->>V: vexor_http_request(url, method, ...)
    V->>W: update endpoints, log to ledger
    V-->>H: response + nags (_coverage, _action, _session_expired, ...)
    H->>V: vexor_add_fact(category, key, value)
    V->>W: store fact, extract endpoints from values
    V-->>H: ack + _cve_lookup (if tech_stack with version)
  end

  H->>V: vexor_verify_finding(candidate_id)
  V->>O: replay baseline + exploit, diff responses
  O-->>V: confirmed / refuted / inconclusive
  V-->>H: oracle result + PoC data (excerpts, status codes)

  H->>V: vexor_generate_report()
  V->>R: graph findings, format curl PoCs
  R-->>V: REPORT.md written to engagement folder
  V-->>H: report path + summary
```

### World model: one graph, full audit trail

Every tool call reads from and writes to a single typed observation graph that persists across
the entire engagement:

```mermaid
flowchart LR
  subgraph WM["World Model (world.json)"]
    direction TB
    EP["endpoints"]
    PR["parameters"]
    TS["tech_stack"]
    FA["facts"]
    CA["candidates"]
    TL["test_ledger"]
    EP --> PR
    TS --> FA
    CA --> TL
  end
  subgraph EN["Engagement folder"]
    direction TB
    EJ["engagement.json"]
    WJ["world.json"]
    TR["transcript.jsonl"]
    RP["REPORT.md"]
  end
  WM --> EN
```

- **Endpoints** are auto-extracted from recon facts, API responses, and JS bundles.
  The planner sees them immediately without manual registration.
- **Candidates** track finding lifecycle: `noticed` > `verifying` > `confirmed` / `refuted` /
  `inconclusive`. The oracle decides; the reporter only includes confirmed + ledger-confirmed
  findings.
- **Test ledger** records every test outcome (pass, fail, no_signal, confirmed) so the planner
  knows what's been covered and what hasn't.

### Nag-based steering

Every state-mutating tool response passes through `_maybe_dispatch()`, which appends imperative
action items based on world model state. The host LLM sees them in the tool response and acts.

| Nag key | Fires when | Tells the host to |
|---------|-----------|-------------------|
| `_action` | Dispatch triggers ready | Spawn specialist sub-agents via `vexor_auto_dispatch` |
| `_cve_lookup` | Versioned tech discovered (jQuery 1.7.1, Rails 7.0, ...) | Call `nvd_search` / `cve_by_product` / `kev_check` from the CVE MCP |
| `_blue_team` | 3+ WAF blocks or 5+ no-signal tests | Analyze defenses, predict bypasses, store control model |
| `_scope_question` | Cross-domain host found in response body | Decide if SSO/SAML/Salesforce endpoints are in scope |
| `_session_expired` | 3+ consecutive auth-wall responses (302/401) | Re-authenticate before continuing |
| `_verify_nag` | Unverified candidates accumulate | Run `vexor_verify_finding` on pending candidates |
| `_coverage` | Every 5th HTTP request | Show phase progress, untested attack classes, suggested next branch |
| `_js_leads` | DOM sinks found in HTML responses | Fetch external JS, trace sources to sinks for XSS |

---

## Features

### Oracle verification

The oracle replays requests and compares responses to decide if a finding is real:

- **Differential oracle.** Sends the exploit request and a baseline, compares status codes and
  response bodies. A measurable difference (status change, body divergence below 0.9 similarity)
  means confirmed.
- **Auth-wall detection.** When both exploit and baseline return the same auth-wall response
  (302 to /login, 401, or login page bodies above 0.95 similarity), the oracle returns
  `inconclusive` instead of `refuted`. Prevents false refutations when sessions expire mid-run.
- **Session health tracking.** Consecutive auth-wall responses are counted. After 3+, the
  `_session_expired` nag fires so the host re-authenticates before wasting more requests.

### Reproducible PoCs

Reports are generated from evidence, not prose:

- `vexor_generate_report` pulls confirmed and ledger-confirmed findings from the world model.
- Each finding includes a curl command for the exploit request, a curl command for the baseline,
  the oracle verdict, and response excerpts showing the differential.
- Findings the oracle couldn't verify but the test ledger confirmed are included with a note,
  not silently dropped.

### JS bundle analysis and API discovery

When an HTML response contains `<script src>` tags, Vexor automatically fetches the JS
bundles and extracts:

- **API routes** from string literals, `fetch()`, `axios`, `$.ajax` calls, and path patterns
  matching `/api/`, `/v1/`, `/service/`, `/graphql/`, `/internal/`, etc.
- **Hardcoded secrets** like API keys, tokens, and bearer credentials embedded in JS.
- **DOM sinks and sources** (`innerHTML`, `eval`, `document.write`, `.html()`,
  `postMessage` paired with `location.hash`, `location.search`, `document.referrer`).

Discovered endpoints are registered directly in the world model so the planner can score
and test them. No manual follow-up required, the agent doesn't need to "remember" to
fetch the JS files.

### Browser-based testing

Playwright-powered browser tools for testing SPAs, authenticated flows, and anything that
requires a real browser context:

| Tool | What it does |
|------|-------------|
| `vexor_browser_launch` | Start a persistent browser (headless or headed, optional proxy) |
| `vexor_browser_navigate` | Navigate and wait for load |
| `vexor_browser_auth` | Authenticate through login flows (session cookies persist) |
| `vexor_browser_execute` | Run JS in page context |
| `vexor_browser_requests` | Capture intercepted network requests |
| `vexor_browser_cookies` | Extract cookies from browser context |
| `vexor_browser_close` | Clean up |

Browser tools are preferred for SPAs where server-side HTML is a shell and all logic
lives in JS.

### 7,600+ security skills

Dynamic skill injection from OWASP WSTG, MITRE ATT&CK, CIS Benchmarks, and NIST controls.
The planner classifies endpoints by attack surface and loads relevant methodology skills
per vulnerability class. Skills cover web application testing, infrastructure, authentication
flows, session management, business logic, and more.

### Specialist sub-agents

The dispatch trigger engine monitors world model state and fires when conditions are met
(e.g. 3+ IDOR candidates on the same service, unverified authz findings). The `_action` nag
tells the host to call `vexor_auto_dispatch`, which returns task specs with specialist prompts:

- IDOR tester, injection tester, authz tester, authn tester
- SSRF tester, business logic tester, mass assignment tester, file attack tester
- Each specialist shares the parent engagement's world model so findings aren't fragmented

### Scope and budget enforcement

| Boundary | How it works |
|----------|-------------|
| **Scope** | Every URL checked against host allowlist before the request fires. Out-of-scope targets are blocked and logged. |
| **Budget** | Configurable limits on turns (`VEXOR_MAX_TURNS`), HTTP requests (`VEXOR_MAX_HTTP`), parallel tasks (`VEXOR_MAX_PARALLEL`), and wall-clock duration (`VEXOR_MAX_DURATION_H`). |
| **Credentials** | Env-var references only. `redact_secrets()` scrubs passwords, API keys, and bearer tokens from transcripts and reports. |
| **Cross-domain** | When response bodies contain hosts outside the declared scope, `_scope_question` fires before any requests are sent to them. |

---

## Engagement data

Each engagement creates a self-contained folder:

```
engagements/2026-12-05-173846-target/
├── engagement.json     # target, scope, credential references
├── world.json          # observation graph, candidates, test ledger
├── transcript.jsonl    # every tool call and response
├── REPORT.md           # findings with curl PoCs
└── artifacts/          # screenshots, loot
```

Resuming an engagement (`vexor_init` with `resume_engagement`) reloads the world model, replays
nags from existing state (CVE lookups, dispatch triggers, endpoint extraction), and clears
stale dispatch flags so sub-agents re-fire.

---

## Tools

| Tool | What it does |
|------|-------------|
| `vexor_init` | Create or resume an engagement. Returns world model summary and pending nags. |
| `vexor_http_request` | Scoped HTTP request with auto-nags. Logs to test ledger. Returns status, headers, body, receipt ID. |
| `vexor_add_fact` | Store recon/tech knowledge. Auto-extracts endpoints from values and fires CVE nag for versioned tech. |
| `vexor_get_plan` | Scored attack branches from the planner. Shows coverage gaps, untested classes, and suggested next moves. |
| `vexor_verify_finding` | Oracle verification. Returns confirmed/refuted/inconclusive with exploit and baseline excerpts. |
| `vexor_record_test` | Write test outcomes to the ledger (pass, fail, no_signal, confirmed). Powers coverage tracking. |
| `vexor_log_candidate` | Register a finding candidate. Enters the lifecycle at `noticed`, awaiting oracle verification. |
| `vexor_auto_dispatch` | Spawn specialist sub-agents. Returns task specs with prompts, constraints, and world model references. |
| `vexor_generate_report` | Generate REPORT.md with curl PoCs, baselines, oracle proof. Writes to engagement folder. |

---

## Tests

```bash
make test       # ~450 tests
make verify     # same as test (single verification step)
```

---

## Docs

- [INSTALL.md](INSTALL.md) -- Setup and MCP host configuration
- [CONTRIBUTING.md](CONTRIBUTING.md) -- Dev setup, adding tools/skills/nags
- [VEXOR_ARCHITECTURE.md](VEXOR_ARCHITECTURE.md) -- Component overview and data flow
- [docs/DETAILED_ARCHITECTURE.md](docs/DETAILED_ARCHITECTURE.md) -- Deep-dive reference

---

## License

AGPL-3.0. See [LICENSE](LICENSE).

If you modify Vexor and run it as a network service, you must release your source code.
For commercial licensing without AGPL obligations, contact the copyright holder.
