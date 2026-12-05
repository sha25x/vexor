# Vexor

> **Alpha Release** — Early alpha. Expect bugs, breaking changes, and
> incomplete features. Bug reports and contributions welcome.

**Your pentest buddy, right inside your existing AI harness. No subscription. No inference bill. No vendor lock-in.**

Every AI security tool today charges you a subscription and runs inference
on their servers. You're paying twice — once for the tool, once for the
tokens. Vexor flips that. It's a set of MCP servers that plug into the LLM
you already pay for — ***REMOVED***, Claude Desktop, Cursor, Windsurf, whatever you
use — and turns it into an autonomous penetration tester.

You bring the LLM. Vexor brings the security brain: attack planning, oracle
verification, 7,600+ methodology skills, and evidence-backed reporting with
reproducible PoCs. Test anything, test everything, on your own
infrastructure, with your own keys, at your own pace. No per-scan pricing.
No seat licenses. No "contact sales for enterprise."

---

## What it does

- **World Model** — Typed observation graph tracking endpoints, parameters, technologies, facts, and finding candidates across the entire engagement.
- **Nag-based steering** — Tool responses carry imperative action items (`_cve_lookup`, `_action`, `_blue_team`, `_session_expired`, ...) that guide the host LLM without requiring a custom agent loop.
- **Oracle verification** — Replay-based diff and timing oracles confirm or refute findings. Auth-wall detection prevents false refutations when sessions expire.
- **Reproducible PoCs** — Reports include curl commands with baselines, exploit requests, and oracle proof. No prose-only findings.
- **7,600+ security skills** — OWASP WSTG, MITRE ATT&CK, CIS Benchmarks, NIST controls — injected dynamically by vulnerability class.
- **Specialist sub-agents** — Parallel testers for IDOR, injection, authz, authn, SSRF, business logic, mass assignment, and file attacks.
- **Scope and budget enforcement** — Host allowlists, path exclusions, execution budgets, and secret redaction at every boundary.

---

## Quick start

```bash
git clone https://github.com/sha25x/vexor.git
cd vexor
pip install -r requirements.txt
pip install mcp PyYAML requests boto3 python-dotenv
```

Add Vexor to your MCP host config (example for ***REMOVED*** — `.***REMOVED***/mcp.json`):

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

Then tell your LLM:

```
vexor_init(target="app.example.com", scope=["app.example.com", "api.example.com"])
```

See [INSTALL.md](INSTALL.md) for configs for Claude Desktop, Cursor, Windsurf,
VS Code, and generic harnesses.

---

## Architecture

```
Host LLM (***REMOVED*** / Claude / Cursor / ...)
    │
    │  MCP stdio
    ▼
┌──────────────────────────────────────────────────────────────────┐
│                     vexor/mcp_server.py                          │
│                                                                  │
│  vexor_init          vexor_http_request      vexor_add_fact      │
│  vexor_get_plan      vexor_verify_finding    vexor_record_test   │
│  vexor_log_candidate vexor_auto_dispatch     vexor_generate_report│
│                                                                  │
│  ┌────────────────┐  ┌──────────────┐  ┌───────────────────┐    │
│  │  World Model   │  │   Planner    │  │  _maybe_dispatch  │    │
│  │  (graph +      │  │  (scored     │  │  (nags: _action,  │    │
│  │   candidates + │  │   branches + │  │   _cve_lookup,    │    │
│  │   test ledger) │  │   blue-team) │  │   _blue_team ...) │    │
│  └────────────────┘  └──────────────┘  └───────────────────┘    │
│                                                                  │
│  ┌────────────────┐  ┌──────────────┐  ┌───────────────────┐    │
│  │  Oracle        │  │  Reporter    │  │  Engagement I/O   │    │
│  │  (diff/timing, │  │  (curl PoCs, │  │  (folder-based,   │    │
│  │   auth-wall    │  │   baselines, │  │   resume/replay)  │    │
│  │   detection)   │  │   oracle     │  │                   │    │
│  │               │  │   proof)     │  │                   │    │
│  └────────────────┘  └──────────────┘  └───────────────────┘    │
└──────────────────────────────────────────────────────────────────┘
    │                       │                       │
    ▼                       ▼                       ▼
 Target               Sub-Agents              7,600+ Skills
 (HTTP/S)             (parallel               (WSTG, MITRE,
                       testers)                CIS, NIST)
```

### Three MCP servers

| Server | Entry point | Purpose |
|--------|-------------|---------|
| **vexor** | `python -m vexor.mcp_server` | Core: world model, planner, oracle, HTTP, reporting |
| **vexor-testers** | `python -m vexor_testers.server` | Specialist test prompts per vulnerability class |
| **cve** | `npx -y cve-mcp` | CVE/NVD/EPSS/KEV lookups (third-party, optional) |

### Nag-based steering

Every state-mutating tool response passes through `_maybe_dispatch()`, which
appends imperative action items based on world model state:

| Nag | When it fires | What it tells the host |
|-----|--------------|----------------------|
| `_action` | Dispatch triggers ready | Spawn specialist sub-agents |
| `_cve_lookup` | Versioned tech discovered | Look up CVEs for jQuery 1.7.1, etc. |
| `_blue_team` | 3+ WAF blocks or 5+ no-signal | Analyze defenses, predict bypasses |
| `_scope_question` | Cross-domain hosts found | Ask about scope for SSO/SAML endpoints |
| `_session_expired` | 3+ consecutive auth-walls | Re-authenticate before continuing |
| `_verify_nag` | Unverified candidates pile up | Run oracle verification |
| `_coverage` | Every 5th request | Phase progress and untested classes |
| `_js_leads` | DOM sinks in HTML responses | Fetch and analyze JS for XSS |

### Tools

| Tool | Purpose |
|------|---------|
| `vexor_init` | Create or resume an engagement |
| `vexor_http_request` | Scoped HTTP requests with steering nags |
| `vexor_add_fact` | Store knowledge; auto-extracts endpoints and versions |
| `vexor_get_plan` | Scored attack branches from the planner |
| `vexor_verify_finding` | Oracle verification with auth-wall detection |
| `vexor_record_test` | Write test outcomes to the ledger |
| `vexor_log_candidate` | Register finding candidates |
| `vexor_auto_dispatch` | Spawn specialist sub-agents |
| `vexor_generate_report` | Generate REPORT.md with curl PoCs |

---

## Trust and safety

| Boundary | Enforcement |
|----------|-------------|
| **Scope** | Every URL checked against host allowlist before request |
| **Budget** | Hard limits on turns, HTTP requests, sub-agents, wall-clock time |
| **Evidence** | Findings require baseline + exploit receipts with observable diff |
| **Verification** | Replay oracle confirms; identical responses = refuted; auth-wall = inconclusive |
| **Credentials** | Env-var references only; secrets redacted from transcripts and reports |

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

---

## Tests

```bash
make test          # ~450 tests
make verify        # test
```

---

## Docs

- [INSTALL.md](INSTALL.md) — Setup and MCP host configuration
- [CONTRIBUTING.md](CONTRIBUTING.md) — Dev setup, adding tools/skills/nags
- [VEXOR_ARCHITECTURE.md](VEXOR_ARCHITECTURE.md) — Component overview
- [docs/DETAILED_ARCHITECTURE.md](docs/DETAILED_ARCHITECTURE.md) — Deep-dive reference

---

## License

AGPL-3.0 — see [LICENSE](LICENSE). If you modify Vexor and run it as a
network service, you must release your source code. For commercial licensing
without AGPL obligations, contact the copyright holder.
