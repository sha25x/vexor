# Vexor

Supervised AI assistant for authorized web and API security assessments.

The operator defines scope and budget via an engagement config. Vexor runs
bounded, scope-checked testing using a dynamic skill corpus (WSTG, MITRE,
CIS, NIST) and files evidence-backed findings automatically. The operator
reviews results and `/dismiss`es false positives.

## Quick Start

```bash
pip install -r vexor/requirements.txt

# CLI
python -m vexor.app_async

# TUI (Textual dashboard)
python -m vexor.vexor_tui
```

On launch Vexor auto-loads `engagement.json` or `engagement.yaml` from the
working directory if present. Otherwise use `/engage <path>`.

## Engagement Config

```json
{
  "engagement": {
    "id": "my-assessment",
    "allowed_hosts": ["app.example.com"],
    "allow_subdomains": false,
    "excluded_hosts": []
  },
  "budget": {
    "max_agent_turns": 50,
    "max_http_requests": 500,
    "max_duration_seconds": 3600,
    "max_subagent_turns": 20,
    "max_parallel_tasks": 3
  },
  "credentials": [
    {
      "id": "admin",
      "type": "bearer_env",
      "env_var": "MY_ADMIN_TOKEN",
      "role": "admin"
    }
  ]
}
```

See `examples/` for working configs.

## Commands

### Engagement

| Command | Description |
|---|---|
| `/engage <file>` | Load engagement config (scope, budget, creds) |
| `/target <domain>` | Set target and start pentest |
| `/phase [phase]` | Show/set phase (`recon` / `exploit` / `report`) |

### Findings

| Command | Description |
|---|---|
| `/vulns` | List all filed and dismissed findings |
| `/finding <id>` | Show finding detail (evidence, receipts) |
| `/dismiss <id> <reason>` | Dismiss a finding as false positive |
| `/verify <id>` | Replay-verify a finding (neg control + 2 replays) |

### Assessment

| Command | Description |
|---|---|
| `/tests` | Show test case summary |
| `/pending` | Show potential findings awaiting assessment |
| `/assess` | Run assessor to review pending findings |

### Session

| Command | Description |
|---|---|
| `/new [title]` | Create new session |
| `/sessions` | List sessions for current project |
| `/load <id>` | Load a session by ID |
| `/project [name]` | Show/switch project |
| `/model [name]` | Show/switch model (opus, sonnet) |
| `/status` | Show engagement status, budget, findings count |

### Control

| Command | Description |
|---|---|
| `/stop` | Stop running agent |
| `/clear` | Clear screen |
| `/quit` | Exit |

### Aliases

`/h`, `/?` = help, `/q`, `/exit` = quit, `/n` = new, `/v`, `/findings` = vulns, `/proj` = project, `/engagement` = engage.

## Architecture

```
vexor/
  app_async.py     CLI entry point, command handler, agent loop
  vexor_tui.py     Textual TUI (3-pane: engagement, activity, findings)
  tools.py         Tool registry (http_request, bash, burp, skill, etc.)
  findings.py      FindingStore — evidence-backed finding state machine
  evidence.py      ReceiptStore — HTTP receipt capture and replay verification
  scope.py         ScopePolicy — host/URL allowlist enforcement
  budget.py        ExecutionBudget — turn, request, time, parallelism limits
  context.py       StructuredContext — accumulated recon intelligence
  assessor.py      Assessor agent — reviews potential findings
  reporter.py      Report generation (markdown, JSON, HTML)
  skill_loader.py  Dynamic skill search and injection from corpus
  subagent.py      Sub-agent orchestration for parallel testing
```

## Skill Corpus

`.vexor-skills/` contains WSTG, MITRE ATT&CK, CIS Benchmarks, and NIST
guidelines. Skills are searched dynamically per attack category and injected
into sub-agent prompts — no static prompt files.

## Trust Boundaries

- **Scope**: every HTTP request and finding endpoint is validated against the
  engagement allowlist. Off-scope requests are blocked and audit-logged.
- **Budget**: agent turns, HTTP requests, wall-clock time, and parallelism are
  capped. The agent stops when any limit is hit.
- **Evidence**: findings require baseline + test receipt IDs with an observable
  differential. Auto-verification replays and refutes weak evidence.
- **Redaction**: secrets in receipts and reports are scrubbed automatically.
- **Burp integration**: when Burp Suite is running, HTTP traffic routes through
  Burp MCP for proxy history, scanner findings, and Collaborator payloads.

## Tests

```bash
python -m pytest tests/ -q --ignore=tests/test_pilot_juiceshop.py
```

The pilot test (`test_pilot_juiceshop.py`) requires a running Juice Shop
instance and is excluded from CI.

## License

Internal tooling - not for external distribution.
