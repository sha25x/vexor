# Vexor

**AI-powered autonomous penetration testing agent.**

Vexor is an LLM-driven security assessment tool that performs bounded, evidence-backed vulnerability testing. Define your scope and budget, point it at a target, and let it find real vulnerabilities with reproducible proof.

## Features

- **Autonomous testing** — Discovers endpoints, identifies attack vectors, tests vulnerabilities
- **Evidence-backed findings** — Every finding includes baseline vs exploit receipts with observable differential
- **Scope enforcement** — All requests validated against allowlist; off-scope blocked and logged
- **Budget controls** — Caps on turns, HTTP requests, time, and parallelism
- **Parallel sub-agents** — Spawns specialized testers (IDOR, SQLi, AuthZ, SSRF, etc.) in parallel
- **7600+ security skills** — Dynamic injection from OWASP WSTG, MITRE ATT&CK, CIS, NIST
- **Burp Suite integration** — Routes traffic through Burp proxy for visibility
- **Auto-verification** — Replays findings to confirm; refutes weak evidence automatically
- **CLI + TUI** — Terminal interface or rich Textual dashboard

## Quick Start

```bash
# Install dependencies
pip install -r vexor/requirements.txt

# Set your LLM credentials
export AWS_BEARER_TOKEN_BEDROCK="your-token"
# or configure AWS credentials for Bedrock access

# Run CLI
python -m vexor.app_async

# Or run TUI (rich dashboard)
python -m vexor.vexor_tui
```

## Usage

```bash
# Start Vexor
$ python -m vexor.app_async

# Set target and go
vexor> /target https://app.example.com
Target set: https://app.example.com
Starting pentest...

# Or load full engagement config
vexor> /engage examples/engagement.json

# Check findings
vexor> /vulns

# Generate report
vexor> /report
```

## Engagement Config

```json
{
  "engagement": {
    "id": "my-assessment",
    "allowed_hosts": ["app.example.com"],
    "allow_subdomains": false
  },
  "budget": {
    "max_agent_turns": 50,
    "max_http_requests": 500,
    "max_duration_seconds": 3600,
    "max_parallel_tasks": 3
  },
  "credentials": [
    {
      "id": "user1",
      "type": "bearer_env",
      "env_var": "USER1_TOKEN",
      "role": "user"
    },
    {
      "id": "admin",
      "type": "bearer_env", 
      "env_var": "ADMIN_TOKEN",
      "role": "admin"
    }
  ]
}
```

## Architecture

```
                    ┌─────────────────┐
                    │    Operator     │
                    │  (You + Burp)   │
                    └────────┬────────┘
                             │
                    ┌────────▼────────┐
                    │   Vexor Agent   │
                    │                 │
                    │ • Scope Policy  │
                    │ • Budget Limits │
                    │ • Skill Loader  │
                    └────────┬────────┘
                             │
         ┌───────────────────┼───────────────────┐
         │                   │                   │
   ┌─────▼─────┐      ┌─────▼─────┐      ┌─────▼─────┐
   │   IDOR    │      │   SQLi    │      │   AuthZ   │
   │  Tester   │      │  Tester   │      │  Tester   │
   └─────┬─────┘      └─────┬─────┘      └─────┬─────┘
         │                   │                   │
         └───────────────────┼───────────────────┘
                             │
                    ┌────────▼────────┐
                    │  Finding Store  │
                    │                 │
                    │ • Evidence IDs  │
                    │ • Auto-verify   │
                    │ • Replay proof  │
                    └─────────────────┘
```

## Key Components

| Component | Description |
|-----------|-------------|
| `app_async.py` | Main agent loop, CLI commands |
| `vexor_tui.py` | Rich terminal UI with live panels |
| `tools.py` | Tool registry (http_request, bash, findings, etc.) |
| `subagent.py` | Parallel sub-agent orchestration |
| `findings.py` | Evidence-backed finding state machine |
| `evidence.py` | HTTP receipt capture and replay |
| `scope.py` | Host/URL allowlist enforcement |
| `budget.py` | Turn, request, time limits |
| `context_manager.py` | Shared state across agents |
| `skill_loader.py` | Dynamic skill search and injection |

## Commands

| Command | Description |
|---------|-------------|
| `/target <url>` | Set target and start |
| `/engage <file>` | Load engagement config |
| `/vulns` | List findings |
| `/dismiss <id>` | Dismiss false positive |
| `/verify <id>` | Replay-verify finding |
| `/report` | Generate report |
| `/stop` | Stop agent |
| `/status` | Show budget/findings |

## Trust Boundaries

1. **Scope** — Every HTTP request validated against allowlist
2. **Budget** — Hard caps on turns, requests, time
3. **Evidence** — Findings require differential proof (baseline vs exploit)
4. **Redaction** — Secrets auto-scrubbed from receipts and reports
5. **Verification** — Auto-replay confirms findings, refutes hallucinations

## Tests

```bash
python -m pytest tests/ -q
```

## License

MIT License - See LICENSE file.
