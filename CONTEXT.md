# Vexor Context

## What is Vexor?
AI-powered autonomous security testing platform. Single CLI interface (`./vexor`) for pentesting web applications.

## Architecture

```
./vexor (entry point)
    └── vexor/app_async.py    # Main async CLI app (prompt_toolkit)
        ├── vexor/llm.py      # Bedrock Claude client
        ├── vexor/tools.py    # 42 tools for the agent
        ├── vexor/session.py  # Session/memory persistence
        ├── vexor/assessor.py # Vulnerability assessor agent
        └── vexor/browser.py  # Playwright browser automation
```

## Key Features

### Models
- Default: `us.anthropic.claude-opus-4-8`
- Switch via `/model` command (opus-4, sonnet-5)

### Tools (42 total)
- **Core**: bash, http_request, memory_read/write, report_vulnerability
- **Browser** (14): browser_launch, browser_navigate, browser_auth, browser_click, browser_fill, browser_type, browser_press, browser_content, browser_screenshot, browser_wait, browser_dpop_sign, browser_storage, browser_execute, browser_close
- **Testing**: log_test_case, log_potential_finding, think, skill
- **Recon**: parallel_recon, spawn_parallel_agents, web_search

### Commands
```
/target <domain>  - Set target and start pentest
/model [1|2]      - Switch model (1=opus, 2=sonnet)
/tests            - Show test case summary
/vulns            - Show confirmed vulnerabilities
/pending          - Show findings awaiting assessment
/assess           - Run assessor on pending findings
/project [name]   - Switch project
/sessions         - List sessions
/load <id>        - Load session
/new [title]      - Create new session
/stop             - Stop running agent
/quit             - Exit
```

### Test Case Tracking
Agent logs tests via `log_test_case` tool:
- status: pending → running → pass/fail
- Failed tests → `log_potential_finding` → Assessor review → `report_vulnerability`

Toolbar shows: `Tests: ✓5 ✗2 │ Vulns: 3`

### Assessor Flow
1. Agent finds something suspicious → `log_potential_finding`
2. `/assess` or auto-trigger → Assessor reviews
3. Verdict: FILE (→ vuln), DISMISS, or INVESTIGATE (→ probe queue)

### Browser/DPoP Testing
1. `browser_launch` - opens Chromium
2. `browser_navigate url="..."` - go to login
3. User logs in manually (SSO/MFA)
4. `browser_auth` - captures tokens, DPoP keys
5. `browser_click`, `browser_fill` - LLM drives the app
6. `browser_dpop_sign` - forge DPoP proofs (Oracle Attack)

## CLI Output Format
```
═══ EXECUTING 3 TOOL(S) ═══

▶ bash curl -s https://example.com
  ✓
  │ {"status": "ok"}

▶ http_request GET https://api.com/users
  ✓ 200 (1523 bytes)

▶ log_test_case pass - Auth test
  ✓ Tests: ✓5 ✗2 ○1
```

## Files Changed (This Session)

### Modified
- `vexor/app_async.py` - Clean CLI output, /model, /tests, /assess commands, assessor integration
- `vexor/tools.py` - Added log_test_case tool, 14 browser interaction tools

### Added
- `vexor/assessor.py` - Vulnerability assessor agent
- `vexor/browser.py` - Playwright browser automation with DPoP support

### Deleted
- `vexor/tui.py` - Removed (redundant)
- `vexor-tui/` - Removed (redundant TS TUI)

## Running
```bash
cd psec-ai-work-skills
./vexor
# or
python3 vexor/vexor
```

## Environment
- `.env` with `BEDROCK_API=...` for Bedrock auth
- Model: Claude Opus 4 (`us.anthropic.claude-opus-4-8`)
