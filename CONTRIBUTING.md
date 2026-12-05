# Contributing to Vexor

## Setup

```bash
git clone https://github.com/Shaunak-Chatterjee/vexor.git
cd vexor
pip install -r requirements.txt
pip install mcp PyYAML requests boto3 python-dotenv
```

## Running tests

```bash
# Full suite (~450 tests)
make test

# Single file
python -m pytest tests/test_mcp_server.py -x -q

# With verbose output
python -m pytest tests/ -v --ignore=tests/test_pilot_juiceshop.py
```

All tests must pass before submitting changes. No exceptions.

## Code style

Read `AGENTS.md` — it's short and it's the law. The gist:

- Shortest working diff wins, but understand the problem first.
- No abstractions nobody asked for. No new dependencies if avoidable.
- Deletion over addition. Boring over clever.
- Mark deliberate simplifications with `ponytail:` comments.
- Non-trivial logic gets real tests — behavior-level, high-signal, minimal.

## Architecture

Vexor is three MCP servers. The host LLM owns the agent loop.

```
vexor/mcp_server.py    — core: world model, planner, oracle, HTTP, nags, reporting
vexor_testers/server.py — specialist test prompts per vulnerability class
cve (external)          — CVE/NVD/EPSS lookups via npx cve-mcp
```

Key docs:
- `DESIGN.md` — design decisions, phase plan, MCP nag architecture
- `VEXOR_ARCHITECTURE.md` — component overview, data flow, file structure
- `docs/DETAILED_ARCHITECTURE.md` — deep-dive reference
- `REQUIREMENTS.md` — v3 requirements spec

## How to add an MCP tool

1. Add a function in `vexor/mcp_server.py` decorated with `@mcp.tool()`
2. Follow the existing pattern: validate inputs, call into the world model,
   return a dict
3. If the tool mutates state, call `_maybe_dispatch(result)` before returning
   so nags fire
4. Add a test in `tests/test_mcp_server.py`

```python
@mcp.tool(name="vexor_my_tool", description="What it does.")
async def vexor_my_tool(param: str) -> str:
    st = _current()
    if st is None:
        return json.dumps({"error": "No active engagement"})
    # ... do work ...
    result = {"key": "value"}
    result = _maybe_dispatch(result)
    return json.dumps(result)
```

## How to add a tester technique

1. Add a `@mcp.tool()` function in `vexor_testers/server.py`
2. Return a specialist prompt + constraints dict for the host LLM
3. Add validation logic in `vexor_testers/validation.py` if needed

## How to add a skill

Skills are SKILL.md files under `.vexor-skills/skill/`. The SkillLoader
picks them up automatically on startup.

```yaml
---
name: my-technique
description: "What this tests"
cwe_ids: [CWE-XXX]
tags: [tag1, tag2]
tech_stack: [framework]
skill_type: offensive
---

## Methodology

Steps to test...
```

Place it in the appropriate directory:
- `WEB/OWASP_WSTG_4.2/` for web testing
- `mitre_attack/` for ATT&CK techniques
- `LEARNED/` is auto-generated — don't commit without review

## Nag system

The nag system (`_maybe_dispatch` in `mcp_server.py`) is how Vexor steers
the host LLM. When adding new intelligence:

1. Surface it as a `_key` in the tool response dict
2. Make it imperative — tell the host exactly what tool to call
3. Add a trigger condition so it doesn't fire every request
4. Reset state on resume if applicable (see `resume_engagement` in `vexor_init`)

Existing nags: `_verify_nag`, `_coverage`, `_next`, `_action`, `_cve_lookup`,
`_scope_question`, `_session_expired`, `_blue_team`, `_js_leads`.

## Commits

```
Short summary of what and why

***REMOVED***

Co-Authored-By: ***REMOVED*** <***REMOVED***>
```

- One logical change per commit
- Tests pass before committing
- Don't push unless asked
- Don't commit secrets, client data, or engagement artifacts

## What not to do

- Don't add TUI/CLI code — Vexor is MCP-only
- Don't add internal LLM calls in the MCP server — the host IS the LLM
- Don't commit files under `engagements/`, `reports/`, or `RCCA-*.md`
- Don't commit `.vexor-skills/skill/LEARNED/` without reviewing for
  client-specific data
