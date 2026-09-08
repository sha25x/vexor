# Vexor Session Context

## Project: Vexor Security Testing CLI

## Key Decisions

- **LLM Model**: Claude Opus 4.8 (`us.anthropic.claude-opus-4-8`) - NOT Fable 5
- **Auth**: Bedrock API key from `.env` file (`BEDROCK_API`)
- **Storage**: ***REMOVED*** (not SQLite)

## Current Task

Port all pentest agent capabilities from `agents.py`/`llm.py` to unified `app.py`:

### Progress: 0/10 tasks completed

1. [ ] Analyze and document all capabilities from agents.py, llm.py, vexor.py
2. [ ] Implement Tool class and structured tool use in app.py
3. [ ] Implement HTTP request tool with credential support
4. [ ] Implement shell command execution tool (nmap, curl, etc.)
5. [ ] Implement vulnerability reporting tool with 3-gate protocol
6. [ ] Implement skill search/load tools
7. [ ] Implement session context tool
8. [ ] Implement VulnTesterAgent dispatch
9. [ ] Fix multi-line paste to work like Kiro
10. [ ] Test all capabilities end-to-end

## Architecture Notes

From `agents.py`:
- `Tool` dataclass: name, description, input_schema, handler
- `VulnTesterAgent`: 8 specialized testers (IDOR, SQLi, AuthZ, AuthN, SSRF, Mass Assignment, Business Logic, File Attacks)
- `WebProxyOrchestrator`: routes HTTP requests to appropriate testers
- `HTTPClient`: executes HTTP with credential support
- `complete_with_tools()`: auto-executes tools in loop until done

## Tools to Implement

1. `http_request` - HTTP requests with credential headers
2. `exec_command` - shell commands (nmap, curl, grep, etc.)
3. `report_vulnerability` - with 3-gate protocol (baseline → exploit → diff)
4. `search_skills` / `load_skill` - 7,660 security skills
5. `get_session_context` - credentials, objects, vulns

## Key Files

- `/Users/***REMOVED***/psec-ai-work-skills/vexor/app.py` - unified CLI (needs tool use added)
- `/Users/***REMOVED***/psec-ai-work-skills/vexor/agents.py` - reference implementation
- `/Users/***REMOVED***/psec-ai-work-skills/vexor/llm.py` - Tool class, complete_with_tools()
- `/Users/***REMOVED***/psec-ai-work-skills/vexor/session.py` - Session management

## User Preferences

- ***REMOVED*** commands: `/session`, `/curl`, `/cred`, `/context`, `/vulns`, `/pentest`, `/skills`
- Free-form chat: typing without `/` triggers LLM chat
- Multi-line paste must be smooth (like Kiro)
- System command execution: LLM should be able to run nmap, curl, etc.
- Detailed vulnerability reports (not vague)
