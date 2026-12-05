# Installing Vexor

Vexor is a set of MCP (Model Context Protocol) servers. Any MCP-compatible
host — ***REMOVED***, Claude Desktop, Cursor, VS Code + Continue, Windsurf, or a
custom harness — can use it. The host provides the LLM and agent loop; Vexor
provides security intelligence, planning, oracle verification, and reporting.

---

## Prerequisites

- **Python 3.10+**
- **pip** (or any Python package manager)
- **Node.js 18+** (only if you want the CVE lookup server via `npx`)
- **Git**

---

## 1. Clone and install

```bash
git clone https://github.com/Shaunak-Chatterjee/vexor.git
cd vexor
pip install -r requirements.txt
pip install mcp PyYAML requests boto3 python-dotenv
```

Verify the server starts:

```bash
python -m vexor.mcp_server
# Should print "Vexor MCP server running" or similar — Ctrl+C to stop
```

---

## 2. Configure your MCP host

Vexor exposes **three MCP servers**. Add whichever you need to your host's
MCP config file.

| Server | Entry point | Purpose |
|--------|-------------|---------|
| `vexor` | `python -m vexor.mcp_server` | Core: world model, planner, oracle, HTTP, reporting |
| `vexor-testers` | `python -m vexor_testers.server` | Specialist test prompts (IDOR, injection, authz, etc.) |
| `cve` | `npx -y cve-mcp` | CVE/NVD/EPSS/KEV lookups (third-party, optional) |

### ***REMOVED***

Add to `.***REMOVED***/mcp.json` in the project root:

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

### Claude Desktop

Add to `claude_desktop_config.json` (Settings → Developer → Edit Config):

```json
{
  "mcpServers": {
    "vexor": {
      "command": "python",
      "args": ["-m", "vexor.mcp_server"],
      "cwd": "/path/to/vexor"
    },
    "vexor-testers": {
      "command": "python",
      "args": ["-m", "vexor_testers.server"],
      "cwd": "/path/to/vexor"
    },
    "cve": {
      "command": "npx",
      "args": ["-y", "cve-mcp"]
    }
  }
}
```

### Cursor / Windsurf / VS Code + Continue

Same JSON structure — place it in your editor's MCP config location:

- **Cursor:** `.cursor/mcp.json` in the project root
- **Windsurf:** `.windsurf/mcp.json` in the project root
- **VS Code + Continue:** `~/.continue/config.json` under `mcpServers`

### Generic / custom harness

Any MCP client that speaks stdio transport can connect. The servers read from
stdin and write to stdout using the MCP JSON-RPC protocol:

```bash
python -m vexor.mcp_server    # stdio MCP server
python -m vexor_testers.server # stdio MCP server
```

---

## 3. Environment variables

Vexor itself doesn't call LLMs — the host does. But some optional features
need configuration:

| Variable | Required | Purpose |
|----------|----------|---------|
| `PYTHONIOENCODING` | Recommended | Set to `utf-8` to avoid encoding issues on Windows |

### For engagements

Credentials for target applications are passed via `vexor_init` tool calls,
not environment variables. They're stored as references in `engagement.json`
and never written to disk in cleartext.

---

## 4. Verify installation

After configuring your host, ask it to call:

```
vexor_init(target="example.com", scope=["example.com"])
```

You should get back a response with `engagement_id`, `phase`, and `endpoints`.
The engagement folder will be created under `engagements/` in the vexor
project directory.

---

## 5. Available tools

Once connected, the host LLM has access to:

| Tool | Purpose |
|------|---------|
| `vexor_init` | Create or resume an engagement |
| `vexor_http_request` | Make scoped HTTP requests with steering nags |
| `vexor_add_fact` | Store recon/tech knowledge; auto-extracts endpoints |
| `vexor_get_plan` | Get scored attack branches from the planner |
| `vexor_verify_finding` | Oracle verification with auth-wall detection |
| `vexor_record_test` | Write test outcomes to the ledger |
| `vexor_log_candidate` | Register finding candidates |
| `vexor_auto_dispatch` | Spawn specialist sub-agents |
| `vexor_generate_report` | Generate REPORT.md with curl PoCs |

The vexor-testers server adds `test_idor`, `test_injection`, `test_authz`,
`test_authn`, `test_ssrf`, `test_business_logic`, `test_mass_assignment`,
`test_file_attacks`, `test_report`, and `defense_report`.

---

## 6. Optional: Playwright (browser tools)

Some tools use Playwright for browser-based testing (DOM XSS, OAuth flows):

```bash
pip install playwright
python -m playwright install chromium
```

---

## Troubleshooting

**"Module not found: mcp"** — Run `pip install mcp`.

**"Module not found: vexor"** — Make sure `cwd` in your MCP config points to
the vexor repo root (the directory containing the `vexor/` package).

**Server starts but tools don't appear** — Restart your MCP host after config
changes. Most hosts only read MCP config on startup.

**Windows encoding errors** — Set `"PYTHONIOENCODING": "utf-8"` in the `env`
block of your MCP config.

**Tests:** `python -m pytest tests/ -q` (expects ~450 passing).
