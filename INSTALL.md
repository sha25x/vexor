# Installing Vexor

## Prerequisites

- **Python 3.10+**
- **pip** (or any Python package manager)
- **Git**

---

## 1. Clone and install

```bash
git clone https://github.com/sha25x/vexor.git
cd vexor
pip install -r requirements.txt
pip install mcp PyYAML requests boto3 python-dotenv
```

Verify the server starts:

```bash
python -m vexor.mcp_server
# Should print "Vexor MCP server running" — Ctrl+C to stop
```

---

## 2. Add to your MCP host

Add this to your host's MCP config:

```json
{
  "mcpServers": {
    "vexor": {
      "command": "python",
      "args": ["-m", "vexor.mcp_server"],
      "cwd": "/path/to/vexor",
      "env": { "PYTHONIOENCODING": "utf-8" }
    }
  }
}
```

Where to put it:

| Host | Config file |
|------|------------|
| Claude Desktop | `claude_desktop_config.json` (Settings → Developer → Edit Config) |
| Cursor | `.cursor/mcp.json` in the project root |
| Windsurf | `.windsurf/mcp.json` in the project root |
| VS Code + Continue | `~/.continue/config.json` under `mcpServers` |
| OpenCode | `opencode.jsonc` under `mcpServers` |
| Devin | `.devin/mcp_config.json` or `.devin/mcp_config.local.json` |
| Generic | `python -m vexor.mcp_server` (stdio transport) |

---

## 3. Verify

Ask your host LLM to call:

```
vexor_init(target="example.com", scope=["example.com"])
```

You should get back a response with `engagement_id` and `status: "ready"`.

---

## 4. Host instructions (recommended)

Most LLMs won't use Vexor tools unless told to. Symlink the host-instructions
file so your host knows when and how to call them — symlinks stay in sync
when the source file is updated.

### Linux / macOS

```bash
# Devin
mkdir -p .devin/skills/vexor
ln -sf "$(pwd)/vexor-prompts/host-instructions.md" .devin/skills/vexor/SKILL.md

# Claude Code
ln -sf "$(pwd)/vexor-prompts/host-instructions.md" CLAUDE.md

# Cursor
mkdir -p .cursor/rules
ln -sf "$(pwd)/vexor-prompts/host-instructions.md" .cursor/rules/vexor.md

# Windsurf
mkdir -p .windsurf/rules
ln -sf "$(pwd)/vexor-prompts/host-instructions.md" .windsurf/rules/vexor.md

# OpenCode
mkdir -p .opencode/agents
ln -sf "$(pwd)/vexor-prompts/host-instructions.md" .opencode/agents/vexor.md
```

### Windows (PowerShell — run as Administrator)

```powershell
# Devin
New-Item -ItemType Directory -Force -Path .devin\skills\vexor
New-Item -ItemType SymbolicLink -Path .devin\skills\vexor\SKILL.md -Target (Resolve-Path vexor-prompts\host-instructions.md)

# Claude Code
New-Item -ItemType SymbolicLink -Path CLAUDE.md -Target (Resolve-Path vexor-prompts\host-instructions.md)

# Cursor
New-Item -ItemType Directory -Force -Path .cursor\rules
New-Item -ItemType SymbolicLink -Path .cursor\rules\vexor.md -Target (Resolve-Path vexor-prompts\host-instructions.md)

# Windsurf
New-Item -ItemType Directory -Force -Path .windsurf\rules
New-Item -ItemType SymbolicLink -Path .windsurf\rules\vexor.md -Target (Resolve-Path vexor-prompts\host-instructions.md)

# OpenCode
New-Item -ItemType Directory -Force -Path .opencode\agents
New-Item -ItemType SymbolicLink -Path .opencode\agents\vexor.md -Target (Resolve-Path vexor-prompts\host-instructions.md)
```

> **Tip:** Only symlink the hosts you use. On Windows, symlinks require
> Administrator or Developer Mode enabled.

Or invoke the MCP prompt directly: `/mcp__vexor__pentest <target>`

---

## Troubleshooting

**"Module not found: mcp"** — `pip install mcp`

**"Module not found: vexor"** — `cwd` in your MCP config must point to the
vexor repo root (the directory containing the `vexor/` package).

**Tools don't appear** — Restart your host after config changes.

**Windows encoding errors** — Set `"PYTHONIOENCODING": "utf-8"` in the `env`
block of your MCP config.

**Optional external tools** — See [docs/EXTERNAL_TOOLS.md](docs/EXTERNAL_TOOLS.md)
for nmap, sqlmap, nuclei, and other tools that add depth to engagements.
