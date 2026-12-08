# Installing Vexor

Vexor is a set of MCP (Model Context Protocol) servers. Any MCP-compatible
host — Claude Desktop, Cursor, VS Code + Continue, Windsurf, or a
custom harness — can use it. The host provides the LLM and agent loop; Vexor
provides security intelligence, planning, oracle verification, and reporting.

---

## Prerequisites

- **Python 3.10+**
- **pip** (or any Python package manager)
- **Node.js 18+** (optional, not required for core functionality)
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
# Should print "Vexor MCP server running" or similar — Ctrl+C to stop
```

---

## 2. Configure your MCP host

Vexor is a **single MCP server**. Specialist testing prompts and CVE lookups
are built-in libraries, not separate processes.

| Component | Purpose |
|-----------|---------|
| `vexor` (`python -m vexor.mcp_server`) | Core: world model, planner, oracle, HTTP, reporting, parallel scanning, CVE lookup |

### Claude Desktop

Add to `claude_desktop_config.json` (Settings → Developer → Edit Config):

```json
{
  "mcpServers": {
    "vexor": {
      "command": "python",
      "args": ["-m", "vexor.mcp_server"],
      "cwd": "/path/to/vexor"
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

Any MCP client that speaks stdio transport can connect:

```bash
python -m vexor.mcp_server    # stdio MCP server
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
| `vexor_inventory` | Full attack surface graph with mermaid diagram |
| `vexor_get_plan` | Get scored attack branches from the planner |
| `vexor_verify_finding` | Oracle verification with auth-wall detection |
| `vexor_record_test` | Write test outcomes to the ledger |
| `vexor_note_finding` | Document a suspected vulnerability |
| `vexor_scan_endpoint` | Fast parallel canary scan (SQLi, SSTI, XSS, IDOR, authz, SSRF) |
| `vexor_test_report` | Submit test results for validation |
| `vexor_defense_report` | Submit blue-team defense analysis |
| `vexor_auto_dispatch` | Spawn parallel specialist sub-agents |
| `vexor_generate_report` | Generate REPORT.md with curl PoCs |

---

## 6. Optional: Extended tool coverage

Vexor's core (HTTP requests, scanning, oracle, reporting) works out of the box with
zero external tools. But Vexor's 7,600+ skills reference external tools for deeper
coverage. Install the categories relevant to your engagements.

### Browser testing (SPAs, OAuth, DOM XSS)

```bash
pip install playwright
python -m playwright install chromium
```

### Web recon and scanning

```bash
# Port scanning
sudo apt install nmap              # or: brew install nmap

# Directory/endpoint fuzzing
go install github.com/ffuf/ffuf/v2@latest
go install github.com/OJ/gobuster/v3@latest

# Subdomain enumeration
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/owasp-amass/amass/v4/...@master

# Template-based scanning
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# Web fingerprinting
pip install whatweb
sudo apt install nikto              # or: brew install nikto
```

### SQL injection and fuzzing

```bash
pip install sqlmap
pip install wfuzz
```

### TLS and certificate analysis

```bash
sudo apt install openssl            # usually pre-installed
pip install sslyze
sudo apt install sslscan            # or: brew install sslscan
# testssl.sh:
git clone https://github.com/drwetter/testssl.sh.git ~/tools/testssl
```

### DNS recon

```bash
sudo apt install dnsutils           # dig, nslookup, host (usually pre-installed)
# or: brew install bind
```

### Cloud security auditing (CIS benchmarks)

```bash
# AWS
pip install awscli                  # or: brew install awscli
# Azure
pip install azure-cli               # or: brew install azure-cli
# GCP
# Install from: https://cloud.google.com/sdk/docs/install
# Kubernetes
# Install from: https://kubernetes.io/docs/tasks/tools/
```

### Active Directory and infrastructure

```bash
sudo apt install ldap-utils         # ldapsearch
sudo apt install smbclient
pip install bloodhound              # bloodhound-python
pip install crackmapexec
```

### JWT and auth testing

```bash
pip install jwt_tool
```

### Secret scanning

```bash
go install github.com/trufflesecurity/trufflehog/v3@latest
go install github.com/gitleaks/gitleaks/v8@latest
```

> **Note:** You don't need all of these. Vexor works without them -- it uses
> `vexor_http_request` and `vexor_scan_endpoint` for most web testing. These tools
> add depth for specialized engagements (infra, cloud, AD).

---

## Troubleshooting

**"Module not found: mcp"** — Run `pip install mcp`.

**"Module not found: vexor"** — Make sure `cwd` in your MCP config points to
the vexor repo root (the directory containing the `vexor/` package).

**Server starts but tools don't appear** — Restart your MCP host after config
changes. Most hosts only read MCP config on startup.

**Windows encoding errors** — Set `"PYTHONIOENCODING": "utf-8"` in the `env`
block of your MCP config.

**Tests:** `python -m pytest tests/ -q` (expects ~460 passing).
