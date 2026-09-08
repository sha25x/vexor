# ***REMOVED*** Pentest Pipeline Architecture

This document captures the exact architecture from the `pentest-agent` branch for replication in new security assessment tools.

## Overview

***REMOVED*** uses a **hierarchical agent orchestration** pattern where:
1. A **primary agent** (***REMOVED***) handles user interaction and high-level orchestration
2. **Specialized subagents** handle domain-specific security testing
3. **Vulnerability testers** are micro-agents focused on single vulnerability classes
4. All agents share **session context** (credentials, objects, roles, vulnerabilities)
5. **Skills** provide embedded security testing methodology (WSTG, CIS, etc.)

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         USER (NLP PROMPTS)                                   │
│   "Test this endpoint for vulnerabilities"                                   │
│   "Import my Burp traffic and analyze it"                                    │
│   "Check if this API has IDOR issues"                                        │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                      PRIMARY AGENT (***REMOVED***)                             │
│                                                                              │
│  • Full tool access (bash, browser, file, web, vulnerability reporting)     │
│  • ReAct reasoning loop (Thought → Action → Observation)                    │
│  • Skill search/load/chain capabilities                                     │
│  • Can delegate to any subagent via Task tool                               │
│  • Long-running task scripting (background scans)                           │
│                                                                              │
│  Tools: bash, browser, read, write, edit, glob, grep, skill, task,         │
│         report_vulnerability, burp_import_history, burp_send_request        │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
          ┌─────────────────────────┼─────────────────────────┐
          │                         │                         │
          ▼                         ▼                         ▼
┌──────────────────┐    ┌──────────────────┐    ┌──────────────────┐
│  web-application │    │  cloud-security  │    │  internal-network│
│    (subagent)    │    │    (subagent)    │    │    (subagent)    │
│                  │    │                  │    │                  │
│ OWASP Top 10,    │    │ AWS/Azure/GCP,   │    │ AD attacks,      │
│ WSTG methodology,│    │ IAM review,      │    │ Kerberos,        │
│ API security     │    │ CIS benchmarks   │    │ lateral movement │
│                  │    │                  │    │                  │
│ Skills embedded: │    │ Skills embedded: │    │ Skills embedded: │
│ - wstg-recon     │    │ - cis-aws-*      │    │ - ad-security    │
│ - wstg-auth      │    │ - cis-azure-*    │    │ - kerberos-*     │
│ - wstg-injection │    │ - cis-gcp-*      │    │                  │
└──────────────────┘    └──────────────────┘    └──────────────────┘
          │
          ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                    PROXY-AGENT (HTTP Traffic Orchestrator)                   │
│                                                                              │
│  • Pure orchestrator - does NOT test directly                               │
│  • Receives raw HTTP requests from Burp/Firefox extension                   │
│  • Analyzes request characteristics (method, body, params, headers)         │
│  • Reviews session context (credentials, roles, objects)                    │
│  • Intelligently selects which vuln testers to dispatch                     │
│  • Launches testers in PARALLEL                                             │
│                                                                              │
│  Tools (read-only): web_get_session_context, web_get_vulnerabilities        │
│                                                                              │
│  Routing Logic:                                                              │
│  - Has numeric IDs? → proxy-tester-idor                                     │
│  - Has URL params? → proxy-tester-ssrf                                      │
│  - POST/PUT with body? → proxy-tester-injection, proxy-tester-mass-assign   │
│  - Auth endpoint? → proxy-tester-authn                                      │
│  - Financial fields? → proxy-tester-business-logic                          │
│  - File upload? → proxy-tester-file-attacks                                 │
│  - Multiple credentials? → proxy-tester-authz                               │
└─────────────────────────────────────────────────────────────────────────────┘
          │
          │ Step 1: Always call proxy-analyzer first
          ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                        PROXY-ANALYZER (Architecture Extractor)               │
│                                                                              │
│  • Analyzes HTTP request/response pairs                                     │
│  • Extracts and records:                                                    │
│    - Objects (data entities with fields)                                    │
│    - Roles (user types from JWT claims, responses)                          │
│    - Functions (endpoint purposes: CRUD actions)                            │
│    - Object values (IDs for IDOR testing)                                   │
│    - Credential claims (JWT payload analysis)                               │
│  • Writes to session tables                                                 │
│                                                                              │
│  Tools: bash, webfetch, web_get_session_context, web_get_request_detail,   │
│         web_write_role, web_write_object, web_write_function,              │
│         web_update_credential_claims                                        │
└─────────────────────────────────────────────────────────────────────────────┘
          │
          │ Step 2: Parallel dispatch to specialized testers
          ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                     VULNERABILITY TESTERS (Parallel Execution)               │
│                                                                              │
│  Each tester has:                                                           │
│  • Common prompt (testing workflow, confirmation protocol)                  │
│  • Specialized prompt (vuln-specific testing methodology)                   │
│  • Embedded WSTG skills (statically loaded at agent creation)               │
│  • Limited tool access (no writing to session tables)                       │
│                                                                              │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐           │
│  │ proxy-tester│ │ proxy-tester│ │ proxy-tester│ │ proxy-tester│           │
│  │    -idor    │ │   -authz    │ │ -injection  │ │    -ssrf    │           │
│  │             │ │             │ │             │ │             │           │
│  │ Skills:     │ │ Skills:     │ │ Skills:     │ │ Skills:     │           │
│  │ wstg-authz-04│ │ wstg-authz-02│ │ wstg-inpv-05│ │ wstg-inpv-19│         │
│  │ wstg-apit-02│ │ wstg-authz-03│ │ wstg-inpv-12│ │ wstg-conf-13│          │
│  └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘           │
│                                                                              │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐           │
│  │ proxy-tester│ │ proxy-tester│ │ proxy-tester│ │ proxy-tester│           │
│  │   -authn    │ │-mass-assign │ │-business-   │ │-file-attacks│           │
│  │             │ │             │ │   logic     │ │             │           │
│  │ Skills:     │ │ Skills:     │ │ Skills:     │ │ Skills:     │           │
│  │ wstg-athn-* │ │ wstg-inpv-20│ │ wstg-busl-* │ │ wstg-inpv-11│           │
│  │ wstg-sess-* │ │ wstg-busl-02│ │             │ │ wstg-busl-08│           │
│  └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘           │
│                                                                              │
│  Tools: bash, webfetch, burp_send_request, web_get_session_context,        │
│         web_get_request_detail, report_vulnerability                        │
└─────────────────────────────────────────────────────────────────────────────┘
          │
          │ All testers report to shared vulnerability store
          ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                    SESSION CONTEXT (***REMOVED*** Semantic Store)                │
│                                                                              │
│  Palace Structure:                                                          │
│  ~/.***REMOVED***/pentest-security/                                             │
│    └── wings/<project>/                                                     │
│        └── rooms/                                                           │
│            ├── credentials/    # Auth tokens, headers, container IDs        │
│            ├── roles/          # Discovered user roles and permissions      │
│            ├── objects/        # Data entities with fields                  │
│            ├── functions/      # Endpoint purposes (CRUD actions)           │
│            ├── object_values/  # IDs for IDOR testing                       │
│            ├── vulnerabilities/# Reported findings with dedup               │
│            ├── scan_results/   # DAST findings from pentests                │
│            ├── chains/         # Attack chain discoveries                   │
│            └── conversations/  # Chat history for context                   │
│                                                                              │
│  Key Features:                                                              │
│  • Semantic search across all rooms (find related findings by meaning)      │
│  • Persistent storage across sessions                                       │
│  • Automatic embedding for similarity search                                │
│  • JSON file backup for compatibility                                       │
│                                                                              │
│  Soft dedup: same title + endpoint + attack_vector = skip                   │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Key Design Patterns

### 1. Skill Embedding (NOT Runtime Loading)

Skills are embedded at agent creation time, not loaded on-demand:

```typescript
// At agent initialization (agent.ts)
async function loadVulnAgent(prompt, description, skillNames) {
  const skills = await Promise.all(skillNames.map(name => Skill.get(name)))
  const skillBlocks = skills.map(skill => 
    `<skill name="${skill.name}">\n${stripDefensiveSections(skill.content)}\n</skill>`
  )
  const fullPrompt = `${COMMON_PROMPT}\n\n---\n\n${prompt}\n\n${skillBlocks.join('\n\n')}`
  return { prompt: fullPrompt, description }
}
```

Why? Runtime skill loading wastes tokens and iterations. Embedding ensures:
- Skills are always available
- No tool calls needed to load methodology
- Agents can immediately start testing

### 2. Common Prompt + Agent-Specific Prompt

Every vulnerability tester uses:
```
[COMMON_PROMPT]     ← Shared testing workflow, confirmation protocol, false positive rules
---
[AGENT_PROMPT]      ← Vulnerability-specific methodology
---
[EMBEDDED_SKILLS]   ← WSTG content statically included
```

### 3. Confirmation Protocol (3-Gate System)

MANDATORY before reporting any vulnerability:

```
Gate 1: BASELINE
- Execute request with benign/unmodified parameter
- Capture response (status, body, key fields)

Gate 2: EXPLOIT  
- Execute attack payload
- Capture response

Gate 3: DIFF
- Compare baseline vs exploit
- MUST show MEASURABLE difference:
  - Access control: exploit returns data baseline cannot
  - Injection: server-side execution evidence (error, timing ≥200ms, callback)
  - Business logic: state change violating invariant
  - SSRF: connection to internal host verified

If diff is "both return 200" or "both return same error" → NOT a vulnerability
```

### 4. Permission Model (Least Privilege)

```typescript
// Orchestrator: read-only
"proxy-agent": {
  permission: {
    web_get_session_context: "allow",
    web_get_vulnerabilities: "allow",
    // NO write permissions
  }
}

// Analyzer: can write context
"proxy-analyzer": {
  permission: {
    "*": "deny",
    bash: "allow",
    webfetch: "allow",
    web_write_role: "allow",
    web_write_object: "allow",
    web_write_function: "allow",
  }
}

// Testers: can report vulnerabilities
"proxy-tester-*": {
  permission: {
    "*": "deny",
    bash: "allow",
    webfetch: "allow",
    burp_send_request: "allow",
    web_get_session_context: "allow",
    report_vulnerability: "allow",
  }
}
```

### 5. Intelligent Routing (NOT Rigid Rules)

The proxy-agent uses intelligent analysis, not hardcoded rules:

```
❌ BAD: if path.contains("/login") → authn-agent
✅ GOOD: Analyze request surface → session context → dispatch relevant testers

Factors considered:
- Input types (query params, body fields, headers, files)
- Identifiers present (numeric IDs, UUIDs)
- Endpoint purpose (from session context functions)
- Available credentials (single vs multiple)
- Discovered objects (sensitive fields)
```

### 6. Parallel Agent Execution

When multiple tests are independent, launch them in parallel:

```typescript
// proxy-agent dispatches multiple testers in one turn
Task(subagent_type: "proxy-tester-idor", description: "...", prompt: "...")
Task(subagent_type: "proxy-tester-authz", description: "...", prompt: "...")
Task(subagent_type: "proxy-tester-injection", description: "...", prompt: "...")
// All run concurrently
```

### 7. Request Context Auto-Prepending

Vulnerability testers automatically receive request context:

```typescript
// task.ts
if (agent.prependRequestContext) {
  const current = Request.get(sessionID).find(r => r.status === "processing")
  lines.push("## Current request", `- method: ${current.method}`, ...)
  lines.push("## Credential Context", ...)
  lines.push("## Raw HTTP Request", "```", current.raw_request, "```")
  lines.push("## Response", "```", current.processed_response, "```")
  prompt = lines.join("\n") + "\n\n" + prompt
}
```

Testers don't need to fetch request details - they're pre-loaded.

## File Structure

```
packages/***REMOVED***
├── agent/
│   ├── agent.ts                    # Agent definitions and skill embedding
│   └── prompt/
│       ├── ***REMOVED***         # Primary agent prompt
│       ├── general.txt             # General subagent prompt
│       ├── web-application.txt     # Web security specialist
│       ├── cloud-security.txt      # Cloud security specialist
│       ├── internal-network.txt    # Network pentest specialist
│       ├── orchestrator/
│       │   └── web-proxy-agent/
│       │       ├── prompt.txt      # Orchestrator prompt
│       │       └── description.txt
│       ├── analyzer/
│       │   └── proxy-analyzer/
│       │       ├── prompt.txt      # Context extractor prompt
│       │       └── description.txt
│       └── vuln/
│           ├── common-prompt.txt   # Shared testing instructions
│           ├── idor/
│           │   ├── prompt.txt
│           │   └── description.txt
│           ├── authz/
│           ├── injection/
│           ├── ssrf/
│           ├── authn/
│           ├── mass-assignment/
│           ├── business-logic/
│           └── file-attacks/
├── session/
│   ├── vulnerability.ts            # Vulnerability storage with dedup
│   └── web/
│       ├── web-credential.ts       # Credential management
│       ├── web-role.ts             # Role management
│       ├── web-object.ts           # Object/entity management
│       └── web-function.ts         # Endpoint function tracking
├── skill/
│   ├── skill.ts                    # Skill loading and verification
│   ├── index-engine.ts             # Skill search index
│   ├── context.ts                  # Loaded skill tracking
│   └── killchain.ts                # Finding chaining analysis
└── tool/
    ├── skill.ts                    # skill tool (search, load, chain)
    ├── task.ts                     # Task tool (subagent dispatch)
    ├── report_vulnerability.txt    # Vuln reporting guidelines
    ├── burp-mcp.ts                 # Burp Suite integration
    └── burp-send-request.ts        # HTTP request replay
```

## Replication Checklist

To replicate this pipeline in a new project:

### Phase 1: Core Infrastructure
- [ ] Session/conversation management
- [ ] SQLite storage for context (credentials, roles, objects, vulnerabilities)
- [ ] Vulnerability deduplication logic
- [ ] Tool framework (permission-based)

### Phase 2: Agent System
- [ ] Agent definition schema (name, description, prompt, skills, permissions)
- [ ] Task tool for subagent dispatch
- [ ] Request context auto-prepending
- [ ] Parallel task execution

### Phase 3: Skills
- [ ] Skill file format (SKILL.md with frontmatter)
- [ ] Skill loader and index
- [ ] Skill embedding at agent creation
- [ ] Kill chain analysis

### Phase 4: Prompts
- [ ] Primary agent prompt (ReAct reasoning, tool use, delegation)
- [ ] Common vulnerability testing prompt
- [ ] Per-vulnerability prompts (IDOR, SSRF, SQLi, etc.)
- [ ] Severity rating guidelines

### Phase 5: Integration
- [ ] Burp Suite MCP integration (or alternative proxy)
- [ ] Browser extension for traffic capture
- [ ] Report generation

## Key Metrics

| Metric | Target |
|--------|--------|
| Decision rate per agent | >90% of findings get confirm/dismiss |
| False positive rate | <10% |
| Agent iterations | <20 per task (decisive, not stalling) |
| Parallel tester dispatch | 3-6 testers per endpoint |
| Skill load time | 0 (embedded at creation) |
