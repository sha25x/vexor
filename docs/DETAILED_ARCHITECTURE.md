# Vexor Detailed Architecture

A comprehensive technical deep-dive into Vexor's autonomous penetration testing architecture.

## Table of Contents

1. [System Overview](#system-overview)
2. [Core Components](#core-components)
3. [Agent Architecture](#agent-architecture)
4. [Tool System](#tool-system)
5. [Evidence & Findings](#evidence--findings)
6. [Skill System](#skill-system)
7. [Security Boundaries](#security-boundaries)
8. [Data Flow Diagrams](#data-flow-diagrams)
9. [Integration Points](#integration-points)

---

## System Overview

Vexor is an AI-powered autonomous penetration testing platform that combines:
- **LLM-driven reasoning** (Claude via AWS Bedrock)
- **Hierarchical agent orchestration** (primary + specialized sub-agents)
- **Evidence-backed vulnerability reporting** (receipt-based proof)
- **Dynamic skill injection** (7600+ security methodologies)

### High-Level System Diagram

```
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                                    OPERATOR LAYER                                    │
├─────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                      │
│   ┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────────┐     │
│   │   Textual    │    │   CLI        │    │  Engagement  │    │   Report     │     │
│   │   TUI        │    │   Interface  │    │   Config     │    │   Viewer     │     │
│   │              │    │              │    │   (.yaml)    │    │   (HTML/MD)  │     │
│   └──────┬───────┘    └──────┬───────┘    └──────┬───────┘    └──────────────┘     │
│          │                   │                   │                                   │
│          └───────────────────┴───────────────────┘                                   │
│                              │                                                       │
└──────────────────────────────┼───────────────────────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                                  ORCHESTRATION LAYER                                 │
├─────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                      │
│   ┌─────────────────────────────────────────────────────────────────────────────┐   │
│   │                          AsyncVexor (app_async.py)                           │   │
│   │                                                                              │   │
│   │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐        │   │
│   │  │   Agent     │  │   Message   │  │   Tool      │  │   Session   │        │   │
│   │  │   Loop      │  │   History   │  │   Dispatch  │  │   State     │        │   │
│   │  └─────────────┘  └─────────────┘  └─────────────┘  └─────────────┘        │   │
│   └─────────────────────────────────────────────────────────────────────────────┘   │
│                                        │                                             │
│   ┌────────────────────────────────────┴────────────────────────────────────────┐   │
│   │                                                                              │   │
│   │  ┌───────────────────┐        ┌───────────────────┐                         │   │
│   │  │  SubAgentOrch     │        │  ContextManager   │                         │   │
│   │  │  (subagent.py)    │◀──────▶│ (context_manager) │                         │   │
│   │  │                   │        │                   │                         │   │
│   │  │ • Task queue      │        │ • Shared state    │                         │   │
│   │  │ • Parallel exec   │        │ • Endpoint dedup  │                         │   │
│   │  │ • Result merge    │        │ • Finding sync    │                         │   │
│   │  └───────────────────┘        └───────────────────┘                         │   │
│   │                                                                              │   │
│   └──────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                      │
└──────────────────────────────────────────────────────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                                    EXECUTION LAYER                                   │
├─────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                      │
│   ┌─────────────────────────────────────────────────────────────────────────────┐   │
│   │                         ToolRegistry (tools.py)                              │   │
│   │                                                                              │   │
│   │  ┌─────────────────────────────────────────────────────────────────────┐    │   │
│   │  │                         40+ Security Tools                           │    │   │
│   │  │                                                                      │    │   │
│   │  │  HTTP         │ Recon        │ Findings    │ Browser    │ Utility   │    │   │
│   │  │  ─────────    │ ─────────    │ ─────────   │ ─────────  │ ─────────│    │   │
│   │  │  http_request │ bash         │ log_cand..  │ browser_*  │ think    │    │   │
│   │  │  burp_send    │ web_search   │ log_test..  │ (8 tools)  │ skill    │    │   │
│   │  │  webfetch     │ parallel_..  │ generate_.. │            │ memory   │    │   │
│   │  │               │ spawn_..     │ set_phase   │            │ archive  │    │   │
│   │  └─────────────────────────────────────────────────────────────────────┘    │   │
│   │                                                                              │   │
│   └─────────────────────────────────────────────────────────────────────────────┘   │
│                                        │                                             │
│   ┌────────────────┬───────────────────┼───────────────────┬────────────────────┐   │
│   │                │                   │                   │                    │   │
│   ▼                ▼                   ▼                   ▼                    ▼   │
│ ┌──────────┐  ┌──────────┐      ┌──────────┐       ┌──────────┐         ┌──────────┐│
│ │  Scope   │  │  Budget  │      │ Finding  │       │ Receipt  │         │  Skill   ││
│ │  Policy  │  │ Enforcer │      │  Store   │       │  Store   │         │  Loader  ││
│ │          │  │          │      │          │       │          │         │          ││
│ │ scope.py │  │budget.py │      │findings. │       │evidence. │         │skill_    ││
│ │          │  │          │      │  py      │       │  py      │         │loader.py ││
│ └──────────┘  └──────────┘      └──────────┘       └──────────┘         └──────────┘│
│                                                                                      │
└──────────────────────────────────────────────────────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                                   EXTERNAL LAYER                                     │
├─────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                      │
│   ┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────────┐     │
│   │  AWS Bedrock │    │  Burp Suite  │    │   Target     │    │   Chromium   │     │
│   │  (Claude)    │    │  (Proxy)     │    │   (HTTP)     │    │  (Playwright)│     │
│   └──────────────┘    └──────────────┘    └──────────────┘    └──────────────┘     │
│                                                                                      │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

---

## Core Components

### 1. AsyncVexor (`app_async.py`)

The main application orchestrator handling:

```python
class AsyncVexor:
    """Main Vexor application."""
    
    # Core state
    _target: str                    # Current target URL
    _scope_policy: ScopePolicy      # URL allowlist
    _budget: Budget                 # Resource limits
    _session: Session               # Persistence layer
    _tool_registry: ToolRegistry    # All available tools
    _structured_context: StructuredContext  # Assessment state
    
    # Agent state
    _agent_running: bool            # Is agent loop active
    _messages: List[Dict]           # Conversation history
    _iteration: int                 # Current turn number
    
    # Methods
    async def run_agent(prompt: str) -> None
    async def handle_input(user_input: str) -> None
    async def handle_command(cmd: str) -> None
    def _build_system_prompt() -> str
    def _invoke_llm(body: dict) -> dict
```

**Agent Loop Flow:**

```
┌──────────────────────────────────────────────────────────────────────┐
│                         AGENT LOOP                                    │
├──────────────────────────────────────────────────────────────────────┤
│                                                                       │
│   ┌─────────┐     ┌─────────┐     ┌─────────┐     ┌─────────┐       │
│   │  Build  │────▶│  Send   │────▶│ Execute │────▶│ Update  │       │
│   │ Context │     │ to LLM  │     │  Tools  │     │ History │       │
│   └─────────┘     └─────────┘     └─────────┘     └─────────┘       │
│        ▲                                               │             │
│        │                                               │             │
│        └───────────────────────────────────────────────┘             │
│                         (loop until stop_reason)                     │
│                                                                       │
│   Stop conditions:                                                    │
│   • end_turn (LLM finished)                                          │
│   • Budget exhausted                                                  │
│   • User interrupt                                                    │
│   • Max iterations reached                                            │
└──────────────────────────────────────────────────────────────────────┘
```

### 2. SubAgentOrchestrator (`subagent.py`)

Manages parallel execution of specialized testing agents:

```python
@dataclass
class SubAgentTask:
    id: str                          # Unique task ID
    name: str                        # Human-readable name
    objective: str                   # What to accomplish
    target: str                      # Target URL/endpoint
    constraints: List[str]           # Boundaries for this task
    max_iterations: int = 30         # Per-agent turn limit
    priority: int = 1                # Scheduling priority
    system_prompt: Optional[str]     # Custom prompt override
    tool_names: Optional[List[str]]  # Restricted tool list

class SubAgentOrchestrator:
    async def run_parallel_tasks(
        target: str,
        tasks: List[SubAgentTask],
        max_concurrent: int = 3
    ) -> List[SubAgentResult]
```

**Sub-Agent Execution Flow:**

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                        SUB-AGENT ORCHESTRATION                                   │
├─────────────────────────────────────────────────────────────────────────────────┤
│                                                                                  │
│   Primary Agent                                                                  │
│        │                                                                         │
│        │ spawn_parallel_agents([task1, task2, task3])                           │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │                        SubAgentOrchestrator                               │  │
│   │                                                                           │  │
│   │   Task Queue:  [task1, task2, task3]                                     │  │
│   │                     │       │       │                                     │  │
│   │                     ▼       ▼       ▼                                     │  │
│   │              ┌─────────┬─────────┬─────────┐                             │  │
│   │              │SubAgent1│SubAgent2│SubAgent3│  (max_concurrent=3)         │  │
│   │              │  IDOR   │  SQLi   │  AuthZ  │                             │  │
│   │              └────┬────┴────┬────┴────┬────┘                             │  │
│   │                   │         │         │                                   │  │
│   │                   ▼         ▼         ▼                                   │  │
│   │              ┌─────────────────────────────┐                             │  │
│   │              │      ContextManager         │  (shared state)             │  │
│   │              │   • endpoints discovered    │                             │  │
│   │              │   • findings logged         │                             │  │
│   │              │   • failed approaches       │                             │  │
│   │              └─────────────────────────────┘                             │  │
│   │                                                                           │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        │ results = [result1, result2, result3]                                  │
│        ▼                                                                         │
│   Primary Agent (continues with merged findings)                                │
│                                                                                  │
└─────────────────────────────────────────────────────────────────────────────────┘
```

### 3. ContextManager (`context_manager.py`)

Thread-safe shared state for multi-agent coordination:

```python
@dataclass
class PentestState:
    """Persistent pentest state."""
    target: str = ""
    endpoints: Dict[str, EndpointInfo] = field(default_factory=dict)
    findings: List[Dict] = field(default_factory=list)
    credentials_used: List[str] = field(default_factory=list)
    failed_approaches: Set[str] = field(default_factory=set)
    active_subagents: Set[str] = field(default_factory=set)
    flags_for_review: List[str] = field(default_factory=list)
    phase: str = "recon"
    goal: str = ""

class ContextManager:
    """Shared context across all agents."""
    
    def register_endpoint(self, method: str, url: str, params: dict) -> bool
    def add_finding(self, finding: dict, source: str) -> None
    def mark_failed(self, endpoint: str, approach: str) -> None
    def was_tried(self, endpoint: str, approach: str) -> bool
    def register_subagent(self, id: str, name: str) -> None
    def unregister_subagent(self, id: str) -> None
    def has_active_subagents(self) -> bool
    async def compact(self, llm, messages: list) -> str
```

**Context Synchronization:**

```
┌─────────────────────────────────────────────────────────────────────┐
│                    CONTEXT SYNCHRONIZATION                           │
├─────────────────────────────────────────────────────────────────────┤
│                                                                      │
│   ┌──────────┐     ┌──────────┐     ┌──────────┐                   │
│   │SubAgent 1│     │SubAgent 2│     │SubAgent 3│                   │
│   └────┬─────┘     └────┬─────┘     └────┬─────┘                   │
│        │                │                │                          │
│        │  register      │  register      │  register                │
│        │  endpoint      │  finding       │  failed                  │
│        ▼                ▼                ▼                          │
│   ┌─────────────────────────────────────────────────────────────┐  │
│   │                    ContextManager                            │  │
│   │                                                              │  │
│   │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐       │  │
│   │  │  Endpoints   │  │   Findings   │  │   Failed     │       │  │
│   │  │  (deduped)   │  │  (merged)    │  │  (set)       │       │  │
│   │  └──────────────┘  └──────────────┘  └──────────────┘       │  │
│   │                                                              │  │
│   │  Thread-safe via threading.Lock()                           │  │
│   │  Persisted to ~/.vexor/sessions/{id}/                       │  │
│   └─────────────────────────────────────────────────────────────┘  │
│        │                                                            │
│        │ was_tried(endpoint, approach) -> bool                     │
│        │ get_context_for_agent() -> str                            │
│        ▼                                                            │
│   All agents see same state, avoid duplicate work                  │
│                                                                      │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Tool System

### ToolRegistry (`tools.py`)

Central registry for all agent capabilities:

```python
@dataclass
class Tool:
    name: str
    description: str
    input_schema: Dict[str, Any]
    handler: Callable[[Dict[str, Any]], Dict[str, Any]]
    
    def to_bedrock_format(self) -> Dict[str, Any]

class ToolRegistry:
    """40+ security testing tools."""
    
    # Injected dependencies
    scope_policy: ScopePolicy
    budget: Budget
    finding_store: FindingStore
    receipt_store: ReceiptStore
    structured_context: StructuredContext
    credential_store: CredentialStore
    skill_loader: SkillLoader
    session: Session
    
    def get_tools(self) -> List[Tool]
    def get_tool(self, name: str) -> Optional[Tool]
    def execute(self, name: str, params: dict) -> dict
```

### Tool Categories

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                              TOOL CATEGORIES                                     │
├─────────────────────────────────────────────────────────────────────────────────┤
│                                                                                  │
│  ┌─────────────────────────────────────────────────────────────────────────┐   │
│  │ HTTP TOOLS                                                               │   │
│  │                                                                          │   │
│  │ http_request     │ Make HTTP request with scope/budget enforcement      │   │
│  │ burp_send_request│ Route through Burp proxy for visibility              │   │
│  │ webfetch         │ Fetch and parse web content                          │   │
│  │ web_search       │ Internet search for CVEs, techniques, docs           │   │
│  └─────────────────────────────────────────────────────────────────────────┘   │
│                                                                                  │
│  ┌─────────────────────────────────────────────────────────────────────────┐   │
│  │ RECON TOOLS                                                              │   │
│  │                                                                          │   │
│  │ bash             │ Execute shell commands (nmap, nuclei, etc)           │   │
│  │ parallel_recon   │ Batch endpoint discovery                             │   │
│  │ spawn_parallel_agents │ Launch specialized sub-agents                   │   │
│  │ archive_endpoints│ Save discovered endpoints to session                 │   │
│  └─────────────────────────────────────────────────────────────────────────┘   │
│                                                                                  │
│  ┌─────────────────────────────────────────────────────────────────────────┐   │
│  │ FINDING TOOLS                                                            │   │
│  │                                                                          │   │
│  │ log_candidate_finding │ File vuln with receipt evidence                 │   │
│  │ log_test_case         │ Record test coverage                            │   │
│  │ log_potential_finding │ Flag for manual review                          │   │
│  │ generate_report       │ Create MD/JSON/HTML report                      │   │
│  │ set_phase             │ Update assessment phase annotation              │   │
│  └─────────────────────────────────────────────────────────────────────────┘   │
│                                                                                  │
│  ┌─────────────────────────────────────────────────────────────────────────┐   │
│  │ BROWSER TOOLS (Playwright)                                               │   │
│  │                                                                          │   │
│  │ browser_launch    │ Start headless Chromium                             │   │
│  │ browser_navigate  │ Go to URL                                           │   │
│  │ browser_click     │ Click element                                       │   │
│  │ browser_fill      │ Fill form field                                     │   │
│  │ browser_execute   │ Run JavaScript                                      │   │
│  │ browser_screenshot│ Capture page                                        │   │
│  │ browser_content   │ Get page HTML                                       │   │
│  │ browser_close     │ Close browser                                       │   │
│  └─────────────────────────────────────────────────────────────────────────┘   │
│                                                                                  │
│  ┌─────────────────────────────────────────────────────────────────────────┐   │
│  │ UTILITY TOOLS                                                            │   │
│  │                                                                          │   │
│  │ think             │ Structured reasoning about findings                 │   │
│  │ skill             │ Search/load security methodologies                  │   │
│  │ memory_read/write │ Session key-value persistence                       │   │
│  │ memory_list       │ List stored keys                                    │   │
│  │ get_session_context │ Get current assessment state                      │   │
│  └─────────────────────────────────────────────────────────────────────────┘   │
│                                                                                  │
└─────────────────────────────────────────────────────────────────────────────────┘
```

### Tool Execution Flow

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                           TOOL EXECUTION FLOW                                    │
├─────────────────────────────────────────────────────────────────────────────────┤
│                                                                                  │
│   LLM Response: tool_use(name="http_request", input={...})                      │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │                        ToolRegistry.execute()                             │  │
│   │                                                                           │  │
│   │  1. Validate tool exists                                                  │  │
│   │  2. Pre-execution hooks:                                                  │  │
│   │     ├─ Scope check (is URL in allowlist?)                                │  │
│   │     ├─ Budget check (requests remaining?)                                 │  │
│   │     └─ Credential injection (add auth headers?)                          │  │
│   │  3. Execute handler                                                       │  │
│   │  4. Post-execution:                                                       │  │
│   │     ├─ Capture receipt (store request/response)                          │  │
│   │     ├─ Update budget counters                                            │  │
│   │     └─ Log to context manager                                            │  │
│   │  5. Return result                                                         │  │
│   │                                                                           │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ▼                                                                         │
│   tool_result → appended to messages → next LLM turn                            │
│                                                                                  │
└─────────────────────────────────────────────────────────────────────────────────┘
```

---

## Evidence & Findings

### ReceiptStore (`evidence.py`)

Captures HTTP request/response pairs for evidence:

```python
@dataclass
class Receipt:
    id: str                    # "r-0001"
    timestamp: datetime
    method: str                # "GET", "POST"
    url: str
    headers: Dict[str, str]    # Request headers
    body: Optional[str]        # Request body
    status_code: int           # Response status
    response_headers: Dict[str, str]
    response_body: str         # Response body (truncated)
    response_hash: str         # SHA256 of full response

class ReceiptStore:
    def capture(
        method: str, url: str, headers: dict, body: str,
        status: int, resp_headers: dict, resp_body: str
    ) -> str  # Returns receipt_id
    
    def get(id: str) -> Optional[Receipt]
    def replay(id: str) -> Receipt  # Re-execute request
    def diff(id1: str, id2: str) -> dict  # Compare responses
```

### FindingStore (`findings.py`)

Evidence-backed vulnerability tracking:

```python
@dataclass
class CandidateFinding:
    id: str                         # "cf-001"
    title: str
    severity_estimate: str          # "critical", "high", "medium", "low"
    endpoint: str                   # "/api/users/{id}"
    vector: str                     # "IDOR", "SQLi", etc
    baseline_receipt_id: str        # Normal request
    test_receipt_id: str            # Exploit request
    observable_difference: str      # What changed
    status: str                     # "pending", "confirmed", "dismissed"
    verification_result: Optional[dict]

class FindingStore:
    def log_candidate(
        title: str,
        severity_estimate: str,
        endpoint: str,
        vector: str,
        baseline_receipt_id: str,
        test_receipt_id: str,
        observable_difference: str,
        replay_request: dict
    ) -> dict
    
    def auto_verify(finding_id: str) -> dict
    def dismiss(finding_id: str, reason: str) -> bool
    def confirm(finding_id: str) -> bool
    def get_all() -> List[CandidateFinding]
```

### Finding Lifecycle

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                           FINDING LIFECYCLE                                      │
├─────────────────────────────────────────────────────────────────────────────────┤
│                                                                                  │
│   Agent discovers potential vulnerability                                        │
│        │                                                                         │
│        │ 1. Make baseline request (normal behavior)                             │
│        │    http_request → receipt_id: "r-0012"                                 │
│        │                                                                         │
│        │ 2. Make exploit request (attack payload)                               │
│        │    http_request → receipt_id: "r-0013"                                 │
│        │                                                                         │
│        │ 3. Observe difference (status, body, headers)                          │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ log_candidate_finding(                                                    │  │
│   │   title="IDOR in /api/users/{id}",                                       │  │
│   │   severity_estimate="high",                                              │  │
│   │   baseline_receipt_id="r-0012",                                          │  │
│   │   test_receipt_id="r-0013",                                              │  │
│   │   observable_difference="Accessed other user's data"                     │  │
│   │ )                                                                         │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │                        AUTO-VERIFICATION                                  │  │
│   │                                                                           │  │
│   │  1. Replay exploit request                                               │  │
│   │  2. Compare response hash with original                                  │  │
│   │  3. If identical → CONFIRMED                                             │  │
│   │     If different → Flag for review                                       │  │
│   │  4. Negative control: replay with invalid payload                        │  │
│   │     If same as exploit → REFUTED (responses always identical)            │  │
│   │                                                                           │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ├─────────────────────┬─────────────────────┐                            │
│        ▼                     ▼                     ▼                            │
│   ┌─────────┐          ┌─────────┐          ┌─────────┐                        │
│   │CONFIRMED│          │ PENDING │          │ REFUTED │                        │
│   │         │          │ REVIEW  │          │         │                        │
│   └────┬────┘          └────┬────┘          └─────────┘                        │
│        │                    │                                                    │
│        │ Operator           │ Operator                                          │
│        │ reviews            │ reviews                                           │
│        ▼                    ▼                                                    │
│   ┌─────────┐          ┌─────────┐                                             │
│   │  FILED  │          │DISMISSED│                                             │
│   │  (in    │          │         │                                             │
│   │ report) │          │         │                                             │
│   └─────────┘          └─────────┘                                             │
│                                                                                  │
└─────────────────────────────────────────────────────────────────────────────────┘
```

---

## Skill System

### SkillLoader (`skill_loader.py`)

Dynamic injection of security methodologies:

```python
@dataclass
class Skill:
    id: str              # "wstg-athz-04"
    name: str            # "Testing for IDOR"
    category: str        # "Authorization"
    content: str         # Full methodology text
    cwe_ids: List[str]   # ["CWE-639", "CWE-284"]
    keywords: List[str]  # ["idor", "broken access control"]

class SkillLoader:
    """7600+ security testing methodologies."""
    
    def search(query: str, limit: int = 10) -> List[Skill]
    def load(skill_id: str) -> Optional[Skill]
    def get_by_cwe(cwe_id: str) -> List[Skill]
    def get_by_category(category: str) -> List[Skill]
```

### Skill Hierarchy

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                            SKILL CORPUS (7600+)                                  │
├─────────────────────────────────────────────────────────────────────────────────┤
│                                                                                  │
│  .vexor-skills/skill/                                                           │
│  │                                                                               │
│  ├── WEB/                                                                        │
│  │   └── OWASP_WSTG_4.2/              # 91 web testing skills                   │
│  │       ├── INFO/                     # Information gathering                   │
│  │       │   ├── wstg-info-01.md      # Fingerprint web server                  │
│  │       │   ├── wstg-info-02.md      # Fingerprint web app framework           │
│  │       │   └── ...                                                            │
│  │       ├── CONF/                     # Configuration testing                   │
│  │       ├── IDNT/                     # Identity management                     │
│  │       ├── ATHN/                     # Authentication testing                  │
│  │       ├── ATHZ/                     # Authorization testing                   │
│  │       │   ├── wstg-athz-01.md      # Directory traversal                     │
│  │       │   ├── wstg-athz-02.md      # Privilege escalation                    │
│  │       │   ├── wstg-athz-03.md      # IDOR testing                            │
│  │       │   └── ...                                                            │
│  │       ├── SESS/                     # Session management                      │
│  │       ├── INPV/                     # Input validation                        │
│  │       │   ├── wstg-inpv-01.md      # Reflected XSS                           │
│  │       │   ├── wstg-inpv-05.md      # SQL injection                           │
│  │       │   ├── wstg-inpv-12.md      # Command injection                       │
│  │       │   └── ...                                                            │
│  │       ├── ERRH/                     # Error handling                          │
│  │       ├── CRYP/                     # Cryptography                            │
│  │       ├── BUSL/                     # Business logic                          │
│  │       └── CLNT/                     # Client-side testing                     │
│  │                                                                               │
│  ├── mitre_attack/                    # ATT&CK techniques                       │
│  │   ├── TA0001_initial_access/                                                 │
│  │   ├── TA0002_execution/                                                      │
│  │   ├── TA0003_persistence/                                                    │
│  │   └── ...                                                                    │
│  │                                                                               │
│  ├── CIS_benchmarks/                  # CIS controls                            │
│  │   ├── Cloud_Providers/                                                       │
│  │   │   ├── AWS/                                                               │
│  │   │   ├── Azure/                                                             │
│  │   │   └── GCP/                                                               │
│  │   ├── Operating_Systems/                                                     │
│  │   │   └── Ubuntu/                                                            │
│  │   └── Server_Software/                                                       │
│  │       ├── Docker/                                                            │
│  │       ├── Kubernetes/                                                        │
│  │       └── Nginx/                                                             │
│  │                                                                               │
│  └── NIST/                            # NIST frameworks                         │
│      ├── CSF_v2.0/                    # Cybersecurity Framework                 │
│      ├── SP800-171_rev3/              # CUI Protection                          │
│      └── SP800-218_SSDF/              # Secure Software Development             │
│                                                                                  │
└─────────────────────────────────────────────────────────────────────────────────┘
```

### Skill Injection Flow

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                         DYNAMIC SKILL INJECTION                                  │
├─────────────────────────────────────────────────────────────────────────────────┤
│                                                                                  │
│   Agent: "I need to test for SQL injection"                                     │
│        │                                                                         │
│        ▼                                                                         │
│   skill(action="search", query="sql injection")                                 │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ Results:                                                                  │  │
│   │ 1. wstg-inpv-05: Testing for SQL Injection                               │  │
│   │ 2. wstg-inpv-06: Testing for LDAP Injection                              │  │
│   │ 3. wstg-inpv-07: Testing for XML Injection                               │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ▼                                                                         │
│   skill(action="load", name="wstg-inpv-05")                                     │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ Skill Content Injected into Context:                                      │  │
│   │                                                                           │  │
│   │ # WSTG-INPV-05: Testing for SQL Injection                                │  │
│   │                                                                           │  │
│   │ ## Objective                                                              │  │
│   │ Identify SQL injection points and assess exploitability.                 │  │
│   │                                                                           │  │
│   │ ## Test Techniques                                                        │  │
│   │ 1. Error-based: ' OR 1=1--                                               │  │
│   │ 2. Union-based: ' UNION SELECT ...                                       │  │
│   │ 3. Blind boolean: ' AND 1=1-- vs ' AND 1=2--                             │  │
│   │ 4. Time-based: ' AND SLEEP(5)--                                          │  │
│   │ ...                                                                       │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ▼                                                                         │
│   Agent now has detailed methodology to execute                                 │
│                                                                                  │
└─────────────────────────────────────────────────────────────────────────────────┘
```

---

## Security Boundaries

### Scope Enforcement (`scope.py`)

```python
class ScopePolicy:
    """URL allowlist enforcement."""
    
    allowed_hosts: List[str]    # ["app.example.com"]
    allow_subdomains: bool      # Include *.example.com?
    excluded_paths: List[str]   # ["/admin/*"]
    
    def check(self, url: str) -> bool
    def audit_log(self, url: str, allowed: bool) -> None
```

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                          SCOPE ENFORCEMENT                                       │
├─────────────────────────────────────────────────────────────────────────────────┤
│                                                                                  │
│   http_request(url="https://other-site.com/api")                                │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ ScopePolicy.check("https://other-site.com/api")                          │  │
│   │                                                                           │  │
│   │ 1. Parse URL → host = "other-site.com"                                   │  │
│   │ 2. Check allowed_hosts → ["app.example.com"]                             │  │
│   │ 3. "other-site.com" NOT IN allowed_hosts                                 │  │
│   │ 4. BLOCKED                                                                │  │
│   │ 5. Audit log: "BLOCKED off-scope: other-site.com"                        │  │
│   │                                                                           │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ▼                                                                         │
│   Return: {"error": "URL not in scope", "url": "..."}                           │
│                                                                                  │
│   ═══════════════════════════════════════════════════════════════════════════   │
│                                                                                  │
│   http_request(url="https://app.example.com/api/users")                         │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ ScopePolicy.check("https://app.example.com/api/users")                   │  │
│   │                                                                           │  │
│   │ 1. Parse URL → host = "app.example.com"                                  │  │
│   │ 2. Check allowed_hosts → ["app.example.com"]                             │  │
│   │ 3. "app.example.com" IN allowed_hosts ✓                                  │  │
│   │ 4. Check excluded_paths → path not in exclusions ✓                       │  │
│   │ 5. ALLOWED                                                                │  │
│   │                                                                           │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ▼                                                                         │
│   Execute request → capture receipt → return response                           │
│                                                                                  │
└─────────────────────────────────────────────────────────────────────────────────┘
```

### Budget Enforcement (`budget.py`)

```python
@dataclass
class Budget:
    """Resource limits."""
    
    max_agent_turns: int = 200
    max_http_requests: int = 1000
    max_duration_seconds: int = 3600
    max_subagent_turns: int = 30
    max_parallel_tasks: int = 5
    
    # Counters
    turns_used: int = 0
    requests_used: int = 0
    start_time: datetime = None
    
    def check_turn(self) -> bool
    def check_request(self) -> bool
    def check_time(self) -> bool
    def increment_turn(self) -> None
    def increment_request(self) -> None
```

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                          BUDGET ENFORCEMENT                                      │
├─────────────────────────────────────────────────────────────────────────────────┤
│                                                                                  │
│   Budget State:                                                                  │
│   ┌────────────────────────────────────────────────────────────────────────┐    │
│   │ max_agent_turns: 200     │ turns_used: 150                             │    │
│   │ max_http_requests: 1000  │ requests_used: 800                          │    │
│   │ max_duration: 3600s      │ elapsed: 2400s                              │    │
│   └────────────────────────────────────────────────────────────────────────┘    │
│                                                                                  │
│   Each turn:                                                                     │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ if not budget.check_turn():                                              │  │
│   │     return "Budget exhausted: max turns reached"                         │  │
│   │ budget.increment_turn()                                                  │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│                                                                                  │
│   Each HTTP request:                                                             │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ if not budget.check_request():                                           │  │
│   │     return {"error": "Budget exhausted: max requests"}                   │  │
│   │ budget.increment_request()                                               │  │
│   │ # Execute request                                                        │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│                                                                                  │
│   Periodic check:                                                                │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ if not budget.check_time():                                              │  │
│   │     return "Budget exhausted: time limit reached"                        │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│                                                                                  │
└─────────────────────────────────────────────────────────────────────────────────┘
```

---

## Data Flow Diagrams

### Complete Request Flow

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                         COMPLETE REQUEST FLOW                                    │
├─────────────────────────────────────────────────────────────────────────────────┤
│                                                                                  │
│   User: "/target https://app.example.com"                                       │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ 1. INITIALIZATION                                                         │  │
│   │    • Parse target URL                                                     │  │
│   │    • Create ScopePolicy(allowed_hosts=["app.example.com"])               │  │
│   │    • Initialize Budget, ReceiptStore, FindingStore                       │  │
│   │    • Load engagement config (if /engage used)                            │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ 2. AGENT LOOP START                                                       │  │
│   │    • Build system prompt with target context                              │  │
│   │    • Initialize message history                                           │  │
│   │    • Start iteration counter                                              │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ 3. LLM INVOCATION                                                         │  │
│   │    • Send: system + messages + tools → Bedrock (Claude)                  │  │
│   │    • Receive: assistant response (text + tool_use)                       │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ├─── text content ──────────────────────────────────────────┐            │
│        │                                                            │            │
│        │                                                            ▼            │
│        │                                                   Display to user       │
│        │                                                                         │
│        ├─── tool_use ──────────────────────────────────────────────┐            │
│        │                                                            │            │
│        ▼                                                            ▼            │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ 4. TOOL EXECUTION                                                         │  │
│   │    • Validate tool exists                                                 │  │
│   │    • Pre-checks: scope, budget, credentials                              │  │
│   │    • Execute handler                                                      │  │
│   │    • Post-processing: capture receipt, update counters                   │  │
│   │    • Return tool_result                                                   │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ 5. HISTORY UPDATE                                                         │  │
│   │    • Append assistant message to history                                  │  │
│   │    • Append tool_result to history                                        │  │
│   │    • Check for context compaction threshold                              │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        │ Loop back to step 3 until:                                             │
│        │ • stop_reason == "end_turn"                                            │
│        │ • Budget exhausted                                                      │
│        │ • User interrupt                                                        │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ 6. COMPLETION                                                             │  │
│   │    • Save session state                                                   │  │
│   │    • Display summary                                                      │  │
│   │    • Return control to user                                               │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│                                                                                  │
└─────────────────────────────────────────────────────────────────────────────────┘
```

### Finding Discovery Flow

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                       FINDING DISCOVERY FLOW                                     │
├─────────────────────────────────────────────────────────────────────────────────┤
│                                                                                  │
│   Agent reasoning: "Test IDOR on /api/users/{id}"                               │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ BASELINE REQUEST                                                          │  │
│   │ http_request(                                                             │  │
│   │   method="GET",                                                           │  │
│   │   url="/api/users/123",  # Own user ID                                   │  │
│   │   headers={"Authorization": "Bearer token_user_A"}                       │  │
│   │ )                                                                         │  │
│   │ → receipt_id: "r-0045"                                                   │  │
│   │ → status: 200, body: {user_id: 123, name: "Alice", ...}                  │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ TEST REQUEST (exploit)                                                    │  │
│   │ http_request(                                                             │  │
│   │   method="GET",                                                           │  │
│   │   url="/api/users/456",  # OTHER user ID                                 │  │
│   │   headers={"Authorization": "Bearer token_user_A"}                       │  │
│   │ )                                                                         │  │
│   │ → receipt_id: "r-0046"                                                   │  │
│   │ → status: 200, body: {user_id: 456, name: "Bob", ...}                    │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        │ Observable difference: Got Bob's data with Alice's token!              │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ FILE IMMEDIATELY                                                          │  │
│   │ log_candidate_finding(                                                    │  │
│   │   title="IDOR in GET /api/users/{id}",                                   │  │
│   │   severity_estimate="high",                                              │  │
│   │   endpoint="/api/users/{id}",                                            │  │
│   │   vector="IDOR",                                                          │  │
│   │   baseline_receipt_id="r-0045",                                          │  │
│   │   test_receipt_id="r-0046",                                              │  │
│   │   observable_difference="User A accessed User B's data",                 │  │
│   │   replay_request={method: "GET", url: "/api/users/456", ...}             │  │
│   │ )                                                                         │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ▼                                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────┐  │
│   │ AUTO-VERIFICATION (happens automatically)                                 │  │
│   │                                                                           │  │
│   │ 1. Replay test request                                                   │  │
│   │    GET /api/users/456 → response_hash matches r-0046 ✓                   │  │
│   │                                                                           │  │
│   │ 2. Negative control                                                       │  │
│   │    GET /api/users/123 → returns Alice's data (different) ✓               │  │
│   │                                                                           │  │
│   │ Result: CONFIRMED (differential verified)                                │  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        │                                                                         │
│        ▼                                                                         │
│   Finding stored with status="confirmed"                                        │
│   Agent continues to next test (doesn't re-test this endpoint+vector)          │
│                                                                                  │
└─────────────────────────────────────────────────────────────────────────────────┘
```

---

## Integration Points

### Burp Suite Integration

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                         BURP SUITE INTEGRATION                                   │
├─────────────────────────────────────────────────────────────────────────────────┤
│                                                                                  │
│   ┌────────────────────────────────────────────────────────────────────────┐    │
│   │                           Vexor Agent                                   │    │
│   │                               │                                         │    │
│   │                               │ http_request()                          │    │
│   │                               ▼                                         │    │
│   │   ┌─────────────────────────────────────────────────────────────────┐  │    │
│   │   │                    HTTP Router                                   │  │    │
│   │   │                                                                  │  │    │
│   │   │  if burp_available:                                             │  │    │
│   │   │      route through http://127.0.0.1:8080 (Burp proxy)          │  │    │
│   │   │  else:                                                          │  │    │
│   │   │      direct request via requests library                        │  │    │
│   │   └─────────────────────────────────────────────────────────────────┘  │    │
│   │                               │                                         │    │
│   └───────────────────────────────┼─────────────────────────────────────────┘    │
│                                   │                                              │
│          ┌────────────────────────┴────────────────────────┐                    │
│          │                                                  │                    │
│          ▼                                                  ▼                    │
│   ┌──────────────┐                                  ┌──────────────┐            │
│   │  Burp Suite  │                                  │   Direct     │            │
│   │              │                                  │   HTTP       │            │
│   │ • Visibility │                                  │              │            │
│   │ • History    │                                  │ (fallback)   │            │
│   │ • Repeater   │                                  │              │            │
│   │ • Scanner    │                                  │              │            │
│   └──────┬───────┘                                  └──────────────┘            │
│          │                                                                       │
│          ▼                                                                       │
│   ┌──────────────┐                                                              │
│   │   Target     │                                                              │
│   │   Server     │                                                              │
│   └──────────────┘                                                              │
│                                                                                  │
│   Benefits:                                                                      │
│   • Operator can see all traffic in Burp History                                │
│   • Use Repeater to manually verify findings                                    │
│   • Scanner can run parallel to agent                                           │
│   • Import Burp history into Vexor for continuation                            │
│                                                                                  │
└─────────────────────────────────────────────────────────────────────────────────┘
```

### Session Persistence

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                         SESSION PERSISTENCE                                      │
├─────────────────────────────────────────────────────────────────────────────────┤
│                                                                                  │
│   ~/.vexor/sessions/{session_id}/                                               │
│   │                                                                              │
│   ├── state.json              # Core session state                              │
│   │   {                                                                          │
│   │     "target": "https://app.example.com",                                    │
│   │     "phase": "exploit",                                                      │
│   │     "endpoints": [...],                                                      │
│   │     "findings": [...]                                                        │
│   │   }                                                                          │
│   │                                                                              │
│   ├── receipts.json           # All HTTP request/response pairs                 │
│   │   {                                                                          │
│   │     "r-0001": {method, url, status, body_hash, ...},                        │
│   │     "r-0002": {...}                                                          │
│   │   }                                                                          │
│   │                                                                              │
│   ├── findings.json           # All candidate/confirmed findings                │
│   │   [                                                                          │
│   │     {id, title, severity, status, receipts, ...}                            │
│   │   ]                                                                          │
│   │                                                                              │
│   ├── memory/                 # Key-value storage                               │
│   │   ├── discovered_endpoints.json                                             │
│   │   ├── auth_tokens.json                                                      │
│   │   └── ...                                                                    │
│   │                                                                              │
│   └── context_summary.txt     # Compacted history summary                       │
│                                                                                  │
│   Session commands:                                                              │
│   • /session list    - Show all sessions                                        │
│   • /session load X  - Resume session X                                         │
│   • /session new     - Start fresh session                                      │
│   • /session export  - Export session data                                      │
│                                                                                  │
└─────────────────────────────────────────────────────────────────────────────────┘
```

---

## File Structure Reference

```
vexor/
├── app_async.py          # Main entry point, CLI, agent loop
├── vexor_tui.py          # Textual TUI dashboard
├── tools.py              # Tool registry (40+ tools)
├── subagent.py           # Parallel sub-agent orchestration
├── context_manager.py    # Shared state management
├── context.py            # StructuredContext dataclass
├── findings.py           # Evidence-backed finding store
├── evidence.py           # HTTP receipt capture/replay
├── scope.py              # URL allowlist enforcement
├── budget.py             # Resource limit tracking
├── skill_loader.py       # Dynamic skill injection
├── reporter.py           # Report generation (MD/JSON/HTML)
├── llm.py                # AWS Bedrock LLM client
├── agents.py             # Agent type definitions
├── browser.py            # Playwright browser integration
├── session.py            # Session persistence
├── credentials.py        # Credential store
└── assessor.py           # Finding review agent

vexor-prompts/
├── vexor.txt             # Primary agent prompt
└── vuln/                 # Specialized prompts
    ├── idor.txt
    ├── injection.txt
    └── authz.txt

.vexor-skills/skill/
├── WEB/OWASP_WSTG_4.2/   # 91 web testing skills
├── mitre_attack/          # ATT&CK techniques
├── CIS_benchmarks/        # Cloud/server hardening
└── NIST/                  # NIST frameworks

tests/
├── test_tools.py
├── test_context.py
├── test_findings.py
├── test_scope.py
└── ...
```

---

## Performance Characteristics

| Metric | Typical Value | Notes |
|--------|---------------|-------|
| Agent turns per assessment | 50-200 | Depends on target complexity |
| HTTP requests per turn | 1-10 | Parallel requests supported |
| Sub-agent parallelism | 3-5 | Configurable via budget |
| Finding verification time | <2s | Replay + negative control |
| Context compaction threshold | 100K tokens | Triggers summarization |
| Skill search latency | <100ms | Semantic search on 7600+ |
| Session save frequency | Every turn | Crash recovery enabled |

---

## Security Model Summary

1. **Scope**: Every URL checked against allowlist before request
2. **Budget**: Hard limits on turns, requests, time, and sub-agents
3. **Evidence**: Findings require HTTP receipt pairs with observable diff
4. **Verification**: Auto-replay confirms differential; identical = refuted
5. **Isolation**: Sub-agents share read-only context, write to central store
6. **Redaction**: Secrets scrubbed from receipts before persistence
7. **Audit**: All scope violations and budget exhaustions logged
