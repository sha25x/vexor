# Vexor Context Management — Implementation Plan

**Status:** Ready for implementation  
**Goal:** 80% token reduction + maintained attention + session persistence  
**Estimated effort:** ~300 lines changed, ~200 lines new

---

## Problem Statement

Current Vexor burns ~50-150k tokens per iteration due to:
1. Massive system prompt (~8k) repeated every call
2. Unbounded message history with full tool results
3. Sub-agents return full output to master (duplicated tokens)
4. No persistence across sessions
5. No compaction — context degrades until model loses attention
6. Sub-agents work in isolation, duplicate discoveries

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    CONTEXT MANAGER (singleton, thread-safe)                 │
│                                                                             │
│  ┌───────────────────────────────────────────────────────────────────────┐ │
│  │  StructuredState (in-memory, persisted via session.memory_write)      │ │
│  │  - target, scope, phase, current_goal                                 │ │
│  │  - endpoints[], vulns[], technologies[]                               │ │
│  │  - failed_attempts[], pending_tasks[], flags_for_review[]            │ │
│  │  ~500 tokens max, NEVER summarized, source of truth                  │ │
│  └───────────────────────────────────────────────────────────────────────┘ │
│                                                                             │
│  ┌───────────────────────────────────────────────────────────────────────┐ │
│  │  Summary (LLM-generated on compaction)                                │ │
│  │  - What's done, what's in progress, next steps                       │ │
│  │  ~300 tokens, lossy, for continuity only                             │ │
│  └───────────────────────────────────────────────────────────────────────┘ │
│                                                                             │
│  ┌───────────────────────────────────────────────────────────────────────┐ │
│  │  Safety Features                                                      │ │
│  │  - threading.RLock on all writes                                      │ │
│  │  - Dedup sets for endpoints/vulns                                     │ │
│  │  - Scope validation on all adds                                       │ │
│  │  - Rolling backups (keep last 3 versions)                            │ │
│  │  - No compaction while sub-agents active                             │ │
│  └───────────────────────────────────────────────────────────────────────┘ │
│                                                                             │
└──────────────────────────────────┬──────────────────────────────────────────┘
                                   │
              ┌────────────────────┼────────────────────┐
              │ READ/WRITE         │ READ/WRITE         │ READ + PERIODIC REFRESH
              ▼                    ▼                    ▼
┌─────────────────────┐  ┌─────────────────────┐  ┌─────────────────────┐
│    MASTER AGENT     │  │    SUB-AGENT 1      │  │    SUB-AGENT 2      │
│                     │  │                     │  │                     │
│  - Full LLM loop    │  │  - Short LLM loop   │  │  - Short LLM loop   │
│  - Compaction       │  │  - Reads state      │  │  - Reads state      │
│  - Orchestration    │  │  - Writes findings  │  │  - Writes findings  │
│  - 5 msg history    │  │  - Refresh every 3  │  │  - Refresh every 3  │
│                     │  │    iterations       │  │    iterations       │
└─────────────────────┘  └─────────────────────┘  └─────────────────────┘
```

---

## Token Math

```
BEFORE:
┌──────────────────────────────────────┐
│ System prompt:       8,000 tokens    │
│ History (20 msgs):  40,000 tokens    │
│ Tools schema:        3,000 tokens    │
├──────────────────────────────────────┤
│ PER ITERATION:      ~51,000 tokens   │
│ 10 iterations:     ~510,000 tokens   │
│ + 3 sub-agents:    ~120,000 tokens   │
│ TOTAL:             ~630,000 tokens   │
│ @ $3/1M = $1.89                      │
└──────────────────────────────────────┘

AFTER:
┌──────────────────────────────────────┐
│ System prompt:       2,000 tokens    │
│ State JSON:            500 tokens    │
│ History (5 msgs):    3,000 tokens    │
│ Tools schema:        3,000 tokens    │
├──────────────────────────────────────┤
│ PER ITERATION:       ~8,500 tokens   │
│ 10 iterations:      ~85,000 tokens   │
│ + 1 compaction:      ~5,000 tokens   │
│ + 3 sub-agents:     ~24,000 tokens   │ (shared state = fewer iterations)
│ TOTAL:             ~114,000 tokens   │
│ @ $3/1M = $0.34                      │
└──────────────────────────────────────┘

SAVINGS: ~82%
```

---

## Files to Change

| File | Action | Changes |
|------|--------|---------|
| `vexor/context_manager.py` | **NEW** | ~200 lines — core state management |
| `vexor/app_async.py` | MODIFY | ~50 lines — wire context_manager |
| `vexor/subagent.py` | MODIFY | ~40 lines — use shared context |
| `vexor/tools.py` | MODIFY | ~20 lines — update state on execute |

---

## Implementation Details

### 1. `vexor/context_manager.py` (NEW FILE)

```python
"""
Vexor Context Manager

Shared state across master + sub-agents.
Persists via existing session.memory_write (SQLite backend).
Handles compaction.

ponytail: No frameworks, no ORM. Dataclass + JSON + threading lock.
Uses existing session storage, not separate files.
"""

import json
import threading
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Set
from datetime import datetime
import logging

log = logging.getLogger("vexor.context")


@dataclass
class StructuredState:
    """
    Source of truth. Never summarized. ~500 tokens max.
    """
    # Identity
    session_id: str = ""
    target: str = ""
    scope: List[str] = field(default_factory=list)
    
    # Progress
    phase: str = "recon"  # recon | exploit | report
    current_goal: str = ""
    
    # Discovered (append-only, deduped)
    endpoints: List[str] = field(default_factory=list)  # max 100
    technologies: List[str] = field(default_factory=list)  # max 30
    credentials: List[str] = field(default_factory=list)  # max 20
    
    # Findings
    vulns_confirmed: List[Dict] = field(default_factory=list)
    vulns_dismissed: List[str] = field(default_factory=list)
    
    # Negative knowledge
    failed_attempts: List[str] = field(default_factory=list)  # max 50
    
    # Sub-agent coordination
    pending_tasks: List[Dict] = field(default_factory=list)
    flags_for_review: List[str] = field(default_factory=list)
    
    # Metadata
    last_action: str = ""
    last_receipt: str = ""
    last_updated: str = ""
    endpoints_archived: int = 0
    
    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)
    
    @classmethod
    def from_json(cls, text: str) -> "StructuredState":
        return cls(**json.loads(text))
    
    def token_estimate(self) -> int:
        return len(self.to_json()) // 3


class ContextManager:
    """
    Thread-safe shared context for master + sub-agents.
    Uses existing session.memory_write for persistence.
    """
    
    MAX_ENDPOINTS = 100
    MAX_FAILED_ATTEMPTS = 50
    MAX_TECHNOLOGIES = 30
    TOKEN_THRESHOLD = 80_000
    BACKUP_COUNT = 3
    
    def __init__(self, session, target: str = ""):
        self.session = session
        self._lock = threading.RLock()
        
        self._endpoint_set: Set[str] = set()
        self._vuln_keys: Set[str] = set()
        
        self.state = self._load_state()
        self.summary = self._load_summary()
        
        if target and not self.state.target:
            self.state.target = target
            self.state.scope = [target]
        
        self._rebuild_dedup_sets()
        self._active_subagents = 0
    
    # ─── PERSISTENCE (uses existing session storage) ───
    
    def _load_state(self) -> StructuredState:
        try:
            data = self.session.memory_read("structured_state")
            if data:
                log.info("Loaded existing state from session")
                return StructuredState.from_json(data)
        except Exception as e:
            log.debug(f"No existing state: {e}")
        return StructuredState(session_id=getattr(self.session, 'session_id', ''))
    
    def _load_summary(self) -> str:
        try:
            return self.session.memory_read("compaction_summary") or ""
        except:
            return ""
    
    def _rebuild_dedup_sets(self):
        self._endpoint_set = set(self.state.endpoints)
        self._vuln_keys = {
            f"{v.get('endpoint', '')}:{v.get('type', '')}" 
            for v in self.state.vulns_confirmed
        }
    
    def save(self):
        """Save with rolling backup."""
        with self._lock:
            self.state.last_updated = datetime.now().isoformat()
            state_json = self.state.to_json()
            
            # Rotate backups
            for i in range(self.BACKUP_COUNT - 1, 0, -1):
                try:
                    old_data = self.session.memory_read(f"structured_state_v{i}")
                    if old_data:
                        self.session.memory_write(f"structured_state_v{i+1}", old_data)
                except:
                    pass
            
            # Current → v1
            try:
                current = self.session.memory_read("structured_state")
                if current:
                    self.session.memory_write("structured_state_v1", current)
            except:
                pass
            
            # Write new
            self.session.memory_write("structured_state", state_json)
            if self.summary:
                self.session.memory_write("compaction_summary", self.summary)
    
    def rollback(self, versions_back: int = 1) -> bool:
        """Restore previous state version."""
        try:
            backup = self.session.memory_read(f"structured_state_v{versions_back}")
            if backup:
                with self._lock:
                    self.state = StructuredState.from_json(backup)
                    self._rebuild_dedup_sets()
                    self.save()
                    log.info(f"Rolled back to version {versions_back}")
                    return True
        except Exception as e:
            log.error(f"Rollback failed: {e}")
        return False
    
    # ─── STATE UPDATES (thread-safe, deduped, scope-validated) ───
    
    def _is_in_scope(self, url_or_endpoint: str) -> bool:
        if not self.state.scope:
            return True
        target = self.state.target.lower()
        check = url_or_endpoint.lower()
        if target in check:
            return True
        return any(allowed.lower() in check for allowed in self.state.scope)
    
    def add_endpoint(self, endpoint: str, source: str = "master") -> bool:
        with self._lock:
            if not self._is_in_scope(endpoint):
                log.warning(f"[{source}] Rejected out-of-scope: {endpoint}")
                return False
            if endpoint in self._endpoint_set:
                return False
            
            self._endpoint_set.add(endpoint)
            self.state.endpoints.append(endpoint)
            
            if len(self.state.endpoints) > self.MAX_ENDPOINTS:
                self._compact_endpoints()
            return True
    
    def add_endpoints(self, endpoints: List[str], source: str = "master") -> int:
        return sum(1 for ep in endpoints if self.add_endpoint(ep, source))
    
    def add_vuln(self, vuln: Dict, source: str = "master") -> bool:
        with self._lock:
            key = f"{vuln.get('endpoint', '')}:{vuln.get('type', '')}"
            if key in self._vuln_keys:
                log.info(f"[{source}] Duplicate vuln skipped: {key}")
                return False
            
            self._vuln_keys.add(key)
            self.state.vulns_confirmed.append(vuln)
            log.info(f"[{source}] Vuln added: {key}")
            return True
    
    def add_technology(self, tech: str) -> bool:
        with self._lock:
            if tech in self.state.technologies:
                return False
            self.state.technologies.append(tech)
            if len(self.state.technologies) > self.MAX_TECHNOLOGIES:
                self.state.technologies = self.state.technologies[-self.MAX_TECHNOLOGIES:]
            return True
    
    def add_failed_attempt(self, attempt: str):
        with self._lock:
            self.state.failed_attempts.append(attempt)
            if len(self.state.failed_attempts) > self.MAX_FAILED_ATTEMPTS:
                self.state.failed_attempts = self.state.failed_attempts[-self.MAX_FAILED_ATTEMPTS:]
    
    def flag_for_review(self, question: str, source: str = "subagent"):
        with self._lock:
            self.state.flags_for_review.append(f"[{source}] {question}")
    
    def set_phase(self, phase: str, goal: str = ""):
        with self._lock:
            self.state.phase = phase
            if goal:
                self.state.current_goal = goal
    
    def set_last_action(self, action: str, receipt: str = ""):
        with self._lock:
            self.state.last_action = action
            if receipt:
                self.state.last_receipt = receipt
    
    def _compact_endpoints(self):
        """Archive old endpoints, keep recent."""
        keep = self.MAX_ENDPOINTS // 2
        archived = self.state.endpoints[:-keep]
        self.state.endpoints = self.state.endpoints[-keep:]
        self.state.endpoints_archived += len(archived)
        
        # Save archive
        try:
            existing = self.session.memory_read("endpoints_archive") or "[]"
            existing_list = json.loads(existing)
            existing_list.extend(archived)
            self.session.memory_write("endpoints_archive", json.dumps(existing_list))
        except:
            pass
        
        log.info(f"Archived {len(archived)} endpoints")
    
    # ─── SUB-AGENT COORDINATION ───
    
    def register_subagent(self, task_id: str, task_name: str):
        with self._lock:
            self._active_subagents += 1
            self.state.pending_tasks.append({
                "id": task_id, "name": task_name,
                "status": "running", "started": datetime.now().isoformat()
            })
    
    def complete_subagent(self, task_id: str, status: str = "completed"):
        with self._lock:
            self._active_subagents = max(0, self._active_subagents - 1)
            for t in self.state.pending_tasks:
                if t.get("id") == task_id:
                    t["status"] = status
                    t["finished"] = datetime.now().isoformat()
    
    def has_active_subagents(self) -> bool:
        return self._active_subagents > 0
    
    def get_known_state_summary(self) -> Dict:
        """Quick read for sub-agents — no lock needed, stale is OK."""
        return {
            "endpoints": set(self.state.endpoints),
            "vulns": {f"{v['endpoint']}:{v['type']}" for v in self.state.vulns_confirmed},
            "technologies": set(self.state.technologies),
            "failed": set(self.state.failed_attempts),
        }
    
    # ─── CONTEXT BUILDING ───
    
    def build_context_for_llm(self) -> str:
        """Build minimal context for master agent."""
        with self._lock:
            parts = []
            if self.summary:
                parts.append(f"## Session Continuation\n{self.summary}")
            parts.append(f"## Current State\n```json\n{self.state.to_json()}\n```")
            if self.state.flags_for_review:
                flags = "\n".join(f"- {f}" for f in self.state.flags_for_review[-5:])
                parts.append(f"## Needs Review\n{flags}")
            return "\n\n".join(parts)
    
    def build_context_for_subagent(self, task_objective: str) -> str:
        """Lighter context for sub-agents."""
        with self._lock:
            return f"""## Session State
Target: {self.state.target}
Phase: {self.state.phase}
Known endpoints: {len(self.state.endpoints)}
Vulns found: {len(self.state.vulns_confirmed)}
Technologies: {', '.join(self.state.technologies[:10]) or 'unknown'}

## Your Task
{task_objective}

DON'T re-discover what's known. Build on existing findings."""
    
    def estimate_tokens(self, system: str, messages: list, tools: list) -> int:
        """Estimate tokens BEFORE LLM call."""
        text = system + json.dumps(messages, default=str) + json.dumps(tools, default=str)
        return len(text) // 3
    
    # ─── COMPACTION ───
    
    def should_compact(self, current_tokens: int) -> bool:
        if self.has_active_subagents():
            return False
        return current_tokens > self.TOKEN_THRESHOLD
    
    async def compact(self, llm, messages: list) -> str:
        """Summarize and reset history."""
        with self._lock:
            if self.has_active_subagents():
                log.warning("Cannot compact — sub-agents active")
                return self.summary
        
        log.info(f"Compacting {len(messages)} messages")
        
        recent = self._format_messages_for_summary(messages[-15:])
        prompt = f"""Summarize this pentest session for continuation (MAX 200 words).

State (preserved separately, don't repeat):
{self.state.to_json()}

Recent conversation:
{recent}

Include: 1) What's completed 2) What's in progress 3) Next steps
DO NOT list endpoints/vulns — they're in state."""

        try:
            response = await self._call_llm_for_summary(llm, prompt)
            self.summary = response
            self.save()
            return self.summary
        except Exception as e:
            log.error(f"Compaction failed: {e}")
            self.summary = "Session continued. Check state for findings."
            return self.summary
    
    def _format_messages_for_summary(self, messages: list) -> str:
        lines = []
        for m in messages:
            role = m.get("role", "?")
            content = m.get("content", "")
            if isinstance(content, list):
                parts = []
                for block in content:
                    if isinstance(block, dict):
                        if block.get("type") == "text":
                            parts.append(block.get("text", "")[:200])
                        elif block.get("type") == "tool_result":
                            parts.append(f"[tool_result: {len(str(block.get('content', '')))} chars]")
                        elif block.get("type") == "tool_use":
                            parts.append(f"[tool: {block.get('name', '?')}]")
                content = " ".join(parts)
            if len(content) > 300:
                content = content[:300] + "..."
            lines.append(f"{role}: {content}")
        return "\n".join(lines)
    
    async def _call_llm_for_summary(self, llm, prompt: str) -> str:
        import asyncio
        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 1024,
            "system": "Output only the summary, no preamble."
        }
        response = await asyncio.to_thread(llm._invoke, body)
        content = response.get("content", [])
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                return block.get("text", "")
        return str(content)
```

---

### 2. `vexor/app_async.py` Changes

```python
# ─── IMPORTS ───
from context_manager import ContextManager

# ─── __init__ ───
def __init__(self, session=None, target=None, ...):
    self._session = session
    self._target = target
    
    # NEW: Create context manager
    self.context_manager = ContextManager(session=session, target=target or "")
    
    # ... existing tool_registry setup ...
    
    # NEW: Wire to tool_registry and orchestrator
    self._tool_registry.context_manager = self.context_manager
    if self._tool_registry.subagent_orchestrator:
        self._tool_registry.subagent_orchestrator.context_manager = self.context_manager

# ─── run_agent ───
async def run_agent(self, user_message: str):
    tools = self.tool_registry.get_tools_for_bedrock()
    system = self._build_system_prompt()  # now trimmed
    messages = self._load_conversation_history()  # now limit=5
    
    # NEW: Inject state context
    state_context = self.context_manager.build_context_for_llm()
    effective_message = f"{state_context}\n\n## User Request\n{user_message}"
    messages.append({"role": "user", "content": effective_message})
    
    while True:
        # NEW: Pre-call compaction check
        estimated = self.context_manager.estimate_tokens(system, messages, tools)
        if self.context_manager.should_compact(estimated):
            await self.context_manager.compact(self.llm, messages)
            messages = [{"role": "user", "content": self.context_manager.build_context_for_llm() + f"\n\n{user_message}"}]
        
        response = await asyncio.to_thread(self._invoke_llm, messages, system, tools)
        
        # ... tool execution ...
        
        for tool_call in tool_calls:
            result = self.tool_registry.execute_tool(tool_name, tool_input)
            # NEW: Truncate for history
            truncated = self._truncate_for_history(result)
            messages.append({"role": "user", "content": truncated})
        
        # NEW: Periodic save
        self.context_manager.save()

# ─── _build_system_prompt (TRIMMED) ───
def _build_system_prompt(self) -> str:
    state = self.context_manager.state
    return f"""You are Vexor, an autonomous pentesting agent.

## Target: {state.target} (ONLY this, stay in scope)
## Phase: {state.phase}

## Rules
1. USE http_request for all HTTP (captures evidence)
2. CHECK state — endpoints/vulns/failures tracked
3. GO DEEP before moving on
4. REPORT with report_vulnerability tool

{self._phase_prompt()}"""

# ─── _load_conversation_history (REDUCED) ───
def _load_conversation_history(self, limit: int = 5) -> list:  # was 20
    # ... existing but with limit=5 ...

# ─── NEW: _truncate_for_history ───
def _truncate_for_history(self, result, max_len: int = 500) -> str:
    result_str = json.dumps(result, default=str) if isinstance(result, (dict, list)) else str(result)
    if len(result_str) <= max_len:
        return result_str
    return result_str[:max_len] + f"\n[truncated, {len(result_str)} total]"
```

---

### 3. `vexor/tools.py` Changes

```python
# ─── __init__ ───
def __init__(self, session=None, ...):
    # ... existing ...
    self.context_manager = None  # Set by VexorAgent

# ─── execute_tool ───
def execute_tool(self, tool_name: str, tool_input: dict) -> Any:
    result = self._tools[tool_name](tool_input)
    
    # NEW: Update shared state
    if self.context_manager:
        self._update_state_from_result(tool_name, tool_input, result)
    
    return result

# ─── NEW: _update_state_from_result ───
def _update_state_from_result(self, tool_name: str, tool_input: dict, result: Any):
    ctx = self.context_manager
    
    if tool_name == "http_request":
        endpoint = f"{tool_input.get('method', 'GET')} {tool_input.get('url', '')}"
        ctx.add_endpoint(endpoint, source="master")
        receipt = result.get("receipt_id", "") if isinstance(result, dict) else ""
        ctx.set_last_action(f"{endpoint} → {result.get('status', '?')}", receipt)
    
    elif tool_name == "report_vulnerability":
        if isinstance(result, dict) and result.get("status") == "accepted":
            ctx.add_vuln(result, source="master")
    
    elif tool_name == "bash":
        ctx.set_last_action(f"bash: {tool_input.get('command', '')[:100]}")

# ─── _execute_spawn_parallel_agents (RETURN SUMMARY) ───
def _execute_spawn_parallel_agents(self, input: dict) -> dict:
    # ... existing ...
    results = await self.subagent_orchestrator.run_parallel_tasks(target, tasks)
    
    # NEW: Return summary only — state already updated by sub-agents
    return {
        "completed": sum(1 for r in results.values() if r.status.value == "completed"),
        "failed": sum(1 for r in results.values() if r.status.value == "failed"),
        "vulns_found": len(self.context_manager.state.vulns_confirmed),
        "endpoints_found": len(self.context_manager.state.endpoints),
        "message": "Results in shared state."
    }
```

---

### 4. `vexor/subagent.py` Changes

```python
# ─── SubAgentOrchestrator.__init__ ───
def __init__(self, llm, tool_registry, session, on_update=None):
    # ... existing ...
    self.context_manager = None  # Set by VexorAgent

# ─── SubAgentOrchestrator.run_parallel_tasks ───
async def run_parallel_tasks(self, target, tasks=None, max_concurrent=5):
    # ... existing ...
    agent = SubAgent(
        task=task, llm=self.llm, tool_registry=self.tool_registry,
        session=self.session, context_manager=self.context_manager  # NEW
    )

# ─── SubAgent.__init__ ───
def __init__(self, task, llm, tool_registry, session, context_manager=None):  # NEW
    # ... existing ...
    self.context_manager = context_manager
    self._known_state = {}
    self._last_refresh_iteration = -1

# ─── SubAgent._build_system_prompt ───
def _build_system_prompt(self) -> str:
    if self.context_manager:
        state_context = self.context_manager.build_context_for_subagent(self.task.objective)
    else:
        state_context = f"Target: {self.task.target}"
    
    return f"""You are a Vexor sub-agent on an authorized pentest.

{state_context}

## Constraints
{chr(10).join(f"- {c}" for c in self.task.constraints) if self.task.constraints else "None"}

## Rules
1. STAY FOCUSED — your objective only
2. DON'T re-discover what's in state
3. WRITE findings immediately
4. Complete in {self.task.max_iterations} iterations
"""

# ─── SubAgent.run ───
async def run(self) -> SubAgentResult:
    # NEW: Register
    if self.context_manager:
        self.context_manager.register_subagent(self.task.id, self.task.name)
        self._refresh_known_state()
    
    try:
        while iteration < self.task.max_iterations:
            iteration += 1
            
            # NEW: Periodic refresh every 3 iterations
            if self.context_manager and iteration - self._last_refresh_iteration >= 3:
                self._refresh_known_state()
                self._last_refresh_iteration = iteration
            
            # ... existing LLM + tool execution ...
            
            for tu in tool_uses:
                result = await self._execute_tool(tu)
                # NEW: Update shared state
                if self.context_manager:
                    self._update_shared_state(tu["name"], result)
    finally:
        # NEW: Unregister
        if self.context_manager:
            self.context_manager.complete_subagent(self.task.id, self.status.value)

# ─── NEW: SubAgent._refresh_known_state ───
def _refresh_known_state(self):
    if not self.context_manager:
        return
    self._known_state = self.context_manager.get_known_state_summary()
    self._log(f"Refreshed: {len(self._known_state.get('endpoints', []))} endpoints known", "dim")

# ─── NEW: SubAgent._update_shared_state ───
def _update_shared_state(self, tool_name: str, result: Any):
    ctx = self.context_manager
    source = self.task.name
    
    if tool_name == "http_request" and isinstance(result, dict):
        url = result.get("url", "")
        if url:
            ctx.add_endpoint(url, source=source)
    
    elif tool_name == "report_vulnerability" and isinstance(result, dict):
        if result.get("status") == "accepted":
            ctx.add_vuln(result, source=source)
            self.findings.append(result)
```

---

## Edge Cases Handled

| Issue | Solution |
|-------|----------|
| Race conditions | `threading.RLock` on all writes |
| Duplicate findings | Dedup sets (`_endpoint_set`, `_vuln_keys`) |
| Unbounded state | Auto-compact lists at limits, archive to storage |
| Scope violations | `_is_in_scope()` validation on all adds |
| Compaction during sub-agents | `has_active_subagents()` blocks compaction |
| Session resume | `pending_tasks` tracked in state |
| Sub-agent questions | `flags_for_review` array |
| Pre-call token estimation | `estimate_tokens()` before LLM call |
| State corruption recovery | Rolling backups (3 versions), `rollback()` method |
| Sub-agent duplicate work | Periodic refresh every 3 iterations |
| Multiple storage systems | Uses existing `session.memory_write` — no new files |

---

## Wiring Diagram

```
VexorAgent.__init__
    │
    ├── context_manager = ContextManager(session, target)
    │
    ├── tool_registry.context_manager = context_manager ──┐
    │                                                     │
    └── orchestrator.context_manager = context_manager ───┤
                                                          │
                    ┌─────────────────────────────────────┘
                    │
                    ▼
    ┌───────────────────────────────────────────────────────┐
    │                  ContextManager                       │
    │                                                       │
    │  Reads: session.memory_read("structured_state")       │
    │  Writes: session.memory_write("structured_state")     │
    │                                                       │
    │  Shared by:                                           │
    │    - Master (VexorAgent.run_agent)                   │
    │    - ToolRegistry.execute_tool                        │
    │    - SubAgentOrchestrator                             │
    │    - Each SubAgent                                    │
    └───────────────────────────────────────────────────────┘
```

---

## Implementation Order

1. **Create `context_manager.py`** — standalone, can test in isolation
2. **Modify `app_async.py`** — create and wire context_manager
3. **Modify `tools.py`** — add state updates on tool execution
4. **Modify `subagent.py`** — use shared context, add refresh
5. **Trim system prompt** — move verbose content to skills
6. **Test** — run a session, verify token reduction, verify persistence

---

## What's NOT Included (YAGNI)

- Chinese/caveman language — tokenizer doesn't help
- Pre-seeding with OSINT — add if cold start is slow
- Complex state versioning — rolling backup is enough
- Multiple storage backends — existing SQLite via session is fine
- Sub-agent asking master questions — `flags_for_review` is sufficient

---

## Success Criteria

- [ ] Token usage per iteration < 10k (was ~50k)
- [ ] Session state persists across restarts
- [ ] Sub-agents share discoveries in real-time
- [ ] Compaction triggers automatically at threshold
- [ ] No duplicate endpoint/vuln discoveries
- [ ] Rollback works for state recovery
