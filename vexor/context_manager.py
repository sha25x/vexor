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
from typing import List, Dict, Optional, Set, Any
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
    # ponytail: compact earlier to keep context lean. 50K leaves headroom for
    # tools (~15K) + system (~3K) + response. Was 80K, too late.
    TOKEN_THRESHOLD = 50_000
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
        # ponytail: path-only endpoints (e.g., "GET /api/users") are always in-scope
        # Only validate full URLs with domains
        if not url_or_endpoint.startswith(('http://', 'https://')):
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
            existing_list = json.loads(existing) if isinstance(existing, str) else existing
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
        """Estimate tokens BEFORE LLM call.
        
        ponytail: cap per-message content at 2000 chars so transient STITCH
        skill injections (~35K) don't falsely trigger compaction every 3 iters.
        Compaction should track real conversation growth, not ephemeral context.
        """
        tools_text = json.dumps(tools, default=str)
        msgs_text = ""
        for m in messages:
            content = m.get("content", "")
            if isinstance(content, list):
                # Tool result blocks — cap each block's text
                for block in content:
                    if isinstance(block, dict):
                        t = block.get("text") or block.get("content") or ""
                        msgs_text += str(t)[:2000]
            else:
                msgs_text += str(content)[:2000]
        return (len(system) + len(msgs_text) + len(tools_text)) // 3
    
    # ─── COMPACTION ───
    
    def should_compact(self, current_tokens: int) -> bool:
        if self.has_active_subagents():
            return False
        if getattr(self, '_compaction_disabled', False):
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
            self._compaction_disabled = False  # reset on success
            self.save()
            return self.summary
        except Exception as e:
            log.error(f"Compaction failed: {e}")
            self._compaction_disabled = True  # don't retry — avoid infinite loop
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
        # ponytail: use llm._invoke with proper signature, not raw body dict
        response = await asyncio.to_thread(
            llm._invoke,
            messages=[{"role": "user", "content": prompt}],
            system="Output only the summary, no preamble.",
            max_tokens=1024
        )
        content = response.get("content", [])
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                return block.get("text", "")
        return str(content)
