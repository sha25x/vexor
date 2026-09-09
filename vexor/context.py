"""Structured assessment context that accumulates across agent runs.

Inspired by Deadend CLI's ContextEngine: a single object that all tool
executions write to, with token-budgeted rendering for the LLM prompt.

ponytail: no DB, no workflow engine, no event sourcing. Just a dataclass
that accumulates facts and renders a compact string. Persisted to session
memory as JSON on save, loaded on resume.
"""

import json
import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set


@dataclass
class Fact:
    """A discovered piece of intelligence about the target."""
    category: str       # "endpoint", "auth", "technology", "vulnerability", "config"
    key: str            # unique within category, e.g. "/api/v1/users"
    value: str          # what we learned
    confidence: float = 0.5  # 0.0-1.0
    source_tool: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class StructuredContext:
    """Assessment context that accumulates across agent runs.

    All agents write to the same instance. On resume, loaded from session memory.
    Rendered token-budgeted for injection into LLM prompt.
    """
    target: str = ""
    goal: str = ""
    facts: Dict[str, Fact] = field(default_factory=dict)  # keyed by "category:key"
    failed_approaches: Set[str] = field(default_factory=set)  # hash of failed payloads
    tested_techniques: Set[str] = field(default_factory=set)  # "endpoint:technique" pairs
    completed_tasks: List[str] = field(default_factory=list)
    current_phase: str = "recon"  # recon | exploit | report
    _max_facts: int = 200
    _max_completed: int = 50

    # -- mutation --

    def add_fact(self, category: str, key: str, value: str,
                 confidence: float = 0.5, source_tool: str = "") -> bool:
        """Add or update a fact. Returns True if new or upgraded."""
        fkey = f"{category}:{key}"
        existing = self.facts.get(fkey)
        if existing and existing.confidence >= confidence:
            return False
        self.facts[fkey] = Fact(category=category, key=key, value=value,
                                confidence=confidence, source_tool=source_tool)
        # ponytail: evict lowest-confidence facts if over limit
        if len(self.facts) > self._max_facts:
            worst = min(self.facts, key=lambda k: self.facts[k].confidence)
            del self.facts[worst]
        return True

    def mark_failed(self, endpoint: str, payload: str, technique: str = "") -> None:
        """Record a failed approach so it's not retried."""
        h = hashlib.sha256(f"{endpoint}:{payload}".encode()).hexdigest()[:16]
        self.failed_approaches.add(h)
        if technique:
            self.tested_techniques.add(f"{endpoint}:{technique}")

    def was_tried(self, endpoint: str, payload: str) -> bool:
        h = hashlib.sha256(f"{endpoint}:{payload}".encode()).hexdigest()[:16]
        return h in self.failed_approaches

    def mark_task_done(self, task: str) -> None:
        if task not in self.completed_tasks:
            self.completed_tasks.append(task)
            if len(self.completed_tasks) > self._max_completed:
                self.completed_tasks = self.completed_tasks[-self._max_completed:]

    # -- rendering --

    def render(self, max_chars: int = 6000) -> str:
        """Render context for LLM injection, prioritized and token-budgeted.

        Priority order (critical info first, truncate from bottom):
        1. Target + goal + phase
        2. High-confidence facts (vulnerabilities, auth, endpoints)
        3. Completed tasks
        4. Failed approaches summary
        5. Lower-confidence facts
        """
        sections: List[str] = []
        budget = max_chars

        # 1. Header (always include)
        header = f"## Assessment Context\nTarget: {self.target}\nGoal: {self.goal}\nPhase: {self.current_phase}"
        sections.append(header)
        budget -= len(header)

        # 2. High-value facts (vulnerabilities, auth, confirmed findings)
        high_cats = {"vulnerability", "auth", "credential", "confirmed"}
        high_facts = sorted(
            [f for f in self.facts.values() if f.category in high_cats],
            key=lambda f: -f.confidence
        )
        if high_facts:
            lines = ["### Critical Findings"]
            for f in high_facts[:20]:
                line = f"- [{f.category}] {f.key}: {f.value} (conf={f.confidence:.1f})"
                if budget - len(line) < 500:
                    break
                lines.append(line)
                budget -= len(line)
            lines.append("DO NOT re-test these. They are already proven.")
            sections.append("\n".join(lines))

        # 3. Endpoint/tech facts
        other_facts = sorted(
            [f for f in self.facts.values() if f.category not in high_cats],
            key=lambda f: -f.confidence
        )
        if other_facts:
            lines = ["### Discovered Intelligence"]
            for f in other_facts[:30]:
                line = f"- [{f.category}] {f.key}: {f.value}"
                if budget - len(line) < 300:
                    break
                lines.append(line)
                budget -= len(line)
            sections.append("\n".join(lines))

        # 4. Completed tasks
        if self.completed_tasks:
            done = "\n".join(f"- {t}" for t in self.completed_tasks[-15:])
            block = f"### Completed ({len(self.completed_tasks)} tasks)\n{done}"
            if budget - len(block) > 200:
                sections.append(block)
                budget -= len(block)

        # 5. Already tested — grouped by endpoint so LLM sees coverage gaps
        if self.tested_techniques:
            by_endpoint: Dict[str, List[str]] = {}
            for t in self.tested_techniques:
                ep, _, tech = t.rpartition(":")
                by_endpoint.setdefault(ep or t, []).append(tech or "?")
            lines = [f"### Already Tested ({len(self.tested_techniques)} checks) — DO NOT REPEAT"]
            for ep, techs in sorted(by_endpoint.items())[:25]:
                lines.append(f"- {ep}: {', '.join(sorted(techs))}")
            block = "\n".join(lines)
            if budget - len(block) > 0:
                sections.append(block)

        return "\n\n".join(sections)

    # -- persistence --

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "goal": self.goal,
            "current_phase": self.current_phase,
            "facts": {k: {"category": f.category, "key": f.key, "value": f.value,
                          "confidence": f.confidence, "source_tool": f.source_tool,
                          "timestamp": f.timestamp}
                      for k, f in self.facts.items()},
            "failed_approaches": list(self.failed_approaches),
            "tested_techniques": list(self.tested_techniques),
            "completed_tasks": self.completed_tasks,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "StructuredContext":
        ctx = cls(
            target=d.get("target", ""),
            goal=d.get("goal", ""),
            current_phase=d.get("current_phase", "recon"),
            completed_tasks=d.get("completed_tasks", []),
        )
        ctx.failed_approaches = set(d.get("failed_approaches", []))
        ctx.tested_techniques = set(d.get("tested_techniques", []))
        for k, fd in d.get("facts", {}).items():
            ctx.facts[k] = Fact(**fd)
        return ctx

    def save_to_session(self, session) -> None:
        """Persist to session memory as JSON."""
        try:
            session.memory_write("_structured_context", json.dumps(self.to_dict()))
        except Exception:
            pass

    @classmethod
    def load_from_session(cls, session) -> Optional["StructuredContext"]:
        """Load from session memory. Returns None if not found."""
        try:
            raw = session.memory_read("_structured_context")
            if raw:
                d = json.loads(raw) if isinstance(raw, str) else raw
                return cls.from_dict(d)
        except Exception:
            pass
        return None
