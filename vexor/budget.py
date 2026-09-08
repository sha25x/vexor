"""Execution budget: hard caps on turns, requests, time, parallelism."""

import time
import threading


class BudgetExhausted(Exception):
    """Raised when any budget limit is hit."""


class ExecutionBudget:
    def __init__(
        self,
        *,
        max_agent_turns=50,
        max_subagent_turns=20,
        max_http_requests=500,
        max_duration_seconds=3600,
        max_parallel_tasks=3,
    ):
        self.max_agent_turns = max_agent_turns
        self.max_subagent_turns = max_subagent_turns
        self.max_http_requests = max_http_requests
        self.max_duration_seconds = max_duration_seconds
        self.max_parallel_tasks = max_parallel_tasks

        self._agent_turns = 0
        self._subagent_turns = 0
        self._http_requests = 0
        self._active_subagents = 0
        self._cancelled = False
        self._exhausted = False
        self._start = time.monotonic()

        # ponytail: global lock, per-counter locks if throughput matters
        self._lock = threading.Lock()

    # ── consume ──────────────────────────────────────────────────

    def consume_agent_turn(self):
        with self._lock:
            if self._agent_turns >= self.max_agent_turns:
                self._exhausted = True
                raise BudgetExhausted("agent turn limit reached")
            self._agent_turns += 1

    def consume_http_request(self):
        with self._lock:
            if self._http_requests >= self.max_http_requests:
                self._exhausted = True
                raise BudgetExhausted("HTTP request limit reached")
            self._http_requests += 1

    def consume_subagent_turn(self):
        with self._lock:
            if self._subagent_turns >= self.max_subagent_turns:
                self._exhausted = True
                raise BudgetExhausted("subagent turn limit reached")
            self._subagent_turns += 1

    # ── subagent tracking ────────────────────────────────────────

    def can_spawn_subagent(self) -> bool:
        with self._lock:
            return self._active_subagents < self.max_parallel_tasks

    def register_subagent(self):
        with self._lock:
            self._active_subagents += 1

    def release_subagent(self):
        with self._lock:
            self._active_subagents = max(0, self._active_subagents - 1)

    # ── deadline / cancel ────────────────────────────────────────

    def check_deadline(self):
        elapsed = time.monotonic() - self._start
        if elapsed >= self.max_duration_seconds:
            with self._lock:
                self._exhausted = True
            raise BudgetExhausted("wall-clock deadline exceeded")

    def cancel(self):
        with self._lock:
            self._cancelled = True

    # ── properties ───────────────────────────────────────────────

    def _stop_reason_unlocked(self):
        if self._cancelled:
            return "cancelled"
        if self._exhausted:
            return "budget_exhausted"
        return None

    @property
    def stop_reason(self):
        with self._lock:
            return self._stop_reason_unlocked()

    @property
    def summary(self) -> dict:
        elapsed = time.monotonic() - self._start
        with self._lock:
            return {
                "agent_turns": self._agent_turns,
                "max_agent_turns": self.max_agent_turns,
                "http_requests": self._http_requests,
                "max_http_requests": self.max_http_requests,
                "active_subagents": self._active_subagents,
                "max_parallel_tasks": self.max_parallel_tasks,
                "elapsed_seconds": round(elapsed, 2),
                "max_duration_seconds": self.max_duration_seconds,
                "stop_reason": self._stop_reason_unlocked(),
            }
