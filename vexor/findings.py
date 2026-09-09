"""Candidate finding state machine for assessment results."""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
import json
import uuid

try:
    from .scope import ScopePolicy
except ImportError:
    from scope import ScopePolicy

# ponytail: keys checked case-insensitively in replay_request values
_SECRET_KEYS = {"authorization", "cookie", "token", "bearer"}


class FindingStatus(Enum):
    CANDIDATE = "candidate"
    CONFIRMED = "confirmed"
    DISMISSED = "dismissed"


@dataclass
class CandidateFinding:
    title: str
    severity_estimate: str
    endpoint: str
    attack_vector: str
    baseline_receipt_id: str
    test_receipt_id: str
    baseline_excerpt: str
    test_excerpt: str
    observable_difference: str
    replay_request: dict
    task_id: str
    credential_id: Optional[str] = None
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    status: FindingStatus = FindingStatus.CANDIDATE
    dismiss_reason: Optional[str] = None
    assessor_recommendation: Optional[str] = None


class FindingStore:
    def __init__(self, scope_policy=None, receipt_store=None):
        self._scope_policy = scope_policy
        self._receipt_store = receipt_store
        self._findings: dict[str, CandidateFinding] = {}

    # -- validation helpers ---------------------------------------------------

    @staticmethod
    def _check_non_empty(value, name):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")

    def _check_receipt(self, rid, name):
        if self._receipt_store is not None and rid not in self._receipt_store:
            raise ValueError(f"{name} '{rid}' not found in receipt store")

    def _check_scope(self, endpoint):
        if self._scope_policy is not None:
            decision = self._scope_policy.validate_url(endpoint)
            if not decision.allowed:
                raise ValueError(f"endpoint not in scope: {decision.reason}")

    @staticmethod
    def _check_replay_secrets(replay_request: dict):
        """Reject replay_request entries whose keys name common credential
        headers and whose values look like actual secrets (>20 chars)."""
        for key, val in replay_request.items():
            if not isinstance(val, str) or len(val) <= 20:
                continue
            if key.lower() in _SECRET_KEYS:
                raise ValueError(
                    f"replay_request contains a secret-like value in '{key}'"
                )

    # -- public API -----------------------------------------------------------

    def log_candidate(self, params: dict) -> CandidateFinding:
        self._check_non_empty(params.get("baseline_excerpt", ""), "baseline_excerpt")
        self._check_non_empty(params.get("test_excerpt", ""), "test_excerpt")
        self._check_non_empty(params.get("observable_difference", ""), "observable_difference")
        self._check_non_empty(params.get("baseline_receipt_id", ""), "baseline_receipt_id")
        self._check_non_empty(params.get("test_receipt_id", ""), "test_receipt_id")
        self._check_receipt(params["baseline_receipt_id"], "baseline_receipt_id")
        self._check_receipt(params["test_receipt_id"], "test_receipt_id")
        self._check_scope(params.get("endpoint", ""))
        self._check_replay_secrets(params.get("replay_request", {}))

        # ponytail: dedup by endpoint+title — don't file the same finding twice
        ep = params.get("endpoint", "")
        title = params.get("title", "")
        for existing in self._findings.values():
            if existing.endpoint == ep and existing.title == title:
                return existing  # already filed

        finding = CandidateFinding(
            title=title,
            severity_estimate=params.get("severity_estimate", ""),
            endpoint=ep,
            attack_vector=params.get("attack_vector", ""),
            baseline_receipt_id=params["baseline_receipt_id"],
            test_receipt_id=params["test_receipt_id"],
            baseline_excerpt=params["baseline_excerpt"],
            test_excerpt=params["test_excerpt"],
            observable_difference=params["observable_difference"],
            replay_request=params.get("replay_request", {}),
            task_id=params.get("task_id", ""),
            credential_id=params.get("credential_id"),
            assessor_recommendation=params.get("assessor_recommendation"),
        )
        # Always CANDIDATE regardless of what params might say
        finding.status = FindingStatus.CANDIDATE
        self._findings[finding.id] = finding
        return finding

    def confirm(self, finding_id: str, reason: str = "") -> CandidateFinding:
        f = self._require(finding_id, FindingStatus.CANDIDATE)
        f.status = FindingStatus.CONFIRMED
        f.assessor_recommendation = reason or f.assessor_recommendation
        return f

    def dismiss(self, finding_id: str, reason: str = "") -> CandidateFinding:
        f = self._require(finding_id, FindingStatus.CANDIDATE)
        f.status = FindingStatus.DISMISSED
        f.dismiss_reason = reason
        return f

    def get(self, finding_id: str) -> Optional[CandidateFinding]:
        return self._findings.get(finding_id)

    def list_by_status(self, status=None) -> list:
        if status is None:
            return list(self._findings.values())
        return [f for f in self._findings.values() if f.status == status]

    # -- internals ------------------------------------------------------------

    def _require(self, finding_id, expected_status):
        f = self._findings.get(finding_id)
        if f is None:
            raise ValueError(f"finding '{finding_id}' not found")
        if f.status != expected_status:
            raise ValueError(
                f"finding status is {f.status.value}, expected {expected_status.value}"
            )
        return f

    # -- persistence -----------------------------------------------------------

    def to_dict(self) -> dict:
        findings = []
        for f in self._findings.values():
            d = asdict(f)
            d["status"] = f.status.value
            findings.append(d)
        return {"findings": findings}

    @classmethod
    def from_dict(cls, data: dict, scope_policy=None, receipt_store=None) -> "FindingStore":
        store = cls(scope_policy=scope_policy, receipt_store=receipt_store)
        for d in data.get("findings", []):
            status_val = d.pop("status", "candidate")
            f = CandidateFinding(**d)
            f.status = FindingStatus(status_val)
            store._findings[f.id] = f
        return store

    _SESSION_KEY = "_finding_store"

    def save_to_session(self, session):
        session.memory_write(self._SESSION_KEY, json.dumps(self.to_dict()))

    @classmethod
    def load_from_session(cls, session, scope_policy=None, receipt_store=None) -> Optional["FindingStore"]:
        raw = session.memory_read(cls._SESSION_KEY)
        if not raw:
            return None
        data = json.loads(raw) if isinstance(raw, str) else raw
        return cls.from_dict(data, scope_policy=scope_policy, receipt_store=receipt_store)
