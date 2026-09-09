"""Receipt store and evidence verification gate.

Inspired by VERDICT's checkEvidenceDiscipline():
  negative control fails + 2 stable positive replays = confirmed.
  Otherwise: suspected (lead) or refuted.

ponytail: no typed probe oracles (probe_xss, probe_sqli, etc.) yet.
Just the core discipline: capture receipts, verify via replay. Add
typed oracles when generic replay proves insufficient.
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Optional, Any


@dataclass
class Receipt:
    """Captured HTTP request/response pair."""
    id: str
    method: str
    url: str
    request_headers: Dict[str, str]
    request_body: Optional[str]
    status: int
    response_headers: Dict[str, str]
    response_body: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tool_name: str = ""  # which tool generated this

    @property
    def body_hash(self) -> str:
        return hashlib.sha256(self.response_body.encode()).hexdigest()[:16]

    @property
    def is_empty(self) -> bool:
        return len(self.response_body.strip()) == 0

    @property
    def looks_blocked(self) -> bool:
        """Detect WAF/bot-challenge pages (Cloudflare, etc.)."""
        body_lower = self.response_body[:2000].lower()
        waf_signatures = [
            "just a moment",          # Cloudflare
            "checking your browser",  # Cloudflare
            "attention required",     # Cloudflare
            "access denied",          # generic WAF
            "request blocked",        # generic WAF
            "web application firewall",
        ]
        if self.status == 403 and any(sig in body_lower for sig in waf_signatures):
            return True
        return False


class ReceiptStore:
    """Append-only store of HTTP request/response pairs.

    Every HTTP tool call writes a receipt here. FindingStore validates
    receipt IDs against this store.
    """

    def __init__(self, max_receipts: int = 2000):
        self._receipts: Dict[str, Receipt] = {}
        self._counter: int = 0
        self._max: int = max_receipts

    def capture(self, method: str, url: str, request_headers: Dict[str, str],
                request_body: Optional[str], status: int,
                response_headers: Dict[str, str], response_body: str,
                tool_name: str = "") -> str:
        """Capture a receipt and return its ID."""
        self._counter += 1
        rid = f"r-{self._counter:04d}"
        self._receipts[rid] = Receipt(
            id=rid, method=method, url=url,
            request_headers=request_headers or {},
            request_body=request_body,
            status=status,
            response_headers=response_headers or {},
            response_body=response_body[:20000],  # cap stored body
            tool_name=tool_name,
        )
        # ponytail: evict oldest if over limit, keep last N
        if len(self._receipts) > self._max:
            oldest = next(iter(self._receipts))
            del self._receipts[oldest]
        return rid

    def get(self, rid: str) -> Optional[Receipt]:
        return self._receipts.get(rid)

    def latest(self) -> Optional[Receipt]:
        return next(reversed(self._receipts.values()), None)

    def __contains__(self, rid: str) -> bool:
        return rid in self._receipts

    def __len__(self) -> int:
        return len(self._receipts)


# ============================================================================
# Evidence Discipline Gate
# ============================================================================

@dataclass
class EvidenceVerdict:
    """Result of evidence verification."""
    status: str  # "confirmed" | "suspected" | "refuted"
    reason: str
    negative_control: Optional[Receipt] = None
    replay_1: Optional[Receipt] = None
    replay_2: Optional[Receipt] = None


def check_evidence_discipline(
    baseline: Receipt,
    test: Receipt,
    replay_fn=None,
) -> EvidenceVerdict:
    """Deterministic evidence gate, inspired by VERDICT.

    Without replay_fn: checks baseline vs test differential only → suspected.
    With replay_fn: runs negative control + 2 positive replays → confirmed or refuted.

    Args:
        baseline: The "normal" request receipt (negative control)
        test: The "exploit" request receipt
        replay_fn: Optional callable(method, url, headers, body) -> Receipt
                   If provided, runs the full 3-step protocol.
    """
    # Guard: empty responses never count
    if test.is_empty:
        return EvidenceVerdict("refuted", "test response is empty (0-byte body)")

    # Guard: WAF pages never count
    if test.looks_blocked:
        return EvidenceVerdict("refuted", "test response looks like WAF/bot-challenge page")
    if baseline.looks_blocked:
        return EvidenceVerdict("refuted", "baseline response looks like WAF/bot-challenge page")

    # Guard: same response = no differential
    if baseline.status == test.status and baseline.body_hash == test.body_hash:
        return EvidenceVerdict("refuted", "no observable difference between baseline and test")

    # Guard: catch-all 200s (both return 200 but bodies differ only in timestamps/nonces)
    if baseline.status == 200 and test.status == 200:
        # ponytail: crude catch-all detection. If both are 200 and bodies are >90% similar
        # by length, flag as suspected not confirmed. Add Jaccard similarity when needed.
        len_ratio = min(len(baseline.response_body), len(test.response_body)) / max(len(baseline.response_body), len(test.response_body), 1)
        if len_ratio > 0.95 and baseline.body_hash != test.body_hash:
            # Bodies are very similar length but different — could be timestamp noise
            # Without replay, we can't be sure
            if not replay_fn:
                return EvidenceVerdict("suspected",
                    "both 200 with similar-length bodies; replay needed to confirm differential is stable")

    # If no replay function, best we can say is "suspected"
    if not replay_fn:
        status_diff = baseline.status != test.status
        reason = (f"differential: baseline={baseline.status} test={test.status}"
                  if status_diff else
                  f"differential: same status={test.status} but different body")
        return EvidenceVerdict("suspected", reason)

    # -- Full 3-step protocol (VERDICT-style) --

    # Step 1: Negative control — replay the baseline request
    try:
        neg = replay_fn(baseline.method, baseline.url,
                        baseline.request_headers, baseline.request_body)
    except Exception as e:
        return EvidenceVerdict("suspected", f"negative control replay failed: {e}")

    # Negative control should match baseline (same status)
    if neg.status != baseline.status:
        return EvidenceVerdict("suspected",
            f"negative control unstable: original={baseline.status} replay={neg.status}")

    # Step 2: Positive replay 1
    try:
        pos1 = replay_fn(test.method, test.url,
                         test.request_headers, test.request_body)
    except Exception as e:
        return EvidenceVerdict("suspected", f"positive replay 1 failed: {e}")

    if pos1.status != test.status:
        return EvidenceVerdict("suspected",
            f"positive replay 1 status mismatch: original={test.status} replay={pos1.status}")

    # Step 3: Positive replay 2 (stability check)
    try:
        pos2 = replay_fn(test.method, test.url,
                         test.request_headers, test.request_body)
    except Exception as e:
        return EvidenceVerdict("suspected", f"positive replay 2 failed: {e}")

    if pos2.status != test.status:
        return EvidenceVerdict("refuted",
            f"flaky: replay 2 status {pos2.status} != original {test.status}")

    # All three steps passed
    return EvidenceVerdict(
        "confirmed",
        f"negative control={neg.status} (matches baseline={baseline.status}), "
        f"2 stable positive replays={pos1.status}",
        negative_control=neg,
        replay_1=pos1,
        replay_2=pos2,
    )
