"""Exact host allowlisting for authorized assessment traffic."""

from dataclasses import dataclass
from typing import Iterable, Optional
from urllib.parse import urlparse


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    host: Optional[str] = None
    reason: Optional[str] = None


class ScopePolicy:
    """Allow exact hosts and, when enabled, their DNS subdomains."""

    def __init__(
        self,
        allowed_hosts: Iterable[str],
        allow_subdomains: bool = False,
        excluded_hosts: Iterable[str] = (),
    ):
        self.allowed_hosts = frozenset(self._normalize_host(host) for host in allowed_hosts)
        self.excluded_hosts = frozenset(self._normalize_host(host) for host in excluded_hosts)
        self.allow_subdomains = allow_subdomains

    @classmethod
    def from_config(cls, config: dict) -> "ScopePolicy":
        engagement = config.get("engagement", config)
        return cls(
            engagement.get("allowed_hosts", ()),
            engagement.get("allow_subdomains", False),
            engagement.get("excluded_hosts", ()),
        )

    def validate_url(self, url: str) -> ScopeDecision:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            return ScopeDecision(False, reason="URL scheme must be http or https")
        if not parsed.hostname:
            return ScopeDecision(False, reason="URL must include a hostname")
        return self.validate_host(parsed.hostname)

    def validate_redirect(self, _source_url: str, destination_url: str) -> ScopeDecision:
        # ponytail: source_url reserved for cross-origin tracking
        return self.validate_url(destination_url)

    def validate_host(self, host: str) -> ScopeDecision:
        normalized = self._normalize_host(host)
        if normalized in self.excluded_hosts:
            return ScopeDecision(False, normalized, "host is explicitly excluded")
        if normalized in self.allowed_hosts:
            return ScopeDecision(True, normalized)
        if self.allow_subdomains and any(
            normalized.endswith("." + allowed) for allowed in self.allowed_hosts
        ):
            return ScopeDecision(True, normalized)
        return ScopeDecision(False, normalized, "host is not in engagement scope")

    @staticmethod
    def _normalize_host(host: str) -> str:
        return host.strip().rstrip(".").lower()
