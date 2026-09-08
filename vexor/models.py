"""
Shared data models and constants.

ponytail: single source of truth for types repeated across modules.
"""

import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Union


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER = {severity.value: index for index, severity in enumerate(Severity)}


def severity_key(severity: Union[str, Severity]) -> int:
    """Sort key for severity strings. Unknown severities sort last."""
    value = severity.value if isinstance(severity, Severity) else severity
    return SEVERITY_ORDER.get(value.lower(), 99)


def generate_slug(n: int = 6) -> str:
    """Generate a short URL-safe random slug."""
    return secrets.token_urlsafe(n)


@dataclass
class VulnerabilityPoC:
    description: str = "Proof of Concept"
    request: str = ""
    response: Optional[str] = None
    curl_command: Optional[str] = None
    script: Optional[str] = None
    notes: Optional[str] = None


@dataclass
class Vulnerability:
    id: str
    session_id: str
    title: str
    severity: Severity
    description: str
    target: Optional[str] = None
    endpoint: Optional[str] = None
    parameter: Optional[str] = None
    attack_vector: Optional[str] = None
    cwe_id: Optional[str] = None
    cwe_name: Optional[str] = None
    owasp_category: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    poc: Optional[VulnerabilityPoC] = None
    baseline_request: Optional[str] = None
    baseline_response: Optional[str] = None
    exploit_request: Optional[str] = None
    exploit_response: Optional[str] = None
    impact: Optional[str] = None
    remediation: Optional[str] = None
    references: List[str] = field(default_factory=list)
    message_id: Optional[str] = None
    file: Optional[str] = None
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    steps_to_reproduce: Optional[str] = None
    status: str = "open"
    position: int = 0
    discovered_by: str = "vexor"
    verified: bool = False
    false_positive: bool = False
    time_created: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)
    time_updated: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)

    def __post_init__(self) -> None:
        if not isinstance(self.severity, Severity):
            self.severity = Severity(str(self.severity).lower())
        if isinstance(self.poc, dict):
            self.poc = VulnerabilityPoC(**self.poc)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


# CWE and OWASP mappings - single source of truth
# ponytail: merges skill_loader.VULN_TYPE_TO_CWE and reporter.CWE_MAPPINGS
CWE_MAP = {
    "sql_injection": {"cwe": "CWE-89", "name": "SQL Injection", "owasp": "A03:2021 - Injection"},
    "xss": {"cwe": "CWE-79", "name": "Cross-Site Scripting", "owasp": "A03:2021 - Injection"},
    "command_injection": {"cwe": "CWE-78", "name": "OS Command Injection", "owasp": "A03:2021 - Injection"},
    "path_traversal": {"cwe": "CWE-22", "name": "Path Traversal", "owasp": "A01:2021 - Broken Access Control"},
    "idor": {"cwe": "CWE-639", "name": "Insecure Direct Object Reference", "owasp": "A01:2021 - Broken Access Control"},
    "ssrf": {"cwe": "CWE-918", "name": "Server-Side Request Forgery", "owasp": "A10:2021 - SSRF"},
    "xxe": {"cwe": "CWE-611", "name": "XML External Entity", "owasp": "A05:2021 - Security Misconfiguration"},
    "csrf": {"cwe": "CWE-352", "name": "Cross-Site Request Forgery", "owasp": "A01:2021 - Broken Access Control"},
    "open_redirect": {"cwe": "CWE-601", "name": "Open Redirect", "owasp": "A01:2021 - Broken Access Control"},
    "authentication_bypass": {"cwe": "CWE-287", "name": "Improper Authentication", "owasp": "A07:2021 - Auth Failures"},
    "broken_authentication": {"cwe": "CWE-287", "name": "Improper Authentication", "owasp": "A07:2021 - Auth Failures"},
    "session_fixation": {"cwe": "CWE-384", "name": "Session Fixation", "owasp": "A07:2021 - Auth Failures"},
    "broken_access_control": {"cwe": "CWE-284", "name": "Improper Access Control", "owasp": "A01:2021 - Broken Access Control"},
    "privilege_escalation": {"cwe": "CWE-269", "name": "Improper Privilege Management", "owasp": "A01:2021 - Broken Access Control"},
    "mass_assignment": {"cwe": "CWE-915", "name": "Mass Assignment", "owasp": "A04:2021 - Insecure Design"},
    "insecure_deserialization": {"cwe": "CWE-502", "name": "Insecure Deserialization", "owasp": "A08:2021 - Software/Data Integrity"},
    "security_misconfiguration": {"cwe": "CWE-16", "name": "Security Misconfiguration", "owasp": "A05:2021 - Security Misconfiguration"},
    "sensitive_data_exposure": {"cwe": "CWE-200", "name": "Sensitive Data Exposure", "owasp": "A02:2021 - Cryptographic Failures"},
    "information_disclosure": {"cwe": "CWE-200", "name": "Information Disclosure", "owasp": "A01:2021 - Broken Access Control"},
    "file_upload": {"cwe": "CWE-434", "name": "Unrestricted Upload", "owasp": "A04:2021 - Insecure Design"},
    "business_logic": {"cwe": "CWE-840", "name": "Business Logic Error", "owasp": "A04:2021 - Insecure Design"},
    "race_condition": {"cwe": "CWE-362", "name": "Race Condition", "owasp": "A04:2021 - Insecure Design"},
    "ldap_injection": {"cwe": "CWE-90", "name": "LDAP Injection", "owasp": "A03:2021 - Injection"},
    "ssti": {"cwe": "CWE-1336", "name": "Server-Side Template Injection", "owasp": "A03:2021 - Injection"},
    "cors_misconfiguration": {"cwe": "CWE-942", "name": "CORS Misconfiguration", "owasp": "A05:2021 - Security Misconfiguration"},
    "jwt_vulnerability": {"cwe": "CWE-347", "name": "JWT Verification Failure", "owasp": "A07:2021 - Auth Failures"},
    "graphql_vulnerability": {"cwe": "CWE-200", "name": "GraphQL Information Disclosure", "owasp": "A01:2021 - Broken Access Control"},
    "websocket_vulnerability": {"cwe": "CWE-1385", "name": "WebSocket Security Flaw", "owasp": "A04:2021 - Insecure Design"},
    "api_abuse": {"cwe": "CWE-799", "name": "API Abuse", "owasp": "A04:2021 - Insecure Design"},
    "rate_limiting": {"cwe": "CWE-770", "name": "Missing Rate Limiting", "owasp": "A04:2021 - Insecure Design"},
    "header_injection": {"cwe": "CWE-113", "name": "HTTP Header Injection", "owasp": "A03:2021 - Injection"},
    "rce": {"cwe": "CWE-78", "name": "OS Command Injection", "owasp": "A03:2021 - Injection"},
    "hardcoded_secret": {"cwe": "CWE-798", "name": "Hardcoded Credentials", "owasp": "A02:2021 - Cryptographic Failures"},
    "api_key_exposure": {"cwe": "CWE-312", "name": "Cleartext Storage of Sensitive Information", "owasp": "A02:2021 - Cryptographic Failures"},
    "auth_bypass": {"cwe": "CWE-287", "name": "Authentication Bypass", "owasp": "A07:2021 - Auth Failures"},
    "broken_auth": {"cwe": "CWE-287", "name": "Broken Authentication", "owasp": "A07:2021 - Auth Failures"},
    "deserialization": {"cwe": "CWE-502", "name": "Unsafe Deserialization", "owasp": "A08:2021 - Software/Data Integrity"},
}


def cwe_for_type(vuln_type: str) -> str:
    """Get CWE ID for a vulnerability type string."""
    entry = CWE_MAP.get(vuln_type.lower().replace(" ", "_").replace("-", "_"))
    return entry["cwe"] if entry else ""
