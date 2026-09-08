#!/usr/bin/env python3
"""
Vexor Report Generator

Generates professional penetration test reports in multiple formats:
- Markdown (MD) - Full detailed report
- JSON - Machine-readable format
- HTML - Web viewable report
- Executive Summary - High-level overview

Similar to ***REMOVED*** reporting with:
- Vulnerability details with severity
- Proof of Concept (PoC) code
- Exploit examples
- Remediation recommendations
- CVSS scoring
- CWE/OWASP mappings
"""

import os
import json
from pathlib import Path
from datetime import datetime
from typing import Optional, List, Dict, Any
from dataclasses import dataclass, field, asdict
from enum import Enum


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class VulnerabilityPoC:
    """Proof of Concept for a vulnerability."""
    description: str
    request: str  # Raw HTTP request
    response: Optional[str] = None  # Response snippet
    curl_command: Optional[str] = None
    script: Optional[str] = None  # Python/bash exploit script
    notes: Optional[str] = None


@dataclass
class Vulnerability:
    """Detailed vulnerability finding."""
    id: str
    title: str
    severity: Severity
    description: str
    target: str
    endpoint: Optional[str] = None
    parameter: Optional[str] = None
    
    # Classification
    cwe_id: Optional[str] = None
    cwe_name: Optional[str] = None
    owasp_category: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    
    # Evidence
    poc: Optional[VulnerabilityPoC] = None
    baseline_request: Optional[str] = None
    baseline_response: Optional[str] = None
    exploit_request: Optional[str] = None
    exploit_response: Optional[str] = None
    
    # Impact & Remediation
    impact: Optional[str] = None
    remediation: Optional[str] = None
    references: List[str] = field(default_factory=list)
    
    # Metadata
    discovered_at: str = field(default_factory=lambda: datetime.now().isoformat())
    discovered_by: str = "vexor"
    verified: bool = False
    false_positive: bool = False
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        d = asdict(self)
        d['severity'] = self.severity.value
        return d


@dataclass
class ReconData:
    """Reconnaissance data collected."""
    dns_records: Dict[str, List[str]] = field(default_factory=dict)
    subdomains: List[str] = field(default_factory=list)
    open_ports: List[Dict[str, Any]] = field(default_factory=list)
    technologies: List[str] = field(default_factory=list)
    endpoints: List[str] = field(default_factory=list)
    js_files: List[str] = field(default_factory=list)
    secrets_found: List[Dict[str, str]] = field(default_factory=list)
    certificates: List[Dict[str, Any]] = field(default_factory=list)


@dataclass 
class PentestReport:
    """Complete penetration test report."""
    # Metadata
    report_id: str
    title: str
    target: str
    scope: List[str]
    
    # Timing
    start_time: str
    end_time: Optional[str] = None
    duration_seconds: Optional[float] = None
    
    # Executive Summary
    executive_summary: Optional[str] = None
    
    # Findings
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    
    # Recon Data
    recon: ReconData = field(default_factory=ReconData)
    
    # Statistics
    total_requests: int = 0
    total_tools_executed: int = 0
    
    # Agent details
    agents_used: List[Dict[str, Any]] = field(default_factory=list)
    
    def get_severity_counts(self) -> Dict[str, int]:
        """Get count of vulnerabilities by severity."""
        counts = {s.value: 0 for s in Severity}
        for v in self.vulnerabilities:
            counts[v.severity.value] += 1
        return counts
    
    def get_risk_score(self) -> str:
        """Calculate overall risk score."""
        counts = self.get_severity_counts()
        if counts['critical'] > 0:
            return "CRITICAL"
        elif counts['high'] > 0:
            return "HIGH"
        elif counts['medium'] > 0:
            return "MEDIUM"
        elif counts['low'] > 0:
            return "LOW"
        return "INFO"


class ReportGenerator:
    """Generates reports in various formats."""
    
    # CWE mappings for common vulnerabilities
    CWE_MAPPINGS = {
        "sql_injection": ("CWE-89", "SQL Injection"),
        "xss": ("CWE-79", "Cross-site Scripting"),
        "xss_reflected": ("CWE-79", "Reflected Cross-site Scripting"),
        "xss_stored": ("CWE-79", "Stored Cross-site Scripting"),
        "idor": ("CWE-639", "Insecure Direct Object Reference"),
        "ssrf": ("CWE-918", "Server-Side Request Forgery"),
        "rce": ("CWE-78", "OS Command Injection"),
        "lfi": ("CWE-98", "Local File Inclusion"),
        "rfi": ("CWE-98", "Remote File Inclusion"),
        "path_traversal": ("CWE-22", "Path Traversal"),
        "auth_bypass": ("CWE-287", "Authentication Bypass"),
        "broken_auth": ("CWE-287", "Broken Authentication"),
        "sensitive_data": ("CWE-200", "Sensitive Data Exposure"),
        "hardcoded_secret": ("CWE-798", "Hardcoded Credentials"),
        "api_key_exposure": ("CWE-312", "Cleartext Storage of Sensitive Information"),
        "csrf": ("CWE-352", "Cross-Site Request Forgery"),
        "open_redirect": ("CWE-601", "Open Redirect"),
        "xxe": ("CWE-611", "XML External Entity"),
        "ssti": ("CWE-1336", "Server-Side Template Injection"),
        "deserialization": ("CWE-502", "Unsafe Deserialization"),
        "jwt_none": ("CWE-327", "JWT None Algorithm"),
        "jwt_weak": ("CWE-326", "JWT Weak Secret"),
        "cors_misconfiguration": ("CWE-942", "CORS Misconfiguration"),
        "security_misconfiguration": ("CWE-16", "Security Misconfiguration"),
        "missing_headers": ("CWE-693", "Missing Security Headers"),
    }
    
    # OWASP Top 10 2021 mappings
    OWASP_MAPPINGS = {
        "sql_injection": "A03:2021 - Injection",
        "xss": "A03:2021 - Injection",
        "rce": "A03:2021 - Injection",
        "xxe": "A03:2021 - Injection",
        "ssti": "A03:2021 - Injection",
        "idor": "A01:2021 - Broken Access Control",
        "path_traversal": "A01:2021 - Broken Access Control",
        "auth_bypass": "A07:2021 - Identification and Authentication Failures",
        "broken_auth": "A07:2021 - Identification and Authentication Failures",
        "jwt_none": "A07:2021 - Identification and Authentication Failures",
        "jwt_weak": "A02:2021 - Cryptographic Failures",
        "sensitive_data": "A02:2021 - Cryptographic Failures",
        "hardcoded_secret": "A02:2021 - Cryptographic Failures",
        "api_key_exposure": "A02:2021 - Cryptographic Failures",
        "ssrf": "A10:2021 - Server-Side Request Forgery",
        "security_misconfiguration": "A05:2021 - Security Misconfiguration",
        "cors_misconfiguration": "A05:2021 - Security Misconfiguration",
        "missing_headers": "A05:2021 - Security Misconfiguration",
        "deserialization": "A08:2021 - Software and Data Integrity Failures",
    }
    
    # Severity to CVSS base score mapping
    SEVERITY_CVSS = {
        Severity.CRITICAL: (9.0, 10.0),
        Severity.HIGH: (7.0, 8.9),
        Severity.MEDIUM: (4.0, 6.9),
        Severity.LOW: (0.1, 3.9),
        Severity.INFO: (0.0, 0.0),
    }
    
    # Remediation templates
    REMEDIATION_TEMPLATES = {
        "sql_injection": """
**Remediation:**
1. Use parameterized queries (prepared statements) for all database operations
2. Implement input validation using allowlists
3. Apply least privilege principle to database accounts
4. Enable WAF rules for SQL injection protection
5. Regular security testing and code review

**Example (Python):**
```python
# Vulnerable
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")

# Secure
cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
```
""",
        "xss": """
**Remediation:**
1. Encode output data based on context (HTML, JavaScript, URL, CSS)
2. Implement Content Security Policy (CSP) headers
3. Use HTTPOnly and Secure flags for cookies
4. Validate and sanitize all user input
5. Use modern frameworks with built-in XSS protection

**Example:**
```python
# Use proper escaping
from markupsafe import escape
safe_output = escape(user_input)
```
""",
        "idor": """
**Remediation:**
1. Implement proper authorization checks for every request
2. Use indirect references (UUIDs) instead of sequential IDs
3. Verify user owns/has access to requested resources
4. Log and monitor access patterns for anomalies
5. Implement rate limiting

**Example:**
```python
# Always verify ownership
def get_document(doc_id, user):
    doc = Document.get(doc_id)
    if doc.owner_id != user.id and not user.is_admin:
        raise PermissionDenied()
    return doc
```
""",
        "ssrf": """
**Remediation:**
1. Implement URL allowlisting for external requests
2. Block requests to internal/private IP ranges
3. Disable unnecessary URL schemes (file://, gopher://, etc.)
4. Use a dedicated egress proxy for external requests
5. Validate and sanitize URL inputs

**Example:**
```python
import ipaddress

def is_safe_url(url):
    parsed = urlparse(url)
    try:
        ip = ipaddress.ip_address(parsed.hostname)
        return ip.is_global  # Block private IPs
    except ValueError:
        return parsed.hostname not in BLOCKED_HOSTS
```
""",
        "hardcoded_secret": """
**Remediation:**
1. Remove hardcoded secrets from source code immediately
2. Rotate all exposed credentials
3. Use environment variables or secret management systems
4. Implement pre-commit hooks to detect secrets
5. Regular secret scanning in CI/CD pipeline

**Tools:**
- AWS Secrets Manager, HashiCorp Vault
- git-secrets, truffleHog, gitleaks
""",
    }
    
    def __init__(self, output_dir: Optional[Path] = None):
        self.output_dir = output_dir or Path.home() / ".vexor" / "reports"
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def create_report(
        self,
        target: str,
        vulnerabilities: List[Dict[str, Any]],
        recon_data: Optional[Dict[str, Any]] = None,
        agents_data: Optional[List[Dict[str, Any]]] = None,
        session_data: Optional[Dict[str, Any]] = None
    ) -> PentestReport:
        """Create a PentestReport from raw data."""
        import uuid
        
        report = PentestReport(
            report_id=str(uuid.uuid4())[:8],
            title=f"Penetration Test Report - {target}",
            target=target,
            scope=[target],
            start_time=datetime.now().isoformat(),
        )
        
        # Convert vulnerabilities
        for v in vulnerabilities:
            vuln = self._convert_vulnerability(v)
            report.vulnerabilities.append(vuln)
        
        # Add recon data
        if recon_data:
            report.recon = ReconData(
                dns_records=recon_data.get("dns_records", {}),
                subdomains=recon_data.get("subdomains", []),
                open_ports=recon_data.get("open_ports", []),
                technologies=recon_data.get("technologies", []),
                endpoints=recon_data.get("endpoints", []),
                js_files=recon_data.get("js_files", []),
                secrets_found=recon_data.get("secrets_found", []),
            )
        
        # Add agent data
        if agents_data:
            report.agents_used = agents_data
        
        # Generate executive summary
        report.executive_summary = self._generate_executive_summary(report)
        
        return report
    
    def _convert_vulnerability(self, raw: Dict[str, Any]) -> Vulnerability:
        """Convert raw vulnerability dict to Vulnerability object."""
        import uuid
        
        # Determine severity
        sev_str = raw.get("severity", "medium").lower()
        severity = Severity(sev_str) if sev_str in [s.value for s in Severity] else Severity.MEDIUM
        
        # Get CWE mapping
        vuln_type = raw.get("type", "").lower().replace(" ", "_").replace("-", "_")
        cwe_id, cwe_name = self.CWE_MAPPINGS.get(vuln_type, (None, None))
        owasp = self.OWASP_MAPPINGS.get(vuln_type)
        
        # Create PoC if evidence exists
        poc = None
        if raw.get("exploit_request") or raw.get("poc"):
            poc = VulnerabilityPoC(
                description=raw.get("poc_description", "Proof of Concept"),
                request=raw.get("exploit_request", raw.get("poc", "")),
                response=raw.get("exploit_response"),
                curl_command=raw.get("curl_command"),
                script=raw.get("exploit_script"),
            )
        
        # Get remediation
        remediation = raw.get("remediation")
        if not remediation and vuln_type in self.REMEDIATION_TEMPLATES:
            remediation = self.REMEDIATION_TEMPLATES[vuln_type]
        
        return Vulnerability(
            id=raw.get("id", str(uuid.uuid4())[:8]),
            title=raw.get("title", "Unknown Vulnerability"),
            severity=severity,
            description=raw.get("description", ""),
            target=raw.get("target", ""),
            endpoint=raw.get("endpoint") or raw.get("url"),
            parameter=raw.get("parameter"),
            cwe_id=cwe_id,
            cwe_name=cwe_name,
            owasp_category=owasp,
            cvss_score=raw.get("cvss_score"),
            cvss_vector=raw.get("cvss_vector"),
            poc=poc,
            baseline_request=raw.get("baseline_request"),
            baseline_response=raw.get("baseline_response"),
            exploit_request=raw.get("exploit_request"),
            exploit_response=raw.get("exploit_response"),
            impact=raw.get("impact"),
            remediation=remediation,
            references=raw.get("references", []),
            verified=raw.get("verified", False),
        )
    
    def _generate_executive_summary(self, report: PentestReport) -> str:
        """Generate executive summary."""
        counts = report.get_severity_counts()
        risk = report.get_risk_score()
        
        total_vulns = sum(counts.values())
        
        summary = f"""
A penetration test was conducted against **{report.target}** to identify security vulnerabilities.

**Overall Risk Level: {risk}**

**Findings Summary:**
- Critical: {counts['critical']}
- High: {counts['high']}
- Medium: {counts['medium']}
- Low: {counts['low']}
- Informational: {counts['info']}

**Total Vulnerabilities: {total_vulns}**
"""
        
        if counts['critical'] > 0 or counts['high'] > 0:
            summary += """
**Immediate Action Required:** Critical and/or High severity vulnerabilities were identified that require immediate remediation.
"""
        
        return summary.strip()
    
    def generate_markdown(self, report: PentestReport) -> str:
        """Generate detailed Markdown report."""
        md = []
        
        # Header
        md.append(f"# {report.title}")
        md.append("")
        md.append(f"**Report ID:** {report.report_id}")
        md.append(f"**Target:** {report.target}")
        md.append(f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M')}")
        md.append(f"**Generated by:** Vexor Security Platform")
        md.append("")
        
        # Table of Contents
        md.append("## Table of Contents")
        md.append("")
        md.append("1. [Executive Summary](#executive-summary)")
        md.append("2. [Findings Overview](#findings-overview)")
        md.append("3. [Detailed Findings](#detailed-findings)")
        md.append("4. [Reconnaissance Data](#reconnaissance-data)")
        md.append("5. [Methodology](#methodology)")
        md.append("6. [Appendix](#appendix)")
        md.append("")
        
        # Executive Summary
        md.append("## Executive Summary")
        md.append("")
        md.append(report.executive_summary or "No summary available.")
        md.append("")
        
        # Findings Overview
        md.append("## Findings Overview")
        md.append("")
        counts = report.get_severity_counts()
        md.append("| Severity | Count |")
        md.append("|----------|-------|")
        md.append(f"| 🔴 Critical | {counts['critical']} |")
        md.append(f"| 🟠 High | {counts['high']} |")
        md.append(f"| 🟡 Medium | {counts['medium']} |")
        md.append(f"| 🟢 Low | {counts['low']} |")
        md.append(f"| 🔵 Info | {counts['info']} |")
        md.append("")
        
        # Findings Summary Table
        if report.vulnerabilities:
            md.append("### Findings Summary")
            md.append("")
            md.append("| ID | Title | Severity | Endpoint |")
            md.append("|----|-------|----------|----------|")
            for v in sorted(report.vulnerabilities, key=lambda x: ['critical', 'high', 'medium', 'low', 'info'].index(x.severity.value)):
                sev_icon = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢', 'info': '🔵'}[v.severity.value]
                md.append(f"| {v.id} | {v.title} | {sev_icon} {v.severity.value.upper()} | {v.endpoint or 'N/A'} |")
            md.append("")
        
        # Detailed Findings
        md.append("## Detailed Findings")
        md.append("")
        
        for i, v in enumerate(report.vulnerabilities, 1):
            md.append(f"### {i}. {v.title}")
            md.append("")
            
            # Severity badge
            sev_color = {'critical': 'red', 'high': 'orange', 'medium': 'yellow', 'low': 'green', 'info': 'blue'}[v.severity.value]
            md.append(f"**Severity:** `{v.severity.value.upper()}`")
            md.append("")
            
            # Classification
            if v.cwe_id or v.owasp_category:
                md.append("**Classification:**")
                if v.cwe_id:
                    md.append(f"- CWE: [{v.cwe_id}](https://cwe.mitre.org/data/definitions/{v.cwe_id.split('-')[1]}.html) - {v.cwe_name}")
                if v.owasp_category:
                    md.append(f"- OWASP: {v.owasp_category}")
                if v.cvss_score:
                    md.append(f"- CVSS Score: {v.cvss_score}")
                md.append("")
            
            # Details
            md.append("**Target:** " + (v.endpoint or v.target))
            if v.parameter:
                md.append(f"**Parameter:** `{v.parameter}`")
            md.append("")
            
            # Description
            md.append("**Description:**")
            md.append("")
            md.append(v.description)
            md.append("")
            
            # Impact
            if v.impact:
                md.append("**Impact:**")
                md.append("")
                md.append(v.impact)
                md.append("")
            
            # Proof of Concept
            if v.poc or v.exploit_request:
                md.append("#### Proof of Concept")
                md.append("")
                
                if v.baseline_request:
                    md.append("**Baseline Request:**")
                    md.append("```http")
                    md.append(v.baseline_request)
                    md.append("```")
                    md.append("")
                
                if v.exploit_request or (v.poc and v.poc.request):
                    md.append("**Exploit Request:**")
                    md.append("```http")
                    md.append(v.exploit_request or v.poc.request)
                    md.append("```")
                    md.append("")
                
                if v.exploit_response or (v.poc and v.poc.response):
                    md.append("**Response (snippet):**")
                    md.append("```")
                    resp = v.exploit_response or v.poc.response
                    md.append(resp[:1000] if resp else "N/A")
                    md.append("```")
                    md.append("")
                
                if v.poc and v.poc.curl_command:
                    md.append("**cURL Command:**")
                    md.append("```bash")
                    md.append(v.poc.curl_command)
                    md.append("```")
                    md.append("")
                
                if v.poc and v.poc.script:
                    md.append("**Exploit Script:**")
                    md.append("```python")
                    md.append(v.poc.script)
                    md.append("```")
                    md.append("")
            
            # Remediation
            if v.remediation:
                md.append("#### Remediation")
                md.append("")
                md.append(v.remediation)
                md.append("")
            
            # References
            if v.references:
                md.append("#### References")
                md.append("")
                for ref in v.references:
                    md.append(f"- {ref}")
                md.append("")
            
            md.append("---")
            md.append("")
        
        # Reconnaissance Data
        md.append("## Reconnaissance Data")
        md.append("")
        
        if report.recon.subdomains:
            md.append("### Subdomains Discovered")
            md.append("")
            md.append(f"**Total:** {len(report.recon.subdomains)}")
            md.append("")
            md.append("```")
            for sub in report.recon.subdomains[:50]:
                md.append(sub)
            if len(report.recon.subdomains) > 50:
                md.append(f"... and {len(report.recon.subdomains) - 50} more")
            md.append("```")
            md.append("")
        
        if report.recon.open_ports:
            md.append("### Open Ports")
            md.append("")
            md.append("| Port | Service | Version |")
            md.append("|------|---------|---------|")
            for port in report.recon.open_ports:
                md.append(f"| {port.get('port', 'N/A')} | {port.get('service', 'N/A')} | {port.get('version', 'N/A')} |")
            md.append("")
        
        if report.recon.technologies:
            md.append("### Technologies Detected")
            md.append("")
            for tech in report.recon.technologies:
                md.append(f"- {tech}")
            md.append("")
        
        if report.recon.secrets_found:
            md.append("### Secrets/API Keys Found")
            md.append("")
            md.append("⚠️ **WARNING: Sensitive data discovered**")
            md.append("")
            md.append("| Type | Location | Sample |")
            md.append("|------|----------|--------|")
            for secret in report.recon.secrets_found:
                sample = secret.get('value', '')[:20] + '...' if len(secret.get('value', '')) > 20 else secret.get('value', '')
                md.append(f"| {secret.get('type', 'Unknown')} | {secret.get('file', 'N/A')} | `{sample}` |")
            md.append("")
        
        if report.recon.js_files:
            md.append("### JavaScript Files Analyzed")
            md.append("")
            md.append(f"**Total:** {len(report.recon.js_files)}")
            md.append("")
            for js in report.recon.js_files[:20]:
                md.append(f"- {js}")
            md.append("")
        
        # Methodology
        md.append("## Methodology")
        md.append("")
        md.append("""
The penetration test was conducted using the following methodology:

1. **Reconnaissance**
   - DNS enumeration and subdomain discovery
   - Port scanning and service detection
   - Technology fingerprinting
   - JavaScript file analysis for secrets

2. **Vulnerability Assessment**
   - Automated scanning with Nuclei, Nikto
   - Manual testing for business logic flaws
   - Authentication and authorization testing
   - Input validation testing (SQLi, XSS, etc.)

3. **Exploitation**
   - Proof of concept development
   - Impact assessment
   - 3-Gate verification (Baseline → Exploit → Diff)

4. **Reporting**
   - Vulnerability documentation with PoCs
   - Remediation recommendations
   - Risk scoring and prioritization
""")
        md.append("")
        
        # Appendix
        md.append("## Appendix")
        md.append("")
        
        if report.agents_used:
            md.append("### Agents Used")
            md.append("")
            md.append("| Agent | Status | Iterations | Duration |")
            md.append("|-------|--------|------------|----------|")
            for agent in report.agents_used:
                md.append(f"| {agent.get('name', 'N/A')} | {agent.get('status', 'N/A')} | {agent.get('iterations', 'N/A')} | {agent.get('duration', 'N/A')}s |")
            md.append("")
        
        md.append("### Tools Used")
        md.append("")
        md.append("- Vexor Security Platform")
        md.append("- nmap - Port scanning")
        md.append("- subfinder - Subdomain enumeration")
        md.append("- nuclei - Vulnerability scanning")
        md.append("- Custom scripts for specific tests")
        md.append("")
        
        md.append("---")
        md.append("")
        md.append(f"*Report generated by Vexor Security Platform on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*")
        
        return "\n".join(md)
    
    def generate_json(self, report: PentestReport) -> str:
        """Generate JSON report."""
        data = {
            "report_id": report.report_id,
            "title": report.title,
            "target": report.target,
            "scope": report.scope,
            "start_time": report.start_time,
            "end_time": report.end_time,
            "executive_summary": report.executive_summary,
            "risk_level": report.get_risk_score(),
            "severity_counts": report.get_severity_counts(),
            "vulnerabilities": [v.to_dict() for v in report.vulnerabilities],
            "recon": asdict(report.recon),
            "agents_used": report.agents_used,
            "generated_at": datetime.now().isoformat(),
        }
        return json.dumps(data, indent=2, default=str)
    
    def generate_html(self, report: PentestReport) -> str:
        """Generate HTML report."""
        md_content = self.generate_markdown(report)
        
        # Simple HTML wrapper with styling
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>{report.title}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 1200px; margin: 0 auto; padding: 20px; background: #1a1a2e; color: #eee; }}
        h1, h2, h3 {{ color: #00d4ff; }}
        h1 {{ border-bottom: 2px solid #00d4ff; padding-bottom: 10px; }}
        code {{ background: #2a2a4e; padding: 2px 6px; border-radius: 3px; font-family: 'Fira Code', monospace; }}
        pre {{ background: #2a2a4e; padding: 15px; border-radius: 5px; overflow-x: auto; border-left: 3px solid #00d4ff; }}
        table {{ border-collapse: collapse; width: 100%; margin: 20px 0; }}
        th, td {{ border: 1px solid #444; padding: 10px; text-align: left; }}
        th {{ background: #2a2a4e; color: #00d4ff; }}
        tr:nth-child(even) {{ background: #1e1e3e; }}
        .critical {{ color: #ff4444; font-weight: bold; }}
        .high {{ color: #ff8800; font-weight: bold; }}
        .medium {{ color: #ffcc00; }}
        .low {{ color: #44ff44; }}
        hr {{ border: none; border-top: 1px solid #444; margin: 30px 0; }}
        a {{ color: #00d4ff; }}
    </style>
</head>
<body>
<pre style="background:none;border:none;">
{md_content}
</pre>
</body>
</html>"""
        return html
    
    def save_report(
        self,
        report: PentestReport,
        formats: List[str] = None,
        filename_prefix: Optional[str] = None
    ) -> Dict[str, Path]:
        """Save report in specified formats."""
        formats = formats or ["md", "json"]
        prefix = filename_prefix or f"vexor_report_{report.target.replace('.', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        
        saved = {}
        
        if "md" in formats:
            path = self.output_dir / f"{prefix}.md"
            path.write_text(self.generate_markdown(report))
            saved["md"] = path
        
        if "json" in formats:
            path = self.output_dir / f"{prefix}.json"
            path.write_text(self.generate_json(report))
            saved["json"] = path
        
        if "html" in formats:
            path = self.output_dir / f"{prefix}.html"
            path.write_text(self.generate_html(report))
            saved["html"] = path
        
        return saved


def format_findings_markdown(confirmed, candidates, dismissed):
    """Format MVP candidate findings into markdown sections."""
    lines = []
    if confirmed:
        lines.append("\n## Confirmed Findings\n")
        for f in confirmed:
            lines.append(f"### [{f['severity'].upper()}] {f['title']}")
            lines.append(f"- **Endpoint:** {f['endpoint']}")
            lines.append(f"- **Attack Vector:** {f['attack_vector']}")
            lines.append(f"- **Observable Difference:** {f['observable_difference']}")
            lines.append(f"- **Baseline Receipt:** {f['baseline_receipt_id']}")
            lines.append(f"- **Test Receipt:** {f['test_receipt_id']}")
            lines.append("")
    if candidates:
        lines.append("\n## Candidate Findings (Pending Review)\n")
        for f in candidates:
            lines.append(f"- **[{f['severity'].upper()}]** {f['title']} — {f['endpoint']}")
        lines.append("")
    if dismissed:
        lines.append("\n## Dismissed Findings\n")
        for f in dismissed:
            lines.append(f"- ~~{f['title']}~~ — {f.get('dismiss_reason', 'no reason')}")
        lines.append("")
    return "\n".join(lines)


# Tool function for use in Vexor
def generate_report_tool(session, target: str, formats: List[str] = None,
                         finding_store=None, budget=None, credential_store=None) -> Dict[str, Any]:
    """Generate report from session data."""
    generator = ReportGenerator()
    
    # Collect vulnerabilities from session
    vulnerabilities = []
    if hasattr(session, 'get_vulnerabilities'):
        for v in session.get_vulnerabilities():
            vulnerabilities.append({
                "id": v.id if hasattr(v, 'id') else str(len(vulnerabilities)),
                "title": v.title,
                "severity": v.severity,
                "description": v.description,
                "target": target,
                "endpoint": getattr(v, 'endpoint', None),
                "parameter": getattr(v, 'parameter', None),
                "type": getattr(v, 'vuln_type', None),
                "poc": getattr(v, 'poc', None),
                "exploit_request": getattr(v, 'exploit_request', None),
                "exploit_response": getattr(v, 'exploit_response', None),
                "baseline_request": getattr(v, 'baseline_request', None),
                "baseline_response": getattr(v, 'baseline_response', None),
            })
    
    # Collect recon data from memory
    recon_data = {}
    if hasattr(session, 'memory_read'):
        try:
            # Try to read various recon data
            for key in ['subdomains', 'dns_records', 'open_ports', 'technologies', 'js_files', 'secrets']:
                try:
                    data = session.memory_read(key)
                    if data:
                        recon_data[key] = json.loads(data) if isinstance(data, str) else data
                except:
                    pass
        except:
            pass
    
    # Collect findings from FindingStore (MVP candidate workflow)
    confirmed_data = []
    candidate_data = []
    dismissed_data = []
    if finding_store:
        try:
            from findings import FindingStatus
        except ImportError:
            from vexor.findings import FindingStatus

        for f in finding_store.list_by_status(FindingStatus.CONFIRMED):
            confirmed_data.append({
                "id": f.id, "title": f.title, "severity": f.severity_estimate,
                "endpoint": f.endpoint, "attack_vector": f.attack_vector,
                "observable_difference": f.observable_difference,
                "baseline_receipt_id": f.baseline_receipt_id,
                "test_receipt_id": f.test_receipt_id,
            })
        for f in finding_store.list_by_status(FindingStatus.CANDIDATE):
            candidate_data.append({
                "id": f.id, "title": f.title, "severity": f.severity_estimate,
                "endpoint": f.endpoint, "observable_difference": f.observable_difference,
            })
        for f in finding_store.list_by_status(FindingStatus.DISMISSED):
            dismissed_data.append({
                "id": f.id, "title": f.title, "dismiss_reason": f.dismiss_reason,
            })

    # Create report
    report = generator.create_report(
        target=target,
        vulnerabilities=vulnerabilities,
        recon_data=recon_data
    )
    
    # Save report
    saved = generator.save_report(report, formats or ["md", "json", "html"])

    # Append findings section to markdown report if present
    if (confirmed_data or candidate_data or dismissed_data) and "md" in saved:
        md_path = Path(saved["md"])
        md_path.write_text(
            md_path.read_text() + format_findings_markdown(confirmed_data, candidate_data, dismissed_data)
        )

    # Redact secrets from report content
    if credential_store:
        try:
            from credentials import redact_secrets
        except ImportError:
            from vexor.credentials import redact_secrets
        for fmt, path in saved.items():
            p = Path(path)
            content = p.read_text()
            redacted = redact_secrets(content, credential_store)
            if redacted != content:
                p.write_text(redacted)

    budget_summary = budget.summary if budget else None

    return {
        "status": "success",
        "report_id": report.report_id,
        "files": {fmt: str(path) for fmt, path in saved.items()},
        "summary": {
            "target": target,
            "vulnerabilities": len(vulnerabilities),
            "confirmed_findings": len(confirmed_data),
            "candidate_findings": len(candidate_data),
            "dismissed_findings": len(dismissed_data),
            "risk_level": report.get_risk_score(),
            "severity_counts": report.get_severity_counts(),
            "budget": budget_summary,
        }
    }


if __name__ == "__main__":
    # Test report generation
    generator = ReportGenerator()
    
    # Sample vulnerability
    test_vulns = [
        {
            "title": "SQL Injection in Login Form",
            "severity": "critical",
            "type": "sql_injection",
            "description": "The login form is vulnerable to SQL injection via the username parameter.",
            "target": "example.com",
            "endpoint": "https://example.com/api/login",
            "parameter": "username",
            "exploit_request": "POST /api/login HTTP/1.1\nHost: example.com\nContent-Type: application/json\n\n{\"username\": \"admin' OR '1'='1\", \"password\": \"x\"}",
            "exploit_response": "HTTP/1.1 200 OK\n\n{\"status\": \"success\", \"token\": \"eyJ...\"}",
            "impact": "An attacker can bypass authentication and gain unauthorized access to any account.",
        },
        {
            "title": "Hardcoded API Key in JavaScript",
            "severity": "high",
            "type": "hardcoded_secret",
            "description": "A Stripe API key was found hardcoded in the main.js file.",
            "target": "example.com",
            "endpoint": "https://example.com/static/main.js",
            "exploit_request": "GET /static/main.js HTTP/1.1\nHost: example.com",
            "impact": "Exposed API key could be used to access payment processing functionality.",
        }
    ]
    
    report = generator.create_report(
        target="example.com",
        vulnerabilities=test_vulns,
        recon_data={
            "subdomains": ["api.example.com", "admin.example.com", "dev.example.com"],
            "open_ports": [{"port": 80, "service": "http"}, {"port": 443, "service": "https"}],
            "technologies": ["nginx/1.18", "React", "Node.js"],
        }
    )
    
    # Generate and print markdown
    md = generator.generate_markdown(report)
    print(md)
    
    # Save reports
    saved = generator.save_report(report, ["md", "json", "html"])
    print(f"\nReports saved to: {saved}")
