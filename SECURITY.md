# Security Policy

Vexor is a penetration testing tool. It is designed to find vulnerabilities in
other systems. That makes security of Vexor itself especially important -- a
compromised security tool is a force multiplier for an attacker.

---

## Supported versions

| Version | Supported |
|---------|-----------|
| `main` (alpha) | Yes |

Vexor is in alpha. Only the latest `main` branch receives security fixes.

---

## Reporting a vulnerability

**Do not open a public issue for security vulnerabilities.**

Email **security@sha25x.com** with:

- Description of the vulnerability
- Steps to reproduce
- Impact assessment (what an attacker could do)
- Suggested fix, if you have one

You will receive an acknowledgment within 72 hours. We aim to release a fix
within 14 days of confirmed vulnerabilities, depending on severity.

If you do not receive a response within 72 hours, follow up or reach out via
GitHub Discussions (without disclosing details).

---

## Scope

The following are in scope for security reports:

| Area | Examples |
|------|----------|
| **Scope bypass** | Requests sent to hosts outside the declared scope |
| **Credential exposure** | Secrets, API keys, or tokens written to disk, logs, transcripts, or reports in cleartext |
| **World model injection** | Crafted tool responses or engagement files that cause Vexor to execute unintended actions |
| **Engagement data leakage** | One engagement's data accessible from another |
| **Merge-on-save conflicts** | Parallel sub-agents corrupting or overwriting findings |
| **MCP transport issues** | Malformed JSON-RPC causing crashes, hangs, or information disclosure |
| **Dependency vulnerabilities** | Known CVEs in direct dependencies that are reachable through Vexor's code paths |

The following are **out of scope**:

- Vulnerabilities in target applications discovered by Vexor (that is the tool working as intended)
- Issues requiring physical access to the machine running Vexor
- Social engineering of Vexor users
- Denial of service against the MCP server (it runs locally, the user is the only client)

---

## Security design principles

### Credentials never hit disk in cleartext

Engagement credentials are stored as environment variable references, not values.
`redact_secrets()` scrubs passwords, API keys, and bearer tokens from transcripts
and reports before writing.

### Scope enforcement before every request

Every URL is checked against the host allowlist before `vexor_http_request` fires.
Out-of-scope targets are blocked and logged. Cross-domain hosts discovered in
response bodies trigger `_scope_question` before any requests are sent to them.

### Budget limits prevent runaway agents

Configurable caps on HTTP requests (`VEXOR_MAX_HTTP`), turns (`VEXOR_MAX_TURNS`),
parallel tasks (`VEXOR_MAX_PARALLEL`), and wall-clock time (`VEXOR_MAX_DURATION_H`).

### Atomic writes prevent data corruption

All JSON persistence uses temp file + `os.replace` (atomic within a volume).
Parallel sub-agents use merge-on-save to combine findings without data loss.

### No outbound calls except to the target

Vexor never calls an LLM. The host owns the model and the bill. The only outbound
HTTP calls are to the engagement target (scoped), NVD API (CVE lookups), and
EPSS API (exploit probability scores). No telemetry, no analytics, no phoning home.

---

## Dependency policy

- No new dependency if stdlib or an existing dependency covers the use case
- Pinned versions in `requirements.txt`
- CVE auto-lookup (`vexor.cve`) uses the public NVD API with rate limiting;
  set `NVD_API_KEY` for higher throughput

---

## Disclosure policy

We follow coordinated disclosure:

1. Reporter sends details to **security@sha25x.com**
2. We acknowledge within 72 hours
3. We develop and test a fix
4. We release the fix and credit the reporter (unless they prefer anonymity)
5. We publish a brief advisory after the fix is available

We will not pursue legal action against researchers who follow this process
and act in good faith.
