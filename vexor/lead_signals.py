#!/usr/bin/env python3
"""
Lead signal classification — deterministic regex → vulnerability-family map.

Promoted from poc/stitch_pusher_v2.py after that PoC scored 5/5 first-push
and 6/6 escalation on real near-miss trajectories (vs 3/5 and 2/6 for the
MiniLM embedding variant). Embeddings lost because vulnerability signals are
diagnostic *patterns*, not lexical neighborhoods — e.g. "{{7*7}} returned 49"
maps to SSTI because the pattern exists, not because the words resemble the
skill description.

No model downloads, no network, zero dependencies beyond stdlib re.
"""

import re

# ------------------------------------------------------------------
# Signal patterns — ordered most-specific first. The classifier returns
# every matching pattern; the caller uses them in priority order.
# ------------------------------------------------------------------
SIGNAL_PATTERNS = [
    ("sqli",   re.compile(r"(?i)(?:sql\s*(?:syntax|error|exception))|(?:ORA-\d{5})|(?:pg_query|PG::)|(?:mysql|sqlite|mssql).*(?:inject|union|blind)", re.S)),
    ("lfi",    re.compile(r"(?:root:[x*]:0:0:)|(?:\/etc\/(?:passwd|shadow|hosts))|(?:file=.*\.\.\/)|(?:local file inclu)", re.I)),
    ("ssti",   re.compile(r"\{\{.*\}\}|(?:template\s*(?:inject|engine|express))|(?:jinja|mako|twig|freemarker|thymeleaf)", re.I)),
    ("xss",    re.compile(r"(?:reflect|inject).*(?:script|js|javascript|xss)|(?:var\s+\w+\s*=\s*\")|(?:dom[- ]based)|(?:<script)", re.I)),
    ("rce",    re.compile(r"(?:command\s*inject)|(?:os\.system|exec\(|system\()|(?:werkzeug|debug\s*console)", re.I)),
    ("stack",  re.compile(r"(?:Traceback \(most recent)|(?:at \S+\.java:\d+\))|(?:Fatal error:.*on line \d+)|(?:stack\s*trace)", re.I)),
    ("path",   re.compile(r"\/(?:etc|proc|var|home|usr)\/\w+|C:\\\\(?:Windows|Users|inetpub)", re.I)),
    ("creds",  re.compile(r"(?:access[_ ]?token|api[_ ]?key|secret[_ ]?key|password)\s*[:=]|(?:BEGIN (?:RSA |DSA )?PRIVATE KEY)", re.I)),
    ("idor",   re.compile(r"(?:idor|insecure direct|bola|object ref)|(?:user_?id|account_?id)\s*=\s*\d+", re.I)),
]


def classify_signal(observation: str) -> list:
    """Return list of (signal_type, match_text) for all matching patterns."""
    hits = []
    for sig_type, pattern in SIGNAL_PATTERNS:
        m = pattern.search(observation)
        if m:
            hits.append((sig_type, m.group()[:40]))
    return hits


def primary_signal(observation: str) -> str:
    """Return the single highest-priority signal type, or "" if none matched."""
    hits = classify_signal(observation)
    return hits[0][0] if hits else ""


# ------------------------------------------------------------------
# Signal → skill playbook map.
#
# Each signal maps to an ordered list of *tiers*. Within a tier, skills
# are interchangeable variants of the same technique family. Tiers are
# the escalation ladder: advance only after the current tier's playbook
# is exhausted on the real target.
# ------------------------------------------------------------------
SIGNAL_TO_SKILLS = {
    "sqli": [
        ["wstg-inpv-05", "wstg-inpv-05.2", "wstg-inpv-05.4"],
        ["wstg-inpv-05.1", "wstg-inpv-05.3", "wstg-inpv-05.5", "wstg-inpv-05.6", "wstg-inpv-05.8"],
        ["wstg-inpv-06", "wstg-athn-08", "wstg-authz-02"],
        ["wstg-info-06", "wstg-conf-05"],
    ],
    "lfi": [
        ["wstg-authz-01", "wstg-inpv-11.1"],
        ["wstg-conf-06", "wstg-conf-05", "wstg-inpv-12"],
        ["wstg-info-05", "wstg-info-04"],
    ],
    "ssti": [
        ["wstg-inpv-18"],
        ["wstg-inpv-12", "wstg-inpv-13"],
        ["wstg-conf-05", "wstg-errh-01"],
    ],
    "xss": [
        ["wstg-inpv-01", "wstg-inpv-02", "wstg-clnt-01"],
        ["wstg-clnt-01.1", "wstg-clnt-03", "wstg-clnt-05"],
        ["wstg-clnt-09", "wstg-clnt-02"],
    ],
    "rce": [
        ["wstg-inpv-12", "wstg-errh-02"],
        ["wstg-inpv-18", "wstg-inpv-13"],
        ["wstg-conf-05", "wstg-conf-06"],
    ],
    "stack": [
        ["wstg-errh-02", "wstg-errh-01"],
        ["wstg-conf-05", "wstg-conf-13"],
        ["wstg-info-07", "wstg-info-02"],
    ],
    "path": [
        ["wstg-authz-01", "wstg-conf-06"],
        ["wstg-inpv-11.1", "wstg-conf-05"],
        ["wstg-info-04", "wstg-info-05"],
    ],
    "creds": [
        ["wstg-athn-09", "wstg-athn-07"],
        ["wstg-conf-04", "wstg-conf-02"],
    ],
    "idor": [
        ["wstg-authz-01", "wstg-authz-02", "wstg-authz-04"],
        ["wstg-busl-04", "wstg-busl-02"],
    ],
}

# Auth-surface endpoint patterns — leads here get the sequential
# fallback (main loop pauses for the sub-agent) because concurrent
# testers on the login surface risk account lockouts.
AUTH_SURFACE_PATTERN = re.compile(
    r"(?i)(?:^|/)(?:login|signin|sign-in|auth|oauth|token|session|logout|register|password)"
)
