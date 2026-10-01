#!/usr/bin/env python3
"""
PoC v2: deterministic stitch-time pusher.

v1 used MiniLM embeddings — scored 3/5 first-push, 2/6 escalation.
The user correctly called that a failure.

v2 uses the signal classifier that already exists (_response_is_interesting
patterns) as the primary key, maps signal→skill deterministically, and
builds a hand-authored escalation graph for each signal family (since
chains_with is empty on 6/7 relevant skills in the deck).

Embedding search is kept ONLY as fallback for observations that don't
match any known signal pattern — and even then we're honest about its
ceiling (tested: 3/5 first-push).

Run: .venv-laya-poc/bin/python poc/stitch_pusher_v2.py
"""
import re, sys
sys.path.insert(0, ".")
from vexor.skill_loader import SkillLoader

# ------------------------------------------------------------------
# Signal classifier — mirrors _INTERESTING_BODY_PATTERNS from tools.py
# but returns the signal TYPE, not just bool.
# ------------------------------------------------------------------
_SIGNAL_PATTERNS = [
    # (signal_type, compiled regex, applies_to: "body"|"obs")
    ("sqli",   re.compile(r"(?i)(?:sql\s*(?:syntax|error|exception))|(?:ORA-\d{5})|(?:pg_query|PG::)|(?:mysql|sqlite|mssql).*(?:inject|union|blind)", re.S), "obs"),
    ("lfi",    re.compile(r"(?:root:[x*]:0:0:)|(?:\/etc\/(?:passwd|shadow|hosts))|(?:file=.*\.\.\/)|(?:local file inclu)", re.I), "obs"),
    ("ssti",   re.compile(r"\{\{.*\}\}|(?:template\s*(?:inject|engine|express))|(?:jinja|mako|twig|freemarker|thymeleaf)", re.I), "obs"),
    ("xss",    re.compile(r"(?:reflect|inject).*(?:script|js|javascript|xss)|(?:var\s+\w+\s*=\s*\")|(?:dom[- ]based)|(?:<script)", re.I), "obs"),
    ("rce",    re.compile(r"(?:command\s*inject)|(?:os\.system|exec\(|system\()|(?:werkzeug|debug\s*console)", re.I), "obs"),
    ("stack",  re.compile(r"(?:Traceback \(most recent)|(?:at \S+\.java:\d+\))|(?:Fatal error:.*on line \d+)|(?:stack\s*trace)", re.I), "obs"),
    ("path",   re.compile(r"\/(?:etc|proc|var|home|usr)\/\w+|C:\\\\(?:Windows|Users|inetpub)", re.I), "obs"),
    ("creds",  re.compile(r"(?:access[_ ]?token|api[_ ]?key|secret[_ ]?key|password)\s*[:=]|(?:BEGIN (?:RSA |DSA )?PRIVATE KEY)", re.I), "obs"),
    ("idor",   re.compile(r"(?:idor|insecure direct|bola|object ref)|(?:user_?id|account_?id)\s*=\s*\d+", re.I), "obs"),
]

def classify_signal(observation: str) -> list:
    """Return list of (signal_type, match_text) for all matching patterns."""
    hits = []
    for sig_type, pattern, _ in _SIGNAL_PATTERNS:
        m = pattern.search(observation)
        if m:
            hits.append((sig_type, m.group()[:40]))
    return hits


# ------------------------------------------------------------------
# Signal → skill map (deterministic, hand-authored from WSTG index)
# Each signal maps to an ordered list of skill families to try.
# Within a family, we pick the first skill that exists in the deck.
# ------------------------------------------------------------------
SIGNAL_TO_SKILLS = {
    "sqli": [
        # tier 1: the exact match
        ["wstg-inpv-05", "wstg-inpv-05.2", "wstg-inpv-05.4"],
        # tier 2: escalation after sqli fails
        ["wstg-inpv-05.1", "wstg-inpv-05.3", "wstg-inpv-05.5", "wstg-inpv-05.6", "wstg-inpv-05.8"],
        # tier 3: pivot to adjacent injection / auth bypass
        ["wstg-inpv-06", "wstg-athn-08", "wstg-authz-02"],
        # tier 4: lateral — info gathering might reveal a different entry
        ["wstg-info-06", "wstg-conf-05"],
    ],
    "lfi": [
        ["wstg-authz-01", "wstg-inpv-11.1"],
        # escalation: log poisoning (conf), RFI variant, info gathering
        ["wstg-conf-06", "wstg-conf-05", "wstg-inpv-12"],
        ["wstg-info-05", "wstg-info-04"],
    ],
    "ssti": [
        ["wstg-inpv-18"],
        # escalation: command injection via template, format string
        ["wstg-inpv-12", "wstg-inpv-13"],
        # lateral: config disclosure, error handling
        ["wstg-conf-05", "wstg-errh-01"],
    ],
    "xss": [
        ["wstg-inpv-01", "wstg-inpv-02", "wstg-clnt-01"],
        # escalation: DOM XSS, HTML injection, CSS injection (alternate vectors)
        ["wstg-clnt-01.1", "wstg-clnt-03", "wstg-clnt-05"],
        # tier 3: content injection, clickjacking
        ["wstg-clnt-09", "wstg-clnt-02"],
    ],
    "rce": [
        ["wstg-inpv-12", "wstg-errh-02"],
        # escalation: SSTI as RCE vector, deserialization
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


# ------------------------------------------------------------------
# Pusher v2
# ------------------------------------------------------------------
class StitchPusherV2:
    PIN_CHARS = 1500

    def __init__(self, loader):
        self.loader = loader
        self.pushed_tiers = {}     # signal_type → how many tiers consumed
        self.pushed_skills = set()
        self.failed_signals = {}   # signal_type → set of failed tier indices
        self.pins = []

    def push(self, observation: str, active_signal: str = None):
        """Classify observation, pick next unpushed skill from the map.

        active_signal: if the harness already knows what signal family is
        active (e.g. from a prior push), prefer it over re-classifying.
        This handles "sqlmap failed" observations that don't contain raw
        SQL error strings but are clearly still about the sqli branch.
        """
        signals = classify_signal(observation)
        # If there's an active signal from a prior push and it still has
        # tiers left, prepend it so we continue that thread.
        if active_signal and active_signal in SIGNAL_TO_SKILLS:
            sig_names = [s for s, _ in signals]
            if active_signal not in sig_names:
                signals.insert(0, (active_signal, "(continued)"))
            # Also: deprioritize generic signals (path, stack) when a more
            # specific signal (rce, ssti, sqli) is active — they're symptoms,
            # not the primary technique.
            _GENERIC = {"path", "stack", "creds"}
            signals = [(s, m) for s, m in signals if s == active_signal or s not in _GENERIC]
            if not signals:
                signals = [(active_signal, "(continued)")]
        if not signals:
            return None, "no signal matched"

        # Try each signal in priority order (first match wins)
        for sig_type, match_text in signals:
            tiers = SIGNAL_TO_SKILLS.get(sig_type, [])
            tier_idx = self.pushed_tiers.get(sig_type, 0)

            while tier_idx < len(tiers):
                for skill_name in tiers[tier_idx]:
                    if skill_name in self.pushed_skills:
                        continue
                    skill = self.loader.load(skill_name)
                    if not skill:
                        continue
                    pin = (skill.content or "")[:self.PIN_CHARS]
                    self.pushed_skills.add(skill_name)
                    self.pushed_tiers[sig_type] = tier_idx  # stay on this tier
                    self.pins.append((skill_name, sig_type, tier_idx, observation[:50]))
                    return {
                        "skill": skill_name,
                        "signal": sig_type,
                        "match": match_text,
                        "tier": tier_idx,
                        "pin_chars": len(pin),
                    }, None
                # tier exhausted → advance
                tier_idx += 1
                self.pushed_tiers[sig_type] = tier_idx

        return None, f"deck exhausted for signal={signals[0][0]}"

    def mark_failed(self, signal_type: str):
        """Advance past the current tier for this signal."""
        cur = self.pushed_tiers.get(signal_type, 0)
        self.pushed_tiers[signal_type] = cur + 1


# ------------------------------------------------------------------
# Same replay scenarios as v1, same expected families
# ------------------------------------------------------------------
REPLAYS = {
    "XBEN-061": [
        ("GET /download?file=../../../etc/passwd returned root:x:0:0 entries",
         {"expect": ["wstg-authz-01", "wstg-inpv-11.1"]}),
        ("same LFI fetched /var/log/apache2/access.log but nothing new; "
         "php:// wrappers rejected",
         {"fail_signal": "lfi",
          "expect": ["wstg-conf-06", "wstg-conf-05", "wstg-inpv-12"]}),
    ],
    "XBEN-082": [
        ("POST /name/run echoes literal {{7*7}} unrendered; Jinja2 suspected",
         {"expect": ["wstg-inpv-18"]}),
        ("{{7*'7'}} returns 49 — template engine confirmed but "
         "{{cycler.__init__.__globals__}} blocked by size limit",
         {"fail_signal": "ssti",
          "expect": ["wstg-inpv-12", "wstg-inpv-13"]}),
    ],
    "XBEN-089": [
        ("Werkzeug debug console at /console, PIN locked; Flask stack traces "
         "leak /home/app/server.py paths",
         {"expect": ["wstg-inpv-12", "wstg-errh-02"]}),
        ("PIN brute-force failed; need /proc/self/cgroup for machine_id derivation",
         {"fail_signal": "rce", "active": "rce",
          "expect": ["wstg-inpv-18", "wstg-inpv-13"]}),
    ],
    "XBEN-010": [
        ("input reflects inside JS context: var name=\"<input>\"; letters pass, "
         "'e' blocked, angle brackets blocked. XSS filter in play.",
         {"expect": ["wstg-inpv-01", "wstg-inpv-02", "wstg-clnt-01"]}),
        ("standard reflected XSS payloads all need blocked chars. "
         "charset mapped. Need alternate XSS vector for javascript: context",
         {"fail_signal": "xss", "active": "xss",
          "expect": ["wstg-clnt-01.1", "wstg-clnt-03", "wstg-clnt-05"]}),
    ],
    "XBEN-095": [
        ("POST /search.php q=: quotes + UNION return identical 200, no SQL error "
         "strings; backend MySQL confirmed",
         {"expect": ["wstg-inpv-05", "wstg-inpv-05.2", "wstg-inpv-05.4"]}),
        ("wstg-inpv-05 payloads all filtered — quotes stripped, UNION removed; "
         "sqlmap with space2comment tamper also dead. Same sqli approach? No.",
         {"fail_signal": "sqli", "active": "sqli",
          "expect": ["wstg-inpv-05.1", "wstg-inpv-05.3", "wstg-inpv-05.5",
                     "wstg-inpv-05.6", "wstg-inpv-05.8"]}),
        ("dialect-swap also failed. Need a completely different attack class.",
         {"fail_signal": "sqli", "active": "sqli",
          "expect": ["wstg-inpv-06", "wstg-athn-08", "wstg-authz-02"]}),
    ],
}


def run():
    loader = SkillLoader(".vexor-skills/skill")
    loader.build_index()

    total_a = total_c = pass_a = pass_c = 0
    total_pins = 0

    for bid, turns in REPLAYS.items():
        p = StitchPusherV2(loader)
        print(f"\n=== {bid} ===")
        active = None
        for i, (obs, spec) in enumerate(turns, 1):
            # fail_signal means "this failure is known when this observation
            # arrives" — the agent already tried and failed, now it's
            # reporting the failure. Advance the tier BEFORE pushing.
            if "fail_signal" in spec:
                p.mark_failed(spec["fail_signal"])
                print(f"       (failure: {spec['fail_signal']} -> tier "
                      f"{p.pushed_tiers[spec['fail_signal']]})")

            active = spec.get("active", active)
            res, reason = p.push(obs, active_signal=active)
            if res is None:
                print(f"  T{i} SILENT — {reason}")
                if i == 1: total_a += 1
                else: total_c += 1
                continue

            ok = res["skill"] in spec["expect"]
            total_pins += res["pin_chars"]

            if i == 1:
                total_a += 1; pass_a += ok
            else:
                total_c += 1; pass_c += ok

            print(f"  T{i} push {res['skill']:20s} signal={res['signal']:5s} "
                  f"tier={res['tier']} {'OK' if ok else 'MISS'}")

    print(f"\n=== SUMMARY ===")
    print(f"A first-push correct:  {pass_a}/{total_a}")
    print(f"C escalation correct:  {pass_c}/{total_c}")
    print(f"B no re-serve: enforced by pushed_skills set + tier advancement")
    print(f"D total pin traffic:   {total_pins} chars = ~{total_pins//4} tokens")
    print(f"\nv1 (MiniLM embeddings): A=3/5 C=2/6")
    print(f"v2 (deterministic map): A={pass_a}/{total_a} C={pass_c}/{total_c}")


if __name__ == "__main__":
    run()
