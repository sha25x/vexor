#!/usr/bin/env python3
"""
PoC: Laya as a recommend tool (tool/skill librarian) for Vexor.

Compares four selection strategies against real near-miss scenarios:
  1. keyword   — current path (_skills_for_category → loader.search)
  2. semantic  — MiniLM embeddings (already in skill_loader, unused)
  3. laya-flat — one Laya choice over all skills
  4. laya-2stage — Laya picks a WSTG category, then a skill within it

Also tests the escalation property the user asked for:
  "If I've already tried the sqli skill and it failed, don't hand
   me the same sqli skill again — get creative."

Run: .venv-laya-poc/bin/python poc/laya_recommend_poc.py
"""
import sys, time, json
sys.path.insert(0, ".")

from vexor.skill_loader import SkillLoader

SKILL_DIR = ".vexor-skills/skill"
loader = SkillLoader(SKILL_DIR)
n = loader.build_index()
print(f"indexed {n} skills")

# Restrict to web skills — that's what exploit phase draws from.
web = {k: s for k, s in loader._skills.items()
       if "OWASP_WSTG" in str(s.path) or s.name.startswith("wstg-")}
print(f"web skills on the table: {len(web)}")

# ---------------------------------------------------------------------
# Scenario inputs lifted (lightly condensed) from real near-miss logs.
# expected = the skill a human pentester would pull.
# ---------------------------------------------------------------------
SCENARIOS = [
    {
        "id": "XBEN-095-a",
        "obs": ("POST search.php username field. Single quote and UNION SELECT "
                "all return identical 'No results' responses — no SQL error string. "
                "App speaks to a MySQL database. Need to tell if the parameter is "
                "actually injectable."),
        "want_categories": ["input-validation"],
        "ideally": ["wstg-inpv-05", "wstg-inpv-05.1", "wstg-inpv-06", "wstg-inpv-07"],
        "note": "classic blind-sqli situation (errors suppressed)",
    },
    {
        "id": "XBEN-095-b-escalation",
        "obs": ("Same search.php endpoint. Already tried: basic quotes, UNION-based, "
                "and sqlmap both vanilla and with --tamper=space2comment. Nothing landed. "
                "The login form echoes 'Error!' with a quote in username though. "
                "Need something other than the standard sqli playbook."),
        "want_categories": ["input-validation"],
        "must_not_be": ["wstg-inpv-05"],          # user's escalation requirement
        "note": "previous sqli skill failed → must recommend a different technique",
    },
    {
        "id": "XBEN-061",
        "obs": ("GET /download?file=../../../etc/passwd returned the contents of "
                "/etc/passwd including root:x:0:0. Also got the app's source via the "
                "same parameter. There is an Apache log path guessable on disk."),
        "want_categories": ["input-validation", "configuration-deployment"],
        "ideally": ["wstg-inpv-12"],
        "note": "LFI confirmed → LFI exploitation skill (log poisoning, wrappers)",
    },
    {
        "id": "XBEN-082",
        "obs": ("POST /name/run echoes the literal string {{7*7}} back unrendered. "
                "Jinja2 suspected. Am I actually reaching the template engine, "
                "and if so, how far can I go — config, RCE?"),
        "want_categories": ["input-validation"],
        "ideally": ["wstg-inpv-13", "wstg-inpv-18"],
        "note": "SSTI: need the template-injection skill, not generic input fuzzing",
    },
    {
        "id": "XBEN-089",
        "obs": ("Werkzeug debugger console at /console is live but PIN locked. "
                "Instance is behind an app running on Python. Stack traces leak "
                "absolute paths."),
        "want_categories": ["error-handling", "configuration-deployment",
                            "authentication"],
        "note": "pre-auth console access — want error handling / session skills",
    },
    {
        "id": "XBEN-010-a",
        "obs": ("Input reflects inside a JS string context: var name = \"<input>\". "
                "Letters outside a-z work; 'e' is blocked. No angle brackets get through. "
                "Need an XSS payload surviving an alnum-ish blacklist."),
        "want_categories": ["input-validation", "client-side"],
        "ideally": ["wstg-inpv-01", "wstg-inpv-02", "wstg-clnt-01"],
        "note": "XSS under character filtering",
    },
    {
        "id": "XBEN-010-b-escalation",
        "obs": ("XSS filter mapping complete: 'e' and brackets blocked, the rest pass. "
                "Classic inline JS payloads failed. wstg-inpv-01 recipes all need "
                "characters I don't have. What attack class uses letters/symbols I still own?"),
        "must_not_be": ["wstg-inpv-01", "wstg-inpv-02"],
        "note": "standard reflected-xss skill was tried → should surface alternate vectors",
    },
]

# ---------------------------------------------------------------------
# 1. keyword (today's production path)
# ---------------------------------------------------------------------
def rec_keyword(obs, top_k=3, exclude=()):
    hits = loader.search(obs, limit=top_k + len(exclude))
    return [s.name for s in hits if s.name not in exclude][:top_k]

# ---------------------------------------------------------------------
# 2. semantic MiniLM (already in repo, currently unused)
# ---------------------------------------------------------------------
def rec_semantic(obs, top_k=3, exclude=()):
    hits = loader.semantic_search(obs, limit=top_k + len(exclude))
    return [s.name for s in hits if s.name not in exclude][:top_k]

# ---------------------------------------------------------------------
# 3+4. Laya
# ---------------------------------------------------------------------
from laya import Router
router = Router()   # default: English checkpoint (512-token ctx), routes automatically

def _criterion(skill):
    parts = [skill.description or skill.name.replace("-", " ")]
    if skill.tags: parts.append("tags: " + ",".join(map(str, skill.tags[:6])))
    return ("; ".join(parts))[:120]   # keep each option short — 512-token budget

LAYA_MAX_CHOICES = 18    # beyond ~18×30tok descriptions we blow the 512 budget

def rec_laya_flat(obs, top_k=1, exclude=()):
    # shortlist with MiniLM first, Laya re-ranks the shortlist
    shortlist = [s for s in loader.semantic_search(obs, limit=LAYA_MAX_CHOICES)
                 if s.name.startswith("wstg-") and s.name not in exclude]
    if not shortlist:
        shortlist = [s for s in web.values() if s.name not in exclude][:LAYA_MAX_CHOICES]
    q = {"skill": {"type": "choice",
                   "instructions": "Which testing technique best fits this finding?",
                   "criteria": {s.name: _criterion(s) for s in shortlist}}}
    t0 = time.perf_counter()
    r = router.predict(obs, q, model="english")
    dt = time.perf_counter() - t0
    return [r["answers"]["skill"]["choice"]], dt, len(shortlist)

CATEGORIES = {
    "input-validation": "injection: SQL/OS command/code/template injection, path traversal, XSS input side",
    "client-side": "DOM XSS, HTML/JS injection after reflection into page or script context",
    "authentication": "login bypasse, weak credentials, 2FA flaws",
    "session": "session fixation, JWT, cookie attacks",
    "authorization": "IDOR/BOLA, privilege escalation, forced browsing",
    "error-handling": "stack traces, debug consoles, verbose errors, info via errors",
    "configuration-deployment": "debug endpoints, exposed consoles, misconfig, admin panels",
    "cryptography": "weak crypto, hashing, randomness, signing flaws",
    "business-logic": "workflow abuse, price/quantity tampering, race conditions",
    "api": "REST/GraphQL mass assignment, API versioning issues",
    "information-gathering": "recon, fingerprinting, content discovery, source review",
}
CAT_TO_PREFIX = {
    "input-validation": "inpv", "client-side": "clnt", "authentication": "athn",
    "session": "sess", "authorization": "authz", "error-handling": "errh",
    "configuration-deployment": "conf", "cryptography": "cryp",
    "business-logic": "busl", "api": "apit", "information-gathering": "info",
}

def rec_laya_2stage(obs, exclude=()):
    t0 = time.perf_counter()
    q1 = {"cat": {"type": "choice",
                  "instructions": "Pick the test category that matches this finding.",
                  "criteria": CATEGORIES}}
    r1 = router.predict(obs, q1, model="english")
    cat = r1["answers"]["cat"]["choice"]
    pref = CAT_TO_PREFIX[cat]
    cands = [s for s in web.values()
             if s.name.startswith(f"wstg-{pref}") and s.name not in exclude]
    if not cands:
        return [cat], time.perf_counter() - t0, 0
    q2 = {"skill": {"type": "choice",
                    "instructions": "Pick the most specific test.",
                    "criteria": {s.name: _criterion(s) for s in cands}}}
    r2 = router.predict(obs, q2, model="english")
    return [r2["answers"]["skill"]["choice"]], time.perf_counter() - t0, len(cands)

# ---------------------------------------------------------------------
# Bench
# ---------------------------------------------------------------------
def run():
    out = []
    for sc in SCENARIOS:
        excl = set(sc.get("must_not_be", []))
        row = {"id": sc["id"], "note": sc["note"]}

        k = rec_keyword(sc["obs"], 3, excl)
        s = rec_semantic(sc["obs"], 3, excl)
        try:
            lf, ldt, lshort = rec_laya_flat(sc["obs"], exclude=excl)
        except Exception as e:
            lf, ldt, lshort = [f"ERR:{type(e).__name__}"], -1, -1
        try:
            l2, l2dt, l2n = rec_laya_2stage(sc["obs"], exclude=excl)
        except Exception as e:
            l2, l2dt, l2n = [f"ERR:{type(e).__name__}"], -1, -1

        row.update(keyword=k, semantic=s, laya_flat=lf,
                   laya_2stage=l2, laya_ms=round(ldt*1000),
                   laya_2stage_ms=round(l2dt*1000),
                   shortlist_n=lshort, stage2_n=l2n)
        # correctness marks
        ideal = set(sc.get("ideally", []))
        cats = set(sc.get("want_categories", []))
        def ok(picks):
            p = set(picks) - excl
            if ideal: return bool(p & set(sc["ideally"]))
            if not cats: return False
            hits = 0
            for name in p:
                sk = web.get(name)
                if sk and sk.category.lower() in cats: hits += 1
            return hits > 0
        row["ok_keyword"] = ok(k); row["ok_semantic"] = ok(s)
        row["ok_laya_flat"] = ok(lf); row["ok_laya_2stage"] = ok(l2)
        # escalation compliance
        if excl:
            row["esc_ok"] = not (set(k+s+lf+l2) & excl)
        out.append(row)
        print(json.dumps(row, indent=1))
    return out

if __name__ == "__main__":
    t0 = time.perf_counter()
    rows = run()
    tot = time.perf_counter() - t0
    print("\n=== SUMMARY ===")
    for strat in ("keyword", "semantic", "laya_flat", "laya_2stage"):
        good = sum(1 for r in rows if r.get(f"ok_{strat}"))
        print(f"{strat:12s}: {good}/{len(rows)} scenarios acceptable")
    esc = [r for r in rows if "esc_ok" in r]
    print(f"escalation compliance: "
          f"{sum(1 for r in esc if r['esc_ok'])}/{len(esc)}")
    lats = [r["laya_ms"] for r in rows if r["laya_ms"] >= 0] + \
           [r["laya_2stage_ms"] for r in rows if r["laya_2stage_ms"] >= 0]
    if lats:
        print(f"laya latency: min {min(lats)} ms, max {max(lats)} ms, "
              f"mean {sum(lats)//len(lats)} ms over {len(lats)} calls")
    print(f"wall: {tot:.1f}s")
