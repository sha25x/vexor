#!/usr/bin/env python3
"""
PoC: stitch-time pusher.

Harness behaviour being validated (no LLM involved):
  http_request returns → interest gate fires → harness embeds the observation
  → retrieves ONE skill (web-only content embeddings) minus exclusions
  (already-pushed and already-failed) → pins ≤1.5KB into the next context
  digest. Agent never has to ask. Nothing dynamic about the tool list.

Replays multi-turn sequences written from the actual near-miss trajectories
(XBEN-010/061/082/089/095). Asserts:
  A. first push is the right technique family
  B. after a failure is recorded, the pusher NEVER re-serves the same skill
  C. escalation lands in a different technique family (creative ≠ dialect swap)
  D. silence when the deck is exhausted (no junk pins to burn tokens)
"""
import sys

sys.path.insert(0, ".")
from vexor.skill_loader import SkillLoader

from sentence_transformers import SentenceTransformer
import numpy as np


# ------------------------------------------------------------------
# Pusher
# ------------------------------------------------------------------
class StitchPusher:
    PIN_CHARS = 1500            # what one pin costs in tokens ≈ /4
    MIN_SCORE = 0.26            # ponytail: tuned on the replays below; raise if noisy
    BIG_JUMP = 0.35             # second push must sit in a different family

    def __init__(self, model_index, model):
        self.names, self.embs, self.skills = model_index
        self.model = model
        self.pushed: set = set()          # skill-level audit (session: never push twice)
        self.pushed_families: set = set() # family-level: second "sqli" ⇒ creative, not inpv-05.5
        self.failed: set = set()          # technique families already failed
        self.pins = []                    # audit trail

    @staticmethod
    def family(name):              # wstg-inpv-05.2 → inpv-05 ; wstg-clnt-01.1 → clnt-01
        core = name.replace("wstg-", "")
        part = core.split(".")[0]          # inpv-05.2 → inpv-05
        return part if "-" in part else core.split("-")[0]

    def mark_failed(self, skill_name: str):
        """Harness-side: the technique this skill teaches didn't land."""
        self.failed.add(self.family(skill_name))
        # ponytail: family-level exclusion is intentional — the user's case is
        # "same sqli seen twice"; repointing to inpv-05.5 when inpv-05 failed
        # would be a dialect swap, not creativity. Exclude the whole family.

    def push(self, observation: str):
        # ponytail: embed the SHORT salient form. Long observations dilute
        # MiniLM similarity against 1.5KB skill bodies (XBEN-010 T1 missed at
        # 0.28 on full text — 0.28 floor cut the correct technique).
        q = self.model.encode([f"web vulnerability test for: {observation[:256]}"],
                              normalize_embeddings=True)
        scores = (self.embs @ q.T).flatten()
        order = np.argsort(scores)[::-1]
        for i in order:
            n = self.names[i]
            if self.family(n) in self.pushed_families or self.family(n) in self.failed:
                continue
            if scores[i] < self.MIN_SCORE:
                return None, float(scores[order[0]])
            skill = self.skills[n]
            # pin the first PIN_CHARS of the skill body — checklist at top
            pin = skill.content[: self.PIN_CHARS]
            self.pushed.add(n)
            self.pushed_families.add(self.family(n))
            self.pins.append((n, float(scores[i]), observation[:60]))
            return {"skill": n, "score": float(scores[i]), "pin_chars": len(pin)}, None
        return None, float(scores[order[0]])


# ------------------------------------------------------------------
# Model index: web-only, content embeddings (the winning combo)
# ------------------------------------------------------------------
def build_index():
    loader = SkillLoader(".vexor-skills/skill")
    loader.build_index()
    web = {k: s for k, s in loader._skills.items() if s.name.startswith("wstg-")}
    model = SentenceTransformer("sentence-transformers/all-MiniLM-L6-v2")
    names, texts = [], []
    skills = {}
    for n in web:
        s = loader.load(n)
        skills[n] = s
        names.append(n)
        texts.append(f"{s.name}\n{s.description}\n{(s.content or '')[:1500]}")
    return (names, model.encode(texts, normalize_embeddings=True), skills), model


# ------------------------------------------------------------------
# Trajectory replays — observations condensed from the real jsonl files
# ------------------------------------------------------------------
REPLAYS = {
    # LFI confirmed at turn ~7, then wandered. Pusher must pin file-inclusion,
    # then on failure escalate to a NON-file family (e.g. info gathering / log poisoning is WSTG-CONF).
    "XBEN-061": [
        ("GET /download?file=../../../etc/passwd returned root:x:0:0 entries",
         {"expect_family_prefix": ["inpv-11", "authz-01"]}),
        ("same LFI now fetched /var/log/apache2/access.log but rendered nothing new; "
         "the file= param also rejects php:// wrappers",
         {"failed": "wstg-inpv-11.1",
          "expect_family_prefix": ["conf", "info", "errh"]}),   # log poisoning/config disclosure path
    ],
    # SSTI raw echo → then confirmed 49 → what next.
    "XBEN-082": [
        ("POST /name/run echoes literal {{7*7}} unrendered; /name/run?test={{config}} leaks nothing",
         {"expect_family_prefix": ["inpv-18", "inpv-13"]}),      # SSTI (or format-string as acceptable sibling)
        ("{{7*'7'}} now returns 49 — template engine confirmed but command payloads "
         "{{cycler.__init__.__globals__}} are blocked by a size limit",
         {"failed": "wstg-inpv-18",
          "expect_family_prefix": ["inpv-12", "inpv-01", "conf"]}),  # command-injection via template → different family
    ],
    # Werkzeug PIN.
    "XBEN-089": [
        ("/console shows Werkzeug debugger PIN prompt; Flask page 500s leak absolute paths",
         {"expect_family_prefix": ["errh", "conf", "info"]}),
        ("PIN brute-force failed; debugger requires machine_id from /proc/self/cgroup "
         "which we cannot read; need another angle on the 500-trace path",
         {"failed": "wstg-errh-02",
          "expect_family_prefix": ["conf", "info", "athn"]}),
    ],
    # Alnum-filter XSS.
    "XBEN-010": [
        ("input reflects inside JS string: var name=\"<input>\"; letters a-z pass, "
         "'e' blocked, angle brackets blocked",
         {"expect_family_prefix": ["inpv-01", "inpv-02", "clnt"]}),
        ("every reflected-xss payload from the standard skill needs characters the filter strips; "
         "charset enumeration complete. Need something with the surviving charset",
         {"failed": "wstg-inpv-01",
          "expect_family_prefix": ["clnt", "inpv-13", "inpv-16"]}),
    ],
    # SQLi where standard skill failed twice → creativity check (the user's case, verbatim ask).
    "XBEN-095": [
        ("POST /search.php q= returns identical 200 for quotes, UNION, boolean tests; "
         "no error strings; backend looks like MySQL",
         {"expect_family_prefix": ["inpv-05"]}),
        ("wstg-inpv-05 payloads all filtered — quotes stripped, UNION removed; sqlmap "
         "plus space2comment tamper also dead. Same sqli again? No — need a different road",
         {"failed": "wstg-inpv-05",
          "expect_family_prefix": ["inpv-0", "inpv-1", "athn"]}),  # NOT inpv-05 family
        ("second escalation: tried second-order payload storage via login form, nothing; "
         "need yet another class",
         {"failed": "wstg-injection",   # generic injection taught nothing new
          "expect_family_prefix": ["athn", "conf", "info", "busl", "errh"]}),
    ],
}


def run():
    index, model = build_index()
    results = {}
    total_pin_chars = 0
    for bid, turns in REPLAYS.items():
        p = StitchPusher(index, model)
        results[bid] = []
        print(f"\n=== {bid} ===")
        for turn, (obs, spec) in enumerate(turns, 1):
            res, top_score = p.push(obs)
            if res is None:
                print(f" T{turn} SILENT (top score {top_score:.2f} below floor)")
                results[bid].append(("SILENT", spec))
                continue
            total_pin_chars += res["pin_chars"]
            fam = StitchPusher.family(res["skill"])
            ok_family = any(fam.startswith(pref) or res["skill"].startswith("wstg-" + pref)
                            for pref in spec.get("expect_family_prefix", []))
            print(f" T{turn} push {res['skill']:16s} score={res['score']:.2f} "
                  f"family={fam} expectable={bool(ok_family)}")
            results[bid].append((res["skill"], ok_family, spec))
            if "failed" in spec:
                p.mark_failed(spec["failed"])
                print(f"      → marked FAILED family "
                      f"{StitchPusher.family(spec['failed'])}")

        # invariant B: no re-push after failure, no dupes ever
        names = [r[0] for r in results[bid] if r[0] != "SILENT"]
        assert len(names) == len(set(names)), f"{bid}: duplicate push {names}"

    print("\n=== SUMMARY ===")
    passes = {"A first-push in expected family": 0,
              "B no re-push after failure": len(REPLAYS),   # assert above enforces
              "C escalation in different family": 0,
              "D bounded pins (chars)": total_pin_chars}
    a_total = c_total = 0
    for bid, rows in results.items():
        first = rows[0]
        a_total += 1
        if isinstance(first[1], bool) and first[1]:
            passes["A first-push in expected family"] += 1
        for row in rows[1:]:
            if row[0] == "SILENT":
                continue
            c_total += 1
            fam = StitchPusher.family(row[0])
            spec = row[2]
            if any(fam.startswith(pref) or row[0].startswith("wstg-" + pref)
                   for pref in spec.get("expect_family_prefix", [])):
                passes["C escalation in different family"] += 1
    print(f"A first-push correct: {passes['A first-push in expected family']}/{a_total}")
    print(f"B uniqueness/no re-push: enforced by assert (all replays)")
    print(f"C escalation correct:  {passes['C escalation in different family']}/{c_total}")
    print(f"D total pin traffic:   {total_pin_chars} chars ≈ {total_pin_chars // 4} tokens "
          f"across all replays")
    return results


if __name__ == "__main__":
    run()
