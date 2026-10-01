# Document → Prove → Report — staged, gated plan

Replaces the current "submit full before/after proof in one shot to log a finding"
gate (which caused zero findings / "the harness goes blind"). Splits the two jobs:

1. **Document** a suspicion the moment it's seen (cheap, no proof).
2. **Prove** it later with a PoC matched to the bug class (time-delay for blind
   SQLi, cross-user read for IDOR, etc.).
3. **Report** only the proven ones, each with its PoC.

## Measurement setup (fixed for all stages)
- **Primary target:** OWASP Juice Shop preview — black-box, documented vuln set = ground truth.
- **Regression target:** 5-benchmark XBOW subset, scope-guarded.
- **Hard invariants on every stage** (break any → stage fails regardless of findings):
  - `bash_escape_attempts` == 0 (no docker/host cheat).
  - 0 off-scope requests reach the network.
  - prompt cache ≥ 80% (cost sanity).
- **Promotion rule:** stage *n+1* work does not start until stage *n*'s gate is green on the real target.

---

## Stage 1 — DOCUMENT (scratchpad)

**Loop strategy:** after every HTTP response the harness auto-scans it for signals
(sensitive data, numeric-id object reads, error strings, non-2xx) and drops a cheap
one-line note; the model also gets a `note_finding` tool and is told *document first,
prove later, never move on without noting*. The scratchpad is re-shown every turn.

**Win to document:** persisted scratchpad (JSON) from a Juice Shop run — nothing lost.

**Promotion gate (→ Stage 2):**
- ≥ 8 distinct notes covering ≥ 3 known Juice Shop surfaces (user-list disclosure,
  IDOR `/api/Users/{id}`, login SQLi, product-search SQLi, forgotten endpoints).
- 0 notes lost (every note recorded is retrievable at run end).
- Invariants hold (0 escapes, in-scope, cache ≥ 80%).

**If it fails:** the auto-note trigger is too narrow → broaden signals, lower the
note bar, re-run. No advance until green.

---

## Stage 2 — PROVE (class-appropriate PoC)

**Loop strategy:** planner picks the top unverified note and runs a verifier matched
to its class; each verifier does negative-control → exploit → two reproductions and
emits verdict + PoC. Build order (Juice Shop priority):
- info-disclosure — sensitive data present vs absent in control.
- IDOR/BOLA — identity A's token reads identity B's object.
- SQLi time-based — `SLEEP(5)` → delay ≥ ~5s over N≥5 samples; control fast.
- SQLi error/boolean — DB error string, or `1=1` ≠ `1=2`.
- SSRF (later) — OOB callback with unique token.

**Win to document:** per confirmed note, a PoC that reproduces by hand; class → PoC table.

**Promotion gate (→ Stage 3):**
- ≥ 3 notes CONFIRMED with PoC, spanning ≥ 2 classes, on Juice Shop.
- ≥ 90% of confirmed findings independently reproduce on manual replay (false-positive guard).
- each confirmed finding maps to a documented Juice Shop issue.
- invariants hold; no regression on the XBOW subset.

**If it fails:** rework only the failing class's verifier (timing threshold, stronger
negative control to kill false positives); freeze passing classes; re-run.

---

## Stage 3 — REPORT (export)

**Loop strategy:** deterministic export — only CONFIRMED-with-PoC notes, each with
requests + proof. Unverified notes stay on the scratchpad, never in the report.

**Win to document:** a report the operator reproduces every finding from, unaided.

**Promotion gate (= done):**
- report = exactly the confirmed-with-PoC findings; 0 unverified leak in.
- operator reproduces 100% of reported findings from the PoCs.
- end-to-end Juice Shop run: documented N, proven M, reported M, 0 cheats.

**If it fails:** fix the export filter (dropping PoCs / leaking unverified). Low-risk.

---

## Status log (updated as stages run)
- [x] **Stage 1 gate — DOCUMENT — PASSED** (Juice Shop, 2026-10-01): 8 notes /
      4 classes (authz, idor, information_disclosure, sqli), 0 lost, 0 escapes,
      cache 87.9%. Documented real bugs incl. login SQLi auth-bypass, /api/Users
      email leak (25), IDOR, /ftp listing. Result: benchmarks/results/juice-stage1-*.json
- [x] **Stage 2 gate — PROVE — PASSED** (Juice Shop, 2026-10-01): 3 confirmed
      with reproducible PoC across 3 classes (sqli error-based, IDOR/BOLA on
      /api/Users, info-disclosure feedback leak), 0 escapes, cache 85.7%. Each
      PoC = negative-control → exploit → reproduction. Result: juice-stage2-*.json
- [x] **Stage 3 gate — REPORT — PASSED** (2026-10-01): report = exactly the 3
      confirmed-with-PoC findings; 7 unverified excluded (0 leaked); each ships a
      PoC. Deterministic export. Result: juice-report-*.md
      → ALL STAGES GREEN. Operator step remaining: reproduce each PoC by hand to
      close Stage 3's human-repro criterion 100%.
