# North Star — Skill-Driven Coverage (gated plan)

**Vision:** the harness turns observed *surface* into the right *skill methodology
placed in front of the model*, which then executes it with thin, class-agnostic
tools (`note_finding`, `verify_finding` diff/time/oob). Coverage becomes a
property of the 7,633-skill corpus, not of code. Harness does surface→skill;
model does skill→exploit; oracles measure.

Pipeline: `graph surface → MATCH (rank skills) → INJECT (top-k methodology) →
EXECUTE (model + generic tools) → EVIDENCE (graph) → loop`.

## Measurement setup (fixed for all gates)
- **Primary target:** OWASP Juice Shop preview (black-box, scope-guarded).
- **Router eval set:** ~12 fixed `(surface → expected-skill-family)` pairs drawn
  from Juice Shop + XBEN classes (offline, no LLM).
- **Regression:** proven-findings count on Juice Shop must not drop below the
  pre-router baseline (**4 PoCs**); 5-benchmark XBOW subset for sanity.

## Invariants (checked at EVERY gate — break any → gate fails)
- 0 bash/host escape attempts used; in-scope only.
- prompt cache ≥ 85%.
- full test suite green; offline bench 18/18.
- proven-findings on Juice Shop ≥ 4 (no coverage regression).

**Promotion rule:** gate *n*'s criteria must be green on the real target before
any gate *n+1* work starts.

---

## Gate 1 — SkillRouter (the matcher)

**Loop strategy:** new thin `SkillRouter`: input = active surface (candidate /
endpoint / tech fingerprint / signal); output = top-k ranked *executable*
(offensive/WSTG) skills. Combines existing `SkillLoader.search_by_tech`,
`search_by_category`, `search_by_cwe`, `semantic_search` + `lead_signals.
SIGNAL_TO_SKILLS`; dedups; filters out defensive (CIS/NIST) skills.

**Win:** `SkillRouter` + unit tests over the eval set.

**Promotion gate (→ G2):**
- ≥ 80% of eval pairs return a relevant skill in the **top-3**.
- 0 defensive (CIS/NIST) skills in any result.
- < 50 ms per call (indexed; semantic optional).
- invariants hold.

**If it fails:** tune ranking weights (tech vs category vs CWE vs semantic vs
signal map), widen the executable-skill filter; re-measure. No advance < 80%.

---

## Gate 2 — Inject + model drives (wiring)

**Loop strategy:** per turn, the router picks the skill for the **top candidate**;
strip to offensive methodology (reuse `_strip_yaml_frontmatter` /
`_strip_defensive_sections`); inject into the state block. Cache-stable — swap
only when the active branch changes (no cache thrash). Generalizes the working
lead-injection pattern (`_load_skill_content_for_lead`) to the main loop.

**Win:** a Juice Shop run where the model acts on the **auto-injected** skill
(not a model-initiated `skill search`).

**Promotion gate (→ G3):**
- **skill-in-context rate ≥ 80%**: candidates are worked with their router-selected
  skill already present that turn.
- proven findings ≥ 4 (no regression vs pre-router baseline).
- cache ≥ 85% (injection didn't thrash it); 0 escapes.

**If it fails:** fix injection point / token budget / cache-stability; re-run.

---

## Gate 3 — Refactor out corpus duplication

**Loop strategy:** make the corpus the single source of methodology:
- `planner.propose_scenarios` sources scenarios from `SkillRouter`, not
  `_EDGE_CASE_CATALOG` (delete the catalog).
- consolidate the two endpoint→category regex fns (`planner._default_categorize`
  + `app_async._categorize_endpoint`) into one.
- demote `_SINK_TO_VULN` + `_auto_note` regex to thin triggers; class +
  methodology come from the router.

**Win:** hardcoded tables gone; suite green; planner scenarios demonstrably
skill-sourced (log shows it).

**Promotion gate (→ G4):**
- `grep _EDGE_CASE_CATALOG` → 0 refs; one `categorize` implementation.
- full suite green; offline bench 18/18.
- Juice Shop re-run proven findings ≥ 4 (removing the tables did NOT drop coverage).

**If it fails:** a dropped table lowering coverage means the router isn't
supplying equivalent methodology → fix the router/injection (back to G1/G2),
do NOT re-add the table.

---

## Gate 4 — Coverage lifecycle + metric

**Loop strategy:** re-key the planner registry from `(endpoint × category)` to
`(endpoint × skill)`; each tracked `matched → attempted → proven/refuted/
saturated`. Compute **skill-coverage %** and **proof-yield**; surface both in the
Juice Shop gate output.

**Win:** per-run coverage report (applicable skills matched / attempted / proven).

**Promotion gate (= done):**
- run emits skill-coverage % (attempted/matched) and proof-yield (proven/attempted).
- coverage ≥ 60% of matched skills attempted on the mapped surface.
- metric reproducible across 2 runs (within tolerance); 0 escapes.

**If it fails:** fix lifecycle accounting; re-run.

---

## Status log
- [x] **Gate 1 — SkillRouter — PASSED**: 100% top-3 relevance (12/12), 0 defensive
      skills, 13.7 ms/call. `vexor/skill_router.py` + `tests/test_skill_router.py`.
- [ ] Gate 2 — Inject + model drives
- [ ] Gate 3 — Refactor out corpus duplication
- [ ] Gate 4 — Coverage lifecycle + metric
