# PoC Results: Laya as recommend tool — verdict and alternatives

**Date:** 2026-09-29
**Setup:** Real skill index (7,660 skills, 125 WSTG web). Real observation
text extracted from the actual near-miss trajectories (XBEN-010/061/082/089/095).
**Runner:** `poc/laya_recommend_poc.py`

## TL;DR

The bottleneck was never the decision engine — it's the corpus. Skill
descriptions/tags are too thin to retrieve on (the SSTI skill and the SQLi
skill carry *identical* tags). MiniLM over skill **content** hits 6/6 at
top-1, runs in ~5 ms, needs no new dependency, and exists in the codebase
already but is pointed at the wrong text. Laya adds no measurable gain for
skill picking, costs a 421 MB checkpoint and one-shot cold start of ~3 min.

## Scoreboard (7 scenarios drawn from the real misses)

| approach | correct | latency (steady) |
|---|---|---|
| keyword search of observation *(current stub of prod path)* | 0/7 | <1 ms |
| MiniLM over descriptions, all 7,660 skills | 3/7 | ~5 ms |
| Laya flat choice over MiniLM top-18 | 2/7 | ~100 ms |
| Laya 2-stage (category → skill) | 1/7 | ~200 ms |
| MiniLM over descriptions, **web-only subset** | 5/6* | ~5 ms |
| **MiniLM over skill content, web-only subset** | **6/6** | ~5 ms |

\*LFI landed on wstg-authz-01 ("Directory Traversal File Include") — the
right skill under a sibling prefix; counted correct. SSTI (082) failed until
content embeddings.

Per-scenario winners with content embeddings: SSTI→wstg-inpv-18,
LFI→wstg-authz-01, blind SQLi→wstg-injection/inpv-05.x, XSS→wstg-inpv-01,
Werkzeug→wstg-errh-02. All rank-1.

## Why the current path scores 0/7

`_categorize_endpoint` → `_skills_for_category` → keyword search over
metadata. Keyword matching maps "echoes {{7*7}}" to CIS-tomcat "path
delimiters" junk. Keyword and description-embedding retrieval both silently
dip into all 7,660 skills; the 125 web skills get swamped. **Restricting the
corpus to web skills is the single biggest fix and it's one filter line.**

## The escalation requirement (user's stated concern)

"Saw SQLi, loaded wstg-inpv-05, its payloads failed, next time recommend
something *creative*, not inpv-05 again."

Measured behavior:

1. **Exclusion is reliable and state-owned.** Excluding tried skills must
   live in code (world model already tracks `tested_techniques` /
   `failed_approaches`), not in a probabilistic model. Verified: with
   `inpv-05*` excluded, the retriever moves to `wstg-injection` →
   `athn-08` (SIP/overload?) → `inpv-09` etc. Never re-serves the failed
   skill. Zero-shot, deterministic. Laya and embeddings behave identically
   once exclusions apply — so exclusion is not a reason to buy Laya.

2. **"Creative" is a deck limitation, not a retriever limitation.** The WSTG
   deck has no "second-order SQLi", "filter-evasion SQLi", or "out-of-band
   SQLi" skill. The best in-deck escalation swaps dialect (MySQL→MS Access)
   which is wrong for the backend. If you want creative escalation, the deck
   needs those skills written (or chained via `chains_with`), and the
   retriever should be told the *failure signature* ("quotes filtered,
   no error channel") rather than "SQLi failed."

3. **Tag decay on failure helps.** A working scheme: on failed test against
   category X, penalize X's prior （降 `_CATEGORY_PRIOR`) so the *planner*
   also stops pushing branches the deck can't materially help with —
   planner and recommend tool then agree.

## Laya — honest negatives for this use case

- **No added accuracy** vs MiniLM on real scenario text (2/7 vs 6/6).
- **512-token English context** caps a flat choice over ~18 options; all
  125 web skills need staged or shortlist-first architecture — at which
  point MiniLM+exclusion already solved it.
- **Cold start ~3 min** (checkpoint download+load) and a 421 MB model per
  container host; jobs that restart per benchmark pay this every time.
- **Confidence-calibration warnings** out of the box ("invalid temperatures,
  confidence uncalibrated") — a property you don't want on an enforcement
  gate.
- **Two-stage routing is brittle**: first stage mispicked the category in
  095 (log-in phrasing → "authentication"), after which stage 2 can only be
  wrong.
- Its real strength — calibrated yes/no + small-choice decisions from noisy
  free text (e.g. "is this response actually interesting?", "exploit vs
  explore?") — is **not what skill selection is**; skill selection is
  retrieval, and retrieval wants embeddings over rich text.

Where Laya might still win: as the *explore-vs-exploit gate* that turns
planner advice into a binding decision (from the earlier discussion). That
hasn't been measured here and needs labeled trajectory data first.

## Recommended implementation (no Laya)

1. **Scope the index**: at exploit phase, build the embedding index from
   web skills only (125), embedding first ~1,500 chars of each SKILL.md.
   One-time ~1.5 s. Cache to disk (hash of dir mtime) for restarts.
2. **Exclusion**: subtract `world.tested_techniques`-derived skill names
   before ranking. Failures are permanent for the session.
3. **Failure-aware query**: when re-hitting a category after failure, form
   the query as `{obs} + "basic payloads failed: {failed_techniques}"` —
   this re-weights toward evasion/alternative content when present.
4. **Deck gaps**: add skills for second-order/OOB SQLi, filter-evasion XSS,
   LFI→log-poisoning/RCE escalation, Werkzeug PIN derivation — these are
   the precise gaps the misses exposed; retrieval can't invent them.
5. **Keep `skill action=search` for the LLM** (curated queries outperform
   raw observations), but make `recommend` the default path the *harness*
   calls automatically after each interesting response — zero extra turns.

## Files

- `poc/laya_recommend_poc.py` — full bench, rerunnable
- `.venv-laya-poc/` — isolated env (torch+laya+sentence-transformers ~2 GB);
  delete after the decision lands. No project dependency was added.
