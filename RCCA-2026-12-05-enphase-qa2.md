# RCCA: ***REMOVED*** QA2 Engagement (2026-12-05)

**Engagement:** `2026-12-05-173846-0dcd51-***REMOVED***`
**Target:** qa2.***REMOVED***
**Date:** 2026-12-05

---

## Summary

The engagement discovered 75+ endpoints but only tested ~10. The oracle
refuted 4 real findings. The report contains no reproducible PoCs. Session
expired mid-run with no recovery. Five root causes, all in Vexor's harness
code — not the LLM.

---

## F1: Recon endpoints invisible to planner

**Symptom:** Agent extracted 75+ API routes from the SPA JS bundle and stored
them via `add_fact(category="recon", key="api_surface", value="75+ API
endpoints: /api_internal/command_and_control, /bot/api, ...")`. Planner kept
proposing `authz` tests on `/robots.txt` and `/sitemap.xml` — the only
endpoints it could see.

**Root cause:** `add_fact` (`mcp_server.py:939-947`) stores the value string
and returns. It never parses endpoint-shaped tokens out of the value.
`build_plan` (`planner.py:432`) iterates `self.world.endpoints`, which is only
populated by `http_request` tool calls (each visited URL) and never by
`add_fact`. The 75+ endpoints sit in a prose string inside a single fact
(`category="recon"`) — a category the planner's fallback
(`category == "endpoint"`) doesn't check.

```
agent discovers 75+ endpoints
  → add_fact(category="recon", value="...long string...")
    → stored as one fact, never parsed
      → world.endpoints still has ~10 visited URLs
        → planner scores only those 10
          → plan suggests /robots.txt for authz
```

**Impact:** ~65 endpoints never entered the planning pool. No test cases
generated, no coverage, no steering questions asked. The engagement tested <15%
of the discovered attack surface.

**Fix:** In `add_fact`, after storing the fact, extract endpoint-shaped tokens
from the value and register them in `world.endpoints`.

```
mcp_server.py — add_fact():
  After w.add_fact(...), scan value for path patterns (regex: r'(/[a-zA-Z0-9_.*{}/\-]+)'),
  dedupe, call w.add_endpoint(ep) for each.
  ~15 lines. No new abstraction.
```

Trigger: any `add_fact` with `category in ("recon", "endpoint", "api_surface")`.
Conservative: only register paths that look like API routes (contain `/api`,
`/service`, `/app-api`, `/v[0-9]`, or have 2+ path segments). Skip wildcards
like `/api/*` — expand only concrete paths.

---

## F2: Oracle refutes real findings (auth-wall blindness)

**Symptom:** 4 of 6 verified candidates returned `"refuted", "no stable
differential"`. The agent manually noted these as confirmed in the TestLedger
because it had seen the vulnerable responses in the browser — but the oracle
disagreed.

**Root cause:** `verify_finding` (`mcp_server.py:554-578`) re-sends requests
via `_http_send` to compare baseline vs. exploit. On qa2, two layers block
this:

1. **nginx auth wall:** All requests without a valid session get 302 → `/login`
   (or 200 with the login page). Both baseline and exploit hit the same wall →
   identical responses → `differs()` returns False → "refuted".

2. **Session expired:** The session cookie expired at ~17:50 (transcript lines
   34-37, all returning 302). Every oracle call after that compared login-page
   vs. login-page.

The oracle's decision logic has no middle ground:

```python
# mcp_server.py:575-578
if d1 and reproduces:
    verdict = "confirmed"
else:
    verdict = "refuted"       # ← this is the bug
```

When both responses are identical auth-wall pages, the correct answer is
**"inconclusive"** — "I can't reach the endpoint", not "the vulnerability
doesn't exist". The oracle lacks:

- Auth-wall detection (recognizing when both responses are login/401/302)
- Session health checks (detecting expired session before firing requests)
- An "inconclusive" verdict state

**Evidence from transcript:**

| Line | Candidate | Exploit status | Baseline status | Body changed | Verdict | Actual |
|------|-----------|---------------|-----------------|--------------|---------|--------|
| 17 | c_ecb82d0e (authz dashboard) | 200 | 200 | true | confirmed | Correct |
| 18 | c_35ee5c21 (version leak) | 200 | 200 | false | refuted | Correct (session alive, legitimately same) |
| 19 | c_999e8f02 (C2 endpoint) | 403 | 200 | true | confirmed | Correct |
| 22 | c_6164eb51 (CSRF OTP) | 401 | 401 | false | **refuted** | **Wrong** — both hit expired session |
| 38 | c_ff0e2063 (IDOR site-device) | 200 | 200 | false | **refuted** | **Wrong** — both hit login page |
| 41 | c_221e09ed (no-auth site-device) | 200 | 200 | false | **refuted** | **Wrong** — both hit login page |
| 48 | c_868e27e9 (JWT non-HttpOnly) | 200 | 200 | false | **refuted** | **Wrong** — same URL used for both |

**Fix:** Add auth-wall detection and an "inconclusive" verdict.

```
mcp_server.py — verify_finding(), after getting rb and rt:

1. Auth-wall sniff: if both responses are 302 with Location: /login,
   or both are 401, or both bodies contain a login form signature
   (e.g. "authenticity_token" + "user[email]"), return:
     verdict = "inconclusive"
     reason = "auth wall — both requests hit login/401, session may be expired"

2. Session health pre-check: before firing baseline/exploit, send a
   lightweight probe (HEAD to a known-authenticated URL from world.endpoints).
   If it returns 302/401, return:
     verdict = "needs_reauth"
     reason = "session expired — re-authenticate before verifying"

3. Keep "refuted" only for cases where both requests reach the target
   and produce genuinely identical responses.

~25 lines changed in the diff oracle block.
```

Candidate lifecycle change: `inconclusive` and `needs_reauth` should leave the
candidate in `noticed` or `verifying` state — NOT transition to `refuted`.
The candidate stays open for retry after re-auth.

---

## F3: Session expired mid-engagement, no recovery

**Symptom:** At ~17:50 (transcript lines 34-37), all requests started
returning 302 → `/login`. The agent never re-authenticated. The second half
of the engagement ran unauthenticated — oracle verifications, endpoint probes,
and dispatch tasks all hit the login wall.

**Root cause:** No session health monitoring exists. `_http_send`
(`mcp_server.py:218-258`) fires requests and returns results. Nothing in the
agent loop checks whether a 302-to-login means "session expired" vs "endpoint
actually redirects". The `http_request` tool's post-hook (`tools.py:1067`)
registers the endpoint and checks for interesting responses, but doesn't
detect auth loss.

The `_fingerprint_and_enforce` call (`mcp_server.py:249`) inspects headers
for security fingerprinting — but not for session validity.

**Fix:** Add session-expiry detection to `_http_send` or the http_request
post-hook.

```
mcp_server.py — _http_send() or the caller:

After getting response, if:
  - status == 302 AND Location header points to /login (or /auth, /signin)
  - AND the original URL was NOT /login itself
  - AND the engagement has an authenticated session on record
Then:
  - Set st.session_expired = True
  - Append to result: {"_session_warning": "session expired — re-authenticate"}

tools.py — post-hook for http_request:
  If 3+ consecutive requests return 302-to-login on non-login URLs,
  inject a hard nag into the response:
    "_session_expired": "Session lost. Re-authenticate before continuing."

~20 lines total.
```

This doesn't auto-re-auth (that needs credentials, which are user-controlled).
It surfaces the problem so the agent or operator can act instead of burning
the remaining budget against a login wall.

---

## F4: Report has no reproducible PoCs

**Symptom:** REPORT.md contains hand-written HTTP snippets like:

```
GET /service/site-device/api/v1/systems/711252793
Accept: application/json
(no Cookie, no Authorization)

→ 200 OK { ... }
```

No curl commands. No baseline comparisons. No oracle proof statements. Not
generated by `reporter.py`.

**Root cause:** Two compounding failures:

1. **Reporter excluded most findings.** `_graph_findings` (`reporter.py:710-729`)
   filters `c.state == "confirmed"`. Only 2 of 8 candidates were confirmed by
   the oracle (F2 above). The other 6 (4 refuted, 2 never verified) are
   invisible to the reporter.

2. **No `exploit_excerpt` saved.** `verify_finding` doesn't store the actual
   response body in the PoC data. `reporter.py:769` reads
   `poc.get("exploit_excerpt")` — but verify_finding never sets it. Even the 2
   confirmed findings would have empty response sections.

3. **Agent wrote the report manually.** Because the reporter pipeline couldn't
   produce a useful report (most findings excluded, no response data), the LLM
   agent wrote REPORT.md as free-form prose. The PoCs are from the agent's
   memory, not from structured PoC data.

**Fix (two parts):**

**4a: Save exploit_excerpt in verify_finding:**

```
mcp_server.py — verify_finding(), after getting rt:

poc["exploit_excerpt"] = (rt.get("body") or "")[:2000]
poc["baseline_excerpt"] = (rb.get("body") or "")[:1000]

2 lines. reporter.py already reads these fields.
```

**4b: Include ledger-confirmed findings in report:**

```
reporter.py — _graph_findings():

Currently: only candidates with state == "confirmed"
Change: also include candidates where:
  - state is "noticed" or "inconclusive" (new F2 state)
  - AND a matching TestLedger record has outcome == "confirmed"

Tag these as "operator-confirmed, oracle inconclusive" so the report
distinguishes machine-proven from manually-attested findings.

~15 lines in _graph_findings().
```

This bridges the gap: the agent did `record_test(outcome="confirmed")` for
the IDOR and broken-access-control findings (transcript lines 39, 42). The
TestLedger says confirmed. The candidate says refuted. Currently the report
follows the candidate and drops the finding. After the fix, it follows the
stronger evidence.

---

## F5: Planner pool stagnation (low-value endpoint cycling)

**Symptom:** `get_plan` (transcript lines 26, 49) repeatedly suggests testing
`/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt` for `authz`. These
are meta-endpoints that all 302 to `/login` — zero attack surface. Meanwhile
75+ real endpoints sit untested.

**Root cause:** This is a downstream effect of F1 (endpoints not registered)
but also has its own planner-side issue: `_default_categorize`
(`planner.py:316-336`) categorizes every endpoint that doesn't match any
keyword heuristic as `["authz"]` (the fallback at line 336). Meta-endpoints
like `/robots.txt` don't match any keyword, so they get `authz` as their only
category with the full 0.25 prior — the same score as actual auth surfaces.

The planner also doesn't deprioritize endpoints that always return 302. A
redirect-to-login is boring — it means "you're not authenticated for this
path", not "test this for authz". But the planner treats it identically to a
200 response.

**Fix:**

```
planner.py — score_branch():

Add a redirect/boring penalty: if world.test_ledger or world.facts show
that this endpoint always returns 302-to-login or 401, apply a 0.1x penalty.
Endpoints that have never returned a meaningful response shouldn't compete
with endpoints that have.

~10 lines in score_branch() after the _tested_penalty check.
```

Also consider: `_default_categorize` should return `[]` (skip) for well-known
meta-paths (`/robots.txt`, `/sitemap.xml`, `/.well-known/*`, `/favicon.ico`)
instead of `["authz"]`. These don't need security testing.

---

## F6: Cross-service leads not pursued (SAML/SSO/Salesforce)

**Symptom:** The agent discovered a full SAML SSO URL in the
`/app-api/data_without_site` response (transcript line 24):

```
https://sso-stg.qa-***REMOVED***/clients?
  email=gamerskc4@gmail.com
  &entity=https://***REMOVED***
  &sid=0ce7fed24b2518312c445b89ebd4a024
  &utm_source=enlighten-qa2
```

This hands the agent three distinct attack surfaces on a plate:

1. **`sso-stg.qa-***REMOVED***`** — staging SSO service, likely weaker
   hardening than production
2. **`***REMOVED***`** — Salesforce UAT sandbox,
   often has default/weak configurations
3. **The SAML flow parameters themselves** — `email`, `entity`, `sid` are all
   attacker-controllable inputs

A pentester would immediately pursue:

- **Email parameter tampering:** change `email=` to another user's address —
  does the SSO flow authenticate you as them?
- **Entity switching:** change `entity=` to an attacker-controlled SP — does
  the IdP issue assertions to arbitrary relying parties?
- **Session ID replay:** the `sid` is the Rails session ID in a URL — is this
  a session fixation vector? Can you pre-set someone's session via a crafted
  link?
- **SSO endpoint probing:** does `sso-stg.qa-***REMOVED***` expose
  metadata, debug endpoints, or admin panels?
- **SAML signature bypass:** alg confusion, comment injection in NameID,
  assertion replay
- **RelayState open redirect:** standard SAML attack vector
- **Salesforce sandbox recon:** default endpoints, API version disclosure,
  connected app enumeration

The agent did none of this. It noted `"SAML SSO URL embeds session ID in query
param"` as a medium info-disclosure finding and moved on. The SSO host, the
Salesforce sandbox, and the SAML flow parameters were never probed, tested, or
even flagged for follow-up.

**Root cause (three layers):**

**6a: No cross-service lead extraction.** When the agent encounters a URL
pointing to a different host (sso-stg, salesforce), nothing in the harness
extracts that as a potential target or related service. `add_fact` stores it
as prose. The planner never sees it. There's no concept of "related
infrastructure discovered during engagement."

**6b: Planner has no SAML/SSO attack vocabulary.** `_default_categorize`
(`planner.py:326`) matches `oauth` but not `saml`, `sso`, `federation`,
`idp`, or `sp`. `_EDGE_CASE_CATALOG` (`planner.py:107-112`) has `authn`
scenarios for JWT and session attacks but nothing about SAML flows. The
planner literally cannot suggest SAML testing — it has no category, no
scenarios, no vocabulary for it.

**6c: No scope-expansion question.** The SSO host is a different subdomain
(`sso-stg.qa-***REMOVED***` vs `qa2.***REMOVED***`). Testing it
might be out of scope. But the agent never asked. There's no mechanism in
the agent loop to say "I found related infrastructure at X — is this in
scope?" When the agent encounters a cross-domain lead, it should surface a
steering question to the operator.

**Fix (three parts):**

**6a: Extract related hosts from facts and responses.**

```
mcp_server.py or tools.py — http_request post-hook:

When a response body contains URLs pointing to *.***REMOVED*** (or
same parent domain as target), extract unique hostnames and store them
as facts: add_fact(category="related_infra", key=hostname, value=context).

~15 lines. Regex: r'https?://([a-z0-9._-]+\.***REMOVED***\.com)'
adapted to target's registered domain.
```

**6b: Add SAML/SSO to planner vocabulary.**

```
planner.py:

_default_categorize: add "sso", "saml", "idp", "federation" to the
  authn keyword list (line 326). One line change.

_EDGE_CASE_CATALOG["authn"]: add SAML-specific scenarios:
  - "SAML email/NameID substitution — authenticate as another user"
  - "Entity/audience manipulation — issue assertions to attacker SP"
  - "RelayState open redirect in SSO flow"
  - "SAML signature bypass: alg confusion, comment injection"
  ~4 lines.

_CATEGORY_PRIOR: no change needed — "authn" already has 0.18 prior.
```

**6c: Steering question on cross-domain leads.**

```
world_model.py or mcp_server.py:

When add_fact stores a related_infra fact with a hostname NOT matching
the engagement's target domain exactly, inject a nag into the next
tool response:

  "_scope_question": "Discovered related service: sso-stg.qa-***REMOVED***
   (SAML SSO provider). Is this in scope for testing?"

This surfaces the question to the operator without blocking. The agent
can proceed with in-scope work while waiting for an answer.

~10 lines.
```

---

## F7: Subagents never spawned (dispatch specs dropped on the floor)

**Symptom:** The transcript shows zero subagent activity. No `vexor_init` with
`resume_engagement`, no specialist tool calls, no parallel testing. The entire
engagement was single-threaded — one agent doing everything.

**Evidence:** The trigger engine fired twice, generating dispatch specs:

- **Line 27** (17:48:42): `_dispatch` with `trig_authz_b96c48` — triggered by
  `phase_gate(phase_2): "Recon complete, 10 attack classes untested"`. Task:
  test AUTHZ on 6 endpoints with specialist prompt.
- **Line 50** (17:53:46): `_dispatch` with `trig_authz_0f030c` — triggered by
  `phase_gate(phase_4): "Recon complete, 3 attack classes untested"`. Task:
  test AUTHZ on 5 endpoints.

Both dispatch specs were generated correctly and piggy-backed onto the tool
responses as `_dispatch` JSON metadata. But nothing consumed them. The
`vexor_auto_dispatch` tool (which exists and works) was also never called.

**Root cause:** The `_dispatch` mechanism (`mcp_server.py:636-761`) is
**advisory only** — it generates task specs and embeds them in the tool
response JSON. The design assumption (line 636-637: *"The harness sees them
and spawns agents — Vexor doesn't wait to be asked"*) requires the **host
LLM** to:

1. Parse the `_dispatch` key from the tool response
2. Recognize it as a spawn instruction
3. Call `run_subagent` (or equivalent) with the system prompt and objective
4. Have the subagent call `vexor_init(resume_engagement=...)` to join the
   shared engagement

The host LLM (Claude via MCP) apparently ignored the `_dispatch` metadata
entirely. It's buried inside a large JSON response alongside `_coverage`,
`_next`, and `_verify_nag` — all advisory nudges that compete for the LLM's
attention. The LLM read the tool result, saw the `"added": true` or
`"recorded": true` primary result, and moved on.

This is a **protocol gap**: Vexor generates dispatch specs but has no
mechanism to ensure they're acted on. The host harness is trusted to spawn
agents, but there's no contract, no escalation, and no fallback if it
doesn't.

**Fix:**

```
Two options (not mutually exclusive):

Option A: Explicit tool call, not metadata.
  Instead of piggy-backing _dispatch on tool responses, have the trigger
  engine return a top-level "action_required" response that the LLM
  can't miss:

    {"action_required": "spawn_subagents",
     "tasks": [...],
     "instruction": "Call vexor_auto_dispatch or spawn these agents now."}

  This makes the dispatch instruction the PRIMARY result, not sideband
  metadata. ~10 lines in _maybe_dispatch.

Option B: Self-dispatch via vexor_auto_dispatch.
  When phase_gate fires and _dispatch specs are generated, also inject
  a hard nag into the response:

    "_action": "CALL vexor_auto_dispatch NOW — 10 attack classes untested"

  Stronger than _dispatch metadata — it's an explicit instruction the LLM
  is trained to follow. ~5 lines.

Option C: Server-side auto-spawn (requires subagent_model).
  When _dispatch fires and st.subagent_model is set, spawn the agents
  directly from mcp_server.py using dispatch_testers(mode="local_llm")
  instead of waiting for the host. This removes the host LLM from the
  critical path entirely. Already partially implemented — dispatch_testers
  mode="local_llm" exists but was never triggered automatically.
  ~15 lines to wire the auto-trigger.
```

---

## F8: Blue-team control hypotheses never ran (planner has no LLM)

**Symptom:** The transcript shows zero control hypothesis facts (`kind=
control_model`). No defensive analysis, no WAF bypass predictions, no
"hunt the exception" patterns. The agent tested each endpoint in isolation
with no model of the defense it was attacking.

**Root cause:** The control hypothesis step lives inside `_llm_propose`
(`planner.py:568-580`). It fires when `_CONTROL_HYPOTHESES_ENABLED` is true
AND the ledger has >= 3 WAF blocks or >= 5 no_signal records. The flag
defaults to enabled (`planner.py:40`).

But `_llm_propose` is only called from `propose_scenarios` (`planner.py:472`),
which has an early return:

```python
# planner.py:477-478
if not self.llm:
    return
```

The planner is created at `mcp_server.py:290` and `mcp_server.py:304`:

```python
planner = Planner(world)  # no llm argument
```

`self.llm` is `None`. `propose_scenarios` returns immediately. The entire
LLM-driven proposal path — evidence-anchored scenarios, control hypotheses,
blue-team analysis, stagnation-aware replanning — is **dead code in MCP
mode**.

The engagement had 11 `no_signal` records (well above the >= 5 threshold)
and clear defensive fingerprints (nginx auth wall, CSRF tokens, CSP headers).
A control hypothesis would have predicted "nginx prefix-match middleware on
/service/* — look for path traversal bypass or direct-IP access" and
potentially guided the agent to the broken-access-control finding faster.

**What was lost:**

The blue-team step was designed (DESIGN.md Phase 3) to produce:

```
control_name: nginx_auth_middleware
predicted_bypasses: path traversal (/../), direct IP, internal header spoof
falsifier: "a 200 on /service/* without session cookie refutes this"
```

This would have been exactly right for the site-device finding — the service
responds 200 without auth when requests bypass the nginx layer. Instead the
agent stumbled onto it via browser testing and the oracle couldn't reproduce
it.

**Fix:**

```
mcp_server.py — init_engagement (lines 290, 304):

Wire the planner's LLM to the same provider the host uses:

  from vexor.llm import LLMClient  # already exists
  llm = LLMClient.from_env()       # reads OPENROUTER_API_KEY / OPENAI_API_KEY
  planner = Planner(world, llm=llm)

If no API key is available, planner.llm stays None and the path degrades
gracefully (propose_scenarios already handles this). No behavior change
for users without keys.

~5 lines. The LLMClient already exists and is used by dispatch_testers
mode="local_llm". This just wires it into the planner where it was always
meant to be.
```

Fallback for no-LLM environments: extract the blue-team prompt into a
standalone tool (`vexor_hypothesize_controls`) that the host LLM can call
directly. The host LLM IS an LLM — it can run the blue-team analysis
itself if given the right prompt and evidence. ~30 lines for a new MCP tool
that returns the prompt + evidence block for the host to reason over.

---

## F9: No JS analysis — DOM XSS / XSS class entirely untested

**Symptom:** XSS appears as "untested" in every plan output throughout the
engagement (transcript lines 26, 49). The agent received 78K of HTML
containing inline JavaScript, jQuery 1.7.1 (`CVE-prone` — noted in its own
recon fact), multiple `<script src="...">` tags, OneTrust SDK, and GTM —
and never analyzed any of it. Zero external JS fetches, zero sink/source
mapping, zero reflection testing, zero DOM XSS probing.

**What the agent had:**

The login page alone (line 6, 78K body) contained:
- Inline JS: `window.OptanonWrapper`, locale handling, GTM dataLayer push
- External scripts: OneTrust SDK, jQuery 1.7.1, Rails UJS, app-specific
  bundles with SPA route definitions
- CSP: `style-src 'self' https: 'unsafe-inline'` — no `script-src` directive
  at all (defaults to permissive), making script injection viable if a
  reflection point exists
- `X-XSS-Protection: 1; mode=block` — legacy header, Chrome removed support
  in 2019, provides no actual protection

A pentester would immediately:
1. Fetch each `<script src>` URL to find DOM sinks (innerHTML, .html(),
   document.write, eval, Function(), setTimeout/setInterval with string arg,
   postMessage handlers)
2. Map sources (location.hash, location.search, document.referrer,
   window.name, postMessage origin)
3. Trace source→sink flows for DOM XSS
4. Test reflected XSS on every parameter that echoes in HTML
5. Test stored XSS on user-writable fields that render in other contexts
   (admin panels, dashboards, notifications)

**Root cause (two layers):**

**9a: No JS analysis in the recon/post-hook pipeline.** When `http_request`
returns HTML with `<script>` tags, the post-hook (`tools.py:1067-1130`)
records the endpoint, checks for "interesting" responses (SQL errors, stack
traces), and runs canary probes — but never extracts `<script src>` URLs,
never fetches JS files, never scans for DOM sinks/sources. The
`_response_is_interesting` heuristic (`tools.py:77-89`) only checks for
5xx status and error patterns. HTML with JS is not "interesting" to it.

The `vexor_parallel_recon` tool has a `js_secrets_scan` task in its default
set, but that's for secrets (API keys, tokens) in JS files — not for DOM
sink/source analysis. And it was never called in this engagement anyway.

**9b: Planner has no XSS-triggering signal from recon.** The planner scores
XSS via `_CATEGORY_PRIOR["xss"] = 0.12` and `_EDGE_CASE_CATALOG["xss"]`
scenarios. But without a "lead" fact flagging JS-heavy pages or specific
sinks, XSS branches score low and lose to authz/idor. The planner needs
concrete evidence ("page has innerHTML sink fed by location.hash") to
prioritize XSS over generic authz testing.

**Fix:**

```
tools.py — http_request post-hook (after _response_is_interesting check):

When response Content-Type is text/html and body contains <script:
1. Extract <script src="..."> URLs (regex, ~3 lines)
2. Store as fact: add_fact("recon", "js_scripts", urls_joined)
3. Scan inline JS + first 2 external scripts for DOM sink patterns:
   innerHTML, .html(, document.write, eval(, Function(,
   postMessage, setTimeout/setInterval with string arg
4. If sinks found, store as lead fact:
   add_fact("lead", endpoint, "DOM sinks: innerHTML, .html() — XSS candidate")

This turns JS-heavy pages into planner leads. The existing _lead_bonus
(planner.py:390-398) then boosts the endpoint's XSS score automatically.

~25 lines in tools.py. No new files, no new abstractions — reuses
existing add_fact("lead", ...) → _lead_bonus path.
```

Also add to `_EDGE_CASE_CATALOG["xss"]`:

```
"Fetch all <script src> URLs from HTML responses — map DOM sinks "
"(innerHTML, .html(), document.write, eval, postMessage handlers) "
"and sources (location.hash/search, document.referrer, window.name)"
```

This makes the planner's scenario suggestions actionable for DOM XSS,
not just generic "DOM flow: fragment/referrer into known sinks."

---

## F10: CVE/version lookup never performed despite known versions

**Symptom:** The agent fingerprinted multiple technologies with specific
versions and never looked up known vulnerabilities for any of them:

- **jQuery 1.7.1** — the agent itself wrote `"CVE-prone"` in the tech_stack
  fact (line 7) and never followed up
- **Ruby on Rails** (Enlighten 4) — version-specific CVEs for auth bypass,
  RCE, parameter injection
- **nginx** — version not extracted but server header present
- **Spring Boot** — behind `/service/*` microservices
- **OneTrust SDK** — third-party JS with its own CVE history

The CVE MCP server was available throughout the engagement with `nvd_search`,
`cve_by_product`, `osv_query`, `kev_check`, `epss_score`, `ghsa_search` —
none were called. Zero CVE lookups. A pentester would immediately run version
fingerprints through NVD/GHSA to find known exploit chains.

For jQuery 1.7.1 alone, there are DOM XSS CVEs (CVE-2012-6708, CVE-2015-9251,
CVE-2019-11358, CVE-2020-11022/23) that directly inform the XSS testing
strategy (F9). The agent had the version, wrote "CVE-prone", and never looked
up which CVEs or how to exploit them.

**Root cause:**

**10a: No CVE-lookup trigger on tech_stack facts.** When `add_fact(category=
"tech_stack", ...)` stores version information, nothing prompts the host LLM
to query the CVE MCP. The fact is stored and forgotten. The planner doesn't
read tech_stack facts for version-specific attack prioritization.

**10b: CVE MCP is a host-side tool, invisible to Vexor internals.** The CVE
MCP server is available to the host LLM (***REMOVED***/Claude) but Vexor's
mcp_server.py can't call it directly. There's no bridge and no nag telling
the host "you have CVE tools — use them when versions are discovered."

**Fix:**

```
mcp_server.py — add_fact, when category == "tech_stack":

Regex-extract version patterns from the value string:
  r'(\b[a-zA-Z][\w.-]+)\s+(\d+\.\d+(?:\.\d+)?)\b'
  → matches "jQuery 1.7.1", "Rails 7.0.4", "nginx 1.24.0" etc.

For each (product, version) pair, inject a nag into the tool response:

  "_cve_lookup": "Tech versions discovered: jQuery 1.7.1, Rails (Enlighten 4).
   Use CVE tools (nvd_search, cve_by_product, kev_check) to find known
   vulnerabilities for these versions. Prioritize any with EPSS > 0.1 or
   KEV listing."

~10 lines. Advisory nag only — the host LLM does the actual lookup
using its CVE MCP tools.
```

---

## Fix priority and sizing

| # | Fix | Root cause | Lines changed | Risk | Priority |
|---|-----|-----------|---------------|------|----------|
| F2 | Oracle: inconclusive verdict + auth-wall detection | Oracle refutes real findings | ~25 in mcp_server.py | Low — additive, no behavior change for genuine confirms/refutes | **P0** |
| F1 | add_fact: extract endpoints from recon facts | Planner can't see discovered endpoints | ~15 in mcp_server.py | Low — additive, existing endpoints unaffected | **P0** |
| F8 | Wire planner LLM in MCP mode | Blue-team + evidence-anchored scenarios dead | ~5 in mcp_server.py | Low — graceful degrade if no key | **P0** |
| F7 | Dispatch specs → hard nag or self-spawn | Subagents never spawned | ~10-15 in mcp_server.py | Medium — changes dispatch from advisory to imperative | **P0** |
| F3 | Session expiry detection + nag | Blind testing against login wall | ~20 across mcp_server.py + tools.py | Low — advisory only, doesn't change request behavior | **P1** |
| F4a | Save exploit_excerpt in verify_finding | No response data in PoCs | 2 lines in mcp_server.py | None | **P1** |
| F4b | Reporter: include ledger-confirmed findings | Report drops real findings | ~15 in reporter.py | Medium — changes what goes into the report | **P1** |
| F6b | Planner: SAML/SSO attack vocabulary | No SAML scenarios in planner | ~5 in planner.py | None — additive catalog entries | **P1** |
| F9 | JS sink/source extraction on HTML responses | XSS class entirely untested | ~25 in tools.py + ~2 in planner.py | Low — additive lead facts | **P1** |
| F10 | CVE lookup nag on tech_stack version facts | Known vulns never looked up | ~10 in mcp_server.py | None — advisory nag only | **P1** |
| F5 | Planner: boring-endpoint penalty | Stale plan cycling | ~10 in planner.py | Low — scoring change, doesn't block anything | **P2** |
| F6a | Extract related hosts from responses | Cross-service leads ignored | ~15 in mcp_server.py or tools.py | Low — additive facts | **P2** |
| F6c | Scope-expansion steering question | No prompt to operator on new domains | ~10 in mcp_server.py | Low — advisory nag only | **P2** |

Total: ~184 lines changed across 4 files. No new files. No new abstractions.

---

## Verification plan

After implementing fixes, re-run against the same qa2 engagement data:

1. **F1:** Load world.json, call `add_fact` with the same recon value string.
   Assert `world.endpoints` now contains the extracted paths.
2. **F2:** Mock `_http_send` to return 302-to-login for both baseline and
   exploit. Assert verdict is `"inconclusive"`, not `"refuted"`. Assert
   candidate stays in `noticed`/`verifying` state.
3. **F3:** Mock 3 consecutive 302-to-login responses. Assert
   `_session_warning` or `_session_expired` appears in result dict.
4. **F4a:** After a confirmed verify_finding, assert `poc["exploit_excerpt"]`
   is non-empty.
5. **F4b:** Create a world with a refuted candidate but a matching
   `TestRecord(outcome="confirmed")`. Assert `_graph_findings` includes it.
6. **F5:** Score an endpoint whose only ledger records are 302-to-login.
   Assert score is penalized vs. a fresh endpoint.
7. **F6b:** Call `_default_categorize` on an endpoint containing "sso" or
   "saml". Assert `"authn"` is in the returned categories.
8. **F6a:** Mock an http_request response whose body contains
   `https://sso-stg.qa-***REMOVED***/clients?...`. Assert a
   `related_infra` fact is created with that hostname.
9. **F6c:** After a `related_infra` fact is added for a cross-domain host,
   assert `_scope_question` appears in the next tool response.
10. **F7:** Generate a `_dispatch` with phase_gate trigger. Assert response
    contains `_action` nag with explicit "CALL vexor_auto_dispatch" (Option B),
    OR assert dispatch_testers is auto-invoked (Option C). Verify at least
    one subagent task spec reaches execution.
11. **F8:** Create `Planner(world, llm=LLMClient.from_env())` with a valid
    API key. Add 6+ `no_signal` TestRecords. Call `propose_scenarios`. Assert
    blue-team prompt block appears in `_llm_propose` call. Assert at least
    one `control_model` fact is written to world.
12. **F9:** Feed an HTML response with `<script src="app.js">` and inline JS
    containing `innerHTML` through the http_request post-hook. Assert a
    `lead` fact is created mentioning DOM sinks. Assert `js_scripts` recon
    fact contains the script URL.
