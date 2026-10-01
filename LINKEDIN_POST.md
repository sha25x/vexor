# LinkedIn Post for Vexor

---

## Option 1: Announcement

**Introducing Vexor**

Been working on something for a while — an AI agent that does penetration testing autonomously.

The hard part wasn't getting an LLM to find vulnerabilities. It was getting it to stop making them up.

So I built evidence requirements into the core. Every finding needs proof that can be replayed and verified. No proof, no finding. The agent literally cannot file a hallucinated vulnerability.

It also can't go rogue — hard scope boundaries, budget limits, human review of everything.

Early results have been interesting. Planning to open-source soon.

#cybersecurity #AI #pentesting

---

## Option 2: Problem-Focused

**The problem with AI security tools**

They hallucinate. Confidently. "Found critical SQLi!" — no you didn't.

I spent the last few months solving this for penetration testing. Built an agent that requires cryptographic-style proof for every finding. Baseline behavior, exploit behavior, observable difference, replay verification.

The agent can discover real vulnerabilities autonomously. But it physically cannot report something it can't prove.

Working on open-sourcing it. More soon.

#cybersecurity #AI #infosec

---

## Option 3: Teaser

**What if your pentester couldn't lie to you?**

Not "wouldn't" — couldn't. Architecturally impossible.

That's what I've been building. An AI security agent with evidence requirements baked into the core.

It finds real bugs. It proves they're real. It can't do one without the other.

More details coming soon.

#cybersecurity #pentesting #AI

---

## Architecture Diagram (simplified)

```
    OPERATOR (you)
         |
         v
    VEXOR AGENT
    - Scope limits
    - Budget caps  
    - Skill library
         |
         v
    SUB-AGENTS (parallel)
    IDOR | SQLi | AuthZ | ...
         |
         v
    EVIDENCE STORE
    (proof required)
         |
         v
    VERIFIED FINDINGS
```

Keep the visual simple. The key message is: evidence-backed, can't hallucinate, human stays in control.

---

## Hashtags

#cybersecurity #pentesting #AI #infosec #appsec

---

## Continuation Post: Architecture Deep-Dive (Soft Launch)

*Attach: docs/diagrams/01-system-overview.png*

A few weeks ago I posted about Vexor — an autonomous AI pentester that can't hallucinate findings. A lot of you asked how it actually works under the hood.

Here's the architecture. (Diagram attached.)

The short version: Vexor is a hierarchical agent system where a primary LLM-driven agent coordinates specialized sub-agents, and every layer is bounded by hard enforcement — not prompts, not guidelines, actual runtime gates that block before execution.

Let me walk through the layers:

**The Agent Core**
One async Python process running a Claude-powered agent loop. 50 registered tools — HTTP requests, browser automation (Playwright), Burp Suite integration, bash, memory, and the intelligence tools (think, skill injection, phase management). The agent doesn't freestyle; it picks from a defined tool surface and every tool call passes through scope and budget checks before it fires.

**Sub-Agent Orchestration**
When the primary agent maps the attack surface, it dispatches specialized testers in parallel — IDOR/BOLA, injection (SQLi/XSS/SSTI), AuthZ, AuthN, SSRF, business logic. Each sub-agent gets its own system prompt, embedded methodology from the skill corpus, and a narrowed tool surface. They share a read-only context (discovered endpoints, failed approaches) and write findings to a central store.

One detail I'm particularly proud of: IDOR testers are hard-blocked if only one credential is available. No credential pair, no access control test. Sounds obvious, but most tools will happily iterate sequential IDs with a single token and call every 403 a "finding."

**The Evidence Chain**
This is the core differentiator. The agent cannot file a vulnerability directly. It can only call `log_candidate_finding`, and that call requires:

- A baseline receipt ID (normal request, recorded)
- An exploit receipt ID (payload request, recorded)
- An observable difference between the two

No receipts? Rejected before it hits the store. Receipts exist but responses are identical? Auto-refuted on verification. The verification replays the exploit request independently — if the differential doesn't reproduce, it gets flagged.

The LLM has zero ability to skip this. It's not a prompt instruction it could ignore. It's a runtime validator that rejects the tool call.

**Skill Corpus: 7,600+ Methodologies**
OWASP WSTG (91 skills), MITRE ATT&CK, CIS Benchmarks, NIST SP800-171/CSF v2.0. Loaded on-demand via semantic search — the agent calls `skill(query='sql injection')`, gets back structured methodology (objectives, test techniques, payloads, detection patterns), and executes against it. Never bulk-injected. The agent pulls what it needs, when it needs it.

**Trust Boundaries (bottom of the diagram)**
Three hard enforcement layers that the agent cannot override:

- ScopePolicy: every URL validated against host allowlist before the request leaves the process. Redirects checked too — no redirect-to-evil-host bypass.
- ExecutionBudget: hard caps on turns, HTTP requests, wall-clock time, parallel tasks. Exhausted = agent stops. No negotiation.
- CredentialStore: env-var references only. Secrets never appear in session files, logs, LLM context, or reports. Redacted at the boundary.

**The LLM Layer**
AWS Bedrock, Claude via HTTP. Prompt caching gives ~90% input token savings after the first turn (the system prompt + 50 tool schemas are substantial). The agent runs vanilla on the model — no fine-tuning, no jailbreaks, no custom model. The constraints are architectural, not model-dependent. Swap the model, the guardrails still hold.

**What's next**
Planning to open-source this. The goal is a pentesting harness where the trust boundaries are in the code, not in the prompt. If you're interested in early access or want to poke at the architecture, DM me.

(And yes — I know evidence-backed testing is a solved domain conceptually. The point was mapping those ideas directly into an LLM agent framework where the model's tendency to confabulate is treated as the primary threat model, not an afterthought.)

#cybersecurity #AI #pentesting #infosec #appsec #productsecurity #llm #agenticai

---

## Continuity Post #2: The Refactor — and the day our benchmark lied to us

*Attach: docs/diagrams/07-document-prove-report.png*

A few weeks ago I walked through how Vexor — my autonomous AI pentester — is built so it physically can't hallucinate findings. Since then I've been living in the code. Here's what changed, what broke, and the one bug that taught me the most.

**1. We collapsed the finding pipeline into one source of truth: Document → Prove → Report**

The old design had the agent write findings into one store, with a separate "assessor" deciding what was real. Two systems, two places for truth to drift. I deleted that whole path.

Now there's a single typed observation graph — a candidate ledger — and findings move through three gates:

- **Document:** the moment the agent sees something suspicious it calls `note_finding()`. No proof required yet. It lands on the ledger as `noticed` and is never lost. (You can't fix what you forget to write down.)
- **Prove:** `verify_finding()` with an explicit oracle. For a blind SQLi, oracle `time` — baseline vs. a `pg_sleep` payload, confirmed only on a real, repeated timing delta. For IDOR/data-leak, oracle `diff` — a benign baseline vs. the exploit, confirmed only on a stable, *reproducible* difference. An independent replay has to see the delta twice.
- **Report:** confirmed-with-PoC only. Zero unverified candidates may leak in — and that's now enforced by a check that scans the written report and fails if an unproven claim appears.

One ledger. Six states (noticed → triaged → verifying → confirmed/refuted/saturated). The agent writes to it; it is never the thing that decides truth.

**2. You can finally drive it (operator UX)**

The honest gap in v1: you set a target and it fired. No way to steer mid-run, approve a risky action, or see what it was actually doing. So I rebuilt the operator layer in the spirit of Claude Code:

- **Permission modes** — default / auto / plan / bypass, cycled with Shift-Tab. In default mode it asks before running bash or any mutating/outbound request; recon reads flow freely. Run it headless (benchmarks) and it auto-approves so nothing hangs.
- **Full-verbosity transcript** — every request, response body, and PoC proof inline. `/verbose` for the whole thing.
- **Live steering + Ctrl-C interrupt**, and a status line showing phase · turns · $cost · mode.

And I deleted the entire TypeScript TUI. One language, one process, copy-pasteable scrollback. Less surface, less to break.

**3. The day the benchmark lied — and why I trust it more now**

I pointed Vexor at OWASP Juice Shop and ran the proof stage. It came back: capture rate 0. **FAIL.**

Instead of tuning anything, I played devil's advocate against my own tool. I pulled one of its SQLi candidates and ran the exploit by hand — and it genuinely worked. It reproduced an admin JWT. The finding was real.

So the agent was right and the scoreboard was wrong. Root cause: I was measuring against a *shared, public* Juice Shop instance, and my "independent oracle" was `solved_after − solved_before` on its challenge tracker. Those challenges were **already solved** by other people before my run started — so the delta was zero even though the exploit landed. The measurement was blind, not the agent.

Fix: a clean local instance, 0/116 solved at start. Re-ran. The oracle credited three real solves. Same agent, honest number.

The lesson I keep coming back to: **when your metric disagrees with reality, fix the metric — don't nudge the number until it agrees with you.** I also found and hardened a report-stage gate that had quietly become a tautology (it couldn't fail); now it can.

**4. We also found a dead subsystem — and killed it**

While refactoring I discovered our semantic-memory layer (a ChromaDB/vector store) had been silently broken for a while — a dependency conflict meant its "recall similar past findings" was returning nothing, and nobody noticed. Why didn't continuity break? Because continuity never actually came from vectors. It comes from the typed world model (what's been tested, what failed, what's confirmed) plus an append-only, cache-stable message history. So I'm removing the vector layer entirely. Fewer moving parts, nothing lost. (Coming next: a tiny SQLite catalog and Cobalt-Strike-style parallel engagements — one console, several targets running at once, attach to whichever you want to steer.)

**How this differs from most OSS LLM-pentest harnesses**

Most of them trust the model's self-report — "I found SQLi" becomes a finding, wrapped in prompt instructions asking it to be careful. Vexor inverts that:

- It **cannot** file without a baseline receipt, an exploit receipt, and a reproducible, independently-replayed difference. No receipts → rejected. Identical responses → auto-refuted.
- The trust boundaries (scope allowlist, budget caps, env-only credentials, a bash guard that blocks container/host escape) are **runtime code**, not prompt text. Swap the model, they still hold.
- It's graded against an **independent** oracle it doesn't steer toward — and when that oracle turned out to be lying, I fixed the oracle, not the result.

Hallucination isn't an edge case here. It's the threat model.

Open-sourcing is still the plan. If you want to poke at the architecture or the evidence chain, DM me.

#cybersecurity #AI #pentesting #infosec #appsec #llm #agenticai #redteam #owasp
