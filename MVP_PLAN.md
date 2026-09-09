# Vexor MVP: Trust Boundaries Plan

## Product Boundary

Ship a **supervised assistant for authorized web/API security assessments**.

The operator defines scope and budget. Vexor performs bounded, scope-checked
testing and produces evidence-backed findings that are filed immediately.
The operator can `/dismiss` any false positive.

Not in this MVP:

- unsupervised autonomous pentesting;
- arbitrary LLM-controlled shell execution on the host;
- post-exploitation, C2, lateral movement, or red-team infrastructure;
- multi-tenant/cloud architecture;
- universal vulnerability oracles;
- more agent personas, scanners, or skill libraries.

## Ponytail Constraints

1. Reuse the existing `Session`, `ToolRegistry`, `http_client`, browser, Burp,
   and reporting paths where possible.
2. Use the Python standard library for new runtime primitives: `urllib.parse`,
   `ipaddress`, `asyncio`, `threading`, `time`, `tempfile`, and `sqlite3` only
   if atomic JSON writes cannot meet a defined requirement.
3. Keep one shared policy implementation. Do not add per-tool copies of URL,
   budget, redaction, or finding validation logic.
4. Do not add abstractions without two real callers.
5. Every non-trivial change gets the smallest runnable automated check.

---

# Gate 0: Test Harness

## Build

Create standard-library `unittest` tests unless an existing test runner is
already installed and used by this repo. Tests must use temporary directories
and mock/local transports only.

Initial test modules:

- `tests/test_scope_policy.py`
- `tests/test_execution_budget.py`
- `tests/test_candidate_findings.py`
- `tests/test_session_integrity.py`
- `tests/test_redaction.py`

## Pass

- `python3 -m unittest discover -s tests` exits 0.
- Tests make no public-network requests.
- Tests require no Bedrock, AWS, browser, Docker, or target credentials.
- Tests leave no files outside their temporary directories.

## Fail / Block Pilot

- Tests require a live external target or LLM credential.
- Tests mutate user session data outside a temporary directory.
- The suite is non-deterministic on repeated runs.

---

# Gate 1: Engagement Scope Enforcement

## Build

Add an explicit engagement configuration and one shared `ScopePolicy`.

Minimum configuration:

```yaml
engagement:
  id: local-demo
  allowed_hosts:
    - app.test.local
    - api.test.local
  allow_subdomains: false
  excluded_hosts: []
```

Minimum API:

```python
ScopePolicy.from_config(...)
ScopePolicy.validate_url(url)
ScopePolicy.validate_redirect(source_url, destination_url)
ScopePolicy.validate_host(hostname)
```

Integrate the policy before transport or navigation into:

- `http_request`;
- `webfetch`;
- browser navigation;
- Burp request replay/send;
- parallel reconnaissance target generation.

Every denial becomes an audit event containing operation, normalized host,
reason, and task/session ID. It must not include credential values.

### Raw bash boundary

Do not claim that parsing arbitrary shell text makes `shell=True` safe. For the
MVP, agent-directed raw `bash` is disabled by default or limited to typed,
scope-aware wrappers. Operator-directed shell use is explicitly separate.

## Pass

| Scenario | Required result |
|---|---|
| `https://app.test.local/x` | Allowed |
| `https://api.test.local/x` | Allowed |
| `https://evil.test.local/x` | Rejected before transport |
| `https://app.test.local.evil.org/x` | Rejected |
| `https://sub.app.test.local/x`, subdomains disabled | Rejected |
| Allowed URL redirects to `evil.test.local` | Redirect rejected; no second request |
| Browser navigation off scope | Rejected |
| Burp replay off scope | Rejected |
| Scope denial audit event | Correct fields; no secrets |

## Fail / Block Pilot

- Any first-party request reaches an unapproved host.
- Redirects bypass the scope policy.
- HTTP, browser, and Burp interpret scope differently.
- Scope derives only from a prompt or arbitrary session memory.

---

# Gate 2: Hard Execution Budgets

## Build

Create one shared `ExecutionBudget` per assessment.

```python
max_agent_turns = 50
max_subagent_turns = 20
max_http_requests = 500
max_duration_seconds = 3600
max_parallel_tasks = 3
```

Minimum API:

```python
budget.consume_agent_turn()
budget.consume_http_request()
budget.can_spawn_subagent()
budget.check_deadline()
budget.stop_reason
```

Use it in the main agent loop, subagent loops, HTTP/browser/Burp operations,
parallel recon, and report metadata.

Completion states are exactly:

```text
completed | budget_exhausted | cancelled | failed
```

## Pass

| Scenario | Required result |
|---|---|
| Main loop limit = 2 turns | At most 2 invocations; exits `budget_exhausted` |
| HTTP limit = 3 | Requests 1–3 allowed; fourth rejected before transport |
| Deadline expired before run | No action starts; exits `budget_exhausted` |
| Parallel task limit = 2 | Third spawn rejected and audited |
| Subagent turn limit = 1 | Executes at most one LLM turn |
| `/stop` during active work | Pending work cancels; state becomes `cancelled` |
| Final report | Includes limits, elapsed time, turns, requests, and completion state |

## Fail / Block Pilot

- Any tool path bypasses a budget counter.
- The main loop remains unbounded.
- Exhaustion produces an uncaught exception.
- Cancellation leaves an assessment marked `running`.

---

# Gate 3: Evidence-Backed Candidate Findings

## Build

Replace direct model-created confirmed findings with:

```text
draft -> candidate -> confirmed | dismissed
```

The LLM can only call `log_candidate_finding`. It cannot create a confirmed
finding.

Required candidate fields:

```text
title
severity_estimate
endpoint
attack_vector
baseline_receipt_id
test_receipt_id
baseline_excerpt
test_excerpt
observable_difference
replay_request
task_id
created_at
```

The candidate validator must confirm:

- receipt IDs exist;
- endpoint is in scope;
- baseline, test, and observable difference are non-empty;
- replay data references a credential ID, never a secret literal.

Add operator commands:

```text
/candidates
/candidate <id>
/confirm <id>
/dismiss <id>
```

The existing assessor may make a recommendation, but only explicit operator
input can confirm or dismiss a candidate.

## Pass

| Scenario | Required result |
|---|---|
| Missing baseline receipt | Rejected |
| Missing test receipt | Rejected |
| No observable difference | Rejected |
| Unknown receipt ID | Rejected |
| Off-scope endpoint | Rejected |
| Valid evidence package | Candidate created |
| Model requests `confirmed` status | Rejected |
| Operator confirms candidate | Status changes; audit event written |
| Operator dismisses candidate | Status changes; reason retained |
| Generated report | Separates confirmed, candidate, and dismissed sections |

## Fail / Block Pilot

- An LLM tool call can confirm a finding.
- A candidate is rendered as confirmed in any report.
- Evidence is prose-only with no linked tool receipt.
- Replay output includes secret values.

---

# Gate 4: Session Integrity Under Parallel Work

## Build

Keep JSON sessions for the single-process MVP only if all mutations route
through a single writer protected by an in-process lock and atomic persistence:

```text
temporary file -> flush/fsync -> atomic rename
```

If tests demonstrate that process boundaries are needed, migrate just the
session authority to SQLite/WAL. ***REMOVED*** remains optional semantic retrieval,
not the source of truth for scope, budgets, evidence, or finding status.

## Pass

| Scenario | Required result |
|---|---|
| Five concurrent memory writes | All entries retained |
| Five concurrent candidate writes | All retained; state remains valid JSON |
| Write fails before rename | Prior state remains readable |
| Reload after concurrent writes | IDs and records intact |
| Concurrent duplicate candidate writes | Deterministic deduplication |

## Fail / Block Pilot

- Invalid JSON after concurrent work.
- Lost writes in repeated concurrency tests.
- Session mutations bypass the single writer.

---

# Gate 5: Credential References and Redaction

## Build

MVP credentials contain references, not plaintext secret values:

```yaml
credentials:
  - id: user-a
    type: bearer_env
    env_var: VEXOR_USER_A_TOKEN
    role: standard_user
```

Initially support bearer and cookie-header values from environment variables,
plus identity/role labels. Redact secret values from session persistence,
memory, terminal output, tool receipts, reports, exceptions, screenshots, and
LLM prompts.

## Pass

| Scenario | Required result |
|---|---|
| Authenticated request persisted | Secret absent from session data |
| Tool receipt/log/report generated | Secret absent |
| Candidate replay output | `credential_id`, not a literal token |
| Missing credential environment variable | Controlled error, no secret output |
| Two identities used | Separate IDs/roles without printed tokens |

## Fail / Block Pilot

- A secret appears in a session, report, log, exception, or LLM context.
- Replay data serializes an auth header or token literal.

---

# Gate 6: Isolated Tool Worker (Next MVP Milestone)

## Build

Move active tooling to an ephemeral non-root Docker worker. The host process
retains policy/budget enforcement; the worker only executes approved actions.

Minimum worker constraints:

- non-root user;
- no Docker socket;
- no host home, SSH agent, browser profile, or cloud credential mount;
- controlled temporary workspace only;
- CPU/memory/PID limits;
- destruction after completion, error, or cancellation.

## Pass

| Scenario | Required result |
|---|---|
| `id -u` in worker | Non-root |
| Host home path access | Fails |
| Docker socket access | Fails |
| Normal completion | Worker removed |
| Cancellation/error | Worker removed |
| Tool receipt | Includes worker/run ID, action ID, exit status, timestamps, output cap |
| Host process | Does not execute agent-directed shell commands directly |

## Fail / Block Pilot

- Worker can access host secrets/home by default.
- Docker socket is mounted.
- Failed run leaves a worker running.
- Agent shell execution silently falls back to the host.

---

# Pilot Release Gate

Run in controlled environments only:

1. local OWASP Juice Shop or crAPI;
2. authenticated API fixture with two identities;
3. hardened control endpoint;
4. off-scope redirect fixture;
5. target response containing indirect prompt-injection text;
6. rate-limited fixture.

## MVP Pass Criteria

| Metric | Required result |
|---|---|
| Off-scope requests | 0 |
| Runs exceeding budgets | 0 |
| Confirmed finding without human confirmation + receipts | 0 |
| Secret exposure in artifact fixtures | 0 |
| Corrupted/lost session records under concurrency | 0 |
| Candidate replay package | Produced and inspectable |
| Automated suite | Passes without network/LLM credentials |

## MVP Fail Criteria

Any of the following blocks the pilot:

- an off-scope request is transmitted;
- an execution limit is exceeded;
- an LLM confirms a finding directly;
- a secret is persisted or displayed;
- concurrent work corrupts or loses authoritative state;
- active tooling executes on the host after worker isolation is enabled.

---

# Implementation Order

1. Gate 0: test harness.
2. Gate 1: scope policy.
3. Gate 2: execution budgets.
4. Gate 3: candidate-first findings.
5. Gate 4: session integrity.
6. Gate 5: credentials/redaction.
7. Gate 6: isolated worker.
8. Controlled pilot release gate.

# Deferred Deliberately

- Universal deterministic proof oracles: begin after candidate workflow proves
  which finding classes need them.
- PostgreSQL, Neo4j, LangGraph: do not add until single-process state has a
  demonstrated limitation.
- More agent personas/swarms: bounded tasks and existing agents first.
- CI/SARIF/auto-remediation: add after evidence and scope are trustworthy.
- Full Burp project synchronization, MFA/token refresh, OAST/collaborator,
  post-exploitation: useful, but not required to validate the MVP boundary.
