# Plan — Session/Project Management Overhaul (SQLite catalog, remove ***REMOVED***, parallel engagements)

Status: **PLAN ONLY — not yet built.** Author handoff doc. Decisions locked with the operator (Soumya) on 2026-10-01.

---

## 1. Why (the verified problem)

The session data itself is fine. The *management* layer around it is the mess. All four facts below were verified in code, not assumed:

1. **No catalog.** `SessionManager.list_sessions()` (session.py:1314) walks *every* session folder and parses *every* `info.json`, then filters by project in Python. O(n) disk scan on every startup and every `/sessions`.
2. **"Project" is just a string.** `SessionInfo.project_id` is a bare field. No project registry, no onboarding/picker — `run()` blindly loads the single newest session (app_async.py ~3010).
3. *****REMOVED*** / ChromaDB is dead code.** Its import is broken on this machine (`cannot import name 'ReadableLogRecord' from 'opentelemetry.sdk._logs'`) → `***REMOVED***=False`. So `_semantic_search_context()` (called every task at app_async.py:2089 and :2149) has been **silently returning `""`** — the agent gets zero semantic context and nobody noticed. Yet ***REMOVED*** is threaded through 6 files.
4. **Misleading dir name.** Everything lives under `~/.***REMOVED***/vexor/` even though ***REMOVED*** writes nothing there.

### Devil's-advocate check (resolved): would fixing the ***REMOVED*** version fix onboarding?
**No — orthogonal.** ***REMOVED*** is called in exactly 3 places, all *content indexing* for semantic search: requests (session.py:481), credentials (:650), vulnerabilities (:887). The listing/onboarding path (`list_sessions`, `get_session`) never calls ***REMOVED***; `search_memories` is imported but never called in session.py. Even a fully working ***REMOVED*** leaves `/sessions` doing the O(n) walk, "project" a bare string, and no picker. Fixing ***REMOVED*** only restores the (separate) "find similar past finding" feature. Decision: remove ***REMOVED***; if semantic recall is wanted later, add it deliberately (SQLite FTS/trigram covers the common case with zero new deps).

---

## 2. Where context/memory is stored TODAY (verified)

Everything is plain JSON on disk under `~/.***REMOVED***/vexor/`, written atomically by `SafeSessionWriter` (temp→fsync→rename). Per session (`.../sessions/<session_id>/`):

| What | File | Written by |
|------|------|-----------|
| Session metadata (title, project, target, timestamps) | `info.json` | `SessionManager.create_session` |
| Conversation messages | `<room>/state.json` | `Session.add_message` → `_save_room` |
| Requests / credentials / roles / objects / functions / vulns | one `state.json` per "room" | `_save_room` |
| Key-value memory (tool results, checkpoints, target, test_cases, constitutions) | `memory.json` | `Session.memory_write` (session.py:994) |
| **WorldModel** = continuity state (candidates, facts, tested_techniques, failed_approaches, phase) | inside `memory.json` under key `SESSION_KEY` (+ `_v1.._vN` backups) | `world.save()` → `session.memory_write` (world_model.py:990) |

- **Prompt cache**: server-side at Bedrock (~5 min TTL, ephemeral). Not stored by us; continuity relies on append-only message history + a walking cache breakpoint so the stable prefix keeps hitting.
- **ChromaDB vectors**: would live under `~/.***REMOVED***/vexor/` but nothing is ever written (dead).

**Naming gotcha for the refactor:** there are TWO `_memory` attributes.
- `Session._memory` → a plain **dict** backing `memory.json`. **KEEP.**
- `AsyncVexor._memory` → the dead *****REMOVED***** vector layer (app_async.py:229). **DELETE.**

---

## 3. Decisions locked

- **Catalog DB = stdlib `sqlite3`** (not Postgres). Zero new deps, no server, no docker. We have no Postgres instance (`.env` has only `BEDROCK_API`; no psycopg/DATABASE_URL anywhere). Catalog sits behind one thin class so sqlite→psycopg is a contained later swap *if* a team-server is ever wanted.
- **Remove ***REMOVED*** entirely** (all 6 files).
- **Session blobs stay JSON** (unchanged). The catalog is only an *index* over the existing per-session folders.
- **Model = Cobalt-Strike-style parallel engagements.** The console runs multiple engagements concurrently; `/sessions` is the dashboard; operator attaches to one to steer while others keep running.
- **No `***REMOVED***` branch exists** in `***REMOVED***/psec-ai-work-skills` (branches: document-prove-report, mvp-trust-boundaries, vexor-mvp-core, main, pentest-agent). If the reference code is in a different repo, re-check before Phase 4.

Related already-done work: Stage 4 operator UX (permission modes, `/verbose`, status line, TS TUI deleted) is built and green — see `[[stage4-ux-journey-steering]]` and `tests/test_permission_gate.py`.

---

## 4. Target architecture

### 4.1 SQLite catalog — `vexor/catalog.py` (NEW)
Thin class over stdlib `sqlite3` at `~/.vexor/catalog.db`.

```sql
CREATE TABLE projects (
  id TEXT PRIMARY KEY, name TEXT NOT NULL,
  created_at REAL, last_opened_at REAL
);
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  project_id TEXT REFERENCES projects(id),
  title TEXT, target TEXT,
  status TEXT DEFAULT 'idle',        -- idle | running | done | stopped
  created_at REAL, updated_at REAL,
  findings_count INTEGER DEFAULT 0,
  dir TEXT,                          -- path to the JSON blob folder (source of truth)
  archived_at REAL
);
CREATE INDEX idx_sessions_project ON sessions(project_id, updated_at DESC);
```

Methods: `list_projects`, `upsert_project(id,name)`, `touch_project`, `list_sessions(project, limit, include_archived=False)`, `get_session_row`, `upsert_session(...)`, `set_status(id,status)`, `set_findings(id,n)`, `archive(id)`, `delete(id)`. All exact-match/indexed — no directory walk.

### 4.2 Engagement abstraction (the parallel piece)
Today `AsyncVexor` holds ONE of each: `_session`, `_target`, `_scope_policy`, `_budget`, `world`, `_tool_registry`, `_agent_task`. Running multiple in parallel means these can't be shared instance attrs (concurrent tasks would clobber each other).

Introduce an `Engagement` object owning its own slice of state:
```
Engagement:
  id (== session.id), session, target, scope_policy, budget, world,
  tool_registry, agent_task, status, output_buffer: list[str], last_activity, findings_count
```
`AsyncVexor` becomes the **console**:
```
self._engagements: dict[str, Engagement]
self._focused: Optional[str]       # session_id of the attached engagement
```
`run_agent` is refactored to operate on an `Engagement` (passed in / bound), reading `eng.session/world/budget/...` instead of `self.*`. **This is the biggest, riskiest change** — `run_agent` is ~300 lines and deeply `self`-coupled; `tool_registry` is built per (session, world, budget, scope), so each engagement needs its own registry.

### 4.3 Output routing (so parallel output doesn't interleave)
There's already a seam: `cprint` routes through the `_active_vexor_instance` contextvar → the instance listener. Extend it to be **per-engagement**:
- Inside an engagement's `run_agent` task, set a contextvar to that `Engagement`.
- Listener: if `eng` is the focused one → print live; else → append to `eng.output_buffer` and emit a one-line notice on milestones (new confirmed finding, agent finished).
- `/attach <id>` flushes `eng.output_buffer` to screen, then streams live.

### 4.4 Operator command surface (Cobalt-Strike-like)
- `/sessions` — dashboard: focus marker, status (● running / ○ idle / ✓ done / ■ stopped), target, turns/max, $cost, #findings, last activity. Reads the catalog + live engagement state.
- `/new [title]` / `/engage <target>` — create an engagement (idle). `/engage <file>` keeps loading an engagement config (scope/budget/creds).
- Typing a prompt (or `/run`) on the focused engagement starts/steers its agent.
- `/attach <id>` (aliases `/switch`, `/session <id>`) — focus another engagement; flush its buffer.
- `/stop [id]` — stop focused or given engagement's agent; session persists.
- Onboarding on startup: show recent projects + sessions from the catalog and let the operator pick/resume or start fresh, instead of blind newest-load.

---

## 5. Deletion list (***REMOVED*** removal)

- **Delete file** `vexor/memory.py` (***REMOVED*** — dead).
- `vexor/__init__.py`: remove `from .memory import ***REMOVED***, create_memory` and the two `__all__` entries (lines ~13, 20-21); fix the module docstring line "***REMOVED*** session persistence".
- `vexor/app_async.py`: remove `self._memory` (229), the `***REMOVED***` import attempts (164, 177, 184), `_semantic_search_context` (2021) and its 2 call sites (2089, 2149). Decide: drop semantic-context injection entirely (it's already a no-op) — simplest.
- `vexor/session.py`: remove the ***REMOVED*** import block (61-68), `_index_in_***REMOVED***` (390) and its 3 calls (481, 650, 887), the `get_collection`/`_collection`/`***REMOVED***` paths in `SessionManager.__init__` (1255-1264) and the `collection` arg threaded into `Session` (1296, 1310, 268, 271).
- `vexor/migrate_finding_ids.py`: update the `~/.***REMOVED***/vexor/sessions/` path reference (keep the script; unrelated to ***REMOVED*** logic).
- **Data dir rename**: `~/.***REMOVED***/vexor` → `~/.vexor` (REPL input history already uses `~/.vexor/input_history`). Keep reading the old path for one release as migration fallback.

---

## 6. Migration

One-shot migrator (run on first startup if `catalog.db` absent): scan existing `~/.***REMOVED***/vexor/sessions/*/info.json` → populate `projects` + `sessions` rows (derive `findings_count` from the vulns room, `target` from `memory.json`). Idempotent. Nothing is lost — the JSON blobs remain the source of truth.

---

## 7. Phased implementation (keep tests green at each phase)

1. **Catalog** — `vexor/catalog.py` + `tests/test_catalog.py` (round-trip on a tmp DB: upsert project/session, list, status, archive, delete). Self-contained, zero risk.
2. **SessionManager → catalog** — `list/create/get/archive/delete` delegate to the catalog (blobs untouched). One-shot migrator. Update `test_session_lifecycle` / `test_session_integrity`.
3. **Remove ***REMOVED***** — execute the deletion list; data-dir rename + fallback read. Confirm 327+ tests still pass (semantic search was already a no-op).
4. **Engagement abstraction** — extract per-engagement state; refactor `run_agent(eng)`; per-engagement `tool_registry`. The risky phase — do it with the existing session/world tests as the guard.
5. **Parallel orchestration** — `_engagements` registry, `_focused`, per-engagement output buffer + contextvar routing, `/sessions` dashboard, `/attach`, `/new|/engage`, startup onboarding picker, background milestone notices.
6. **Tests + docs** — new runnable checks: catalog round-trip (done in P1), engagement isolation (two engagements don't clobber each other's world/budget), `/attach` buffer flush. Update README/CONTEXT docs (remove TS TUI + ***REMOVED*** references; document the engagement model).

---

## 8. Risks / open items

- **`run_agent` extraction (Phase 4) is the main risk** — large, self-coupled. Mitigate: introduce `Engagement`, move state access behind it incrementally, lean on session/world tests.
- **Per-engagement `tool_registry`** multiplies live resources (browser, HTTP clients). Cap concurrent *running* engagements (e.g. 3) via a console-level semaphore; others queue. `ponytail:` global cap, upgrade = per-resource pools.
- **Approval gate + parallel** — the Stage 4 `_pending_approval` is single-channel. With multiple running engagements, approvals must be scoped to the focused engagement (queue background approvals, or auto-pause background engagements that hit a gate until attached). Needs a decision in Phase 5.
- **Postgres/team-server** — explicitly deferred (YAGNI). Catalog interface kept thin for a later swap.
- Confirm whether "***REMOVED***" reference code lives in another *repo* before Phase 4, to match its `/sessions` UX.
