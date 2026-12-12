"""Vexor MCP Server — exposes security testing tools to any MCP-compatible harness.

The harness (Claude Code, Cursor, etc.) provides the LLM and agentic loop.
Vexor provides the security intelligence: skills, TestLedger, planner, receipts,
verification oracle, scope enforcement.

Run:  python -m vexor.mcp_server          (stdio transport)
      python -m vexor.mcp_server --http   (HTTP transport on :8100)
"""
import json
import logging
import os
import re
import sys
import hashlib
import statistics
import threading
import time
import difflib
import functools
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mcp.server.mcpserver import MCPServer

from vexor.world_model import WorldModel, VALID_OUTCOMES
from vexor.planner import Planner, _CATEGORY_PRIOR, _TESTED_ALIASES
from vexor.engagement import Engagement, list_engagements, load_engagement
from vexor.skill_loader import SkillLoader
from vexor.testers import load_prompt as _load_tester_prompt, VALID_TECHNIQUES, MAX_REQUESTS, BLUE_TEAM_PROMPT
from vexor.testers import validate_test_report, validate_defense_report
from vexor.cve import lookup as _cve_lookup_fn, lookup_many as _cve_lookup_many

log = logging.getLogger("vexor.mcp")

# ── Server state ──────────────────────────────────────────────────────────

mcp = MCPServer(
    name="vexor",
    description="AI-powered security testing toolkit — skills, ledger, planner, verification oracle",
    version="2.3.0",
)

# ── Per-engagement state (no shared mutable globals) ──────────────────────
#
# The old design kept a single module-global `_world`/`_planner`/`_registry`
# that every tool read and every init overwrote — the root cause of the
# concurrent-session race. Now all mutable state lives in one `_EngState` per
# engagement, resolved per request and exposed through a ContextVar so each
# request sees only its own engagement. No lock is held during tool bodies:
# different engagements run fully in parallel and cannot touch each other.

@dataclass
class _EngState:
    world: WorldModel
    planner: Planner
    engagement: Engagement
    skill_loader: Optional[SkillLoader] = None
    registry: Any = None
    iteration: int = 0
    # HTTP transport state — was process-global; now per-engagement so cookie
    # jars and throttle counters can't leak between concurrent engagements.
    session: Any = None
    last_request_at: float = 0.0
    min_request_interval: float = 0.0
    consecutive_blocks: int = 0
    waf_fingerprinted: bool = False
    fingerprinted_hosts: set = field(default_factory=set)
    dispatched_triggers: set = field(default_factory=set)
    # ponytail: simple counter for coverage heartbeat. Ceiling: fixed-interval
    # fires on boring requests too. Upgrade: fire on coverage-delta events.
    http_request_count: int = 0

# engagement_id -> _EngState. Mutated only under _STORE_LOCK, which is held for
# a single dict insert/lookup — never across a tool body.
_ENGAGEMENTS: Dict[str, _EngState] = {}
_ACTIVE_EID: Optional[str] = None
_STORE_LOCK = threading.RLock()

# The engagement state for the current request. ContextVars propagate per
# task/thread, so concurrent requests each resolve their own state and helpers
# (_http_send, _fingerprint_and_enforce, _save_state, _phase_scores) see the
# right engagement without any global binding.
_CURRENT: ContextVar[Optional[_EngState]] = ContextVar("vexor_eng_state", default=None)


def _current() -> Optional[_EngState]:
    return _CURRENT.get()


def _resolve_state(engagement_id: str = "") -> Optional[_EngState]:
    """Resolve the engagement state for a call. Returns None if none active."""
    with _STORE_LOCK:
        return _ENGAGEMENTS.get(engagement_id or _ACTIVE_EID)


def _engaged(fn):
    """Wrap a stateful tool: resolve its engagement and expose it via _CURRENT
    for the duration of the call. No lock — per-request state is isolated, so
    concurrent engagements proceed in parallel without cross-contamination.
    Also logs every call to the engagement's transcript.jsonl."""
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        st = _resolve_state(kwargs.get("engagement_id") or "")
        token = _CURRENT.set(st)
        try:
            result = fn(*args, **kwargs)
            if st and st.engagement:
                try:
                    st.engagement.append_transcript(fn.__name__, kwargs, result)
                except Exception:
                    pass  # never let transcript logging break a tool call
            return result
        finally:
            _CURRENT.reset(token)
    return wrapper


def _save_state(st: Optional[_EngState] = None) -> None:
    """Persist the engagement's world to disk (generation-guarded)."""
    st = st or _current()
    if st and st.engagement and st.world is not None:
        st.engagement.save_world(st.world.to_dict())


_MCP_WORKFLOW_RULES = (
    "1. ALWAYS use vexor_http_request — never raw curl/exec. The ledger only tracks what goes through the tool. "
    "2. Call vexor_get_plan every ~5 requests. Follow the top-scored branch. Do not freelance. "
    "3. Verify findings IMMEDIATELY — call vexor_verify_finding right after vexor_note_finding, not in a batch later. "
    "4. Depth before breadth — finish all planner branches on the current host before expanding scope. "
    "5. Sessions expire — front-load authenticated attack testing. Do unauthenticated recon after. "
    "6. When _verify_nag appears in a response, stop and verify before continuing. "
    "7. When _coverage appears, check untested classes and act on the _next branch hint."
)

_DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
               "AppleWebKit/537.36 (KHTML, like Gecko) "
               "Chrome/131.0.0.0 Safari/537.36")

# Min seconds between requests. 0 = no throttle. Auto-set on WAF fingerprint;
# override with VEXOR_MIN_REQUEST_INTERVAL. Read once at engagement creation.
_DEFAULT_MIN_INTERVAL = float(os.environ.get("VEXOR_MIN_REQUEST_INTERVAL", "0"))

# WAF/bot-manager fingerprints: (detector_name, header_or_cookie, needle)
_WAF_SIGNATURES = [
    ("akamai-botmanager", "server", "akamaighost"),
    ("akamai-botmanager", "set-cookie", "ak_bmsc"),
    ("cloudflare", "server", "cloudflare"),
    ("cloudflare", "set-cookie", "cf_clearance"),
    ("datadome", "set-cookie", "datadome"),
    ("imperva", "set-cookie", "incap_ses"),
    ("sucuri", "server", "sucuri"),
    ("f5-bigip", "set-cookie", "bigipserver"),
]


def _is_waf_block(status: int, headers: dict) -> bool:
    """403/406 from a known WAF edge, or redirect-to-bot-wall."""
    if status not in (401, 403, 406, 429):
        return False
    server = (headers.get("server") or "").lower()
    return any(w in server for w in ("akamai", "cloudflare", "sucuri", "incapsula"))


def _fingerprint_and_enforce(st: _EngState, status: int, headers: dict, host: str):
    """OPSEC: fingerprint WAF once, auto-fact it, auto-throttle, escalate on blocks.

    The transport layer protects the engagement even if the LLM keeps firing.
    """
    if not st.waf_fingerprinted and host not in st.fingerprinted_hosts and st.world:
        detected = []
        for name, where, needle in _WAF_SIGNATURES:
            hay = " | ".join(str(v) for k, v in headers.items() if k.lower() == where).lower()
            if needle in hay:
                detected.append(name)
        if detected:
            st.fingerprinted_hosts.add(host)
            st.waf_fingerprinted = True
            primaries = sorted(set(detected))
            st.world.add_fact(
                "control_model", f"waf_edge_{host}",
                json.dumps({"vendors": primaries,
                            "detected_via": "headers/cookies",
                            "policy": "auto-throttle engaged; escalate pace only after warmup"}),
                confidence=0.9)
            # Auto-throttle on WAF discovery — 2s floor unless user set higher
            if st.min_request_interval < 2.0:
                st.min_request_interval = 2.0
            log.info(f"[OPSEC] WAF fingerprinted on {host}: {primaries} — throttle engaged")

    # Ledger-driven backoff: 3+ consecutive WAF blocks → double interval each time
    if _is_waf_block(status, headers):
        st.consecutive_blocks += 1
        if st.consecutive_blocks >= 3 and st.min_request_interval < 30.0:
            st.min_request_interval = min(30.0, max(2.0, st.min_request_interval * 2))
            log.info(f"[OPSEC] {st.consecutive_blocks} consecutive likely-WAF blocks — "
                     f"backing off to {st.min_request_interval:.0f}s interval")
    elif status and status < 400:
        st.consecutive_blocks = 0


def _get_session(st: _EngState):
    if st.session is None:
        try:
            from curl_cffi import requests as cffi_requests
            st.session = cffi_requests.Session(impersonate="chrome131", verify=True)
        except ImportError:
            import requests
            st.session = requests.Session()
            st.session.headers["User-Agent"] = _DEFAULT_UA
            st.session.headers["Accept"] = "*/*"
    return st.session


def _make_planner_llm():
    """F8: Create an LLM for the planner (blue-team hypotheses, evidence-anchored scenarios).
    Returns None gracefully if no API key is available."""
    try:
        from vexor.llm import create_llm, LLMConfig
        cfg = LLMConfig.from_env()
        # Only create if there's actually a key configured
        if cfg.api_key:
            return create_llm(cfg)
    except Exception as e:
        log.debug(f"[vexor-mcp] Planner LLM not available: {e}")
    return None


def _http_send(method: str, url: str, headers: dict = None, body: Any = None,
               timeout: int = 30, follow_redirects: bool = True,
               _st: Optional[_EngState] = None) -> dict:
    """Send HTTP request — persistent session keeps cookies (ak_bmsc etc.) across calls.
    Throttles requests when the engagement's min_request_interval is set."""
    st = _st or _current()
    if st is None:
        # No active engagement (e.g. a raw transport call before init) — use a
        # throwaway session; no throttle or ledger tracking applies.
        st = _EngState(world=WorldModel(), planner=None, engagement=None)
    if isinstance(body, dict):
        body = json.dumps(body)
        headers = {**(headers or {}), "Content-Type": (headers or {}).get("Content-Type", "application/json")}
    if st.min_request_interval > 0:
        wait = st.min_request_interval - (time.monotonic() - st.last_request_at)
        if wait > 0:
            time.sleep(wait)
    try:
        sess = _get_session(st)
        try:
            resp = sess.request(
                method=method, url=url, headers=headers or {},
                data=body.encode() if body else None,
                timeout=timeout, allow_redirects=follow_redirects)
        except TypeError:
            resp = sess.request(
                method=method, url=url, headers=headers or {},
                data=body.encode() if body else None,
                timeout=timeout, allow_redirects=follow_redirects, verify=True)
        st.last_request_at = time.monotonic()
        resp_headers = dict(resp.headers)
        _fingerprint_and_enforce(st, resp.status_code, resp_headers, urlparse(url).netloc)
        result = {
            "status": resp.status_code,
            "headers": resp_headers,
            "body": resp.text,
            "url": str(resp.url),
        }
        # F3: session expiry detection — flag when non-login URLs redirect to login
        _loc = resp_headers.get("location", resp_headers.get("Location", ""))
        _parsed_url = urlparse(url)
        _is_login_url = any(k in (_parsed_url.path or "/").lower() for k in ("/login", "/signin", "/auth"))
        if not _is_login_url and (
            (resp.status_code in (302, 301) and "/login" in _loc.lower())
            or resp.status_code == 401
        ):
            if not hasattr(st, '_session_expire_count'):
                st._session_expire_count = 0
            st._session_expire_count += 1
            if st._session_expire_count >= 3:
                result["_session_expired"] = (
                    "Session appears expired — 3+ consecutive auth redirects/401s. "
                    "Re-authenticate before continuing.")
            else:
                result["_session_warning"] = "Possible session expiry — got redirect to /login or 401"
        elif resp.status_code == 200 and hasattr(st, '_session_expire_count'):
            st._session_expire_count = 0  # reset on successful response
        return result
    except Exception as e:
        st.last_request_at = time.monotonic()
        return {"error": str(e)}


# ── MCP Tools ─────────────────────────────────────────────────────────────

@mcp.tool(name="vexor_init", description=(
    "Initialize or load a Vexor engagement. Call this first before testing. "
    "Creates an engagement folder for persistent state. "
    "With resume_engagement=<id>, loads an existing engagement instead of creating a new one — "
    "sub-agents must pass the parent's engagement_id. "
    "Returns engagement_id — pass it back as `engagement_id` on every subsequent vexor_* "
    "tool call so concurrent sessions never cross-contaminate state."))
def init_engagement(target: str, title: str = "Assessment",
                    scope: list[str] | None = None,
                    subagent_model: str = "",
                    resume_engagement: str = "") -> str:
    global _ACTIVE_EID
    saved = None
    if resume_engagement:
        # Resume an existing engagement by ID (e.g., sub-agent joining parent's work)
        existing = load_engagement(resume_engagement)
        if not existing:
            return json.dumps({"error": f"Engagement '{resume_engagement}' not found"})
        engagement = existing
        world = WorldModel(target=existing.info.target or target)
        # Restore world from disk if present
        saved = engagement.load_world()
        if saved:
            world = WorldModel.from_dict(saved)
        else:
            world = WorldModel(target=engagement.info.target or target)
        world.goal = world.goal or f"Security assessment of {world.target}"
        # F8: wire planner LLM so blue-team hypotheses + evidence-anchored scenarios work
        _planner_llm = _make_planner_llm()
        planner = Planner(world, llm=_planner_llm)
        # Scope comes from the persisted engagement — never from caller's args
        # on resume (that was the cause of scope flipping between sub-agents).
        persisted_scope = engagement.info.scope or list(scope or []) if scope else engagement.info.scope
        if scope and persisted_scope and set(scope) != set(persisted_scope):
            log.warning(f"[vexor-mcp] resume: ignoring caller scope {scope} — using persisted {persisted_scope}")
        use_scope = persisted_scope
        log.info(f"[vexor-mcp] Resumed engagement: {resume_engagement}")
    else:
        engagement = Engagement.create(title=title, target=target, scope=scope or [])
        world = WorldModel(target=target)
        if scope:
            world.scope = scope
        world.goal = f"Security assessment of {target}"
        _planner_llm = _make_planner_llm()
        planner = Planner(world, llm=_planner_llm)
        use_scope = scope

    # Load skill corpus
    skills_dir = Path(__file__).parent.parent / ".vexor-skills"
    skill_loader = None
    if skills_dir.exists():
        skill_loader = SkillLoader(str(skills_dir))
        skill_loader.build_index()

    use_target = world.target or target

    # Prior-seeding only for brand-new engagements (resume skips this step)
    priors = _seed_priors(use_target, skills_dir, world) if not resume_engagement else []

    # Full ToolRegistry — scope enforcement, budget, and everything the
    # REPL has, bridged into MCP. Sub-agent LLM comes from env (OpenRouter
    # preferred, OpenAI-compatible next). NEVER default to a local Ollama
    # model for sub-agents — they're too weak for agentic tool-calling.
    # If the user wants dispatch_testers(mode="local_llm"), they must have
    # a real API key set.
    registry = None
    try:
        from vexor.tools import ToolRegistry
        from vexor.scope import ScopePolicy
        from vexor.budget import ExecutionBudget
        from vexor.evidence import ReceiptStore

        if subagent_model:
            # Explicit override — user wants a specific model for sub-agents
            os.environ["LLM_MODEL"] = subagent_model

        # Build scope policy from engagement scope (allowed hosts only)
        allowed = list(use_scope or [])
        if not allowed and use_target:
            allowed = [urlparse(use_target).netloc or use_target.replace("https://", "").replace("http://", "").split("/")[0]]
        scope_policy = ScopePolicy(allowed, allow_subdomains=True) if allowed else None

        # Budget: generous defaults for MCP mode (harness runs the loop, no
        # artificial turn cap; only rate-of-fire and total-time guard). Tune
        # via env: VEXOR_MAX_HTTP, VEXOR_MAX_DURATION_H, VEXOR_MAX_PARALLEL
        registry = ToolRegistry(
            world=world,
            skill_loader=skill_loader,
            config={"engagement": {"allowed_hosts": allowed, "allow_subdomains": True}},
            scope_policy=scope_policy,
            budget=ExecutionBudget(
                max_agent_turns=int(os.environ.get("VEXOR_MAX_TURNS", "10000")),
                max_http_requests=int(os.environ.get("VEXOR_MAX_HTTP", "10000")),
                max_duration_seconds=int(float(os.environ.get("VEXOR_MAX_DURATION_H", "24")) * 3600),
                max_parallel_tasks=int(os.environ.get("VEXOR_MAX_PARALLEL", "8")),
            ),
            credential_store=None,
            receipt_store=ReceiptStore(),
        )
        registry.world = world
        registry._planner = planner  # match updated hooks in registry
        try:
            registry.planner = planner
        except Exception:
            pass
        registry_tools = len(registry._tools)
        log.info(f"[vexor-mcp] ToolRegistry initialized: {registry_tools} tools, "
                 f"scope={bool(scope_policy)}, budget=active")
    except Exception as e:
        log.warning(f"[vexor-mcp] ToolRegistry init failed — MCP-only mode: {e}")
        registry = None
        registry_tools = 0

    st = _EngState(
        world=world, planner=planner, engagement=engagement,
        skill_loader=skill_loader, registry=registry,
        min_request_interval=_DEFAULT_MIN_INTERVAL,
    )
    # Bind the registry's HTTP transport to THIS engagement's state, so sub-agent
    # threads inherit the right cookie jar + throttle without contextvar propagation.
    if registry is not None:
        registry._send_request = functools.partial(_http_send, _st=st)

    eid = engagement.info.id
    with _STORE_LOCK:
        _ENGAGEMENTS[eid] = st
        _ACTIVE_EID = eid

    # On resume: replay F1/F7/F10 nags from existing state so they're not lost
    _resume_extras = {}
    if resume_engagement and saved:
        # F7: clear dispatched_triggers so dispatch can re-fire
        st.dispatched_triggers = set()
        # F8: reset blue-team flag so it fires on resume
        st._blueteam_surfaced = False

        # F1: extract endpoints from existing recon/auth facts
        _extracted = 0
        for fkey, fact in world.facts.items():
            if fact.category in ("recon", "endpoint", "api_surface", "auth"):
                for m in re.finditer(r'(/[a-zA-Z0-9_\-}{.*]+(?:/[a-zA-Z0-9_\-}{.*]+)+)', fact.value):
                    path = m.group(1)
                    if path.endswith("/*") or path.endswith("/**"):
                        continue
                    if any(path.lower().startswith(p) for p in ("/.well-known/", "/favicon")):
                        continue
                    if world.add_endpoint(f"GET {path}", source="fact_extraction"):
                        _extracted += 1
        if _extracted:
            _resume_extras["endpoints_extracted"] = _extracted

        # F10: auto-lookup CVEs for versioned tech from prior recon
        _all_versions = []
        for fkey, fact in world.facts.items():
            if fact.category == "tech_stack":
                _all_versions.extend(re.findall(r'(\b[a-zA-Z][\w.-]+)\s+(\d+\.\d+(?:\.\d+)?)\b', fact.value))
        if _all_versions:
            try:
                cve_results = _cve_lookup_many(_all_versions[:5], max_per=3)
                _hits = []
                for cr in cve_results:
                    for cve in cr.get("cves", []):
                        epss = cve.get("epss", 0)
                        sev = cve.get("severity", "unknown")
                        world.add_fact("cve", cve["id"],
                            f"{cr['product']} {cr['version']}: {cve['description'][:200]} "
                            f"[severity={sev}, epss={epss:.3f}]",
                            confidence=0.9, source_tool="cve_auto_lookup")
                        if epss > 0.1 or sev in ("CRITICAL", "HIGH"):
                            _hits.append(f"{cve['id']} ({cr['product']} {cr['version']})")
                if _hits:
                    _resume_extras["_cve_findings"] = f"CVEs from prior tech: {'; '.join(_hits[:5])}"
            except Exception as e:
                log.debug(f"CVE auto-lookup on resume failed: {e}")

    _save_state(st)
    return json.dumps({
        "engagement_id": eid,
        "target": use_target,
        "status": ("resumed" if resume_engagement else "ready") if registry else "limited",
        "skills_loaded": len(skill_loader._skills) if skill_loader else 0,
        "priors_seeded": priors if not resume_engagement else "(kept from parent)",
        "registry_tools": registry_tools,
        "scope_enforced": bool(scope_policy if registry else False),
        **({"world_restored": bool(saved), "ledger_records": len(world.test_ledger),
            "candidates": len(world.candidates)} if resume_engagement else {}),
        **_resume_extras,
        "workflow": _MCP_WORKFLOW_RULES,
    })


def _seed_priors(target: str, skills_dir: Path, world: WorldModel) -> list:
    """Hint the planner from cross-engagement knowledge BEFORE first probe.

    Reads promoted LEARNED skills (not .pending/) whose fingerprint tags
    overlap with the target's detected stack, and seeds control_model facts.
    Returns list of seeded prior names.
    """
    if not world:
        return []
    learned_root = skills_dir / "skill" / "LEARNED"
    if not learned_root.exists():
        return []
    # Cheap stack fingerprint from the target URL (no traffic yet — passive)
    host = urlparse(f"https://{target}" if "://" not in target else target).netloc.lower()
    seeded = []
    for skill_file in learned_root.rglob("SKILL.md"):
        if ".pending" in skill_file.parts:
            continue
        try:
            text = skill_file.read_text(encoding="utf-8", errors="ignore")[:3000]
        except Exception:
            continue
        # Read the generalize fingerprint tags if present
        fp_match = re.search(r"fingerprint_tags:\s*\[([^\]]*)\]", text)
        tags = [t.strip().strip("'\"") for t in fp_match.group(1).split(",")] if fp_match else []
        relevant = any(tag and (tag in host or host.endswith(tag)) for tag in tags)
        if relevant or not tags:
            slug = skill_file.parent.name
            cls = skill_file.parent.parent.name
            seeded.append(f"learned:{cls}:{slug}")
            world.add_fact("prior", f"learned_{cls}_{slug}",
                           f"LEARNED skill {cls}/{slug} applies to {host}",
                           confidence=0.6)
    return seeded


@mcp.tool(name="vexor_http_request", description=(
    "Send an HTTP request with receipt capture and scope enforcement. "
    "Requires an active engagement — call vexor_init first. "
    "Every request is logged to the TestLedger for coverage tracking. "
    "Returns status, headers, body, and a receipt_id for evidence linking. "
    "ALWAYS use this instead of raw curl/fetch — only requests through this tool are ledger-tracked."))
@_engaged
def http_request(url: str, method: str = "GET", headers: dict | None = None,
                 body: str | dict | None = None, engagement_id: str = "") -> str:
    st = _current()
    if st is None:
        return json.dumps({"error": "No engagement active. Call vexor_init first."})
    st.http_request_count += 1
    if isinstance(body, dict):
        h = dict(headers or {})
        h.setdefault("Content-Type", "application/json")
        headers, body = h, json.dumps(body)
    if st.registry:
        result = st.registry.execute_tool("http_request", {
            "url": url, "method": method, "headers": headers or {}, "body": body,
        })
        _save_state(st)
        return json.dumps(_maybe_dispatch(result) if isinstance(result, dict) else result, default=str)
    # Fallback: raw transport only (no world updates other than ledger)
    result = _http_send(method, url, headers or {}, body)
    if "error" in result:
        return json.dumps(result)

    # Generate receipt
    rid = f"r-{hashlib.md5(f'{method}{url}{time.time()}'.encode()).hexdigest()[:8]}"
    if st.engagement:
        st.engagement.save_receipt(rid, {
            "method": method, "url": url, "headers": headers or {},
            "body_sent": (body or "")[:500],
            "status": result.get("status"),
            "response_headers": result.get("headers", {}),
            "response_body": result.get("body", "")[:2000],
        })

    # Record endpoint
    path = urlparse(url).path or "/"
    asset = f"{method} {path}"
    st.world.add_endpoint(asset)

    # TestLedger: record response characteristics
    status = result.get("status", 0)
    if status >= 400:
        outcome = "blocked_waf" if status in (403, 406) else "error" if status >= 500 else "no_signal"
        st.world.add_test_record(asset=asset, technique="http_recon", outcome=outcome,
                                 insight=f"status={status}", receipt_id=rid, worker="mcp")

    result["receipt_id"] = rid
    _save_state(st)
    return json.dumps(_maybe_dispatch(result), default=str)


@mcp.tool(name="vexor_note_finding", description=(
    "Document a suspected vulnerability — NO proof needed yet. "
    "Requires an active engagement — call vexor_init first. "
    "Records it on the scratchpad and in the TestLedger. "
    "Prove it later with vexor_verify_finding."))
@_engaged
def note_finding(endpoint: str, suspected_class: str, why: str,
                 severity: str = "medium", receipt_id: str = "",
                 engagement_id: str = "") -> str:
    st = _current()
    if st is None:
        return json.dumps({"error": "No engagement active. Call vexor_init first."})
    w = st.world
    node = w._add_node("endpoint", endpoint, source="mcp_note")
    cid = w.add_candidate(suspected_class, node, claim=why,
                          severity_estimate=severity, source="mcp_note")
    if receipt_id:
        w.attach_evidence(cid, receipt_id)
    w.add_test_record(asset=endpoint, technique=suspected_class,
                      outcome="partial_signal", insight=why[:200],
                      receipt_id=receipt_id, worker="mcp")
    _save_state(st)
    return json.dumps(_maybe_dispatch({"noted": True, "candidate_id": cid, "state": "noticed",
                       "message": f"Documented {suspected_class} @ {endpoint}. Prove with vexor_verify_finding."}))


@mcp.tool(name="vexor_verify_finding", description=(
    "PROVE a suspected finding with a measured PoC. "
    "Requires an active engagement — call vexor_init first. "
    "Supply a baseline request (benign) and an exploit request (malicious). "
    "The oracle compares them: diff-based (default) or time-based. "
    "Returns confirmed/refuted with evidence."))
@_engaged
def verify_finding(candidate_id: str, exploit_url: str, exploit_method: str = "GET",
                   exploit_headers: dict | None = None, exploit_body: str | None = None,
                   baseline_url: str = "", baseline_method: str = "GET",
                   baseline_headers: dict | None = None, baseline_body: str | None = None,
                   oracle: str = "diff", engagement_id: str = "") -> str:
    st = _current()
    if st is None:
        return json.dumps({"error": "No engagement active. Call vexor_init first."})
    w = st.world
    exploit = {"url": exploit_url, "method": exploit_method,
               "headers": exploit_headers or {}, "body": exploit_body}
    baseline = {"url": baseline_url or exploit_url, "method": baseline_method,
                "headers": baseline_headers or {}, "body": baseline_body}

    poc = {"oracle": oracle, "exploit_request": exploit, "baseline_request": baseline}

    if oracle == "time":
        exp_delay = 5.0
        def timed(req):
            t0 = time.monotonic()
            _http_send(req["method"], req["url"], req.get("headers"), req.get("body"))
            return time.monotonic() - t0
        base_times = [timed(baseline) for _ in range(3)]
        exp_times = [timed(exploit) for _ in range(5)]
        bmean, imean = statistics.mean(base_times), statistics.mean(exp_times)
        poc.update({"baseline_mean_s": round(bmean, 2), "exploit_mean_s": round(imean, 2)})
        if imean - bmean >= exp_delay * 0.6:
            verdict, reason = "confirmed", f"timing: {imean:.1f}s vs baseline {bmean:.1f}s"
        else:
            verdict, reason = "refuted", f"no timing delta (+{imean-bmean:.1f}s)"
    else:
        rb = _http_send(baseline["method"], baseline["url"], baseline.get("headers"), baseline.get("body"))
        rt = _http_send(exploit["method"], exploit["url"], exploit.get("headers"), exploit.get("body"))
        if "error" in rt:
            return json.dumps({"verdict": "needs_more", "error": rt["error"]})
        rt2 = _http_send(exploit["method"], exploit["url"], exploit.get("headers"), exploit.get("body"))
        sb, exploit_status = rb.get("status"), rt.get("status")
        bb, tb = (rb.get("body") or "")[:4000], (rt.get("body") or "")[:4000]
        tb2 = (rt2.get("body") or "")[:4000] if isinstance(rt2, dict) else ""
        st2 = rt2.get("status") if isinstance(rt2, dict) else None

        # F4a: save response excerpts for report PoCs
        poc["exploit_excerpt"] = (rt.get("body") or "")[:2000]
        poc["baseline_excerpt"] = (rb.get("body") or "")[:1000]

        # F2: auth-wall detection — both responses hit login/401/302?
        _auth_wall = False
        _login_sigs = ("authenticity_token", "user[email]", "sign_in", "login-form")
        if sb == st2 == exploit_status:
            # All three responses same status — check if it's an auth wall
            if sb in (302, 401, 403):
                _auth_wall = True
            elif sb == 200:
                # Both bodies look like a login page
                _bl = bb[:2000].lower()
                _el = tb[:2000].lower()
                if (sum(1 for sig in _login_sigs if sig in _bl) >= 2
                        and sum(1 for sig in _login_sigs if sig in _el) >= 2):
                    _auth_wall = True
                # Or both bodies are nearly identical (catch-all page)
                elif difflib.SequenceMatcher(None, bb[:1000], tb[:1000]).ratio() > 0.95:
                    # Check redirect Location headers for /login
                    bl_loc = (rb.get("headers") or {}).get("location", "")
                    el_loc = (rt.get("headers") or {}).get("location", "")
                    if "/login" in bl_loc or "/login" in el_loc:
                        _auth_wall = True

        def differs(s, b):
            if s != sb:
                return True
            ratio = difflib.SequenceMatcher(None, b[:1000], bb[:1000]).ratio()
            return ratio < 0.9

        d1, d2 = differs(exploit_status, tb), differs(st2, tb2)
        reproduces = (st2 == exploit_status) and d2
        poc.update({"baseline_status": sb, "exploit_status": exploit_status,
                    "body_changed": bool(d1), "reproduced": bool(reproduces)})
        if d1 and reproduces:
            verdict, reason = "confirmed", f"diff: status {sb}->{exploit_status}, reproduces"
        elif _auth_wall:
            verdict, reason = "inconclusive", (
                f"auth wall — both requests returned {sb}, likely login/session-expired page. "
                "Re-authenticate and retry, or verify manually in browser.")
        else:
            verdict, reason = "refuted", "no stable differential"

    # Update candidate lifecycle
    if candidate_id and candidate_id in w.candidates:
        from vexor.world_model import CandidateTransitionError
        c = w.candidates[candidate_id]
        # inconclusive leaves candidate in current state (don't poison with false refute)
        if verdict == "inconclusive":
            target_states = ("triaged", "verifying")
        elif verdict == "confirmed":
            target_states = ("triaged", "verifying", "confirmed")
        else:
            target_states = ("triaged", "verifying", "refuted")
        for next_state in target_states:
            try:
                w.transition_candidate(candidate_id, next_state, why="verify_finding")
            except CandidateTransitionError:
                pass
        c.verification["poc"] = poc
        c.verification["reason"] = reason

    # TestLedger
    path = urlparse(exploit_url).path or "/"
    asset = f"{exploit_method} {path}"
    technique = ""
    if candidate_id and candidate_id in w.candidates:
        technique = w.candidates[candidate_id].vuln_class
    _ledger_outcome = {"confirmed": "confirmed", "inconclusive": "partial_signal"}.get(verdict, "no_signal")
    w.add_test_record(asset=asset, technique=technique or "unknown",
                      outcome=_ledger_outcome,
                      insight=reason[:200], worker="mcp")

    # Learned skill writing
    if verdict == "confirmed" and candidate_id and candidate_id in w.candidates:
        try:
            from vexor.learned_skill_writer import maybe_write
            maybe_write(w.candidates[candidate_id])
        except Exception:
            pass

    _save_state(st)
    return json.dumps({"verdict": verdict, "reason": reason, "poc": poc, "candidate_id": candidate_id})


@mcp.tool(name="vexor_search_skills", description=(
    "Search Vexor's 7,600+ security testing skill corpus. "
    "Requires an active engagement — call vexor_init first. "
    "Returns methodology, techniques, and attack patterns for a given topic."))
@_engaged
def search_skills(query: str, limit: int = 5, engagement_id: str = "") -> str:
    st = _current()
    if not st or not st.skill_loader:
        return json.dumps({"error": "No skill corpus loaded. Call vexor_init first."})
    results = st.skill_loader.search(query, limit=limit)
    # ponytail: return skeletons (name+desc+tags+headings) not full content — saves ~8KB context per search.
    # Host can load full content via vexor_tool(name="skill", params={name: "..."}) when needed.
    out = []
    for s in results:
        headings = [ln.strip() for ln in (s.content or "").splitlines() if ln.strip().startswith("#")]
        out.append({"name": s.name, "description": s.description[:200],
                    "tags": s.tags[:5], "cwe_ids": getattr(s, "cwe_ids", [])[:3],
                    "sections": headings[:10]})
    return json.dumps(out, default=str)


# ── Trigger engine (passive evidence evaluation) ─────────────────────────
# Runs after every state-mutating tool. When evidence crosses a threshold,
# piggybacks dispatch specs onto the tool response. The harness sees them
# and spawns agents — Vexor doesn't wait to be asked.

_SENSITIVE_KEYWORDS = {
    "user", "users", "account", "profile", "admin", "org", "tenant", "team",
    "role", "permission", "file", "upload", "download", "export", "import",
    "redirect", "url", "callback", "webhook", "token", "reset", "password",
    "search", "query", "api", "internal", "debug", "config", "settings",
    "payment", "order", "invoice", "transfer", "credit", "wallet",
}
def _evaluate_triggers() -> Optional[Dict[str, Any]]:
    """Check if new evidence demands agent dispatch. Returns specs or None.

    Trigger conditions (any one fires):
    1. Crown jewel discovered: new endpoint with 3+ sensitive keywords, untested
    2. Interesting response: a 'lead' fact was just added (200 where 403 expected,
       stack trace, config dump, sequential IDs visible)
    3. Phase gate crossed: enough recon to start attack, enough candidates to verify
    4. New attack surface: endpoint count jumped by 5+ since last check
    """
    st = _current()
    if not st or not st.world or not st.planner:
        return None

    fired = []

    # 1. Crown jewels: high-value endpoints that haven't been dispatched yet
    for ep in st.world.endpoints:
        ep_lower = ep.lower()
        hits = sum(1 for kw in _SENSITIVE_KEYWORDS if kw in ep_lower)
        if hits >= 2:
            trigger_key = f"crown_{ep}"
            if trigger_key not in st.dispatched_triggers:
                # Check if already tested
                tested = any(
                    r.asset == ep for r in st.world.test_ledger
                    if r.outcome in ("confirmed", "no_signal")
                )
                if not tested:
                    st.dispatched_triggers.add(trigger_key)
                    fired.append(("crown_jewel", ep, f"{hits} sensitive keywords, untested"))

    # 2. Lead facts: interesting responses that demand deeper probing
    for fkey, fact in st.world.facts.items():
        if fact.category == "lead":
            trigger_key = f"lead_{fkey}"
            if trigger_key not in st.dispatched_triggers:
                st.dispatched_triggers.add(trigger_key)
                fired.append(("lead_signal", fact.key, fact.value[:100]))

    # 3. Phase gate crossing: auto-dispatch when we have enough recon
    ps = _phase_scores(st)
    phase = ps["phase"]
    gate_key = f"phase_gate_{phase}"
    if phase >= 2 and gate_key not in st.dispatched_triggers:
        # Enough recon done, attack classes untested — dispatch them
        untested = ps.get("untested_classes", [])
        if untested:
            st.dispatched_triggers.add(gate_key)
            fired.append(("phase_gate", f"phase_{phase}",
                          f"Recon complete, {len(untested)} attack classes untested"))

    if not fired:
        return None

    # Build dispatch specs for each trigger
    plan = st.planner.build_plan()
    if not plan:
        return None

    # Group triggered endpoints into categories via the planner's scoring
    triggered_eps = {t[1] for t in fired if t[0] in ("crown_jewel", "lead_signal")}
    by_cat: Dict[str, list] = {}
    for b in plan:
        if b.score < 0.1:
            continue
        cat = _TESTED_ALIASES.get(b.category.lower(), b.category.lower())
        # Include if: branch endpoint matches a trigger, OR phase gate fired
        if b.endpoint in triggered_eps or any(t[0] == "phase_gate" for t in fired):
            by_cat.setdefault(cat, []).append(b)

    if not by_cat:
        return None

    eid = st.engagement.info.id if st.engagement else ""
    target = st.world.target
    facts_block = "\n".join(
        f"- [{f.category}] {f.key}: {f.value}"
        for f in sorted(st.world.facts.values(), key=lambda f: -f.confidence)[:10]
    )

    tasks = []
    for cat, branches in sorted(by_cat.items(), key=lambda kv: -sum(b.score for b in kv[1]))[:4]:
        branches.sort(key=lambda b: -b.score)
        prompt = _load_specialist_prompt(cat)
        ep_lines = []
        for b in branches[:6]:
            ep_lines.append(f"  - {b.endpoint} (score {b.score:.2f}: {'; '.join(b.reasons)})")
            for s in b.scenarios:
                ep_lines.append(f"    -> {s}")

        tasks.append({
            "id": f"trig_{cat}_{hashlib.md5(f'{cat}{time.time()}'.encode()).hexdigest()[:6]}",
            "category": cat,
            "trigger": next((t for t in fired if t[0] != "phase_gate"), fired[0]),
            "endpoints": [b.endpoint for b in branches[:6]],
            "objective": (
                f"Test {cat.upper()} on {target}. Triggered by: "
                + "; ".join(f"{t[0]}({t[1]}): {t[2]}" for t in fired[:3])
                + f"\n\nFocus endpoints:\n" + "\n".join(ep_lines)
                + f"\n\nKnown facts:\n{facts_block}"
            ),
            "system_prompt": (
                f"You are a {cat} security specialist. "
                f"FIRST: call vexor_init(target=\"{target}\", resume_engagement=\"{eid}\"). "
                f"Then test each endpoint. Note findings, verify with oracle, record negatives.\n\n"
                + (prompt + "\n\n" if prompt else "")
            ),
            "resume_engagement": eid,
        })

    return {
        "triggered_by": fired,
        "tasks": tasks,
        "phase": ps,
    }


def _maybe_dispatch(result_dict: dict) -> dict:
    """Append trigger-driven dispatch specs AND orchestrator nags to tool results.

    Three push-based signals that the LLM cannot ignore (they're in the response
    it just received, not behind a separate tool call):
    1. _verify_nag — unverified candidates piling up
    2. _coverage — phase/untested-class heartbeat (every 5th http_request)
    3. _next — planner's top branch hint (accompanies coverage)
    """
    dispatch = _evaluate_triggers()
    if dispatch:
        result_dict["_dispatch"] = dispatch
        # F7: hard nag — make dispatch impossible for the host LLM to ignore.
        # _dispatch as sideband metadata gets dropped; _action is an imperative.
        n_tasks = len(dispatch.get("tasks", []))
        cats = ", ".join(t["category"] for t in dispatch.get("tasks", [])[:4])
        result_dict["_action"] = (
            f"ACTION REQUIRED: {n_tasks} specialist sub-agent(s) ready to spawn ({cats}). "
            f"Call vexor_auto_dispatch NOW, or spawn each task in _dispatch.tasks "
            f"as a sub-agent with the provided system_prompt and objective.")

    st = _current()
    if st is None or st.world is None:
        return result_dict

    # 1. Verification nag — fires when ≥2 candidates sit unverified
    unverified = [cid for cid, c in st.world.candidates.items()
                  if c.state not in ("confirmed", "refuted")]
    if len(unverified) >= 2:
        result_dict["_verify_nag"] = (
            f"{len(unverified)} unverified candidates — call vexor_verify_finding "
            f"for each before continuing. IDs: {', '.join(unverified[:5])}")

    # 2+3. Coverage heartbeat + top branch — every 5th http_request
    if st.http_request_count > 0 and st.http_request_count % 5 == 0:
        ps = _phase_scores(st)
        phase = ps.get("phase", 0)
        pname = _PHASE_NAMES.get(phase, "?")
        overall = ps.get("overall", 0)
        untested = ps.get("untested_classes", [])
        n_unverified = len(unverified)
        parts = [f"Phase {phase} {pname} {overall:.0%}"]
        if untested:
            parts.append(f"untested: {', '.join(untested[:5])}")
        if n_unverified:
            parts.append(f"{n_unverified} unverified candidates")
        result_dict["_coverage"] = " | ".join(parts)

        # Top planner branch as a nudge
        try:
            plan = st.planner.build_plan() if st.planner else None
            if plan:
                top = plan[0]
                result_dict["_next"] = (
                    f"{top.endpoint} · {top.category} (score {top.score:.2f})")
        except Exception:
            pass

    # F8: blue-team control hypothesis — surface to host LLM when evidence threshold met
    if st.world and st.world.test_ledger:
        _waf = sum(1 for r in st.world.test_ledger if r.outcome == "blocked_waf")
        _nosig = sum(1 for r in st.world.test_ledger if r.outcome == "no_signal")
        if (_waf >= 3 or _nosig >= 5) and not getattr(st, '_blueteam_surfaced', False):
            # Collect fingerprints for the prompt
            _facts = sorted(st.world.facts.values(), key=lambda f: -f.confidence)[:8]
            _fact_lines = "\n".join(f"- [{f.category}] {f.key}: {f.value[:120]}" for f in _facts)
            from collections import Counter
            _by_tech = Counter()
            for r in st.world.test_ledger:
                _by_tech[f"{r.technique}:{r.outcome}"] += 1
            _outcome_lines = "\n".join(f"- {k}: {v}x" for k, v in sorted(_by_tech.items()))
            result_dict["_blue_team"] = (
                f"DEFENSIVE ANALYSIS NEEDED — {_waf} WAF blocks, {_nosig} no-signal results.\n"
                f"You are now the defensive engineer who built this system. "
                f"From these fingerprints, name the likely controls "
                f"(WAF rules, middleware policies, framework guards) and their "
                f"3 classic misconfigurations an attacker would target.\n\n"
                f"Observations:\n{_fact_lines}\n\n"
                f"Test outcomes:\n{_outcome_lines}\n\n"
                f"For each control, output: control_name | predicted_bypasses | "
                f"falsifier (a single request that would prove the bypass works). "
                f"Then use vexor_add_fact(category='control_model', key=control_name, "
                f"value=JSON) to record each hypothesis.")
            st._blueteam_surfaced = True

    # F6c: scope-expansion steering question for cross-domain related infrastructure
    if st.world:
        _target_host = urlparse(f"https://{st.world.target}").netloc or st.world.target
        _related = [f for f in st.world.facts.values()
                    if f.category == "related_infra" and f.key != _target_host]
        if _related:
            _asked = getattr(st, '_scope_questions_asked', set())
            _new = [f.key for f in _related if f.key not in _asked]
            if _new:
                for h in _new:
                    _asked.add(h)
                st._scope_questions_asked = _asked
                result_dict["_scope_question"] = (
                    f"Discovered related service(s): {', '.join(_new)}. "
                    f"These are on a different subdomain from the target. "
                    f"Are they in scope for testing? Consider probing SSO/SAML flows, "
                    f"API endpoints, and auth mechanisms on these hosts.")

    return result_dict


# ── Phase scoring (stateless — derived from world state) ──────────────────

_PHASE_NAMES = {0: "RECON", 1: "AUTH SURFACE", 2: "ATTACK", 3: "VERIFY", 4: "COMPLETE"}
_ATTACK_TAXONOMY = set(_CATEGORY_PRIOR.keys())


def _phase_scores(st: Optional[_EngState] = None) -> Dict[str, Any]:
    """Score each engagement phase 0.0–1.0, derive current phase from gates."""
    st = st or _current()
    if not st or not st.world:
        return {"phase": 0, "phase_name": "RECON", "scores": {}, "overall": 0.0,
                "gates": {}, "untested_classes": sorted(_ATTACK_TAXONOMY)}

    eps = st.world.endpoints
    facts = st.world.facts
    ledger = st.world.test_ledger
    candidates = st.world.candidates
    n_eps = len(eps)

    # Phase 0 — recon: endpoints discovered + stack/control facts recorded
    recon_facts = sum(1 for f in facts.values()
                      if f.category in ("tech_stack", "control_model", "recon", "prior"))
    p0 = min(1.0, (min(n_eps, 5) / 5) * 0.6 + (min(recon_facts, 4) / 4) * 0.4)

    # Phase 1 — auth surface: auth/control observations recorded
    auth_facts = sum(1 for f in facts.values()
                     if f.category in ("auth", "control_model"))
    p1 = min(1.0, auth_facts / 2) if n_eps > 0 else 0.0

    # Phase 2 — attack class coverage: fraction of taxonomy tested
    tested_normalized = {_TESTED_ALIASES.get(r.technique, r.technique) for r in ledger}
    covered = tested_normalized & _ATTACK_TAXONOMY
    p2 = len(covered) / len(_ATTACK_TAXONOMY) if _ATTACK_TAXONOMY else 0.0
    untested = sorted(_ATTACK_TAXONOMY - tested_normalized
                      - {_TESTED_ALIASES.get(t, t) for t in tested_normalized})

    # Phase 3 — verification: candidates confirmed or refuted
    total_cands = len(candidates)
    verified = sum(1 for c in candidates.values() if c.state in ("confirmed", "refuted"))
    p3 = (verified / total_cands) if total_cands else (1.0 if p2 > 0 else 0.0)

    # Derive phase from gates (threshold-based, no stored state)
    if p0 < 0.4:
        phase = 0
    elif p1 < 0.3:
        phase = 1
    elif p2 < 0.7:
        phase = 2
    elif p3 < 0.8:
        phase = 3
    else:
        phase = 4

    # Gate descriptions: what's needed to advance
    gates = {}
    if phase == 0:
        gates["next"] = f"Discover {max(0, 5 - n_eps)} more endpoints and record stack/WAF facts"
    elif phase == 1:
        gates["next"] = "Map the auth mechanism (OAuth/session/API-key) — record auth facts"
    elif phase == 2:
        gates["next"] = f"Test {len(untested)} untested classes: {', '.join(untested[:5])}"
    elif phase == 3:
        unverified = [c for c in candidates.values() if c.state not in ("confirmed", "refuted")]
        gates["next"] = f"Verify {len(unverified)} pending candidates with baseline+exploit"

    scores = {"recon": round(p0, 2), "auth": round(p1, 2),
              "attack": round(p2, 2), "verify": round(p3, 2)}
    return {"phase": phase, "phase_name": _PHASE_NAMES[phase], "scores": scores,
            "overall": round(sum(scores.values()) / 4, 2), "gates": gates,
            "untested_classes": untested,
            "tested_classes": sorted(covered),
            "endpoints": n_eps,
            "candidates_total": total_cands, "candidates_verified": verified}


@mcp.tool(name="vexor_inventory", description=(
    "Export the full attack surface graph: endpoints, technologies, inputs, sinks, "
    "candidates, and attack chains (input→sink paths). "
    "Requires an active engagement — call vexor_init first. "
    "Use this to see the full picture and form attack hypotheses before testing. "
    "Returns structured JSON + mermaid diagram."))
@_engaged
def inventory(format: str = "full", engagement_id: str = "") -> str:
    st = _current()
    if st is None:
        return json.dumps({"error": "No engagement active. Call vexor_init first."})
    w = st.world
    # Group nodes by kind
    by_kind: dict = {}
    for n in w.nodes.values():
        by_kind.setdefault(n.kind, []).append({
            "id": n.id, "label": n.label,
            "confidence": n.confidence, "source": n.source,
            **({"attrs": n.attrs} if n.attrs else {}),
        })
    # Candidates by state
    cands_by_state: dict = {}
    for c in w.candidates.values():
        tgt = w.nodes.get(c.target_node)
        cands_by_state.setdefault(c.state, []).append({
            "vuln_class": c.vuln_class, "target": tgt.label if tgt else c.target_node,
            "claim": c.claim, "severity": c.severity_estimate, "score": c.score,
        })
    # Attack chains
    chains = []
    for path in w.find_chains(max_depth=5):
        labels = [w.nodes[nid].label for nid in path if nid in w.nodes]
        chains.append(labels)
    # Mermaid diagram
    mermaid_lines = ["```mermaid", "graph LR"]
    _seen_nodes = set()
    for n in w.nodes.values():
        safe_label = n.label.replace('"', "'")[:60]
        shape = {"endpoint": "([%s])", "input": "[/%s/]", "sink": "{{%s}}",
                 "technology": "[%s]", "identity": "((%s))"}.get(n.kind, "(%s)")
        mermaid_lines.append(f'    {n.id}{shape % safe_label}')
        _seen_nodes.add(n.id)
    for e in w.edges.values():
        if e.src in _seen_nodes and e.dst in _seen_nodes:
            mermaid_lines.append(f"    {e.src} -->|{e.kind}| {e.dst}")
    mermaid_lines.append("```")
    result = {
        "target": w.target, "phase": w.current_phase,
        "summary": {k: len(v) for k, v in by_kind.items()},
        "nodes": by_kind,
        "candidates": cands_by_state,
        "attack_chains": chains[:20],
        "total_endpoints": len(w.endpoints),
        "total_facts": len(w.facts),
        "total_test_records": len(w.test_records),
        "mermaid": "\n".join(mermaid_lines),
    }
    if format == "mermaid":
        return "\n".join(mermaid_lines)
    return json.dumps(result, indent=2, default=str)


@mcp.tool(name="vexor_get_plan", description=(
    "Get the planner's phase-scored recommendations. "
    "Requires an active engagement — call vexor_init first. "
    "Shows current PHASE (0-4), completion scores per phase, gate conditions to advance, "
    "ranked test branches, blind-spot nags, and scenario proposals. "
    "Call this every ~5 requests to decide what to test next."))
@_engaged
def get_plan(engagement_id: str = "") -> str:
    st = _current()
    if not st or not st.planner or not st.world:
        return json.dumps({"error": "No engagement active. Call vexor_init first."})
    st.iteration += 1
    result = st.planner.tick(st.iteration, {"agent_turns": st.iteration, "total_turns": 10000})

    # Prepend phase scoring to the planner's output
    ps = _phase_scores(st)
    s = ps["scores"]
    header = [
        f"=== PHASE {ps['phase']}/4: {ps['phase_name']} === (overall {ps['overall']:.0%})",
        f"  recon {s.get('recon',0):.0%} | auth {s.get('auth',0):.0%} | "
        f"attack {s.get('attack',0):.0%} | verify {s.get('verify',0):.0%}",
    ]
    if ps["gates"]:
        header.append(f"  GATE -> {ps['gates'].get('next', '')}")
    if ps["untested_classes"]:
        header.append(f"  UNTESTED: {', '.join(ps['untested_classes'])}")
    header.append("")

    return "\n".join(header) + (result.render or "")


@mcp.tool(name="vexor_add_endpoint", description=(
    "Register a discovered endpoint for coverage tracking and planner scoring. "
    "Requires an active engagement — call vexor_init first."))
@_engaged
def add_endpoint(endpoint: str, engagement_id: str = "") -> str:
    st = _current()
    if st is None:
        return json.dumps({"error": "No engagement active. Call vexor_init first."})
    w = st.world
    w.add_endpoint(endpoint)
    _save_state(st)
    return json.dumps(_maybe_dispatch({"added": endpoint, "total_endpoints": len(w.endpoints)}))


@mcp.tool(name="vexor_add_fact", description=(
    "Record a harness-measured observation (fact) about the target. "
    "Requires an active engagement — call vexor_init first. "
    "Facts feed the planner and evidence-anchored scenario proposals. "
    "category='tech_stack' with version strings auto-triggers CVE lookup."))
@_engaged
def add_fact(category: str, key: str, value: str, confidence: float = 0.5,
             engagement_id: str = "") -> str:
    st = _current()
    if st is None:
        return json.dumps({"error": "No engagement active. Call vexor_init first."})
    w = st.world
    w.add_fact(category, key, value, confidence=confidence)

    # F1: extract endpoint-shaped paths from recon/endpoint/api_surface facts
    # so the planner can actually see and score them.
    if category in ("recon", "endpoint", "api_surface", "auth"):
        _extracted = 0
        for m in re.finditer(r'(/[a-zA-Z0-9_\-}{.*]+(?:/[a-zA-Z0-9_\-}{.*]+)+)', value):
            path = m.group(1)
            # Skip wildcards like /api/* — not concrete endpoints
            if path.endswith("/*") or path.endswith("/**"):
                continue
            # Skip obvious non-endpoints
            if any(path.lower().startswith(p) for p in ("/.well-known/", "/favicon")):
                continue
            if w.add_endpoint(f"GET {path}", source="fact_extraction"):
                _extracted += 1
        if _extracted:
            log.info(f"[vexor-mcp] Extracted {_extracted} endpoints from {category}:{key} fact")

    # F10: CVE lookup nag when tech_stack facts contain version strings
    result = _maybe_dispatch({"added": True, "category": category, "key": key})
    if category == "tech_stack":
        _versions = re.findall(r'(\b[a-zA-Z][\w.-]+)\s+(\d+\.\d+(?:\.\d+)?)\b', value)
        if _versions:
            # F10: auto-lookup CVEs instead of nagging the host
            try:
                import asyncio
                cve_results = _cve_lookup_many(_versions[:3], max_per=5)
                _cve_hits = []
                for cr in cve_results:
                    for cve in cr.get("cves", []):
                        epss = cve.get("epss", 0)
                        sev = cve.get("severity", "unknown")
                        st.world.add_fact(
                            "cve", cve["id"],
                            f"{cr['product']} {cr['version']}: {cve['description'][:200]} "
                            f"[severity={sev}, epss={epss:.3f}]",
                            confidence=0.9, source_tool="cve_auto_lookup")
                        if epss > 0.1 or sev in ("CRITICAL", "HIGH"):
                            _cve_hits.append(f"{cve['id']} ({cr['product']} {cr['version']}, {sev}, EPSS={epss:.3f})")
                if _cve_hits:
                    result["_cve_findings"] = (
                        f"CVEs auto-discovered: {'; '.join(_cve_hits[:5])}. "
                        f"Test these — high EPSS or severity means likely exploitable.")
                elif cve_results:
                    result["_cve_clear"] = f"No high-risk CVEs found for {', '.join(f'{p} {v}' for p, v in _versions[:3])}"
            except Exception as e:
                log.debug(f"CVE auto-lookup failed: {e}")
                # Fallback to nag if API is unreachable
                _products = ", ".join(f"{p} {v}" for p, v in _versions[:5])
                result["_cve_lookup"] = f"CVE auto-lookup failed ({e}). Manual check recommended for: {_products}"

    _save_state(st)
    return json.dumps(result)


@mcp.tool(name="vexor_record_test", description=(
    "Manually record a test outcome in the TestLedger. "
    "Requires an active engagement — call vexor_init first. "
    "Outcome must be one of: confirmed, blocked_waf, no_signal, partial_signal, error."))
@_engaged
def record_test(asset: str, technique: str, outcome: str,
                insight: str = "", receipt_id: str = "",
                engagement_id: str = "") -> str:
    st = _current()
    if st is None:
        return json.dumps({"error": "No engagement active. Call vexor_init first."})
    w = st.world
    try:
        rec = w.add_test_record(asset=asset, technique=technique, outcome=outcome,
                                insight=insight, receipt_id=receipt_id, worker="mcp")
        _save_state(st)
        return json.dumps(_maybe_dispatch({"recorded": True, "asset": asset, "technique": technique,
                           "outcome": outcome}))
    except ValueError as e:
        return json.dumps({"error": str(e)})


# ── MCP Resources ────────────────────────────────────────────────────────

@mcp.resource("vexor://coverage", name="test_coverage",
              description="Current TestLedger coverage render — tested/untested classes, insights, patterns",
              mime_type="text/plain")
@_engaged
def get_coverage() -> str:
    st = _current()
    if not st or not st.world:
        return "No engagement active."
    coverage = st.world.render_test_coverage()
    patterns = st.world._detect_patterns()
    stagnant = st.world.stagnant_directions()
    parts = [coverage] if coverage else ["No test records yet."]
    if patterns:
        parts.append("\n## Patterns\n" + "\n".join(f"- {p}" for p in patterns))
    if stagnant:
        parts.append("\n## Stagnant directions\n" + "\n".join(f"- {s}" for s in stagnant))
    return "\n".join(parts)


@mcp.resource("vexor://scores", name="phase_scores",
              description="Phase-driven engagement scores — current phase, per-phase completion %, gate to advance, untested classes",
              mime_type="application/json")
@_engaged
def get_scores() -> str:
    return json.dumps(_phase_scores(), default=str)


@mcp.resource("vexor://state", name="world_state",
              description="Full world model state — target, endpoints, facts, candidates, ledger summary",
              mime_type="application/json")
@_engaged
def get_state() -> str:
    st = _current()
    if not st or not st.world:
        return json.dumps({"error": "No engagement active"})
    confirmed = [c for c in st.world.candidates.values() if c.state == "confirmed"]
    pending = [c for c in st.world.candidates.values() if c.state in ("noticed", "triaged", "verifying")]
    return json.dumps({
        "target": st.world.target,
        "endpoints": len(st.world.endpoints),
        "facts": len(st.world.facts),
        "test_records": len(st.world.test_ledger),
        "candidates_total": len(st.world.candidates),
        "confirmed_findings": len(confirmed),
        "pending_candidates": len(pending),
        "findings": [{"class": c.vuln_class, "claim": c.claim, "severity": c.severity_estimate}
                     for c in confirmed],
    }, default=str)


_PLAYBOOK = """VEXOR ENGAGEMENT PLAYBOOK — follow this order. Do not skip ahead.

Phase 0 — PASSIVE RECON (no attack traffic):
1. GET / and capture response headers. Note server header + set-cookie names.
   If ak_bmsc/cf_clearance/datadome present → WAF/bot-manager active → pace >= 2s.
2. Source maps: fetch the largest JS bundle path + ".map". If 200, you have full source.
3. robots.txt + sitemap.xml — collect every Disallow entry (they hide the good stuff).
4. .well-known/ — security.txt, openid-configuration, assetlinks.json.
5. JS bundle bottoming: fetch index/main bundles, extract API paths + internal hostnames.
   PREFER vexor_browser_* tools for SPAs — regex on minified bundles is a last resort.
Only after Phase 0 yields 2+ candidate endpoints may you proceed.

Phase 1 — AUTH SURFACE:
- Document the auth flow type (OAuth2 implicit=weak, code grant=better; note redirect_uri,
  state/nonce handling, client_id exposure).
- Test method confusion (PUT/PATCH/DELETE on GET-protected endpoints) — cheap, often bypasses.
- Test the login callback handler for open redirects via state/redirect params.

Phase 2 — ATTACK CLASSES (in planner-prior order for the observed surface):
idor → injection → authn/authz → business_logic → mass_assignment → xss → ssrf → file_upload
Use vexor_get_plan between iterations. STOP when a branch yields nothing in its turn budget.

Phase 3 — VERIFICATION:
Every suspected finding: note_finding FIRST (cheap), verify_finding with a benign baseline
and exploit variant. No "I think it's vulnerable" findings without oracle confirmation.

HARD RULES:
- If 3+ consecutive responses are 403/406 from a CDN edge, you are blocked. STOP firing.
  Report the block. Ask the operator before proceeding.
- Never test paths discovered from robots.txt Disallow before Phase 0 completes.
- One request per turn when pacing is active (the transport enforces this anyway).
- Findings without verify_finding proof are 'noted', not 'confirmed'."""


@mcp.resource("vexor://methodology", name="pentest_methodology",
              description="Security testing methodology — ordered playbook + hard OPSEC rules",
              mime_type="text/plain")
@_engaged
def get_methodology() -> str:
    st = _current()
    if not st or not st.world:
        return "Initialize an engagement first with vexor_init."
    ps = _phase_scores(st)
    s = ps["scores"]
    parts = [
        f"=== PHASE {ps['phase']}/4: {ps['phase_name']} === (overall {ps['overall']:.0%})",
        f"recon {s.get('recon',0):.0%} | auth {s.get('auth',0):.0%} | "
        f"attack {s.get('attack',0):.0%} | verify {s.get('verify',0):.0%}",
    ]
    if ps["gates"]:
        parts.append(f"GATE -> {ps['gates'].get('next', '')}")
    parts.append("")
    parts.append(_PLAYBOOK)
    waf_detected = sorted({f.key for k, f in st.world.facts.items()
                           if f.category == "control_model"})
    if waf_detected:
        parts.append(f"\nDETECTED CONTROLS on this target: {', '.join(waf_detected)}")
    if st.min_request_interval > 0:
        parts.append(f"CURRENT PACE: min {st.min_request_interval:.0f}s between requests (auto-throttled)")
    return "\n".join(parts)


# ── Browser tools (wrap vexor.browser BrowserManager) ─────────────────────

@mcp.tool(name="vexor_browser_launch", description=(
    "Launch a Playwright browser (persistent context, survives across calls). "
    "Use for SPAs, SSO flows, DPoP testing, anti-bot targets. "
    "headless=true for automation; headless=false when manual login is needed."))
def browser_launch(headless: bool = False, proxy: str = "") -> str:
    try:
        from vexor.browser import get_browser, run_browser_async
        b = get_browser()
        b.headless = headless
        result = run_browser_async(b.launch(proxy=proxy or None))
        return json.dumps(result, default=str)
    except Exception as e:
        return json.dumps({"error": str(e)})


@mcp.tool(name="vexor_browser_navigate", description=(
    "Navigate browser to URL. Captures all network requests the page makes — "
    "the API surface comes from here for SPAs, NOT from parsing minified JS. "
    "wait_for: load | domcontentloaded | networkidle (default)."))
def browser_navigate(url: str, wait_for: str = "networkidle") -> str:
    try:
        from vexor.browser import get_browser, run_browser_async
        b = get_browser()
        result = run_browser_async(b.navigate(url,wait_for=wait_for))
        return json.dumps(result, default=str)
    except Exception as e:
        return json.dumps({"error": str(e)})


@mcp.tool(name="vexor_browser_auth", description=(
    "Wait for the user to manually authenticate in the browser window. "
    "Polls until login indicators appear (cookies set, URL changes). "
    "Use after navigating to a login page in headless=false mode."))
def browser_auth(timeout_s: int = 120, indicator_url: str = "") -> str:
    try:
        from vexor.browser import get_browser, run_browser_async
        b = get_browser()
        result = run_browser_async(
            b.wait_for_auth(timeout_seconds=timeout_s, indicator_url=indicator_url or None))
        return json.dumps(result, default=str)
    except Exception as e:
        return json.dumps({"error": str(e)})


@mcp.tool(name="vexor_browser_execute", description=(
    "Execute JavaScript in the browser page. Use for: extracting API calls made by the app, "
    "reading localStorage/sessionStorage, triggering actions that require DOM interaction."))
def browser_execute(script: str) -> str:
    try:
        from vexor.browser import get_browser, run_browser_async
        b = get_browser()
        result = run_browser_async(b.execute_js(script))
        return json.dumps(result, default=str)
    except Exception as e:
        return json.dumps({"error": str(e)})


@mcp.tool(name="vexor_browser_requests", description=(
    "Get network requests intercepted by the browser — the REAL API surface for SPAs. "
    "Returns method, URL, status for every request the page made."))
def browser_requests(filter_pattern: str = "") -> str:
    try:
        from vexor.browser import get_browser, run_browser_async
        b = get_browser()
        pattern = f".*{filter_pattern}.*" if filter_pattern else None
        result = run_browser_async(b.get_intercepted_requests(pattern))
        return json.dumps(result, default=str)
    except Exception as e:
        return json.dumps({"error": str(e)})


@mcp.tool(name="vexor_browser_cookies", description=(
    "Read browser cookies (optionally filtered by domain). "
    "Extract auth tokens, session IDs, CSRF tokens for use in http_request."))
def browser_cookies(domain: str = "") -> str:
    try:
        from vexor.browser import get_browser, run_browser_async
        b = get_browser()
        result = run_browser_async(b.get_cookies(domain or None))
        return json.dumps(result, default=str)
    except Exception as e:
        return json.dumps({"error": str(e)})


@mcp.tool(name="vexor_browser_close", description="Close the browser and clean up resources.")
def browser_close() -> str:
    try:
        from vexor.browser import get_browser, run_browser_async
        b = get_browser()
        result = run_browser_async(b.close())
        return json.dumps(result, default=str)
    except Exception as e:
        return json.dumps({"error": str(e)})


# ── Full-registry bridge tools (the REPL's real power, over MCP) ──────────

@mcp.tool(name="vexor_dispatch_testers", description=(
    "Plan or execute parallel specialist sub-agents against a request. "
    "mode='plan' (DEFAULT — no LLM inside Vexor): returns task specs with specialist prompts. "
    "Instruct sub-agents to call vexor_init(target=..., resume_engagement=<this engagement's ID>) "
    "so they share the parent's world model and don't fragment state. "
    "system prompts; the HOST starts them via its own subagent system (its run_subagent / "
    "Task tool, etc.), and they call back here via vexor_tool. "
    "mode='local_llm': spawns actual SubAgents in-process using OPENROUTER_API_KEY or "
    "OPENAI_API_KEY (set at env or passed via subagent_model at init). "
    "NEVER silently falls back to a weak local model — errors loudly instead."))
@_engaged
def dispatch_testers(raw_request: str, response: str = "",
                     credential_id: str = "", testers: list[str] | None = None,
                     mode: str = "plan", engagement_id: str = "") -> str:
    st = _current()
    if not st or not st.registry:
        return json.dumps({"error": "ToolRegistry not initialized — call vexor_init first"})
    params: Dict[str, Any] = {"raw_request": raw_request, "mode": mode}
    if response:
        params["response"] = response
    if credential_id:
        params["credential_id"] = credential_id
    if testers:
        params["testers"] = testers
    result = st.registry.execute_tool("dispatch_testers", params)
    _save_state(st)
    return json.dumps(result, default=str)


# ── Evidence-backed dynamic dispatch ──────────────────────────────────────

from vexor import REPO_ROOT as _REPO_ROOT
_PROMPT_DIR = str(_REPO_ROOT / "vexor-prompts" / "vuln")
_TYPE_TO_FILE = {
    "idor": "idor.md", "authz": "authz.md", "broken access control": "authz.md",
    "injection": "injection.md", "sql injection": "injection.md",
    "authn": "authn.md", "authentication": "authn.md",
    "ssrf": "ssrf.md", "xss": "injection.md",
    "business_logic": "business-logic.md", "mass_assignment": "mass-assignment.md",
    "file_upload": "file-attacks.md", "jwt": "jwt.md",
    "graphql": "graphql.md", "race_condition": "race-condition.md",
    "csrf": "authz.md",
}


def _load_specialist_prompt(category: str) -> str:
    """Load common + specialist prompt for a category. Returns '' on miss."""
    common = ""
    try:
        with open(os.path.join(_PROMPT_DIR, "common-prompt.md"),
                  encoding="utf-8", errors="replace") as f:
            common = f.read()
    except FileNotFoundError:
        pass
    key = category.lower().replace("-", " ").replace("_", " ")
    fname = _TYPE_TO_FILE.get(key)
    if not fname:
        for k, v in _TYPE_TO_FILE.items():
            if k in key or key in k:
                fname = v
                break
    specialist = ""
    if fname:
        try:
            with open(os.path.join(_PROMPT_DIR, fname),
                      encoding="utf-8", errors="replace") as f:
                specialist = f.read()
        except FileNotFoundError:
            pass
    return (common + "\n\n" + specialist).strip() if (common or specialist) else ""


@mcp.tool(name="vexor_scan_endpoint", description=(
    "Fast parallel canary scan: fires one probe per technique (SSTI, SQLi, XSS, IDOR, authz, SSRF) "
    "concurrently via asyncio.gather. Returns signal/no-signal per technique in ~2s. "
    "Requires an active engagement — call vexor_init first. "
    "Use BEFORE deep-dive testing to find which techniques are worth pursuing. "
    "Fail fast, discover fast."))
@_engaged
async def scan_endpoint(endpoint: str, url: str = "", engagement_id: str = "") -> str:
    """Parallel canary scan across all techniques for one endpoint."""
    import asyncio
    st = _current()
    if not st:
        return json.dumps({"error": "No engagement active. Call vexor_init first."})

    target_url = url or endpoint
    if not target_url.startswith("http"):
        target_url = f"{st.world.target.rstrip('/')}/{target_url.lstrip('/')}"

    parsed = urlparse(target_url)
    # Extract a query param to inject into, or use a path param
    from urllib.parse import parse_qs, urlencode
    params = parse_qs(parsed.query)
    inject_param = next(iter(params), None)

    def _make_url(payload: str) -> str:
        if inject_param:
            new_params = dict(params)
            new_params[inject_param] = [payload]
            return f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(new_params, doseq=True)}"
        sep = "&" if "?" in target_url else "?"
        return f"{target_url}{sep}test={payload}"

    def _probe(name: str, payload: str, detect_fn) -> dict:
        """Run one canary probe. Returns {technique, signal, detail}."""
        try:
            baseline = _http_send("GET", target_url, timeout=10, _st=st)
            probe_resp = _http_send("GET", _make_url(payload), timeout=10, _st=st)
            signal = detect_fn(baseline, probe_resp)
            return {"technique": name, "signal": bool(signal), "detail": signal or "no differential"}
        except Exception as e:
            return {"technique": name, "signal": False, "detail": f"error: {e}"}

    # Canary probes — one per technique, minimal payloads
    probes = [
        ("sqli", "'", lambda b, p: "SQL error detected" if (
            p.get("status") == 500 or re.search(r'(?i)sql\s*(syntax|error)|ORA-\d{5}|pg_query', p.get("body", ""))
        ) else None),
        ("ssti", "{{7*7}}", lambda b, p: "SSTI: 49 in response" if "49" in p.get("body", "") and "{{7*7}}" not in p.get("body", "") else None),
        ("xss", "<script>vxprobe</script>", lambda b, p: "XSS reflection" if "<script>vxprobe</script>" in p.get("body", "") else None),
        ("idor", None, lambda b, p: "status differential" if b.get("status") != p.get("status") else None),
        ("ssrf", "http://169.254.169.254/latest/meta-data/", lambda b, p: "SSRF: metadata response" if (
            p.get("status") == 200 and "ami-id" in p.get("body", "").lower()
        ) else None),
        ("authz", None, lambda b, p: "auth bypass" if (
            b.get("status") in (401, 403) and p.get("status") == 200
        ) else None),
    ]

    async def _run_probe(name, payload, detect_fn):
        if payload is None:
            # IDOR/authz: test without auth or with different ID
            return await asyncio.to_thread(_probe, name, "1", detect_fn)
        return await asyncio.to_thread(_probe, name, payload, detect_fn)

    results = await asyncio.gather(*[_run_probe(n, p, d) for n, p, d in probes])

    signals = [r for r in results if r["signal"]]
    # Register signal techniques as leads in the world model
    for r in signals:
        st.world.add_fact("lead", f"scan:{endpoint}:{r['technique']}",
                         f"Canary scan detected {r['technique']} signal on {endpoint}: {r['detail']}",
                         confidence=0.7, source_tool="scan_endpoint")
    _save_state(st)

    return json.dumps({
        "endpoint": endpoint,
        "probes_run": len(results),
        "signals": len(signals),
        "results": results,
        "recommendation": (
            f"Deep-dive: {', '.join(r['technique'] for r in signals)}" if signals
            else "No signals — deprioritize this endpoint or try authenticated scan"
        ),
    })


@mcp.tool(name="vexor_test_report", description=(
    "Submit test results for validation. Validates findings have evidence receipts "
    "and verification status, then returns write_instructions for recording in the world model."))
@_engaged
def test_report_tool(engagement_id: str, technique: str, endpoint: str,
                     findings: list | None = None, negatives: list | None = None,
                     coverage: dict | None = None) -> str:
    data = {
        "engagement_id": engagement_id, "technique": technique, "endpoint": endpoint,
        "findings": findings or [], "negatives": negatives or [], "coverage": coverage or {},
    }
    return json.dumps(validate_test_report(data))


@mcp.tool(name="vexor_defense_report", description=(
    "Submit blue-team defense analysis. Validates control model and suggested tests, "
    "returns write_instructions for recording in the world model."))
@_engaged
def defense_report_tool(engagement_id: str, control_model: list | None = None,
                        hypotheses: list | None = None,
                        suggested_tests: list | None = None) -> str:
    data = {
        "engagement_id": engagement_id,
        "control_model": control_model or [],
        "hypotheses": hypotheses or [],
        "suggested_tests": suggested_tests or [],
    }
    return json.dumps(validate_defense_report(data))


@mcp.tool(name="vexor_auto_dispatch", description=(
    "Evidence-backed dynamic agent dispatch. "
    "Requires an active engagement — call vexor_init first. "
    "Reads the planner's scored branches, groups by attack category, identifies "
    "crown-jewel endpoints, loads specialist prompts, and returns ready-to-spawn task specs. "
    "Each task carries: endpoints, evidence/reasons, scenarios, specialist prompt, and "
    "resume_engagement ID. Use this INSTEAD of manually writing sub-agent prompts. "
    "min_score filters low-value branches (default 0.1). max_agents caps parallelism."))
@_engaged
def auto_dispatch(min_score: float = 0.1, max_agents: int = 6,
                  engagement_id: str = "") -> str:
    st = _current()
    if not st or not st.planner or not st.world:
        return json.dumps({"error": "No engagement active. Call vexor_init first."})

    plan = st.planner.build_plan()
    if not plan:
        return json.dumps({"error": "No endpoints to plan against. Run recon first."})

    # Group actionable branches by category
    by_cat: Dict[str, list] = {}
    for b in plan:
        if b.score < min_score:
            continue
        cat = _TESTED_ALIASES.get(b.category.lower(), b.category.lower())
        by_cat.setdefault(cat, []).append(b)

    if not by_cat:
        return json.dumps({"status": "nothing_actionable",
                           "message": f"All branches below min_score={min_score}",
                           "phase": _phase_scores(st)})

    # Sort categories by aggregate score (crown jewels first)
    ranked_cats = sorted(by_cat.items(), key=lambda kv: -sum(b.score for b in kv[1]))

    # Collect evidence context shared across all agents
    eid = st.engagement.info.id if st.engagement else ""
    target = st.world.target
    # Key facts the sub-agents need
    facts_block = "\n".join(
        f"- [{f.category}] {f.key}: {f.value}"
        for f in sorted(st.world.facts.values(), key=lambda f: -f.confidence)[:15]
    )
    # Existing findings to avoid re-testing
    existing = "\n".join(
        f"- {c.vuln_class} @ {c.claim[:80]} [{c.state}]"
        for c in st.world.candidates.values()
    ) or "None yet."

    tasks = []
    for cat, branches in ranked_cats[:max_agents]:
        branches.sort(key=lambda b: -b.score)
        prompt = _load_specialist_prompt(cat)
        # Build endpoint list with evidence
        ep_lines = []
        for b in branches[:8]:  # ponytail: cap per-agent endpoints; tune after eval
            reasons = "; ".join(b.reasons)
            ep_lines.append(f"  - {b.endpoint} (score {b.score:.2f}: {reasons})")
            for s in b.scenarios:
                ep_lines.append(f"    -> {s}")

        objective = (
            f"Test {cat.upper()} on {target}. Focus on these endpoints (ranked by evidence):\n"
            + "\n".join(ep_lines)
            + f"\n\nKnown facts:\n{facts_block}"
            + f"\n\nExisting findings (DO NOT re-test):\n{existing}"
        )

        system_prompt = (
            f"You are a {cat} security specialist. You have access to Vexor MCP tools.\n"
            f"FIRST: call vexor_init(target=\"{target}\", resume_engagement=\"{eid}\") "
            f"to join the shared engagement.\n"
            f"THEN: call vexor_scan_endpoint on each endpoint to get a fast canary scan.\n"
            f"THEN: deep-dive techniques that showed signal using vexor_http_request.\n"
            f"FINALLY: submit results via vexor_test_report.\n\n"
        )
        if prompt:
            system_prompt += prompt + "\n\n"
        system_prompt += (
            "RULES:\n"
            "- Start with vexor_scan_endpoint for fast signal detection before deep-dive.\n"
            "- Note findings with vexor_note_finding BEFORE verifying.\n"
            "- Verify with vexor_verify_finding (baseline + exploit). No unverified claims.\n"
            "- Record negative results with vexor_record_test so coverage tracks.\n"
            "- Submit results with vexor_test_report when done.\n"
        )

        tasks.append({
            "id": f"auto_{cat}_{hashlib.md5(cat.encode()).hexdigest()[:6]}",
            "category": cat,
            "endpoints": [b.endpoint for b in branches[:8]],
            "endpoint_count": len(branches),
            "aggregate_score": round(sum(b.score for b in branches), 2),
            "objective": objective,
            "system_prompt": system_prompt,
            "tool_names": ["vexor_init", "vexor_scan_endpoint", "vexor_http_request",
                           "vexor_note_finding", "vexor_verify_finding", "vexor_record_test",
                           "vexor_test_report", "vexor_get_plan",
                           "vexor_add_fact", "vexor_add_endpoint", "vexor_think"],
            "resume_engagement": eid,
        })

    ps = _phase_scores(st)
    _save_state(st)
    return json.dumps({
        "mode": "auto_dispatch",
        "phase": ps,
        "tasks": tasks,
        "parallel": True,
        "crown_jewels": [t["endpoints"][0] for t in tasks[:3]],
        "instruction": (
            "ACTION REQUIRED: Spawn ALL tasks as sub-agents IN PARALLEL. "
            "Each agent resumes the shared engagement via resume_engagement — "
            "merge-on-save ensures no data loss from concurrent writes. "
            "After all agents complete, call vexor_get_plan to see updated coverage."
        ),
    }, default=str)


@mcp.tool(name="vexor_parallel_recon", description=(
    "Run N recon tasks in parallel via the registry's parallel_recon tool: "
    "dns_recon, subdomain_enum, web_fingerprint, js_secrets_scan, port_scan. "
    "Each is its own sub-agent (tool_names=bash/http_request/webfetch restricted). "
    "Returns aggregated findings + receipts. Use right after vexor_init."))
@_engaged
def parallel_recon(tasks: list[str] | None = None, engagement_id: str = "") -> str:
    st = _current()
    if not st or not st.registry:
        return json.dumps({"error": "ToolRegistry not initialized — call vexor_init first"})
    result = st.registry.execute_tool("parallel_recon", {"tasks": tasks or []})
    _save_state(st)
    return json.dumps(result, default=str)


@mcp.tool(name="vexor_bash", description=(
    "Execute a shell command. Use for dig/nmap/curl/nuclei/subfinder etc. "
    "Scoped via allowlist in the registry — safe commands only."))
@_engaged
def bash(command: str, timeout: int = 120, engagement_id: str = "") -> str:
    st = _current()
    if not st or not st.registry:
        return json.dumps({"error": "ToolRegistry not initialized — call vexor_init first"})
    result = st.registry.execute_tool("bash", {"command": command, "timeout": timeout})
    return json.dumps(result, default=str)


@mcp.tool(name="vexor_think", description=(
    "Record a hypothesis or analysis to the engagement journal. Used by the model to "
    "reason step-by-step and leave an audit trail. 'Suspicion → Test → Evidence'."))
@_engaged
def think(thought: str, engagement_id: str = "") -> str:
    st = _current()
    if not st or not st.registry:
        return json.dumps({"error": "ToolRegistry not initialized — call vexor_init first"})
    return json.dumps(st.registry.execute_tool("think", {"thought": thought}), default=str)


@mcp.tool(name="vexor_web_search", description=(
    "Search the web for security research, CVEs, exploit techniques. "
    "Used to look up attack methods mid-engagement."))
@_engaged
def web_search(query: str, engagement_id: str = "") -> str:
    st = _current()
    if not st or not st.registry:
        return json.dumps({"error": "ToolRegistry not initialized — call vexor_init first"})
    return json.dumps(st.registry.execute_tool("web_search", {"query": query}), default=str)


@mcp.tool(name="vexor_webfetch", description=(
    "Fetch a web page with headers. Returns status, headers, body, links, forms. "
    "For recon, JS analysis, and content inspection without executing JS."))
@_engaged
def webfetch(url: str, headers: dict | None = None, engagement_id: str = "") -> str:
    st = _current()
    if not st or not st.registry:
        return json.dumps({"error": "ToolRegistry not initialized — call vexor_init first"})
    params: Dict[str, Any] = {"url": url}
    if headers:
        params["headers"] = headers
    return json.dumps(st.registry.execute_tool("webfetch", params), default=str)


@mcp.tool(name="vexor_generate_report", description=(
    "Generate the final pentest report with reproducible curl PoCs. "
    "Uses the observation graph (confirmed + ledger-confirmed candidates) to build "
    "findings with exploit/baseline curl commands and oracle proof. "
    "Call this INSTEAD of writing REPORT.md by hand."))
@_engaged
def generate_report(engagement_id: str = "") -> str:
    st = _current()
    if not st or not st.world:
        return json.dumps({"error": "No engagement active."})
    from vexor.reporter import _graph_findings, format_findings_markdown
    confirmed = _graph_findings(st.world)
    dismissed = [{"id": c.id, "title": c.claim or c.vuln_class,
                  "dismiss_reason": c.dismiss_reason or c.state}
                 for c in st.world.candidates.values()
                 if c.state in ("refuted", "saturated")]
    md = format_findings_markdown(confirmed, [], dismissed)
    # Write to engagement dir
    if st.engagement:
        report_path = Path(st.engagement.root) / "REPORT.md"
        header = (f"# Security Assessment Report — {st.world.target}\n\n"
                  f"**Engagement:** {st.engagement.info.id}\n"
                  f"**Date:** {time.strftime('%Y-%m-%d')}\n"
                  f"**Findings:** {len(confirmed)} confirmed, {len(dismissed)} dismissed\n")
        report_path.write_text(header + md, encoding="utf-8")
        return json.dumps({"status": "report_generated", "path": str(report_path),
                           "confirmed": len(confirmed), "dismissed": len(dismissed),
                           "note": "Report includes curl PoCs from oracle verification data."})
    return json.dumps({"status": "report_generated", "confirmed": len(confirmed),
                       "markdown": md[:3000]})


@mcp.tool(name="vexor_tool", description=(
    "Execute ANY registry tool by name — the escape hatch. Use with: memory_write/read/search/list, "
    "skill (load attack skill), write_file, burp_import_history/send_request, log_test_case, "
    "set_phase, receipt_read, generate_report, dispatch_testers, parallel_recon, etc. "
    "Come here if no dedicated vexor_* tool covers it. Params must match the registry's "
    "input_schema for that tool."))
@_engaged
def vexor_tool(name: str, params: dict | None = None, engagement_id: str = "") -> str:
    st = _current()
    if not st or not st.registry:
        return json.dumps({"error": "ToolRegistry not initialized — call vexor_init first"})
    try:
        result = st.registry.execute_tool(name, params or {})
        _save_state(st)
        return json.dumps(result, default=str)
    except Exception as e:
        return json.dumps({"error": f"vexor_tool({name}): {e}"})


@mcp.resource("vexor://registry", name="registry_catalog",
              description="Full list of registry-backed tools with input schemas (dispatch_testers, parallel_recon, bash, ...). Take actions via vexor_tool(name, params).",
              mime_type="application/json")
@_engaged
def get_registry_catalog() -> str:
    st = _current()
    if not st or not st.registry:
        return json.dumps({"error": "ToolRegistry not initialized — call vexor_init first"})
    catalog = {}
    for name, tool in st.registry._tools.items():
        catalog[name] = {
            "description": (tool.description or "")[:200],
            "input_schema": tool.input_schema,
        }
    return json.dumps(catalog, default=str)


# ── MCP Prompts (reusable steering prompts for harnesses) ─────────────────
#
# These are exposed as slash commands in prompt-capable hosts:
#   /mcp__vexor__pentest <target>     → full orchestrator prompt
#   /mcp__vexor__<vuln_class>         → specialist prompt for that class
# The host LLM gets the full methodology injected as its user message,
# which solves the "tools loaded but model never calls them" problem.

_PROMPTS_DIR = Path(__file__).resolve().parent.parent / "vexor-prompts"


def _read_prompt_file(*parts: str) -> str:
    """Read a prompt file relative to vexor-prompts/. Returns '' on miss."""
    p = _PROMPTS_DIR.joinpath(*parts)
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return ""


@mcp.prompt(name="pentest", description=(
    "Full autonomous pentest orchestrator. Steers the LLM through Vexor's "
    "engagement loop: init, recon, attack, verify, report. "
    "Pass the target URL/domain as the first argument."))
def prompt_pentest(target: str = "") -> str:
    body = _read_prompt_file("vexor.md")
    workflow = (
        "\n\n## MCP Tool Workflow\n\n"
        "You have Vexor MCP tools available. Start every engagement with:\n"
        "1. `vexor_init(target=\"<target>\", scope=[\"<scope>\"])`\n"
        "2. Follow the nag keys in every tool response: `_action`, `_coverage`, `_verify_nag`\n"
        "3. Use `vexor_http_request` for ALL HTTP traffic (never raw curl)\n"
        "4. Call `vexor_get_plan` every ~5 requests to get the planner's ranked branches\n"
        "5. `vexor_note_finding` → `vexor_verify_finding` → `vexor_generate_report`\n"
    )
    if target:
        workflow += f"\n**Target for this engagement:** {target}\n"
        workflow += f"Begin with: `vexor_init(target=\"{target}\", scope=[\"{target}\"])`\n"
    return body + workflow


@mcp.prompt(name="specialist", description=(
    "Load a vulnerability-class specialist prompt (idor, injection, authz, authn, "
    "ssrf, xss, business_logic, mass_assignment, file_upload, jwt, graphql, "
    "race_condition). Common testing rules are prepended automatically."))
def prompt_specialist(vuln_class: str = "idor") -> str:
    return _load_specialist_prompt(vuln_class) or f"No specialist prompt found for '{vuln_class}'."


# ── Entry point ───────────────────────────────────────────────────────────

def main():
    if "--http" in sys.argv:
        port = int(os.environ.get("VEXOR_MCP_PORT", "8100"))
        print(f"[vexor-mcp] HTTP server on http://localhost:{port}", file=sys.stderr)
        mcp.run(transport="streamable-http", host="0.0.0.0", port=port)
    else:
        print("[vexor-mcp] Running on stdio", file=sys.stderr)
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
