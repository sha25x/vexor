"""
Vexor Web Server

FastAPI + WebSocket backend that exposes AsyncVexor over HTTP.
One AsyncVexor instance per connected client (multi-user capable).

Run:
    python -m vexor.server          # default: localhost:7337
    python -m vexor.server --host 0.0.0.0 --port 7337
"""

import asyncio
import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel

try:
    from .app_async import AsyncVexor, set_output_listener
    from .findings import FindingStatus
    from .tools import _constitution_key
except ImportError:
    from app_async import AsyncVexor, set_output_listener
    from findings import FindingStatus
    from tools import _constitution_key

log = logging.getLogger("vexor.server")

app = FastAPI(title="Vexor", docs_url=None, redoc_url=None)

# ── Static files ──────────────────────────────────────────────────────────────
_STATIC = Path(__file__).parent / "static"
_STATIC.mkdir(exist_ok=True)

if any(_STATIC.iterdir()) if _STATIC.exists() else False:
    app.mount("/static", StaticFiles(directory=str(_STATIC)), name="static")


# ── Connection registry ───────────────────────────────────────────────────────
# Maps client_id → {"ws": WebSocket, "vexor": AsyncVexor, "loop": loop}
_clients: Dict[str, Dict] = {}


def _parts_to_event(parts: tuple) -> dict:
    segments = []
    for p in parts:
        if isinstance(p, tuple) and len(p) == 2:
            segments.append({"style": p[0], "text": str(p[1])})
        else:
            segments.append({"style": None, "text": str(p)})
    return {"type": "log", "segments": segments, "ts": datetime.utcnow().isoformat()}


def _make_listener(client_id: str):
    """Return a cprint listener scoped to one client.
    
    ponytail: set_output_listener is a single global — overwriting it breaks
    multi-tab. Instead each client installs its own listener on its own
    AsyncVexor instance via set_output_listener called once per WS connect,
    then restored to None on disconnect. Single-client-per-process is the
    current deployment model; for true multi-user add per-instance listeners.
    """
    def listener(parts: tuple):
        client = _clients.get(client_id)
        if not client:
            return
        ws: WebSocket = client["ws"]
        loop: asyncio.AbstractEventLoop = client.get("loop")
        if not loop:
            return
        event = _parts_to_event(parts)
        asyncio.run_coroutine_threadsafe(ws.send_json(event), loop)
    return listener


def _vexor_state(v: AsyncVexor) -> dict:
    """Snapshot of all UI-relevant state."""
    # Budget
    budget = {}
    if v._budget:
        budget = v._budget.summary

    # LLM cost
    cost = {}
    if v.llm:
        cost = v.llm.get_usage_stats()

    # Findings — include operator_reviewed flag for UI triage indicator
    findings = []
    if v._finding_store:
        for f in v._finding_store.list_by_status():
            findings.append({
                "id": f.id,
                "title": f.title,
                "severity": f.severity_estimate,
                "endpoint": f.endpoint,
                "vector": f.attack_vector,
                "status": f.status.value,
                "created_at": f.created_at,
                "observable_difference": f.observable_difference,
                # Approved = assessor_recommendation starts with "APPROVED:"
                "operator_reviewed": bool(
                    f.assessor_recommendation and
                    f.assessor_recommendation.startswith("APPROVED:")
                ),
            })

    # Tests
    tests = []
    if v._session:
        try:
            tests = v._session.memory_read("test_cases") or []
        except Exception:
            pass

    # Structured context
    ctx = {}
    if v._structured_context:
        ctx = {
            "target": v._structured_context.target,
            "phase": v._structured_context.current_phase,
            "facts_count": len(v._structured_context.facts),
            "techniques_tested": len(v._structured_context.tested_techniques),
            "failed_approaches": len(v._structured_context.failed_approaches),
            "completed_tasks": v._structured_context.completed_tasks[-10:],
        }

    # Constitutions
    constitutions = []
    if v._session and v._target:
        try:
            constitutions = v._session.memory_read(_constitution_key(v._target)) or []
        except Exception:
            pass

    # Sub-agents
    agents = [{"name": "main", "status": "running" if v._agent_running else "idle", "findings": 0}]
    reg = v._tool_registry
    orch = getattr(reg, "subagent_orchestrator", None) if reg else None
    if orch:
        for w in orch.get_status().values():
            agents.append({"name": w["name"], "status": w["status"], "findings": w["findings"]})

    return {
        "type": "state",
        "running": v._agent_running,
        "target": v._target or "",
        "phase": (v._structured_context.current_phase if v._structured_context else "recon"),
        "scope": list(v._scope_policy.allowed_hosts) if v._scope_policy else [],
        "agents": agents,
        "budget": budget,
        "cost": cost,
        "findings": findings,
        "tests": tests,
        "context": ctx,
        "constitutions": constitutions,
        "bedrock_token_set": bool(os.environ.get("AWS_BEARER_TOKEN_BEDROCK") or os.environ.get("BEDROCK_API")),
        "engagement_configured": bool(v._scope_policy),
        "ts": datetime.utcnow().isoformat(),
    }


# ── WebSocket ─────────────────────────────────────────────────────────────────

@app.websocket("/ws/{client_id}")
async def websocket_endpoint(websocket: WebSocket, client_id: str):
    await websocket.accept()
    loop = asyncio.get_event_loop()

    v = AsyncVexor(project="web")
    _clients[client_id] = {"ws": websocket, "vexor": v, "loop": loop}

    # Wire cprint → WebSocket
    set_output_listener(_make_listener(client_id))

    # Init session
    try:
        if v.session_manager:
            sessions = list(v.session_manager.list_sessions(limit=1))
            if sessions:
                v._session = v.session_manager.get_session(sessions[0].id)
            if not v._session:
                v._session = v.session_manager.create_session(title="Web Session")
            v._update_tool_registry()
            saved = v._session.memory_read("target")
            if saved:
                v._target = saved
    except Exception as e:
        log.warning(f"Session init warning: {e}")

    # Send initial state
    await websocket.send_json(_vexor_state(v))
    await websocket.send_json({"type": "log", "segments": [{"style": "green", "text": "Vexor ready. Set a target with /target <url>"}], "ts": datetime.utcnow().isoformat()})

    # State push loop (1 second)
    async def push_state():
        while client_id in _clients:
            try:
                await websocket.send_json(_vexor_state(v))
            except Exception:
                break
            await asyncio.sleep(1)

    state_task = asyncio.create_task(push_state())

    try:
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                msg = {"type": "input", "text": raw}

            if msg.get("type") == "input":
                text = msg.get("text", "").strip()
                if text:
                    await v.handle_input(text)
            elif msg.get("type") == "ping":
                await websocket.send_json({"type": "pong"})

    except WebSocketDisconnect:
        pass
    finally:
        state_task.cancel()
        _clients.pop(client_id, None)
        set_output_listener(None)


# ── REST: root ────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def root():
    index = _STATIC / "index.html"
    if index.exists():
        return FileResponse(str(index))
    return HTMLResponse("<h1>Vexor</h1><p>Static files not found. Check vexor/static/index.html</p>")


# ── REST: sessions ────────────────────────────────────────────────────────────

def _get_vexor(client_id: str) -> AsyncVexor:
    client = _clients.get(client_id)
    if not client:
        raise HTTPException(404, "Client not connected")
    return client["vexor"]


@app.get("/api/sessions")
async def list_sessions(client_id: str):
    v = _get_vexor(client_id)
    if not v.session_manager:
        return {"sessions": []}
    sessions = []
    for s in v.session_manager.list_sessions(limit=50):
        sessions.append({
            "id": s.id,
            "title": s.title,
            "project_id": s.project_id,
            "created": s.time_created,
            "updated": s.time_updated,
            "active": v._session and v._session.info.id == s.id,
        })
    return {"sessions": sorted(sessions, key=lambda x: x["updated"], reverse=True)}


class SessionCreate(BaseModel):
    title: str = "New Session"


@app.post("/api/sessions")
async def create_session(body: SessionCreate, client_id: str):
    v = _get_vexor(client_id)
    if not v.session_manager:
        raise HTTPException(500, "No session manager")
    s = v.session_manager.create_session(title=body.title)
    v._session = s
    v._finding_store = None
    v._structured_context = None
    v._target = None
    v._update_tool_registry()
    return {"id": s.info.id, "title": s.info.title}


@app.post("/api/sessions/{session_id}/activate")
async def activate_session(session_id: str, client_id: str):
    v = _get_vexor(client_id)
    if not v.session_manager:
        raise HTTPException(500, "No session manager")
    s = v.session_manager.get_session(session_id)
    if not s:
        raise HTTPException(404, "Session not found")
    v._session = s
    v._update_tool_registry()
    # Restore target + context from session memory
    try:
        saved = s.memory_read("target")
        if saved:
            v._target = saved
    except Exception:
        pass
    try:
        from .context import StructuredContext
        loaded = StructuredContext.load_from_session(s)
        if loaded:
            v._structured_context = loaded
    except Exception:
        pass
    # Restore engagement config if it was saved
    try:
        raw = s.memory_read("_engagement")
        if raw:
            meta = json.loads(raw) if isinstance(raw, str) else raw
            from .scope import ScopePolicy
            from .budget import ExecutionBudget
            from .credentials import CredentialStore, CredentialRef
            hosts = meta.get("allowed_hosts", [])
            if hosts:
                v._scope_policy = ScopePolicy(
                    allowed_hosts=hosts,
                    allow_subdomains=meta.get("allow_subdomains", False),
                )
                b = meta.get("budget", {})
                v._budget = ExecutionBudget(
                    max_agent_turns=b.get("max_agent_turns", 200),
                    max_http_requests=b.get("max_http_requests", 2000),
                    max_duration_seconds=b.get("max_duration_seconds", 7200),
                )
                v._credential_store = CredentialStore()
                for c in meta.get("credentials", []):
                    try:
                        v._credential_store.add(CredentialRef(
                            id=c["id"], credential_type=c.get("type", "bearer_env"),
                            env_var=c.get("env_var", ""), role=c.get("role", ""),
                        ))
                    except Exception:
                        pass
    except Exception:
        pass
    return {"ok": True, "id": session_id}


class SessionRename(BaseModel):
    title: str


@app.patch("/api/sessions/{session_id}")
async def rename_session(session_id: str, body: SessionRename, client_id: str):
    v = _get_vexor(client_id)
    if not v.session_manager:
        raise HTTPException(500, "No session manager")
    s = v.session_manager.get_session(session_id)
    if not s:
        raise HTTPException(404, "Session not found")
    s.info.title = body.title
    try:
        try:
            from .safe_session import SafeSessionWriter
        except ImportError:
            from safe_session import SafeSessionWriter
        from dataclasses import asdict
        writer = SafeSessionWriter(str(v.session_manager.palace_path / "sessions" / session_id / "info.json"))
        writer.write(asdict(s.info))
    except Exception as e:
        raise HTTPException(500, str(e))
    return {"ok": True}


@app.delete("/api/sessions/{session_id}")
async def delete_session(session_id: str, client_id: str):
    """Delete a session and all its data from disk."""
    import shutil
    v = _get_vexor(client_id)
    if not v.session_manager:
        raise HTTPException(500, "No session manager")
    # Refuse to delete the currently active session
    if v._session and v._session.info.id == session_id:
        raise HTTPException(400, "Cannot delete the active session. Switch to another session first.")
    session_dir = v.session_manager.palace_path / "sessions" / session_id
    if not session_dir.exists():
        raise HTTPException(404, "Session not found")
    shutil.rmtree(str(session_dir))
    return {"ok": True}


# ── REST: findings ────────────────────────────────────────────────────────────

@app.get("/api/findings")
async def list_findings(client_id: str):
    v = _get_vexor(client_id)
    if not v._finding_store:
        return {"findings": []}
    findings = []
    for f in v._finding_store.list_by_status():
        findings.append({
            "id": f.id,
            "title": f.title,
            "severity": f.severity_estimate,
            "endpoint": f.endpoint,
            "vector": f.attack_vector,
            "status": f.status.value,
            "created_at": f.created_at,
            "observable_difference": f.observable_difference,
            "baseline_receipt_id": f.baseline_receipt_id,
            "test_receipt_id": f.test_receipt_id,
        })
    return {"findings": findings}


@app.get("/api/findings/{finding_id}")
async def get_finding(finding_id: str, client_id: str):
    v = _get_vexor(client_id)
    if not v._finding_store:
        raise HTTPException(404, "No finding store")
    f = v._finding_store.get(finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")

    # Attach receipt bodies
    baseline_body = test_body = ""
    if v._receipt_store:
        br = v._receipt_store.get(f.baseline_receipt_id)
        tr = v._receipt_store.get(f.test_receipt_id)
        if br:
            baseline_body = getattr(br, "response_body", "")[:4000]
        if tr:
            test_body = getattr(tr, "response_body", "")[:4000]

    return {
        "id": f.id,
        "title": f.title,
        "severity": f.severity_estimate,
        "endpoint": f.endpoint,
        "vector": f.attack_vector,
        "status": f.status.value,
        "created_at": f.created_at,
        "observable_difference": f.observable_difference,
        "baseline_receipt_id": f.baseline_receipt_id,
        "test_receipt_id": f.test_receipt_id,
        "baseline_excerpt": f.baseline_excerpt,
        "test_excerpt": f.test_excerpt,
        "baseline_response": baseline_body,
        "test_response": test_body,
        "replay_request": f.replay_request,
        "assessor_recommendation": f.assessor_recommendation,
        "dismiss_reason": f.dismiss_reason,
    }


class DismissBody(BaseModel):
    reason: str = "false positive"


@app.post("/api/findings/{finding_id}/dismiss")
async def dismiss_finding(finding_id: str, body: DismissBody, client_id: str):
    v = _get_vexor(client_id)
    if not v._finding_store:
        raise HTTPException(404, "No finding store")
    try:
        v._finding_store.dismiss(finding_id, body.reason)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


class ApproveBody(BaseModel):
    note: str = "Approved by operator"


@app.post("/api/findings/{finding_id}/approve")
async def approve_finding(finding_id: str, body: ApproveBody, client_id: str):
    """Operator explicitly approves a finding — marks it reviewed."""
    v = _get_vexor(client_id)
    if not v._finding_store:
        raise HTTPException(404, "No finding store")
    f = v._finding_store.get(finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    # Re-confirm if previously dismissed, and stamp reviewer note
    if f.status == FindingStatus.DISMISSED:
        f.status = FindingStatus.CONFIRMED
        f.dismiss_reason = None
    f.assessor_recommendation = f"APPROVED: {body.note}"
    # Persist
    if v._session:
        v._finding_store.save_to_session(v._session)
    return {"ok": True, "id": finding_id}


# ── REST: context ─────────────────────────────────────────────────────────────

@app.get("/api/context")
async def get_context(client_id: str):
    v = _get_vexor(client_id)
    if not v._structured_context:
        return {"context": None}
    sc = v._structured_context
    facts = [
        {"category": f.category, "key": f.key, "value": f.value, "confidence": f.confidence}
        for f in sorted(sc.facts.values(), key=lambda x: -x.confidence)[:50]
    ]
    constitutions = []
    if v._session and v._target:
        try:
            constitutions = v._session.memory_read(_constitution_key(v._target)) or []
        except Exception:
            pass
    return {
        "context": {
            "target": sc.target,
            "phase": sc.current_phase,
            "goal": sc.goal,
            "facts": facts,
            "completed_tasks": sc.completed_tasks[-20:],
            "tested_techniques": sorted(sc.tested_techniques)[:50],
            "failed_approaches_count": len(sc.failed_approaches),
            "constitutions": constitutions,
        }
    }


@app.get("/api/context/render")
async def render_context(client_id: str):
    v = _get_vexor(client_id)
    if not v._structured_context:
        return {"text": "No context yet."}
    return {"text": v._structured_context.render(max_chars=8000)}


@app.delete("/api/context")
async def clear_context(client_id: str):
    """Reset structured context for current session — agent starts fresh."""
    v = _get_vexor(client_id)
    try:
        from .context import StructuredContext
    except ImportError:
        from context import StructuredContext
    v._structured_context = StructuredContext(
        target=v._target or "",
        goal=f"Security assessment of {v._target or 'unknown'}",
    )
    if v._session:
        v._structured_context.save_to_session(v._session)
    return {"ok": True}


@app.delete("/api/findings")
async def clear_findings(client_id: str):
    """Wipe all findings for current session."""
    v = _get_vexor(client_id)
    if v._finding_store:
        v._finding_store._findings.clear()
        if v._session:
            v._finding_store.save_to_session(v._session)
    return {"ok": True}


# ── REST: engagement ──────────────────────────────────────────────────────────

class CredentialInput(BaseModel):
    id: str
    role: str = ""
    credential_type: str = "bearer_env"   # bearer_env | cookie_env | header_env
    env_var: str                           # name of the env var — NOT the value
    header_name: str = ""                  # only for header_env type


class EngagementInput(BaseModel):
    engagement_id: str = "engagement"
    allowed_hosts: list[str]
    allow_subdomains: bool = False
    excluded_hosts: list[str] = []
    max_agent_turns: int = 200
    max_http_requests: int = 2000
    max_duration_seconds: int = 7200
    max_subagent_turns: int = 50
    max_parallel_tasks: int = 3
    credentials: list[CredentialInput] = []


@app.post("/api/engagement")
async def apply_engagement(body: EngagementInput, client_id: str):
    """Apply engagement config from UI form. Mirrors _load_engagement() logic."""
    v = _get_vexor(client_id)

    if v._agent_running:
        raise HTTPException(409, "Agent is running. Stop it before reconfiguring the engagement.")

    # Validate
    hosts = [h.strip() for h in body.allowed_hosts if h.strip()]
    if not hosts:
        raise HTTPException(400, "allowed_hosts is required — add at least one target host.")

    # Validate credential types
    valid_types = {"bearer_env", "cookie_env", "header_env"}
    for c in body.credentials:
        if c.credential_type not in valid_types:
            raise HTTPException(400, f"Credential '{c.id}': invalid type '{c.credential_type}'. Use: {valid_types}")
        if not c.env_var.strip():
            raise HTTPException(400, f"Credential '{c.id}': env_var is required.")
        if c.credential_type == "header_env" and not c.header_name.strip():
            raise HTTPException(400, f"Credential '{c.id}': header_name is required for header_env type.")

    # Scope
    try:
        from .scope import ScopePolicy
    except ImportError:
        from scope import ScopePolicy
    v._scope_policy = ScopePolicy(
        allowed_hosts=hosts,
        allow_subdomains=body.allow_subdomains,
        excluded_hosts=[h.strip() for h in body.excluded_hosts if h.strip()],
    )

    # Budget
    try:
        from .budget import ExecutionBudget
    except ImportError:
        from budget import ExecutionBudget
    v._budget = ExecutionBudget(
        max_agent_turns=body.max_agent_turns,
        max_http_requests=body.max_http_requests,
        max_duration_seconds=body.max_duration_seconds,
        max_subagent_turns=body.max_subagent_turns,
        max_parallel_tasks=body.max_parallel_tasks,
    )

    # Credentials
    try:
        from .credentials import CredentialStore, CredentialRef
    except ImportError:
        from credentials import CredentialStore, CredentialRef

    v._credential_store = CredentialStore()
    cred_status = []
    for c in body.credentials:
        ref = CredentialRef(
            id=c.id.strip(),
            credential_type=c.credential_type,
            env_var=c.env_var.strip(),
            role=c.role.strip(),
            header_name=c.header_name.strip(),
        )
        v._credential_store.add(ref)
        present = bool(os.environ.get(c.env_var.strip()))
        cred_status.append({"id": c.id, "env_var": c.env_var, "present": present})

    # Finding store (reset for new engagement)
    try:
        from .findings import FindingStore
    except ImportError:
        from findings import FindingStore
    v._finding_store = FindingStore(
        scope_policy=v._scope_policy,
        receipt_store=v._receipt_store,
    )

    # Structured context
    if v._structured_context:
        v._structured_context.target = hosts[0]
        v._structured_context.goal = f"Security assessment of {body.engagement_id}"
        v._structured_context.current_phase = "recon"
    v._target = hosts[0]

    # Wire session memory for auth tokens (agents read from here)
    if v._session:
        # Store auth_headers for each credential so sub-agents can read them
        for c in body.credentials:
            val = os.environ.get(c.env_var.strip())
            if val:
                if c.credential_type == "bearer_env":
                    headers = {"Authorization": f"Bearer {val}"}
                elif c.credential_type == "cookie_env":
                    headers = {"Cookie": val}
                else:
                    headers = {c.header_name or "X-Custom-Header": val}
                key = "auth_headers" if c.id in ("user-a", "primary", "user1", body.credentials[0].id) else f"auth_headers_{c.id}"
                v._session.memory_write(key, json.dumps(headers))
        # Persist engagement config (no token values)
        engagement_meta = {
            "engagement_id": body.engagement_id,
            "allowed_hosts": hosts,
            "allow_subdomains": body.allow_subdomains,
            "budget": {
                "max_agent_turns": body.max_agent_turns,
                "max_http_requests": body.max_http_requests,
                "max_duration_seconds": body.max_duration_seconds,
            },
            "credentials": [{"id": c.id, "role": c.role, "env_var": c.env_var, "type": c.credential_type} for c in body.credentials],
        }
        v._session.memory_write("_engagement", json.dumps(engagement_meta))
        v._session.memory_write("target", hosts[0])
        if v._structured_context:
            v._structured_context.save_to_session(v._session)

    v._update_tool_registry()

    return {
        "ok": True,
        "scope": hosts,
        "credentials": cred_status,
        "budget": {
            "max_agent_turns": body.max_agent_turns,
            "max_http_requests": body.max_http_requests,
            "max_duration_seconds": body.max_duration_seconds,
        },
    }


@app.get("/api/engagement")
async def get_engagement(client_id: str):
    """Return current engagement config + credential validation status."""
    v = _get_vexor(client_id)

    # Load from session memory if available
    meta = {}
    if v._session:
        try:
            raw = v._session.memory_read("_engagement")
            if raw:
                meta = json.loads(raw) if isinstance(raw, str) else raw
        except Exception:
            pass

    # Build credential status from live credential store
    cred_status = []
    if v._credential_store:
        for cid in v._credential_store.list_ids():
            ref = v._credential_store.get(cid)
            present = bool(os.environ.get(ref.env_var))
            cred_status.append({
                "id": ref.id,
                "role": ref.role,
                "credential_type": ref.credential_type,
                "env_var": ref.env_var,
                "header_name": ref.header_name,
                "present": present,
            })

    return {
        "configured": bool(v._scope_policy),
        "engagement_id": meta.get("engagement_id", ""),
        "allowed_hosts": list(v._scope_policy.allowed_hosts) if v._scope_policy else meta.get("allowed_hosts", []),
        "allow_subdomains": v._scope_policy.allow_subdomains if v._scope_policy else meta.get("allow_subdomains", False),
        "excluded_hosts": list(v._scope_policy.excluded_hosts) if v._scope_policy else [],
        "budget": v._budget.summary if v._budget else meta.get("budget", {}),
        "credentials": cred_status or meta.get("credentials", []),
    }


@app.get("/api/engagement/validate")
async def validate_credentials(client_id: str):
    """Re-check which env vars are currently set on the server."""
    v = _get_vexor(client_id)
    if not v._credential_store:
        return {"credentials": []}
    result = []
    for cid in v._credential_store.list_ids():
        ref = v._credential_store.get(cid)
        result.append({
            "id": ref.id,
            "env_var": ref.env_var,
            "present": bool(os.environ.get(ref.env_var)),
        })
    return {"credentials": result}


class BedrockTokenInput(BaseModel):
    token: str


@app.post("/api/bedrock-token")
async def set_bedrock_token(body: BedrockTokenInput, client_id: str):
    """Set AWS_BEARER_TOKEN_BEDROCK in the server process environment.

    The token is written to os.environ so the LLM client picks it up on
    the next call. It is never persisted to disk or logged.
    """
    token = body.token.strip()
    if not token:
        raise HTTPException(400, "Token cannot be empty.")
    os.environ["AWS_BEARER_TOKEN_BEDROCK"] = token
    # Reset the LLM client so it re-reads the new token
    v = _get_vexor(client_id)
    v._llm = None
    return {"ok": True, "hint": "Token set. LLM client will use it on the next call."}


@app.get("/api/tests")
async def get_tests(client_id: str):
    v = _get_vexor(client_id)
    if not v._session:
        return {"tests": []}
    try:
        tests = v._session.memory_read("test_cases") or []
    except Exception:
        tests = []
    return {"tests": tests}


@app.get("/api/memory")
async def list_memory(client_id: str):
    """Expose session memory keys for UX transparency."""
    v = _get_vexor(client_id)
    if not v._session:
        return {"keys": []}
    try:
        keys = v._session.memory_list() or []
        # Return key + short preview
        items = []
        for k in keys:
            try:
                val = v._session.memory_read(k)
                preview = str(val)[:120] if val else ""
            except Exception:
                preview = ""
            items.append({"key": k, "preview": preview})
        return {"items": items}
    except Exception:
        return {"items": []}


@app.delete("/api/memory/{key}")
async def delete_memory(key: str, client_id: str):
    v = _get_vexor(client_id)
    if not v._session:
        raise HTTPException(404, "No session")
    try:
        v._session.memory_write(key, None)
    except Exception as e:
        raise HTTPException(500, str(e))
    return {"ok": True}


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    import argparse
    import uvicorn

    parser = argparse.ArgumentParser(description="Vexor Web Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=7337)
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()

    print(f"Vexor Web UI → http://{args.host}:{args.port}")
    uvicorn.run(
        "vexor.server:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level="warning",
    )


if __name__ == "__main__":
    main()
