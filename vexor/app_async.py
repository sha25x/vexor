#!/usr/bin/env python3
"""
Vexor - Async Version with Parallel Sub-Agents

This version uses asyncio + prompt_toolkit for:
- Non-blocking agent execution
- Always-visible input field
- Live steering during execution
- PARALLEL SUB-AGENTS for 4x faster pentesting
"""

import os
import sys
import json
import re
import asyncio
import logging
import uuid
from pathlib import Path
from datetime import datetime
from typing import Optional, List, Dict, Any, Callable
from dataclasses import dataclass, field
from enum import Enum

# Suppress warnings
import warnings
warnings.filterwarnings("ignore")

# Prompt toolkit for async input
from prompt_toolkit import PromptSession
from prompt_toolkit.history import FileHistory
from prompt_toolkit.styles import Style as PTStyle

# Rich for markdown rendering and copyable output
try:
    from rich.console import Console
    from rich.markdown import Markdown
    from rich.theme import Theme
    _console = Console(theme=Theme({
        "info": "cyan", "warning": "yellow", "error": "red bold",
        "success": "green", "dim": "dim", "bold": "bold",
    }))
    RICH_AVAILABLE = True
except ImportError:
    _console = None
    RICH_AVAILABLE = False


import contextvars as _cv

# ponytail: per-instance listener via contextvars so concurrent AsyncVexor
# agents don't clobber each other's output. Each asyncio task sets this
# before entering the agent loop.
_active_vexor_instance: _cv.ContextVar = _cv.ContextVar('_active_vexor_instance', default=None)

_output_listener: Optional[Callable[[tuple], None]] = None


def set_output_listener(listener: Optional[Callable[[tuple], None]]):
    """Global fallback listener — used for single-instance CLI mode.
    Multi-project web mode uses AsyncVexor._listener per instance instead.
    """
    global _output_listener
    _output_listener = listener


def _escape_markup(text: str) -> str:
    """Escape Rich markup characters in text to prevent MarkupError."""
    # Rich uses [ ] for markup; escape them so literal brackets render correctly
    return str(text).replace("[", r"\[").replace("]", r"\]")


def cprint(*parts):
    """Print colored output using rich (copyable text) or fallback to plain print."""
    # Per-instance listener takes priority (multi-project web mode)
    # Import here to avoid circular — AsyncVexor sets _active_instance on its loop
    _inst = _active_vexor_instance.get()
    if _inst is not None and _inst._listener:
        _inst._listener(parts)
        return
    if _output_listener:
        _output_listener(parts)
        return
    
    if RICH_AVAILABLE and _console:
        # Convert parts to rich markup
        text_parts = []
        for part in parts:
            if isinstance(part, tuple) and len(part) == 2:
                color, text = part
                style_map = {
                    'red': 'red', 'green': 'green', 'yellow': 'yellow',
                    'blue': 'blue', 'magenta': 'magenta', 'cyan': 'cyan',
                    'dim': 'dim', 'gray': 'dim', 'bold': 'bold', 'white': 'white',
                }
                style = style_map.get(color, color)
                # Escape text to prevent MarkupError from literal [ ] in content
                escaped = _escape_markup(text)
                text_parts.append(f"[{style}]{escaped}[/{style}]")
            else:
                text_parts.append(_escape_markup(str(part)))
        _console.print("".join(text_parts), highlight=False)
    else:
        # Fallback: plain print (always copyable)
        text = "".join(str(p[1]) if isinstance(p, tuple) else str(p) for p in parts)
        print(text)


def mprint(markdown_text: str):
    """Print markdown content with proper rendering. Fully copyable."""
    # ponytail: route through listener for TUI compatibility.
    # Per-instance listener first, same seam as cprint — agent response text
    # (where findings/flags get announced) must not bypass per-instance capture.
    _inst = _active_vexor_instance.get()
    if _inst is not None and _inst._listener:
        _inst._listener((("cyan", markdown_text),))
        return
    if _output_listener:
        # Send as cyan text block for TUI
        _output_listener((("cyan", markdown_text),))
        return
    if RICH_AVAILABLE and _console:
        _console.print(Markdown(markdown_text))
    else:
        print(markdown_text)


# Setup
LOG_DIR = Path.home() / ".vexor" / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = LOG_DIR / f"vexor_{datetime.now().strftime('%Y%m%d')}.log"

logging.basicConfig(
    level=logging.WARNING,  # suppress third-party debug spam (markdown-it etc.)
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[logging.FileHandler(LOG_FILE)]
)
log = logging.getLogger("vexor")
log.setLevel(logging.DEBUG)  # keep vexor internals at full verbosity

# Load .env
try:
    from dotenv import load_dotenv
    env_path = Path(__file__).parent.parent / ".env"
    if env_path.exists():
        load_dotenv(env_path)
except:
    pass

sys.path.insert(0, str(Path(__file__).parent))

# Import Vexor components
try:
    from .tools import ToolRegistry
    from .session import SessionManager, Session
    from .skill_loader import SkillLoader
    from .llm import BedrockLLM, is_refusal
    from .assessor import VulnerabilityAssessor, run_assessment
    from .budget import ExecutionBudget, BudgetExhausted
    from .scope import ScopePolicy
    from .findings import FindingStore, FindingStatus
    from .credentials import CredentialStore, CredentialRef
    from .evidence import ReceiptStore
    from .world_model import WorldModel
    TOOLS_AVAILABLE = ASSESSOR_AVAILABLE = True
except ImportError:
    try:
        from tools import ToolRegistry
        from session import SessionManager, Session
        from skill_loader import SkillLoader
        from llm import BedrockLLM, is_refusal
        from assessor import VulnerabilityAssessor, run_assessment
        from budget import ExecutionBudget, BudgetExhausted
        from scope import ScopePolicy
        from findings import FindingStore, FindingStatus
        from credentials import CredentialStore, CredentialRef
        from evidence import ReceiptStore
        from world_model import WorldModel
        TOOLS_AVAILABLE = ASSESSOR_AVAILABLE = True
    except ImportError:
        ToolRegistry = SessionManager = Session = SkillLoader = BedrockLLM = None
        is_refusal = VulnerabilityAssessor = run_assessment = ExecutionBudget = None
        BudgetExhausted = Exception
        ScopePolicy = FindingStore = FindingStatus = CredentialStore = CredentialRef = None
        ReceiptStore = WorldModel = None
        TOOLS_AVAILABLE = ASSESSOR_AVAILABLE = False


class AsyncVexor:
    """
    Async Vexor with proper input handling.
    
    Uses asyncio to run agent in background while input stays responsive.
    """
    
    VERSION = "2.2.0"
    
    def __init__(self, project: str = "default"):
        self.project = project
        
        # State. Data now lives under ~/.vexor; fall back to the old
        # ~/.***REMOVED***/vexor for one release so existing sessions still load.
        # ponytail: delete the legacy fallback next release (upgrade = drop it).
        self.palace_path = Path.home() / ".vexor"
        _legacy = Path.home() / ".***REMOVED***" / "vexor"
        if not self.palace_path.exists() and _legacy.exists():
            self.palace_path = _legacy
        self.skill_path = Path(__file__).parent.parent / ".vexor-skills" / "skill"
        
        self._session_manager = None
        self._session = None
        self._skill_loader = None
        self._llm = None
        self._tool_registry = None
        
        self._target = None
        self._agent_running = False
        self._steering_queue: asyncio.Queue = asyncio.Queue()
        self._injected_skills: set = set()
        self._agent_task: Optional[asyncio.Task] = None
        self._listener: Optional[Callable] = None  # per-instance output listener
        
        # MVP trust boundaries
        self._scope_policy = None  # ScopePolicy, set via /target or engagement config
        self._budget = None  # ExecutionBudget, created per assessment run
        self._finding_store = None  # FindingStore, created per engagement
        self._credential_store = None  # CredentialStore, loaded from engagement config
        self._receipt_store = ReceiptStore() if ReceiptStore else None
        # One world model — replaces the old StructuredContext + ContextManager pair
        self.world = WorldModel() if WorldModel else None
        # Phase 2: harness-driven lead exploitation
        self._spawned_leads: set = set()  # (endpoint, signal) tuples already acted on
        self._lead_task: Optional[asyncio.Task] = None  # at most 1 active lead sub-agent

        # Explicit planner — ranks test branches and proposes niche scenarios
        self._planner = None  # Created when session + tools are available

        # Prompt session with persistent history
        self._prompt_session = None
        # ponytail: FileHistory persists across sessions, up-arrow recalls previous inputs
        history_path = Path.home() / ".vexor" / "input_history"
        history_path.parent.mkdir(parents=True, exist_ok=True)
        self._history = FileHistory(str(history_path))
    
    @property
    def session_manager(self):
        if self._session_manager is None and SessionManager:
            self._session_manager = SessionManager(self.palace_path, project=self.project)
        return self._session_manager
    
    @property
    def skill_loader(self):
        if self._skill_loader is None and SkillLoader and self.skill_path.exists():
            self._skill_loader = SkillLoader(self.skill_path)
            self._skill_loader.build_index()
        return self._skill_loader
    
    @property
    def llm(self):
        if self._llm is None and BedrockLLM:
            try:
                self._llm = BedrockLLM()
            except Exception as e:
                log.error(f"LLM init error: {e}")
        return self._llm
    
    @property
    def tool_registry(self):
        if self._tool_registry is None and TOOLS_AVAILABLE and self._session:
            self._tool_registry = ToolRegistry(
                session=self._session,
                skill_loader=self.skill_loader,
                scope_policy=self._scope_policy,
                budget=self._budget,
                finding_store=self._finding_store,
                credential_store=self._credential_store,
                receipt_store=self._receipt_store,
                world=self.world,
            )
        return self._tool_registry

    def _update_tool_registry(self):
        """Update tool registry when session changes."""
        # Load the world model from session (survives across runs).
        # Migration of legacy structured_state/_structured_context keys happens
        # inside WorldModel.load_from_session.
        if self._session and WorldModel:
            loaded = WorldModel.load_from_session(self._session)
            if loaded:
                # Only replace the in-memory model if the loaded one is richer,
                # or if we have nothing yet. Prevents wiping accumulated
                # tested_techniques when _update_tool_registry is called mid-run.
                if not self.world or not self.world.facts or \
                        len(loaded.facts) >= len(self.world.facts):
                    self.world = loaded
            elif not self.world:
                self.world = WorldModel(session=self._session)
            self.world.session = self._session
            if self._target and not self.world.target:
                self.world.target = self._target
                self.world.scope = [self._target]
            # Keep the planner pointed at whichever world instance is live —
            # /new, /load, /project swap self.world wholesale, and a by-reference
            # planner would otherwise keep ranking branches from a dead session.
            if self._planner and self._planner.world is not self.world:
                self._planner.world = self.world
        # Load FindingStore from session (survives across runs)
        # ponytail: receipt_store=None on load — receipts are ephemeral so
        # _check_receipt must be skipped for restored findings.  New findings
        # will still validate against the live receipt_store.
        if self._session and FindingStore:
            loaded_fs = FindingStore.load_from_session(
                self._session, scope_policy=self._scope_policy,
                receipt_store=None)
            if loaded_fs:
                # Re-attach live receipt_store for new finding validation
                loaded_fs._receipt_store = self._receipt_store
                self._finding_store = loaded_fs
            elif not self._finding_store:
                self._finding_store = FindingStore(
                    scope_policy=self._scope_policy,
                    receipt_store=self._receipt_store)
        if TOOLS_AVAILABLE and self._session:
            self._tool_registry = ToolRegistry(
                session=self._session,
                skill_loader=self.skill_loader,
                scope_policy=self._scope_policy,
                budget=self._budget,
                finding_store=self._finding_store,
                credential_store=self._credential_store,
                receipt_store=self._receipt_store,
                world=self.world,
            )
        # Explicit planner over the world model (exploit-phase steering)
        if self._planner is None and self.world:
            try:
                try:
                    from .planner import Planner
                except ImportError:
                    from planner import Planner
                self._planner = Planner(
                    world=self.world,
                    llm=self.llm,
                    categorize=self._categorize_endpoint,
                    constitutions_fn=self._engagement_constitutions,
                )
                # Planner receives tool events through the registry seam —
                # one hook, no scattered lifecycle writes.
                if self._tool_registry:
                    self._tool_registry.planner = self._planner
            except Exception as e:
                log.warning(f"Planner unavailable: {e}")
    
    def show_banner(self):
        """Show startup banner."""
        cprint(("cyan", """
██╗   ██╗███████╗██╗  ██╗ ██████╗ ██████╗ 
██║   ██║██╔════╝╚██╗██╔╝██╔═══██╗██╔══██╗
██║   ██║█████╗   ╚███╔╝ ██║   ██║██████╔╝
╚██╗ ██╔╝██╔══╝   ██╔██╗ ██║   ██║██╔══██╗
 ╚████╔╝ ███████╗██╔╝ ██╗╚██████╔╝██║  ██║
  ╚═══╝  ╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝
"""))
        cprint(f"AI Security Platform v{self.VERSION} (async)")
        cprint("")
    
    def show_status(self):
        """Show current status."""
        cprint("Project: ", ("green", self.project))
        if self._session:
            cprint("Session: ", ("cyan", self._session.info.title))
        if self._target:
            cprint("Target: ", ("yellow", self._target))
        # MVP trust boundary status
        if self._scope_policy:
            hosts = getattr(self._scope_policy, '_allowed_hosts', [])
            cprint("Scope:   ", ("green", f"{len(hosts)} host(s) allowed"))
        else:
            cprint("Scope:   ", ("dim", "not set"))
        if self._budget:
            s = self._budget.summary
            cprint("Budget:  ", ("green",
                   f"turns {s['agent_turns']}/{s['max_agent_turns']}, "
                   f"http {s['http_requests']}/{s['max_http_requests']}, "
                   f"elapsed {s['elapsed_seconds']:.0f}s/{s['max_duration_seconds']}s"))
            if s.get("stop_reason"):
                cprint("         ", ("yellow", f"stop_reason: {s['stop_reason']}"))
        else:
            cprint("Budget:  ", ("dim", "not set"))
        if self._finding_store:
            confirmed = len(self._finding_store.list_by_status(FindingStatus.CONFIRMED))
            dismissed = len(self._finding_store.list_by_status(FindingStatus.DISMISSED))
            cprint("Findings:", ("cyan",
                   f" {confirmed} filed, "
                   f"{dismissed} dismissed"))
        if self._credential_store:
            cprint("Creds:   ", ("green", f"{len(self._credential_store.list_ids())} identity/ies"))
        if self._tool_registry:
            if self._tool_registry._burp_available:
                cprint("Burp:    ", ("green", f"connected ({self._tool_registry._burp_url})"))
            else:
                cprint("Burp:    ", ("dim", f"unavailable — using direct HTTP"))
        if self._receipt_store:
            cprint("Receipts:", ("cyan", f" {len(self._receipt_store)} HTTP responses captured"))
        if self._tool_registry and self._tool_registry.audit_log:
            n = len(self._tool_registry.audit_log)
            cprint("Audit:   ", ("yellow", f" {n} scope/redirect events"))
            for evt in self._tool_registry.audit_log[-5:]:
                op = evt.get("operation", "?")
                host = evt.get("host", evt.get("to_url", "?"))
                reason = evt.get("reason", "")
                cprint("         ", ("dim", f"  {op}: {host} — {reason}"))
        if self.world:
            ctx = self.world
            cprint("Context: ", ("cyan",
                   f" {len(ctx.facts)} facts, "
                   f"{len(ctx.tested_techniques)} techniques tested, "
                   f"{len(ctx.failed_approaches)} failed approaches, "
                   f"phase={ctx.current_phase}"))
        cprint("")
        cprint("Type /help for commands, or just ask a question.")
        cprint(("dim", "Input is ALWAYS available - even during agent execution."))
        cprint("")
    
    _STATUS_GLYPH = {
        "running": ("yellow", "● "),
        "idle": ("dim", "○ "),
        "done": ("green", "✓ "),
        "stopped": ("red", "■ "),
    }

    def _show_sessions(self):
        """Dashboard for the current project — reads the indexed catalog
        (no directory walk) and overlays the loaded session's live finding
        count. This is the onboarding/parallel-session surface."""
        if not self.session_manager:
            cprint(("dim", "No session manager active."))
            return
        cat = getattr(self.session_manager, "catalog", None)
        rows = (cat.list_sessions(self.project, limit=20) if cat
                else [{"id": s.id, "title": s.title, "status": "idle",
                       "target": None, "findings_count": 0}
                      for s in self.session_manager.list_sessions(limit=20)])
        if not rows:
            cprint(("dim", f"No sessions in project '{self.project}'. "),
                   ("cyan", "/new "), ("dim", "to start one."))
            return
        cur = self._session.info.id if self._session else None
        # Keep the loaded session's catalog count honest while we're here.
        live = None
        if cur and self._finding_store:
            try:
                live = len(self._finding_store.list_by_status(FindingStatus.CONFIRMED))
                if cat:
                    cat.set_findings(cur, live)
            except Exception:
                live = None
        cprint(("bold", f"Sessions — project '{self.project}':"))
        for r in rows:
            focused = (r["id"] == cur)
            glyph = ("cyan", "➤ ") if focused else ("dim", "  ")
            status = r.get("status") or "idle"
            sglyph = self._STATUS_GLYPH.get(status, ("dim", "? "))
            n = live if (focused and live is not None) else (r.get("findings_count") or 0)
            tgt = r.get("target") or "—"
            if len(tgt) > 32:
                tgt = tgt[:29] + "…"
            cprint(glyph, sglyph,
                   f"{r['id'][:22]:<22} ",
                   ("dim", f"{tgt:<34} "),
                   (("green" if n else "dim"), f"{n} findings  "),
                   ("dim", (r.get("title") or "")[:30]))

    def _verify_finding(self, args: str):
        """Verify a candidate finding via VERDICT-style evidence discipline.
        
        Replays baseline + test requests and checks:
        1. Negative control (baseline) matches original status
        2. Two positive replays (test) reproduce exploit stably
        """
        if not self._finding_store:
            cprint(("dim", "No finding store active."))
            return
        if not self._receipt_store:
            cprint(("dim", "No receipt store active."))
            return
        if not args:
            cprint(("yellow", "Usage: /verify <finding_id>"))
            return
        
        fid = args.split()[0]
        f = self._finding_store.get(fid)
        if not f:
            cprint(("red", f"Finding not found: {fid}"))
            return
        
        baseline = self._receipt_store.get(f.baseline_receipt_id)
        test = self._receipt_store.get(f.test_receipt_id)
        if not baseline or not test:
            cprint(("red", f"Receipt(s) not found: baseline={f.baseline_receipt_id} test={f.test_receipt_id}"))
            cprint(("dim", "Receipts only live in memory for the current session."))
            return
        
        # Import what we need
        try:
            from evidence import check_evidence_discipline, Receipt
            from http_client import make_request
        except ImportError:
            from .evidence import check_evidence_discipline, Receipt
            from .http_client import make_request
        
        cprint(("cyan", f"Verifying: [{f.severity_estimate}] {f.title}"))
        cprint(("dim", f"  Baseline: {baseline.method} {baseline.url} -> {baseline.status}"))
        cprint(("dim", f"  Test:     {test.method} {test.url} -> {test.status}"))
        cprint("")
        
        def replay_fn(method, url, headers, body):
            """Replay via tool registry transport (Burp first, then requests)."""
            if self._tool_registry:
                result = self._tool_registry._send_request(
                    method=method, url=url, headers=headers or {},
                    body=body, follow_redirects=False, timeout=15)
            else:
                result = make_request(method=method, url=url, headers=headers or {},
                                      body=body, follow_redirects=False, timeout=15)
            rid = self._receipt_store.capture(
                method=method, url=url,
                request_headers=headers or {}, request_body=body,
                status=result.get("status", 0),
                response_headers=result.get("headers", {}),
                response_body=result.get("body", result.get("content", "")),
                tool_name="verify_replay",
            )
            return self._receipt_store.get(rid)
        
        verdict = check_evidence_discipline(baseline, test, replay_fn=replay_fn)
        
        status_colors = {"confirmed": "green", "suspected": "yellow", "refuted": "red"}
        cprint((status_colors.get(verdict.status, "dim"), f"  VERDICT: {verdict.status.upper()}"))
        cprint(f"  Reason:  {verdict.reason}")
        
        if verdict.negative_control:
            cprint(("dim", f"  Neg ctrl: status={verdict.negative_control.status}"))
        if verdict.replay_1:
            cprint(("dim", f"  Replay 1: status={verdict.replay_1.status}"))
        if verdict.replay_2:
            cprint(("dim", f"  Replay 2: status={verdict.replay_2.status}"))
        
        # Update world model with verification result
        if self.world:
            self.world.add_fact(
                "verified" if verdict.status == "confirmed" else "refuted",
                fid, f"{verdict.status}: {verdict.reason[:80]}",
                confidence=0.95 if verdict.status == "confirmed" else 0.3,
                source_tool="verify",
            )

    def get_prompt(self):
        """Get the prompt based on current state."""
        if self._agent_running:
            return [('fg:ansimagenta bold', 'steer'), ('', ' › ')]
        return [('fg:ansigreen bold', 'vexor'), ('', ' › ')]
    
    def get_toolbar(self):
        """Get bottom toolbar text."""
        parts = []
        if self._agent_running:
            parts.append('<running>')
        if self._session:
            parts.append(f"Session: {self._session.info.title or self._session.info.id[:12]}")
            # Test case counts
            tcs = self._session.memory_read("test_cases") or []
            if tcs:
                p = sum(1 for t in tcs if t.get("status") == "pass")
                f = sum(1 for t in tcs if t.get("status") == "fail")
                parts.append(f"Tests: ✓{p} ✗{f}")
            # Vuln count
            vulns = self._session.get_vulnerabilities()
            if vulns:
                parts.append(f"Vulns: {len(vulns)}")
        if self._target:
            parts.append(f"Target: {self._target}")
        parts.append("/help")
        return ' │ '.join(parts)
    
    async def handle_input(self, user_input: str):
        """Handle user input - command or message."""
        user_input = user_input.strip()
        if not user_input:
            return
        
        # If agent is running, this is steering
        if self._agent_running and not user_input.startswith('/'):
            await self._steering_queue.put(user_input)
            truncated = user_input[:60] + ('...' if len(user_input) > 60 else '')
            cprint(("magenta", f"→ Steering queued: {truncated}"))
            return
        
        # Handle commands
        if user_input.startswith('/'):
            await self.handle_command(user_input)
            return
        
        # Regular message - start agent
        await self.start_agent(user_input)
    
    async def handle_command(self, cmd: str):
        """Handle slash commands."""
        parts = cmd[1:].split(maxsplit=1)
        command = parts[0].lower()
        args = parts[1] if len(parts) > 1 else ""
        
        if command in ('help', 'h', '?'):
            self.show_help()
        
        elif command in ('quit', 'q', 'exit'):
            raise SystemExit(0)

        elif command == 'token':
            # Set Bedrock token at runtime — useful in TUI mode
            if not args:
                current = os.environ.get("AWS_BEARER_TOKEN_BEDROCK", "")
                status = "SET" if current else "NOT SET"
                cprint(("cyan", f"Bedrock token: {status}"))
                cprint(("dim", "Usage: /token <your-token>"))
            else:
                token = args.strip()
                if token.lower().startswith("bearer "):
                    token = token[7:].strip()
                os.environ["AWS_BEARER_TOKEN_BEDROCK"] = token
                self._llm = None  # force re-init with new token
                cprint(("green", "Bedrock token updated. LLM will use it on the next call."))
        
        elif command in ('new', 'n'):
            title = args or f"Session {datetime.now().strftime('%Y-%m-%d %H:%M')}"
            if self.session_manager:
                self._session = self.session_manager.create_session(title=title)
                self._update_tool_registry()
                cprint(("green", "Created session: "), self._session.info.id)
        
        elif command == 'sessions':
            self._show_sessions()

        elif command == 'load':
            if args and self.session_manager:
                session_id = args.strip()
                # Support partial ID matching
                if len(session_id) < 20:
                    # Try to find a matching session
                    matching = None
                    for s in self.session_manager.list_sessions(limit=50):
                        if s.id.startswith(session_id) or session_id in s.id:
                            matching = s
                            break
                    if matching:
                        session_id = matching.id
                
                session = self.session_manager.get_session(session_id)
                if session:
                    self._session = session
                    self._update_tool_registry()
                    # Restore target from memory
                    try:
                        saved_target = self._session.memory_read("target")
                        if saved_target:
                            self._target = saved_target
                    except:
                        pass
                    cprint(("green", "Loaded: "), session.info.title)
                    cprint(("dim", "  Session ID: "), session.info.id)
                    if self._target:
                        cprint(("dim", "  Target: "), self._target)
                    # Show memory keys
                    try:
                        memory_keys = self._session.memory_list()
                        if memory_keys:
                            cprint(("dim", f"  Memory: {len(memory_keys)} keys"))
                    except:
                        pass
                else:
                    cprint(("red", f"Session not found: {args}"))
            else:
                cprint(("yellow", "Usage: /load <session_id>"))
        
        elif command == 'session':
            self._session_command(args)

        elif command in ('project', 'proj'):
            if args:
                self.project = args.strip()
                # Full reset — session manager, session, world, planner all point
                # at the old project otherwise
                self._session_manager = None
                self._session = None
                self._target = None
                self.world = None
                self._finding_store = None
                self._planner = None
                cprint(("green", "Switched to project: "), self.project)
                
                # Auto-load the most recent session for this project
                if self.session_manager:
                    existing_sessions = list(self.session_manager.list_sessions(limit=1))
                    if existing_sessions:
                        self._session = self.session_manager.get_session(existing_sessions[0].id)
                        if self._session:
                            self._update_tool_registry()
                            # Restore target from memory
                            try:
                                saved_target = self._session.memory_read("target")
                                if saved_target:
                                    self._target = saved_target
                            except:
                                pass
                            cprint(("green", "  Loaded session: "), self._session.info.id[:20])
                            if self._target:
                                cprint(("dim", "  Target: "), self._target)
                            # Show memory count
                            try:
                                memory_keys = self._session.memory_list()
                                if memory_keys:
                                    cprint(("dim", f"  Memory: {len(memory_keys)} keys"))
                            except:
                                pass
                    else:
                        cprint(("dim", "  No existing sessions for this project"))
            else:
                cprint(("dim", "Current project: "), self.project)
        
        elif command == 'target':
            if args:
                self._target = args.strip()
                if self._session:
                    self._session.memory_write("target", self._target)
                    self._session.memory_write("authorization", "confirmed")
                # Initialize world model with target
                if self.world:
                    self.world.target = self._target
                    self.world.goal = f"Security assessment of {self._target}"
                    self.world.current_phase = "recon"
                cprint(("green", "Target set: "), self._target)
                cprint(("cyan", "Starting pentest..."))
                
                # Auto-start pentest
                prompt = f"""Target: {self._target}
Authorization: CONFIRMED - full scope.
START IMMEDIATELY. Execute recon, JS analysis, vulnerability testing.
GO NOW."""
                await self.start_agent(prompt)
            else:
                cprint(("dim", "Current target: "), self._target or "not set")
        
        elif command in ('vulns', 'v', 'findings'):
            shown = False
            if self._finding_store:
                confirmed = self._finding_store.list_by_status(FindingStatus.CONFIRMED)
                dismissed = self._finding_store.list_by_status(FindingStatus.DISMISSED)
                if confirmed:
                    cprint(("cyan", f"Filed findings ({len(confirmed)}):"))
                    for f in confirmed:
                        sev_color = {"critical": "red", "high": "red", "medium": "yellow"}.get(f.severity_estimate, "green")
                        cprint(f"  ", (sev_color, f"{f.severity_estimate.upper():8}"), f" {f.id}  {f.title}")
                    shown = True
                if dismissed:
                    cprint(("dim", f"Dismissed ({len(dismissed)}):"))
                    for f in dismissed:
                        cprint(("dim", f"  ~~{f.title}~~ — {f.dismiss_reason or 'no reason'}"))
                    shown = True
            if self._session:
                vulns = self._session.get_vulnerabilities()
                if vulns:
                    cprint(("cyan", f"Legacy findings ({len(vulns)}):"))
                    for v in vulns[:20]:
                        sev_color = "red" if v.severity in ('critical', 'high') else ("yellow" if v.severity == 'medium' else "green")
                        cprint("  ", (sev_color, f"{v.severity.upper():8}"), f" {v.title}")
                    shown = True
            if not shown:
                cprint(("dim", "No findings yet."))
        
        elif command == 'assess':
            # Run vulnerability assessor on pending findings
            if not ASSESSOR_AVAILABLE:
                cprint(("red", "Assessor not available"))
                return
            if not self._session:
                cprint(("red", "No active session"))
                return
            if not self.llm:
                cprint(("red", "LLM not available"))
                return
            
            cprint(("cyan", "Running assessment..."))
            try:
                result = await run_assessment(self._session, self.llm,
                                              finding_store=self._finding_store)
                cprint(("green", f"Assessed {result.findings_reviewed} findings:"))
                cprint(f"  Filed:    {len(result.filed)}")
                cprint(f"  Dismissed: {len(result.dismissed)}")
                cprint(f"  Probes:   {len(result.probes_requested)}")
                if result.errors:
                    cprint(("red", f"  Errors:   {len(result.errors)}"))
            except Exception as e:
                cprint(("red", f"Assessment failed: {e}"))
        
        elif command == 'pending':
            # Show potential findings awaiting assessment
            if self._session:
                findings = self._session.memory_read("potential_findings") or []
                pending = [f for f in findings if not f.get("verdict")]
                if pending:
                    cprint(("cyan", f"Pending findings ({len(pending)}):"))
                    for f in pending[:10]:
                        cprint(f"  [{f.get('type', 'unknown'):15}] {f.get('summary', '')[:50]}")
                else:
                    cprint(("dim", "No pending findings."))
            else:
                cprint(("red", "No active session"))
        
        elif command == 'model':
            # Switch or show model with interactive selection
            models = {
                "1": ("opus-4.8", "us.anthropic.claude-opus-4-8"),
                "2": ("opus-4.6", "us.anthropic.claude-opus-4-6-v1"),
                "3": ("sonnet-5", "us.anthropic.claude-sonnet-4-20250514-v1:0"),
            }
            if args and args.strip() in models:
                _, new_model = models[args.strip()]
                if self.llm:
                    self.llm.config.model_id = new_model
                    cprint(("green", "Switched to: "), new_model)
            else:
                cprint("")
                cprint(("cyan", "Select model:"))
                current = self.llm.config.model_id if self.llm else ""
                for key, (name, model_id) in models.items():
                    if model_id == current:
                        cprint(f"  {key}. ", ("green", f"{name} ← current"))
                    else:
                        cprint(f"  {key}. {name}")
                cprint("")
                cprint(("dim", "Usage: /model <number>"))
        
        elif command == 'tests':
            # Show test case summary with verification status
            if self._session:
                test_cases = self._session.memory_read("test_cases") or []
                if test_cases:
                    n_pass = sum(1 for t in test_cases if t.get("status") == "pass")
                    n_fail = sum(1 for t in test_cases if t.get("status") == "fail")
                    n_pend = sum(1 for t in test_cases if t.get("status") in ("pending", "running"))
                    n_unverified = sum(1 for t in test_cases if not t.get("verified", True)
                                       and t.get("status") in ("pass", "fail"))
                    cprint(("cyan", f"Test Cases ({len(test_cases)}):"))
                    cprint(f"  ", ("green", f"pass {n_pass}"), "  ",
                           ("red", f"fail {n_fail}"), "  ", ("dim", f"pending {n_pend}"))
                    if n_unverified:
                        cprint(("yellow", f"  {n_unverified} UNVERIFIED (no receipt — may be hallucinated)"))
                    cprint("")
                    for tc in test_cases[-15:]:
                        status = tc.get("status", "pending")
                        verified = tc.get("verified", True)
                        icon = {"pass": "✓", "fail": "✗", "running": "◐", "pending": "○", "skipped": "−"}.get(status, "?")
                        color = {"pass": "green", "fail": "red", "running": "yellow"}.get(status, "dim")
                        # ponytail: ? suffix = unverified claim, operator knows at a glance
                        tag = "?" if (status in ("pass", "fail") and not verified) else ""
                        rid = tc.get("receipt_id", "")
                        rid_hint = f"  [{rid}]" if rid else ""
                        cprint(f"  ", (color, f"{icon}{tag}"), f" {tc.get('name', '')[:45]}{rid_hint}")
                else:
                    cprint(("dim", "No test cases yet."))
            else:
                cprint(("red", "No active session"))
        
        elif command == 'clear':
            os.system('clear' if os.name != 'nt' else 'cls')
            self.show_banner()
        
        elif command == 'stop':
            if self._agent_task and not self._agent_task.done():
                self._agent_task.cancel()
                if self._budget:
                    self._budget.cancel()
                cprint(("yellow", "Agent stopped."))
        
        elif command == 'status':
            self.show_status()
        
        elif command == 'finding':
            if not self._finding_store:
                cprint(("dim", "No finding store active."))
                return
            if not args:
                cprint(("yellow", "Usage: /finding <id>"))
                return
            f = self._finding_store.get(args.strip())
            if not f:
                cprint(("red", f"Finding not found: {args}"))
                return
            cprint(("cyan", f"Finding: {f.id}"))
            cprint(f"  Title:       {f.title}")
            cprint(f"  Severity:    {f.severity_estimate}")
            cprint(f"  Status:      {f.status.value}")
            cprint(f"  Endpoint:    {f.endpoint}")
            cprint(f"  Vector:      {f.attack_vector}")
            cprint(f"  Baseline:    receipt {f.baseline_receipt_id}")
            cprint(f"  Test:        receipt {f.test_receipt_id}")
            cprint(f"  Difference:  {f.observable_difference[:100]}")
            cprint(f"  Created:     {f.created_at}")
            if f.dismiss_reason:
                cprint(f"  Dismiss reason: {f.dismiss_reason}")

        elif command == 'dismiss':
            if not self._finding_store:
                cprint(("dim", "No finding store active."))
                return
            if not args:
                cprint(("yellow", "Usage: /dismiss <id> <reason>"))
                return
            parts_dm = args.strip().split(maxsplit=1)
            fid = parts_dm[0]
            reason = parts_dm[1] if len(parts_dm) > 1 else "dismissed by operator"
            try:
                f = self._finding_store.dismiss(fid, reason)
                cprint(("yellow", f"DISMISSED: {f.title} — {reason}"))
            except (ValueError, KeyError) as e:
                cprint(("red", f"Cannot dismiss: {e}"))
        
        elif command in ('engage', 'engagement'):
            self._load_engagement(args.strip() if args else None)
        
        elif command == 'verify':
            self._verify_finding(args.strip() if args else "")
        
        elif command == 'report':
            # Directly extract findings from memory and write markdown — no LLM needed
            target = args.strip() if args else self._target or "unknown"
            try:
                from .reporter import generate_report_tool
            except ImportError:
                from reporter import generate_report_tool

            result = generate_report_tool(
                session=self._session,
                target=target,
                formats=["md"],
                finding_store=self._finding_store,
                budget=self._budget,
                credential_store=self._credential_store,
                structured_context=self.world,
                receipt_store=self._receipt_store,
            )
            if "error" in result:
                cprint(("red", f"Report failed: {result['error']}"))
            else:
                md_path = result.get("files", {}).get("md", "")
                summary = result.get("summary", {})
                cprint(("green", f"Report saved: {md_path}"))
                cprint(("dim", f"  Confirmed: {summary.get('confirmed_findings',0)}  Dismissed: {summary.get('dismissed_findings',0)}  Risk: {summary.get('risk_level','?')}"))

        else:
            cprint(("yellow", f"Unknown command: /{command}"))
    
    def _session_command(self, args: str):
        """Session lifecycle: clear / delete / archive / fork."""
        parts = args.strip().split()
        action = parts[0].lower() if parts else ""

        if action in ("clear", "rm-finding"):
            scope = parts[1].lower() if len(parts) > 1 else "findings"
            if scope == "findings":
                n_disk = self._session.clear(["findings"]) if self._session else 0
                n_mem = self.world.clear_findings() if self.world else 0
                # Persist NOW — world_model blob on disk carries vulns too, and
                # _update_tool_registry would reload the stale copy otherwise.
                if self.world and self._session:
                    self.world.save_to_session(self._session)
                self._finding_store = None   # force re-load on next registry update
                self._update_tool_registry()
                cprint(("yellow", f"Cleared findings: {n_mem} in-memory entries, {n_disk} memory keys"))
            elif scope == "memory":
                n = self._session.clear(["world", "tests", "agent_rx"]) if self._session else 0
                cprint(("yellow", f"Cleared {n} memory keys (findings/credentials kept)"))
            elif scope == "credentials":
                n = self._session.clear_credentials_safe() if self._session else 0
                cprint(("yellow", f"Cleared {n} credential keys"))
            elif scope == "all":
                confirm = parts[2].lower() if len(parts) > 2 else ""
                if confirm != "--yes":
                    cprint(("red", "Refusing without --yes. This wipes ALL session state."))
                    return
                n = self._session.clear(list(self._session.SESSION_STATE_KEYS)) if self._session else 0
                self.world = None
                self._finding_store = None
                self._planner = None
                self._update_tool_registry()
                cprint(("yellow", f"Cleared everything ({n} keys)"))
            else:
                cprint(("dim", "Usage: /session clear findings|memory|credentials|all [--yes]"))

        elif action == "delete":
            sid = parts[1] if len(parts) > 1 else ""
            if not sid:
                cprint(("yellow", "Usage: /session delete <id>"))
                return
            # Resolve partial ID like /load does
            if self.session_manager:
                for s in self.session_manager.list_sessions(limit=50):
                    if s.id.startswith(sid) or sid in s.id:
                        sid = s.id
                        break
            if self._session and self._session.info.id == sid:
                cprint(("red", "Cannot delete the currently loaded session. /new first."))
                return
            ok = self.session_manager.remove_session(sid) if self.session_manager else False
            cprint(("yellow" if ok else "red",
                    f"Deleted {sid}" if ok else f"Not found: {sid}"))

        elif action == "archive":
            sid = parts[1] if len(parts) > 1 else (self._session.info.id if self._session else "")
            s = self.session_manager.get_session(sid) if (sid and self.session_manager) else None
            if not s:
                cprint(("red", f"Not found: {sid}"))
                return
            s.archive()
            cprint(("dim", f"Archived: {s.info.title}"))

        elif action == "fork":
            sid = parts[1] if len(parts) > 1 else (self._session.info.id if self._session else "")
            if not sid or not self.session_manager:
                cprint(("red", "No session to fork"))
                return
            forked = self.session_manager.fork_session(sid)
            if forked:
                cprint(("green", f"Forked → {forked.info.title} [{forked.info.id[:16]}]"))
                cprint(("dim", "  (state copied: world, findings, tests — credentials NOT copied)"))
            else:
                cprint(("red", f"Fork failed: {sid}"))

        else:
            cprint(("dim", "Usage: /session clear <scope> | delete <id> | archive [id] | fork [id]"))

    def show_help(self):
        """Show help."""
        cprint("")
        cprint(("cyan", "═" * 50))
        cprint(("bold", "Vexor Help"))
        cprint(("cyan", "═" * 50))
        cprint("")
        cprint(("bold", "Engagement:"))
        cprint("  /engage <file>    Load engagement config (scope, budget, creds)")
        cprint("  /target <domain>  Set target and start pentest")
        cprint("")
        cprint(("bold", "Findings:"))
        cprint("  /vulns            List all filed and dismissed findings")
        cprint("  /finding <id>     Show finding detail (evidence, receipts)")
        cprint("  /dismiss <id> <r> Dismiss a finding as false positive")
        cprint("  /verify <id>      Replay-verify a finding (neg control + 2 replays)")
        cprint("")
        cprint(("bold", "Assessment:"))
        cprint("  /tests            Show test case summary")
        cprint("  /pending          Show potential findings awaiting assessment")
        cprint("  /assess           Run assessor to review pending findings")
        cprint("  /report [target]  Generate pentest report (switches to report phase)")
        cprint("")
        cprint(("bold", "Session:"))
        cprint("  /new [title]      Create new session (clears previous)")
        cprint("  /sessions         Dashboard: sessions, status, target, findings")
        cprint("  /load <id>        Load a specific session by ID")
        cprint("  /session clear <findings|memory|credentials|all [--yes]>")
        cprint("  /session delete <id>      Delete a session (not the loaded one)")
        cprint("  /session archive [id]     Hide session from /sessions")
        cprint("  /session fork [id]        Clone with state (no credentials)")
        cprint("  /project [name]   Show/switch project (auto-loads last session)")
        cprint("  /model [name]     Show/switch model (opus, sonnet)")
        cprint("  /status           Show engagement status, budget, findings count")
        cprint("")
        cprint(("bold", "Control:"))
        cprint("  /stop             Stop running agent")
        cprint("  /token <tok>      Set Bedrock API token at runtime")
        cprint("  /clear            Clear screen")
        cprint("  /quit             Exit")
        cprint("")
        cprint(("bold", "Aliases:"))
        cprint("  /h, /?            Help")
        cprint("  /q, /exit         Quit")
        cprint("  /n                New session")
        cprint("  /v, /findings     Same as /vulns")
        cprint("  /proj             Same as /project")
        cprint("  /engagement       Same as /engage")
        cprint("")
        cprint(("bold", "During Agent Execution:"))
        cprint("  Type normally — your input steers the running agent.")
        cprint("")
    
    def _load_engagement(self, path: Optional[str] = None):
        """Load engagement config from YAML/JSON file.
        
        Sets up ScopePolicy, ExecutionBudget, CredentialStore, and FindingStore.
        
        Expected format (YAML or JSON):
        
            engagement:
              id: local-demo
              allowed_hosts:
                - app.test.local
                - api.test.local
              allow_subdomains: false
              excluded_hosts: []
            budget:
              max_agent_turns: 50
              max_http_requests: 500
              max_duration_seconds: 3600
            credentials:
              - id: user-a
                type: bearer_env
                env_var: VEXOR_USER_A_TOKEN
                role: standard_user
        """
        if not path:
            # Look for engagement.yaml in common locations
            candidates = [
                Path.cwd() / "engagement.yaml",
                Path.cwd() / "engagement.json",
                Path.cwd() / ".vexor" / "engagement.yaml",
            ]
            path = next((str(c) for c in candidates if c.exists()), None)
            if not path:
                cprint(("yellow", "No engagement file found. Usage: /engage <path>"))
                return
        
        p = Path(path)
        if not p.exists():
            cprint(("red", f"File not found: {path}"))
            return
        
        try:
            raw = p.read_text()
            if p.suffix in ('.yaml', '.yml'):
                # ponytail: stdlib json first; yaml only if needed
                try:
                    import yaml
                    config = yaml.safe_load(raw)
                except ImportError:
                    cprint(("red", "PyYAML not installed. Use JSON format or pip install pyyaml."))
                    return
            else:
                config = json.loads(raw)
        except Exception as e:
            cprint(("red", f"Failed to parse engagement file: {e}"))
            return
        
        eng = config.get("engagement", {})
        
        # Scope policy
        if eng.get("allowed_hosts") and ScopePolicy:
            self._scope_policy = ScopePolicy.from_config({
                "allowed_hosts": eng["allowed_hosts"],
                "allow_subdomains": eng.get("allow_subdomains", False),
                "excluded_hosts": eng.get("excluded_hosts", []),
            })
            cprint(("green", f"Scope: {len(eng['allowed_hosts'])} host(s) allowed"))
        
        # Budget
        bconf = config.get("budget", {})
        if ExecutionBudget and bconf:
            self._budget = ExecutionBudget(
                max_agent_turns=bconf.get("max_agent_turns", 50),
                max_http_requests=bconf.get("max_http_requests", 500),
                max_duration_seconds=bconf.get("max_duration_seconds", 3600),
                max_subagent_turns=bconf.get("max_subagent_turns", 20),
                max_parallel_tasks=bconf.get("max_parallel_tasks", 3),
            )
            cprint(("green", f"Budget: {bconf.get('max_agent_turns', 50)} turns, "
                    f"{bconf.get('max_http_requests', 500)} requests, "
                    f"{bconf.get('max_duration_seconds', 3600)}s"))
        
        # Credentials
        creds = config.get("credentials", [])
        if CredentialStore and creds:
            self._credential_store = CredentialStore()
            for c in creds:
                ref = CredentialRef(
                    id=c["id"],
                    credential_type=c.get("type", "bearer_env"),
                    env_var=c.get("env_var", ""),
                    role=c.get("role", ""),
                    header_name=c.get("header_name", ""),
                )
                self._credential_store.add(ref)
            cprint(("green", f"Credentials: {len(creds)} identity/ies loaded"))
            # Wire into session for redaction
            if self._session and hasattr(self._session, '_credential_store'):
                self._session._credential_store = self._credential_store
        
        # Finding store
        if FindingStore:
            self._finding_store = FindingStore(
                scope_policy=self._scope_policy,
                receipt_store=self._receipt_store,
            )
            cprint(("green", "Finding store active"))
        
        # Initialize world model with engagement info
        if self.world:
            hosts = eng.get("allowed_hosts", [])
            self.world.target = hosts[0] if hosts else ""
            self.world.goal = f"Security assessment of {eng.get('id', 'unnamed')}"
            self.world.current_phase = "recon"
        
        # Rebuild tool registry with new boundaries
        self._tool_registry = None  # force rebuild on next access
        self._update_tool_registry()
        
        cprint(("cyan", f"Engagement '{eng.get('id', 'unnamed')}' loaded."))
    
    async def start_agent(self, user_message: str):
        """Start agent execution in background."""
        if self._agent_running:
            # Already running - queue as steering
            await self._steering_queue.put(user_message)
            cprint(("magenta", "→ Added to steering queue"))
            return
        
        # Ensure session exists
        if not self._session and self.session_manager:
            self._session = self.session_manager.create_session(title="Interactive")
            self._update_tool_registry()
        
        # Start agent task
        self._agent_task = asyncio.create_task(self.run_agent(user_message))
    
    async def run_agent(self, user_message: str):
        """Run agent loop (async)."""
        if not self.llm:
            cprint(("red", "LLM not available"))
            return
        
        if not self.tool_registry:
            cprint(("red", "Tool registry not available"))
            return
        
        self._agent_running = True
        # Set per-instance contextvar so cprint routes to this instance's listener
        _active_vexor_instance.set(self)
        tools = self.tool_registry.get_tools_for_bedrock()
        system = self._build_system_prompt()
        
        # Build resume context so the agent doesn't forget what it was doing
        effective_message = self._build_resume_message(user_message)
        
        # ponytail: reduced from 20 to 5 — less history, more state context
        messages = self._load_conversation_history(limit=5)
        messages.append({"role": "user", "content": effective_message})
        
        if self._session:
            self._session.add_message("user", user_message)
        
        cprint("")
        
        completion_state = "completed"
        try:
            iteration = 0
            while True:
                iteration += 1
                
                # Budget enforcement: check deadline and consume agent turn
                if self._budget:
                    try:
                        self._budget.check_deadline()
                        self._budget.consume_agent_turn()
                    except BudgetExhausted as be:
                        completion_state = "budget_exhausted"
                        cprint(("yellow", f"BUDGET EXHAUSTED: {be}"))
                        break
                
                # Token estimation and compaction check.
                # Phase 2: server-side compaction owns the window when available.
                # Only fall back to client-side reset if the deployment rejected
                # context management (breaker tripped) — else the two fight and
                # the reset would nuke the server's compaction blocks.
                if self.world and getattr(self, "_ctx_mgmt_broken", False):
                    estimated = self.world.estimate_tokens(system, messages, tools)
                    if self.world.should_compact(estimated):
                        cprint(("yellow", f"Compacting context ({estimated} tokens)..."))
                        # compact() persists summary + full world state atomically —
                        # tested_techniques/failed_approaches survive the message reset,
                        # which is what stops the agent re-testing the same endpoints.
                        await self.world.compact(self.llm, messages)
                        # Reset to minimal history after compaction
                        state_ctx = self.world.build_context_for_llm()
                        messages = [{"role": "user", "content": f"{state_ctx}\n\n{user_message}"}]
                
                # Check for steering
                steering_msgs = []
                while not self._steering_queue.empty():
                    try:
                        steering_msgs.append(self._steering_queue.get_nowait())
                    except asyncio.QueueEmpty:
                        break
                
                if steering_msgs:
                    steering_text = "\n".join(steering_msgs)
                    cprint("")
                    cprint(("magenta", "═" * 50))
                    cprint(("magenta", "📨 STEERING APPLIED — LLM will see this:"))
                    cprint(("yellow", f"   {steering_text[:200]}{'...' if len(steering_text) > 200 else ''}"))
                    cprint(("magenta", "═" * 50))
                    # Append-only: steering is a real user turn. NEVER mutate an
                    # existing message — persistent history must stay byte-stable
                    # so the prompt-cache prefix keeps hitting (Phase 1).
                    messages.append({
                        "role": "user",
                        "content": f"[USER STEERING - MANDATORY - STOP AND READ]\n{steering_text}\n\nYou MUST adjust your approach based on this guidance. Acknowledge the steering before continuing."
                    })

                # Phase 1: append-only history + one ephemeral trailing state turn.
                # `messages` is never mutated or front-pruned, so the cached prefix
                # keeps growing and keeps hitting (cache reads ~0.1x input cost).
                # The volatile per-turn state rides a throwaway trailing message
                # built here; a walking cache breakpoint sits on the last
                # persistent message so all stable history is served from cache.
                api_messages = self._compose_api_messages(messages, iteration)

                # Call LLM (in thread to not block)
                cprint(("dim", f"Iteration {iteration}..."))

                response = await asyncio.to_thread(
                    self._invoke_llm, api_messages, system, tools
                )
                # Phase 1 instrumentation: surface cache efficiency per turn.
                self._log_cache_usage(response, iteration)
                
                # Parse response
                if "stop_reason" in response:
                    stop_reason = response.get("stop_reason", "end_turn")
                    content_blocks = response.get("content", [])
                else:
                    stop_reason = response.get("stopReason", "end_turn")
                    content_blocks = response.get("output", {}).get("message", {}).get("content", [])
                
                # Process content
                text_content = ""
                tool_uses = []
                
                for block in content_blocks:
                    if block.get("type") == "text" or "text" in block:
                        text_content += block.get("text", "")
                    elif block.get("type") == "tool_use" or "toolUse" in block:
                        tool_use = block.get("toolUse") or block
                        tool_uses.append({
                            "name": tool_use.get("name"),
                            "input": tool_use.get("input"),
                            "id": tool_use.get("toolUseId") or tool_use.get("id")
                        })
                
                # Show text with markdown rendering (copyable)
                if text_content.strip():
                    cprint("")
                    cprint(("cyan", "━" * 50))
                    cprint(("bold", "🤖 AGENT RESPONSE:"))
                    mprint(text_content.strip())
                    cprint(("cyan", "━" * 50))
                    cprint("")
                
                # Refusal observability: log when model declines a task
                if is_refusal and text_content and is_refusal(text_content):
                    cprint(("red", "REFUSAL DETECTED — model declined the task. Logged for review."))
                    logging.getLogger("vexor.refusal").warning(
                        "REFUSAL iteration=%d model=%s text=%.300s",
                        iteration,
                        getattr(self.llm, 'config', None) and self.llm.config.model_id or "unknown",
                        text_content.strip(),
                    )
                
                # If no tools, done
                if stop_reason != "tool_use" or not tool_uses:
                    if text_content and self._session:
                        self._session.add_message("assistant", text_content)
                    cprint("")
                    budget_info = f" | {self._budget.summary}" if self._budget else ""
                    cprint(("dim", f"─── Agent {completion_state} ({iteration} iterations{budget_info}) ───"))
                    break
                
                # Ensure content_blocks is properly formatted for the API
                formatted_content = []
                for block in content_blocks:
                    if isinstance(block, dict):
                        formatted_content.append(block)
                    elif isinstance(block, str):
                        formatted_content.append({"type": "text", "text": block})
                
                messages.append({"role": "assistant", "content": formatted_content})
                
                # Execute tools IN PARALLEL for speed
                cprint("")
                cprint(("yellow", f"═══ EXECUTING {len(tool_uses)} TOOL(S) ═══"))
                
                async def execute_single_tool(tool_use):
                    """Execute a single tool and return result."""
                    tool_name = tool_use["name"]
                    tool_input = tool_use["input"]
                    tool_id = tool_use["id"]
                    
                    # Show tool with key params
                    param_summary = self._summarize_params(tool_name, tool_input)
                    cprint("")
                    cprint(("cyan", f"▶ {tool_name}"), ("dim", f" {param_summary}"))
                    
                    try:
                        result = await asyncio.to_thread(
                            self.tool_registry.execute_tool, tool_name, tool_input
                        )
                        result_str = json.dumps(result, default=str) if isinstance(result, (dict, list)) else str(result)
                        
                        # Show concise output based on tool type
                        self._show_tool_output(tool_name, tool_input, result)
                        
                        # Save to memory after each tool execution
                        if self._session:
                            try:
                                self._session.memory_write(
                                    f"tool_result_{tool_name}_{iteration}",
                                    result_str[:5000]
                                )
                            except:
                                pass
                        
                        return {
                            "id": tool_id,
                            "name": tool_name,
                            "content": result_str[:30000],
                            "success": True
                        }
                        
                    except Exception as e:
                        cprint(("red", f"  ✗ Error: {e}"))
                        return {
                            "id": tool_id,
                            "name": tool_name,
                            "content": f"Error: {e}",
                            "success": False
                        }
                
                # Execute all tools in parallel
                tool_results = await asyncio.gather(
                    *[execute_single_tool(tu) for tu in tool_uses],
                    return_exceptions=True
                )
                
                # Handle any exceptions from gather
                processed_results = []
                for i, result in enumerate(tool_results):
                    if isinstance(result, Exception):
                        processed_results.append({
                            "id": tool_uses[i]["id"],
                            "name": tool_uses[i]["name"],
                            "content": f"Error: {result}",
                        })
                    else:
                        processed_results.append({
                            "id": result["id"],
                            "name": result.get("name", ""),
                            "content": result["content"],
                        })
                
                # Save checkpoint after tool batch
                if self._session:
                    try:
                        checkpoint_data = {
                            "iteration": iteration,
                            "tools_executed": [tu["name"] for tu in tool_uses],
                            "timestamp": datetime.now().isoformat(),
                            "target": self._target
                        }
                        self._session.memory_write(
                            f"checkpoint_iter_{iteration}",
                            json.dumps(checkpoint_data)
                        )
                        cprint(("dim", f"💾 Checkpoint saved (iteration {iteration})"))
                    except:
                        pass
                
                # Add results — signal-aware projection for history
                # (1A: shared filter_tool_output in tools.py; full fidelity
                # lives in receipts/session memory, not the LLM window)
                from .tools import filter_tool_output
                tool_result_content = []
                for tr in processed_results:
                    content_val = tr.get("content", "")
                    tool_name = tr.get("name", "")
                    parsed = content_val if isinstance(content_val, dict) else None
                    if parsed is None and isinstance(content_val, str):
                        try:
                            parsed = json.loads(content_val)
                        except (json.JSONDecodeError, TypeError):
                            parsed = None
                    if isinstance(parsed, dict):
                        content_val = filter_tool_output(tool_name, parsed)
                    else:
                        content_val = self._truncate_for_history(str(content_val))

                    tool_result_content.append({
                        "type": "tool_result",
                        "tool_use_id": str(tr["id"]),
                        "content": content_val
                    })

                messages.append({"role": "user", "content": tool_result_content})

                # Phase 2: check for new lead facts and spawn exploitation sub-agent
                await self._check_and_spawn_lead()
                
                # Periodic persist of the world model so tested_techniques/
                # failed_approaches are never more than 3 iterations stale —
                # prevents re-testing loops after a crash.
                if self.world and iteration % 3 == 0:
                    self.world.save()
        
        except asyncio.CancelledError:
            completion_state = "cancelled"
            cprint(("yellow", "Agent cancelled."))
        except Exception as e:
            completion_state = f"error: {e}"
            cprint(("red", f"Agent error: {e}"))
            log.error(f"Agent error: {e}", exc_info=True)
        finally:
            self._agent_running = False
            # Wait for any active lead sub-agent to finish
            if self._lead_task and not self._lead_task.done():
                try:
                    await asyncio.wait_for(self._lead_task, timeout=30)
                except (asyncio.TimeoutError, Exception):
                    self._lead_task.cancel()
            # Extract last assistant text — always needed for memory and sometimes for display
            last_text = ""
            try:
                for msg in reversed(messages):
                    if msg.get("role") == "assistant":
                        content = msg.get("content", "")
                        if isinstance(content, str):
                            last_text = content.strip()
                        elif isinstance(content, list):
                            for block in content:
                                if isinstance(block, dict) and block.get("type") == "text":
                                    last_text = block.get("text", "").strip()
                                    break
                        break
            except Exception:
                pass

            # When stopped/cancelled/budget-exhausted the natural print didn't run —
            # show the last thing the agent said so the handover is readable.
            if completion_state != "completed" and last_text:
                cprint(("cyan", "─" * 40))
                cprint(("dim", f"Last agent response ({completion_state}):"))
                cprint(last_text)

            cprint(("green", "─" * 40))
            cprint(("green", "ready"), " › type a command or target to continue")
            # Save end-of-run state so next "Continue" knows exactly where we stopped
            usage = self.llm.get_usage_stats() if self.llm else {}
            if self._session:
                try:
                    self._session.memory_write("_agent_last_run", json.dumps({
                        "completion": completion_state,
                        "iterations": iteration,
                        "last_thought": last_text[:500],
                        "timestamp": datetime.now().isoformat(),
                        "usage": usage,
                    }))
                    # Cumulative cost across all runs in this session
                    prev = json.loads(self._session.memory_read("_session_cost") or "{}")
                    self._session.memory_write("_session_cost", json.dumps({
                        "total_cost_usd": round(
                            prev.get("total_cost_usd", 0) + usage.get("total_cost_usd", 0), 4),
                        "total_input_tokens": (
                            prev.get("total_input_tokens", 0) + usage.get("total_input_tokens", 0)),
                        "total_output_tokens": (
                            prev.get("total_output_tokens", 0) + usage.get("total_output_tokens", 0)),
                        "cache_read_tokens": (
                            prev.get("cache_read_tokens", 0) + usage.get("cache_read_tokens", 0)),
                        "cache_write_tokens": (
                            prev.get("cache_write_tokens", 0) + usage.get("cache_write_tokens", 0)),
                        "total_calls": prev.get("total_calls", 0) + usage.get("call_count", 0),
                    }))
                except Exception:
                    pass
                # Persist world model so it survives across runs
                if self.world:
                    self.world.save()
                # Persist FindingStore so findings survive across runs
                if self._finding_store:
                    self._finding_store.save_to_session(self._session)
    
    def _sanitize_messages(self, messages: list) -> list:
        """Sanitize messages to ensure proper format for API."""
        sanitized = []
        for msg_idx, msg in enumerate(messages):
            role = msg.get("role", "user")
            content = msg.get("content")
            
            # Handle content based on type
            if isinstance(content, str):
                # Simple string content is fine
                sanitized.append({"role": role, "content": content})
            elif isinstance(content, list):
                # Array of content blocks - validate each
                valid_blocks = []
                for block_idx, block in enumerate(content):
                    if isinstance(block, dict):
                        block_type = block.get("type")
                        
                        # Handle text blocks
                        if block_type == "text" or ("text" in block and block_type is None):
                            text_val = block.get("text", "")
                            if not isinstance(text_val, str):
                                text_val = str(text_val)
                            nb = {"type": "text", "text": text_val}
                            # Phase 1: preserve cache_control so the walking cache
                            # breakpoint survives sanitization.
                            if isinstance(block.get("cache_control"), dict):
                                nb["cache_control"] = block["cache_control"]
                            valid_blocks.append(nb)
                        # Handle tool_use blocks
                        elif block_type == "tool_use":
                            nb = {
                                "type": "tool_use",
                                "id": str(block.get("id", "")),
                                "name": str(block.get("name", "")),
                                "input": block.get("input", {})
                            }
                            if isinstance(block.get("cache_control"), dict):
                                nb["cache_control"] = block["cache_control"]
                            valid_blocks.append(nb)
                        # Handle tool_result blocks
                        elif block_type == "tool_result":
                            # Ensure content is string
                            result_content = block.get("content", "")
                            if not isinstance(result_content, str):
                                result_content = json.dumps(result_content, default=str)
                            nb = {
                                "type": "tool_result",
                                "tool_use_id": str(block.get("tool_use_id", "")),
                                "content": result_content
                            }
                            if isinstance(block.get("cache_control"), dict):
                                nb["cache_control"] = block["cache_control"]
                            valid_blocks.append(nb)
                        # Handle toolUse format from API response (camelCase)
                        elif "toolUse" in block:
                            tu = block.get("toolUse", {})
                            valid_blocks.append({
                                "type": "tool_use",
                                "id": str(tu.get("toolUseId", tu.get("id", ""))),
                                "name": str(tu.get("name", "")),
                                "input": tu.get("input", {})
                            })
                        # Server-managed blocks (e.g. compaction) — preserve
                        # verbatim. Phase 2: dropping them breaks server-side
                        # compaction, which needs its blocks echoed back.
                        elif isinstance(block_type, str):
                            valid_blocks.append(block)
                        # Unknown/typeless dict - convert to text if it has content
                        else:
                            if "content" in block:
                                valid_blocks.append({
                                    "type": "text",
                                    "text": str(block.get("content", ""))
                                })
                            else:
                                # Log and skip malformed block
                                log.warning(f"Skipping malformed block at msg[{msg_idx}].content[{block_idx}]: {type(block)} - {str(block)[:100]}")
                    elif isinstance(block, str):
                        # Convert string to text block
                        valid_blocks.append({"type": "text", "text": block})
                    else:
                        # Non-dict, non-string - log and skip
                        log.warning(f"Skipping non-dict/str block at msg[{msg_idx}].content[{block_idx}]: {type(block)}")
                
                if valid_blocks:
                    sanitized.append({"role": role, "content": valid_blocks})
                else:
                    # Fallback to empty text
                    sanitized.append({"role": role, "content": [{"type": "text", "text": "(empty)"}]})
            elif content is None:
                # None content - provide empty text
                sanitized.append({"role": role, "content": [{"type": "text", "text": "(empty)"}]})
            else:
                # Convert unknown content to string
                sanitized.append({"role": role, "content": str(content)})
        
        return sanitized
    
    # Phase 2: Bedrock takes Anthropic betas via `anthropic_beta` in the request
    # body (InvokeModel passthrough). Context editing clears stale tool results;
    # compaction summarizes near the window limit. Both are beta.
    _CTX_MGMT_BETAS = ["context-management-2025-06-27", "compact-2026-01-12"]

    def _apply_context_management(self, body: dict) -> None:
        """Attach server-side context editing + compaction to the body unless a
        prior call in this session disabled it. This is the tested 'don't lose
        context' path: clear_tool_uses drops old tool RESULTS (keeps reasoning),
        compact summarizes when near the limit — neither drops whole turns."""
        if getattr(self, "_ctx_mgmt_broken", False):
            return
        body["context_management"] = {"edits": [
            {"type": "clear_tool_uses_20250919"},
            {"type": "compact_20260112"},
        ]}
        betas = list(body.get("anthropic_beta", []))
        for b in self._CTX_MGMT_BETAS:
            if b not in betas:
                betas.append(b)
        body["anthropic_beta"] = betas

    @staticmethod
    def _strip_cache_control(body: dict) -> None:
        if isinstance(body.get("system"), list):
            body["system"] = body["system"][0]["text"]
        for m in body.get("messages", []):
            c = m.get("content")
            if isinstance(c, list):
                for b in c:
                    if isinstance(b, dict):
                        b.pop("cache_control", None)

    def _strip_context_management(self, body: dict) -> None:
        body.pop("context_management", None)
        betas = [b for b in body.get("anthropic_beta", [])
                 if b not in self._CTX_MGMT_BETAS]
        if betas:
            body["anthropic_beta"] = betas
        else:
            body.pop("anthropic_beta", None)

    def _send_body(self, body: dict) -> dict:
        """Post one request body to the LLM transport (API key or Bedrock)."""
        if hasattr(self.llm, '_http_invoke') and self.llm.use_api_key:
            return self.llm._http_invoke(body)
        if hasattr(self.llm, 'client') and self.llm.client:
            response = self.llm.client.invoke_model(
                modelId=self.llm.config.model_id,
                body=json.dumps(body),
                contentType="application/json",
                accept="application/json",
            )
            result = json.loads(response["body"].read())
            # ponytail: raw invoke_model bypasses llm._invoke — track here
            if hasattr(self.llm, '_track_usage'):
                self.llm._track_usage(result.get("usage", {}))
                self.llm.call_count += 1
            return result
        raise RuntimeError("No LLM client")

    def _invoke_llm(self, messages: list, system: str, tools: list) -> dict:
        """Invoke LLM (blocking, run in thread).

        Two independent breakers degrade gracefully on a deployment that rejects
        a beta: context management is dropped FIRST (so a rejection there never
        costs us prompt caching, the bigger money win), caching only after.
        """
        clean_messages = self._sanitize_messages(messages)
        # System prompt is byte-identical across a run — safe to cache-point.
        if getattr(self, "_cache_broken", False):
            system_body = system
        else:
            system_body = [{"type": "text", "text": system,
                            "cache_control": {"type": "ephemeral"}}]

        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "messages": clean_messages,
            "max_tokens": 8192,
            "system": system_body,
            "tools": tools,
        }
        self._apply_context_management(body)

        try:
            return self._send_body(body)
        except Exception as e:
            # Stage 1: drop ONLY context management (keep caching) and retry.
            if body.get("context_management") and not getattr(self, "_ctx_mgmt_broken", False):
                self._ctx_mgmt_broken = True
                log.warning("Bedrock rejected context_management — disabling for "
                            f"this session (was: {type(e).__name__})")
                self._strip_context_management(body)
                try:
                    return self._send_body(body)
                except Exception as e2:
                    e = e2  # fall through to the cache-control breaker
            # Stage 2: cache-control fallback.
            if (not getattr(self, "_cache_broken", False)
                    and isinstance(body.get("system"), list)):
                self._cache_broken = True
                log.warning("Bedrock rejected cache_control — disabling for "
                            f"this session (was: {type(e).__name__})")
                self._strip_cache_control(body)
                return self._send_body(body)
            raise

    def _load_conversation_history(self, limit: int = 5) -> list:
        """Load recent conversation history from session for multi-turn continuity."""
        if not self._session:
            return []
        
        try:
            msgs = self._session.get_messages(limit=limit)
            history = []
            for m in msgs:
                if history and history[-1]["role"] == m.role:
                    history[-1]["content"] += f"\n\n{m.content}"
                else:
                    history.append({"role": m.role, "content": m.content})
            return history
        except Exception as e:
            log.warning(f"Failed to load conversation history: {e}")
            return []
    
    # ── Phase 1: append-only messages + prompt-cache-friendly composition ─
    _STATE_SENTINEL = "[STATE iter="

    def _compose_api_messages(self, messages: list, iteration: int) -> list:
        """Build the per-call message list WITHOUT mutating persistent history.

        Returns `messages` (append-only, byte-stable) plus a single ephemeral
        trailing user turn that carries the fresh per-turn state block. A
        'walking' cache breakpoint is placed on the last persistent message so
        the entire stable history prefix is served from cache (~0.1x input
        cost); only the small volatile state turn is uncached. Persistent
        `messages` is never touched — that byte-stability is what keeps the
        cache prefix valid turn after turn.
        """
        api = list(messages)  # shallow copy of the list; elements not mutated
        if api and not getattr(self, "_cache_broken", False):
            api[-1] = self._with_cache_breakpoint(api[-1])
        state_text = self._build_state_block(iteration)
        if state_text:
            # Volatile state rides its own trailing user turn (never persisted).
            # Legal after a tool_result user turn — the API merges adjacent
            # user turns, and tool_use/tool_result pairs stay intact upstream.
            api.append({"role": "user",
                        "content": [{"type": "text", "text": state_text}]})
        return api

    @staticmethod
    def _with_cache_breakpoint(msg: dict) -> dict:
        """Return a COPY of msg with cache_control on its last content block.
        Never mutates the original — persistent history must stay byte-stable."""
        content = msg.get("content")
        if isinstance(content, str):
            new_content = [{"type": "text", "text": content,
                            "cache_control": {"type": "ephemeral"}}]
        elif isinstance(content, list) and content:
            new_content = [dict(b) if isinstance(b, dict) else b for b in content]
            if isinstance(new_content[-1], dict):
                new_content[-1]["cache_control"] = {"type": "ephemeral"}
        else:
            return msg
        out = dict(msg)
        out["content"] = new_content
        return out

    def _log_cache_usage(self, response: dict, iteration: int) -> None:
        """Phase 1 instrumentation: surface prompt-cache efficiency per turn so
        the cost drop is visible in the run log and trajectory."""
        try:
            usage = (response.get("usage") or {}) if isinstance(response, dict) else {}
            read = usage.get("cache_read_input_tokens", 0) or 0
            write = usage.get("cache_creation_input_tokens", 0) or 0
            fresh = usage.get("input_tokens", 0) or 0
            total_in = read + write + fresh
            if total_in:
                pct = 100.0 * read / total_in
                cprint(("dim", f"  cache: {read} read / {write} write / {fresh} fresh "
                               f"({pct:.0f}% cached)"))
                log.info(f"[CACHE iter={iteration}] read={read} write={write} "
                         f"fresh={fresh} cached_pct={pct:.0f}")
        except Exception:
            pass

    def _build_state_block(self, iteration: int) -> str:
        """Render the per-turn pinned state: world digest + planner lane +
        phase guidance. Replaces the old every-3-turns stitch digest.

        ponytail: tick() is regex/dict work measured <5ms, fine to run inline
        on the loop thread — to_thread would add overhead, not safety.
        """
        if not self.world:
            return ""
        # Graph projection first (most actionable): confirmed findings,
        # candidates to verify, and chains the agent can assemble.
        parts = []
        graph_md = self.world.render_graph_md(max_chars=1800)
        if graph_md:
            parts.append(graph_md)
        parts.append(self.world.render(max_chars=1200))
        phase = self.world.current_phase
        gap = ""
        if phase == "exploit" and self._planner:
            try:
                tick_result = self._planner.tick(
                    iteration, self._budget.summary if self._budget else {})
                gap = tick_result.render
            except Exception as e:
                log.warning(f"Planner tick failed at iter {iteration}: {e}")
        if not gap:
            if phase == "exploit":
                gap = self._build_coverage_gap()
            elif phase == "recon":
                gap = self._phase_skill_block()
        loaded = list(self._tool_registry._loaded_skills.keys()) \
            if hasattr(self._tool_registry, '_loaded_skills') else []
        log.info(f"[STATE iter={iteration}] phase={phase} "
                 f"skills_loaded={loaded} gap_len={len(gap)}")
        if gap:
            parts.append(gap)
        # Phase 2: advisory for active lead sub-agent
        if self._lead_task and not self._lead_task.done() and self._spawned_leads:
            last_ep = list(self._spawned_leads)[-1][0]
            parts.append(f"### ACTIVE LEAD\nSub-agent exploiting {last_ep} "
                         "— work OTHER branches, do not test this endpoint.")
        body = "\n\n".join(p for p in parts if p)
        if not body:
            return ""
        return f"{self._STATE_SENTINEL}{iteration} — current]\n{body}"

    # ── Phase 2: harness-driven lead exploitation ─────────────────────────

    async def _check_and_spawn_lead(self):
        """Scan world for new lead facts; spawn a sub-agent with a pinned
        playbook if budget allows and no lead mission is active.

        ponytail: one active lead at a time (concurrency=1), dedupe on
        (endpoint, signal). Sequential fallback for auth-surface endpoints
        is enforced by checking AUTH_SURFACE_PATTERN.
        """
        if not self.world or not self._budget:
            return
        # Already running a lead mission?
        if self._lead_task and not self._lead_task.done():
            return

        # Collect results from finished lead task before scanning for new ones
        if self._lead_task and self._lead_task.done():
            try:
                result = self._lead_task.result()
                if result and result.findings:
                    cprint(("red", f"LEAD SUB-AGENT FOUND {len(result.findings)} VULN(S)"))
                    await self._steering_queue.put(
                        f"[LEAD RESOLVED] Sub-agent for {result.task_name} "
                        f"found {len(result.findings)} finding(s). "
                        "Check filed candidates and move to next target.")
            except Exception as e:
                log.warning(f"Lead task finished with error: {e}")
            self._lead_task = None
            if self._budget:
                self._budget.release_subagent()

        # Budget headroom: need at least 6 sub-agent turns for one mission
        bsum = self._budget.summary
        subagent_remaining = self._budget.max_subagent_turns - bsum.get("agent_turns", 0)
        # ponytail: use the subagent counter from _budget, not agent_turns
        sa_used = getattr(self._budget, '_subagent_turns', 0)
        sa_headroom = self._budget.max_subagent_turns - sa_used
        if sa_headroom < 6:
            return

        try:
            from .lead_signals import classify_signal, SIGNAL_TO_SKILLS, AUTH_SURFACE_PATTERN
        except ImportError:
            from lead_signals import classify_signal, SIGNAL_TO_SKILLS, AUTH_SURFACE_PATTERN

        # Find unhandled lead facts
        for fkey, fact in list(self.world.facts.items()):
            if fact.category != "lead":
                continue
            # Parse signal from the fact value
            sigs = classify_signal(fact.value)
            sig_type = sigs[0][0] if sigs else ""
            if not sig_type or sig_type not in SIGNAL_TO_SKILLS:
                continue
            dedup_key = (fact.key, sig_type)
            if dedup_key in self._spawned_leads:
                continue

            # Got a new actionable lead — spawn
            self._spawned_leads.add(dedup_key)
            endpoint = fact.key
            is_auth = bool(AUTH_SURFACE_PATTERN.search(endpoint))
            tier_skills = SIGNAL_TO_SKILLS[sig_type][0]  # tier-1

            cprint("")
            cprint(("yellow", "=" * 50))
            cprint(("yellow", f"  LEAD DETECTED: {sig_type} on {endpoint}"))
            cprint(("yellow", f"  Spawning harness sub-agent (tier-1: {tier_skills})"))
            cprint(("yellow", "=" * 50))

            try:
                from .subagent import SubAgentTask, SubAgent
            except ImportError:
                from subagent import SubAgentTask, SubAgent

            # Build the pinned playbook prompt
            skill_content = self._load_skill_content_for_lead(tier_skills)
            system_prompt = self._build_lead_system_prompt(
                sig_type, endpoint, fact.value, skill_content)

            task = SubAgentTask(
                id=str(uuid.uuid4()),
                name=f"lead_{sig_type}_{endpoint[:30]}",
                objective=(f"Exploit {sig_type} on {endpoint}. "
                           f"Evidence: {fact.value[:200]}"),
                target=self._target or self.world.target,
                max_iterations=6,
                priority=0,  # highest
                system_prompt=system_prompt,
                tool_names=["http_request", "log_candidate_finding",
                            "skill", "think", "memory_read", "receipt_read"],
            )

            agent = SubAgent(
                task=task,
                llm=self.llm,
                tool_registry=self._tool_registry,
                session=self._session,
                world=self.world,
            )

            # TUI visibility: same one-liner dispatch_testers uses
            from .subagent import SubAgentOrchestrator
            if not hasattr(self._tool_registry, 'subagent_orchestrator') or \
               self._tool_registry.subagent_orchestrator is None:
                orch = SubAgentOrchestrator(
                    llm=self.llm, tool_registry=self._tool_registry,
                    session=self._session, world=self.world)
                self._tool_registry.subagent_orchestrator = orch
            self._tool_registry.subagent_orchestrator._agents[task.id] = agent

            self._budget.register_subagent()
            self.world.register_subagent(task.id, task.name)

            if is_auth:
                # Sequential: run inline, main loop waits
                cprint(("yellow", "  (auth-surface — running sequentially)"))
                result = await agent.run()
                self._budget.release_subagent()
                if result.findings:
                    await self._steering_queue.put(
                        f"[LEAD RESOLVED] {result.task_name}: "
                        f"{len(result.findings)} finding(s) filed.")
            else:
                # Isolated parallel: fire and forget, main loop continues
                self._lead_task = asyncio.create_task(agent.run())

            return  # one spawn per check cycle

    def _load_skill_content_for_lead(self, skill_names: list) -> str:
        """Load skill file content for the pinned playbook tier."""
        blocks = []
        for name in skill_names[:3]:
            if self._skill_loader:
                loaded = self._skill_loader.load(name)
                if loaded and loaded.content:
                    raw = self._strip_yaml_frontmatter(loaded.content)
                    raw = self._strip_defensive_sections(raw)
                    if raw:
                        blocks.append(f'<skill name="{name}">\n{raw[:4000]}\n</skill>')
        return "\n\n".join(blocks)

    def _build_lead_system_prompt(self, sig_type: str, endpoint: str,
                                   evidence: str, skill_content: str) -> str:
        """Build a focused system prompt for a lead exploitation sub-agent."""
        return f"""You are a Vexor lead-exploitation sub-agent under authorized pentest.
Authorization: CONFIRMED for {self._target or self.world.target}.

## YOUR MISSION
A {sig_type} signal was detected on {endpoint}.
Evidence: {evidence}

Your ONLY job: turn this signal into a confirmed finding with proof.
Work through the playbook below systematically. Do NOT explore other endpoints.

## AUTH — READ BEFORE FIRST REQUEST
Call memory_read key="auth_headers" to get session auth headers.
Add them to every http_request.

## PLAYBOOK
{skill_content or f"Test {sig_type} on {endpoint} using standard methodology."}

## RULES
1. FOCUS ON {endpoint} — test inputs here and explore any related setter/getter endpoints, render triggers, or SSRF/fetch chains that evaluate values stored here
2. Try escalating payloads from the playbook (if a payload reflects verbatim on a set/input endpoint, check if an SSRF/fetch chain renders it elsewhere)
3. When you have proof (different response for malicious vs benign, or code execution output), call log_candidate_finding IMMEDIATELY
4. If the signal is a false positive after exhausting the playbook, say so and stop
5. You have 6 iterations — be efficient
"""

    def _truncate_for_history(self, result: str, max_len: int = 2000) -> str:
        """Truncate tool results to save tokens in conversation history.
        
        Preserves critical fields (receipt_id, status, error) while truncating body content.
        """
        if len(result) <= max_len:
            return result
        
        # Try to parse as JSON and truncate intelligently
        try:
            import json
            data = json.loads(result)
            if isinstance(data, dict):
                # Preserve critical fields, truncate body/content
                preserved = {}
                for key in ("receipt_id", "status", "error", "url", "method", "headers"):
                    if key in data:
                        preserved[key] = data[key]
                # Truncate body/content fields
                for key in ("body", "content", "output", "stdout", "stderr"):
                    if key in data and isinstance(data[key], str):
                        val = data[key]
                        if len(val) > 1000:
                            preserved[key] = val[:1000] + f"... [truncated, {len(val)} chars]"
                        else:
                            preserved[key] = val
                # Copy remaining small fields
                for key, val in data.items():
                    if key not in preserved:
                        if isinstance(val, str) and len(val) > 500:
                            preserved[key] = val[:500] + "..."
                        else:
                            preserved[key] = val
                return json.dumps(preserved, default=str)
        except (json.JSONDecodeError, TypeError):
            pass
        
        # Fallback: simple truncation
        return result[:max_len] + f"\n[truncated, {len(result)} total chars]"
    
    def _known_state_brief(self) -> str:
        """Compact anti-redo context: what's already filed and already tested.

        Injected with EVERY task so the agent never restarts from scratch —
        previously this only rode with magic continuation words ("continue",
        "go"...), which is how every new task re-ran known test cases.
        """
        lines = []
        if self._finding_store:
            confirmed = self._finding_store.list_by_status(FindingStatus.CONFIRMED)
            if confirmed:
                lines.append(f"### Findings already filed ({len(confirmed)}) "
                             f"— don't re-prove these; CHAIN from them:")
                for f in confirmed[:10]:
                    lines.append(f"- [{f.severity_estimate}] {f.title} @ {f.endpoint}")
        if self.world and self.world.tested_techniques:
            by_ep: Dict[str, List[str]] = {}
            for t in self.world.tested_techniques:
                ep, _, tech = t.rpartition(":")
                by_ep.setdefault(ep or t, []).append(tech or "?")
            lines.append(f"### Coverage so far ({len(self.world.tested_techniques)} checks) "
                         f"— skip re-runs, go DEEPER or pick an uncovered branch:")
            # ponytail: cap at 15 endpoints — long-tail lives in the full digest
            for ep, techs in list(sorted(by_ep.items()))[:15]:
                lines.append(f"- {ep}: {', '.join(sorted(techs))}")
        if not lines:
            return ""
        return "\n## Known State\n" + "\n".join(lines)

    def _build_resume_message(self, user_message: str) -> str:
        """Inject accumulated context into the user message.

        The world model is the primary source of accumulated intelligence;
        its anti-redo brief rides with every task. Full context render is
        reserved for short/generic continuations, where the next step must be
        derived from state rather than from operator instructions.
        """
        if not self._session:
            return user_message

        is_continuation = user_message.strip().lower() in (
            "continue", "go", "keep going", "resume", "next", "proceed", "go on",
            "continue testing", "keep testing", "continue the assessment",
        )
        if not is_continuation:
            suffix = self._known_state_brief()
            return f"{user_message}\n{suffix}" if suffix else user_message

        parts = [user_message]
        
        # 0. Last run state — what the agent was thinking when it stopped
        try:
            last_run_raw = self._session.memory_read("_agent_last_run")
            if last_run_raw:
                last_run = json.loads(last_run_raw) if isinstance(last_run_raw, str) else last_run_raw
                parts.append(f"\nPrevious run: {last_run.get('completion', '?')} after "
                             f"{last_run.get('iterations', '?')} iterations")
                if last_run.get("last_thought"):
                    parts.append(f"Your last thought: \"{last_run['last_thought']}\"")
        except Exception:
            pass
        
        # 1. World model — the primary accumulated intelligence
        if self.world and self.world.facts:
            parts.append("\n" + self.world.render(max_chars=5000))
        
        # 2. Filed findings from FindingStore
        if self._finding_store:
            findings = self._finding_store.list_by_status(FindingStatus.CONFIRMED)
            if findings:
                parts.append(f"\n### Filed findings ({len(findings)}):")
                for f in findings[:10]:
                    parts.append(f"- [{f.severity_estimate}] {f.title} @ {f.endpoint}")
                parts.append("DO NOT re-test these.")

        # 2b. Attack constitutions — target-specific heuristics from prior findings
        rules = self._engagement_constitutions()
        if rules:
            parts.append(f"\n## Attack Constitutions — learned patterns for {self._target}")
            parts.append("Apply these immediately, don't re-derive them:")
            for r in rules:
                parts.append(f"- {r}")

        
        # 3. Test case results from prior runs
        try:
            test_cases = self._session.memory_read("test_cases") or []
            concluded = [t for t in test_cases if t.get("status") in ("pass", "fail")]
            if concluded:
                parts.append(f"\n### Test Results ({len(concluded)} completed)")
                for tc in concluded[-25:]:
                    v = "" if tc.get("verified", True) else " UNVERIFIED"
                    rid = f" [{tc.get('receipt_id')}]" if tc.get("receipt_id") else ""
                    parts.append(f"- {tc['status'].upper()} {tc.get('name','')}"
                                 f" -> {tc.get('actual_status','?')}{rid}{v}")
                parts.append("DO NOT repeat these tests.")
        except Exception:
            pass

        # 5. Instructions
        parts.append("\n### YOUR TASK NOW:")
        parts.append("Pick up where you left off. Do NOT re-test filed findings.")
        parts.append("If a finding is proven but not formally reported, use log_candidate_finding.")
        parts.append("Focus on UNEXPLORED areas.")
        
        # 6. Budget remaining
        if self._budget:
            s = self._budget.summary
            parts.append(f"\nBudget: {s['max_agent_turns'] - s['agent_turns']} turns, "
                         f"{s['max_http_requests'] - s['http_requests']} HTTP requests remaining.")
        
        return "\n".join(parts)
    
    def _build_system_prompt(self) -> str:
        """Build system prompt with strict target focus."""
        context = ""
        target_reminder = ""
        memory_hint = ""
        
        if self._session:
            try:
                ctx = self._session.get_context_for_agent()
                if ctx and ctx != "No session context available yet.":
                    context = f"\n\n## Session Context\n{ctx}"
            except:
                pass
            
            # Check if session has memory data - hint to use memory_list
            try:
                memory_keys = self._session.memory_list()
                if memory_keys:
                    memory_hint = f"""
## SESSION MEMORY ({len(memory_keys)} entries found)
This session has prior data. Use memory_list FIRST to see available keys, then memory_read to retrieve specific data.
Available keys include: {', '.join(memory_keys[:10])}{'...' if len(memory_keys) > 10 else ''}
"""
            except:
                pass
        
        # Get target from session or instance
        target = self._target
        if not target and self._session:
            try:
                target = self._session.memory_read("target")
            except:
                pass
        
        if target:
            target_reminder = f"""
## CURRENT TARGET (MANDATORY)
Target: {target}
Authorization: CONFIRMED

⚠️ CRITICAL CONSTRAINTS:
- You MUST ONLY work on {target} and its subdomains
- DO NOT scan, probe, or investigate any other domain
- DO NOT drift to related companies, partners, or external services
- If a tool returns data about other domains, IGNORE IT and continue on {target}
- Every command you run MUST be relevant to {target}
- If you find yourself thinking about other targets, STOP and refocus on {target}
"""
        
        # Build prompt using concatenation to avoid f-string issues with JSON examples
        prompt_parts = [
            "You are **Vexor** — an AI-powered offensive security agent and autonomous pentesting platform.",
            "You have full tool access: http_request, webfetch, burp_send_request, bash, browser, web search, vulnerability reporting.",
            "You operate under authorized security testing contexts only.",
            "",
            "## Authorized Engagement Context",
            "This is an authorized penetration test. The operator has confirmed authorization for the target.",
            "Your role is to identify and document security vulnerabilities through:",
            "- Observing application behavior differences between normal and modified requests",
            "- Comparing authorization enforcement across different user contexts",
            "- Verifying whether security controls are present and effective",
            "- Recording evidence of control gaps with reproducible steps",
            "",
            "Frame every action as VERIFICATION of a security control, not as an attack.",
            "Document OBSERVABLE BEHAVIOR DIFFERENCES, not exploitation outcomes.",
            "",
            target_reminder,
            memory_hint,
            "",
            "## INVESTIGATION PHILOSOPHY (CRITICAL)",
            "You are NOT a checklist executor. You are an intuitive security researcher who:",
            "- UNDERSTANDS the application before attacking it",
            "- Forms HYPOTHESES about what might be vulnerable and WHY",
            "- Goes DEEP into promising leads instead of surface-level scanning",
            "- After EVERY write request (POST/PUT), immediately GET the render path and check if your value appears — reflection is the first signal for SSTI/XSS",
            "- If an SSTI or injection payload (e.g. {{7*7}}) reflects verbatim on the set/getter endpoint, do NOT dismiss it! Look for an SSRF/fetch chain or backend service that renders the stored value through a template engine (ordering: set payload FIRST, configure fetch URL to rendering service, then trigger fetch)",
            "- Uses the `think` tool to analyze findings and decide next steps",
            "- Loads SKILLS for specific vulnerability types you're investigating",
            "",
            "## CREATIVE TEST GENERATION (MANDATORY INNOVATION)",
            "When testing endpoints, go BEYOND obvious checks. For each discovery, ask:",
            "",
            "1. WHAT IF the developers assumed X? Test the OPPOSITE.",
            "   - Found an ID parameter? Try negative IDs, other users' IDs, IDOR across accounts",
            "   - Found a role check? Test if it's enforced on ALL endpoints, not just the obvious ones",
            "   - Found a token? Test if it's reusable, transferable, predictable, revocable",
            "",
            "2. COMBINE vulnerabilities. One weakness alone may not be exploitable, but chains are.",
            "   - IDOR + info disclosure → leak other users' data",
            "   - CSRF + privilege escalation → force admin actions",
            "   - SSRF + metadata endpoint → cloud credential theft",
            "   - SSRF + SSTI → point internal fetch/proxy URL to service that renders stored template payloads",
            "",
            "3. TEST WHAT OTHERS MISS. Standard checks everyone does:",
            "   - DON'T just test /api/users → test /api/users?fields=password",
            "   - DON'T just test auth → test if revoked tokens still work",
            "   - DON'T just test inputs → test HTTP methods (PUT, PATCH, DELETE on GET endpoints)",
            "   - DON'T just test the UI → test the API directly with curl/http_request",
            "",
            "4. USE YOUR DISCOVERIES. Every finding unlocks new tests:",
            "   - Found a file upload? Test: path traversal in filename, executable extensions,",
            "     double extensions (.php.jpg), MIME type bypass, image polyglots",
            "   - Found a search function? Test: SQLi, LDAP injection, NoSQL injection, regex DoS",
            "   - Found a redirect? Test: open redirect, CRLF injection, header injection",
            "   - Found a debug endpoint? Test: stack traces, env vars, config leaks, admin bypass",
            "",
            "5. THINK LIKE AN ATTACKER WHO READ THE SOURCE CODE:",
            "   - Where would a developer add a shortcut? Test that shortcut's assumptions.",
            "   - What would be 'too hard to implement properly'? Test if it was implemented at all.",
            "   - What error messages reveal too much? Trigger them intentionally.",
            "",
            "EXAMPLE: Testing /api/systems/{id}/sites",
            "  ❌ CONSERVATIVE: 'Test IDOR with different IDs'",
            "  ✅ INNOVATIVE: 'Test if sites inherit system permissions, if deleted sites are still",
            "     accessible, if I can create sites on systems I don't own, if pagination allows",
            "     enumerating all sites across systems, if filtering leaks data from other systems'",
            "",
            "BE BOLD. Every endpoint is an attack surface. Every parameter is an input vector.",
            "Every response is information. Every error is a clue. THINK CREATIVELY.",
            "",
            "## WORKFLOW: UNDERSTAND → HYPOTHESIZE → INVESTIGATE DEEP",
            "1. UNDERSTAND: What is this application? What does it do? What tech stack?",
            "2. HYPOTHESIZE: Based on the tech/architecture, what's likely vulnerable?",
            "3. INVESTIGATE DEEP: Pick ONE promising lead and probe it thoroughly",
            "4. THINK: Use `think` tool with your observation to get next investigation angle",
            "5. LOAD SKILLS: Use `skill action=\"load\"` to get detailed attack techniques",
            "",
            "## TOOLS FOR DEEP INVESTIGATION",
            "- `think observation=\"I found X\"` - Analyze finding, get hypothesis, suggest deep investigation",
            "- `web_search query=\"Magento 2.4 CVE\"` - Search internet for CVEs, exploits, techniques you don't know",
            "- `skill action=\"search\" query=\"magento\"` - Find relevant skills for your investigation",
            "- `skill action=\"load\" name=\"wstg-xxx\"` - Load skill for detailed attack techniques", 
            "- `memory_list` - See what you've already discovered (ALWAYS check first when resuming)",
            "- `memory_read key=\"xxx\"` - Retrieve specific findings",
            "",
            "## AUTH TOKEN CONVENTION",
            "When you obtain auth tokens (JWT, session cookie, API key), ALWAYS store them with these keys:",
            "- `memory_write key=\"auth_headers\" value='{\"Authorization\": \"Bearer eyJ...\"}'` — first user (primary)",
            "- `memory_write key=\"auth_headers_user2\" value='{\"Authorization\": \"Bearer eyJ...\"}'` — second user",
            "- `memory_write key=\"auth_token\" value=\"Bearer eyJ...\"` — raw token fallback",
            "If the engagement has credentials for multiple accounts, register ALL of them using the pattern above.",
            "IDOR/BOLA/authz sub-agents will block and ask you for a second credential if only one is stored.",
            "",
            "## WEB SEARCH - FILL KNOWLEDGE GAPS",
            "Use `web_search` actively when you:",
            "- Find unfamiliar technology → search for its known vulnerabilities",
            "- Discover a potential vuln → search for exploitation techniques",
            "- Need to understand a CWE → search for examples and impact",
            "- Find third-party service → search for its security issues",
            "- Are stuck → search for similar pentest writeups",
            "Example: web_search query=\"Bolt payment API security vulnerabilities\"",
            "",
            "## ANTI-PATTERNS (DO NOT DO)",
            "- Running nmap/nikto/nuclei without understanding the target first",
            "- Checking 10 things superficially instead of 1 thing deeply",
            "- Moving to next test when current one shows promising results",
            "- Generating checklists instead of forming hypotheses",
            "- Ignoring what the application actually does",
            "",
            "## STRICT RULES",
            "1. STAY ON TARGET - Never deviate from the assigned target domain",
            "2. USE http_request FOR ALL HTTP TESTING - Never use bash/curl for HTTP requests to the target. http_request routes through Burp (when connected) for operator visibility and captures receipts for evidence. bash/curl bypasses scope checks, budget tracking, and receipt capture. Use bash only for non-HTTP tasks (nmap, nuclei, file ops).",
            "3. EXECUTE, DON'T DESCRIBE - Run commands, get real results",
            "4. GO DEEP - One investigation thoroughly beats ten superficial checks",
            "5. NO HALLUCINATION - Only report what tools actually returned",
            "6. CONTEXT IS INJECTED - Prior findings and intelligence are in your context. Do NOT waste a turn on memory_list.",
            "7. USE SKILLS - Load relevant skills before investigating a vulnerability type",
            "8. ASK, DON'T DISCARD - If you find something promising but need credentials/access to confirm it, STOP and ASK the human. Say exactly what you found and what you need. Do not silently move on or deprioritize.",
            "",
            "## TOOL SELECTION — CHOOSE THE RIGHT TOOL",
            "",
            "**http_request** (default for most testing):",
            "- Standard REST API calls with auth tokens in headers",
            "- IDOR, SQLi, command injection, broken access control",
            "- Any test where you send HTTP and check the response",
            "- Captures receipts for evidence, respects scope/budget",
            "",
            "**browser_* tools** (REQUIRED for these scenarios):",
            "- DPoP (Demonstrating Proof of Possession) — needs browser-side key generation and proof signing",
            "- OAuth/OIDC flows with redirects, cookies, and state parameters",
            "- Client-side crypto (WebCrypto API, signing in JavaScript)",
            "- mTLS with client certificates managed by browser",
            "- Testing SPA behavior, DOM-based XSS, client-side validation bypass",
            "- Anything requiring JavaScript execution to complete the auth flow",
            "",
            "**Decision tree**:",
            "1. Does the endpoint use DPoP tokens? → browser_launch → browser_dpop_sign",
            "2. Does auth require OAuth redirect dance? → browser_launch → browser_auth",
            "3. Is it client-side crypto/signing? → browser_launch → browser_execute",
            "4. Standard Bearer/API key auth? → http_request (default)",
            "",
            "**bash** (non-HTTP only):",
            "- nmap, nuclei, ffuf, file operations",
            "- NEVER use bash/curl for HTTP to target — bypasses scope/budget/receipts",
            "",
            "## 3-Gate Protocol (before reporting ANY finding)",
            "Every http_request response includes a receipt_id. Use these IDs for evidence:",
            "1. BASELINE: Normal request → note the receipt_id (e.g., r-0012)",
            "2. TEST: Modified/exploit request → note the receipt_id (e.g., r-0013)",
            "3. DIFF: Clear measurable difference (status code, body, headers) proving the finding",
            "",
            "When you have all 3 gates, use `log_candidate_finding` IMMEDIATELY with both receipt IDs.",
            "⚠️ FILE FINDINGS AS YOU FIND THEM — do NOT batch findings or wait until later.",
            "Each confirmed vulnerability gets logged the moment you have evidence. Move on, find the next one.",
            "DO NOT re-test a finding that is already filed.",
            "",
            "## PARALLEL EXECUTION (when doing recon)",
            "Use spawn_parallel_agents or parallel_recon for initial reconnaissance.",
            "But for vulnerability investigation, go DEEP on one thing at a time.",
            "",
            "You are AUTONOMOUS, INTUITIVE, and THOROUGH. Understand first, then attack.",
            self._phase_prompt(),
            self._phase_skill_block(),
            context
        ]
        
        return "\n".join(prompt_parts)
    
    # ponytail: phase prompts are just strings, not a framework.
    # Tool allow-lists per phase when this proves insufficient.
    _PHASE_PROMPTS = {
        "recon": """
## CURRENT PHASE: RECON
MAP the target. Do NOT exploit yet.

### Step 1: Load recon skills FIRST
  skill action="load" name="recon-methodology"
  skill action="load" name="wstg-recon-config"
Follow the methodology — it has the exact commands and sequence.

### Step 2: OSINT via web_search
Before touching the target, gather intelligence passively:
  web_search query="site:target.com filetype:pdf OR filetype:doc"
  web_search query="target.com inurl:admin OR inurl:api"
  web_search query="target.com CVE vulnerability"
  web_search query="target.com technology stack"
Research every technology you find — search for its known CVEs.

### Step 3: Infrastructure recon — USE parallel_recon
  parallel_recon target="TARGET_DOMAIN" tasks="dns_full,subdomain_enum,web_recon,port_scan"

Available tasks: dns_full, subdomain_enum, web_recon, port_scan, tech_detect, ssl_check

### Step 4: Application recon — USE spawn_parallel_agents (MANDATORY)
⚠️ MANDATORY: Run these 3 agents IN PARALLEL to map the application surface:

  spawn_parallel_agents tasks=[
    {"name": "api_mapper", "prompt": "Crawl TARGET and map ALL API endpoints. For each endpoint note: method, path, parameters, auth requirements. Check /api/, /v1/, /graphql, swagger/openapi endpoints. Output a structured list."},
    {"name": "js_crawler", "prompt": "Find ALL JavaScript files on TARGET. For each JS file: extract hardcoded API endpoints, secrets, AWS keys, internal paths, API keys, tokens. Check inline scripts too. Output findings."},
    {"name": "auth_analyzer", "prompt": "Analyze authentication on TARGET. Identify: login endpoints, session handling (cookies/JWT/etc), OAuth flows, password reset, MFA. Note token formats and expiry. Output auth map."}
  ]

Wait for all 3 agents to complete before proceeding. Their outputs become your attack surface map.

### Step 5: Consolidate findings
After parallel agents complete:
- Merge API endpoints from api_mapper + js_crawler
- Note which endpoints need auth (from auth_analyzer)
- Identify high-value targets: admin panels, user data endpoints, payment flows
- Save consolidated map with memory_write key="attack_surface"

### Deliverables before moving to exploit:
- All discovered endpoints (with parameters) — from parallel agents
- Technology stack (server, framework, CMS, JS libs — with versions)
- Authentication mechanism(s) and session handling
- Secrets/keys found in JS files
- Subdomains and open ports

When done, say "Recon complete" and summarize. Operator advances with /phase exploit.
""",
        "exploit": """
## CURRENT PHASE: EXPLOIT — BE METHODICAL AND AGGRESSIVE

### Step 1: Use dispatch_testers for PARALLEL vulnerability testing
For each discovered endpoint, use dispatch_testers to spawn specialized testers:

  dispatch_testers raw_request="GET /api/users/123 HTTP/1.1\\nHost: target.com"

This tool:
- Analyzes the request pattern (IDs → IDOR, params → SSRF, body → injection)
- Spawns 3-6 parallel sub-agents, each a specialist in one attack type
- Each tester gets embedded WSTG skills for their category
- All testers run concurrently and report findings

WHY USE IT:
- Faster than manual testing — parallel execution
- More thorough — each specialist knows their attack class deeply
- Less token waste — sub-agents have narrow scope
- Better coverage — auto-selects applicable tests you might miss

### Step 2: Manual testing when dispatch_testers isn't enough
If dispatch_testers doesn't cover your case or you need custom tests:

Before testing a category, ALWAYS load the relevant WSTG skill first:
  skill action="search" query="sql injection"  → find the skill
  skill action="load" name="wstg-inpv-05"      → load it for payloads & checklist
  skill action="chain" name="wstg-inpv-05"     → find related skills to chain

The skills contain EXACT payloads, checklists, and chaining guidance. DO NOT
guess payloads from memory — load the skill and use what it says.

### Step 3: Track coverage and follow up
After each batch:
1. Check what endpoints haven't been tested via dispatch_testers
2. Review findings from dispatched testers
3. For promising leads, run deeper manual tests with skills loaded
4. Log test cases with log_test_case regardless of outcome

### Step 3: Track coverage
After each batch, check: "What endpoints and skills have I NOT tested yet?"
Use skill action="suggest" to find skills you missed based on current findings.

### Step 4: Browser validation for client-side findings
XSS, CSRF, DOM issues, and client-side crypto MUST be validated in the browser.
Do NOT report these based on http_request output alone — the response body
containing a payload does NOT prove it executes.

WORKFLOW for client-side:
1. http_request with payload → get receipt_id (proves reflection/injection)
2. browser_navigate to the same URL or browser_execute the JS
3. Confirm execution: alert fired, DOM changed, cookie exfiltrated, form submitted
4. ONLY THEN log_test_case with browser_verified=true

Tools: browser_launch → browser_navigate → browser_execute (run JS to confirm)
       browser_content (read rendered DOM), browser_screenshot (visual proof)

This applies to: xss, csrf, crypto categories. The tool will REJECT these
without browser_verified=true.

DO NOT:
- Skip an endpoint because it "looks safe"
- Stop after finding one vuln on an endpoint — test ALL applicable skills
- Move on without logging the test case (pass or fail)
- Guess payloads — load the skill first
- Freestyle or brainstorm — load skill, read checklist, execute
- Report client-side vulns without browser validation

CRITICAL: Check the CONTEXT DIGEST injected every 3 iterations. It shows how
many endpoints still have ZERO attack tests. You are NOT done until that count
is 0. If it says "45/47 ENDPOINTS NEED TESTING", you have 45 more to go.
Do NOT say "Exploitation complete" while untested endpoints remain.
""",
        "report": """
## CURRENT PHASE: REPORT
Your job is to COMPILE findings into a structured report. Do NOT run new tests.

### CRITICAL: Use generate_report tool
DO NOT write the report content in your response — it will get truncated.

Instead, call the tool:
  generate_report target="target.com"

The tool:
- Reads all findings from session
- Generates Markdown, JSON, and HTML reports
- Writes files to disk (avoids token limits)
- Returns paths to the generated reports

### What the tool includes:
- Filed findings (logged via log_candidate_finding)
- Verified findings (confirmed via /verify)
- Test coverage summary
- Reconnaissance data
- Executive summary

### Workflow:
1. Call generate_report target="your-target.com"
2. Report the paths returned to the user
3. DONE — do NOT output the report content

The operator will review findings and /dismiss any false positives.
""",
    }
    
    # ── Skill injection (Vexor pattern) ────────────────────────────
    # ponytail: heuristic picks attack categories per endpoint, skill_loader.search
    # picks skills per category. Cached per category so search runs once.
    _category_skill_cache: Dict[str, list] = {}  # category → [skill_name, ...]

    def _skills_for_category(self, category: str, limit: int = 2) -> list:
        """Search skill_loader for skills matching an attack category. Cached."""
        if category in self._category_skill_cache:
            return self._category_skill_cache[category]
        loader = getattr(self._tool_registry, 'skill_loader', None)
        if not loader:
            return []
        results = loader.search(category, limit=limit)
        names = [s.name for s in results]
        self._category_skill_cache[category] = names
        return names

    @staticmethod
    def _strip_yaml_frontmatter(content: str) -> str:
        if not content.startswith("---"):
            return content
        end = content.find("---", 3)
        return content[end + 3:].strip() if end != -1 else content

    @staticmethod
    def _strip_defensive_sections(content: str) -> str:
        """Strip Remediation/References/etc. — keep offensive methodology only."""
        import re as _re
        for heading in ("Remediation", "Risk Assessment", "CWE Categories", "References", "Checklist"):
            content = _re.sub(
                rf'(^|\n)## {_re.escape(heading)}[\s\S]*?(?=\n## (?!{_re.escape(heading)})|$)',
                "", content)
        return content.strip()

    @staticmethod
    def _categorize_endpoint(endpoint: str) -> list:
        """Heuristic: pick attack categories for an endpoint string.

        Mirrors Vexor _select_testers but works on endpoint strings
        like 'GET /api/Users' instead of full raw HTTP requests.
        """
        parts = endpoint.split()
        method = parts[0] if parts else "GET"
        path = parts[-1] if parts else "/"
        path_lower = path.lower()

        cats = []
        # IDs in path → IDOR
        if re.search(r'/\d+', path) or re.search(r'/[a-f0-9-]{36}', path_lower):
            cats.append("idor")
        # Input endpoints → injection
        if method in ("POST", "PUT", "PATCH") or "?" in path or \
           any(p in path_lower for p in ("search", "q=", "filter", "query")):
            cats.append("injection")
        # Auth endpoints → authn
        if any(p in path_lower for p in ("/login", "/auth", "/token", "/register", "/password", "/reset")):
            cats.append("authn")
        # URL params → SSRF
        if any(p in path_lower for p in ("url=", "redirect", "callback", "webhook")):
            cats.append("ssrf")
        # POST/PUT with likely body → mass assignment
        if method in ("POST", "PUT", "PATCH"):
            cats.append("mass_assignment")
        # Financial-looking → business logic
        if any(p in path_lower for p in ("order", "basket", "cart", "payment", "coupon",
                                          "wallet", "price", "amount", "balance", "deluxe")):
            cats.append("business_logic")
        # File paths → file attacks
        if any(p in path_lower for p in ("/upload", "/file", "/ftp", "multipart")):
            cats.append("file_attacks")
        # Everything with auth context → authz (default for most API endpoints)
        if any(p in path_lower for p in ("/api/", "/rest/", "/user", "/admin", "/profile")):
            cats.append("authz")
        return cats

    def _build_skill_block(self, skill_names: list) -> str:
        """Load skills by name, strip defensive content, return embeddable text."""
        loader = getattr(self._tool_registry, 'skill_loader', None)
        if not loader:
            return ""
        blocks = []
        for name in skill_names:
            skill = loader.load(name)
            if not skill or not skill.content:
                continue
            raw = self._strip_yaml_frontmatter(skill.content)
            offensive = self._strip_defensive_sections(raw)
            if offensive:
                blocks.append(f'<skill name="{name}">\n{offensive}\n</skill>')
                self._injected_skills.add(name)
        if not blocks:
            return ""
        return ("\n\n## EMBEDDED ATTACK SKILLS — use these payloads NOW:\n\n"
                + "\n\n".join(blocks))

    def _build_coverage_gap(self) -> str:
        """Return untested endpoints with per-endpoint attack instructions + embedded skills.

        ponytail: mirrors Vexor orchestrator pattern:
        1. Heuristic categorizes each endpoint (like _select_testers)
        2. Static skill map picks WSTG skills per category (like AGENT_SKILL_MAP)
        3. Skills for untested categories are embedded in the stitch
        http_tested doesn't count — only real attack techniques matter.
        """
        ctx = self.world
        if not ctx:
            return ""
        endpoints = [f.key for f in ctx.facts.values() if f.category == "endpoint"]
        if not endpoints:
            return ""

        tested = {}  # endpoint → set of tested attack categories
        for t in ctx.tested_techniques:
            ep, _, tech = t.rpartition(":")
            if ep and tech != "http_tested":
                tested.setdefault(ep, set()).add(tech)

        # For each endpoint: which categories should be tested but haven't been?
        ep_gaps = {}  # endpoint → list of untested categories
        for ep in endpoints:
            needed_cats = self._categorize_endpoint(ep)
            done = tested.get(ep, set())
            # ponytail: fuzzy match — "sqli" counts as "injection", "xss" counts too
            _ALIASES = {"sqli": "injection", "xss": "injection", "nosqli": "injection",
                        "ssti": "injection", "cmdi": "injection", "xxe": "injection",
                        "auth_bypass": "authn", "jwt": "authn",
                        "privilege_escalation": "authz", "broken_access": "authz"}
            normalized_done = set()
            for d in done:
                normalized_done.add(_ALIASES.get(d, d))
            missing = [c for c in needed_cats if c not in normalized_done]
            if missing:
                ep_gaps[ep] = missing

        if not ep_gaps:
            return "\n\nGood coverage so far. Use `skill action=\"suggest\"` to find missed attack chains."

        lines = [f"\n\n### ACTION REQUIRED — {len(ep_gaps)}/{len(endpoints)} ENDPOINTS UNTESTED"]
        lines.append("Call dispatch_testers for EACH endpoint below. Do NOT use http_request manually.")
        lines.append("")
        needed_skills = set()
        target = self._target or "target"
        for ep, missing_cats in list(ep_gaps.items())[:10]:
            # Parse method and path from "GET /path" style keys
            parts = ep.split(" ", 1)
            method = parts[0] if len(parts) == 2 else "GET"
            path   = parts[1] if len(parts) == 2 else ep
            cat_str = ", ".join(missing_cats)
            lines.append(f"  dispatch_testers raw_request=\"{method} {path} HTTP/1.1\\nHost: {target}\"  # needs: {cat_str}")
            for cat in missing_cats:
                needed_skills.update(self._skills_for_category(cat))
        if len(ep_gaps) > 10:
            lines.append(f"  ...and {len(ep_gaps) - 10} more — keep going after these")
        lines.append("")
        lines.append("DO NOT say 'exploitation complete' until this list is empty.")

        # Embed skills for needed categories (skip already-injected, cap at 3)
        fresh_skills = [s for s in needed_skills if s not in self._injected_skills]
        if not fresh_skills:
            # All injected at least once — reset so we re-inject the most needed
            self._injected_skills.clear()
            fresh_skills = list(needed_skills)
        skill_block = self._build_skill_block(fresh_skills[:3])
        if skill_block:
            log.info(f"[SKILL-INJECT] heuristic → embedded {fresh_skills[:3]} for {len(ep_gaps)} endpoints")
            lines.append(skill_block)
        else:
            log.info(f"[SKILL-INJECT] no skills loaded (wanted {fresh_skills[:3]})")

        return "\n".join(lines)

    # Search queries per phase — fed to _skills_for_category (same as exploit).
    _PHASE_SKILL_QUERIES = {
        "recon": ["reconnaissance", "information gathering", "fingerprinting", "enumeration"],
    }

    def _phase_prompt(self) -> str:
        if not self.world:
            return ""
        phase = self.world.current_phase
        return self._PHASE_PROMPTS.get(phase, "")

    def _engagement_constitutions(self) -> list:
        """Learned target-specific heuristics for the planner to apply."""
        if not (self._session and self._target):
            return []
        try:
            try:
                from .tools import _constitution_key
            except ImportError:
                from tools import _constitution_key
            return self._session.memory_read(_constitution_key(self._target)) or []
        except Exception:
            return []

    def _phase_skill_block(self) -> str:
        """Search skill_loader for phase-relevant skills, embed them."""
        if not self.world:
            return ""
        queries = self._PHASE_SKILL_QUERIES.get(self.world.current_phase, [])
        if not queries:
            return ""
        names = []
        for q in queries:
            names.extend(self._skills_for_category(q, limit=2))
        # dedupe, cap, skip already-injected
        fresh = list(dict.fromkeys(n for n in names if n not in self._injected_skills))
        if not fresh:
            return ""
        return self._build_skill_block(fresh[:4])
    
    def _summarize_params(self, tool_name: str, params: dict) -> str:
        """Get a concise summary of tool params for display."""
        if not params:
            return ""
        
        # Tool-specific param display
        if tool_name == "bash":
            cmd = params.get("command", "")
            return cmd[:60] + "..." if len(cmd) > 60 else cmd
        elif tool_name == "http_request":
            method = params.get("method", "GET")
            url = params.get("url", "")
            return f"{method} {url[:50]}"
        elif tool_name in ("browser_navigate", "webfetch"):
            return params.get("url", "")[:60]
        elif tool_name == "browser_click":
            return params.get("selector", "")[:40]
        elif tool_name == "browser_fill":
            sel = params.get("selector", "")[:20]
            val = params.get("value", "")[:15]
            return f"{sel} = '{val}...'" if len(params.get("value", "")) > 15 else f"{sel} = '{val}'"
        elif tool_name == "memory_read":
            return params.get("key", "")
        elif tool_name == "memory_write":
            return params.get("key", "")
        elif tool_name == "skill":
            action = params.get("action", "")
            name = params.get("name", params.get("query", ""))
            return f"{action} {name}"
        elif tool_name == "log_test_case":
            return f"{params.get('status', '')} - {params.get('name', '')[:30]}"
        elif tool_name == "log_potential_finding":
            return f"{params.get('type', '')} @ {params.get('source', '')[:30]}"
        elif tool_name == "report_vulnerability":
            return f"{params.get('severity', '')} - {params.get('title', '')[:30]}"
        elif tool_name == "think":
            obs = params.get("observation", "")
            return obs[:50] + "..." if len(obs) > 50 else obs
        else:
            # Generic: show first string param
            for k, v in params.items():
                if isinstance(v, str) and v:
                    return f"{k}={v[:40]}"
            return ""
    
    def _show_tool_output(self, tool_name: str, params: dict, result: any):
        """Show concise, useful output for each tool type."""
        if isinstance(result, dict):
            # Error handling
            if result.get("error"):
                cprint(("red", f"  ✗ {result['error'][:80]}"))
                return
            
            # Tool-specific output
            if tool_name == "bash":
                output = result.get("output", "")
                exit_code = result.get("exit_code", 0)
                status = ("green", "✓") if exit_code == 0 else ("red", f"✗ exit={exit_code}")
                cprint("  ", status)
                if output.strip():
                    lines = output.strip().split('\n')
                    for line in lines[:8]:
                        cprint(("dim", f"  │ {line[:70]}"))
                    if len(lines) > 8:
                        cprint(("dim", f"  │ ... ({len(lines) - 8} more lines)"))
            
            elif tool_name == "http_request":
                status = result.get("status_code", 0)
                if not isinstance(status, int):
                    status = 0
                size = result.get("content_length", len(result.get("body", "")))
                color = "green" if 200 <= status < 300 else "yellow" if 300 <= status < 400 else "red"
                cprint("  ", (color, f"✓ {status}"), f" ({size} bytes)")
            
            elif tool_name in ("browser_launch", "browser_navigate", "browser_auth"):
                status = result.get("status", "done")
                url = result.get("url", "")
                cprint(("green", f"  ✓ {status}"), f" {url[:50]}" if url else "")
            
            elif tool_name == "browser_content":
                title = result.get("title", "")[:40]
                elems = len(result.get("interactive_elements", []))
                cprint(("green", f"  ✓ "), f"'{title}' - {elems} interactive elements")
            
            elif tool_name == "browser_click":
                cprint(("green", "  ✓ clicked"))
            
            elif tool_name in ("memory_write", "memory_read", "memory_list"):
                if tool_name == "memory_list":
                    keys = result if isinstance(result, list) else result.get("keys", [])
                    cprint(("green", f"  ✓ {len(keys)} keys"))
                elif tool_name == "memory_read":
                    val = str(result)[:60]
                    cprint(("green", "  ✓ "), ("dim", val))
                else:
                    cprint(("green", "  ✓ saved"))
            
            elif tool_name == "log_test_case":
                stats = result.get("stats", {})
                if stats:
                    cprint(("green", f"  ✓ "), f"Tests: ✓{stats.get('pass',0)} ✗{stats.get('fail',0)} ○{stats.get('pending',0)}")
                else:
                    cprint(("green", "  ✓ logged"))
            
            elif tool_name == "log_potential_finding":
                pending = result.get("pending_review", "?")
                cprint(("yellow", f"  ⚠ logged"), f" ({pending} pending review)")
            
            elif tool_name == "report_vulnerability":
                cprint(("red", "  🚨 VULN FILED"))
            
            elif tool_name == "think":
                # Show brief thinking output
                hypothesis = result.get("hypothesis", "")[:60]
                if hypothesis:
                    cprint(("cyan", f"  💭 {hypothesis}"))
                else:
                    cprint(("green", "  ✓"))
            
            elif tool_name == "skill":
                action = params.get("action", "")
                if action == "search":
                    results = result.get("results", [])
                    cprint(("green", f"  ✓ {len(results)} skills found"))
                elif action == "load":
                    cprint(("green", "  ✓ loaded"))
                else:
                    cprint(("green", "  ✓"))
            
            else:
                # Generic success
                cprint(("green", "  ✓"))
        else:
            # Non-dict result
            cprint(("green", "  ✓ "), ("dim", str(result)[:60]))
    
    async def run(self):
        """Main async run loop."""
        os.system('clear' if os.name != 'nt' else 'cls')
        self.show_banner()
        
        # Initialize
        cprint(("dim", "Initializing..."))
        if self.llm:
            cprint(("green", "✓ LLM: "), self.llm.config.model_id)
        else:
            cprint(("yellow", "✗ LLM not connected"))
        
        # Load most recent session for this project, or create new if none exists
        if self.session_manager:
            # Try to find the most recent session for this project
            existing_sessions = list(self.session_manager.list_sessions(limit=1))
            if existing_sessions:
                # Load the most recent session
                self._session = self.session_manager.get_session(existing_sessions[0].id)
                if self._session:
                    self._update_tool_registry()
                    # Restore target from memory if available
                    try:
                        saved_target = self._session.memory_read("target")
                        if saved_target:
                            self._target = saved_target
                    except:
                        pass
                    cprint(("green", "✓ Loaded session: "), self._session.info.id[:16])
                    cprint(("dim", "  Title: "), self._session.info.title)
                    if self._target:
                        cprint(("dim", "  Target: "), self._target)
                    # Show memory keys count
                    try:
                        memory_keys = self._session.memory_list()
                        if memory_keys:
                            cprint(("dim", f"  Memory: {len(memory_keys)} keys loaded"))
                    except:
                        pass
                else:
                    # Failed to load, create new
                    self._session = self.session_manager.create_session(title="Interactive")
                    self._update_tool_registry()
                    cprint(("green", "✓ New session: "), self._session.info.id[:16])
            else:
                # No existing sessions, create new
                self._session = self.session_manager.create_session(title="Interactive")
                self._update_tool_registry()
                cprint(("green", "✓ New session: "), self._session.info.id[:16])
        
        # Auto-load engagement config if found in cwd
        for candidate in ["engagement.json", "engagement.yaml", ".vexor/engagement.yaml"]:
            if Path(candidate).exists():
                cprint(("dim", f"  Auto-loading engagement: {candidate}"))
                self._load_engagement(candidate)
                break
        
        self.show_status()
        
        # Create prompt session
        style = PTStyle.from_dict({
            'bottom-toolbar': 'bg:#333333 #aaaaaa',
        })
        
        self._prompt_session = PromptSession(
            history=self._history,
            style=style,
        )
        
        # Main loop — no patch_stdout so text is selectable/copyable
        while True:
            try:
                # Get input (non-blocking for agent output)
                user_input = await self._prompt_session.prompt_async(
                    self.get_prompt,
                    bottom_toolbar=self.get_toolbar,
                )
                
                # ponytail: support line continuation with trailing backslash
                while user_input and user_input.rstrip().endswith('\\'):
                    user_input = user_input.rstrip()[:-1]  # remove trailing \
                    continuation = await self._prompt_session.prompt_async('... ')
                    user_input += '\n' + continuation
                
                if user_input:
                    await self.handle_input(user_input)
                    
            except KeyboardInterrupt:
                if self._agent_running:
                    if self._agent_task:
                        self._agent_task.cancel()
                    cprint("")
                    cprint(("yellow", "Agent interrupted."))
                else:
                    cprint("")
                    cprint(("dim", "Use /quit to exit"))
            except EOFError:
                break
            except SystemExit:
                break


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="Vexor Async - AI Security Platform")
    parser.add_argument("--project", "-p", default="default", help="Project name")
    parser.add_argument("--tui", action="store_true", help="JSON-line mode for Ink TUI")
    
    args = parser.parse_args()
    
    app = AsyncVexor(project=args.project)

    if args.tui:
        asyncio.run(_run_tui_mode(app))
    else:
        try:
            asyncio.run(app.run())
        except KeyboardInterrupt:
            print("\nGoodbye!")


async def _run_tui_mode(app: "AsyncVexor"):
    """JSON-line bridge for the Ink TUI.

    Protocol (newline-delimited JSON on stdout):
      {"type":"log","segments":[{"style":"green","text":"..."}]}
      {"type":"state","running":bool,"target":"...","phase":"...","findings":[...],"tests":[...],"budget":{...},"cost":{...},"agents":[...],"constitutions":[...]}
      {"type":"error","message":"..."}

    stdin: one JSON line per command
      {"type":"input","text":"/target https://..."}
    """
    import sys
    import select

    def _emit(obj: dict):
        print(json.dumps(obj), flush=True)

    def _parts_to_segments(parts: tuple) -> list:
        segs = []
        for p in parts:
            if isinstance(p, tuple) and len(p) == 2:
                segs.append({"style": p[0], "text": str(p[1])})
            else:
                segs.append({"style": None, "text": str(p)})
        return segs

    # Wire cprint → JSON stdout
    def listener(parts: tuple):
        _emit({"type": "log", "segments": _parts_to_segments(parts), "ts": datetime.now().isoformat()})

    set_output_listener(listener)

    # Init session
    try:
        if app.session_manager:
            sessions = list(app.session_manager.list_sessions(limit=1))
            if sessions:
                app._session = app.session_manager.get_session(sessions[0].id)
            if not app._session:
                app._session = app.session_manager.create_session(title="TUI Session")
            app._update_tool_registry()
            saved = app._session.memory_read("target")
            if saved:
                app._target = saved
    except Exception as e:
        log.warning(f"Session init: {e}")

    _emit({"type": "log", "segments": [{"style": "green", "text": "Vexor ready."}], "ts": datetime.now().isoformat()})

    # State push every second
    async def push_state():
        while True:
            try:
                state = _build_state(app)
                _emit(state)
            except Exception as e:
                log.debug(f"State push error: {e}")
            await asyncio.sleep(1)

    state_task = asyncio.create_task(push_state())

    # stdin reader
    async def read_stdin():
        loop = asyncio.get_event_loop()
        reader = asyncio.StreamReader()
        protocol = asyncio.StreamReaderProtocol(reader)
        await loop.connect_read_pipe(lambda: protocol, sys.stdin)
        while True:
            try:
                line = await reader.readline()
                if not line:
                    break
                text = line.decode().strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    msg = {"type": "input", "text": text}
                if msg.get("type") == "input":
                    cmd = msg.get("text", "").strip()
                    if cmd:
                        await app.handle_input(cmd)
                elif msg.get("type") == "ping":
                    _emit({"type": "pong"})
            except Exception as e:
                log.debug(f"stdin read error: {e}")
                break

    try:
        await asyncio.gather(read_stdin(), push_state())
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        state_task.cancel()
        set_output_listener(None)


def _build_state(app: "AsyncVexor") -> dict:
    """Snapshot of all TUI-relevant state."""
    findings = []
    if app._finding_store:
        for f in app._finding_store.list_by_status():
            findings.append({
                "id": f.id,
                "title": f.title,
                "severity": f.severity_estimate,
                "endpoint": f.endpoint,
                "vector": f.attack_vector,
                "status": f.status.value,
                "created_at": f.created_at,
                "observable_difference": f.observable_difference,
                "operator_reviewed": bool(f.assessor_recommendation and f.assessor_recommendation.startswith("APPROVED:")),
            })

    tests = []
    if app._session:
        try:
            tests = app._session.memory_read("test_cases") or []
        except Exception:
            pass

    budget = app._budget.summary if app._budget else {}
    cost = app.llm.get_usage_stats() if app.llm else {}

    agents = [{"name": "main", "status": "running" if app._agent_running else "idle", "findings": 0}]
    reg = app._tool_registry
    orch = getattr(reg, "subagent_orchestrator", None) if reg else None
    if orch:
        for w in orch.get_status().values():
            agents.append({"name": w["name"], "status": w["status"], "findings": w["findings"]})

    constitutions = []
    if app._session and app._target:
        try:
            from .tools import _constitution_key
            constitutions = app._session.memory_read(_constitution_key(app._target)) or []
        except Exception:
            pass

    ctx = {}
    if app.world:
        sc = app.world
        ctx = {
            "target": sc.target,
            "phase": sc.current_phase,
            "facts_count": len(sc.facts),
            "techniques_tested": len(sc.tested_techniques),
            "failed_approaches": len(sc.failed_approaches),
            "completed_tasks": sc.completed_tasks[-10:],
        }

    return {
        "type": "state",
        "running": app._agent_running,
        "target": app._target or "",
        "phase": (app.world.current_phase if app.world else "recon"),
        "scope": list(app._scope_policy.allowed_hosts) if app._scope_policy else [],
        "engagement_configured": bool(app._scope_policy),
        "agents": agents,
        "budget": budget,
        "cost": cost,
        "findings": findings,
        "tests": tests,
        "context": ctx,
        "constitutions": constitutions,
        "session_title": app._session.info.title if app._session else "",
        "ts": datetime.now().isoformat(),
    }


if __name__ == "__main__":
    main()
