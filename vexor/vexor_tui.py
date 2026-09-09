import os
import threading
from pathlib import Path

from rich.text import Text
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Footer, Header, Input, Label, ListItem, ListView, RichLog, Static

from vexor.app_async import AsyncVexor, set_output_listener


def _esc(text: str) -> str:
    """Escape Rich markup brackets in user content."""
    return str(text).replace("[", r"\[").replace("]", r"\]")


def _has_llm_auth() -> bool:
    """Check if any Bedrock/AWS auth method is available."""
    if os.environ.get("AWS_BEARER_TOKEN_BEDROCK") or os.environ.get("BEDROCK_API"):
        return True
    try:
        import boto3
        boto3.Session().get_credentials()
        return True
    except Exception:
        return False


class VexorTUI(App):
    TITLE = "Vexor Security Agent"
    CSS = """
    #main { height: 1fr; }
    #activity { width: 70%; height: 1fr; border: solid $accent; padding: 0 1; }
    #activity.idle { border-title-color: $success; }
    #sidebar { width: 30%; height: 1fr; }
    .panel { border: solid $accent; padding: 0 1; }
    #status-panel { height: auto; border-title-color: $success; }
    #cost-panel { height: auto; border-title-color: $warning; }
    #tests-panel { height: auto; max-height: 40%; overflow-y: auto; border-title-color: $accent; }
    #findings-panel { height: 1fr; border-title-color: $error; }
    #finding-list { height: 1fr; }
    #receipt { height: 10; border: round $secondary; overflow-y: auto; }
    #actions { height: 3; }
    #input-bar { dock: bottom; }
    #input-bar.idle { border: tall $success; }
    #input-bar.running { border: tall $warning; }
    Button { min-width: 9; margin-right: 1; }
    """

    def __init__(self):
        super().__init__()
        self.vexor = AsyncVexor(project="tui")
        self.selected_finding_id = None
        self._finding_snapshot = None
        self._last_running_state = None
        self._last_orchestrator = None  # sticky — survives after run ends
        self._awaiting_token = False

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="main"):
            with Vertical(id="activity", classes="pane"):
                yield RichLog(id="event-log", highlight=True, markup=True, wrap=True)
            with Vertical(id="sidebar"):
                with Vertical(id="status-panel", classes="panel"):
                    yield Static(id="status-text")
                with Vertical(id="cost-panel", classes="panel"):
                    yield Static("No LLM calls yet.", id="cost-text")
                with Vertical(id="tests-panel", classes="panel"):
                    yield Static("No tests yet.", id="tests-text")
                with Vertical(id="findings-panel", classes="panel"):
                    yield ListView(id="finding-list")
                    yield Static("", id="receipt")
                    with Horizontal(id="actions"):
                        yield Button("Dismiss", id="dismiss", variant="warning")
                        yield Button("Stop", id="stop", variant="error")
        yield Input(placeholder="Command or message — type /help for commands…", id="input-bar")
        yield Footer()

    async def on_mount(self):
        self.query_one("#activity").border_title = "LIVE EXECUTION  [ready]"
        self.query_one("#activity").add_class("idle")
        self.query_one("#status-panel").border_title = "STATUS"
        self.query_one("#cost-panel").border_title = "COST"
        self.query_one("#tests-panel").border_title = "TESTS"
        self.query_one("#findings-panel").border_title = "FINDINGS"
        inp = self.query_one("#input-bar", Input)
        inp.set_class(True, "idle")
        set_output_listener(self._receive_output)

        if not _has_llm_auth():
            self._awaiting_token = True
            self._write_event((("yellow", "No Bedrock credentials found."),))
            self._write_event((("dim", "Paste your AWS_BEARER_TOKEN_BEDROCK below to continue,"),))
            self._write_event((("dim", "or set AWS_PROFILE / boto3 creds and restart."),))
            inp.placeholder = "Paste Bedrock token here…"
            inp.password = True
            inp.focus()
            return

        await self._init_vexor()
        self.set_interval(1, self.refresh_state)
        inp.focus()

    def on_unmount(self):
        set_output_listener(None)

    async def _init_vexor(self):
        v = self.vexor
        if v.session_manager:
            sessions = list(v.session_manager.list_sessions(limit=1))
            v._session = v.session_manager.get_session(sessions[0].id) if sessions else None
            if not v._session:
                v._session = v.session_manager.create_session(title="Interactive")
            v._update_tool_registry()
            saved_target = v._session.memory_read("target")
            if saved_target:
                v._target = saved_target
        for candidate in ("engagement.json", "engagement.yaml", ".vexor/engagement.yaml"):
            if Path(candidate).exists():
                v._load_engagement(candidate)
                break
        self._write_event((("green", "Ready."),))

    def _receive_output(self, parts):
        if threading.current_thread() is threading.main_thread():
            self._write_event(parts)
        else:
            self.call_from_thread(self._write_event, parts)

    def _write_event(self, parts):
        styles = {"dim": "dim", "bold": "bold", "gray": "dim"}
        text = Text()
        for part in parts:
            if isinstance(part, tuple):
                text.append(str(part[1]), style=styles.get(part[0], part[0]))
            else:
                text.append(str(part))
        self.query_one("#event-log", RichLog).write(text)

    async def on_input_submitted(self, event: Input.Submitted):
        command = event.value.strip()
        event.input.value = ""
        if not command:
            return

        # Token entry flow
        if self._awaiting_token:
            os.environ["AWS_BEARER_TOKEN_BEDROCK"] = command
            self._awaiting_token = False
            inp = self.query_one("#input-bar", Input)
            inp.password = False
            inp.placeholder = "Command or message — type /help for commands…"
            self._write_event((("green", "Token set."),))
            # ponytail: reinit LLM so it picks up the new env var
            self.vexor._llm = None
            await self._init_vexor()
            self.set_interval(1, self.refresh_state)
            return

        # /token command — switch to token entry mode mid-session
        if command == "/token":
            self._awaiting_token = True
            inp = self.query_one("#input-bar", Input)
            inp.password = True
            inp.placeholder = "Paste Bedrock token here…"
            self._write_event((("dim", "Paste new Bedrock token below…"),))
            return

        self._write_event((("bold", f"> {command}"),))
        await self.vexor.handle_input(command)

    async def on_button_pressed(self, event: Button.Pressed):
        if event.button.id == "stop":
            await self.vexor.handle_input("/stop")
        elif event.button.id == "dismiss":
            if not self.selected_finding_id:
                self.notify("Select a finding first.", severity="warning")
            else:
                await self.vexor.handle_input(f"/dismiss {self.selected_finding_id}")

    def on_list_view_selected(self, event: ListView.Selected):
        self.selected_finding_id = event.item.id
        store = self.vexor._finding_store
        if not store:
            return
        finding = store.get(self.selected_finding_id)
        if not finding:
            return
        receipts = self.vexor._receipt_store
        baseline = receipts.get(finding.baseline_receipt_id) if receipts else None
        test_r = receipts.get(finding.test_receipt_id) if receipts else None
        body = (test_r.response_body if test_r else finding.test_excerpt)[:600]
        self.query_one("#receipt", Static).update(
            f"[bold]{finding.status.value.upper()} · {finding.severity_estimate.upper()}[/bold]\n"
            f"{_esc(finding.endpoint)}\n{_esc(finding.observable_difference)}\n\n{_esc(body)}"
        )

    # ── refresh cycle ─────────────────────────────────────────────────────────

    def refresh_state(self):
        self._refresh_status()
        self._refresh_cost()
        self._refresh_tests()
        self._refresh_findings()
        self._refresh_input_state()

    def _refresh_input_state(self):
        running = self.vexor._agent_running
        if running == self._last_running_state:
            return
        self._last_running_state = running
        inp = self.query_one("#input-bar", Input)
        activity = self.query_one("#activity")
        if running:
            inp.placeholder = "Agent running — type to steer, /stop to halt…"
            inp.set_class(True, "running")
            inp.set_class(False, "idle")
            activity.border_title = "LIVE EXECUTION  [running]"
            activity.remove_class("idle")
        else:
            inp.placeholder = "Command or message — type /help for commands…"
            inp.set_class(True, "idle")
            inp.set_class(False, "running")
            activity.border_title = "LIVE EXECUTION  [ready]"
            activity.add_class("idle")
            self._write_event((("green", "— ready —"),))

    def _refresh_status(self):
        v = self.vexor
        # Scope
        scope = v._scope_policy
        hosts = "\n".join(f"  {_esc(h)}" for h in scope.allowed_hosts) if scope else "  none"
        target = _esc(v._target) if v._target else "not set"
        phase = (v._structured_context.current_phase if v._structured_context else "—") or "—"

        # Agent + subagents
        reg = v._tool_registry
        orch = (reg.subagent_orchestrator if reg else None) or self._last_orchestrator
        if reg and reg.subagent_orchestrator:
            self._last_orchestrator = reg.subagent_orchestrator
        main_state = "RUNNING" if v._agent_running else "idle"
        agent_lines = [f"  main  {main_state}"]
        if orch:
            for w in orch.get_status().values():
                icon = "▶" if w["status"] == "running" else ("✓" if w["status"] == "completed" else "✗")
                agent_lines.append(f"  {icon} {w['name'][:18]}  {w['findings']}f")

        lines = (
            f"[bold]TARGET[/bold]  {target}\n"
            f"[bold]PHASE[/bold]   {phase}\n"
            f"[bold]SCOPE[/bold]\n{hosts}\n\n"
            f"[bold]AGENTS[/bold]\n" + "\n".join(agent_lines)
        )
        self.query_one("#status-text", Static).update(lines)

    def _refresh_cost(self):
        llm = self.vexor.llm
        if not llm:
            return
        s = llm.get_usage_stats()
        cost = s["total_cost_usd"]
        tok_in = s["total_input_tokens"]
        tok_out = s["total_output_tokens"]
        c_read = s.get("cache_read_tokens", 0)
        c_write = s.get("cache_write_tokens", 0)
        calls = s["call_count"]
        model = s["model_id"].split(".")[-1][:24]
        cache_line = f"  cache  {c_read:,}r / {c_write:,}w\n" if c_read or c_write else ""
        # Session cumulative (persisted across runs)
        session_line = ""
        try:
            import json
            sess = self.vexor._session
            raw = sess.memory_read("_session_cost") if sess else None
            if raw:
                sc = json.loads(raw) if isinstance(raw, str) else raw
                session_total = sc.get("total_cost_usd", 0)
                if session_total:
                    session_line = f"\n[dim]session  ${session_total + cost:.4f}[/dim]"
        except Exception:
            pass
        self.query_one("#cost-text", Static).update(
            f"[bold green]${cost:.4f}[/bold green]{session_line}\n"
            f"  in  {tok_in:,}\n"
            f"  out {tok_out:,}\n"
            f"{cache_line}"
            f"  calls {calls}\n"
            f"  {model}"
        )

    def _refresh_tests(self):
        sess = self.vexor._session
        if not sess:
            return
        cases = sess.memory_read("test_cases") or []
        if not cases:
            return
        # ponytail: tick/cross/grey dot, no words needed
        _ico = {"pass": "[green]✓[/green]", "fail": "[red]✗[/red]",
                "running": "[yellow]●[/yellow]", "pending": "[dim]○[/dim]",
                "skipped": "[dim]–[/dim]"}
        total = len(cases)
        passed = sum(1 for t in cases if t.get("status") == "pass")
        failed = sum(1 for t in cases if t.get("status") == "fail")
        pending = total - passed - failed
        lines = [f"[green]✓{passed}[/green]  [red]✗{failed}[/red]  [dim]○{pending}[/dim]  ({total})"]
        for tc in cases[-15:]:
            s = _ico.get(tc.get("status", "pending"), "[dim]?[/dim]")
            name = _esc(tc.get("name", "?")[:50])
            lines.append(f"  {s} {name}")
        self.query_one("#tests-text", Static).update("\n".join(lines))

    def _refresh_findings(self):
        store = self.vexor._finding_store
        findings = store.list_by_status() if store else []
        snapshot = tuple((f.id, f.status.value) for f in findings)
        if snapshot == self._finding_snapshot:
            return
        self._finding_snapshot = snapshot
        
        view = self.query_one("#finding-list", ListView)
        
        # ponytail: get current widget IDs to avoid duplicates
        existing_ids = {child.id for child in view.children}
        new_ids = {f.id for f in findings}
        
        # Remove widgets that are no longer in findings
        for child in list(view.children):
            if child.id not in new_ids:
                child.remove()
        
        # Add new findings (skip if already exists)
        sev_icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "⚪"}
        for f in findings:
            if f.id in existing_ids:
                continue  # already mounted
            icon = sev_icon.get(f.severity_estimate, "•")
            title = _esc(f.title[:28])
            if f.status.value == "dismissed":
                label = f"{icon} [dim]{title}[/dim]"
            else:
                label = f"{icon} {title}"
            view.mount(ListItem(Label(label, markup=True), id=f.id))


if __name__ == "__main__":
    VexorTUI().run()
