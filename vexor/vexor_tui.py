import asyncio
import threading
from pathlib import Path

from rich.text import Text
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Footer, Header, Input, Label, ListItem, ListView, RichLog, Static

from vexor.app_async import AsyncVexor, set_output_listener


class VexorTUI(App):
    TITLE = "Vexor Security Agent"
    CSS = """
    #main { height: 1fr; }
    .pane { height: 1fr; border: solid $accent; padding: 0 1; }
    #engagement { width: 24%; border-title-color: $success; }
    #activity { width: 52%; border-title-color: $accent; }
    #activity.idle { border-title-color: $success; }
    #evidence { width: 24%; border-title-color: $warning; }
    #finding-list { height: 1fr; }
    #receipt { height: 12; border: round $secondary; }
    #actions { height: 3; }
    #input-bar { dock: bottom; }
    #input-bar.idle { border: tall $success; }
    #input-bar.running { border: tall $warning; }
    Button { min-width: 10; margin-right: 1; }
    """

    def __init__(self):
        super().__init__()
        self.vexor = AsyncVexor(project="tui")
        self.selected_finding_id = None
        self._finding_snapshot = None
        self._last_running_state = None  # track to avoid redundant updates

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="main"):
            with Vertical(id="engagement", classes="pane"):
                yield Static(id="engagement-status")
                yield Static(id="agent-status")
            with Vertical(id="activity", classes="pane"):
                yield RichLog(id="event-log", highlight=True, markup=True, wrap=True)
            with Vertical(id="evidence", classes="pane"):
                yield ListView(id="finding-list")
                yield Static("Select a finding to inspect evidence.", id="receipt")
                with Horizontal(id="actions"):
                    yield Button("Dismiss", id="dismiss", variant="warning")
                    yield Button("Stop", id="stop", variant="error")
        yield Input(placeholder="Command or steering message…", id="input-bar")
        yield Footer()

    async def on_mount(self):
        self.query_one("#engagement").border_title = "ENGAGEMENT"
        self.query_one("#activity").border_title = "LIVE EXECUTION"
        self.query_one("#evidence").border_title = "FINDINGS & EVIDENCE"
        set_output_listener(self._receive_output)
        await self._init_vexor()
        self.set_interval(1, self.refresh_state)
        inp = self.query_one("#input-bar", Input)
        inp.placeholder = "Command or message — type /help for commands…"
        inp.set_class(True, "idle")
        self.query_one("#activity").add_class("idle")
        self.query_one("#activity").border_title = "LIVE EXECUTION  [ready]"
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
        finding = self.vexor._finding_store.get(self.selected_finding_id)
        receipts = self.vexor._receipt_store
        baseline = receipts.get(finding.baseline_receipt_id) if receipts else None
        test = receipts.get(finding.test_receipt_id) if receipts else None
        body = (test.response_body if test else finding.test_excerpt)[:1200]
        self.query_one("#receipt", Static).update(
            f"{finding.status.value.upper()} · {finding.severity_estimate.upper()}\n"
            f"{finding.endpoint}\n\n{finding.observable_difference}\n\n"
            f"Baseline: {finding.baseline_receipt_id} ({baseline.status if baseline else 'expired'})\n"
            f"Test: {finding.test_receipt_id} ({test.status if test else 'expired'})\n\n{body}"
        )

    def refresh_state(self):
        self._refresh_engagement()
        self._refresh_agents()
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

    def _refresh_engagement(self):
        scope = self.vexor._scope_policy
        budget = self.vexor._budget.summary if self.vexor._budget else None
        hosts = "\n".join(f"• {host}" for host in scope.allowed_hosts) if scope else "No scope loaded"
        budget_text = "No budget loaded"
        if budget:
            budget_text = (
                f"HTTP {budget['http_requests']}/{budget['max_http_requests']}\n"
                f"Turns {budget['agent_turns']} + {budget['subagent_turns']}\n"
                f"Workers {budget['active_subagents']}/{budget['max_parallel_tasks']}\n"
                f"Time {int(budget['elapsed_seconds'])}/{budget['max_duration_seconds']}s"
            )
        self.query_one("#engagement-status", Static).update(f"[bold]SCOPE[/bold]\n{hosts}\n\n[bold]BUDGET[/bold]\n{budget_text}")

    def _refresh_agents(self):
        registry = self.vexor._tool_registry
        orchestrator = registry.subagent_orchestrator if registry else None
        workers = orchestrator.get_status().values() if orchestrator else ()
        lines = [f"[bold]MAIN AGENT[/bold] {'RUNNING' if self.vexor._agent_running else 'IDLE'}", "", "[bold]SUB-AGENTS[/bold]"]
        lines.extend(f"• {worker['name']}: {worker['status']} ({worker['findings']} findings)" for worker in workers)
        if not orchestrator:
            lines.append("None active")
        self.query_one("#agent-status", Static).update("\n".join(lines))

    def _refresh_findings(self):
        store = self.vexor._finding_store
        findings = store.list_by_status() if store else []
        snapshot = tuple((f.id, f.status.value, f.title) for f in findings)
        if snapshot == self._finding_snapshot:
            return
        self._finding_snapshot = snapshot
        view = self.query_one("#finding-list", ListView)
        view.clear()
        for finding in findings:
            label = f"[{finding.status.value}] {finding.severity_estimate}: {finding.title}"
            view.append(ListItem(Label(label), id=finding.id))


if __name__ == "__main__":
    VexorTUI().run()
