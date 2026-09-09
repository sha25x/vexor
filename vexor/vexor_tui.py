import os
import asyncio
from pathlib import Path
from datetime import datetime
import json

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical, Container
from textual.widgets import Header, Footer, RichLog, Input, Static, Label
from textual.reactive import reactive

from vexor.app_async import AsyncVexor
import vexor.app_async
import vexor.subagent

class VexorTUI(App):
    CSS = """
    Screen {
        layout: vertical;
    }
    #main-container {
        layout: horizontal;
        height: 1fr;
    }
    .pane {
        width: 1fr;
        height: 1fr;
        border: solid $accent;
        padding: 0 1;
    }
    #left-pane {
        width: 25%;
        border-title-color: $success;
    }
    #center-pane {
        width: 50%;
        border-title-color: $accent;
    }
    #right-pane {
        width: 25%;
        border-title-color: $warning;
    }
    #input-bar {
        dock: bottom;
    }
    """

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(id="main-container"):
            with Vertical(id="left-pane", classes="pane"):
                yield Static("Loading Scope...", id="scope-status")
                yield Static("\nLoading Tasks...", id="tasks-status")
            with Vertical(id="center-pane", classes="pane"):
                yield RichLog(id="main-log", highlight=True, markup=True, wrap=True)
            with Vertical(id="right-pane", classes="pane"):
                yield Static("Loading Context...", id="context-status")
                yield RichLog(id="findings-log", highlight=True, markup=True)
        yield Input(placeholder="Enter command (e.g. /target example.com, /pentest) or chat...", id="input-bar")
        yield Footer()

    async def on_mount(self):
        self.query_one("#left-pane").border_title = "SCOPE & TASKS"
        self.query_one("#center-pane").border_title = "AGENT STREAM"
        self.query_one("#right-pane").border_title = "FINDINGS & CONTEXT"
        
        self.vexor = AsyncVexor(project="tui")
        
        # Monkey-patch cprint to write to the RichLog
        def tui_cprint(*parts):
            text = ""
            for p in parts:
                if isinstance(p, tuple):
                    style, msg = p
                    # Map simple styles to rich tags
                    style_map = {'dim': 'dim', 'bold': 'bold'}
                    color = style_map.get(style, style)
                    text += f"[{color}]{msg}[/{color}]"
                else:
                    text += str(p)
            # Route to center pane
            try:
                self.call_from_thread(self.query_one("#main-log").write, text)
            except:
                pass
                
        vexor.app_async.cprint = tui_cprint
        vexor.subagent.cprint = tui_cprint
        
        # Run initialization (lifted from AsyncVexor.run)
        await self._init_vexor()
        
        # Start periodic UI updates
        self.set_interval(1.0, self.update_ui)
        self.query_one("#input-bar").focus()

    async def _init_vexor(self):
        v = self.vexor
        main_log = self.query_one("#main-log")
        
        # Session loading
        if v.session_manager:
            existing = list(v.session_manager.list_sessions(limit=1))
            if existing:
                v._session = v.session_manager.get_session(existing[0].id)
                if v._session:
                    v._update_tool_registry()
                    try:
                        saved_target = v._session.memory_read("target")
                        if saved_target:
                            v._target = saved_target
                    except:
                        pass
            if not v._session:
                v._session = v.session_manager.create_session(title="Interactive")
                v._update_tool_registry()

        # Engagement config
        for candidate in ["engagement.json", "engagement.yaml", ".vexor/engagement.yaml"]:
            if Path(candidate).exists():
                v._load_engagement(candidate)
                break
                
        main_log.write("[green]✓ Initialization complete.[/green] Ready for commands.")

    async def on_input_submitted(self, message: Input.Submitted):
        cmd = message.value
        message.input.value = ""
        self.query_one("#main-log").write(f"\n[bold white]> {cmd}[/bold white]")
        # Run handle_input in background task so UI stays responsive
        asyncio.create_task(self.vexor.handle_input(cmd))

    def update_ui(self):
        # Update Scope & Tasks (Left Pane)
        scope_text = "[bold cyan]SCOPE POLICY[/bold cyan]\n"
        if hasattr(self.vexor, '_tool_registry') and self.vexor._tool_registry and self.vexor._tool_registry.scope_policy:
            scope_text += "\n".join(f"✓ {h}" for h in self.vexor._tool_registry.scope_policy.allowed_hosts) or "None defined"
        else:
            scope_text += "No scope loaded."
            
        budget_text = "\n\n[bold cyan]BUDGET[/bold cyan]\n"
        if hasattr(self.vexor, '_budget') and self.vexor._budget:
            b = self.vexor._budget
            budget_text += f"Reqs: {b.http_requests_made} / {b.max_http_requests}\n"
            budget_text += f"Time: {int(b.elapsed_time.total_seconds())}s / {int(b.max_duration.total_seconds())}s\n"
            budget_text += f"Tokens: {b.tokens_used} / {b.max_tokens}"
        else:
            budget_text += "No budget limits."
            
        self.query_one("#scope-status").update(scope_text + budget_text)
        
        # Update Context & Findings (Right Pane)
        ctx = self.vexor._structured_context
        if ctx:
            eps = [f.key for f in ctx.facts.values() if f.category == "endpoint"]
            ctx_text = f"[bold cyan]DISCOVERED ENDPOINTS ({len(eps)})[/bold cyan]\n"
            for ep in eps[:10]:
                ctx_text += f"- {ep.split()[-1]}\n"
            if len(eps) > 10:
                ctx_text += f"...and {len(eps)-10} more\n"
            self.query_one("#context-status").update(ctx_text)
            
            # Findings
            if hasattr(self.vexor, '_tool_registry') and self.vexor._tool_registry and self.vexor._tool_registry.finding_store:
                vulns = self.vexor._tool_registry.finding_store._findings.values()
                f_log = self.query_one("#findings-log")
                f_log.clear()
                f_log.write("[bold red]CONFIRMED VULNERABILITIES[/bold red]")
                for v in vulns:
                    if v.status.value == "confirmed":
                        f_log.write(f"[red]🚨 {v.severity.upper()}:[/red] {v.title}\n  {v.endpoint}")
        
if __name__ == "__main__":
    app = VexorTUI()
    app.run()