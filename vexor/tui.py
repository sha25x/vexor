#!/usr/bin/env python3
"""
Vexor TUI - Modern Terminal User Interface for Security Testing

A clean, intuitive interface built with Rich library for professional
penetration testing workflows.
"""

import os
import sys
import json
import argparse
from pathlib import Path
from datetime import datetime
from typing import Optional, List, Dict, Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.layout import Layout
from rich.text import Text
from rich.style import Style
from rich.prompt import Prompt, Confirm
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.syntax import Syntax
from rich.markdown import Markdown
from rich.tree import Tree
from rich import box

# Add parent to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from vexor.session import Session, SessionManager
from vexor.skill_loader import SkillLoader


# ============================================================================
# Configuration
# ============================================================================

DEFAULT_PALACE_PATH = Path.home() / ".***REMOVED***" / "vexor-pentest"
DEFAULT_SKILL_PATH = Path(__file__).parent.parent / ".vexor-skills" / "skill"

# Color scheme - Professional security tool aesthetic
COLORS = {
    'primary': 'cyan',
    'secondary': 'blue',
    'success': 'green',
    'warning': 'yellow', 
    'danger': 'red',
    'critical': 'bold red',
    'high': 'red',
    'medium': 'yellow',
    'low': 'green',
    'info': 'blue',
    'muted': 'dim white',
}


# ============================================================================
# TUI Application
# ============================================================================

class VexorTUI:
    """
    Vexor Terminal User Interface.
    
    Features:
    - Clean, modern design with Rich
    - Intuitive command structure
    - Real-time progress feedback
    - Color-coded severity levels
    - Professional reporting
    """
    
    def __init__(self, palace_path: Path = None, skill_path: Path = None, project: str = "default"):
        self.console = Console()
        self.palace_path = palace_path or DEFAULT_PALACE_PATH
        self.skill_path = skill_path or DEFAULT_SKILL_PATH
        self.project = project
        
        # Components (lazy loaded)
        self._manager: Optional[SessionManager] = None
        self._session: Optional[Session] = None
        self._skill_loader: Optional[SkillLoader] = None
        self._agent = None
        self._llm = None
        
    # ========================================================================
    # Properties
    # ========================================================================
    
    @property
    def manager(self) -> SessionManager:
        if self._manager is None:
            self._manager = SessionManager(self.palace_path, project=self.project)
        return self._manager
    
    @property
    def skill_loader(self) -> Optional[SkillLoader]:
        if self._skill_loader is None and self.skill_path.exists():
            self._skill_loader = SkillLoader(self.skill_path)
            self._skill_loader.build_index()
        return self._skill_loader
    
    # ========================================================================
    # Display Components
    # ========================================================================
    
    def show_banner(self):
        """Display the Vexor banner."""
        banner = """
[bold cyan]██╗   ██╗███████╗██╗  ██╗ ██████╗ ██████╗ [/]
[bold cyan]██║   ██║██╔════╝╚██╗██╔╝██╔═══██╗██╔══██╗[/]
[bold cyan]██║   ██║█████╗   ╚███╔╝ ██║   ██║██████╔╝[/]
[bold cyan]╚██╗ ██╔╝██╔══╝   ██╔██╗ ██║   ██║██╔══██╗[/]
[bold cyan] ╚████╔╝ ███████╗██╔╝ ██╗╚██████╔╝██║  ██║[/]
[bold cyan]  ╚═══╝  ╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝[/]
        """
        self.console.print(banner)
        self.console.print("[dim]AI-Powered Security Testing Platform[/]", justify="center")
        self.console.print()
    
    def show_status_bar(self):
        """Display system status."""
        table = Table(show_header=False, box=None, padding=(0, 2))
        table.add_column(style="dim")
        table.add_column()
        
        # LLM Status
        llm_status = "[green]●[/] Connected" if self._llm else "[red]●[/] Not Connected"
        table.add_row("LLM", llm_status)
        
        # Session
        if self._session:
            table.add_row("Session", f"[cyan]{self._session.info.id[:16]}...[/]")
        else:
            table.add_row("Session", "[dim]None[/]")
        
        # Skills
        if self.skill_loader:
            stats = self.skill_loader.get_stats()
            table.add_row("Skills", f"[green]{stats['total_skills']:,}[/] indexed")
        else:
            table.add_row("Skills", "[dim]Not loaded[/]")
        
        panel = Panel(table, title="[bold]Status[/]", border_style="dim", box=box.ROUNDED)
        self.console.print(panel)
    
    def show_help(self):
        """Display help menu."""
        help_table = Table(show_header=True, header_style="bold cyan", box=box.SIMPLE)
        help_table.add_column("Command", style="green")
        help_table.add_column("Description")
        help_table.add_column("Example", style="dim")
        
        commands = [
            ("test <file>", "Analyze HTTP request from file", "test request.txt"),
            ("analyze", "Enter request interactively", "analyze"),
            ("cred <name> <header>", "Add authentication credential", "cred admin Auth:Bearer xyz"),
            ("vulns", "List discovered vulnerabilities", "vulns"),
            ("vuln <id>", "Show vulnerability details", "vuln vuln_001"),
            ("skills <query>", "Search security knowledge", "skills sql injection"),
            ("skill <name>", "Load specific skill", "skill wstg-inpv-05"),
            ("context", "Show session context", "context"),
            ("objects", "List discovered objects", "objects"),
            ("functions", "List discovered endpoints", "functions"),
            ("export [file]", "Export findings to JSON", "export report.json"),
            ("sessions", "List all sessions", "sessions"),
            ("load <id>", "Load existing session", "load session_123"),
            ("new [title]", "Create new session", "new API Assessment"),
            ("usage", "Show LLM usage stats", "usage"),
            ("clear", "Clear screen", "clear"),
            ("help", "Show this help", "help"),
            ("quit", "Exit Vexor", "quit"),
        ]
        
        for cmd, desc, example in commands:
            help_table.add_row(cmd, desc, example)
        
        panel = Panel(help_table, title="[bold]Commands[/]", border_style="cyan", box=box.ROUNDED)
        self.console.print(panel)
    
    def show_vulnerabilities(self, severity_filter: str = None):
        """Display vulnerabilities in a formatted table."""
        if not self._session:
            self.console.print("[yellow]No active session. Use 'new' to create one.[/]")
            return
        
        vulns = self._session.get_vulnerabilities(severity=severity_filter)
        
        if not vulns:
            self.console.print("[dim]No vulnerabilities found.[/]")
            return
        
        table = Table(
            title=f"[bold]Vulnerabilities ({len(vulns)})[/]",
            show_header=True,
            header_style="bold",
            box=box.ROUNDED,
            border_style="dim"
        )
        table.add_column("Severity", width=10)
        table.add_column("Title", max_width=40)
        table.add_column("Endpoint", max_width=30)
        table.add_column("CWE", width=10)
        table.add_column("ID", style="dim", width=12)
        
        for v in vulns:
            sev_style = COLORS.get(v.severity, 'white')
            sev_badge = f"[{sev_style}]{v.severity.upper()}[/]"
            
            table.add_row(
                sev_badge,
                v.title[:40],
                (v.endpoint or "N/A")[:30],
                v.cwe_id or "-",
                v.id[:12]
            )
        
        self.console.print(table)
    
    def show_vulnerability_detail(self, vuln_id: str):
        """Show detailed vulnerability information."""
        if not self._session:
            self.console.print("[yellow]No active session.[/]")
            return
        
        vuln = self._session.get_vulnerability_detail(vuln_id)
        if not vuln:
            # Try partial match
            for v in self._session.vulnerabilities.values():
                if v.id.startswith(vuln_id) or vuln_id in v.id:
                    vuln = v
                    break
        
        if not vuln:
            self.console.print(f"[red]Vulnerability not found: {vuln_id}[/]")
            return
        
        sev_style = COLORS.get(vuln.severity, 'white')
        
        # Header
        self.console.print()
        self.console.print(Panel(
            f"[bold]{vuln.title}[/]",
            subtitle=f"[{sev_style}]{vuln.severity.upper()}[/]",
            border_style=sev_style
        ))
        
        # Details grid
        grid = Table(show_header=False, box=None, padding=(0, 2))
        grid.add_column(style="dim", width=18)
        grid.add_column()
        
        grid.add_row("ID", vuln.id)
        grid.add_row("Endpoint", vuln.endpoint or "N/A")
        grid.add_row("Attack Vector", vuln.attack_vector or "N/A")
        grid.add_row("CWE", vuln.cwe_id or "N/A")
        
        self.console.print(grid)
        self.console.print()
        
        # Description
        if vuln.description:
            self.console.print(Panel(
                vuln.description,
                title="[bold]Description[/]",
                border_style="dim"
            ))
        
        # Steps to Reproduce
        if vuln.steps_to_reproduce:
            self.console.print(Panel(
                vuln.steps_to_reproduce,
                title="[bold]Steps to Reproduce[/]",
                border_style="dim"
            ))
        
        # PoC
        if vuln.poc:
            self.console.print(Panel(
                Syntax(vuln.poc, "bash", theme="monokai"),
                title="[bold]Proof of Concept[/]",
                border_style="yellow"
            ))
        
        # Recommendation
        if vuln.recommendation:
            self.console.print(Panel(
                vuln.recommendation,
                title="[bold]Recommendation[/]",
                border_style="green"
            ))
    
    def show_sessions(self):
        """List available sessions."""
        sessions = list(self.manager.list_sessions(limit=20))
        
        if not sessions:
            self.console.print("[dim]No sessions found. Use 'new' to create one.[/]")
            return
        
        table = Table(
            title="[bold]Sessions[/]",
            show_header=True,
            header_style="bold",
            box=box.ROUNDED,
            border_style="dim"
        )
        table.add_column("Status", width=8)
        table.add_column("ID", width=20)
        table.add_column("Title", max_width=35)
        table.add_column("Updated", width=18)
        
        for info in sessions:
            status = "[green]●[/]" if not info.time_archived else "[dim]○[/]"
            updated = datetime.fromtimestamp(info.time_updated / 1000).strftime("%Y-%m-%d %H:%M")
            
            table.add_row(
                status,
                info.id[:20],
                (info.title or "Untitled")[:35],
                updated
            )
        
        self.console.print(table)
    
    def show_skills_search(self, query: str, limit: int = 10):
        """Search and display skills."""
        if not self.skill_loader:
            self.console.print("[yellow]Skills not loaded. Check skill directory.[/]")
            return
        
        skills = self.skill_loader.search(query, limit=limit)
        
        if not skills:
            self.console.print(f"[dim]No skills found for '{query}'[/]")
            return
        
        table = Table(
            title=f"[bold]Skills matching '{query}'[/]",
            show_header=True,
            header_style="bold",
            box=box.SIMPLE
        )
        table.add_column("Type", width=12, style="cyan")
        table.add_column("Name", width=20)
        table.add_column("Description", max_width=50)
        
        for s in skills:
            table.add_row(
                s.skill_type,
                s.name,
                (s.description or "")[:50] + "..." if len(s.description or "") > 50 else s.description
            )
        
        self.console.print(table)
    
    def show_skill_content(self, skill_name: str):
        """Display skill content."""
        if not self.skill_loader:
            self.console.print("[yellow]Skills not loaded.[/]")
            return
        
        skill = self.skill_loader.load(skill_name)
        if not skill:
            self.console.print(f"[red]Skill not found: {skill_name}[/]")
            return
        
        # Render as markdown
        self.console.print(Panel(
            Markdown(skill.content[:4000]),
            title=f"[bold]{skill.name}[/]",
            subtitle=skill.skill_type,
            border_style="cyan"
        ))
    
    def show_context(self):
        """Show session context."""
        if not self._session:
            self.console.print("[yellow]No active session.[/]")
            return
        
        ctx = self._session.get_context_for_agent()
        self.console.print(Panel(
            ctx or "[dim]No context gathered yet.[/]",
            title="[bold]Session Context[/]",
            border_style="dim"
        ))
    
    def show_objects(self):
        """List discovered objects."""
        if not self._session or not self._session.objects:
            self.console.print("[dim]No objects discovered yet.[/]")
            return
        
        tree = Tree("[bold]Discovered Objects[/]")
        for obj in self._session.objects.values():
            branch = tree.add(f"[cyan]{obj.name}[/]")
            if obj.fields:
                fields_str = ", ".join(obj.fields[:5])
                if len(obj.fields) > 5:
                    fields_str += f" (+{len(obj.fields) - 5} more)"
                branch.add(f"[dim]Fields:[/] {fields_str}")
            if obj.sensitive_fields:
                branch.add(f"[yellow]Sensitive:[/] {', '.join(obj.sensitive_fields)}")
        
        self.console.print(tree)
    
    def show_functions(self):
        """List discovered functions/endpoints."""
        if not self._session or not self._session.functions:
            self.console.print("[dim]No functions discovered yet.[/]")
            return
        
        table = Table(
            title="[bold]Discovered Endpoints[/]",
            show_header=True,
            header_style="bold",
            box=box.SIMPLE
        )
        table.add_column("Action", width=8)
        table.add_column("Method", width=8)
        table.add_column("Endpoint")
        
        for func in self._session.functions.values():
            action_style = {
                'create': 'green',
                'read': 'blue', 
                'update': 'yellow',
                'delete': 'red'
            }.get(func.action_type, 'white')
            
            table.add_row(
                f"[{action_style}]{func.action_type.upper()}[/]",
                func.method,
                func.endpoint
            )
        
        self.console.print(table)
    
    def show_usage(self):
        """Show LLM usage statistics."""
        if not self._agent:
            self.console.print("[yellow]Agent not initialized.[/]")
            return
        
        usage = self._agent.get_usage_stats()
        
        table = Table(
            title="[bold]LLM Usage[/]",
            show_header=False,
            box=box.ROUNDED,
            border_style="dim"
        )
        table.add_column(style="dim", width=18)
        table.add_column(justify="right")
        
        table.add_row("Model", usage['model_id'])
        table.add_row("API Calls", str(usage['call_count']))
        table.add_row("Input Tokens", f"{usage['total_input_tokens']:,}")
        table.add_row("Output Tokens", f"{usage['total_output_tokens']:,}")
        table.add_row("Total Tokens", f"{usage['total_tokens']:,}")
        table.add_row("Estimated Cost", f"${usage['total_cost_usd']:.4f}")
        
        self.console.print(table)
    
    # ========================================================================
    # Actions
    # ========================================================================
    
    def initialize_llm(self) -> bool:
        """Initialize LLM connection."""
        try:
            from vexor.llm import BedrockLLM
            self._llm = BedrockLLM()
            return True
        except Exception as e:
            self.console.print(f"[yellow]LLM initialization failed: {e}[/]")
            return False
    
    def create_session(self, title: str = None) -> Session:
        """Create a new session."""
        title = title or f"Assessment {datetime.now().strftime('%Y-%m-%d %H:%M')}"
        self._session = self.manager.create_session(title=title)
        
        # Initialize agent if LLM available
        if self._llm:
            try:
                from vexor.agents import PentestAgent
                self._agent = PentestAgent(self._session, skill_loader=self.skill_loader)
            except Exception as e:
                self.console.print(f"[yellow]Agent init warning: {e}[/]")
        
        return self._session
    
    def load_session(self, session_id: str) -> Optional[Session]:
        """Load an existing session."""
        # Try exact match first
        session = self.manager.get_session(session_id)
        
        # Try partial match
        if not session:
            for info in self.manager.list_sessions(limit=100):
                if info.id.startswith(session_id) or session_id in info.id:
                    session = self.manager.get_session(info.id)
                    break
        
        if session:
            self._session = session
            if self._llm:
                try:
                    from vexor.agents import PentestAgent
                    self._agent = PentestAgent(self._session, skill_loader=self.skill_loader)
                except Exception:
                    pass
            return session
        
        return None
    
    def process_request_file(self, filepath: str):
        """Process an HTTP request from file."""
        path = Path(filepath)
        if not path.exists():
            self.console.print(f"[red]File not found: {filepath}[/]")
            return
        
        if not self._session:
            self.create_session(title=f"Test: {path.name}")
        
        if not self._agent:
            self.console.print("[yellow]Agent not available. Check LLM configuration.[/]")
            return
        
        with open(path) as f:
            raw_request = f.read()
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=self.console
        ) as progress:
            task = progress.add_task("[cyan]Analyzing request...", total=None)
            
            try:
                result = self._agent.process_request(raw_request)
                progress.update(task, description="[green]Analysis complete!")
            except Exception as e:
                progress.update(task, description=f"[red]Error: {e}")
                return
        
        # Display results
        self.console.print()
        
        testers = result.get('testers_run', [])
        if testers:
            self.console.print(f"[dim]Testers dispatched:[/] {', '.join(t['tester'] for t in testers)}")
        
        vulns = result.get('vulnerabilities_found', [])
        if vulns:
            self.console.print()
            self.console.print(f"[bold red]Found {len(vulns)} vulnerabilities![/]")
            for v in vulns:
                sev_style = COLORS.get(v.get('severity', 'info'), 'white')
                self.console.print(f"  [{sev_style}]●[/] {v.get('title', 'Unknown')}")
        else:
            self.console.print("[green]No vulnerabilities detected in this request.[/]")
    
    def process_interactive_request(self):
        """Enter request interactively."""
        self.console.print("[dim]Enter HTTP request (empty line to finish):[/]")
        lines = []
        while True:
            try:
                line = input()
                if line == "":
                    break
                lines.append(line)
            except EOFError:
                break
        
        if not lines:
            self.console.print("[yellow]No request entered.[/]")
            return
        
        # Save to temp file and process
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            f.write("\n".join(lines))
            temp_path = f.name
        
        try:
            self.process_request_file(temp_path)
        finally:
            os.unlink(temp_path)
    
    def add_credential(self, label: str, header_str: str):
        """Add a credential."""
        if not self._session:
            self.create_session()
        
        if ':' not in header_str:
            self.console.print("[red]Invalid format. Use: cred <name> HeaderName:value[/]")
            return
        
        key, val = header_str.split(':', 1)
        cred = self._session.add_credential({
            'label': label,
            'headers': {key.strip(): val.strip()}
        })
        self.console.print(f"[green]Credential added:[/] {cred['id']} ({label})")
    
    def export_findings(self, filename: str = None):
        """Export findings to JSON."""
        if not self._session:
            self.console.print("[yellow]No active session.[/]")
            return
        
        filename = filename or f"vexor-{self._session.info.id[:8]}-{datetime.now().strftime('%Y%m%d')}.json"
        
        export_data = {
            "tool": "Vexor Security Platform",
            "version": "1.0.0",
            "session_id": self._session.info.id,
            "title": self._session.info.title,
            "exported_at": datetime.now().isoformat(),
            "summary": {
                "credentials": len(self._session.credentials),
                "objects_discovered": len(self._session.objects),
                "endpoints_discovered": len(self._session.functions),
                "vulnerabilities": len(self._session.vulnerabilities),
            },
            "vulnerabilities": [
                {
                    "id": v.id,
                    "severity": v.severity,
                    "title": v.title,
                    "endpoint": v.endpoint,
                    "attack_vector": v.attack_vector,
                    "cwe_id": v.cwe_id,
                    "description": v.description,
                    "steps_to_reproduce": v.steps_to_reproduce,
                    "poc": v.poc,
                    "recommendation": v.recommendation,
                    "status": v.status,
                }
                for v in self._session.get_vulnerabilities()
            ],
        }
        
        with open(filename, 'w') as f:
            json.dump(export_data, f, indent=2)
        
        self.console.print(f"[green]Exported to:[/] {filename}")
    
    # ========================================================================
    # Main Loop
    # ========================================================================
    
    def run(self, session_id: str = None, title: str = None):
        """Run the interactive TUI."""
        self.console.clear()
        self.show_banner()
        
        # Initialize LLM
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=self.console
        ) as progress:
            task = progress.add_task("[cyan]Initializing...", total=None)
            
            llm_ok = self.initialize_llm()
            if llm_ok:
                progress.update(task, description=f"[green]LLM: {self._llm.config.model_id}[/]")
            else:
                progress.update(task, description="[yellow]LLM: Not available[/]")
        
        # Load skills
        if self.skill_loader:
            stats = self.skill_loader.get_stats()
            self.console.print(f"[dim]Skills:[/] {stats['total_skills']:,} indexed")
        
        # Load or create session
        if session_id:
            session = self.load_session(session_id)
            if session:
                self.console.print(f"[dim]Session:[/] {session.info.title}")
            else:
                self.console.print(f"[yellow]Session not found: {session_id}[/]")
                self.create_session(title=title)
        elif title:
            self.create_session(title=title)
        
        self.console.print()
        self.console.print("[dim]Type 'help' for commands, 'quit' to exit[/]")
        self.console.print()
        
        # Main loop
        while True:
            try:
                cmd = Prompt.ask("[bold cyan]vexor[/]")
                self.handle_command(cmd.strip())
            except KeyboardInterrupt:
                self.console.print("\n[dim]Use 'quit' to exit[/]")
            except EOFError:
                break
    
    def handle_command(self, cmd: str):
        """Handle a command."""
        if not cmd:
            return
        
        parts = cmd.split(maxsplit=1)
        command = parts[0].lower()
        args = parts[1] if len(parts) > 1 else ""
        
        # Exit
        if command in ['quit', 'exit', 'q']:
            self.console.print("[dim]Goodbye![/]")
            raise SystemExit(0)
        
        # Help
        elif command == 'help':
            self.show_help()
        
        # Clear
        elif command == 'clear':
            self.console.clear()
            self.show_banner()
        
        # Test request file
        elif command == 'test':
            if not args:
                self.console.print("[yellow]Usage: test <request_file>[/]")
            else:
                self.process_request_file(args)
        
        # Interactive analyze
        elif command == 'analyze':
            self.process_interactive_request()
        
        # Add credential
        elif command == 'cred':
            parts = args.split(maxsplit=1)
            if len(parts) < 2:
                self.console.print("[yellow]Usage: cred <name> Header:value[/]")
            else:
                self.add_credential(parts[0], parts[1])
        
        # List vulnerabilities
        elif command == 'vulns':
            self.show_vulnerabilities(severity_filter=args if args else None)
        
        # Show vulnerability detail
        elif command == 'vuln':
            if not args:
                self.console.print("[yellow]Usage: vuln <id>[/]")
            else:
                self.show_vulnerability_detail(args)
        
        # Search skills
        elif command == 'skills':
            if not args:
                self.console.print("[yellow]Usage: skills <query>[/]")
            else:
                self.show_skills_search(args)
        
        # Load skill
        elif command == 'skill':
            if not args:
                self.console.print("[yellow]Usage: skill <name>[/]")
            else:
                self.show_skill_content(args)
        
        # Show context
        elif command == 'context':
            self.show_context()
        
        # List objects
        elif command == 'objects':
            self.show_objects()
        
        # List functions
        elif command == 'functions':
            self.show_functions()
        
        # Export
        elif command == 'export':
            self.export_findings(args if args else None)
        
        # List sessions
        elif command == 'sessions':
            self.show_sessions()
        
        # Load session
        elif command == 'load':
            if not args:
                self.console.print("[yellow]Usage: load <session_id>[/]")
            else:
                session = self.load_session(args)
                if session:
                    self.console.print(f"[green]Loaded:[/] {session.info.title}")
                else:
                    self.console.print(f"[red]Session not found: {args}[/]")
        
        # New session
        elif command == 'new':
            session = self.create_session(title=args if args else None)
            self.console.print(f"[green]Created:[/] {session.info.id}")
        
        # Usage stats
        elif command == 'usage':
            self.show_usage()
        
        # Status
        elif command == 'status':
            self.show_status_bar()
        
        # Unknown
        else:
            self.console.print(f"[yellow]Unknown command: {command}[/]")
            self.console.print("[dim]Type 'help' for available commands[/]")


# ============================================================================
# CLI Entry Point
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Vexor - AI Security Testing Platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--session", "-s", help="Resume session ID")
    parser.add_argument("--title", "-t", help="New session title")
    parser.add_argument("--palace", help="***REMOVED*** storage path")
    parser.add_argument("--skills", help="Skills directory path")
    parser.add_argument("--project", "-p", default="default", help="Project name")
    
    # Subcommands for non-interactive use
    subparsers = parser.add_subparsers(dest="command")
    
    # Request processing
    req_parser = subparsers.add_parser("test", help="Test HTTP request file")
    req_parser.add_argument("file", help="Request file path")
    
    # Skills search
    skills_parser = subparsers.add_parser("skills", help="Search skills")
    skills_parser.add_argument("query", help="Search query")
    
    # Sessions list
    subparsers.add_parser("sessions", help="List sessions")
    
    args = parser.parse_args()
    
    # Build paths
    palace_path = Path(args.palace) if args.palace else DEFAULT_PALACE_PATH
    skill_path = Path(args.skills) if args.skills else DEFAULT_SKILL_PATH
    
    # Create TUI
    tui = VexorTUI(
        palace_path=palace_path,
        skill_path=skill_path,
        project=args.project
    )
    
    # Handle subcommands
    if args.command == "test":
        tui.initialize_llm()
        tui.create_session(title=f"Test: {Path(args.file).name}")
        tui.process_request_file(args.file)
        tui.show_usage()
    
    elif args.command == "skills":
        tui.show_skills_search(args.query, limit=20)
    
    elif args.command == "sessions":
        tui.show_sessions()
    
    else:
        # Interactive mode
        tui.run(session_id=args.session, title=args.title)


if __name__ == "__main__":
    main()
