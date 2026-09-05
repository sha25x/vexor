#!/usr/bin/env python3
"""
Vexor - AI-Powered Security Analysis Platform

Unified CLI combining:
- Rich TUI for modern terminal experience
- Full SAST/***REMOVED*** integration
- NLP Pentest pipeline with hierarchical agents
- ***REMOVED*** command interface

Usage:
    vexor                    # Start interactive session
    vexor --help             # Show help
"""

import os
import sys
import json
import logging
import warnings
from pathlib import Path
from datetime import datetime
from typing import Optional, List, Dict, Any, Callable
from dataclasses import dataclass, field

# Suppress warnings
warnings.filterwarnings("ignore", message=".*Python 3.9.*")
warnings.filterwarnings("ignore", message=".*Boto3.*")

# Rich imports
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.layout import Layout
from rich.text import Text
from rich.style import Style
from rich.prompt import Prompt
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.syntax import Syntax
from rich.markdown import Markdown
from rich.tree import Tree
from rich import box

# Setup logging
LOG_DIR = Path.home() / ".vexor" / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = LOG_DIR / f"vexor_{datetime.now().strftime('%Y%m%d')}.log"

logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[logging.FileHandler(LOG_FILE)]
)
log = logging.getLogger("vexor")

# Load .env
try:
    from dotenv import load_dotenv
    env_path = Path(__file__).parent.parent / ".env"
    if env_path.exists():
        load_dotenv(env_path)
except:
    pass

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent))


# ============================================================================
# Configuration
# ============================================================================

@dataclass
class VexorConfig:
    """Vexor configuration."""
    palace_path: Path = field(default_factory=lambda: Path.home() / ".***REMOVED***" / "vexor")
    skill_path: Path = field(default_factory=lambda: Path(__file__).parent.parent / ".vexor-skills" / "skill")
    project: str = "default"
    model: str = "us.anthropic.claude-opus-4-8"
    
    @classmethod
    def from_env(cls) -> "VexorConfig":
        return cls(
            model=os.environ.get("VEXOR_MODEL", "us.anthropic.claude-opus-4-8"),
            project=os.environ.get("VEXOR_PROJECT", "default"),
        )


# ============================================================================
# Color Theme
# ============================================================================

class Theme:
    """Vexor color theme."""
    PRIMARY = "cyan"
    SECONDARY = "blue"
    SUCCESS = "green"
    WARNING = "yellow"
    DANGER = "red"
    MUTED = "dim white"
    
    # Severity colors
    CRITICAL = "bold red"
    HIGH = "red"
    MEDIUM = "yellow"
    LOW = "green"
    INFO = "blue"
    
    @classmethod
    def severity_style(cls, severity: str) -> str:
        return {
            'critical': cls.CRITICAL,
            'high': cls.HIGH,
            'medium': cls.MEDIUM,
            'low': cls.LOW,
            'info': cls.INFO,
        }.get(severity.lower(), 'white')


# ============================================================================
# Command Registry
# ============================================================================

@dataclass
class Command:
    """Command definition."""
    name: str
    aliases: List[str]
    description: str
    usage: str
    handler: Callable
    category: str = "General"


class CommandRegistry:
    """Registry of available commands."""
    
    def __init__(self):
        self.commands: Dict[str, Command] = {}
        self.aliases: Dict[str, str] = {}
    
    def register(self, cmd: Command):
        """Register a command."""
        self.commands[cmd.name] = cmd
        for alias in cmd.aliases:
            self.aliases[alias] = cmd.name
    
    def get(self, name: str) -> Optional[Command]:
        """Get command by name or alias."""
        if name in self.commands:
            return self.commands[name]
        if name in self.aliases:
            return self.commands[self.aliases[name]]
        return None
    
    def all(self) -> List[Command]:
        """Get all commands."""
        return list(self.commands.values())
    
    def by_category(self) -> Dict[str, List[Command]]:
        """Get commands grouped by category."""
        categories: Dict[str, List[Command]] = {}
        for cmd in self.commands.values():
            if cmd.category not in categories:
                categories[cmd.category] = []
            categories[cmd.category].append(cmd)
        return categories


# ============================================================================
# Vexor Application
# ============================================================================

class VexorApp:
    """
    Unified Vexor Application.
    
    Combines:
    - Rich TUI interface
    - SAST/***REMOVED*** analysis
    - NLP Pentest pipeline
    - ***REMOVED*** commands
    """
    
    VERSION = "2.0.0"
    
    def __init__(self, config: VexorConfig = None):
        self.config = config or VexorConfig.from_env()
        self.console = Console()
        self.commands = CommandRegistry()
        
        # State
        self._session = None
        self._session_manager = None
        self._skill_loader = None
        self._llm = None
        self._agent = None
        self._code_index = None
        self._***REMOVED*** = None
        self._findings: List[Dict] = []
        self._curl_session: Dict[str, Any] = {}
        self._target_url: Optional[str] = None
        
        # Register commands
        self._register_commands()
    
    # ========================================================================
    # Properties (Lazy Loading)
    # ========================================================================
    
    @property
    def session_manager(self):
        if self._session_manager is None:
            try:
                from session import SessionManager
                self._session_manager = SessionManager(
                    self.config.palace_path, 
                    project=self.config.project
                )
            except Exception as e:
                log.error(f"Failed to init session manager: {e}")
        return self._session_manager
    
    @property
    def skill_loader(self):
        if self._skill_loader is None:
            try:
                from skill_loader import SkillLoader
                if self.config.skill_path.exists():
                    self._skill_loader = SkillLoader(self.config.skill_path)
                    self._skill_loader.build_index()
            except Exception as e:
                log.error(f"Failed to init skill loader: {e}")
        return self._skill_loader
    
    @property 
    def llm(self):
        if self._llm is None:
            try:
                from llm import BedrockLLM
                self._llm = BedrockLLM()
            except Exception as e:
                log.error(f"Failed to init LLM: {e}")
        return self._llm
    
    @property
    def ***REMOVED***(self):
        if self._***REMOVED*** is None:
            try:
                from ***REMOVED*** import ***REMOVED***
                self._***REMOVED*** = ***REMOVED***()
            except Exception as e:
                log.debug(f"***REMOVED*** not available: {e}")
        return self._***REMOVED***
    
    @property
    def code_index(self):
        if self._code_index is None:
            try:
                from code_index import CodeIndex
                self._code_index = CodeIndex(Path.cwd())
            except Exception as e:
                log.debug(f"Code index not available: {e}")
        return self._code_index
    
    # ========================================================================
    # Command Registration
    # ========================================================================
    
    def _register_commands(self):
        """Register all commands."""
        
        # Session commands
        self.commands.register(Command(
            name="session",
            aliases=["s"],
            description="Show current session info",
            usage="/session",
            handler=self.cmd_session,
            category="Session"
        ))
        
        self.commands.register(Command(
            name="sessions",
            aliases=["ls"],
            description="List all sessions",
            usage="/sessions",
            handler=self.cmd_sessions,
            category="Session"
        ))
        
        self.commands.register(Command(
            name="new",
            aliases=["n"],
            description="Create new session",
            usage="/new [title]",
            handler=self.cmd_new_session,
            category="Session"
        ))
        
        self.commands.register(Command(
            name="load",
            aliases=[],
            description="Load existing session",
            usage="/load <session_id>",
            handler=self.cmd_load_session,
            category="Session"
        ))
        
        # Web/Pentest commands
        self.commands.register(Command(
            name="curl",
            aliases=["c"],
            description="Capture curl command for testing",
            usage="/curl <curl command>",
            handler=self.cmd_curl,
            category="Pentest"
        ))
        
        self.commands.register(Command(
            name="cred",
            aliases=["credential"],
            description="Add credential",
            usage="/cred <label> <Header:value>",
            handler=self.cmd_cred,
            category="Pentest"
        ))
        
        self.commands.register(Command(
            name="test",
            aliases=["t"],
            description="Test HTTP request from file",
            usage="/test <file>",
            handler=self.cmd_test,
            category="Pentest"
        ))
        
        self.commands.register(Command(
            name="pentest",
            aliases=["pt"],
            description="Run full pentest on captured session",
            usage="/pentest",
            handler=self.cmd_pentest,
            category="Pentest"
        ))
        
        self.commands.register(Command(
            name="target",
            aliases=[],
            description="Set target URL",
            usage="/target <url>",
            handler=self.cmd_target,
            category="Pentest"
        ))
        
        # Context commands
        self.commands.register(Command(
            name="context",
            aliases=["ctx"],
            description="Show web context (endpoints, roles, credentials, objects)",
            usage="/context [section]",
            handler=self.cmd_context,
            category="Context"
        ))
        
        self.commands.register(Command(
            name="endpoints",
            aliases=["ep"],
            description="List discovered endpoints",
            usage="/endpoints",
            handler=self.cmd_endpoints,
            category="Context"
        ))
        
        self.commands.register(Command(
            name="objects",
            aliases=["obj"],
            description="List discovered objects",
            usage="/objects",
            handler=self.cmd_objects,
            category="Context"
        ))
        
        self.commands.register(Command(
            name="functions",
            aliases=["fn"],
            description="List discovered functions",
            usage="/functions",
            handler=self.cmd_functions,
            category="Context"
        ))
        
        # Vulnerability commands
        self.commands.register(Command(
            name="vulns",
            aliases=["v", "vulnerabilities"],
            description="List vulnerabilities",
            usage="/vulns [severity]",
            handler=self.cmd_vulns,
            category="Vulnerabilities"
        ))
        
        self.commands.register(Command(
            name="vuln",
            aliases=[],
            description="Show vulnerability details",
            usage="/vuln <id>",
            handler=self.cmd_vuln_detail,
            category="Vulnerabilities"
        ))
        
        self.commands.register(Command(
            name="findings",
            aliases=["f"],
            description="List SAST findings",
            usage="/findings [severity]",
            handler=self.cmd_findings,
            category="Vulnerabilities"
        ))
        
        # SAST/Analysis commands
        self.commands.register(Command(
            name="scan",
            aliases=[],
            description="Run ***REMOVED*** SAST scan",
            usage="/scan [path]",
            handler=self.cmd_scan,
            category="Analysis"
        ))
        
        self.commands.register(Command(
            name="analyze",
            aliases=["a"],
            description="Analyze code with AI",
            usage="/analyze [path]",
            handler=self.cmd_analyze,
            category="Analysis"
        ))
        
        self.commands.register(Command(
            name="tree",
            aliases=[],
            description="Show file tree",
            usage="/tree [path]",
            handler=self.cmd_tree,
            category="Analysis"
        ))
        
        self.commands.register(Command(
            name="read",
            aliases=["r"],
            description="Read file contents",
            usage="/read <path>",
            handler=self.cmd_read,
            category="Analysis"
        ))
        
        self.commands.register(Command(
            name="search",
            aliases=["grep"],
            description="Search code",
            usage="/search <pattern>",
            handler=self.cmd_search,
            category="Analysis"
        ))
        
        # Skills commands
        self.commands.register(Command(
            name="skills",
            aliases=["sk"],
            description="Search security skills",
            usage="/skills <query>",
            handler=self.cmd_skills,
            category="Skills"
        ))
        
        self.commands.register(Command(
            name="skill",
            aliases=[],
            description="Load and display skill",
            usage="/skill <name>",
            handler=self.cmd_skill,
            category="Skills"
        ))
        
        # Export/Report commands
        self.commands.register(Command(
            name="export",
            aliases=["e"],
            description="Export findings to JSON",
            usage="/export [filename]",
            handler=self.cmd_export,
            category="Report"
        ))
        
        self.commands.register(Command(
            name="report",
            aliases=[],
            description="Generate markdown report",
            usage="/report [filename]",
            handler=self.cmd_report,
            category="Report"
        ))
        
        # Utility commands
        self.commands.register(Command(
            name="help",
            aliases=["h", "?"],
            description="Show help",
            usage="/help [command]",
            handler=self.cmd_help,
            category="Utility"
        ))
        
        self.commands.register(Command(
            name="usage",
            aliases=["cost"],
            description="Show LLM usage stats",
            usage="/usage",
            handler=self.cmd_usage,
            category="Utility"
        ))
        
        self.commands.register(Command(
            name="clear",
            aliases=["cls"],
            description="Clear screen",
            usage="/clear",
            handler=self.cmd_clear,
            category="Utility"
        ))
        
        self.commands.register(Command(
            name="quit",
            aliases=["q", "exit"],
            description="Exit Vexor",
            usage="/quit",
            handler=self.cmd_quit,
            category="Utility"
        ))
    
    # ========================================================================
    # Display Methods
    # ========================================================================
    
    def show_banner(self):
        """Display Vexor banner."""
        banner = """
[bold cyan]██╗   ██╗███████╗██╗  ██╗ ██████╗ ██████╗ [/]
[bold cyan]██║   ██║██╔════╝╚██╗██╔╝██╔═══██╗██╔══██╗[/]
[bold cyan]██║   ██║█████╗   ╚███╔╝ ██║   ██║██████╔╝[/]
[bold cyan]╚██╗ ██╔╝██╔══╝   ██╔██╗ ██║   ██║██╔══██╗[/]
[bold cyan] ╚████╔╝ ███████╗██╔╝ ██╗╚██████╔╝██║  ██║[/]
[bold cyan]  ╚═══╝  ╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝[/]
"""
        self.console.print(banner)
        self.console.print(f"[dim]AI-Powered Security Analysis Platform v{self.VERSION}[/]", justify="center")
        self.console.print()
    
    def show_status(self):
        """Display current status."""
        table = Table(show_header=False, box=None, padding=(0, 2))
        table.add_column(style="dim", width=12)
        table.add_column()
        
        # Model
        if self.llm:
            table.add_row("model", f"[green]●[/] {self.llm.config.model_id}")
        else:
            table.add_row("model", "[red]●[/] not connected")
        
        # Session
        if self._session:
            table.add_row("session", f"[cyan]{self._session.info.id[:20]}[/]")
        else:
            table.add_row("session", "[dim]none (/new to create)[/]")
        
        # Skills
        if self.skill_loader:
            stats = self.skill_loader.get_stats()
            table.add_row("skills", f"[green]{stats['total_skills']:,}[/] loaded")
        else:
            table.add_row("skills", "[dim]not loaded[/]")
        
        # Findings
        vuln_count = len(self._session.vulnerabilities) if self._session else 0
        finding_count = len(self._findings)
        if vuln_count or finding_count:
            table.add_row("findings", f"[yellow]{vuln_count + finding_count}[/] loaded")
        else:
            table.add_row("findings", "[dim]0[/]")
        
        # Curl session
        if self._curl_session.get('headers') or self._curl_session.get('url'):
            table.add_row("curl", f"[green]●[/] captured")
        else:
            table.add_row("curl", "[dim]○[/] not captured (/curl to set)")
        
        self.console.print(Panel(table, border_style="dim", box=box.ROUNDED))
        self.console.print(f"[dim]logs → {LOG_FILE}[/]")
        self.console.print()
        self.console.print("[dim]type /help for commands, or just ask a question[/]")
        self.console.print()
    
    def show_help_full(self):
        """Display full help."""
        categories = self.commands.by_category()
        
        for category, cmds in categories.items():
            table = Table(
                show_header=False,
                box=box.SIMPLE,
                padding=(0, 1),
                title=f"[bold]{category}[/]",
                title_justify="left"
            )
            table.add_column(style="green", width=20)
            table.add_column(style="dim", width=15)
            table.add_column()
            
            for cmd in sorted(cmds, key=lambda x: x.name):
                aliases = f"({', '.join(cmd.aliases)})" if cmd.aliases else ""
                table.add_row(cmd.usage, aliases, cmd.description)
            
            self.console.print(table)
            self.console.print()
    
    # ========================================================================
    # Session Commands
    # ========================================================================
    
    def cmd_session(self, args: str = ""):
        """Show current session."""
        if not self._session:
            self.console.print("[yellow]No active session. Use /new to create one.[/]")
            return
        
        info = self._session.info
        
        table = Table(show_header=False, box=box.ROUNDED, border_style="dim")
        table.add_column(style="dim", width=15)
        table.add_column()
        
        table.add_row("ID", info.id)
        table.add_row("Title", info.title or "Untitled")
        table.add_row("Created", datetime.fromtimestamp(info.time_created/1000).strftime("%Y-%m-%d %H:%M"))
        table.add_row("Credentials", str(len(self._session.credentials)))
        table.add_row("Objects", str(len(self._session.objects)))
        table.add_row("Functions", str(len(self._session.functions)))
        table.add_row("Vulnerabilities", str(len(self._session.vulnerabilities)))
        
        self.console.print(Panel(table, title="[bold]Session[/]"))
    
    def cmd_sessions(self, args: str = ""):
        """List sessions."""
        if not self.session_manager:
            self.console.print("[red]Session manager not available[/]")
            return
        
        sessions = list(self.session_manager.list_sessions(limit=20))
        
        if not sessions:
            self.console.print("[dim]No sessions found. Use /new to create one.[/]")
            return
        
        table = Table(
            title="[bold]Sessions[/]",
            show_header=True,
            header_style="bold",
            box=box.ROUNDED,
            border_style="dim"
        )
        table.add_column("", width=3)
        table.add_column("ID", width=24)
        table.add_column("Title", max_width=30)
        table.add_column("Updated", width=16)
        
        for info in sessions:
            is_current = self._session and self._session.info.id == info.id
            marker = "[green]●[/]" if is_current else "[dim]○[/]"
            updated = datetime.fromtimestamp(info.time_updated/1000).strftime("%Y-%m-%d %H:%M")
            
            table.add_row(
                marker,
                info.id[:24],
                (info.title or "Untitled")[:30],
                updated
            )
        
        self.console.print(table)
    
    def cmd_new_session(self, args: str = ""):
        """Create new session."""
        title = args.strip() or f"Session {datetime.now().strftime('%Y-%m-%d %H:%M')}"
        
        if self.session_manager:
            self._session = self.session_manager.create_session(title=title)
            
            # Initialize agent
            if self.llm:
                try:
                    from agents import PentestAgent
                    self._agent = PentestAgent(self._session, skill_loader=self.skill_loader)
                except Exception as e:
                    log.error(f"Agent init error: {e}")
            
            self.console.print(f"[green]Created session:[/] {self._session.info.id}")
        else:
            self.console.print("[red]Session manager not available[/]")
    
    def cmd_load_session(self, args: str = ""):
        """Load existing session."""
        if not args.strip():
            self.console.print("[yellow]Usage: /load <session_id>[/]")
            return
        
        session_id = args.strip()
        
        if self.session_manager:
            # Try exact match
            session = self.session_manager.get_session(session_id)
            
            # Try partial match
            if not session:
                for info in self.session_manager.list_sessions(limit=100):
                    if info.id.startswith(session_id) or session_id in info.id:
                        session = self.session_manager.get_session(info.id)
                        break
            
            if session:
                self._session = session
                
                # Reinitialize agent
                if self.llm:
                    try:
                        from agents import PentestAgent
                        self._agent = PentestAgent(self._session, skill_loader=self.skill_loader)
                    except Exception:
                        pass
                
                self.console.print(f"[green]Loaded:[/] {session.info.title}")
            else:
                self.console.print(f"[red]Session not found: {session_id}[/]")
        else:
            self.console.print("[red]Session manager not available[/]")
    
    # ========================================================================
    # Pentest Commands
    # ========================================================================
    
    def cmd_curl(self, args: str = ""):
        """Parse and capture curl command."""
        if not args.strip():
            self.console.print("[yellow]Usage: /curl <curl command with auth headers>[/]")
            self.console.print('[dim]Example: /curl -X GET "https://api.example.com/users" -H "Authorization: Bearer xxx"[/]')
            return
        
        curl_cmd = args.strip()
        parsed = self._parse_curl(curl_cmd)
        
        if parsed:
            self._curl_session = parsed
            
            # Also add as credential to session
            if self._session and parsed.get('headers'):
                for key, val in parsed['headers'].items():
                    if key.lower() in ['authorization', 'cookie', 'x-api-key']:
                        self._session.add_credential({
                            'label': f'curl-{key.lower()}',
                            'headers': {key: val}
                        })
            
            self.console.print("[green]Captured curl session:[/]")
            table = Table(show_header=False, box=None)
            table.add_column(style="dim", width=12)
            table.add_column()
            
            table.add_row("URL", parsed.get('url', 'N/A'))
            table.add_row("Method", parsed.get('method', 'GET'))
            if parsed.get('headers'):
                for k, v in list(parsed['headers'].items())[:3]:
                    val_display = v[:40] + "..." if len(v) > 40 else v
                    table.add_row(k, val_display)
            
            self.console.print(table)
        else:
            self.console.print("[red]Failed to parse curl command[/]")
    
    def _parse_curl(self, curl_cmd: str) -> Optional[Dict[str, Any]]:
        """Parse curl command into components."""
        import re
        import shlex
        
        result = {
            'method': 'GET',
            'url': '',
            'headers': {},
            'cookies': {},
            'body': None
        }
        
        try:
            # Handle the curl command
            if curl_cmd.startswith('curl '):
                curl_cmd = curl_cmd[5:]
            
            parts = shlex.split(curl_cmd)
            i = 0
            
            while i < len(parts):
                part = parts[i]
                
                if part in ['-X', '--request']:
                    i += 1
                    if i < len(parts):
                        result['method'] = parts[i].upper()
                
                elif part in ['-H', '--header']:
                    i += 1
                    if i < len(parts):
                        header = parts[i]
                        if ':' in header:
                            key, val = header.split(':', 1)
                            result['headers'][key.strip()] = val.strip()
                
                elif part in ['-b', '--cookie']:
                    i += 1
                    if i < len(parts):
                        result['cookies']['cookie'] = parts[i]
                
                elif part in ['-d', '--data', '--data-raw']:
                    i += 1
                    if i < len(parts):
                        result['body'] = parts[i]
                        if result['method'] == 'GET':
                            result['method'] = 'POST'
                
                elif part.startswith('http://') or part.startswith('https://'):
                    result['url'] = part.strip("'\"")
                
                elif not part.startswith('-') and i > 0:
                    # Could be URL without prefix
                    if '.' in part and '/' in part:
                        result['url'] = part.strip("'\"")
                
                i += 1
            
            return result if result['url'] else None
            
        except Exception as e:
            log.error(f"Curl parse error: {e}")
            return None
    
    def cmd_cred(self, args: str = ""):
        """Add credential."""
        if not self._session:
            self.cmd_new_session()
        
        parts = args.strip().split(maxsplit=1)
        if len(parts) < 2:
            self.console.print("[yellow]Usage: /cred <label> <Header:value>[/]")
            self.console.print("[dim]Example: /cred admin Authorization:Bearer eyJ...[/]")
            return
        
        label = parts[0]
        header_str = parts[1]
        
        if ':' not in header_str:
            self.console.print("[red]Invalid format. Use Header:value[/]")
            return
        
        key, val = header_str.split(':', 1)
        result = self._session.add_credential({
            'label': label,
            'headers': {key.strip(): val.strip()}
        })
        
        self.console.print(f"[green]Credential added:[/] {result.get('id', 'unknown')} ({label})")
    
    def cmd_test(self, args: str = ""):
        """Test HTTP request from file."""
        if not args.strip():
            self.console.print("[yellow]Usage: /test <request_file>[/]")
            return
        
        filepath = Path(args.strip())
        if not filepath.exists():
            self.console.print(f"[red]File not found: {filepath}[/]")
            return
        
        if not self._session:
            self.cmd_new_session(f"Test: {filepath.name}")
        
        if not self._agent:
            self.console.print("[yellow]Agent not available. Check LLM connection.[/]")
            return
        
        with open(filepath) as f:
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
        testers = result.get('testers_run', [])
        if testers:
            self.console.print(f"\n[dim]Testers:[/] {', '.join(t['tester'] for t in testers)}")
        
        vulns = result.get('vulnerabilities_found', [])
        if vulns:
            self.console.print(f"\n[bold red]Found {len(vulns)} potential issues:[/]")
            for v in vulns:
                sev = v.get('severity', 'info').lower()
                style = Theme.severity_style(sev)
                self.console.print(f"  [{style}]●[/] [{style}]{sev.upper():8}[/] {v.get('title', 'Unknown')}")
        else:
            self.console.print("\n[green]No vulnerabilities detected.[/]")
    
    def cmd_pentest(self, args: str = ""):
        """Run full pentest."""
        if not self._curl_session.get('url'):
            self.console.print("[yellow]Capture a curl command first: /curl <curl command>[/]")
            return
        
        self.console.print(f"\n[bold]Starting pentest against:[/] {self._curl_session.get('url')}")
        
        # Build raw request from curl session
        url = self._curl_session.get('url', '')
        method = self._curl_session.get('method', 'GET')
        headers = self._curl_session.get('headers', {})
        body = self._curl_session.get('body', '')
        
        # Parse URL
        from urllib.parse import urlparse
        parsed = urlparse(url)
        path = parsed.path or '/'
        if parsed.query:
            path += f"?{parsed.query}"
        
        # Build raw HTTP request
        lines = [f"{method} {path} HTTP/1.1"]
        lines.append(f"Host: {parsed.netloc}")
        for k, v in headers.items():
            lines.append(f"{k}: {v}")
        
        raw_request = "\r\n".join(lines) + "\r\n\r\n"
        if body:
            raw_request += body
        
        # Ensure session exists
        if not self._session:
            self.cmd_new_session(f"Pentest: {parsed.netloc}")
        
        if not self._agent:
            self.console.print("[yellow]Agent not available.[/]")
            return
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=self.console
        ) as progress:
            task = progress.add_task("[cyan]Running security tests...", total=None)
            
            try:
                result = self._agent.process_request(raw_request)
                progress.update(task, description="[green]Pentest complete!")
            except Exception as e:
                progress.update(task, description=f"[red]Error: {e}")
                log.error(f"Pentest error: {e}")
                return
        
        # Show results
        self._show_pentest_results(result)
    
    def _show_pentest_results(self, result: Dict):
        """Display pentest results."""
        self.console.print()
        
        testers = result.get('testers_run', [])
        self.console.print(f"[dim]Agents dispatched:[/] {len(testers)}")
        for t in testers:
            self.console.print(f"  [dim]•[/] {t['tester']}")
        
        vulns = result.get('vulnerabilities_found', [])
        if vulns:
            self.console.print(f"\n[bold red]Vulnerabilities Found: {len(vulns)}[/]")
            
            for v in vulns:
                sev = v.get('severity', 'info').lower()
                style = Theme.severity_style(sev)
                
                self.console.print(Panel(
                    f"[bold]{v.get('title', 'Unknown')}[/]\n\n"
                    f"[dim]Endpoint:[/] {v.get('endpoint', 'N/A')}\n"
                    f"[dim]CWE:[/] {v.get('cwe_id', 'N/A')}\n\n"
                    f"{v.get('description', 'No description')[:200]}",
                    title=f"[{style}]{sev.upper()}[/]",
                    border_style=style
                ))
        else:
            self.console.print("\n[green]No vulnerabilities detected in this assessment.[/]")
    
    def cmd_target(self, args: str = ""):
        """Set target URL."""
        if not args.strip():
            if self._target_url:
                self.console.print(f"[dim]Current target:[/] {self._target_url}")
            else:
                self.console.print("[yellow]Usage: /target <url>[/]")
            return
        
        self._target_url = args.strip()
        self.console.print(f"[green]Target set:[/] {self._target_url}")
    
    # ========================================================================
    # Context Commands
    # ========================================================================
    
    def cmd_context(self, args: str = ""):
        """Show web context."""
        if not self._session:
            self.console.print("[yellow]No active session.[/]")
            return
        
        section = args.strip().lower() if args else None
        
        if section == "credentials" or not section:
            if self._session.credentials:
                self.console.print(f"\n[bold]Credentials ({len(self._session.credentials)})[/]")
                for cred in self._session.credentials.values():
                    self.console.print(f"  [cyan]{cred.label}[/] - {cred.id[:16]}")
        
        if section == "objects" or not section:
            self.cmd_objects("")
        
        if section == "functions" or not section:
            self.cmd_functions("")
        
        if section == "endpoints" or not section:
            self.cmd_endpoints("")
    
    def cmd_endpoints(self, args: str = ""):
        """List endpoints."""
        if not self._session:
            self.console.print("[dim]No active session.[/]")
            return
        
        if not self._session.requests:
            self.console.print("[dim]No endpoints discovered yet.[/]")
            return
        
        table = Table(title="[bold]Endpoints[/]", box=box.SIMPLE)
        table.add_column("Method", width=8)
        table.add_column("Path")
        table.add_column("Status", width=8)
        
        for req in list(self._session.requests.values())[:20]:
            table.add_row(req.method, req.path[:50], str(req.response_status or "-"))
        
        self.console.print(table)
    
    def cmd_objects(self, args: str = ""):
        """List objects."""
        if not self._session or not self._session.objects:
            self.console.print("[dim]No objects discovered yet.[/]")
            return
        
        tree = Tree("[bold]Discovered Objects[/]")
        for obj in self._session.objects.values():
            branch = tree.add(f"[cyan]{obj.name}[/]")
            if obj.fields:
                branch.add(f"[dim]Fields:[/] {', '.join(obj.fields[:5])}")
            if obj.sensitive_fields:
                branch.add(f"[yellow]Sensitive:[/] {', '.join(obj.sensitive_fields)}")
        
        self.console.print(tree)
    
    def cmd_functions(self, args: str = ""):
        """List functions."""
        if not self._session or not self._session.functions:
            self.console.print("[dim]No functions discovered yet.[/]")
            return
        
        table = Table(title="[bold]Functions[/]", box=box.SIMPLE)
        table.add_column("Action", width=8)
        table.add_column("Method", width=8)
        table.add_column("Endpoint")
        
        for func in self._session.functions.values():
            action_style = {
                'create': 'green', 'read': 'blue',
                'update': 'yellow', 'delete': 'red'
            }.get(func.action_type, 'white')
            
            table.add_row(
                f"[{action_style}]{func.action_type.upper()}[/]",
                func.method,
                func.endpoint[:40]
            )
        
        self.console.print(table)
    
    # ========================================================================
    # Vulnerability Commands
    # ========================================================================
    
    def cmd_vulns(self, args: str = ""):
        """List vulnerabilities."""
        if not self._session:
            self.console.print("[dim]No active session.[/]")
            return
        
        severity = args.strip().lower() if args else None
        vulns = self._session.get_vulnerabilities(severity=severity)
        
        if not vulns:
            self.console.print("[dim]No vulnerabilities found.[/]")
            return
        
        table = Table(
            title=f"[bold]Vulnerabilities ({len(vulns)})[/]",
            box=box.ROUNDED,
            border_style="dim"
        )
        table.add_column("Severity", width=10)
        table.add_column("Title", max_width=40)
        table.add_column("Endpoint", max_width=25)
        table.add_column("CWE", width=10)
        table.add_column("ID", width=12, style="dim")
        
        for v in vulns:
            style = Theme.severity_style(v.severity)
            table.add_row(
                f"[{style}]{v.severity.upper()}[/]",
                v.title[:40],
                (v.endpoint or "N/A")[:25],
                v.cwe_id or "-",
                v.id[:12]
            )
        
        self.console.print(table)
    
    def cmd_vuln_detail(self, args: str = ""):
        """Show vulnerability details."""
        if not args.strip():
            self.console.print("[yellow]Usage: /vuln <id>[/]")
            return
        
        if not self._session:
            self.console.print("[dim]No active session.[/]")
            return
        
        vuln_id = args.strip()
        vuln = self._session.get_vulnerability_detail(vuln_id)
        
        # Try partial match
        if not vuln:
            for v in self._session.vulnerabilities.values():
                if v.id.startswith(vuln_id) or vuln_id in v.id:
                    vuln = v
                    break
        
        if not vuln:
            self.console.print(f"[red]Vulnerability not found: {vuln_id}[/]")
            return
        
        style = Theme.severity_style(vuln.severity)
        
        self.console.print(Panel(
            f"[bold]{vuln.title}[/]",
            subtitle=f"[{style}]{vuln.severity.upper()}[/]",
            border_style=style
        ))
        
        table = Table(show_header=False, box=None)
        table.add_column(style="dim", width=18)
        table.add_column()
        
        table.add_row("ID", vuln.id)
        table.add_row("Endpoint", vuln.endpoint or "N/A")
        table.add_row("Attack Vector", vuln.attack_vector or "N/A")
        table.add_row("CWE", vuln.cwe_id or "N/A")
        
        self.console.print(table)
        
        if vuln.description:
            self.console.print(Panel(vuln.description, title="[bold]Description[/]", border_style="dim"))
        
        if vuln.steps_to_reproduce:
            self.console.print(Panel(vuln.steps_to_reproduce, title="[bold]Steps to Reproduce[/]", border_style="dim"))
        
        if vuln.poc:
            self.console.print(Panel(
                Syntax(vuln.poc, "bash", theme="monokai"),
                title="[bold]Proof of Concept[/]",
                border_style="yellow"
            ))
        
        if vuln.recommendation:
            self.console.print(Panel(vuln.recommendation, title="[bold]Recommendation[/]", border_style="green"))
    
    def cmd_findings(self, args: str = ""):
        """List SAST findings."""
        if not self._findings:
            self.console.print("[dim]No SAST findings. Run /scan first.[/]")
            return
        
        severity = args.strip().lower() if args else None
        
        findings = self._findings
        if severity:
            findings = [f for f in findings if f.get('severity', '').lower() == severity]
        
        table = Table(
            title=f"[bold]SAST Findings ({len(findings)})[/]",
            box=box.ROUNDED,
            border_style="dim"
        )
        table.add_column("Severity", width=10)
        table.add_column("Title", max_width=35)
        table.add_column("File", max_width=30)
        table.add_column("Line", width=6)
        
        for f in findings[:50]:
            style = Theme.severity_style(f.get('severity', 'info'))
            table.add_row(
                f"[{style}]{f.get('severity', 'INFO').upper()}[/]",
                f.get('title', 'Unknown')[:35],
                f.get('file', 'N/A')[:30],
                str(f.get('line', '-'))
            )
        
        self.console.print(table)
    
    # ========================================================================
    # Analysis Commands
    # ========================================================================
    
    def cmd_scan(self, args: str = ""):
        """Run ***REMOVED*** scan."""
        if not self.***REMOVED***:
            self.console.print("[yellow]***REMOVED*** not available.[/]")
            return
        
        path = Path(args.strip()) if args.strip() else Path.cwd()
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=self.console
        ) as progress:
            task = progress.add_task(f"[cyan]Scanning {path}...", total=None)
            
            try:
                results = self.***REMOVED***(str(path))
                self._findings = results.get('findings', [])
                progress.update(task, description=f"[green]Scan complete: {len(self._findings)} findings")
            except Exception as e:
                progress.update(task, description=f"[red]Scan failed: {e}")
                return
        
        self.cmd_findings("")
    
    def cmd_analyze(self, args: str = ""):
        """Analyze with AI."""
        path = args.strip() or "."
        self.console.print(f"[dim]AI analysis of {path}...[/]")
        # TODO: Implement full AI analysis
        self.console.print("[yellow]Full AI analysis not yet implemented. Use /scan for SAST.[/]")
    
    def cmd_tree(self, args: str = ""):
        """Show file tree."""
        path = Path(args.strip()) if args.strip() else Path.cwd()
        
        if not path.exists():
            self.console.print(f"[red]Path not found: {path}[/]")
            return
        
        tree = Tree(f"[bold]{path}[/]")
        self._build_tree(tree, path, max_depth=3)
        self.console.print(tree)
    
    def _build_tree(self, tree: Tree, path: Path, depth: int = 0, max_depth: int = 3):
        """Build file tree recursively."""
        if depth >= max_depth:
            return
        
        try:
            items = sorted(path.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
            for item in items[:20]:
                if item.name.startswith('.'):
                    continue
                if item.is_dir():
                    branch = tree.add(f"[blue]{item.name}/[/]")
                    self._build_tree(branch, item, depth + 1, max_depth)
                else:
                    tree.add(f"[dim]{item.name}[/]")
        except PermissionError:
            pass
    
    def cmd_read(self, args: str = ""):
        """Read file."""
        if not args.strip():
            self.console.print("[yellow]Usage: /read <path>[/]")
            return
        
        path = Path(args.strip())
        if not path.exists():
            self.console.print(f"[red]File not found: {path}[/]")
            return
        
        try:
            content = path.read_text()[:5000]
            
            # Detect language
            suffix = path.suffix.lower()
            lang_map = {
                '.py': 'python', '.js': 'javascript', '.ts': 'typescript',
                '.java': 'java', '.go': 'go', '.rs': 'rust',
                '.c': 'c', '.cpp': 'cpp', '.h': 'c',
                '.json': 'json', '.yaml': 'yaml', '.yml': 'yaml',
                '.md': 'markdown', '.sh': 'bash', '.sql': 'sql'
            }
            lang = lang_map.get(suffix, 'text')
            
            self.console.print(Panel(
                Syntax(content, lang, theme="monokai", line_numbers=True),
                title=f"[bold]{path}[/]"
            ))
        except Exception as e:
            self.console.print(f"[red]Error reading file: {e}[/]")
    
    def cmd_search(self, args: str = ""):
        """Search code."""
        if not args.strip():
            self.console.print("[yellow]Usage: /search <pattern>[/]")
            return
        
        pattern = args.strip()
        
        # Simple grep
        import subprocess
        try:
            result = subprocess.run(
                ['grep', '-rn', '--include=*.py', '--include=*.js', '--include=*.ts', 
                 '--include=*.java', '--include=*.go', pattern, '.'],
                capture_output=True, text=True, timeout=30
            )
            
            if result.stdout:
                lines = result.stdout.strip().split('\n')[:20]
                for line in lines:
                    if ':' in line:
                        parts = line.split(':', 2)
                        if len(parts) >= 3:
                            self.console.print(f"[cyan]{parts[0]}[/]:[yellow]{parts[1]}[/]: {parts[2][:60]}")
            else:
                self.console.print(f"[dim]No matches for '{pattern}'[/]")
        except Exception as e:
            self.console.print(f"[red]Search error: {e}[/]")
    
    # ========================================================================
    # Skills Commands
    # ========================================================================
    
    def cmd_skills(self, args: str = ""):
        """Search skills."""
        if not self.skill_loader:
            self.console.print("[yellow]Skills not loaded.[/]")
            return
        
        if not args.strip():
            stats = self.skill_loader.get_stats()
            self.console.print(f"[bold]Skills: {stats['total_skills']:,}[/]")
            self.console.print("[dim]Usage: /skills <query>[/]")
            return
        
        skills = self.skill_loader.search(args.strip(), limit=15)
        
        if not skills:
            self.console.print(f"[dim]No skills found for '{args}'[/]")
            return
        
        table = Table(title=f"[bold]Skills matching '{args}'[/]", box=box.SIMPLE)
        table.add_column("Type", width=12, style="cyan")
        table.add_column("Name", width=20)
        table.add_column("Description", max_width=45)
        
        for s in skills:
            desc = (s.description or "")[:45]
            if len(s.description or "") > 45:
                desc += "..."
            table.add_row(s.skill_type, s.name, desc)
        
        self.console.print(table)
    
    def cmd_skill(self, args: str = ""):
        """Load skill."""
        if not args.strip():
            self.console.print("[yellow]Usage: /skill <name>[/]")
            return
        
        if not self.skill_loader:
            self.console.print("[yellow]Skills not loaded.[/]")
            return
        
        skill = self.skill_loader.load(args.strip())
        if not skill:
            self.console.print(f"[red]Skill not found: {args}[/]")
            return
        
        self.console.print(Panel(
            Markdown(skill.content[:4000]),
            title=f"[bold]{skill.name}[/]",
            subtitle=skill.skill_type,
            border_style="cyan"
        ))
    
    # ========================================================================
    # Export Commands
    # ========================================================================
    
    def cmd_export(self, args: str = ""):
        """Export to JSON."""
        if not self._session:
            self.console.print("[yellow]No active session.[/]")
            return
        
        filename = args.strip() or f"vexor-{self._session.info.id[:8]}-{datetime.now().strftime('%Y%m%d')}.json"
        
        data = {
            "tool": "Vexor",
            "version": self.VERSION,
            "session_id": self._session.info.id,
            "title": self._session.info.title,
            "exported_at": datetime.now().isoformat(),
            "summary": {
                "credentials": len(self._session.credentials),
                "objects": len(self._session.objects),
                "functions": len(self._session.functions),
                "vulnerabilities": len(self._session.vulnerabilities),
                "sast_findings": len(self._findings),
            },
            "vulnerabilities": [
                {
                    "id": v.id,
                    "severity": v.severity,
                    "title": v.title,
                    "endpoint": v.endpoint,
                    "cwe_id": v.cwe_id,
                    "description": v.description,
                    "recommendation": v.recommendation,
                }
                for v in self._session.get_vulnerabilities()
            ],
            "sast_findings": self._findings,
        }
        
        with open(filename, 'w') as f:
            json.dump(data, f, indent=2)
        
        self.console.print(f"[green]Exported:[/] {filename}")
    
    def cmd_report(self, args: str = ""):
        """Generate markdown report."""
        if not self._session:
            self.console.print("[yellow]No active session.[/]")
            return
        
        filename = args.strip() or f"vexor-report-{datetime.now().strftime('%Y%m%d')}.md"
        
        lines = [
            f"# Vexor Security Report",
            f"",
            f"**Session:** {self._session.info.title}",
            f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M')}",
            f"**Tool:** Vexor v{self.VERSION}",
            f"",
            f"## Summary",
            f"",
            f"- Credentials: {len(self._session.credentials)}",
            f"- Objects Discovered: {len(self._session.objects)}",
            f"- Functions Discovered: {len(self._session.functions)}",
            f"- Vulnerabilities: {len(self._session.vulnerabilities)}",
            f"- SAST Findings: {len(self._findings)}",
            f"",
        ]
        
        vulns = self._session.get_vulnerabilities()
        if vulns:
            lines.append("## Vulnerabilities")
            lines.append("")
            
            for v in vulns:
                lines.append(f"### [{v.severity.upper()}] {v.title}")
                lines.append("")
                lines.append(f"- **Endpoint:** {v.endpoint or 'N/A'}")
                lines.append(f"- **CWE:** {v.cwe_id or 'N/A'}")
                lines.append("")
                if v.description:
                    lines.append(f"**Description:** {v.description}")
                    lines.append("")
                if v.recommendation:
                    lines.append(f"**Recommendation:** {v.recommendation}")
                    lines.append("")
        
        with open(filename, 'w') as f:
            f.write('\n'.join(lines))
        
        self.console.print(f"[green]Report generated:[/] {filename}")
    
    # ========================================================================
    # Utility Commands
    # ========================================================================
    
    def cmd_help(self, args: str = ""):
        """Show help."""
        if args.strip():
            cmd = self.commands.get(args.strip())
            if cmd:
                self.console.print(f"[bold]{cmd.name}[/]")
                self.console.print(f"[dim]{cmd.description}[/]")
                self.console.print(f"\nUsage: {cmd.usage}")
                if cmd.aliases:
                    self.console.print(f"Aliases: {', '.join(cmd.aliases)}")
            else:
                self.console.print(f"[red]Unknown command: {args}[/]")
            return
        
        self.show_help_full()
    
    def cmd_usage(self, args: str = ""):
        """Show LLM usage."""
        if not self._agent:
            self.console.print("[yellow]Agent not initialized.[/]")
            return
        
        usage = self._agent.get_usage_stats()
        
        table = Table(title="[bold]LLM Usage[/]", show_header=False, box=box.ROUNDED)
        table.add_column(style="dim", width=18)
        table.add_column(justify="right")
        
        table.add_row("Model", usage.get('model_id', 'N/A'))
        table.add_row("API Calls", str(usage.get('call_count', 0)))
        table.add_row("Input Tokens", f"{usage.get('total_input_tokens', 0):,}")
        table.add_row("Output Tokens", f"{usage.get('total_output_tokens', 0):,}")
        table.add_row("Total Tokens", f"{usage.get('total_tokens', 0):,}")
        table.add_row("Estimated Cost", f"${usage.get('total_cost_usd', 0):.4f}")
        
        self.console.print(table)
    
    def cmd_clear(self, args: str = ""):
        """Clear screen."""
        self.console.clear()
        self.show_banner()
    
    def cmd_quit(self, args: str = ""):
        """Exit."""
        self.console.print("[dim]Goodbye![/]")
        raise SystemExit(0)
    
    # ========================================================================
    # Main Loop
    # ========================================================================
    
    def handle_input(self, user_input: str):
        """Handle user input - command or free text."""
        user_input = user_input.strip()
        
        if not user_input:
            return
        
        # Check for command (starts with /)
        if user_input.startswith('/'):
            parts = user_input[1:].split(maxsplit=1)
            cmd_name = parts[0].lower()
            cmd_args = parts[1] if len(parts) > 1 else ""
            
            cmd = self.commands.get(cmd_name)
            if cmd:
                try:
                    cmd.handler(cmd_args)
                except Exception as e:
                    log.error(f"Command error: {e}")
                    self.console.print(f"[red]Error: {e}[/]")
            else:
                self.console.print(f"[yellow]Unknown command: /{cmd_name}[/]")
                self.console.print("[dim]Type /help for available commands[/]")
        else:
            # Free text - treat as question/chat
            self._handle_chat(user_input)
    
    def _handle_chat(self, message: str):
        """Handle free-form chat/questions."""
        if not self.llm:
            self.console.print("[yellow]LLM not connected. Configure credentials first.[/]")
            return
        
        # Simple chat for now
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=self.console
        ) as progress:
            task = progress.add_task("[cyan]Thinking...", total=None)
            
            try:
                # Build context
                context_parts = []
                
                if self._session:
                    ctx = self._session.get_context_for_agent()
                    if ctx:
                        context_parts.append(f"Current session context:\n{ctx}")
                
                if self._curl_session.get('url'):
                    context_parts.append(f"Captured curl target: {self._curl_session['url']}")
                
                # Add relevant skills
                if self.skill_loader:
                    keywords = ['sql', 'xss', 'injection', 'auth', 'ssrf']
                    for kw in keywords:
                        if kw in message.lower():
                            skills = self.skill_loader.search(kw, limit=2)
                            for s in skills:
                                loaded = self.skill_loader.load(s.name)
                                if loaded:
                                    context_parts.append(f"Relevant skill ({s.name}):\n{loaded.content[:1000]}")
                                    break
                
                system = """You are Vexor, an AI security analyst. You help with:
- Web application security testing
- Vulnerability analysis
- Code review for security issues
- Security best practices

Be concise and actionable. Provide specific recommendations."""
                
                if context_parts:
                    system += "\n\n" + "\n\n".join(context_parts)
                
                response = self.llm.complete(message, system=system)
                progress.update(task, description="[green]Done[/]")
                
            except Exception as e:
                progress.update(task, description=f"[red]Error[/]")
                self.console.print(f"[red]Error: {e}[/]")
                return
        
        self.console.print()
        self.console.print(Markdown(response))
        self.console.print()
    
    def _read_input(self) -> str:
        """
        Read user input, handling multi-line paste (like curl commands).
        
        When user pastes a multi-line curl command with backslash continuations,
        this collects all lines until the command is complete.
        """
        # Use raw input for better multi-line handling
        self.console.print("[bold cyan]vexor[/] ", end="")
        
        try:
            first_line = input().strip()
        except EOFError:
            raise
        
        if not first_line:
            return ""
        
        # Check if this looks like a curl command with continuation
        # or if it ends with a backslash (line continuation)
        lines = [first_line]
        
        # If the line starts with curl or ends with \, collect more lines
        is_curl = first_line.lower().startswith('curl') or first_line.lower().startswith('/curl')
        needs_continuation = first_line.rstrip().endswith('\\')
        
        if is_curl or needs_continuation:
            # Read continuation lines
            import select
            import sys
            
            # Give a brief moment for pasted content to arrive
            import time
            time.sleep(0.05)
            
            while True:
                try:
                    # Check if there's more input available (pasted content)
                    if sys.stdin in select.select([sys.stdin], [], [], 0.1)[0]:
                        line = sys.stdin.readline()
                        if not line:
                            break
                        line = line.strip()
                        if line:
                            lines.append(line)
                        # Continue if this line also ends with backslash
                        if not line.rstrip().endswith('\\'):
                            # Check if more content is coming
                            if sys.stdin not in select.select([sys.stdin], [], [], 0.05)[0]:
                                break
                    else:
                        break
                except:
                    break
        
        # Join lines, handling backslash continuations
        result = ""
        for i, line in enumerate(lines):
            # Remove trailing backslash and join
            if line.rstrip().endswith('\\'):
                result += line.rstrip()[:-1].rstrip() + " "
            else:
                result += line
                if i < len(lines) - 1:
                    result += " "
        
        return result.strip()
    
    def run(self):
        """Run interactive session."""
        self.console.clear()
        self.show_banner()
        
        # Initialize components
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=self.console
        ) as progress:
            task = progress.add_task("[cyan]Initializing...", total=None)
            
            # Try LLM
            if self.llm:
                progress.update(task, description=f"[green]LLM: {self.llm.config.model_id}[/]")
            else:
                progress.update(task, description="[yellow]LLM: not connected[/]")
        
        self.show_status()
        
        # Main loop
        while True:
            try:
                user_input = self._read_input()
                if user_input:
                    self.handle_input(user_input)
            except KeyboardInterrupt:
                self.console.print("\n[dim]Use /quit to exit[/]")
            except EOFError:
                break
            except SystemExit:
                break


# ============================================================================
# Entry Point
# ============================================================================

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="Vexor - AI Security Analysis Platform")
    parser.add_argument("--version", "-V", action="store_true", help="Show version")
    parser.add_argument("--session", "-s", help="Resume session ID")
    parser.add_argument("--project", "-p", default="default", help="Project name")
    
    args = parser.parse_args()
    
    if args.version:
        print(f"Vexor v{VexorApp.VERSION}")
        return
    
    config = VexorConfig.from_env()
    config.project = args.project
    
    app = VexorApp(config)
    
    if args.session:
        app.cmd_load_session(args.session)
    
    app.run()


if __name__ == "__main__":
    main()
