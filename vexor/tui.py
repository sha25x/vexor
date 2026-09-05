#!/usr/bin/env python3
"""
Vexor TUI - Rich terminal UI similar to Kiro

Provides:
- Status panels
- Live streaming output
- Syntax highlighted code
- Progress indicators
- Clean command execution display
"""

from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from rich.syntax import Syntax
from rich.table import Table
from rich.live import Live
from rich.spinner import Spinner
from rich.text import Text
from rich.prompt import Prompt, Confirm
from rich.layout import Layout
from rich.style import Style
from rich import box
import re
from typing import Optional, List, Dict, Any


# Global console
console = Console()

# Vexor color theme
THEME = {
    'primary': 'cyan',
    'secondary': 'magenta', 
    'success': 'green',
    'warning': 'yellow',
    'error': 'red',
    'muted': 'dim white',
    'accent': 'bold cyan',
}


class VexorTUI:
    """Rich TUI for Vexor"""
    
    def __init__(self):
        self.console = console
    
    def banner(self):
        """Display Vexor banner"""
        banner_text = """
╔══════════════════════════════════════════════════════════════╗
║                        V E X O R                             ║
║              [ AI-Powered Security Analysis ]                ║
╚══════════════════════════════════════════════════════════════╝
"""
        self.console.print(banner_text, style="bold cyan")
    
    def status_panel(self, model: str, repo: str = None, findings: int = 0, 
                     session: bool = False, auto_exec: bool = False):
        """Display status panel"""
        table = Table(show_header=False, box=None, padding=(0, 2))
        table.add_column("Label", style="dim")
        table.add_column("Value")
        
        # Model
        model_style = "green" if model else "red"
        table.add_row("● model", f"[{model_style}]{model}[/]")
        
        # Repo
        if repo:
            table.add_row("● repo", f"[green]{repo}[/]")
        else:
            table.add_row("○ repo", "[dim]not detected[/]")
        
        # Findings
        if findings > 0:
            table.add_row("● findings", f"[green]{findings} loaded[/]")
        
        # Session
        if session:
            table.add_row("● session", "[green]captured[/]")
        
        # Auto-exec
        if auto_exec:
            table.add_row("● auto-exec", "[yellow]ON[/]")
        
        panel = Panel(table, title="[bold cyan]Status[/]", border_style="cyan", box=box.ROUNDED)
        self.console.print(panel)
    
    def thinking(self, message: str = "thinking"):
        """Return a spinner context for thinking indicator"""
        return self.console.status(f"[cyan]▸ {message}...[/]", spinner="dots")
    
    def exec_panel(self, commands: List[str], auto_approve: bool = False):
        """Display command execution panel"""
        table = Table(show_header=False, box=None, padding=(0, 1))
        table.add_column("Idx", style="cyan", width=4)
        table.add_column("Command")
        
        for i, cmd in enumerate(commands, 1):
            # Truncate long commands
            display_cmd = cmd if len(cmd) <= 70 else cmd[:67] + "..."
            table.add_row(f"[{i}]", display_cmd)
        
        title = "[bold yellow]Command Execution[/]"
        if auto_approve:
            title += " [green](auto-approve ON)[/]"
        
        subtitle = "[dim][y]es [n]o [a]ll [e]dit [s]teer [q]uit | Ctrl+C to stop[/]"
        
        panel = Panel(
            table, 
            title=title,
            subtitle=subtitle,
            border_style="yellow",
            box=box.ROUNDED
        )
        self.console.print(panel)
    
    def exec_result(self, cmd: str, output: str, exit_code: int, index: int = None):
        """Display command execution result"""
        status = "✓" if exit_code == 0 else "✗"
        status_style = "green" if exit_code == 0 else "red"
        
        # Header
        idx_str = f"[{index}] " if index else ""
        self.console.print(f"  [{status_style}]{status}[/] {idx_str}[cyan]{cmd[:60]}{'...' if len(cmd) > 60 else ''}[/]")
        
        # Output (compact)
        lines = output.strip().split('\n')
        if lines and lines[0]:
            for line in lines[:4]:
                self.console.print(f"      [dim]{line[:80]}[/]")
            if len(lines) > 4:
                self.console.print(f"      [dim]... ({len(lines)} lines total)[/]")
        
        self.console.print()
    
    def prompt(self, message: str = ">", style: str = "cyan") -> str:
        """Get user input with styled prompt"""
        return Prompt.ask(f"[{style}]{message}[/]")
    
    def confirm(self, message: str, default: bool = True) -> bool:
        """Get yes/no confirmation"""
        return Confirm.ask(f"[cyan]{message}[/]", default=default)
    
    def response(self, text: str):
        """Display LLM response with markdown formatting"""
        # Check if it looks like markdown
        if any(marker in text for marker in ['```', '##', '**', '- ', '1. ']):
            md = Markdown(text)
            self.console.print(md)
        else:
            self.console.print(text)
    
    def code(self, code: str, language: str = "python", line_numbers: bool = True):
        """Display syntax-highlighted code"""
        syntax = Syntax(code, language, line_numbers=line_numbers, theme="monokai")
        self.console.print(syntax)
    
    def finding_panel(self, finding: Dict[str, Any], threat_model: Dict = None):
        """Display finding details in a panel"""
        fid = finding.get('id', '?')
        vuln = finding.get('vuln_id_from_tool', finding.get('title', 'Unknown'))
        severity = finding.get('severity', '?')
        
        # Severity color
        sev_colors = {'Critical': 'red', 'High': 'red', 'Medium': 'yellow', 'Low': 'blue'}
        sev_style = sev_colors.get(severity, 'white')
        
        # Build content
        table = Table(show_header=False, box=None, padding=(0, 2))
        table.add_column("Field", style="dim")
        table.add_column("Value")
        
        table.add_row("Severity", f"[{sev_style}]{severity}[/]")
        table.add_row("CWE", finding.get('cwe', 'N/A'))
        table.add_row("File", f"{finding.get('file_path', 'N/A')}:{finding.get('line', '?')}")
        
        if finding.get('endpoint') or finding.get('entry_point'):
            method = finding.get('http_method', '')
            endpoint = finding.get('endpoint', finding.get('entry_point', ''))
            table.add_row("Endpoint", f"{method} {endpoint}")
        
        if finding.get('taint_chain_details'):
            table.add_row("Taint", finding['taint_chain_details'][:60] + '...')
        
        # Threat model
        if threat_model:
            table.add_row("", "")  # Spacer
            table.add_row("[cyan]─ Threat Model ─[/]", "")
            table.add_row("Boundary", threat_model.get('boundary', '?'))
            table.add_row("Vector", threat_model.get('vector', '?'))
            table.add_row("Priority", f"{threat_model.get('priority', '?')}/5")
        
        panel = Panel(
            table,
            title=f"[bold {sev_style}]{fid}: {vuln}[/]",
            border_style=sev_style,
            box=box.ROUNDED
        )
        self.console.print(panel)
    
    def findings_table(self, findings: List[Dict], threats: Dict = None, steering: Dict = None):
        """Display findings as a table"""
        table = Table(
            title="[bold cyan]Findings[/]",
            box=box.ROUNDED,
            border_style="cyan",
            show_lines=False
        )
        
        table.add_column("ID", style="cyan", width=5)
        table.add_column("Severity", width=8)
        table.add_column("Type", width=25)
        table.add_column("Boundary", width=12)
        table.add_column("Flags", width=10)
        table.add_column("File", style="dim")
        
        sev_colors = {'Critical': 'red', 'High': 'red', 'Medium': 'yellow', 'Low': 'blue'}
        
        for i, f in enumerate(findings[:25], 1):
            fid = f.get('id', f'F{i:02d}')
            sev = f.get('severity', '?')
            vuln = f.get('vuln_id_from_tool', f.get('title', '?'))[:24]
            
            # Threat boundary
            boundary = ""
            if threats and fid in threats:
                boundary = threats[fid].get('boundary', '').split('_')[0]
            
            # Steering flags
            flags = ""
            if steering and fid in steering:
                if steering[fid].get('flag'):
                    flags += "★"
                if steering[fid].get('notes'):
                    flags += "✎"
            
            # File
            file_path = f.get('file_path', '')
            if file_path:
                file_path = file_path.split('/')[-1][:20]
            
            sev_style = sev_colors.get(sev, 'white')
            table.add_row(
                fid,
                f"[{sev_style}]{sev}[/]",
                vuln,
                boundary,
                f"[magenta]{flags}[/]" if flags else "",
                file_path
            )
        
        if len(findings) > 25:
            table.add_row("...", "", f"+{len(findings) - 25} more", "", "", "")
        
        self.console.print(table)
    
    def chain_panel(self, chains: List[Dict]):
        """Display attack chains"""
        if not chains:
            self.console.print("[dim]No chains discovered[/]")
            return
        
        for i, chain in enumerate(chains, 1):
            sev = chain.get('severity', '?')
            sev_style = 'red' if sev in ['Critical', 'High'] else 'yellow'
            
            name = chain.get('name', f'Chain {i}')
            findings = chain.get('findings', [])
            
            content = " → ".join(findings) if findings else ""
            
            panel = Panel(
                content,
                title=f"[{sev_style}][{sev}] {name}[/]",
                border_style=sev_style,
                box=box.ROUNDED
            )
            self.console.print(panel)
    
    def steering_prompt(self) -> Optional[str]:
        """Get steering input from user"""
        self.console.print("[magenta]Steering input (guidance for LLM):[/]")
        try:
            text = Prompt.ask("[magenta]>[/]")
            return text if text.strip() else None
        except (KeyboardInterrupt, EOFError):
            return None
    
    def error(self, message: str):
        """Display error message"""
        self.console.print(f"[red]✗ {message}[/]")
    
    def success(self, message: str):
        """Display success message"""
        self.console.print(f"[green]✓ {message}[/]")
    
    def warning(self, message: str):
        """Display warning message"""
        self.console.print(f"[yellow]⚠ {message}[/]")
    
    def info(self, message: str):
        """Display info message"""
        self.console.print(f"[cyan]ℹ {message}[/]")
    
    def divider(self, title: str = None):
        """Display a divider line"""
        if title:
            self.console.rule(f"[cyan]{title}[/]", style="cyan")
        else:
            self.console.rule(style="dim")
    
    def help_panel(self):
        """Display help panel"""
        help_text = """
[bold cyan]QUICK START[/]
  1. Load findings:    [green]/load findings.json[/]
  2. Capture session:  [green]/curl curl -X GET https://api.target.com -H "Auth: Bearer xxx"[/]
  3. Auto-verify:      [green]/verify[/]

[bold cyan]COMMANDS[/]
  [green]/ask[/] <question>     Ask Vexor (or just type)
  [green]/scan[/]               Scan codebase
  [green]/findings[/]           List findings
  [green]/verify[/]             Auto-verify findings
  [green]/save[/] [name]        Save session
  [green]/help[/] [topic]       Detailed help

[bold cyan]EXEC OPTIONS[/]
  [green]y[/] execute  [green]n[/] skip  [green]a[/] all-session  [green]e[/] edit  [green]s[/] steer  [green]q[/] quit

[dim]Type /help <topic> for: findings, verify, steering, threats, exec[/]
"""
        panel = Panel(
            help_text,
            title="[bold cyan]Vexor Help[/]",
            border_style="cyan",
            box=box.ROUNDED
        )
        self.console.print(panel)


# Singleton instance
tui = VexorTUI()


# Convenience functions
def print_banner():
    tui.banner()

def print_status(**kwargs):
    tui.status_panel(**kwargs)

def thinking(msg="thinking"):
    return tui.thinking(msg)

def print_response(text):
    tui.response(text)

def print_code(code, lang="python"):
    tui.code(code, lang)

def print_finding(finding, threat=None):
    tui.finding_panel(finding, threat)

def print_findings(findings, threats=None, steering=None):
    tui.findings_table(findings, threats, steering)

def print_exec_panel(commands, auto=False):
    tui.exec_panel(commands, auto)

def print_exec_result(cmd, output, exit_code, idx=None):
    tui.exec_result(cmd, output, exit_code, idx)

def prompt(msg=">"):
    return tui.prompt(msg)

def confirm(msg, default=True):
    return tui.confirm(msg, default)

def get_steering():
    return tui.steering_prompt()

def error(msg):
    tui.error(msg)

def success(msg):
    tui.success(msg)

def warning(msg):
    tui.warning(msg)

def info(msg):
    tui.info(msg)

def divider(title=None):
    tui.divider(title)

def help_panel():
    tui.help_panel()


if __name__ == "__main__":
    # Demo
    tui.banner()
    tui.status_panel(model="Opus 4.8", repo="CodeAnalyzer", findings=15, session=True)
    
    tui.divider("Demo")
    
    # Findings demo
    demo_findings = [
        {'id': 'F01', 'severity': 'Critical', 'vuln_id_from_tool': 'SQL_INJECTION', 'file_path': 'api/users.py'},
        {'id': 'F02', 'severity': 'High', 'vuln_id_from_tool': 'XSS_REFLECTED', 'file_path': 'views/search.py'},
        {'id': 'F03', 'severity': 'Medium', 'vuln_id_from_tool': 'SSRF', 'file_path': 'utils/fetch.py'},
    ]
    tui.findings_table(demo_findings)
    
    tui.divider("Command Execution")
    tui.exec_panel(['ls -la /tmp', 'cat /etc/passwd', 'whoami'])
    
    tui.help_panel()
