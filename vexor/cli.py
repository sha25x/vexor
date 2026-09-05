#!/usr/bin/env python3
"""
Vexor CLI - Security Testing Interface

Usage:
    # Start interactive session
    python -m vexor.cli
    
    # Process a request file
    python -m vexor.cli request -f request.txt
    
    # Run assessment
    python -m vexor.cli assess --target https://api.example.com
    
    # List sessions
    python -m vexor.cli sessions list
    
    # Resume session
    python -m vexor.cli sessions resume <session_id>
"""

import argparse
import json
import sys
import os
from pathlib import Path
from datetime import datetime
from typing import Optional, List, Dict, Any

# Add parent to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from vexor.session import Session, SessionManager
from vexor.skill_loader import SkillLoader
from vexor.memory import ***REMOVED***


# ============================================================================
# Configuration
# ============================================================================

DEFAULT_PALACE_PATH = Path.home() / ".***REMOVED***" / "vexor-pentest"
DEFAULT_SKILL_PATH = Path(__file__).parent.parent / ".vexor-skills" / "skill"
AWS_PROFILE = os.environ.get("AWS_PROFILE", "default")


# ============================================================================
# CLI Commands
# ============================================================================

def cmd_interactive(args):
    """Start interactive pentest session."""
    print("""
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   ██╗   ██╗███████╗██╗  ██╗ ██████╗ ██████╗                  ║
║   ██║   ██║██╔════╝╚██╗██╔╝██╔═══██╗██╔══██╗                 ║
║   ██║   ██║█████╗   ╚███╔╝ ██║   ██║██████╔╝                 ║
║   ╚██╗ ██╔╝██╔══╝   ██╔██╗ ██║   ██║██╔══██╗                 ║
║    ╚████╔╝ ███████╗██╔╝ ██╗╚██████╔╝██║  ██║                 ║
║     ╚═══╝  ╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝                 ║
║                                                               ║
║   AI-Powered Security Testing Platform                        ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
""")
    
    # Check LLM availability
    llm_available = False
    llm_model = "N/A"
    try:
        from vexor.llm import BedrockLLM
        llm = BedrockLLM()
        llm_available = True
        llm_model = llm.config.model_id
        print(f"[+] LLM: {llm_model}")
        print(f"[+] Auth: {'API Key' if llm.use_api_key else 'AWS Credentials'}")
    except Exception as e:
        print(f"[!] LLM not available: {e}")
        print("    Set BEDROCK_API in .env or configure AWS credentials")
    
    # Initialize components
    palace_path = Path(args.palace) if args.palace else DEFAULT_PALACE_PATH
    skill_path = Path(args.skills) if args.skills else DEFAULT_SKILL_PATH
    
    print(f"[+] Palace: {palace_path}")
    
    # Load skill index
    skill_loader = None
    if skill_path.exists():
        skill_loader = SkillLoader(skill_path)
        count = skill_loader.build_index()
        print(f"[+] Skills: {count} indexed")
    else:
        print(f"[!] Skills not found: {skill_path}")
    
    # Initialize session manager
    manager = SessionManager(palace_path, project=args.project or "default")
    
    # Create or resume session
    if args.session:
        session = manager.get_session(args.session)
        if not session:
            print(f"[!] Session not found: {args.session}")
            return 1
        print(f"[+] Resumed: {session.info.title}")
    else:
        session = manager.create_session(
            title=args.title or f"Pentest {datetime.now().strftime('%Y-%m-%d %H:%M')}"
        )
        print(f"[+] Session: {session.info.id}")
    
    # Create agent if LLM available
    agent = None
    if llm_available:
        try:
            from vexor.agents import PentestAgent
            agent = PentestAgent(session, skill_loader=skill_loader)
            print(f"[+] Agent ready")
        except Exception as e:
            print(f"[!] Agent init failed: {e}")
    
    print("""
┌─────────────────────────────────────────────────────────────────┐
│ Commands:                                                       │
├─────────────────────────────────────────────────────────────────┤
│  /cred <label> <Header:value>   Add credential                  │
│  /test <file>                   Test HTTP request from file     │
│  /analyze <request>             Analyze inline request          │
│  /vulns                         List vulnerabilities            │
│  /context                       Show session context            │
│  /skills <query>                Search security skills          │
│  /export [file]                 Export findings to JSON         │
│  /usage                         Show LLM usage stats            │
│  /help                          Show all commands               │
│  /quit                          Exit                            │
└─────────────────────────────────────────────────────────────────┘
""")
    
    # Interactive loop
    while True:
        try:
            user_input = input("\033[1;36mvexor>\033[0m ").strip()
            
            if not user_input:
                continue
            
            # Exit commands
            if user_input in ["/quit", "/exit", "/q"]:
                print("\n[*] Session saved. Goodbye!")
                break
            
            # Help
            if user_input == "/help":
                print("""
Commands:
  /cred <label> <Header:value>   - Add authentication credential
  /test <file>                   - Process HTTP request from file
  /analyze                       - Enter multi-line request (end with empty line)
  /vulns [severity]              - List vulnerabilities (optional: critical/high/medium/low)
  /vuln <id>                     - Show vulnerability details
  /context                       - Show full session context
  /skills <query>                - Search security skills
  /skill <name>                  - Load and display skill content
  /objects                       - List discovered objects
  /functions                     - List discovered functions
  /export [file]                 - Export findings to JSON
  /usage                         - Show LLM usage statistics
  /clear                         - Clear screen
  /quit                          - Exit session
                """)
                continue
            
            # Add credential
            if user_input.startswith("/cred"):
                parts = user_input.split(maxsplit=2)
                if len(parts) < 3:
                    print("Usage: /cred <label> <Header:value>")
                    print("Example: /cred admin-user Authorization:Bearer eyJ...")
                    continue
                label = parts[1]
                header_str = parts[2]
                if ':' in header_str:
                    key, val = header_str.split(':', 1)
                    cred = session.add_credential({
                        'label': label,
                        'headers': {key.strip(): val.strip()}
                    })
                    print(f"[+] Credential added: {cred.id} ({label})")
                else:
                    print("[!] Header format: HeaderName:value")
                continue
            
            # Test request from file
            if user_input.startswith("/test"):
                parts = user_input.split(maxsplit=1)
                if len(parts) < 2:
                    print("Usage: /test <request_file>")
                    continue
                filepath = Path(parts[1])
                if not filepath.exists():
                    print(f"[!] File not found: {filepath}")
                    continue
                
                with open(filepath) as f:
                    raw_request = f.read()
                
                if not agent:
                    print("[!] Agent not available (LLM required)")
                    print("[*] Request preview:")
                    print(raw_request[:500])
                    continue
                
                print(f"[*] Processing {filepath}...")
                try:
                    result = agent.process_request(raw_request)
                    
                    # Show results
                    testers = [t['tester'] for t in result.get('testers_run', [])]
                    print(f"[+] Testers: {', '.join(testers)}")
                    
                    vulns = result.get('vulnerabilities_found', [])
                    if vulns:
                        print(f"[!] Vulnerabilities found: {len(vulns)}")
                        for v in vulns:
                            print(f"    [{v['severity'].upper()}] {v['title']}")
                    else:
                        print("[*] No vulnerabilities found")
                        
                except Exception as e:
                    print(f"[!] Error: {e}")
                continue
            
            # Multi-line analyze
            if user_input == "/analyze":
                print("[*] Enter HTTP request (empty line to finish):")
                lines = []
                while True:
                    line = input()
                    if line == "":
                        break
                    lines.append(line)
                
                if not lines:
                    print("[!] No request entered")
                    continue
                
                raw_request = "\n".join(lines)
                
                if not agent:
                    print("[!] Agent not available")
                    continue
                
                print("[*] Processing...")
                try:
                    result = agent.process_request(raw_request)
                    testers = [t['tester'] for t in result.get('testers_run', [])]
                    print(f"[+] Testers: {', '.join(testers)}")
                except Exception as e:
                    print(f"[!] Error: {e}")
                continue
            
            # List vulnerabilities
            if user_input.startswith("/vulns"):
                parts = user_input.split()
                severity = parts[1] if len(parts) > 1 else None
                
                vulns = session.get_vulnerabilities(severity=severity)
                if not vulns:
                    print("[*] No vulnerabilities found" + (f" with severity {severity}" if severity else ""))
                else:
                    print(f"\n{'='*60}")
                    print(f"Vulnerabilities ({len(vulns)})")
                    print('='*60)
                    for v in vulns:
                        sev_color = {
                            'critical': '\033[1;31m',
                            'high': '\033[0;31m',
                            'medium': '\033[0;33m',
                            'low': '\033[0;32m',
                            'info': '\033[0;34m'
                        }.get(v.severity, '')
                        print(f"\n{sev_color}[{v.severity.upper():8}]\033[0m {v.title}")
                        print(f"  ID: {v.id}")
                        if v.endpoint:
                            print(f"  Endpoint: {v.endpoint}")
                        if v.cwe_id:
                            print(f"  CWE: {v.cwe_id}")
                continue
            
            # Show vulnerability details
            if user_input.startswith("/vuln "):
                vuln_id = user_input.split(maxsplit=1)[1]
                vuln = session.get_vulnerability_detail(vuln_id)
                if vuln:
                    print(f"\n{'='*60}")
                    print(f"[{vuln.severity.upper()}] {vuln.title}")
                    print('='*60)
                    print(f"ID: {vuln.id}")
                    print(f"Endpoint: {vuln.endpoint or 'N/A'}")
                    print(f"Attack Vector: {vuln.attack_vector or 'N/A'}")
                    print(f"CWE: {vuln.cwe_id or 'N/A'}")
                    print(f"\nDescription:\n{vuln.description}")
                    if vuln.steps_to_reproduce:
                        print(f"\nSteps to Reproduce:\n{vuln.steps_to_reproduce}")
                    if vuln.poc:
                        print(f"\nProof of Concept:\n{vuln.poc}")
                    if vuln.recommendation:
                        print(f"\nRecommendation:\n{vuln.recommendation}")
                else:
                    print(f"[!] Vulnerability not found: {vuln_id}")
                continue
            
            # Show session context
            if user_input == "/context":
                ctx = session.get_context_for_agent()
                print(f"\n{'='*60}")
                print("Session Context")
                print('='*60)
                print(ctx)
                continue
            
            # Search skills
            if user_input.startswith("/skills"):
                if not skill_loader:
                    print("[!] Skills not loaded")
                    continue
                parts = user_input.split(maxsplit=1)
                query = parts[1] if len(parts) > 1 else ""
                if not query:
                    print("Usage: /skills <query>")
                    print("Examples: /skills sql injection, /skills IDOR, /skills jwt")
                    continue
                skills = skill_loader.search(query, limit=10)
                print(f"\nSkills matching '{query}':")
                for s in skills:
                    print(f"  [{s.skill_type:12}] {s.name}")
                    print(f"                  {s.description[:60]}...")
                continue
            
            # Load skill
            if user_input.startswith("/skill "):
                if not skill_loader:
                    print("[!] Skills not loaded")
                    continue
                skill_name = user_input.split(maxsplit=1)[1]
                skill = skill_loader.load(skill_name)
                if skill:
                    print(f"\n{'='*60}")
                    print(f"Skill: {skill.name}")
                    print('='*60)
                    print(skill.content[:3000])
                    if len(skill.content) > 3000:
                        print(f"\n... (truncated, {len(skill.content)} chars total)")
                else:
                    print(f"[!] Skill not found: {skill_name}")
                continue
            
            # List objects
            if user_input == "/objects":
                if session.objects:
                    print(f"\nDiscovered Objects ({len(session.objects)}):")
                    for obj in session.objects.values():
                        print(f"  - {obj.name}")
                        if obj.fields:
                            print(f"    Fields: {', '.join(obj.fields[:5])}")
                        if obj.sensitive_fields:
                            print(f"    Sensitive: {', '.join(obj.sensitive_fields)}")
                else:
                    print("[*] No objects discovered yet")
                continue
            
            # List functions
            if user_input == "/functions":
                if session.functions:
                    print(f"\nDiscovered Functions ({len(session.functions)}):")
                    for func in session.functions.values():
                        print(f"  [{func.action_type:6}] {func.method} {func.endpoint}")
                else:
                    print("[*] No functions discovered yet")
                continue
            
            # Export findings
            if user_input.startswith("/export"):
                parts = user_input.split(maxsplit=1)
                filename = parts[1] if len(parts) > 1 else f"vexor-findings-{session.info.id}.json"
                
                export_data = {
                    "session_id": session.info.id,
                    "title": session.info.title,
                    "exported_at": datetime.now().isoformat(),
                    "credentials": len(session.credentials),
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
                        }
                        for v in session.get_vulnerabilities()
                    ],
                    "objects": [o.name for o in session.objects.values()],
                    "functions": [
                        f"{f.method} {f.endpoint}" 
                        for f in session.functions.values()
                    ],
                }
                
                with open(filename, 'w') as f:
                    json.dump(export_data, f, indent=2)
                print(f"[+] Exported to {filename}")
                continue
            
            # Show usage
            if user_input == "/usage":
                if agent:
                    usage = agent.get_usage_stats()
                    print(f"\nLLM Usage:")
                    print(f"  Model: {usage['model_id']}")
                    print(f"  Calls: {usage['call_count']}")
                    print(f"  Input tokens: {usage['total_input_tokens']:,}")
                    print(f"  Output tokens: {usage['total_output_tokens']:,}")
                    print(f"  Total tokens: {usage['total_tokens']:,}")
                    print(f"  Cost: ${usage['total_cost_usd']:.4f}")
                else:
                    print("[!] Agent not available")
                continue
            
            # Clear screen
            if user_input == "/clear":
                os.system('clear' if os.name != 'nt' else 'cls')
                continue
            
            # Unknown command
            if user_input.startswith("/"):
                print(f"[!] Unknown command: {user_input}")
                print("    Type /help for available commands")
                continue
            
            # Default: treat as chat/query
            if agent:
                print("[*] Free-form chat not yet implemented")
                print("    Use /test <file> or /analyze to test requests")
            else:
                print("[!] Agent not available")
        
        except KeyboardInterrupt:
            print("\n[*] Use /quit to exit")
        except EOFError:
            print("\n[*] Session saved. Goodbye!")
            break
    
    return 0


def cmd_sessions(args):
    """Manage sessions."""
    palace_path = Path(args.palace) if args.palace else DEFAULT_PALACE_PATH
    manager = SessionManager(palace_path, project=args.project or "default")
    
    if args.sessions_cmd == "list":
        print(f"\nSessions in {palace_path}:")
        print("-" * 60)
        sessions = list(manager.list_sessions(limit=20))
        if not sessions:
            print("No sessions found")
        else:
            for info in sessions:
                status = "ARCHIVED" if info.time_archived else "ACTIVE"
                print(f"  [{status:8}] {info.id}")
                print(f"             Title: {info.title}")
                print(f"             Updated: {datetime.fromtimestamp(info.time_updated/1000)}")
                print()
    
    elif args.sessions_cmd == "show":
        if not args.session_id:
            print("Usage: sessions show <session_id>")
            return 1
        session = manager.get_session(args.session_id)
        if not session:
            print(f"Session not found: {args.session_id}")
            return 1
        
        print(f"\nSession: {session.info.title}")
        print(f"ID: {session.info.id}")
        print(f"Created: {datetime.fromtimestamp(session.info.time_created/1000)}")
        print(f"\n{session.get_context_for_agent()}")
    
    elif args.sessions_cmd == "delete":
        if not args.session_id:
            print("Usage: sessions delete <session_id>")
            return 1
        confirm = input(f"Delete session {args.session_id}? [y/N] ")
        if confirm.lower() == 'y':
            manager.remove_session(args.session_id)
            print("Session deleted")
        else:
            print("Cancelled")
    
    return 0


def cmd_request(args):
    """Process a single HTTP request."""
    if not args.file:
        print("Usage: request -f <request_file>")
        return 1
    
    filepath = Path(args.file)
    if not filepath.exists():
        print(f"File not found: {filepath}")
        return 1
    
    with open(filepath) as f:
        raw_request = f.read()
    
    print(f"Processing: {filepath}")
    print("-" * 40)
    
    # Check LLM availability
    try:
        from vexor.llm import BedrockLLM
        llm = BedrockLLM()
        print(f"[+] LLM: {llm.config.model_id}")
        print(f"[+] Auth: {'API Key' if llm.use_api_key else 'AWS Credentials'}")
    except Exception as e:
        print(f"[!] LLM not available: {e}")
        print("    Set BEDROCK_API in .env or configure AWS credentials")
        return 1
    
    # Initialize
    palace_path = Path(args.palace) if args.palace else DEFAULT_PALACE_PATH
    skill_path = Path(args.skills) if args.skills else DEFAULT_SKILL_PATH
    
    manager = SessionManager(palace_path, project=args.project or "default")
    session = manager.create_session(title=f"Request: {filepath.name}")
    
    skill_loader = None
    if skill_path.exists():
        skill_loader = SkillLoader(skill_path)
        count = skill_loader.build_index()
        print(f"[+] Skills: {count}")
    
    # Process
    from vexor.agents import PentestAgent
    agent = PentestAgent(session, skill_loader=skill_loader)
    
    print("[*] Running security assessment...")
    result = agent.process_request(raw_request, credential_id=args.credential)
    
    # Display results
    print(f"\n{'='*60}")
    print("ASSESSMENT RESULTS")
    print('='*60)
    
    testers = result.get('testers_run', [])
    print(f"\nTesters dispatched: {len(testers)}")
    for t in testers:
        print(f"  - {t['tester']}")
    
    vulns = result.get('vulnerabilities_found', [])
    if vulns:
        print(f"\nVulnerabilities found: {len(vulns)}")
        for v in vulns:
            sev = v.get('severity', 'unknown').upper()
            print(f"  [{sev:8}] {v.get('title', 'Unknown')}")
            if v.get('endpoint'):
                print(f"             Endpoint: {v['endpoint']}")
    else:
        print("\nNo vulnerabilities found in this request.")
    
    print(f"\nSession ID: {session.info.id}")
    
    usage = agent.get_usage_stats()
    print(f"\nLLM Usage:")
    print(f"  Calls: {usage['call_count']}")
    print(f"  Tokens: {usage['total_tokens']:,}")
    print(f"  Cost: ${usage['total_cost_usd']:.4f}")
    
    return 0


def cmd_skills(args):
    """Search and view skills."""
    skill_path = Path(args.skills) if args.skills else DEFAULT_SKILL_PATH
    
    if not skill_path.exists():
        print(f"Skill directory not found: {skill_path}")
        return 1
    
    loader = SkillLoader(skill_path)
    count = loader.build_index()
    
    if args.skills_cmd == "stats":
        stats = loader.get_stats()
        print(f"\nSkill Statistics:")
        print(f"  Total: {stats['total_skills']}")
        print(f"  By type:")
        for t, c in stats['by_type'].items():
            print(f"    {t}: {c}")
        print(f"  Unique CWEs: {stats['unique_cwes']}")
        print(f"  Unique techs: {stats['unique_techs']}")
    
    elif args.skills_cmd == "search":
        if not args.query:
            print("Usage: skills search <query>")
            return 1
        skills = loader.search(args.query, limit=20)
        print(f"\nSkills matching '{args.query}':")
        for s in skills:
            print(f"  [{s.skill_type:12}] {s.name}")
            print(f"                {s.description[:60]}...")
    
    elif args.skills_cmd == "cwe":
        if not args.cwe_id:
            print("Usage: skills cwe <CWE-ID>")
            return 1
        skills = loader.search_by_cwe(args.cwe_id)
        print(f"\nSkills for {args.cwe_id}:")
        for s in skills:
            print(f"  - {s.name}: {s.description[:50]}...")
    
    elif args.skills_cmd == "load":
        if not args.skill_name:
            print("Usage: skills load <skill_name>")
            return 1
        skill = loader.load(args.skill_name)
        if skill:
            print(f"\n{skill.content}")
        else:
            print(f"Skill not found: {args.skill_name}")
    
    return 0


# ============================================================================
# Utilities
# ============================================================================

def check_aws_credentials() -> bool:
    """Check if AWS credentials are valid."""
    try:
        import boto3
        session = boto3.Session(profile_name=AWS_PROFILE)
        sts = session.client('sts', region_name='us-east-1')
        sts.get_caller_identity()
        return True
    except Exception:
        return False


# ============================================================================
# Main
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Vexor Security Agent CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--palace", help="***REMOVED*** path")
    parser.add_argument("--skills", help="Skills directory path")
    parser.add_argument("--project", help="Project name")
    
    subparsers = parser.add_subparsers(dest="command")
    
    # Interactive mode (default)
    interactive_parser = subparsers.add_parser("interactive", help="Interactive session")
    interactive_parser.add_argument("--session", help="Resume session ID")
    interactive_parser.add_argument("--title", help="Session title")
    
    # Sessions management
    sessions_parser = subparsers.add_parser("sessions", help="Manage sessions")
    sessions_parser.add_argument("sessions_cmd", choices=["list", "show", "delete"])
    sessions_parser.add_argument("session_id", nargs="?", help="Session ID")
    
    # Process request
    request_parser = subparsers.add_parser("request", help="Process HTTP request")
    request_parser.add_argument("-f", "--file", required=True, help="Request file")
    request_parser.add_argument("-c", "--credential", help="Credential ID to use")
    
    # Skills
    skills_parser = subparsers.add_parser("skills", help="Search/view skills")
    skills_parser.add_argument("skills_cmd", choices=["stats", "search", "cwe", "load"])
    skills_parser.add_argument("query", nargs="?", help="Search query")
    skills_parser.add_argument("--cwe-id", help="CWE ID")
    skills_parser.add_argument("--skill-name", help="Skill name to load")
    
    args = parser.parse_args()
    
    # Default to interactive mode
    if not args.command:
        args.command = "interactive"
        args.session = None
        args.title = None
    
    if args.command == "interactive":
        return cmd_interactive(args)
    elif args.command == "sessions":
        return cmd_sessions(args)
    elif args.command == "request":
        return cmd_request(args)
    elif args.command == "skills":
        return cmd_skills(args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    sys.exit(main())
