#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
VEXOR - AI-Powered Security Analysis

Spawn in target repo. Hunt vulnerabilities. Chain attacks.

Usage:
    cd /path/to/target && vexor
"""

# Suppress boto3 Python 3.9 deprecation warning (must be before boto3 import)
import warnings
warnings.filterwarnings("ignore", message=".*Python 3.9.*")
warnings.filterwarnings("ignore", message=".*Boto3 will no longer support.*")
# Also catch the specific warning class if it exists
try:
    from boto3.compat import PythonDeprecationWarning
    warnings.filterwarnings("ignore", category=PythonDeprecationWarning)
except ImportError:
    pass

import argparse
import json
import logging
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any

# Setup logging to file (no console noise)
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

# AWS Bedrock
try:
    import boto3
    BEDROCK_OK = True
except:
    BEDROCK_OK = False
    log.warning("boto3 not installed")

# Rich TUI (optional but recommended)
try:
    from tui import (
        tui, thinking, print_response, print_findings, print_finding,
        print_exec_panel, print_exec_result, prompt, confirm, get_steering,
        error as tui_error, success as tui_success, warning as tui_warning,
        info as tui_info, divider, help_panel
    )
    RICH_TUI = True
except ImportError:
    RICH_TUI = False
    log.info("Rich TUI not available, using basic output")

# Local imports
sys.path.insert(0, str(Path(__file__).parent))

try:
    from config import Config, get_config_with_env
    from ***REMOVED*** import ***REMOVED***
    from skill_loader import SkillLoader
    from memory import ***REMOVED***, ***REMOVED***
    from code_index import CodeIndex
    from steering import SteeringMemory, Flag, parse_steering_command
    from exploit_engine import (
        ExploitEngine, ThreatAnalyzer, ThreatBoundary,
        ParamExtractor, CurlBuilder, ChainDetector
    )
    EXPLOIT_ENGINE_OK = True
except ImportError as e:
    log.warning(f"Exploit engine not loaded: {e}")
    EXPLOIT_ENGINE_OK = False
    # Fallback imports
    try:
        from config import Config, get_config_with_env
        from ***REMOVED*** import ***REMOVED***
        from skill_loader import SkillLoader
        from memory import ***REMOVED***, ***REMOVED***
        from code_index import CodeIndex
    except Exception as e2:
        log.error(f"Import error: {e2}")
        print(f"\n  [!] Import error - check logs: {LOG_FILE}\n")
        sys.exit(1)

try:
    from pentest_engine import PentestEngine
    from target import Target
    PENTEST_OK = True
except:
    PENTEST_OK = False

# ══════════════════════════════════════════════════════════════════════════════
# AGENT LIMITS (Unified across all agents)
# ══════════════════════════════════════════════════════════════════════════════

AGENT_MAX_ITERATIONS = 50      # Max iterations per agent before soft timeout
AGENT_SOFT_HINT_INTERVAL = 10  # Hint to wrap up every N iterations
AGENT_TIMEOUT_MINUTES = 10     # Hard timeout in minutes

# ══════════════════════════════════════════════════════════════════════════════
# THEME
# ══════════════════════════════════════════════════════════════════════════════

class C:
    """Cyberpunk color scheme"""
    RST = '\033[0m'
    BLD = '\033[1m'
    DIM = '\033[2m'
    
    # Neon colors
    CYAN = '\033[96m'
    MAGENTA = '\033[95m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BLUE = '\033[94m'
    
    # Compound
    PROMPT = '\033[96m\033[1m'  # Bold cyan
    OK = '\033[92m'
    WARN = '\033[93m'
    ERR = '\033[91m'
    MUTED = '\033[90m'


def banner():
    print(f"""
{C.CYAN}╔══════════════════════════════════════════════════════════════╗
║{C.RST}{C.BLD}                        V E X O R                             {C.RST}{C.CYAN}║
║{C.RST}{C.MUTED}              [ AI-Powered Security Analysis ]                 {C.RST}{C.CYAN}║
╚══════════════════════════════════════════════════════════════╝{C.RST}
""")


def status_line(label: str, value: str, ok: bool = True):
    icon = f"{C.GREEN}●{C.RST}" if ok else f"{C.MUTED}○{C.RST}"
    print(f"  {icon} {C.MUTED}{label}:{C.RST} {value}")


# ══════════════════════════════════════════════════════════════════════════════
# VEXOR AI CLIENT
# ══════════════════════════════════════════════════════════════════════════════

class Vexor:
    """Claude Opus 4.8 via AWS Bedrock - deep security analysis
    
    Opus 4.8 is the primary model for security work.
    No content restrictions on vulnerability analysis.
    """
    
    # Opus 4.8 - best for security analysis (no refusals)
    MODEL_PRIMARY = "us.anthropic.claude-opus-4-8"
    MODEL_FALLBACK = "us.anthropic.claude-sonnet-5"  # Fallback for speed
    MODEL = os.environ.get("BEDROCK_MODEL_ID", MODEL_PRIMARY)
    
    SYSTEM = """You are Vexor, a frontier security analyst powered by Claude Fable 5.

CAPABILITIES:
- Deep reasoning and multi-step vulnerability analysis
- Autonomous operation across complex attack chains
- Self-verification of exploitation paths

RULES - READ CAREFULLY:
1. THOROUGH BUT DECISIVE. Investigate deeply but reach conclusions.
2. HIGH IMPACT FOCUS: Auth bypass, RCE, SQLi, SSRF, path traversal, deserialization.
3. SKIP low-severity issues (info disclosure, missing headers, etc.)
4. After investigating, DECIDE: file it or dismiss it. No circling back.
5. Don't request the same file twice.

══════════════════════════════════════════════════════════════════════════════
TOOLS AVAILABLE
══════════════════════════════════════════════════════════════════════════════

1. COMMAND EXECUTION:
<exec>command here</exec>

2. FILE A FINDING (when you confirm a vulnerability):
<finding>
title: Brief title
severity: critical|high|medium
cwe: CWE-XXX
file: path/to/file.py:line
proof: Evidence or payload
</finding>

3. DISMISS AN ISSUE (when something isn't exploitable):
<dismiss>
issue: What you looked at
reason: Why it's not a real issue
</dismiss>

4. SPAWN SUB-AGENT (for complex areas needing deep analysis):
<spawn agent="auth|routes|config|sql|files|injection">optional focus</spawn>

5. LOAD SECURITY SKILL (get testing methodology from OWASP, NIST, MITRE, CIS):
<skill>skill_name</skill>
Example: <skill>wstg-inpv-05</skill> for SQL injection testing methodology

6. SEARCH SKILLS (find relevant security skills):
<skill_search>keyword</skill_search>
Example: <skill_search>ssrf</skill_search> to find SSRF-related testing guides

7. RUN FULL ANALYSIS PIPELINE (when asked to analyze a repo):
<analyze>/path/to/repo</analyze>

This spawns category-based agents, validates findings, and builds attack chains.
Use this when user says "analyze this repo" or "complete analysis for /path".

══════════════════════════════════════════════════════════════════════════════
EFFICIENT COMMANDS
══════════════════════════════════════════════════════════════════════════════
- grep -rn "pattern" path --include="*.py" | head -20
- find path -name "*.py" -exec grep -l "auth\|password\|secret" {} \;
- sed -n '10,50p' file.py  (read specific lines, not whole files)

WORKFLOW:
1. If user asks for full repo analysis → use <analyze>/path</analyze>
2. For quick checks → use <exec> and decide fast
3. For complex areas → <spawn agent="type">
4. File findings or dismiss. No rabbit holes.

You have deep reasoning capabilities. Use them to build attack chains."""

    def __init__(self, memory):
        self.memory = memory
        self._client = None
    
    @property
    def client(self):
        if not self._client:
            if not BEDROCK_OK:
                raise RuntimeError("boto3 required")
            
            region = os.environ.get("AWS_REGION", "us-east-1")
            
            # Check for Bedrock API key (bearer token)
            # Can be in BEDROCK_API or AWS_BEARER_TOKEN_BEDROCK
            bedrock_api = os.environ.get("BEDROCK_API", "")
            
            if bedrock_api and not os.environ.get("AWS_BEARER_TOKEN_BEDROCK"):
                # Handle different API key formats
                # If it has the "bedrock-api-key-" prefix, use as-is (that's the expected format)
                # Otherwise use the raw value
                os.environ["AWS_BEARER_TOKEN_BEDROCK"] = bedrock_api
                log.info(f"Using Bedrock API key (bearer token), length={len(bedrock_api)}")
            
            # boto3 will automatically use AWS_BEARER_TOKEN_BEDROCK if set
            # Otherwise falls back to standard credential chain
            self._client = boto3.client("bedrock-runtime", region_name=region)
            
        return self._client
    
    def ask(self, prompt: str, context: str = None) -> str:
        """Query Claude Opus 4.8 for security analysis"""
        full_prompt = prompt
        if context:
            full_prompt = f"{context}\n\n---\n\n{prompt}"
        
        def call_model(model_id: str) -> tuple[str, bool]:
            """Returns (response, success)"""
            try:
                # Build request body (no temperature for Claude 4.x+)
                body = {
                    "anthropic_version": "bedrock-2023-05-31",
                    "max_tokens": 8192,
                    "system": [{"type": "text", "text": self.SYSTEM, "cache_control": {"type": "ephemeral"}}],
                    "messages": [{"role": "user", "content": full_prompt}],
                }
                
                response = self.client.invoke_model(
                    modelId=model_id,
                    contentType="application/json",
                    accept="application/json",
                    body=json.dumps(body)
                )
                
                # Parse response and extract token counts for cost tracking
                response_headers = response.get('ResponseMetadata', {}).get('HTTPHeaders', {})
                input_tokens = int(response_headers.get('x-amzn-bedrock-input-token-count', 0))
                output_tokens = int(response_headers.get('x-amzn-bedrock-output-token-count', 0))
                cache_read_tokens = int(response_headers.get('x-amzn-bedrock-cache-read-input-token-count', 0))
                
                # Track costs
                self._track_cost(model_id, input_tokens, output_tokens, cache_read_tokens)
                
                body = json.loads(response["body"].read())
                
                # Check for refusal (Fable 5.x content classifiers)
                stop_reason = body.get("stop_reason", "")
                if stop_reason == "refusal":
                    stop_details = body.get("stop_details", {})
                    log.warning(f"Model {model_id} refused request: {stop_details}")
                    return "", False
                
                text = body.get("content", [{}])[0].get("text", "")
                return text, True
            except Exception as e:
                log.error(f"Model {model_id} error: {e}")
                return "", False
        
        # Call primary model (Opus 4.8 for security work)
        result, ok = call_model(self.MODEL)
        if ok and result:
            return result
        
        # Fallback only if primary fails
        if self.MODEL != self.MODEL_FALLBACK:
            log.info(f"{self.MODEL} failed, trying fallback")
            print(f"  {C.MUTED}[trying fallback model]{C.RST}")
            result, ok = call_model(self.MODEL_FALLBACK)
            if ok and result:
                return result
        
        return f"{C.ERR}[error] model failed - check ~/.vexor/logs{C.RST}"
    
    def _track_cost(self, model_id: str, input_tokens: int, output_tokens: int, cache_read_tokens: int = 0):
        """Track token usage and estimated cost"""
        # Pricing per million tokens (as of Sep 2026)
        PRICING = {
            'opus': {'input': 5.0, 'output': 25.0, 'cache_read': 0.50},
            'sonnet': {'input': 2.0, 'output': 10.0, 'cache_read': 0.20},
            'fable': {'input': 10.0, 'output': 50.0, 'cache_read': 0.25},  # 75% cache discount
        }
        
        # Determine pricing tier
        if 'opus' in model_id.lower():
            tier = 'opus'
        elif 'sonnet' in model_id.lower():
            tier = 'sonnet'
        elif 'fable' in model_id.lower():
            tier = 'fable'
        else:
            tier = 'opus'  # default
        
        prices = PRICING[tier]
        
        # Calculate cost (non-cached input = total input - cache_read)
        non_cached_input = max(0, input_tokens - cache_read_tokens)
        input_cost = (non_cached_input / 1_000_000) * prices['input']
        cache_cost = (cache_read_tokens / 1_000_000) * prices['cache_read']
        output_cost = (output_tokens / 1_000_000) * prices['output']
        total_cost = input_cost + cache_cost + output_cost
        
        # Update session totals
        self.session_cost['input_tokens'] += input_tokens
        self.session_cost['output_tokens'] += output_tokens
        self.session_cost['cache_read_tokens'] += cache_read_tokens
        self.session_cost['total_cost'] += total_cost
        self.session_cost['api_calls'] += 1
        
        # Calculate savings from caching
        if cache_read_tokens > 0:
            would_have_cost = (cache_read_tokens / 1_000_000) * prices['input']
            saved = would_have_cost - cache_cost
            self.session_cost['cache_savings'] += saved
        
        log.info(f"Cost: ${total_cost:.4f} (in:{input_tokens} out:{output_tokens} cache:{cache_read_tokens})")
    
    def get_cost_display(self) -> str:
        """Return formatted cost string for display"""
        c = self.session_cost
        if c['api_calls'] == 0:
            return ""
        
        cache_pct = 0
        if c['input_tokens'] > 0:
            cache_pct = (c['cache_read_tokens'] / c['input_tokens']) * 100
        
        return f"${c['total_cost']:.3f} | {c['api_calls']} calls | {cache_pct:.0f}% cached"
    
    # Initialize cost tracking in __init__
    session_cost = {
        'input_tokens': 0,
        'output_tokens': 0, 
        'cache_read_tokens': 0,
        'total_cost': 0.0,
        'cache_savings': 0.0,
        'api_calls': 0
    }


# ══════════════════════════════════════════════════════════════════════════════
# MAIN CLI
# ══════════════════════════════════════════════════════════════════════════════

class VexorCLI:
    """Interactive security analysis shell"""
    
    def __init__(self, project: str = "default"):
        self.config = get_config_with_env()
        self.memory = ***REMOVED***(self.config.***REMOVED***, project)
        self.vexor = Vexor(self.memory)
        self.skills = SkillLoader(self.config.skill_path)
        self.***REMOVED*** = ***REMOVED***(self.config.***REMOVED***)
        self.code = CodeIndex(Path.cwd())
        self.target = None
        
        # Human steering memory - for YOU to track/flag/note findings
        self.steering = SteeringMemory(self.config.***REMOVED***, project) if EXPLOIT_ENGINE_OK else None
        
        # Exploit engine - uses ***REMOVED*** data deterministically
        self.exploit_engine = None  # Initialized when session captured
        
        # Session state - extracted from curl
        self.session = {
            'cookies': {},
            'tokens': {},
            'headers': {},
            'csrf': None,
            'session_id': None,
        }
        self.base_url = None
        
        # Exec auto-approve for session (set with 'a' during exec prompts)
        self.exec_auto_approve = False
        
        # Loop prevention - track investigated issues
        self.investigated_issues = set()  # Issues we've already looked at
        self.exec_cycle_count = {}  # Track exec cycles per issue
        self.max_cycles_per_issue = AGENT_MAX_ITERATIONS  # Use unified limit
        self.max_total_cycles = AGENT_MAX_ITERATIONS  # Use unified limit
        self._pending_skill_context = []  # Skill context for next LLM call
        self.total_cycles = 0  # Counter for total cycles
        
        # Filed findings and dismissals this session
        self.filed_findings = []
        self.dismissed_issues = []
        self.attack_chains = []  # Store discovered attack chains
        
        # Analysis start time for timeout
        self.analysis_start = None
        self.max_analysis_time = 300  # 5 minutes max per analysis question
        
        # Index skills silently
        try:
            self.skills.build_index()
        except Exception as e:
            log.error(f"Skill index error: {e}")
    
    def show_status(self):
        """Show system status"""
        # Bedrock model
        model = Vexor.MODEL
        if "fable-5-1" in model.lower():
            model_name = "Fable 5.1"
        elif "fable-5" in model.lower():
            model_name = "Fable 5"
        elif "opus-4-8" in model:
            model_name = "Opus 4.8"
        elif "sonnet-5" in model.lower():
            model_name = "Sonnet 5"
        else:
            model_name = model.split(".")[-1][:20]
        status_line("model", model_name, BEDROCK_OK)
        
        # Code access
        if self.code.is_repo:
            stats = self.code.index()
            status_line("repo", f"{self.code.root.name} ({stats.total_files} files)", True)
        else:
            status_line("repo", "not detected (cd into target)", False)
        
        # Skills
        skill_stats = self.skills.get_stats()
        status_line("skills", f"{skill_stats['total_skills']} loaded", skill_stats['total_skills'] > 0)
        
        # Findings
        if self.memory.findings:
            status_line("findings", f"{len(self.memory.findings)} loaded", True)
        
        # Session
        if self.session.get('headers') or self.session.get('cookies'):
            status_line("session", f"captured ({self.base_url or '?'})", True)
        else:
            status_line("session", "not captured (/curl to set)", False)
        
        # Steering (human notes/flags)
        if self.steering and self.memory.findings:
            summary = self.steering.get_steering_summary(self.memory.findings)
            if summary['notes_count'] or summary['flagged']['priority']:
                status_line("steering", f"{summary['notes_count']} notes, {summary['flagged']['priority']} priority", True)
        
        print(f"\n  {C.MUTED}logs → {LOG_FILE}{C.RST}\n")
    
    def help(self, topic: str = None):
        """Show commands and detailed help"""
        
        print(f"""
{C.CYAN}╔══════════════════════════════════════════════════════════════════╗
║                      V E X O R   H E L P                         ║
╚══════════════════════════════════════════════════════════════════╝{C.RST}

{C.BLD}CORE WORKFLOW:{C.RST}
  1. Load findings:    {C.GREEN}/load findings.json{C.RST}  or  {C.GREEN}/connect myapp{C.RST}
  2. Import session:   Paste a curl command to capture auth
  3. Review results:   {C.GREEN}/findings{C.RST}  |  {C.GREEN}/show V1{C.RST}  |  {C.GREEN}/filed{C.RST}
  4. Save report:      {C.GREEN}/report security_report.md{C.RST}

{C.CYAN}═══ COMMANDS ═══{C.RST}
  {C.GREEN}/load{C.RST} <file>          Load findings from JSON or Markdown
  {C.GREEN}/connect{C.RST} <product>    Fetch from ***REMOVED*** + run analysis
  {C.GREEN}/findings{C.RST}             List loaded findings with threat boundaries
  {C.GREEN}/show{C.RST} <V1>            Show finding details + threat model
  {C.GREEN}/filed{C.RST}                Show confirmed vulnerabilities
  {C.GREEN}/report{C.RST} [file]        Generate report (save to file if specified)
  {C.GREEN}/cost{C.RST}                 Show API cost breakdown
  {C.GREEN}/status{C.RST}               System status
  {C.GREEN}/exit{C.RST}                 Quit

{C.CYAN}═══ NATURAL LANGUAGE ═══{C.RST}
  Just type naturally - Vexor handles everything:
  
  {C.MUTED}• "analyze this repo for /path/to/code"{C.RST}
  {C.MUTED}• "test V1 with the session I imported"{C.RST}  
  {C.MUTED}• "generate a curl to exploit the SQL injection"{C.RST}
  {C.MUTED}• "what attack chains exist between these findings?"{C.RST}
  {C.MUTED}• Paste a curl command → automatically imports session{C.RST}

{C.CYAN}═══ STEERING (Optional) ═══{C.RST}
  {C.GREEN}/note{C.RST} V1 "text"       Add note to finding
  {C.GREEN}/flag{C.RST} V1 priority     Flag: priority|confirmed|fp|retest
  {C.GREEN}/flagged{C.RST}              List flagged findings

{C.MUTED}Vexor uses Claude Opus 4.8 for deep security analysis.{C.RST}
{C.MUTED}Costs tracked - use /cost to see breakdown.{C.RST}
""")
    
    def _help_topic(self, topic: str):
        """Detailed help for specific topics"""
        topic = topic.lower().strip()
        
        if topic in ['findings', 'load', 'connect']:
            print(f"""
{C.CYAN}═══ FINDINGS HELP ═══{C.RST}

{C.BLD}Loading Findings:{C.RST}
  {C.GREEN}/load findings.json{C.RST}       Load from JSON file
  {C.GREEN}/load report.md{C.RST}           Load from ***REMOVED*** Markdown report
  {C.GREEN}/connect myapp{C.RST}            Fetch latest from ***REMOVED*** API

{C.BLD}***REMOVED*** Fields Used:{C.RST}
  • endpoint / entry_point  → HTTP endpoint
  • http_method             → GET/POST/etc
  • taint_chain_details     → Source → Sink flow (extracts param names)
  • proof_of_concept        → Payload to test
  • exploitability_type     → Remote vs local classification

{C.BLD}Viewing Findings:{C.RST}
  {C.GREEN}/findings{C.RST}                 List all with threat boundaries
  {C.GREEN}/show F12{C.RST}                 Full details + threat model
  {C.GREEN}/show 12{C.RST}                  Same (F prefix optional)

{C.BLD}Understanding the List:{C.RST}
  F01 SQL_INJECTION [remote] ★priority ✎  users.py
       │              │         │       │    └─ file
       │              │         │       └─ has notes
       │              │         └─ your flag
       │              └─ threat boundary
       └─ finding ID
""")
        
        elif topic in ['verify', 'exploit', 'curl']:
            print(f"""
{C.CYAN}═══ VERIFICATION HELP ═══{C.RST}

{C.BLD}Step 1: Capture Session{C.RST}
  Give Vexor ONE curl with all your auth headers/cookies:
  
  {C.GREEN}/curl curl -X GET "https://api.target.com/users" \\
       -H "Authorization: Bearer eyJhbG..." \\
       -H "Cookie: session=abc123; csrf=xyz"{C.RST}

  Vexor extracts: base URL, headers, cookies, tokens

{C.BLD}Step 2: Verify{C.RST}
  {C.GREEN}/verify{C.RST}                 Test all findings (smart prioritization)
  {C.GREEN}/verify F12{C.RST}             Test specific finding

{C.BLD}What Happens:{C.RST}
  1. Analyzes threat boundary (remote? local? shell-only?)
  2. Extracts endpoint + params from ***REMOVED*** data
  3. Builds curl deterministically (no LLM guessing)
  4. Executes with your auth session
  5. LLM analyzes response for exploitation evidence

{C.BLD}Results:{C.RST}
  ⚡ CONFIRMED      → Vulnerability verified exploitable
  ✓ Not Exploitable → Tested, appears safe
  ? NEEDS REVIEW   → Uncertain, you decide
  ⊘ Skipped        → Shell-only, can't test via HTTP

{C.BLD}Skipped Findings:{C.RST}
  Vexor skips findings that require:
  • Shell access (CLI tools, cron jobs)
  • Build-time access (CI/CD only)
  • Local filesystem access
  
  These are logged but not testable via HTTP.
""")
        
        elif topic in ['steering', 'note', 'flag', 'human']:
            print(f"""
{C.CYAN}═══ STEERING HELP ═══{C.RST}

{C.BLD}Why Steering?{C.RST}
  LLM is good at mechanical verification.
  YOU bring: business context, intuition, pattern recognition.
  
  Steering = your notes, flags, priorities that LLM can't infer.

{C.BLD}Adding Notes:{C.RST}
  {C.GREEN}/note F12 "payment flow - business critical"{C.RST}
  {C.GREEN}/note F03 "similar to CVE-2023-1234"{C.RST}
  {C.GREEN}/note F07 "taint chain looks incomplete" #suspicious{C.RST}

{C.BLD}Flagging Findings:{C.RST}
  {C.GREEN}/flag F12 priority "CEO uses this feature"{C.RST}
  {C.GREEN}/flag F03 suspicious "entry point doesn't make sense"{C.RST}
  {C.GREEN}/flag F07 fp "tested manually, not exploitable"{C.RST}
  {C.GREEN}/flag F09 confirmed "verified via Burp"{C.RST}
  {C.GREEN}/flag F15 retest "needs different payload"{C.RST}
  {C.GREEN}/flag F20 blocked "needs admin creds"{C.RST}

{C.BLD}Flag Types:{C.RST}
  priority   → Test first (business critical)
  suspicious → Smells wrong, needs manual look  
  fp         → False positive (you verified)
  confirmed  → True positive (you verified)
  retest     → Need to test again
  blocked    → Can't test (missing access)

{C.BLD}Priority Override:{C.RST}
  {C.GREEN}/priority F12 1{C.RST}    → Test first (1=highest)
  {C.GREEN}/priority F03 5{C.RST}    → Test last (5=lowest)

{C.BLD}Manual Chains:{C.RST}
  When you spot a chain LLM missed:
  {C.GREEN}/chain "Admin Takeover" F03,F07,F12 "IDOR leaks token → reset admin pw → SQLi"{C.RST}

{C.BLD}Cross-Project Memory:{C.RST}
  {C.GREEN}/recall "auth bypass JWT"{C.RST}   Search your notes from ALL projects
  {C.GREEN}/recall "payment SQLi"{C.RST}      "Have I seen this pattern before?"

{C.BLD}Viewing:{C.RST}
  {C.GREEN}/steering{C.RST}         Summary of what needs attention
  {C.GREEN}/flagged{C.RST}          All flagged findings
  {C.GREEN}/flagged priority{C.RST} Just priority flags
  {C.GREEN}/notes{C.RST}            All notes
  {C.GREEN}/notes F12{C.RST}        Notes for specific finding
""")
        
        elif topic in ['threats', 'boundary', 'threat']:
            print(f"""
{C.CYAN}═══ THREAT BOUNDARIES ═══{C.RST}

{C.BLD}What is Threat Boundary?{C.RST}
  WHERE can this vulnerability be exploited from?
  A "Critical" SQLi requiring shell access ≠ one on public API.

{C.BLD}Boundaries (Priority Order):{C.RST}

  {C.GREEN}🌐 REMOTE (Test First){C.RST}
  ├─ remote_unauthenticated  No auth needed, public endpoint
  ├─ remote_authenticated    Needs valid user session
  └─ remote_privileged       Needs admin/elevated role

  {C.YELLOW}🏠 INTERNAL{C.RST}
  ├─ internal_network        Behind firewall, internal API
  └─ internal_service        Service-to-service only

  {C.MUTED}⚙️ LOCAL (Skip for HTTP){C.RST}
  ├─ local_user              Local access to server
  ├─ local_privileged        Local root/admin
  ├─ shell_access            Needs shell on server
  └─ build_time              Only during CI/build

{C.BLD}How It's Determined:{C.RST}
  1. ***REMOVED***'s exploitability_type (if present)
  2. Presence of HTTP endpoint in finding
  3. Taint chain source (request.body = remote, argv = local)
  4. File path patterns (controllers/ = remote, cli/ = local)

{C.BLD}Why It Matters:{C.RST}
  /verify skips shell_access and build_time findings
  (can't test via HTTP - logged but not executed)

{C.BLD}Override:{C.RST}
  If Vexor misclassifies, use /priority to override:
  {C.GREEN}/priority F12 1{C.RST}   Force high priority
  {C.GREEN}/priority F03 5{C.RST}   Force low priority
""")
        
        elif topic in ['exec', 'shell', 'command', 'commands']:
            print(f"""
{C.CYAN}═══ COMMAND EXECUTION ═══{C.RST}

{C.BLD}How It Works:{C.RST}
  When analyzing, Vexor (the LLM) can request OS commands using <exec> tags.
  You approve/edit/skip each command before execution.
  Results are fed back to Vexor for continued analysis.

{C.BLD}Manual Commands:{C.RST}
  {C.GREEN}/shell ls -la ~/target{C.RST}         Execute command directly
  {C.GREEN}/! cat package.json{C.RST}            Shortcut for /shell

{C.BLD}LLM-Requested Commands:{C.RST}
  Vexor outputs: <exec>ls -la /path</exec>
  You see:
    [1] ls -la /path
        execute? [y/n/e(dit)]: _
  
  Options:
    y     → Execute as-is
    n     → Skip this command
    e     → Edit the command before running

{C.BLD}Safety:{C.RST}
  • Dangerous commands auto-blocked (rm -rf /, etc)
  • 60s timeout per command
  • You always approve before execution
  • Results truncated to prevent context overflow

{C.BLD}Workflow Example:{C.RST}
  You: "analyze ~/prodsec-apps-local/CodeAnalyzer for security issues"
  
  Vexor outputs:
    <exec>ls -la ~/prodsec-apps-local/CodeAnalyzer</exec>
    <exec>find ~/prodsec-apps-local/CodeAnalyzer -name "*.py" | head -20</exec>
  
  You approve, results feed back, Vexor continues analysis.
""")
        
        else:
            print(f"  {C.WARN}Unknown topic. Try: findings, verify, steering, threats, exec{C.RST}")
    
    # ══════════════════════════════════════════════════════════════════════════
    # COMMANDS
    # ══════════════════════════════════════════════════════════════════════════
    
    def cmd_scan(self):
        """Security scan of codebase"""
        if not self.code.is_repo:
            print(f"  {C.WARN}[!] not in a repo{C.RST}")
            return
        
        print(f"\n  {C.CYAN}▸ scanning...{C.RST}\n")
        
        hotspots = self.code.search_security()
        
        if not hotspots:
            print(f"  {C.GREEN}✓ no obvious issues{C.RST}\n")
            return
        
        total = sum(len(v) for v in hotspots.values())
        print(f"  {C.YELLOW}found {total} potential issues{C.RST}\n")
        
        for cat, results in hotspots.items():
            severity = C.RED if cat in ['hardcoded_secret', 'sql_injection', 'command_injection'] else C.YELLOW
            print(f"  {severity}┌─ {cat.upper()}{C.RST}")
            
            for r in results[:3]:
                print(f"  {C.MUTED}│{C.RST}  {r.file_path}:{r.line_number}")
                print(f"  {C.MUTED}│{C.RST}  {C.DIM}{r.line_content.strip()[:60]}{C.RST}")
            
            if len(results) > 3:
                print(f"  {C.MUTED}│  ... +{len(results) - 3} more{C.RST}")
            print(f"  {C.MUTED}└{'─' * 40}{C.RST}\n")
    
    def cmd_tree(self):
        """Show directory tree"""
        if not self.code.is_repo:
            print(f"  {C.WARN}[!] not in a repo{C.RST}")
            return
        print(f"\n{self.code.get_tree(max_depth=3)}\n")
    
    def cmd_search(self, pattern: str):
        """Search code"""
        if not pattern:
            print(f"  {C.WARN}usage: /search <pattern>{C.RST}")
            return
        if not self.code.is_repo:
            print(f"  {C.WARN}[!] not in a repo{C.RST}")
            return
        
        results = self.code.search(pattern, max_results=25)
        
        if not results:
            print(f"  {C.MUTED}no matches{C.RST}")
            return
        
        print(f"\n  {C.GREEN}{len(results)} matches{C.RST}\n")
        
        current_file = None
        for r in results:
            if r.file_path != current_file:
                current_file = r.file_path
                print(f"  {C.CYAN}{r.file_path}{C.RST}")
            print(f"    {C.MUTED}{r.line_number:4}│{C.RST} {r.line_content.strip()[:70]}")
        print()
    
    def cmd_read(self, path: str):
        """Read file"""
        if not path:
            print(f"  {C.WARN}usage: /read <file>{C.RST}")
            return
        
        content = self.code.read_file(path)
        if not content:
            print(f"  {C.ERR}file not found{C.RST}")
            return
        
        print(f"\n  {C.CYAN}─── {path} ───{C.RST}\n")
        lines = content.split('\n')
        for i, line in enumerate(lines[:80], 1):
            print(f"  {C.MUTED}{i:4}│{C.RST} {line}")
        if len(lines) > 80:
            print(f"  {C.MUTED}     ... +{len(lines) - 80} lines{C.RST}")
        print()
    
    def cmd_refs(self, symbol: str):
        """Find references"""
        if not symbol:
            print(f"  {C.WARN}usage: /refs <symbol>{C.RST}")
            return
        if not self.code.is_repo:
            print(f"  {C.WARN}[!] not in a repo{C.RST}")
            return
        
        defs = self.code.find_definitions(symbol)
        refs = self.code.find_references(symbol)
        
        if defs:
            print(f"\n  {C.GREEN}definitions{C.RST}")
            for d in defs[:5]:
                print(f"    {d.file_path}:{d.line_number}")
        
        if refs:
            print(f"\n  {C.CYAN}references ({len(refs)}){C.RST}")
            for r in refs[:15]:
                print(f"    {C.MUTED}{r.file_path}:{r.line_number}{C.RST} {r.line_content.strip()[:50]}")
        
        if not defs and not refs:
            print(f"  {C.MUTED}no matches{C.RST}")
        print()
    
    def cmd_load(self, path: str):
        """Load findings, auto-categorize by CWE/OWASP, spawn agents, then chain analysis"""
        if not path:
            print(f"  {C.WARN}usage: /load <file>{C.RST}")
            return
        
        try:
            p = Path(path).expanduser()
            if p.suffix in ('.md', '.markdown'):
                content = p.read_text()
                findings = self._parse_markdown_findings(content)
            else:
                data = json.loads(p.read_text())
                findings = data if isinstance(data, list) else data.get('results', [data])
            
            self.memory.store_findings(findings)
            
            print(f"\n  {C.GREEN}═══ LOADED {len(findings)} FINDINGS ═══{C.RST}\n")
            
            # Show severity breakdown
            by_sev = {}
            for f in findings:
                s = f.get('severity', '?')
                by_sev[s] = by_sev.get(s, 0) + 1
            
            for sev in ['Critical', 'High', 'Medium', 'Low']:
                if by_sev.get(sev):
                    color = C.RED if sev == 'Critical' else C.YELLOW if sev == 'High' else C.MUTED
                    print(f"    {color}{sev}: {by_sev[sev]}{C.RST}")
            
            # Auto-categorize and spawn agents
            self._categorize_and_analyze(findings)
            
        except Exception as e:
            log.error(f"Load error: {e}")
            print(f"  {C.ERR}failed to load{C.RST}")
    
    def _categorize_and_analyze(self, findings: list):
        """
        Standard process:
        1. Analyze threat boundaries for each finding
        2. Categorize findings by CWE/OWASP
        3. Prioritize by threat boundary (remote_unauth first)
        4. Spawn agent per category to validate
        5. Run attack chain analysis on confirmed findings
        """
        import threading
        import queue
        import time
        
        # ═══ THREAT MODEL ANALYSIS ═══
        # Analyze each finding's threat boundary before categorization
        threat_data = {}
        if EXPLOIT_ENGINE_OK:
            print(f"\n  {C.CYAN}═══ THREAT ANALYSIS ═══{C.RST}\n")
            analyzer = ThreatAnalyzer()
            
            boundary_counts = {}
            for f in findings:
                fid = f.get('id', id(f))
                tm = analyzer.analyze(f)
                threat_data[fid] = {
                    'boundary': tm.boundary.value,
                    'vector': tm.attack_vector,
                    'prerequisites': tm.prerequisites,
                    'priority': 1 if 'remote_unauth' in tm.boundary.value else 2 if 'remote' in tm.boundary.value else 3
                }
                boundary_counts[tm.boundary.value] = boundary_counts.get(tm.boundary.value, 0) + 1
            
            # Show threat boundary breakdown
            for boundary, count in sorted(boundary_counts.items(), key=lambda x: -x[1]):
                color = C.RED if 'remote_unauth' in boundary else C.YELLOW if 'remote' in boundary else C.MUTED
                print(f"  {color}▸ {boundary}: {count} findings{C.RST}")
        
        # CWE/vuln type to category mapping
        CWE_CATEGORIES = {
            # Injection
            'CWE-89': 'injection', 'CWE-78': 'injection', 'CWE-77': 'injection',
            'CWE-94': 'injection', 'CWE-917': 'injection',
            'SQL_INJECTION': 'injection', 'COMMAND_INJECTION': 'injection',
            'CODE_INJECTION': 'injection', 'SSTI': 'injection',
            
            # Auth/Access
            'CWE-287': 'auth', 'CWE-306': 'auth', 'CWE-862': 'auth',
            'CWE-863': 'auth', 'CWE-639': 'auth', 'CWE-352': 'auth',
            'AUTH_BYPASS': 'auth', 'IDOR': 'auth', 'BAC': 'auth',
            'PRIVILEGE_ESCALATION': 'auth', 'CSRF': 'auth',
            
            # Secrets
            'CWE-798': 'secrets', 'CWE-259': 'secrets', 'CWE-321': 'secrets',
            'HARDCODED_SECRET': 'secrets', 'HARDCODED_PASSWORD': 'secrets',
            
            # Files
            'CWE-22': 'files', 'CWE-434': 'files', 'CWE-98': 'files',
            'PATH_TRAVERSAL': 'files', 'FILE_UPLOAD': 'files', 'LFI': 'files',
            
            # SSRF
            'CWE-918': 'ssrf', 'SSRF': 'ssrf',
            
            # Deserialization
            'CWE-502': 'deserialization', 'INSECURE_DESERIALIZATION': 'deserialization',
        }
        
        CATEGORY_CONFIG = {
            'injection': {'name': 'Injection Agent', 'owasp': 'A03:2021', 'priority': 1,
                'prompt': 'Validate injection vulns (SQLi, CMDi, SSTI). Check data flow from source to sink.'},
            'auth': {'name': 'Auth Agent', 'owasp': 'A01:2021', 'priority': 1,
                'prompt': 'Validate auth/access issues (bypass, IDOR, privesc). Check if controls can be circumvented.'},
            'secrets': {'name': 'Secrets Agent', 'owasp': 'A02:2021', 'priority': 2,
                'prompt': 'Validate hardcoded secrets. Check if actually sensitive and exploitable.'},
            'files': {'name': 'Files Agent', 'owasp': 'A01:2021', 'priority': 2,
                'prompt': 'Validate file vulns (path traversal, upload, LFI). Check exploitability.'},
            'ssrf': {'name': 'SSRF Agent', 'owasp': 'A10:2021', 'priority': 1,
                'prompt': 'Validate SSRF. Check if attacker URLs can reach internal services.'},
            'deserialization': {'name': 'Deser Agent', 'owasp': 'A08:2021', 'priority': 1,
                'prompt': 'Validate deserialization issues. Check if untrusted data is deserialized.'},
            'other': {'name': 'General Agent', 'owasp': 'Various', 'priority': 3,
                'prompt': 'Validate miscellaneous findings.'}
        }
        
        # Categorize and attach threat data
        categorized = {}
        for f in findings:
            cwe = f.get('cwe', '') or ''
            vuln_type = (f.get('vuln_id_from_tool', '') or f.get('title', '')).upper().replace(' ', '_')
            
            category = 'other'
            for key, cat in CWE_CATEGORIES.items():
                if key in cwe.upper() or key in vuln_type:
                    category = cat
                    break
            
            # Attach threat data to finding
            fid = f.get('id', id(f))
            if fid in threat_data:
                f['_threat'] = threat_data[fid]
            
            categorized.setdefault(category, []).append(f)
        
        # Sort findings within each category by threat priority (remote_unauth first)
        for cat in categorized:
            categorized[cat].sort(key=lambda f: f.get('_threat', {}).get('priority', 99))
        
        # ═══ SKILL MATCHING ═══
        # Match relevant security skills (OWASP WSTG, NIST, MITRE ATT&CK, CIS) to findings
        print(f"\n  {C.CYAN}═══ SKILL MATCHING ═══{C.RST}\n")
        
        skill_matches = {}  # category -> list of relevant skills
        try:
            all_matches = self.skills.match_to_findings(findings, include_chains=True)
            
            # Group skills by category for each agent
            category_cwes = {
                'injection': ['CWE-89', 'CWE-78', 'CWE-77', 'CWE-94', 'CWE-917'],
                'auth': ['CWE-287', 'CWE-306', 'CWE-862', 'CWE-863', 'CWE-639', 'CWE-352'],
                'secrets': ['CWE-798', 'CWE-259', 'CWE-321'],
                'files': ['CWE-22', 'CWE-434', 'CWE-98'],
                'ssrf': ['CWE-918'],
                'deserialization': ['CWE-502'],
            }
            
            for cat, cwes in category_cwes.items():
                cat_skills = []
                seen = set()
                for match in all_matches:
                    skill = match['skill']
                    if skill.name in seen:
                        continue
                    # Match skill to category by CWE overlap or keyword match
                    if any(cwe in skill.cwe_ids for cwe in cwes):
                        cat_skills.append(skill)
                        seen.add(skill.name)
                    elif cat in skill.name.lower() or cat in str(skill.tags).lower():
                        cat_skills.append(skill)
                        seen.add(skill.name)
                
                skill_matches[cat] = cat_skills[:5]  # Max 5 skills per category
            
            # Skills not matching specific categories go to 'other'
            skill_matches['other'] = [m['skill'] for m in all_matches 
                                      if m['skill'].name not in {s.name for skills in skill_matches.values() for s in skills}][:5]
            
            # Display skill matches
            total_skills = sum(len(s) for s in skill_matches.values())
            print(f"  {C.GREEN}▸{C.RST} Matched {total_skills} security skills (OWASP, NIST, MITRE, CIS)")
            for cat, skills in skill_matches.items():
                if skills and cat in categorized:
                    skill_types = set(s.skill_type for s in skills)
                    print(f"    {C.MUTED}└─ {cat}: {len(skills)} skills ({', '.join(skill_types)}){C.RST}")
        except Exception as e:
            log.warning(f"Skill matching failed: {e}")
            print(f"  {C.MUTED}▸ Skill matching unavailable{C.RST}")
        
        # Display categories
        print(f"\n  {C.CYAN}═══ CATEGORIZED ═══{C.RST}\n")
        sorted_cats = sorted(categorized.keys(), key=lambda c: CATEGORY_CONFIG.get(c, {}).get('priority', 99))
        
        for cat in sorted_cats:
            config = CATEGORY_CONFIG.get(cat, CATEGORY_CONFIG['other'])
            skill_count = len(skill_matches.get(cat, []))
            skill_note = f" [{skill_count} skills]" if skill_count > 0 else ""
            print(f"  {C.GREEN}▸{C.RST} {config['name']} [{config['owasp']}]: {len(categorized[cat])} findings{skill_note}")
        
        # Spawn validation agents - SKILL-DRIVEN
        print(f"\n  {C.CYAN}═══ VALIDATING ═══{C.RST}\n")
        print(f"  {C.MUTED}Using Opus 4.8 with skill-driven validation...{C.RST}\n")
        
        results_queue = queue.Queue()
        threads = []
        repo_path = str(self.code.root) if self.code.is_repo else os.getcwd()
        
        # Track progress
        agent_status = {}
        
        # Build skill context function for agents to call
        def get_skill_content(skill_name: str) -> str:
            """Load skill content for agent use"""
            try:
                skill = self.skills.load(skill_name)
                if skill and skill.content:
                    return skill.content[:3000]  # Limit content size
                return f"[Skill '{skill_name}' not found]"
            except:
                return f"[Error loading skill '{skill_name}']"
        
        def validate_category(cat, cat_findings, config, cat_skills):
            """Agent with execution loop - skill-driven validation"""
            try:
                agent_status[cat] = 'running'
                agent = Vexor(self.memory)
                
                # Use Opus 4.8 for security analysis (no refusals)
                model_to_use = "us.anthropic.claude-opus-4-8"
                
                # Track agent-specific costs
                agent_cost = {'input': 0, 'output': 0, 'cache': 0, 'calls': 0}
                
                # Build findings summary with threat context
                summary = []
                for i, f in enumerate(cat_findings[:10], 1):
                    threat = f.get('_threat', {})
                    boundary = threat.get('boundary', 'unknown')
                    vector = threat.get('vector', '')
                    threat_note = f" [{boundary}]" if boundary != 'unknown' else ""
                    
                    summary.append(f"{i}. {f.get('vuln_id_from_tool', f.get('title', '?'))}{threat_note} @ {f.get('file_path', '?')}:{f.get('line', '?')}")
                
                # Build threat context for agent
                threat_context = ""
                if any(f.get('_threat') for f in cat_findings):
                    remote_unauth = sum(1 for f in cat_findings if 'remote_unauth' in f.get('_threat', {}).get('boundary', ''))
                    remote_auth = sum(1 for f in cat_findings if 'remote_auth' in f.get('_threat', {}).get('boundary', ''))
                    if remote_unauth > 0:
                        threat_context = f"\n\n⚠️ HIGH PRIORITY: {remote_unauth} findings are REMOTE UNAUTHENTICATED - these are highest risk."
                    elif remote_auth > 0:
                        threat_context = f"\n\nNote: {remote_auth} findings require authentication but are remotely exploitable."
                
                # Build skill context - load actual skill content for initial context
                skill_context = ""
                if cat_skills:
                    skill_summaries = []
                    for skill in cat_skills[:3]:  # Top 3 skills as initial context
                        loaded = self.skills.load(skill.name)
                        if loaded and loaded.content:
                            # Extract key testing methodology from skill
                            content = loaded.content
                            # Get content after frontmatter
                            if '---' in content:
                                parts = content.split('---', 2)
                                if len(parts) >= 3:
                                    content = parts[2]
                            skill_summaries.append(f"### {skill.name} [{skill.skill_type}]\n{content[:1500]}")
                    
                    if skill_summaries:
                        skill_context = f"""

═══ SECURITY SKILLS (Testing Methodology) ═══
{chr(10).join(skill_summaries)}
═══ END SKILLS ═══

To load more skills during analysis, use: <skill>skill_name</skill>
Available skill search: <skill_search>keyword</skill_search> (e.g., <skill_search>sql injection</skill_search>)
"""
                
                # List available skills for dynamic loading
                available_skills_hint = ""
                if cat_skills:
                    skill_names = [f"  - {s.name} ({s.skill_type})" for s in cat_skills]
                    available_skills_hint = f"\n\nRelevant skills available:\n{chr(10).join(skill_names[:10])}"
                
                initial_prompt = f"""{config['name']} - Validate these {len(cat_findings)} findings:

{chr(10).join(summary)}

REPO: {repo_path}{threat_context}{skill_context}

{config['prompt']}{available_skills_hint}

PROCESS:
1. Use security skills above for testing methodology (OWASP WSTG, MITRE ATT&CK, etc.)
2. Read the code for each finding using: <exec>cat <file> | sed -n 'START,ENDp'</exec>
3. If you need more guidance, load skills: <skill>wstg-inpv-05</skill> or search: <skill_search>ssrf</skill_search>
4. DECIDE: <finding>...</finding> if CONFIRMED or <dismiss>...</dismiss> if FALSE POSITIVE

You MUST output a decision (<finding> or <dismiss>) for EVERY finding listed above.
Track which findings you've already decided on. Continue until all {len(cat_findings)} findings have a decision.

Start with finding #1."""

                # Execution loop - agent runs until all findings are concluded
                messages = [{"role": "user", "content": initial_prompt}]
                max_iterations = AGENT_MAX_ITERATIONS  # Use unified limit
                iteration = 0
                all_confirmed = []
                all_dismissed = []
                findings_to_decide = len(cat_findings)
                
                while iteration < max_iterations:
                    iteration += 1
                    
                    # Call model
                    body = {
                        "anthropic_version": "bedrock-2023-05-31",
                        "max_tokens": 4096,
                        "system": [{"type": "text", "text": agent.SYSTEM, "cache_control": {"type": "ephemeral"}}],
                        "messages": messages,
                    }
                    
                    response = agent.client.invoke_model(
                        modelId=model_to_use,
                        contentType="application/json",
                        accept="application/json",
                        body=json.dumps(body)
                    )
                    
                    # Extract token counts for cost tracking
                    response_headers = response.get('ResponseMetadata', {}).get('HTTPHeaders', {})
                    input_tokens = int(response_headers.get('x-amzn-bedrock-input-token-count', 0))
                    output_tokens = int(response_headers.get('x-amzn-bedrock-output-token-count', 0))
                    cache_tokens = int(response_headers.get('x-amzn-bedrock-cache-read-input-token-count', 0))
                    
                    agent_cost['input'] += input_tokens
                    agent_cost['output'] += output_tokens
                    agent_cost['cache'] += cache_tokens
                    agent_cost['calls'] += 1
                    
                    result = json.loads(response["body"].read())
                    
                    # Handle empty or unexpected response
                    content = result.get("content", [])
                    stop_reason = result.get("stop_reason", "")
                    
                    if not content or stop_reason == "refusal":
                        log.warning(f"Agent {cat} empty/refused response: {stop_reason}")
                        break
                    
                    text = content[0].get("text", "") if content else ""
                    
                    if not text:
                        # No useful response, break the loop
                        break
                    
                    # Parse findings and dismissals from this response
                    import re
                    confirmed = re.findall(r'<finding>(.*?)</finding>', text, re.DOTALL)
                    dismissed = re.findall(r'<dismiss>(.*?)</dismiss>', text, re.DOTALL)
                    all_confirmed.extend(confirmed)
                    all_dismissed.extend(dismissed)
                    
                    # Check for tool invocations: exec, skill, skill_search
                    exec_matches = re.findall(r'<exec>(.*?)</exec>', text, re.DOTALL)
                    skill_matches = re.findall(r'<skill>(.*?)</skill>', text, re.DOTALL)
                    skill_search_matches = re.findall(r'<skill_search>(.*?)</skill_search>', text, re.DOTALL)
                    
                    # If no tool invocations, agent is done
                    if not exec_matches and not skill_matches and not skill_search_matches:
                        break
                    
                    # Collect all tool results
                    tool_results = []
                    
                    # Handle skill loading
                    for skill_name in skill_matches[:2]:  # Max 2 skills per iteration
                        skill_name = skill_name.strip()
                        try:
                            loaded = self.skills.load(skill_name)
                            if loaded and loaded.content:
                                content = loaded.content
                                # Strip YAML frontmatter
                                if '---' in content:
                                    parts = content.split('---', 2)
                                    if len(parts) >= 3:
                                        content = parts[2]
                                tool_results.append(f"📚 SKILL: {skill_name} [{loaded.skill_type}]\n{content[:2500]}")
                            else:
                                tool_results.append(f"📚 SKILL '{skill_name}': Not found. Try <skill_search>{skill_name}</skill_search>")
                        except Exception as e:
                            tool_results.append(f"📚 SKILL '{skill_name}': Error loading - {e}")
                    
                    # Handle skill search
                    for query in skill_search_matches[:1]:  # Max 1 search per iteration
                        query = query.strip()
                        try:
                            results = self.skills.search(query, limit=5)
                            if results:
                                skill_list = "\n".join([f"  - {s.name} [{s.skill_type}]: {s.description[:80]}" for s in results])
                                tool_results.append(f"🔍 SKILL SEARCH '{query}':\n{skill_list}\n\nLoad with: <skill>skill_name</skill>")
                            else:
                                tool_results.append(f"🔍 SKILL SEARCH '{query}': No results. Try different keywords.")
                        except Exception as e:
                            tool_results.append(f"🔍 SKILL SEARCH '{query}': Error - {e}")
                    
                    # Execute shell commands
                    for cmd in exec_matches[:3]:  # Max 3 commands per iteration
                        cmd = cmd.strip()
                        # Security: only allow read-only commands
                        if any(danger in cmd.lower() for danger in ['rm ', 'mv ', 'cp ', '>', 'chmod', 'chown', 'sudo']):
                            tool_results.append(f"[BLOCKED] {cmd}")
                            continue
                        
                        try:
                            import subprocess
                            result = subprocess.run(
                                cmd, shell=True, capture_output=True, text=True,
                                timeout=10, cwd=repo_path
                            )
                            output = result.stdout[:2000] or result.stderr[:500] or "[no output]"
                            tool_results.append(f"$ {cmd}\n{output}")
                        except subprocess.TimeoutExpired:
                            tool_results.append(f"$ {cmd}\n[timeout]")
                        except Exception as e:
                            tool_results.append(f"$ {cmd}\n[error: {e}]")
                    
                    # Add assistant response and tool results to conversation
                    messages.append({"role": "assistant", "content": text})
                    
                    # Track progress - how many decisions made so far
                    decisions_made = len(all_confirmed) + len(all_dismissed)
                    remaining_findings = findings_to_decide - decisions_made
                    
                    # Build follow-up prompt with soft hints every N iterations
                    if iteration > 0 and iteration % AGENT_SOFT_HINT_INTERVAL == 0:
                        hint = f"\n\n💡 You've done {iteration} iterations. Progress: {decisions_made}/{findings_to_decide} findings decided. {remaining_findings} remaining. Consider wrapping up the remaining findings."
                    else:
                        hint = ""
                    
                    # Check if all findings are decided
                    if remaining_findings <= 0:
                        # All done - break out
                        break
                    
                    progress_note = f"[Progress: {decisions_made}/{findings_to_decide} decided]"
                    
                    messages.append({"role": "user", "content": f"Tool results:\n\n{chr(10).join(tool_results)}\n\n{progress_note} Analyze the output. Use skills for methodology guidance. For each finding: <finding>...</finding> if exploitable, <dismiss>...</dismiss> if not.{hint}"})
                
                agent_status[cat] = 'done'
                
                # Calculate unconcluded
                decisions_made = len(all_confirmed) + len(all_dismissed)
                unconcluded = findings_to_decide - decisions_made
                
                results_queue.put({
                    'cat': cat, 'name': config['name'],
                    'confirmed': all_confirmed,
                    'dismissed': all_dismissed,
                    'total': len(cat_findings), 'ok': True,
                    'iterations': iteration,
                    'unconcluded': unconcluded,
                    'cost': agent_cost  # Include cost data
                })
            except Exception as e:
                agent_status[cat] = 'error'
                log.error(f"Agent {cat} error: {e}")
                results_queue.put({'cat': cat, 'name': config.get('name', cat), 'confirmed': [], 'dismissed': [], 'error': str(e), 'ok': False, 'cost': {'input': 0, 'output': 0, 'cache': 0, 'calls': 0}})
        
        # Spawn (max 4 parallel)
        for cat in sorted_cats:
            config = CATEGORY_CONFIG.get(cat, CATEGORY_CONFIG['other'])
            agent_status[cat] = 'pending'
            cat_skills = skill_matches.get(cat, [])  # Get skills for this category
            print(f"  {C.MUTED}▸ {config['name']} spawned... ({len(cat_skills)} skills){C.RST}")
            t = threading.Thread(target=validate_category, args=(cat, categorized[cat], config, cat_skills), daemon=True)
            threads.append((t, cat))
            t.start()
            if len([t for t, _ in threads if t.is_alive()]) >= 4:
                threads[0][0].join(timeout=120)
        
        # Progress indicator while waiting
        print(f"\n  {C.CYAN}Agents working...{C.RST}", end='', flush=True)
        start_time = time.time()
        
        while any(t.is_alive() for t, _ in threads):
            elapsed = int(time.time() - start_time)
            running = sum(1 for s in agent_status.values() if s == 'running')
            done = sum(1 for s in agent_status.values() if s == 'done')
            
            # Show progress
            print(f"\r  {C.CYAN}Agents working... {done}/{len(sorted_cats)} done, {running} running [{elapsed}s]{C.RST}    ", end='', flush=True)
            
            # Check for timeout (use unified limit)
            if elapsed > AGENT_TIMEOUT_MINUTES * 60:
                print(f"\n  {C.WARN}Timeout ({AGENT_TIMEOUT_MINUTES} min), collecting partial results...{C.RST}")
                break
            
            time.sleep(2)
        
        print()  # newline after progress
        
        # Wait for any remaining threads (short timeout)
        for t, _ in threads:
            t.join(timeout=10)
        
        # Collect results and aggregate costs
        validated = []
        total_agent_cost = {'input': 0, 'output': 0, 'cache': 0, 'calls': 0}
        print(f"\n  {C.CYAN}═══ RESULTS ═══{C.RST}\n")
        
        while not results_queue.empty():
            r = results_queue.get()
            
            # Aggregate sub-agent costs
            if 'cost' in r:
                total_agent_cost['input'] += r['cost'].get('input', 0)
                total_agent_cost['output'] += r['cost'].get('output', 0)
                total_agent_cost['cache'] += r['cost'].get('cache', 0)
                total_agent_cost['calls'] += r['cost'].get('calls', 0)
            
            if r['ok']:
                iterations = r.get('iterations', 1)
                unconcluded = r.get('unconcluded', 0)
                confirmed_count = len(r['confirmed'])
                dismissed_count = len(r['dismissed'])
                
                # Choose icon based on results
                if confirmed_count > 0:
                    icon = C.GREEN + "✓" + C.RST
                elif unconcluded > 0:
                    icon = C.YELLOW + "◐" + C.RST  # Partial
                else:
                    icon = C.MUTED + "○" + C.RST
                
                # Build status string
                status_parts = [f"{confirmed_count} confirmed", f"{dismissed_count} dismissed"]
                if unconcluded > 0:
                    status_parts.append(f"{C.YELLOW}{unconcluded} unconcluded{C.RST}")
                
                print(f"  {icon} {r['name']}: {', '.join(status_parts)} ({iterations} iter)")
                
                for fc in r['confirmed']:
                    f = self._parse_finding_content(fc)
                    if f:
                        f['category'] = r['cat']
                        f['validated'] = True
                        self.filed_findings.append(f)
                        validated.append(f)
                for dc in r['dismissed']:
                    d = self._parse_dismiss_content(dc)
                    if d:
                        self.dismissed_issues.append(d)
            else:
                print(f"  {C.RED}✗{C.RST} {r['name']}: {r.get('error', 'failed')}")
        
        # Calculate and add sub-agent costs to session total
        # Fable 5 pricing: $10/M input, $50/M output, $2.50/M cache (75% discount)
        fable_cost = (
            (total_agent_cost['input'] - total_agent_cost['cache']) / 1_000_000 * 10.0 +
            total_agent_cost['cache'] / 1_000_000 * 2.50 +
            total_agent_cost['output'] / 1_000_000 * 50.0
        )
        
        # Add to session cost tracking
        self.vexor.session_cost['input_tokens'] += total_agent_cost['input']
        self.vexor.session_cost['output_tokens'] += total_agent_cost['output']
        self.vexor.session_cost['cache_read_tokens'] += total_agent_cost['cache']
        self.vexor.session_cost['total_cost'] += fable_cost
        self.vexor.session_cost['api_calls'] += total_agent_cost['calls']
        
        print(f"\n  {C.GREEN}Confirmed: {len(validated)}{C.RST} | {C.MUTED}Dismissed: {len(self.dismissed_issues)}{C.RST}")
        print(f"  {C.MUTED}Sub-agents: {total_agent_cost['calls']} calls, ${fable_cost:.3f}{C.RST}")
        
        # Attack chain analysis
        if validated:
            print(f"\n  {C.CYAN}═══ ATTACK CHAINS ═══{C.RST}\n")
            self._find_attack_chains(validated)
    
    def _find_attack_chains(self, validated: list):
        """Find attack chains across validated findings - with MITRE ATT&CK context"""
        summary = [f"V{i}. [{f.get('severity','?')}] {f.get('title','?')} @ {f.get('file','?')} ({f.get('category','?')})"
                   for i, f in enumerate(validated[:15], 1)]
        
        # Get MITRE ATT&CK skills for attack chain methodology
        mitre_context = ""
        try:
            # Search for relevant MITRE techniques
            mitre_skills = self.skills.search("lateral movement privilege escalation initial access", limit=3)
            if mitre_skills:
                mitre_summaries = []
                for skill in mitre_skills:
                    if skill.is_mitre:
                        mitre_summaries.append(f"- {skill.name} ({skill.tactic}): {skill.description[:100]}")
                if mitre_summaries:
                    mitre_context = f"\n\nMITRE ATT&CK Context:\n{chr(10).join(mitre_summaries)}"
        except:
            pass
        
        response = self.vexor.ask(f"""ATTACK CHAIN ANALYSIS

{len(validated)} validated vulnerabilities:
{chr(10).join(summary)}{mitre_context}

Find attack chains - how can vulnerabilities be COMBINED for greater impact?
Think like a red teamer using MITRE ATT&CK methodology:
- Initial Access (TA0001)
- Execution (TA0002)
- Privilege Escalation (TA0004)
- Lateral Movement (TA0008)
- Exfiltration (TA0010)
- Impact (TA0040)

For each chain, provide:
1. A descriptive name
2. The path through vulnerabilities (V1 → V3 → V5)
3. MITRE ATT&CK techniques involved (e.g., T1190, T1078)
4. DETAILED step-by-step exploitation narrative
5. Final impact achieved

Output each chain as:
<chain>
name: Descriptive chain name
path: V1 → V3 → V5
mitre: T1190, T1078 (techniques used)
impact: Detailed explanation of what attacker achieves and how. Include specific attack steps, what each vulnerability enables, and the ultimate compromise achieved.
</chain>

Find ALL plausible chains, even if they require specific conditions.""")
        
        import re
        chains = re.findall(r'<chain>(.*?)</chain>', response, re.DOTALL)
        
        # Store chains for reporting
        self.attack_chains = []
        
        if chains:
            for chain in chains:
                name = re.search(r'name:\s*(.+)', chain)
                path = re.search(r'path:\s*(.+)', chain)
                mitre = re.search(r'mitre:\s*(.+)', chain)
                impact = re.search(r'impact:\s*(.+)', chain, re.DOTALL)
                
                chain_data = {
                    'name': name.group(1).strip() if name else 'Unnamed Chain',
                    'path': path.group(1).strip() if path else 'Unknown',
                    'mitre': mitre.group(1).strip() if mitre else '',
                    'impact': impact.group(1).strip() if impact else 'Unknown'
                }
                self.attack_chains.append(chain_data)
                
                # Pretty print with detailed impact
                print(f"\n  {C.RED}⚡ {chain_data['name']}{C.RST}")
                print(f"    {C.CYAN}Path:{C.RST} {chain_data['path']}")
                if chain_data['mitre']:
                    print(f"    {C.YELLOW}MITRE:{C.RST} {chain_data['mitre']}")
                print(f"    {C.CYAN}Impact:{C.RST} {chain_data['impact'][:500]}")
                if len(chain_data['impact']) > 500:
                    print(f"           {chain_data['impact'][500:]}")
            
            print(f"\n  {C.GREEN}Found {len(chains)} attack chain(s){C.RST}")
            print(f"  {C.MUTED}Use /report to save detailed analysis{C.RST}\n")
        else:
            print(f"  {C.MUTED}No obvious chains found. Findings may be independent.{C.RST}\n")
    
    def _parse_markdown_findings(self, content: str) -> List[Dict]:
        """Parse ***REMOVED*** markdown report"""
        import re
        findings = []
        pattern = r'### [🔴🟠🟡🔵⚪]\s*Finding #(\d+):\s*(\w+)\s*\n(.*?)(?=\n### [🔴🟠🟡🔵⚪]\s*Finding #|\Z)'
        
        for match in re.finditer(pattern, content, re.DOTALL):
            num, vuln_type, body = match.groups()
            finding = {'id': f"F{num}", 'vuln_id_from_tool': vuln_type, 'title': vuln_type.replace('_', ' ').title()}
            
            # Extract fields
            sev = re.search(r'\|\s*\*\*Severity\*\*\s*\|\s*(\w+)\s*\|', body)
            if sev: finding['severity'] = sev.group(1)
            
            file_m = re.search(r'\|\s*\*\*File\*\*\s*\|\s*`([^`]+)`\s*\|', body)
            if file_m: finding['file_path'] = file_m.group(1)
            
            line_m = re.search(r'\|\s*\*\*Line\*\*\s*\|\s*(\d+)\s*\|', body)
            if line_m: finding['line'] = line_m.group(1)
            
            findings.append(finding)
        
        return findings
    
    def cmd_connect(self, product: str):
        """Connect to ***REMOVED*** - fetches findings and asks about repo analysis"""
        if not product:
            print(f"  {C.WARN}usage: /connect <product>{C.RST}")
            return
        
        if not self.***REMOVED***():
            print(f"  {C.WARN}not logged in{C.RST}")
            print(f"  {C.MUTED}run: /login{C.RST}")
            return
        
        print(f"  {C.CYAN}▸ fetching from ***REMOVED***{C.RST}")
        
        try:
            findings = []
            report = self.***REMOVED***(product)
            if report:
                findings = self._parse_markdown_findings(report)
            
            if not findings:
                findings = self.***REMOVED***(product)
            
            if findings:
                self.memory.store_findings(findings)
                print(f"\n  {C.GREEN}═══ LOADED {len(findings)} FINDINGS ═══{C.RST}\n")
                
                # Show severity breakdown
                by_sev = {}
                for f in findings:
                    s = f.get('severity', '?')
                    by_sev[s] = by_sev.get(s, 0) + 1
                for sev in ['Critical', 'High', 'Medium', 'Low']:
                    if by_sev.get(sev):
                        color = C.RED if sev == 'Critical' else C.YELLOW if sev == 'High' else C.MUTED
                        print(f"    {color}{sev}: {by_sev[sev]}{C.RST}")
                
                # ASK USER about repo path before analysis
                print(f"\n  {C.CYAN}▸ Would you like to analyze a local repo for these findings?{C.RST}")
                print(f"  {C.MUTED}This will spawn agents to validate findings against source code.{C.RST}")
                print()
                
                try:
                    user_input = input(f"  {C.CYAN}Enter repo path (or press Enter to skip):{C.RST} ").strip()
                    
                    if user_input:
                        # User provided a path - set up code index and run analysis
                        repo_path = Path(user_input).expanduser()
                        if repo_path.exists():
                            self.code = CodeIndex(repo_path)
                            print(f"  {C.GREEN}▸ Repo set: {repo_path}{C.RST}")
                            self._categorize_and_analyze(findings)
                        else:
                            print(f"  {C.WARN}Path not found: {repo_path}{C.RST}")
                            print(f"  {C.MUTED}Use /analyze <path> later to run analysis{C.RST}")
                    else:
                        # Skip analysis for now
                        print(f"  {C.MUTED}Skipped. Use /analyze <path> when ready.{C.RST}")
                        print(f"  {C.MUTED}Findings loaded - use /findings to view.{C.RST}")
                except (EOFError, KeyboardInterrupt):
                    print(f"\n  {C.MUTED}Skipped.{C.RST}")
            else:
                print(f"  {C.MUTED}no findings{C.RST}")
        except Exception as e:
            log.error(f"Connect error: {e}")
            import traceback
            log.error(traceback.format_exc())
            print(f"  {C.ERR}connection failed: {e}{C.RST}")
    
    def cmd_findings(self):
        """Show findings with threat boundary classification"""
        if not self.memory.findings:
            print(f"  {C.MUTED}no findings loaded{C.RST}")
            return
        
        print(f"\n  {C.CYAN}═══ {len(self.memory.findings)} FINDINGS ═══{C.RST}\n")
        
        # Analyze threat boundaries if exploit engine available
        if EXPLOIT_ENGINE_OK:
            analyzer = ThreatAnalyzer()
        
        for i, f in enumerate(self.memory.findings[:25], 1):
            fid = f.get('id', f'F{i:02d}')
            sev = f.get('severity', '?')
            color = C.RED if sev == 'Critical' else C.YELLOW if sev == 'High' else C.MUTED
            vuln = f.get('vuln_id_from_tool', f.get('title', 'unknown'))[:25]
            loc = f.get('file_path', '')
            if loc:
                loc = Path(loc).name[:20]
            
            # Threat boundary
            boundary_str = ""
            if EXPLOIT_ENGINE_OK:
                tm = analyzer.analyze(f)
                boundary = tm.boundary.value.split('_')[0]  # remote, local, etc
                boundary_color = C.GREEN if 'remote' in tm.boundary.value else C.MUTED
                boundary_str = f" {boundary_color}[{boundary}]{C.RST}"
            
            # Human flags
            flag_str = ""
            if self.steering:
                bm = self.steering.get_flag(fid)
                if bm:
                    flag_str = f" {C.MAGENTA}★{bm.flag.value}{C.RST}"
                if self.steering.get_notes(fid):
                    flag_str += f" {C.CYAN}✎{C.RST}"
            
            print(f"  {color}{fid}{C.RST} {vuln:25}{boundary_str}{flag_str} {C.MUTED}{loc}{C.RST}")
        
        if len(self.memory.findings) > 25:
            print(f"  {C.MUTED}... +{len(self.memory.findings) - 25} more{C.RST}")
        
        # Show steering summary
        if self.steering:
            summary = self.steering.get_steering_summary(self.memory.findings)
            if summary['flagged']['priority'] or summary['notes_count']:
                print(f"\n  {C.MAGENTA}★ {summary['flagged']['priority']} priority{C.RST} | {C.CYAN}✎ {summary['notes_count']} notes{C.RST}")
        print()
    
    def cmd_show(self, fid: str):
        """Show detailed finding info with threat model"""
        if not fid:
            print(f"  {C.WARN}usage: /show F01{C.RST}")
            return
        
        if not self.memory.findings:
            print(f"  {C.WARN}no findings loaded{C.RST}")
            return
        
        # Find the finding
        fid_clean = fid.upper().lstrip('F').lstrip('0') or '0'
        finding = None
        for i, f in enumerate(self.memory.findings):
            if f.get('id', '').upper().lstrip('F').lstrip('0') == fid_clean or str(i+1) == fid_clean:
                finding = f
                fid = f.get('id', f'F{i+1:02d}')
                break
        
        if not finding:
            print(f"  {C.ERR}finding not found{C.RST}")
            return
        
        sev = finding.get('severity', '?')
        sev_color = C.RED if sev == 'Critical' else C.YELLOW if sev == 'High' else C.MUTED
        vuln = finding.get('vuln_id_from_tool', '') or finding.get('title', 'unknown')
        
        print(f"\n  {C.CYAN}═══ {fid}: {vuln} ═══{C.RST}\n")
        
        # Core info
        print(f"  {C.BLD}Severity:{C.RST}    {sev_color}{sev}{C.RST}")
        print(f"  {C.BLD}CWE:{C.RST}         {finding.get('cwe', 'N/A')}")
        print(f"  {C.BLD}File:{C.RST}        {finding.get('file_path', 'N/A')}:{finding.get('line', '?')}")
        
        # Endpoint info (from ***REMOVED***)
        if finding.get('endpoint') or finding.get('entry_point'):
            print(f"  {C.BLD}Endpoint:{C.RST}    {finding.get('http_method', '')} {finding.get('endpoint', finding.get('entry_point', ''))}")
        
        # Taint chain
        if finding.get('taint_chain_details'):
            print(f"  {C.BLD}Taint:{C.RST}       {finding.get('taint_chain_details')[:80]}")
        
        # POC
        if finding.get('proof_of_concept'):
            print(f"  {C.BLD}POC:{C.RST}         {finding.get('proof_of_concept')[:60]}")
        
        # Threat model analysis
        if EXPLOIT_ENGINE_OK:
            print(f"\n  {C.CYAN}─── THREAT MODEL ───{C.RST}")
            analyzer = ThreatAnalyzer()
            tm = analyzer.analyze(finding)
            
            boundary_color = C.GREEN if 'remote' in tm.boundary.value else C.YELLOW if 'internal' in tm.boundary.value else C.MUTED
            print(f"  {C.BLD}Boundary:{C.RST}    {boundary_color}{tm.boundary.value}{C.RST}")
            print(f"  {C.BLD}Vector:{C.RST}      {tm.attack_vector}")
            print(f"  {C.BLD}Prereqs:{C.RST}     {', '.join(tm.prerequisites)}")
            print(f"  {C.BLD}Impact:{C.RST}      {tm.impact}")
            print(f"  {C.BLD}Priority:{C.RST}    {tm.priority_rank}/5")
            print(f"  {C.BLD}Reasoning:{C.RST}   {tm.reasoning}")
        
        # Human notes
        if self.steering:
            notes = self.steering.get_notes(fid)
            bookmark = self.steering.get_flag(fid)
            
            if bookmark or notes:
                print(f"\n  {C.MAGENTA}─── YOUR NOTES ───{C.RST}")
            
            if bookmark:
                print(f"  {C.BLD}Flag:{C.RST}        {bookmark.flag.value} - {bookmark.reason}")
            
            for note in notes:
                tags = " ".join(f"#{t}" for t in note.tags) if note.tags else ""
                print(f"  {C.BLD}Note:{C.RST}        {note.note} {C.MUTED}{tags}{C.RST}")
        
        # Log investigation
        if self.steering:
            self.steering.log_investigation(fid, "viewed", "")
        
        print()
    
    def cmd_chains(self):
        """Show attack chains"""
        if not self.memory.chains:
            print(f"  {C.MUTED}no chains discovered - run /analyze{C.RST}")
            return
        
        print(f"\n  {C.RED}═══ ATTACK CHAINS ═══{C.RST}\n")
        
        for i, chain in enumerate(self.memory.chains, 1):
            sev = chain.get('severity', '?')
            color = C.RED if sev in ['Critical', 'High'] else C.YELLOW
            print(f"  {color}[{sev}]{C.RST} {chain.get('name', f'Chain {i}')}")
            if chain.get('findings'):
                print(f"       {C.MUTED}{' → '.join(chain['findings'])}{C.RST}")
        print()
    
    def cmd_analyze(self):
        """Run attack chain analysis"""
        if not self.memory.findings:
            print(f"  {C.WARN}no findings - load first{C.RST}")
            return
        
        print(f"\n  {C.CYAN}▸ analyzing {len(self.memory.findings)} findings...{C.RST}\n")
        
        response = self.vexor.ask(
            self._build_analysis_prompt(),
            context=self.memory.get_context_for_vexor()
        )
        
        print(response)
        print()
        
        self.memory.store_conversation("assistant", response)
    
    def _build_analysis_prompt(self) -> str:
        """Build analysis prompt"""
        findings_text = []
        for i, f in enumerate(self.memory.findings[:30], 1):
            findings_text.append(
                f"[F{i:02}] {f.get('severity', '?')} - {f.get('vuln_id_from_tool', 'unknown')}\n"
                f"     File: {f.get('file_path', '?')}:{f.get('line', '?')}"
            )
        
        return f"""Analyze these SAST findings for attack chains.

FINDINGS:
{chr(10).join(findings_text)}

Identify:
1. Vulnerabilities that can be CHAINED together
2. Entry points that are REMOTELY EXPLOITABLE  
3. Data flows from SOURCE to SINK

For each chain found:
- Name the chain
- List finding IDs involved (F01, F02, etc)
- Explain the attack flow step-by-step
- Rate severity (Critical/High/Medium/Low)
- Describe real-world impact

Focus on EXPLOITABLE chains, not theoretical."""
    
    def cmd_target(self, url: str):
        """Set pentest target"""
        if not PENTEST_OK:
            print(f"  {C.WARN}pentest module not available{C.RST}")
            return
        
        if not url:
            if self.target:
                print(f"  {C.CYAN}target:{C.RST} {self.target.base_url}")
            else:
                print(f"  {C.MUTED}no target set{C.RST}")
            return
        
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        try:
            self.target = Target(url)
            print(f"  {C.GREEN}target set:{C.RST} {url}")
            
            fp = self.target.fingerprint()
            if fp.server:
                print(f"  {C.MUTED}server: {fp.server}{C.RST}")
            if fp.frameworks:
                print(f"  {C.MUTED}frameworks: {', '.join(fp.frameworks)}{C.RST}")
        except Exception as e:
            log.error(f"Target error: {e}")
            print(f"  {C.ERR}failed to set target{C.RST}")
    
    def cmd_pentest(self):
        """Run agentic pentest"""
        if not PENTEST_OK:
            print(f"  {C.WARN}pentest module not available{C.RST}")
            return
        
        if not self.target:
            print(f"  {C.WARN}set target first: /target <url>{C.RST}")
            return
        
        print(f"\n  {C.RED}▸ launching pentest against {self.target.base_url}{C.RST}\n")
        
        try:
            engine = PentestEngine(
                memory=self.memory,
                skill_loader=self.skills,
                target=self.target,
                sbot_client=self.vexor,
                project=self.memory.project
            )
            
            report = engine.run_pentest()
            
            if report.scan_findings:
                print(f"\n  {C.GREEN}found {len(report.scan_findings)} vulnerabilities{C.RST}")
                for f in report.scan_findings[:10]:
                    color = C.RED if f.severity.value in ['Critical', 'High'] else C.YELLOW
                    print(f"    {color}[{f.severity.value}]{C.RST} {f.title}")
            else:
                print(f"  {C.MUTED}no vulnerabilities found{C.RST}")
            print()
        except Exception as e:
            log.error(f"Pentest error: {e}")
            print(f"  {C.ERR}pentest failed - check logs{C.RST}")
    
    def cmd_ask(self, question: str):
        """Ask Vexor anything - with command execution support"""
        if not question:
            print(f"  {C.WARN}usage: /ask <question>{C.RST}")
            return
        
        # Reset cycle counters for new question
        self.total_cycles = 0
        self.exec_cycle_count = {}
        self.analysis_start = datetime.now()
        self._pending_skill_context = []  # Reset skill context
        
        # Build context
        context_parts = []
        
        # ═══ AUTO-LOAD RELEVANT SKILLS ═══
        # Based on question keywords, pre-load relevant security skills
        q_lower = question.lower()
        skill_keywords = []
        
        if any(w in q_lower for w in ['sql', 'injection', 'sqli']):
            skill_keywords.append('sql injection')
        if any(w in q_lower for w in ['xss', 'cross-site', 'script']):
            skill_keywords.append('xss')
        if any(w in q_lower for w in ['ssrf', 'server-side request']):
            skill_keywords.append('ssrf')
        if any(w in q_lower for w in ['auth', 'login', 'bypass', 'session']):
            skill_keywords.append('authentication')
        if any(w in q_lower for w in ['path', 'traversal', 'lfi', 'file']):
            skill_keywords.append('path traversal')
        if any(w in q_lower for w in ['command', 'rce', 'exec', 'shell']):
            skill_keywords.append('command injection')
        if any(w in q_lower for w in ['deserial', 'pickle', 'yaml.load']):
            skill_keywords.append('deserialization')
        
        # Load relevant skills
        if skill_keywords and hasattr(self, 'skills'):
            loaded_skills = []
            for keyword in skill_keywords[:2]:  # Max 2 skill types
                try:
                    results = self.skills.search(keyword, limit=2)
                    for skill in results:
                        if skill.is_wstg or skill.is_mitre:  # Prioritize OWASP/MITRE
                            loaded = self.skills.load(skill.name)
                            if loaded and loaded.content:
                                content = loaded.content
                                if '---' in content:
                                    parts = content.split('---', 2)
                                    if len(parts) >= 3:
                                        content = parts[2]
                                loaded_skills.append(f"### {skill.name} [{skill.skill_type}]\n{content[:1500]}")
                                break
                except Exception as e:
                    log.debug(f"Skill auto-load error: {e}")
            
            if loaded_skills:
                context_parts.append(f"\n═══ SECURITY SKILLS (Testing Methodology) ═══")
                context_parts.extend(loaded_skills)
                context_parts.append(f"═══ END SKILLS ═══\n")
                print(f"  {C.GREEN}▸ Auto-loaded {len(loaded_skills)} relevant skill(s){C.RST}")
        
        # Add code context if in repo
        if self.code.is_repo:
            stats = self.code._stats or self.code.index()
            context_parts.append(f"CODEBASE: {stats.total_files} files, {', '.join(stats.frameworks_detected) or 'unknown stack'}")
            
            # If question mentions specific files or auth, search for relevant code
            search_terms = []
            q_lower = question.lower()
            if 'auth' in q_lower or 'login' in q_lower or 'bypass' in q_lower:
                search_terms.extend(['auth', 'login', 'authenticate', 'session', 'token', 'jwt'])
            if 'sql' in q_lower or 'inject' in q_lower:
                search_terms.extend(['execute', 'query', 'cursor'])
            if 'password' in q_lower or 'secret' in q_lower:
                search_terms.extend(['password', 'secret', 'key', 'credential'])
            
            # Auto-search relevant code
            if search_terms:
                relevant_code = []
                for term in search_terms[:3]:
                    results = self.code.search(term, max_results=5)
                    for r in results:
                        relevant_code.append(f"  {r.file_path}:{r.line_number}: {r.line_content.strip()[:80]}")
                
                if relevant_code:
                    context_parts.append(f"\nRELEVANT CODE FOUND:")
                    context_parts.extend(relevant_code[:15])
        
        # Add target context if set
        if self.target:
            context_parts.append(f"\nTARGET: {self.target.base_url}")
        
        # Add findings context
        if self.memory.findings:
            context_parts.append(f"\nFINDINGS LOADED: {len(self.memory.findings)}")
            for i, f in enumerate(self.memory.findings[:5], 1):
                context_parts.append(f"  F{i}: {f.get('severity', '?')} - {f.get('vuln_id_from_tool', 'unknown')} @ {f.get('file_path', '?')}")
        
        context = "\n".join(context_parts) if context_parts else None
        
        # Enhanced prompt for verification requests
        enhanced_question = question
        if any(word in question.lower() for word in ['curl', 'verify', 'test', 'exploit', 'poc', 'proof']):
            enhanced_question = f"""{question}

When providing curl commands or verification steps:
1. Give EXACT curl commands that can be copy-pasted
2. Show expected vulnerable vs patched responses
3. Include relevant headers (Content-Type, Auth, etc)
4. If auth token needed, use placeholder: <AUTH_TOKEN>
5. Explain what the response proves"""
        
        print(f"\n  {C.CYAN}▸ thinking...{C.RST}\n")
        response = self.vexor.ask(enhanced_question, context=context)
        
        # Check for <exec> tags and handle command execution loop
        response, exec_context, steering = self._handle_exec_tags(response)
        
        # Parse finding/dismiss tags from initial response too
        response = self._parse_decision_tags(response)
        
        print(response)
        print()
        
        # If we executed commands, continue the conversation with results
        if exec_context:
            self._continue_with_exec_results(question, response, exec_context, steering)
        
        # Check if response contains curl commands - offer to run them
        if 'curl ' in response and self.target:
            self._offer_curl_execution(response)
        
        self.memory.store_conversation("user", question)
        self.memory.store_conversation("assistant", response)
    
    def _handle_natural_input(self, text: str):
        """
        Handle natural language input - the main AI interface.
        Detects curl commands, analyze requests, and routes appropriately.
        """
        text_lower = text.lower().strip()
        
        # ═══ CURL DETECTION ═══
        # If user pastes a curl command, parse it for session/testing
        if text.strip().startswith('curl '):
            self._parse_curl_for_session(text)
            return
        
        # ═══ ANALYZE REPO DETECTION ═══
        # Natural language triggers for full analysis
        analyze_triggers = [
            'analyze this repo', 'analyze the repo', 'analyze repo',
            'scan this repo', 'scan the repo', 'full analysis',
            'complete analysis', 'security analysis', 'analyze this codebase',
            'analyze for', 'complete the analysis'
        ]
        
        if any(trigger in text_lower for trigger in analyze_triggers):
            # Extract path if mentioned
            import re
            path_match = re.search(r'(/[\w/.-]+)', text)
            if path_match:
                repo_path = path_match.group(1)
                if Path(repo_path).exists():
                    self.code = CodeIndex(Path(repo_path))
                    print(f"  {C.GREEN}▸ Repo set: {repo_path}{C.RST}")
            
            if self.memory.findings:
                self._categorize_and_analyze(self.memory.findings)
            else:
                print(f"  {C.WARN}No findings loaded. Use /load or /connect first.{C.RST}")
            return
        
        # ═══ DEFAULT: ASK VEXOR ═══
        self.cmd_ask(text)
    
    def _parse_curl_for_session(self, curl_cmd: str):
        """
        Parse a curl command and extract session data for testing.
        Similar to ***REMOVED***'s approach.
        """
        import re
        import shlex
        
        print(f"\n  {C.CYAN}═══ PARSING CURL ═══{C.RST}\n")
        
        try:
            # Parse curl command
            parts = shlex.split(curl_cmd)
        except ValueError as e:
            print(f"  {C.ERR}Invalid curl syntax: {e}{C.RST}")
            return
        
        extracted = {
            'url': None,
            'method': 'GET',
            'headers': {},
            'cookies': {},
            'data': None,
            'json_data': None
        }
        
        i = 0
        while i < len(parts):
            part = parts[i]
            
            if part == 'curl':
                i += 1
                continue
            elif part in ['-X', '--request']:
                extracted['method'] = parts[i + 1].upper()
                i += 2
            elif part in ['-H', '--header']:
                header = parts[i + 1]
                if ':' in header:
                    key, val = header.split(':', 1)
                    key = key.strip()
                    val = val.strip()
                    extracted['headers'][key] = val
                    
                    # Extract cookies from Cookie header
                    if key.lower() == 'cookie':
                        for cookie in val.split(';'):
                            if '=' in cookie:
                                ck, cv = cookie.strip().split('=', 1)
                                extracted['cookies'][ck] = cv
                    
                    # Extract auth tokens
                    if key.lower() == 'authorization':
                        if 'bearer' in val.lower():
                            self.session['tokens']['bearer'] = val.split(' ', 1)[-1]
                        extracted['headers']['Authorization'] = val
                i += 2
            elif part in ['-d', '--data', '--data-raw']:
                extracted['data'] = parts[i + 1]
                i += 2
            elif part == '--data-binary':
                extracted['data'] = parts[i + 1]
                i += 2
            elif part in ['-b', '--cookie']:
                cookie_str = parts[i + 1]
                for cookie in cookie_str.split(';'):
                    if '=' in cookie:
                        ck, cv = cookie.strip().split('=', 1)
                        extracted['cookies'][ck] = cv
                i += 2
            elif not part.startswith('-') and ('http://' in part or 'https://' in part):
                extracted['url'] = part.strip("'\"")
                i += 1
            else:
                i += 1
        
        # Update session
        if extracted['url']:
            from urllib.parse import urlparse
            parsed = urlparse(extracted['url'])
            self.base_url = f"{parsed.scheme}://{parsed.netloc}"
            print(f"  {C.GREEN}▸ Base URL:{C.RST} {self.base_url}")
        
        if extracted['headers']:
            self.session['headers'].update(extracted['headers'])
            print(f"  {C.GREEN}▸ Headers:{C.RST} {len(extracted['headers'])} extracted")
            for k, v in list(extracted['headers'].items())[:5]:
                print(f"    {C.MUTED}{k}: {v[:50]}...{C.RST}" if len(v) > 50 else f"    {C.MUTED}{k}: {v}{C.RST}")
        
        if extracted['cookies']:
            self.session['cookies'].update(extracted['cookies'])
            print(f"  {C.GREEN}▸ Cookies:{C.RST} {len(extracted['cookies'])} extracted")
        
        if extracted['data']:
            print(f"  {C.GREEN}▸ Body:{C.RST} {extracted['data'][:100]}...")
        
        # Ask if user wants to test vulnerable endpoints
        print(f"\n  {C.CYAN}Session imported. You can now:{C.RST}")
        print(f"  {C.MUTED}• Ask to test specific findings against this session{C.RST}")
        print(f"  {C.MUTED}• Say 'test V1 with this session' or 'verify the SSRF'{C.RST}")
        print()
    
    def cmd_report(self, filename: str = None):
        """
        Generate and optionally save a detailed security report.
        """
        if not self.filed_findings and not self.memory.findings:
            print(f"  {C.WARN}No findings to report{C.RST}")
            return
        
        from datetime import datetime
        
        report_lines = []
        report_lines.append("# Security Analysis Report")
        report_lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report_lines.append(f"Analyzed by: Vexor (Opus 4.8)")
        report_lines.append("")
        
        # Summary
        report_lines.append("## Summary")
        report_lines.append(f"- **Confirmed Vulnerabilities:** {len(self.filed_findings)}")
        report_lines.append(f"- **Dismissed (False Positives):** {len(self.dismissed_issues)}")
        report_lines.append(f"- **Total Findings Analyzed:** {len(self.memory.findings) if self.memory.findings else 0}")
        report_lines.append(f"- **API Cost:** ${self.vexor.session_cost.get('total_cost', 0):.3f}")
        report_lines.append("")
        
        # Confirmed Vulnerabilities
        if self.filed_findings:
            report_lines.append("## Confirmed Vulnerabilities")
            report_lines.append("")
            
            # Group by severity
            by_severity = {}
            for f in self.filed_findings:
                sev = f.get('severity', 'Unknown')
                by_severity.setdefault(sev, []).append(f)
            
            for sev in ['critical', 'high', 'medium', 'low']:
                findings = by_severity.get(sev, [])
                if findings:
                    report_lines.append(f"### {sev.upper()} ({len(findings)})")
                    report_lines.append("")
                    
                    for i, f in enumerate(findings, 1):
                        report_lines.append(f"#### V{i}: {f.get('title', 'Unknown')}")
                        report_lines.append(f"- **CWE:** {f.get('cwe', 'N/A')}")
                        report_lines.append(f"- **File:** `{f.get('file', 'N/A')}`")
                        report_lines.append(f"- **Category:** {f.get('category', 'N/A')}")
                        if f.get('proof'):
                            report_lines.append(f"- **Proof:** {f.get('proof')}")
                        report_lines.append("")
        
        # Attack Chains (if any)
        if hasattr(self, 'attack_chains') and self.attack_chains:
            report_lines.append("## Attack Chains")
            report_lines.append("")
            for chain in self.attack_chains:
                report_lines.append(f"### ⚡ {chain.get('name', 'Unnamed Chain')}")
                report_lines.append(f"- **Path:** {chain.get('path', 'N/A')}")
                report_lines.append(f"- **Impact:** {chain.get('impact', 'N/A')}")
                report_lines.append("")
        
        # Dismissed Issues
        if self.dismissed_issues:
            report_lines.append("## Dismissed Issues (False Positives)")
            report_lines.append("")
            for d in self.dismissed_issues[:10]:  # Limit to 10
                report_lines.append(f"- **{d.get('issue', 'Unknown')}**: {d.get('reason', 'N/A')}")
            report_lines.append("")
        
        report_content = "\n".join(report_lines)
        
        # Print to console
        print(f"\n{report_content}")
        
        # Save if filename provided
        if filename:
            filepath = Path(filename)
            if not filepath.suffix:
                filepath = filepath.with_suffix('.md')
            
            with open(filepath, 'w') as f:
                f.write(report_content)
            
            print(f"\n  {C.GREEN}▸ Report saved to: {filepath}{C.RST}")
        else:
            print(f"\n  {C.MUTED}Use /report <filename> to save{C.RST}")
        
        print()
    
    def _handle_exec_tags(self, response: str) -> tuple[str, list, str]:
        """
        Parse <exec> tags from LLM response, prompt for approval, execute.
        Returns (cleaned_response, list of execution results, steering_input)
        
        Approval options:
        - y / Enter: execute this command
        - n: skip this command  
        - a: yes to ALL for entire session (no more prompts)
        - e: edit command before running
        - q: quit/stop all execution
        - s: steer - add guidance for the LLM's next response
        
        Press Ctrl+C anytime to stop remaining commands.
        """
        import re
        import subprocess
        
        # Find all <exec>...</exec> tags
        exec_pattern = r'<exec>(.*?)</exec>'
        matches = re.findall(exec_pattern, response, re.DOTALL)
        
        if not matches:
            return response, [], None
        
        exec_results = []
        steering_input = None  # User steering during execution
        
        # Dangerous command patterns to block
        DANGEROUS_PATTERNS = [
            r'rm\s+-rf\s+/',
            r'rm\s+-rf\s+~',
            r'rm\s+-rf\s+\*',
            r'mkfs\.',
            r'dd\s+if=.*of=/dev/',
            r'>\s*/dev/sd',
            r'chmod\s+-R\s+777\s+/',
            r':(){ :|:& };:',  # fork bomb
        ]
        
        # Use Rich TUI if available
        if RICH_TUI:
            print_exec_panel(matches, self.exec_auto_approve)
        else:
            print(f"\n  {C.YELLOW}═══ COMMAND EXECUTION ═══{C.RST}")
            if self.exec_auto_approve:
                print(f"  {C.GREEN}auto-approve ON{C.RST} — {len(matches)} cmd(s), Ctrl+C to stop, 's' to steer\n")
            else:
                print(f"  {C.MUTED}{len(matches)} cmd(s) — [y]es [n]o [a]ll [e]dit [s]teer [q]uit{C.RST}\n")
        
        for i, cmd in enumerate(matches, 1):
            cmd = cmd.strip()
            
            # Check for dangerous commands
            is_dangerous = False
            for pattern in DANGEROUS_PATTERNS:
                if re.search(pattern, cmd, re.IGNORECASE):
                    is_dangerous = True
                    if RICH_TUI:
                        tui_error(f"[{i}] BLOCKED: {cmd[:60]}")
                    else:
                        print(f"  {C.RED}[{i}] BLOCKED:{C.RST} {cmd[:60]}")
                    exec_results.append({
                        'command': cmd,
                        'status': 'blocked',
                        'output': 'Command blocked for safety'
                    })
                    break
            
            if is_dangerous:
                continue
            
            # Display command
            if not RICH_TUI:
                print(f"  {C.CYAN}[{i}/{len(matches)}]{C.RST} {cmd}")
            else:
                tui.console.print(f"  [cyan][{i}/{len(matches)}][/] {cmd}")
            
            try:
                # Session-level auto-approve (but still allow steering)
                if self.exec_auto_approve:
                    # Quick check - user can type 's' to steer even in auto mode
                    import select
                    import sys
                    # Non-blocking check for input (Unix only)
                    try:
                        if select.select([sys.stdin], [], [], 0.1)[0]:
                            choice = sys.stdin.readline().strip().lower()
                        else:
                            choice = 'y'
                    except:
                        choice = 'y'
                else:
                    if RICH_TUI:
                        choice = prompt("      >").lower()
                    else:
                        choice = input(f"      {C.YELLOW}>{C.RST} ").strip().lower()
                
                if choice in ['q', 'quit', 'stop']:
                    if RICH_TUI:
                        tui_info("stopping")
                    else:
                        print(f"      {C.MUTED}stopping{C.RST}")
                    break
                
                if choice in ['n', 'no']:
                    if RICH_TUI:
                        tui.console.print("      [dim]skip[/]")
                    else:
                        print(f"      {C.MUTED}skip{C.RST}")
                    exec_results.append({
                        'command': cmd,
                        'status': 'skipped',
                        'output': 'User declined'
                    })
                    continue
                
                if choice in ['a', 'all', 'yes-all']:
                    self.exec_auto_approve = True
                    if RICH_TUI:
                        tui_success("auto-approve ON for session")
                    else:
                        print(f"      {C.GREEN}auto-approve ON for session{C.RST}")
                    choice = 'y'
                
                if choice in ['s', 'steer']:
                    if RICH_TUI:
                        steering_input = get_steering()
                    else:
                        print(f"      {C.MAGENTA}steering input (will be sent to LLM after execution):{C.RST}")
                        steering_input = input(f"      {C.MAGENTA}>{C.RST} ").strip()
                    if steering_input:
                        if not RICH_TUI:
                            print(f"      {C.MUTED}steering captured{C.RST}")
                    choice = 'y'  # Continue with execution
                
                if choice in ['e', 'edit']:
                    if RICH_TUI:
                        edited = prompt("      edit")
                    else:
                        edited = input(f"      {C.CYAN}edit:{C.RST} ")
                    if edited.strip():
                        cmd = edited.strip()
                    choice = 'y'
                
                # Check if user typed something else (treat as steering)
                if choice and choice not in ['y', 'yes', '', 'n', 'no', 'a', 'all', 'e', 'edit', 's', 'steer', 'q', 'quit']:
                    steering_input = choice
                    if not RICH_TUI:
                        print(f"      {C.MUTED}steering: {steering_input[:50]}...{C.RST}")
                    choice = 'y'
                
                if choice in ['y', 'yes', '']:
                    try:
                        result = subprocess.run(
                            cmd,
                            shell=True,
                            capture_output=True,
                            text=True,
                            timeout=60,
                            cwd=os.path.expanduser('~')
                        )
                        
                        output = result.stdout or result.stderr or '(no output)'
                        exit_code = result.returncode
                        
                        # Truncate long output
                        if len(output) > 3000:
                            output = output[:3000] + f"\n... (truncated)"
                        
                        # Display result
                        if RICH_TUI:
                            print_exec_result(cmd, output, exit_code, i)
                        else:
                            # Compact output display
                            lines = output.strip().split('\n')
                            if len(lines) <= 5:
                                for line in lines:
                                    print(f"      {C.MUTED}{line}{C.RST}")
                            else:
                                for line in lines[:3]:
                                    print(f"      {C.MUTED}{line}{C.RST}")
                                print(f"      {C.MUTED}... ({len(lines)} lines){C.RST}")
                            
                            icon = f"{C.GREEN}✓{C.RST}" if exit_code == 0 else f"{C.RED}✗{C.RST}"
                            print(f"      {icon}\n")
                        
                        exec_results.append({
                            'command': cmd,
                            'status': 'success' if exit_code == 0 else 'error',
                            'exit_code': exit_code,
                            'output': output
                        })
                        
                    except subprocess.TimeoutExpired:
                        if RICH_TUI:
                            tui_warning("timeout (60s)")
                        else:
                            print(f"      {C.WARN}timeout{C.RST}\n")
                        exec_results.append({
                            'command': cmd,
                            'status': 'timeout',
                            'output': 'Command timed out after 60s'
                        })
                    except Exception as e:
                        if RICH_TUI:
                            tui_error(str(e))
                        else:
                            print(f"      {C.ERR}{e}{C.RST}\n")
                        exec_results.append({
                            'command': cmd,
                            'status': 'error',
                            'output': str(e)
                        })
                        
            except (KeyboardInterrupt, EOFError):
                print(f"\n      {C.MUTED}stopped{C.RST}")
                break
        
        # Clean <exec> tags from response for display
        cleaned = re.sub(exec_pattern, r'`\1`', response)
        
        return cleaned, exec_results, steering_input
    
    def _continue_with_exec_results(self, original_question: str, original_response: str, exec_results: list, steering: str = None):
        """Continue conversation with execution results so LLM can analyze"""
        
        # Build context with execution results
        results_text = []
        for r in exec_results:
            status_icon = "✓" if r['status'] == 'success' else "✗" if r['status'] == 'error' else "⊘"
            results_text.append(f"{status_icon} Command: {r['command']}")
            results_text.append(f"  Status: {r['status']}")
            results_text.append(f"  Output:\n{r['output'][:1500]}")
            results_text.append("")
        
        if not any(r['status'] == 'success' for r in exec_results):
            return  # No successful executions, nothing to analyze
        
        # Auto-continue if auto-approve is on, unless steering was provided
        if not steering and not self.exec_auto_approve:
            try:
                print(f"  {C.CYAN}continue? [y/n] or type guidance:{C.RST}")
                cont = input(f"  {C.CYAN}>{C.RST} ").strip()
                if cont.lower() in ['n', 'no']:
                    return
                elif cont.lower() not in ['y', 'yes', '']:
                    steering = cont  # User typed steering input
            except (KeyboardInterrupt, EOFError):
                return
        
        # Build followup prompt
        steering_section = ""
        if steering:
            steering_section = f"\n\nUSER GUIDANCE:\n{steering}"
            print(f"  {C.MAGENTA}steering: {steering[:60]}{'...' if len(steering) > 60 else ''}{C.RST}")
        
        # Check total cycle limit
        self.total_cycles += 1
        if self.total_cycles >= self.max_total_cycles:
            print(f"  {C.YELLOW}═══ MAX CYCLES REACHED ═══{C.RST}")
            print(f"  {C.MUTED}Total exec cycles ({self.max_total_cycles}) reached.{C.RST}")
            print(f"  {C.MUTED}Stopping analysis. Use /filed to see findings.{C.RST}\n")
            return
        
        # Check time limit
        if self.analysis_start:
            elapsed = (datetime.now() - self.analysis_start).total_seconds()
            if elapsed > self.max_analysis_time:
                print(f"  {C.YELLOW}═══ TIME LIMIT REACHED ═══{C.RST}")
                print(f"  {C.MUTED}Analysis time ({int(elapsed)}s) exceeded limit ({self.max_analysis_time}s).{C.RST}")
                print(f"  {C.MUTED}Stopping. Use /filed to see findings so far.{C.RST}\n")
                return
        
        # Show progress
        print(f"  {C.MUTED}[cycle {self.total_cycles}/{self.max_total_cycles}]{C.RST}")
        
        # Include any pending skill context
        skill_section = ""
        if hasattr(self, '_pending_skill_context') and self._pending_skill_context:
            skill_section = f"\n\nSKILL CONTEXT:\n{chr(10).join(self._pending_skill_context)}"
            self._pending_skill_context = []  # Clear after use
        
        # Check if agent is not making decisions
        decisions_made = len(self.filed_findings) + len(self.dismissed_issues)
        decision_reminder = ""
        if self.total_cycles >= 10 and decisions_made == 0:
            decision_reminder = f"""

⚠️ WARNING: {self.total_cycles} cycles completed with NO decisions filed.
You MUST start making decisions NOW:
- If something is exploitable → <finding>...</finding>
- If something is NOT exploitable → <dismiss>...</dismiss>
Stop investigating and START DECIDING."""
        
        followup = f"""Based on the command execution results below, continue your analysis.

ORIGINAL QUESTION: {original_question}

EXECUTION RESULTS:
{chr(10).join(results_text)}{steering_section}{skill_section}

CYCLE {self.total_cycles}/{self.max_total_cycles} - Be efficient! Make decisions quickly.{decision_reminder}

RULES:
- You have LIMITED cycles remaining. Don't waste them.
- If you see a vulnerability, FILE IT NOW with <finding>...</finding>
- If something isn't exploitable, DISMISS IT NOW with <dismiss>...</dismiss>  
- Focus on HIGH IMPACT issues first (auth bypass, RCE, SQLi)
- Skip low-priority issues for now
- If you need 1-2 more commands, use <exec>command</exec>
- Use <skill>name</skill> to load security testing methodology (OWASP, NIST, MITRE)"""

        print(f"\n  {C.CYAN}▸ analyzing...{C.RST}\n")
        response = self.vexor.ask(followup)
        
        # Parse and handle any <finding> or <dismiss> tags
        response = self._parse_decision_tags(response)
        
        # Recursively handle any new exec tags
        response, new_exec, new_steering = self._handle_exec_tags(response)
        
        print(response)
        print()
        
        # Track exec cycles to prevent infinite loops
        issue_key = original_question[:50]  # Use first 50 chars as key
        self.exec_cycle_count[issue_key] = self.exec_cycle_count.get(issue_key, 0) + 1
        
        # Check if we've made any decisions
        decisions_made = len(self.filed_findings) + len(self.dismissed_issues)
        
        # Strong hint every 10 cycles if no decisions made
        if self.total_cycles > 0 and self.total_cycles % AGENT_SOFT_HINT_INTERVAL == 0 and decisions_made == 0:
            print(f"\n  {C.YELLOW}💡 {self.total_cycles} cycles without decisions.{C.RST}")
            print(f"  {C.MUTED}Time to make decisions! Use <finding> or <dismiss> tags.{C.RST}\n")
        
        if self.exec_cycle_count[issue_key] >= self.max_cycles_per_issue:
            print(f"  {C.YELLOW}═══ DECISION REQUIRED ═══{C.RST}")
            print(f"  {C.MUTED}Max cycles ({self.max_cycles_per_issue}) for this issue. Moving on.{C.RST}\n")
            return  # Force exit the loop
        
        if new_exec:
            self._continue_with_exec_results(original_question, response, new_exec, new_steering)
    
    def _parse_decision_tags(self, response: str) -> str:
        """Parse <finding> and <dismiss> tags from response, store decisions"""
        import re
        
        # Parse <finding> tags
        finding_pattern = r'<finding>(.*?)</finding>'
        finding_matches = re.findall(finding_pattern, response, re.DOTALL)
        
        for match in finding_matches:
            finding = self._parse_finding_content(match)
            if finding:
                self.filed_findings.append(finding)
                fid = f"F{len(self.filed_findings):02d}"
                
                # Display the filed finding
                severity_colors = {
                    'critical': C.RED, 'high': C.RED, 
                    'medium': C.YELLOW, 'low': C.CYAN, 'info': C.MUTED
                }
                sev = finding.get('severity', 'medium').lower()
                color = severity_colors.get(sev, C.YELLOW)
                
                print(f"\n  {C.GREEN}═══ FINDING FILED: {fid} ═══{C.RST}")
                print(f"  {color}[{sev.upper()}]{C.RST} {finding.get('title', 'Untitled')}")
                if finding.get('cwe'):
                    print(f"  {C.MUTED}CWE: {finding['cwe']}{C.RST}")
                if finding.get('file'):
                    print(f"  {C.MUTED}File: {finding['file']}:{finding.get('line', '?')}{C.RST}")
                print()
                
                log.info(f"Finding filed: {fid} - {finding.get('title')}")
        
        # Parse <dismiss> tags
        dismiss_pattern = r'<dismiss>(.*?)</dismiss>'
        dismiss_matches = re.findall(dismiss_pattern, response, re.DOTALL)
        
        for match in dismiss_matches:
            dismissal = self._parse_dismiss_content(match)
            if dismissal:
                self.dismissed_issues.append(dismissal)
                
                print(f"\n  {C.MUTED}═══ ISSUE DISMISSED ═══{C.RST}")
                print(f"  {C.MUTED}Issue: {dismissal.get('issue', 'Unknown')[:60]}{C.RST}")
                print(f"  {C.MUTED}Reason: {dismissal.get('reason', 'No reason given')[:80]}{C.RST}")
                print()
                
                log.info(f"Issue dismissed: {dismissal.get('issue', 'Unknown')[:50]}")
        
        # Parse <analyze> tags - LLM requesting full pipeline analysis
        analyze_pattern = r'<analyze>(.*?)</analyze>'
        analyze_matches = re.findall(analyze_pattern, response, re.DOTALL)
        
        if analyze_matches:
            for repo_path in analyze_matches:
                repo_path = repo_path.strip()
                print(f"\n  {C.CYAN}═══ LLM TRIGGERED FULL ANALYSIS ═══{C.RST}")
                print(f"  {C.MUTED}Path: {repo_path}{C.RST}\n")
                
                # Run the full pipeline
                self._run_full_analysis(repo_path)
        
        # Parse <spawn> tags - LLM requesting sub-agents
        spawn_pattern = r'<spawn\s+agent=["\']?(\w+)["\']?>(.*?)</spawn>'
        spawn_matches = re.findall(spawn_pattern, response, re.DOTALL)
        
        if spawn_matches:
            print(f"\n  {C.CYAN}═══ LLM SPAWNING SUB-AGENTS ═══{C.RST}")
            agents_to_spawn = []
            for agent_type, focus in spawn_matches:
                agent_type = agent_type.strip().lower()
                focus = focus.strip()
                agents_to_spawn.append((agent_type, focus))
                print(f"  {C.GREEN}▸{C.RST} {agent_type}: {focus[:50] if focus else '(default focus)'}")
            
            # Spawn agents in background thread to not block
            import threading
            def spawn_in_background():
                for agent_type, focus in agents_to_spawn:
                    task = f"{agent_type},{focus}" if focus else agent_type
                    self._spawn_single_agent(agent_type, focus)
            
            t = threading.Thread(target=spawn_in_background, daemon=True)
            t.start()
            print(f"  {C.MUTED}Agents spawning in background...{C.RST}\n")
        
        # Parse <skill> tags - LLM loading security skills
        skill_pattern = r'<skill>(.*?)</skill>'
        skill_matches = re.findall(skill_pattern, response, re.DOTALL)
        
        skill_results = []
        for skill_name in skill_matches[:3]:  # Max 3 skills per response
            skill_name = skill_name.strip()
            try:
                loaded = self.skills.load(skill_name)
                if loaded and loaded.content:
                    content = loaded.content
                    # Strip YAML frontmatter
                    if '---' in content:
                        parts = content.split('---', 2)
                        if len(parts) >= 3:
                            content = parts[2]
                    skill_results.append(f"📚 SKILL: {skill_name} [{loaded.skill_type}]\n{content[:2500]}")
                    print(f"\n  {C.GREEN}═══ SKILL LOADED: {skill_name} ═══{C.RST}")
                    print(f"  {C.MUTED}Type: {loaded.skill_type}{C.RST}")
                    print(f"  {C.MUTED}Description: {loaded.description[:80]}...{C.RST}\n")
                else:
                    skill_results.append(f"📚 SKILL '{skill_name}': Not found")
                    print(f"\n  {C.WARN}Skill not found: {skill_name}{C.RST}\n")
            except Exception as e:
                skill_results.append(f"📚 SKILL '{skill_name}': Error - {e}")
                log.error(f"Skill load error: {e}")
        
        # Parse <skill_search> tags - LLM searching for skills
        skill_search_pattern = r'<skill_search>(.*?)</skill_search>'
        skill_search_matches = re.findall(skill_search_pattern, response, re.DOTALL)
        
        for query in skill_search_matches[:2]:  # Max 2 searches per response
            query = query.strip()
            try:
                results = self.skills.search(query, limit=5)
                if results:
                    print(f"\n  {C.CYAN}═══ SKILL SEARCH: '{query}' ═══{C.RST}")
                    for s in results:
                        print(f"  {C.GREEN}▸{C.RST} {s.name} [{s.skill_type}]: {s.description[:60]}...")
                    print(f"  {C.MUTED}Load with: <skill>skill_name</skill>{C.RST}\n")
                else:
                    print(f"\n  {C.WARN}No skills found for: {query}{C.RST}\n")
            except Exception as e:
                log.error(f"Skill search error: {e}")
        
        # Store skill results for context in next iteration
        if skill_results:
            self._pending_skill_context = skill_results
        
        # Clean the tags from response for display
        cleaned = re.sub(finding_pattern, '', response, flags=re.DOTALL)
        cleaned = re.sub(dismiss_pattern, '', cleaned, flags=re.DOTALL)
        cleaned = re.sub(analyze_pattern, '', cleaned, flags=re.DOTALL)
        cleaned = re.sub(spawn_pattern, '', cleaned, flags=re.DOTALL)
        cleaned = re.sub(skill_pattern, '', cleaned, flags=re.DOTALL)
        cleaned = re.sub(skill_search_pattern, '', cleaned, flags=re.DOTALL)
        
        return cleaned.strip()
    
    def _run_full_analysis(self, repo_path: str):
        """
        Run full analysis pipeline on a repo:
        1. Quick scan to identify potential issues
        2. Categorize by CWE/OWASP
        3. Spawn agents per category
        4. Attack chain analysis
        """
        import threading
        import queue
        
        repo_path = Path(repo_path).expanduser()
        if not repo_path.exists():
            print(f"  {C.ERR}Path not found: {repo_path}{C.RST}")
            return
        
        print(f"  {C.CYAN}▸ Step 1: Quick scan for potential issues...{C.RST}\n")
        
        # Use Sonnet for quick initial scan
        scan_prompt = f"""Quick security scan of {repo_path}

Find potential vulnerabilities. Output each as:
<potential>
type: INJECTION|AUTH|SECRETS|FILES|SSRF|DESERIALIZATION|OTHER
file: path/to/file
line: number
description: Brief description
</potential>

Use efficient commands:
<exec>find {repo_path} -name "*.py" -o -name "*.js" | head -30</exec>
<exec>grep -rn "eval\|exec\|system\|password\|secret\|token" {repo_path} --include="*.py" | head -30</exec>

Be fast. Find issues, output <potential> tags."""

        response = self.vexor.ask(scan_prompt)
        
        # Parse potential findings
        import re
        potential_pattern = r'<potential>(.*?)</potential>'
        potentials = re.findall(potential_pattern, response, re.DOTALL)
        
        if not potentials:
            print(f"  {C.MUTED}No potential issues found in quick scan.{C.RST}")
            print(f"  {C.MUTED}Try: /spawn auto for deeper analysis{C.RST}\n")
            return
        
        # Parse into findings format
        findings = []
        for p in potentials:
            finding = {}
            type_match = re.search(r'type:\s*(\w+)', p)
            file_match = re.search(r'file:\s*(.+)', p)
            line_match = re.search(r'line:\s*(\d+)', p)
            desc_match = re.search(r'description:\s*(.+)', p)
            
            if type_match:
                finding['vuln_id_from_tool'] = type_match.group(1).strip()
                finding['title'] = type_match.group(1).strip()
            if file_match:
                finding['file_path'] = file_match.group(1).strip()
            if line_match:
                finding['line'] = line_match.group(1).strip()
            if desc_match:
                finding['description'] = desc_match.group(1).strip()
            
            finding['severity'] = 'Medium'  # Default, agents will re-assess
            findings.append(finding)
        
        print(f"  {C.GREEN}Found {len(findings)} potential issues{C.RST}\n")
        
        # Store and run pipeline
        self.memory.store_findings(findings)
        self._categorize_and_analyze(findings)
    
    def _spawn_single_agent(self, agent_type: str, focus: str = ""):
        """Spawn a single sub-agent (called from LLM spawn tags)"""
        import threading
        import queue
        
        AGENT_PROMPTS = {
            'auth': {
                'name': 'Auth Agent',
                'prompt': 'Analyze authentication and authorization. Look for: JWT weaknesses, session fixation, auth bypass, privilege escalation, password handling, RBAC flaws.'
            },
            'routes': {
                'name': 'Routes Agent',
                'prompt': 'Analyze API routes and endpoints. Look for: missing auth on endpoints, IDOR, mass assignment, input validation gaps, dangerous operations exposed.'
            },
            'config': {
                'name': 'Config Agent',
                'prompt': 'Analyze configuration and secrets. Look for: hardcoded credentials, exposed API keys, insecure defaults, debug mode enabled, sensitive data in config.'
            },
            'sql': {
                'name': 'SQL Agent',
                'prompt': 'Analyze database interactions. Look for: SQL injection, ORM bypass, raw queries with user input, mass assignment to DB, data exposure.'
            },
            'files': {
                'name': 'Files Agent',
                'prompt': 'Analyze file handling. Look for: unrestricted file upload, path traversal, local file inclusion, arbitrary file read/write, insecure temp files.'
            },
            'injection': {
                'name': 'Injection Agent',
                'prompt': 'Analyze for injection vulnerabilities. Look for: command injection, SSTI, eval/exec usage, deserialization, SSRF, XXE.'
            }
        }
        
        config = AGENT_PROMPTS.get(agent_type, {
            'name': f'Custom Agent ({agent_type})',
            'prompt': focus or f'Analyze {agent_type} for security vulnerabilities.'
        })
        
        if focus:
            config['prompt'] = f"{config['prompt']} Focus specifically on: {focus}"
        
        try:
            repo_path = str(self.code.root) if self.code.is_repo else os.getcwd()
            
            # Create agent instance
            agent_vexor = Vexor(self.memory)
            agent_vexor.MODEL = "us.anthropic.claude-opus-4-8"
            
            full_prompt = f"""You are a focused security sub-agent. Your ONLY job:

{config['prompt']}

REPO PATH: {repo_path}

RULES:
1. Focus ONLY on your assigned area
2. Be thorough - you have more time than the main agent
3. File findings with <finding> tags
4. Dismiss non-issues with <dismiss> tags

Start with targeted commands. File findings immediately."""

            response = agent_vexor.ask(full_prompt)
            
            # Extract and store findings
            import re
            finding_pattern = r'<finding>(.*?)</finding>'
            for f_content in re.findall(finding_pattern, response, re.DOTALL):
                finding = self._parse_finding_content(f_content)
                if finding:
                    finding['agent'] = config['name']
                    self.filed_findings.append(finding)
                    print(f"  {C.GREEN}[{config['name']}]{C.RST} Filed: {finding.get('title', 'Untitled')}")
            
            dismiss_pattern = r'<dismiss>(.*?)</dismiss>'
            for d_content in re.findall(dismiss_pattern, response, re.DOTALL):
                dismissal = self._parse_dismiss_content(d_content)
                if dismissal:
                    self.dismissed_issues.append(dismissal)
            
            log.info(f"Sub-agent {config['name']} completed")
            
        except Exception as e:
            log.error(f"Sub-agent {agent_type} error: {e}")
    
    def _parse_finding_content(self, content: str) -> dict:
        """Parse finding content from tag"""
        finding = {}
        lines = content.strip().split('\n')
        
        for line in lines:
            if ':' in line:
                key, value = line.split(':', 1)
                key = key.strip().lower()
                value = value.strip()
                
                if key in ['title', 'severity', 'cwe', 'file', 'line', 'description', 'proof']:
                    finding[key] = value
        
        # Require at least a title
        if 'title' not in finding:
            # Try to use the whole content as description
            finding['title'] = content[:50].strip()
            finding['description'] = content.strip()
        
        finding['timestamp'] = datetime.now().isoformat()
        return finding
    
    def _parse_dismiss_content(self, content: str) -> dict:
        """Parse dismiss content from tag"""
        dismissal = {}
        lines = content.strip().split('\n')
        
        for line in lines:
            if ':' in line:
                key, value = line.split(':', 1)
                key = key.strip().lower()
                value = value.strip()
                
                if key in ['issue', 'reason']:
                    dismissal[key] = value
        
        if 'issue' not in dismissal:
            dismissal['issue'] = content[:50].strip()
        if 'reason' not in dismissal:
            dismissal['reason'] = content.strip()
        
        dismissal['timestamp'] = datetime.now().isoformat()
        return dismissal
    
    def _offer_curl_execution(self, response: str):
        """Offer to execute curl commands from response"""
        import re
        import subprocess
        
        # Extract curl commands
        curl_pattern = r'```(?:bash|sh)?\s*(curl[^`]+)```|`(curl[^`]+)`|(curl\s+-[^\n]+)'
        matches = re.findall(curl_pattern, response)
        
        curls = []
        for match in matches:
            cmd = match[0] or match[1] or match[2]
            cmd = cmd.strip()
            if cmd and len(cmd) > 10:
                curls.append(cmd)
        
        if not curls:
            return
        
        print(f"  {C.YELLOW}─── curl commands detected ───{C.RST}")
        for i, cmd in enumerate(curls[:3], 1):
            # Truncate for display
            display = cmd[:80] + "..." if len(cmd) > 80 else cmd
            print(f"  {C.MUTED}{i}. {display}{C.RST}")
        
        print()
        try:
            choice = input(f"  {C.CYAN}run curl? [1-{len(curls[:3])}/n]:{C.RST} ").strip().lower()
            
            if choice in ['n', 'no', '']:
                return
            
            try:
                idx = int(choice) - 1
                if 0 <= idx < len(curls):
                    cmd = curls[idx]
                    
                    # Replace placeholder with actual target if needed
                    if '<AUTH_TOKEN>' in cmd and self.target and self.target.auth_tokens:
                        token = list(self.target.auth_tokens.values())[0].token
                        cmd = cmd.replace('<AUTH_TOKEN>', token)
                    
                    # Replace placeholder URL with target
                    if self.target:
                        cmd = re.sub(r'https?://[^\s/]+', self.target.base_url, cmd, count=1)
                    
                    print(f"\n  {C.CYAN}▸ executing...{C.RST}\n")
                    print(f"  {C.MUTED}$ {cmd[:100]}{'...' if len(cmd) > 100 else ''}{C.RST}\n")
                    
                    try:
                        result = subprocess.run(
                            cmd, shell=True, capture_output=True, text=True, timeout=30
                        )
                        
                        output = result.stdout or result.stderr
                        if output:
                            print(f"  {C.GREEN}─── response ───{C.RST}")
                            # Pretty print if JSON
                            try:
                                parsed = json.loads(output)
                                output = json.dumps(parsed, indent=2)
                            except:
                                pass
                            
                            lines = output.split('\n')
                            for line in lines[:30]:
                                print(f"  {line}")
                            if len(lines) > 30:
                                print(f"  {C.MUTED}... +{len(lines) - 30} lines{C.RST}")
                            print()
                            
                            # Ask Vexor to analyze the response
                            analyze = input(f"  {C.CYAN}analyze response? [y/n]:{C.RST} ").strip().lower()
                            if analyze in ['y', 'yes']:
                                print(f"\n  {C.CYAN}▸ analyzing...{C.RST}\n")
                                analysis = self.vexor.ask(
                                    f"Analyze this HTTP response for security implications:\n\n{output[:2000]}\n\nIs this vulnerable? What does this prove?",
                                    context=f"Original question: {self.memory.conversation[-1]['content'] if self.memory.conversation else 'unknown'}"
                                )
                                print(analysis)
                                print()
                        else:
                            print(f"  {C.MUTED}no output{C.RST}\n")
                    
                    except subprocess.TimeoutExpired:
                        print(f"  {C.WARN}timeout{C.RST}\n")
                    except Exception as e:
                        log.error(f"Curl exec error: {e}")
                        print(f"  {C.ERR}execution failed{C.RST}\n")
            except ValueError:
                pass
        except (KeyboardInterrupt, EOFError):
            print()
    
    def cmd_curl(self, cmd: str):
        """
        Give Vexor a curl template with auth - it will autonomously test vulnerabilities.
        
        Example: /curl -X GET https://api.target.com/users -H "Authorization: Bearer xxx" -H "Cookie: session=abc"
        
        Vexor extracts the auth and uses it to verify all loaded findings.
        """
        if not cmd:
            print(f"  {C.WARN}usage: /curl <curl with auth headers>{C.RST}")
            print(f"  {C.MUTED}give vexor a curl with cookies/tokens - it will test all findings{C.RST}")
            return
        
        import subprocess
        import re
        
        # Ensure it starts with curl
        if not cmd.strip().startswith('curl'):
            cmd = 'curl ' + cmd
        
        # Extract base URL
        url_match = re.search(r'(https?://[^\s/]+)', cmd)
        if url_match:
            self.base_url = url_match.group(1)
        
        # Extract all headers
        headers = {}
        header_matches = re.findall(r'-H\s+["\']([^"\']+)["\']', cmd)
        for h in header_matches:
            if ':' in h:
                key, val = h.split(':', 1)
                headers[key.strip()] = val.strip()
        
        # Extract cookies from Cookie header or --cookie
        cookies = {}
        if 'Cookie' in headers:
            for part in headers['Cookie'].split(';'):
                if '=' in part:
                    k, v = part.strip().split('=', 1)
                    cookies[k] = v
        
        cookie_match = re.search(r'--cookie\s+["\']([^"\']+)["\']', cmd)
        if cookie_match:
            for part in cookie_match.group(1).split(';'):
                if '=' in part:
                    k, v = part.strip().split('=', 1)
                    cookies[k] = v
        
        # Store session
        self.session['cookies'] = cookies
        self.session['headers'] = headers
        self.session['base_curl'] = cmd
        
        print(f"\n  {C.GREEN}═══ SESSION CAPTURED ═══{C.RST}\n")
        print(f"  {C.CYAN}base:{C.RST} {self.base_url or 'unknown'}")
        
        if headers:
            print(f"\n  {C.CYAN}headers:{C.RST}")
            for k, v in headers.items():
                v_display = v[:40] + '...' if len(v) > 40 else v
                print(f"    {k}: {v_display}")
        
        if cookies:
            print(f"\n  {C.CYAN}cookies:{C.RST}")
            for k, v in cookies.items():
                v_display = v[:40] + '...' if len(v) > 40 else v
                print(f"    {k}: {v_display}")
        
        print()
        
        # If we have findings, offer to verify them
        if self.memory.findings:
            print(f"  {C.YELLOW}► {len(self.memory.findings)} findings loaded{C.RST}")
            verify = input(f"  {C.CYAN}verify vulnerabilities now? [y/n]:{C.RST} ").strip().lower()
            if verify in ['y', 'yes', '']:
                self._autonomous_verify()
        else:
            print(f"  {C.MUTED}load findings with /load or /connect, then run /verify{C.RST}\n")
    
    def _build_curl(self, method: str, path: str, body: str = None) -> str:
        """Build a curl command using saved session"""
        
        base = self.base_url or 'http://localhost'
        url = f"{base}{path}" if path.startswith('/') else path
        
        parts = ['curl', '-s', '-i', '-X', method, f'"{url}"']
        
        # Add saved headers
        for k, v in self.session.get('headers', {}).items():
            parts.append(f'-H "{k}: {v}"')
        
        # Add body if present
        if body:
            parts.append(f"-d '{body}'")
        
        return ' '.join(parts)
    
    def _autonomous_verify(self, specific_fid: str = None):
        """
        Autonomously verify findings using captured session.
        
        Uses ExploitEngine for:
        1. Threat boundary analysis (skip shell-only vulns)
        2. Deterministic curl building (from ***REMOVED*** data)
        3. LLM response analysis
        """
        import subprocess
        import re
        
        if not self.memory.findings:
            print(f"  {C.WARN}no findings to verify{C.RST}")
            return
        
        if not self.session.get('headers') and not self.session.get('cookies'):
            print(f"  {C.WARN}no session captured - run /curl first{C.RST}")
            return
        
        # Use new exploit engine if available
        if EXPLOIT_ENGINE_OK and self.base_url:
            self._verify_with_engine(specific_fid)
            return
        
        # Fallback to original method
        self._verify_legacy(specific_fid)
    
    def _verify_with_engine(self, specific_fid: str = None):
        """Verify using the new ExploitEngine"""
        
        engine = ExploitEngine(self.vexor, self.session, self.base_url)
        
        # Determine which findings to test
        if specific_fid:
            # Find specific finding
            fid_clean = specific_fid.upper().lstrip('F').lstrip('0')
            findings_to_test = []
            for i, f in enumerate(self.memory.findings):
                if f.get('id', '').upper().lstrip('F').lstrip('0') == fid_clean or str(i+1) == fid_clean:
                    findings_to_test.append(f)
                    break
            if not findings_to_test:
                print(f"  {C.ERR}finding not found{C.RST}")
                return
        else:
            findings_to_test = self.memory.findings
        
        # Apply human priority overrides
        if self.steering:
            findings_to_test = self.steering.get_human_prioritized_findings(findings_to_test)
        
        print(f"\n  {C.RED}═══ AUTONOMOUS VERIFICATION ═══{C.RST}")
        print(f"  {C.MUTED}Testing {len(findings_to_test)} findings (threat-aware prioritization){C.RST}\n")
        
        # Analyze and show threat breakdown first
        analyzer = ThreatAnalyzer()
        by_boundary = {}
        for f in findings_to_test:
            tm = analyzer.analyze(f)
            boundary = tm.boundary.value
            by_boundary[boundary] = by_boundary.get(boundary, 0) + 1
        
        print(f"  {C.CYAN}Threat Boundaries:{C.RST}")
        for boundary, count in sorted(by_boundary.items()):
            icon = "🌐" if "remote" in boundary else "🏠" if "local" in boundary else "⚙️"
            print(f"    {icon} {boundary}: {count}")
        print()
        
        # Run verification
        report = engine.verify_all(findings_to_test, max_findings=30)
        
        # Display results as they come
        print(f"\n  {C.CYAN}═══ RESULTS ═══{C.RST}\n")
        
        # Confirmed vulnerabilities
        if report.confirmed:
            print(f"  {C.RED}⚡ CONFIRMED VULNERABLE ({len(report.confirmed)}){C.RST}")
            for result in report.confirmed:
                fid = result.finding.get('id', '?')
                vuln = result.finding.get('vuln_id_from_tool', '?')[:30]
                boundary = result.threat_model.boundary.value.split('_')[0]
                print(f"    {C.RED}{fid}{C.RST} {vuln} [{boundary}]")
                print(f"      {C.MUTED}curl:{C.RST} {result.curl_command[:60]}...")
                
                # Log to steering
                if self.steering:
                    self.steering.log_investigation(fid, "verified", "CONFIRMED")
            print()
        
        # Not vulnerable
        if report.not_vulnerable:
            print(f"  {C.GREEN}✓ Not Exploitable ({len(report.not_vulnerable)}){C.RST}")
            for result in report.not_vulnerable[:5]:
                fid = result.finding.get('id', '?')
                print(f"    {fid}: {result.analysis[:50]}...")
            if len(report.not_vulnerable) > 5:
                print(f"    {C.MUTED}... +{len(report.not_vulnerable) - 5} more{C.RST}")
            print()
        
        # Uncertain - needs human review
        if report.uncertain:
            print(f"  {C.YELLOW}? NEEDS HUMAN REVIEW ({len(report.uncertain)}){C.RST}")
            for result in report.uncertain:
                fid = result.finding.get('id', '?')
                vuln = result.finding.get('vuln_id_from_tool', '?')[:25]
                print(f"    {C.YELLOW}{fid}{C.RST} {vuln}")
                print(f"      {C.MUTED}{result.analysis[:60]}...{C.RST}")
                
                # Auto-flag for human attention
                if self.steering:
                    self.steering.flag(fid, Flag.SUSPICIOUS, "LLM uncertain - needs manual review")
            print()
        
        # Skipped (shell-only, build-time, etc)
        if report.skipped:
            print(f"  {C.MUTED}⊘ Skipped ({len(report.skipped)}) - not testable via HTTP{C.RST}")
            for result in report.skipped[:3]:
                fid = result.finding.get('id', '?')
                boundary = result.threat_model.boundary.value
                print(f"    {fid}: {boundary}")
            if len(report.skipped) > 3:
                print(f"    {C.MUTED}... +{len(report.skipped) - 3} more{C.RST}")
            print()
        
        # Errors
        if report.errors:
            print(f"  {C.ERR}✗ Errors ({len(report.errors)}){C.RST}")
            for result in report.errors[:3]:
                fid = result.finding.get('id', '?')
                print(f"    {fid}: {result.analysis[:40]}")
            print()
        
        # Chains detected
        if report.chains_detected:
            print(f"  {C.MAGENTA}⛓ Attack Chains Detected ({len(report.chains_detected)}){C.RST}")
            for chain in report.chains_detected[:5]:
                print(f"    {chain.name}")
                print(f"      {C.MUTED}{chain.description[:60]}...{C.RST}")
            print()
        
        # Summary
        summary = report.summary()
        print(f"  {C.CYAN}─── SUMMARY ───{C.RST}")
        print(f"  Tested: {summary['total_findings']} | " +
              f"{C.RED}Confirmed: {summary['confirmed']}{C.RST} | " +
              f"{C.GREEN}Safe: {summary['not_vulnerable']}{C.RST} | " +
              f"{C.YELLOW}Review: {summary['uncertain']}{C.RST}")
        print()
    
    def _verify_legacy(self, specific_fid: str = None):
        """Legacy verification method (fallback)"""
        import subprocess
        import re
        
        if not self.memory.findings:
            print(f"  {C.WARN}no findings to verify{C.RST}")
            return
        
        print(f"\n  {C.RED}═══ AUTONOMOUS VERIFICATION ═══{C.RST}\n")
        
        verified = []
        not_verified = []
        errors = []
        
        for i, finding in enumerate(self.memory.findings[:20], 1):  # Limit to 20
            vuln_type = finding.get('vuln_id_from_tool', finding.get('title', 'unknown'))
            severity = finding.get('severity', '?')
            file_path = finding.get('file_path', '')
            line = finding.get('line', finding.get('sast_source_line', ''))
            entry_point = finding.get('entry_point', finding.get('endpoint', ''))
            
            sev_color = C.RED if severity in ['Critical', 'High'] else C.YELLOW
            print(f"  {C.MUTED}[{i}/{len(self.memory.findings[:20])}]{C.RST} {sev_color}{vuln_type}{C.RST}")
            
            # Ask Vexor to generate verification curl
            print(f"  {C.MUTED}    generating exploit...{C.RST}")
            
            exploit_prompt = f"""Generate a curl command to VERIFY this vulnerability:

VULNERABILITY:
- Type: {vuln_type}
- Severity: {severity}
- File: {file_path}:{line}
- Entry Point: {entry_point}

AVAILABLE AUTH (use these exact values):
- Headers: {json.dumps(self.session.get('headers', {}))}
- Cookies: {json.dumps(self.session.get('cookies', {}))}
- Base URL: {self.base_url}

FINDING DETAILS:
{json.dumps({k: v for k, v in finding.items() if k not in ['description', 'remediation']}, indent=2)[:1000]}

Generate ONE curl command that tests this specific vulnerability.
Include the auth headers/cookies.
Use the actual endpoint if known, or derive it from the file path.

Reply with ONLY the curl command, nothing else. Format:
curl -X METHOD "URL" -H "Header: value" -d 'body'"""

            curl_cmd = self.vexor.ask(exploit_prompt)
            
            # Clean up response - extract just the curl command
            curl_match = re.search(r'(curl\s+[^\n]+)', curl_cmd, re.IGNORECASE)
            if not curl_match:
                errors.append((finding, "couldn't generate curl"))
                print(f"  {C.MUTED}    skipped - no curl generated{C.RST}")
                continue
            
            curl_cmd = curl_match.group(1).strip()
            
            # Execute the curl
            print(f"  {C.MUTED}    testing...{C.RST}")
            
            try:
                result = subprocess.run(curl_cmd, shell=True, capture_output=True, text=True, timeout=15)
                response = result.stdout or result.stderr
                
                # Ask Vexor to analyze if it's vulnerable
                analysis = self.vexor.ask(f"""Is this vulnerability CONFIRMED based on the response?

VULNERABILITY: {vuln_type}
CURL: {curl_cmd}
RESPONSE: {response[:2000]}

Reply with ONE word: VULNERABLE or NOT_VULNERABLE or UNCERTAIN
Then one sentence explanation.""")
                
                analysis_lower = analysis.lower()
                
                if 'vulnerable' in analysis_lower and 'not_vulnerable' not in analysis_lower and 'not vulnerable' not in analysis_lower:
                    verified.append((finding, curl_cmd, response[:500], analysis))
                    print(f"  {C.RED}    ⚡ CONFIRMED VULNERABLE{C.RST}")
                elif 'uncertain' in analysis_lower:
                    errors.append((finding, analysis))
                    print(f"  {C.YELLOW}    ? uncertain{C.RST}")
                else:
                    not_verified.append((finding, analysis))
                    print(f"  {C.GREEN}    ✓ not exploitable{C.RST}")
                    
            except subprocess.TimeoutExpired:
                errors.append((finding, "timeout"))
                print(f"  {C.MUTED}    timeout{C.RST}")
            except Exception as e:
                errors.append((finding, str(e)))
                log.error(f"Verify error: {e}")
                print(f"  {C.MUTED}    error{C.RST}")
        
        # Summary
        print(f"\n  {C.CYAN}═══ RESULTS ═══{C.RST}\n")
        print(f"  {C.RED}⚡ CONFIRMED:{C.RST} {len(verified)}")
        print(f"  {C.GREEN}✓ Not exploitable:{C.RST} {len(not_verified)}")
        print(f"  {C.MUTED}? Uncertain/Error:{C.RST} {len(errors)}")
        
        # Show confirmed vulns
        if verified:
            print(f"\n  {C.RED}─── CONFIRMED VULNERABILITIES ───{C.RST}\n")
            for finding, curl_cmd, response, analysis in verified:
                vuln = finding.get('vuln_id_from_tool', finding.get('title', '?'))
                sev = finding.get('severity', '?')
                print(f"  {C.RED}[{sev}] {vuln}{C.RST}")
                print(f"  {C.MUTED}curl:{C.RST} {curl_cmd[:80]}...")
                print(f"  {C.MUTED}proof:{C.RST} {analysis[:100]}")
                print()
        
        print()
    
    def cmd_verify(self):
        """Verify all loaded findings using captured session"""
        if not self.session.get('headers') and not self.session.get('cookies'):
            print(f"  {C.WARN}no session captured{C.RST}")
            print(f"  {C.MUTED}first run: /curl <your curl with auth headers>{C.RST}")
            return
        
        if not self.memory.findings:
            print(f"  {C.WARN}no findings loaded{C.RST}")
            print(f"  {C.MUTED}load with /load <file> or /connect <product>{C.RST}")
            return
        
        self._autonomous_verify()
    
    def cmd_session(self):
        """Show captured session info"""
        if not self.base_url and not self.session.get('headers'):
            print(f"  {C.MUTED}no session captured - use /curl to capture{C.RST}")
            return
        
        print(f"\n  {C.CYAN}═══ SESSION ═══{C.RST}\n")
        print(f"  {C.BLD}Base URL:{C.RST} {self.base_url or 'not set'}")
        
        if self.session.get('headers'):
            print(f"\n  {C.BLD}Headers:{C.RST}")
            for k, v in self.session['headers'].items():
                v_display = v[:50] + '...' if len(v) > 50 else v
                print(f"    {k}: {v_display}")
        
        if self.session.get('cookies'):
            print(f"\n  {C.BLD}Cookies:{C.RST}")
            for k, v in self.session['cookies'].items():
                v_display = v[:50] + '...' if len(v) > 50 else v
                print(f"    {k}: {v_display}")
        print()
    
    def cmd_cost(self):
        """Show detailed cost breakdown for this session"""
        c = self.vexor.session_cost
        
        print(f"\n  {C.CYAN}═══ SESSION COST ═══{C.RST}\n")
        
        if c['api_calls'] == 0:
            print(f"  {C.MUTED}no API calls yet{C.RST}\n")
            return
        
        print(f"  {C.BLD}API Calls:{C.RST}        {c['api_calls']}")
        print(f"  {C.BLD}Input Tokens:{C.RST}     {c['input_tokens']:,}")
        print(f"  {C.BLD}Output Tokens:{C.RST}    {c['output_tokens']:,}")
        print(f"  {C.BLD}Cache Read:{C.RST}       {c['cache_read_tokens']:,}")
        
        # Cache hit rate
        if c['input_tokens'] > 0:
            cache_pct = (c['cache_read_tokens'] / c['input_tokens']) * 100
            print(f"  {C.BLD}Cache Hit Rate:{C.RST}   {cache_pct:.1f}%")
        
        print()
        print(f"  {C.BLD}Total Cost:{C.RST}       {C.GREEN}${c['total_cost']:.4f}{C.RST}")
        
        if c['cache_savings'] > 0:
            print(f"  {C.BLD}Cache Savings:{C.RST}    {C.GREEN}${c['cache_savings']:.4f}{C.RST}")
        print()
    
    def cmd_filed(self):
        """Show all filed findings this session"""
        if not self.filed_findings:
            print(f"  {C.MUTED}no findings filed this session{C.RST}")
            print(f"  {C.MUTED}findings are auto-filed when LLM uses <finding>...</finding> tags{C.RST}")
            return
        
        print(f"\n  {C.CYAN}═══ FILED FINDINGS ({len(self.filed_findings)}) ═══{C.RST}\n")
        
        severity_colors = {
            'critical': C.RED, 'high': C.RED, 
            'medium': C.YELLOW, 'low': C.CYAN, 'info': C.MUTED
        }
        
        for i, f in enumerate(self.filed_findings, 1):
            sev = f.get('severity', 'medium').lower()
            color = severity_colors.get(sev, C.YELLOW)
            
            print(f"  {C.GREEN}F{i:02d}{C.RST} {color}[{sev.upper()}]{C.RST} {f.get('title', 'Untitled')}")
            if f.get('cwe'):
                print(f"      {C.MUTED}CWE: {f['cwe']}{C.RST}")
            if f.get('file'):
                print(f"      {C.MUTED}File: {f['file']}:{f.get('line', '?')}{C.RST}")
            if f.get('description'):
                desc = f['description'][:100] + '...' if len(f.get('description', '')) > 100 else f.get('description', '')
                print(f"      {C.MUTED}{desc}{C.RST}")
            print()
        
        # Also show dismissed issues count
        if self.dismissed_issues:
            print(f"  {C.MUTED}({len(self.dismissed_issues)} issues dismissed){C.RST}\n")
    
    def cmd_deep_mode(self, arg: str):
        """Switch to Opus 4.8 for deeper analysis, or run a deep query"""
        if arg.lower() in ['on', 'true', '1']:
            self.vexor.MODEL = "us.anthropic.claude-opus-4-8"
            print(f"  {C.GREEN}deep mode ON{C.RST} - using Opus 4.8 (thorough, slower)")
        elif arg.lower() in ['off', 'false', '0']:
            self.vexor.MODEL = Vexor.MODEL_PRIMARY
            print(f"  {C.GREEN}deep mode OFF{C.RST} - using Sonnet 5 (fast)")
        elif arg:
            # Run a deep analysis with the provided query
            original_model = self.vexor.MODEL
            self.vexor.MODEL = "us.anthropic.claude-opus-4-8"
            print(f"  {C.CYAN}[deep mode - Opus 4.8]{C.RST}")
            self.cmd_ask(arg)
            self.vexor.MODEL = original_model
        else:
            current = "Opus 4.8 (deep)" if "opus" in self.vexor.MODEL.lower() else "Sonnet 5 (fast)"
            print(f"  {C.MUTED}current model: {current}{C.RST}")
            print(f"  {C.MUTED}usage:{C.RST}")
            print(f"    {C.GREEN}/deep on{C.RST}       - switch to Opus for thorough analysis")
            print(f"    {C.GREEN}/deep off{C.RST}      - switch back to Sonnet (fast)")
            print(f"    {C.GREEN}/deep <query>{C.RST}  - run single query with Opus")
    
    def cmd_spawn_agent(self, task: str):
        """
        Spawn parallel sub-agents for faster analysis.
        Each agent focuses on a specific area and works concurrently.
        
        Usage: 
          /spawn <task>              - Auto-spawn agents for the task
          /spawn auth                - Spawn agent for auth analysis
          /spawn routes              - Spawn agent for route/endpoint analysis
          /spawn config              - Spawn agent for config/secrets analysis
          /spawn <custom task>       - Spawn agent for specific task
        """
        import threading
        import queue
        
        if not task:
            print(f"  {C.CYAN}═══ SPAWN PARALLEL AGENTS ═══{C.RST}")
            print(f"  {C.MUTED}Spawn focused sub-agents that work in parallel.{C.RST}")
            print()
            print(f"  {C.GREEN}Quick spawn:{C.RST}")
            print(f"    /spawn auto              - Auto-detect and spawn 3 agents")
            print(f"    /spawn auth              - Auth/session/JWT analysis")
            print(f"    /spawn routes            - API routes/endpoints")
            print(f"    /spawn config            - Config/secrets/env")
            print(f"    /spawn sql               - Database/SQL injection")
            print()
            print(f"  {C.GREEN}Custom:{C.RST}")
            print(f"    /spawn \"analyze file upload for RCE\"")
            print()
            print(f"  {C.GREEN}Multi-spawn:{C.RST}")
            print(f"    /spawn auth,routes,config  - Spawn 3 agents at once")
            return
        
        # Predefined agent types
        AGENT_PROMPTS = {
            'auth': {
                'name': 'Auth Agent',
                'focus': 'authentication, authorization, JWT, sessions, RBAC, login, password',
                'prompt': 'Analyze authentication and authorization. Look for: JWT weaknesses, session fixation, auth bypass, privilege escalation, password handling, RBAC flaws.'
            },
            'routes': {
                'name': 'Routes Agent', 
                'focus': 'API endpoints, routes, controllers, input validation',
                'prompt': 'Analyze API routes and endpoints. Look for: missing auth on endpoints, IDOR, mass assignment, input validation gaps, dangerous operations exposed.'
            },
            'config': {
                'name': 'Config Agent',
                'focus': 'configuration, secrets, environment, credentials',
                'prompt': 'Analyze configuration and secrets. Look for: hardcoded credentials, exposed API keys, insecure defaults, debug mode enabled, sensitive data in config.'
            },
            'sql': {
                'name': 'SQL Agent',
                'focus': 'database, SQL, queries, ORM',
                'prompt': 'Analyze database interactions. Look for: SQL injection, ORM bypass, raw queries with user input, mass assignment to DB, data exposure.'
            },
            'files': {
                'name': 'Files Agent',
                'focus': 'file upload, file handling, path traversal',
                'prompt': 'Analyze file handling. Look for: unrestricted file upload, path traversal, local file inclusion, arbitrary file read/write, insecure temp files.'
            },
            'injection': {
                'name': 'Injection Agent',
                'focus': 'command injection, SSTI, code injection, eval',
                'prompt': 'Analyze for injection vulnerabilities. Look for: command injection, SSTI, eval/exec usage, deserialization, SSRF, XXE.'
            }
        }
        
        # Determine which agents to spawn
        agents_to_spawn = []
        
        if task.lower() == 'auto':
            # Auto-spawn the most important 3
            agents_to_spawn = ['auth', 'routes', 'config']
        elif ',' in task:
            # Multiple agents specified
            for t in task.split(','):
                t = t.strip().lower()
                if t in AGENT_PROMPTS:
                    agents_to_spawn.append(t)
                else:
                    agents_to_spawn.append(('custom', t))
        elif task.lower() in AGENT_PROMPTS:
            agents_to_spawn = [task.lower()]
        else:
            # Custom task
            agents_to_spawn = [('custom', task)]
        
        if not agents_to_spawn:
            print(f"  {C.WARN}no valid agents specified{C.RST}")
            return
        
        print(f"\n  {C.CYAN}═══ SPAWNING {len(agents_to_spawn)} AGENT(S) ═══{C.RST}")
        
        # Results queue for collecting findings from threads
        results_queue = queue.Queue()
        threads = []
        
        def run_agent(agent_id, agent_config, repo_path):
            """Worker function for each agent thread"""
            try:
                name = agent_config.get('name', f'Agent {agent_id}')
                prompt = agent_config.get('prompt', agent_config.get('task', ''))
                
                # Each agent gets its own Vexor instance with Opus
                agent_vexor = Vexor(self.memory)
                agent_vexor.MODEL = "us.anthropic.claude-opus-4-8"
                
                # Build focused prompt
                full_prompt = f"""You are a focused security sub-agent. Your ONLY job:

{prompt}

REPO PATH: {repo_path}

RULES:
1. Focus ONLY on your assigned area - ignore other issues
2. Be thorough but fast - you have 3 exec cycles max
3. File findings immediately with <finding> tags
4. Dismiss non-issues with <dismiss> tags
5. Output a SUMMARY at the end

Start with targeted grep/find commands for your focus area. GO."""

                # Run analysis (simplified - single call for speed)
                response = agent_vexor.ask(full_prompt)
                
                # Extract findings from response
                import re
                finding_pattern = r'<finding>(.*?)</finding>'
                findings = re.findall(finding_pattern, response, re.DOTALL)
                
                dismiss_pattern = r'<dismiss>(.*?)</dismiss>'
                dismissals = re.findall(dismiss_pattern, response, re.DOTALL)
                
                results_queue.put({
                    'agent': name,
                    'findings': findings,
                    'dismissals': dismissals,
                    'response': response,
                    'success': True
                })
                
            except Exception as e:
                log.error(f"Agent {agent_id} error: {e}")
                results_queue.put({
                    'agent': agent_config.get('name', f'Agent {agent_id}'),
                    'findings': [],
                    'dismissals': [],
                    'error': str(e),
                    'success': False
                })
        
        # Spawn agents in parallel threads
        repo_path = str(self.code.root) if self.code.is_repo else os.getcwd()
        
        for i, agent_spec in enumerate(agents_to_spawn):
            if isinstance(agent_spec, tuple):
                # Custom task
                agent_config = {
                    'name': f'Custom Agent {i+1}',
                    'prompt': agent_spec[1]
                }
            else:
                agent_config = AGENT_PROMPTS[agent_spec]
            
            print(f"  {C.GREEN}▸{C.RST} {agent_config['name']}: {agent_config.get('focus', agent_config.get('prompt', ''))[:50]}...")
            
            t = threading.Thread(
                target=run_agent,
                args=(i, agent_config, repo_path),
                daemon=True
            )
            threads.append(t)
            t.start()
        
        print(f"\n  {C.MUTED}Agents working in parallel...{C.RST}\n")
        
        # Wait for all agents with timeout
        timeout_per_agent = 120  # 2 minutes per agent
        for t in threads:
            t.join(timeout=timeout_per_agent)
        
        # Collect results
        all_findings = []
        all_dismissals = []
        
        print(f"  {C.CYAN}═══ AGENT RESULTS ═══{C.RST}\n")
        
        while not results_queue.empty():
            result = results_queue.get()
            agent_name = result['agent']
            
            if result['success']:
                findings_count = len(result['findings'])
                dismiss_count = len(result['dismissals'])
                
                icon = C.GREEN + "✓" + C.RST if findings_count > 0 else C.MUTED + "○" + C.RST
                print(f"  {icon} {agent_name}: {findings_count} findings, {dismiss_count} dismissed")
                
                # Parse and store findings
                for f_content in result['findings']:
                    finding = self._parse_finding_content(f_content)
                    if finding:
                        finding['agent'] = agent_name
                        self.filed_findings.append(finding)
                        all_findings.append(finding)
                
                for d_content in result['dismissals']:
                    dismissal = self._parse_dismiss_content(d_content)
                    if dismissal:
                        self.dismissed_issues.append(dismissal)
                        all_dismissals.append(dismissal)
            else:
                print(f"  {C.RED}✗{C.RST} {agent_name}: error - {result.get('error', 'unknown')}")
        
        # Summary
        print(f"\n  {C.CYAN}═══ SUMMARY ═══{C.RST}")
        print(f"  {C.GREEN}Total findings filed: {len(all_findings)}{C.RST}")
        print(f"  {C.MUTED}Issues dismissed: {len(all_dismissals)}{C.RST}")
        
        if all_findings:
            print(f"\n  {C.BLD}New findings:{C.RST}")
            for f in all_findings[:5]:
                sev = f.get('severity', 'medium').upper()
                color = C.RED if sev in ['CRITICAL', 'HIGH'] else C.YELLOW
                print(f"    {color}[{sev}]{C.RST} {f.get('title', 'Untitled')}")
            if len(all_findings) > 5:
                print(f"    {C.MUTED}... +{len(all_findings) - 5} more (use /filed to see all){C.RST}")
        
        print()
    
    def cmd_shell(self, cmd: str):
        """Execute a shell command directly"""
        import subprocess
        
        if not cmd:
            print(f"  {C.WARN}usage: /shell <command>{C.RST}")
            print(f"  {C.MUTED}or: /! <command>{C.RST}")
            return
        
        print(f"\n  {C.CYAN}$ {cmd}{C.RST}\n")
        
        try:
            result = subprocess.run(
                cmd,
                shell=True,
                capture_output=True,
                text=True,
                timeout=120,
                cwd=os.getcwd()
            )
            
            output = result.stdout or ''
            stderr = result.stderr or ''
            
            if output:
                lines = output.split('\n')
                for line in lines[:50]:
                    print(f"  {line}")
                if len(lines) > 50:
                    print(f"  {C.MUTED}... +{len(lines) - 50} lines{C.RST}")
            
            if stderr:
                print(f"  {C.WARN}stderr:{C.RST}")
                for line in stderr.split('\n')[:10]:
                    print(f"  {line}")
            
            if result.returncode != 0:
                print(f"  {C.MUTED}exit code: {result.returncode}{C.RST}")
            
            print()
            
        except subprocess.TimeoutExpired:
            print(f"  {C.WARN}timeout (120s){C.RST}\n")
        except Exception as e:
            print(f"  {C.ERR}error: {e}{C.RST}\n")
    
    def cmd_save(self, name: str = None):
        """Save current session (findings, conversation, steering, session auth)"""
        if not name:
            name = f"session_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        
        session_dir = Path.home() / ".vexor" / "sessions"
        session_dir.mkdir(parents=True, exist_ok=True)
        session_file = session_dir / f"{name}.json"
        
        session_data = {
            'saved_at': datetime.now().isoformat(),
            'project': self.memory.project,
            'findings': self.memory.findings,
            'conversation': self.memory.conversation,
            'chains': self.memory.chains,
            'base_url': self.base_url,
            'session': self.session,
            'cwd': str(Path.cwd()),
        }
        
        try:
            session_file.write_text(json.dumps(session_data, indent=2, default=str))
            print(f"  {C.GREEN}saved:{C.RST} {session_file}")
            print(f"  {C.MUTED}restore with: /load-session {name}{C.RST}\n")
        except Exception as e:
            log.error(f"Save error: {e}")
            print(f"  {C.ERR}save failed{C.RST}")
    
    def cmd_load_session(self, name: str):
        """Load a saved session"""
        if not name:
            # List available sessions
            session_dir = Path.home() / ".vexor" / "sessions"
            if not session_dir.exists():
                print(f"  {C.MUTED}no saved sessions{C.RST}")
                return
            
            sessions = sorted(session_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
            if not sessions:
                print(f"  {C.MUTED}no saved sessions{C.RST}")
                return
            
            print(f"\n  {C.CYAN}═══ SAVED SESSIONS ═══{C.RST}\n")
            for s in sessions[:10]:
                try:
                    data = json.loads(s.read_text())
                    saved = data.get('saved_at', '?')[:16]
                    findings = len(data.get('findings', []))
                    print(f"  {C.GREEN}{s.stem}{C.RST}  {C.MUTED}{saved} | {findings} findings{C.RST}")
                except:
                    print(f"  {C.MUTED}{s.stem}{C.RST}")
            print(f"\n  {C.MUTED}usage: /load-session <name>{C.RST}\n")
            return
        
        session_file = Path.home() / ".vexor" / "sessions" / f"{name}.json"
        if not session_file.exists():
            # Try without extension
            session_file = Path.home() / ".vexor" / "sessions" / name
            if not session_file.exists():
                print(f"  {C.ERR}session not found: {name}{C.RST}")
                return
        
        try:
            data = json.loads(session_file.read_text())
            
            # Restore state
            if data.get('findings'):
                self.memory.findings = data['findings']
            if data.get('conversation'):
                self.memory.conversation = data['conversation']
            if data.get('chains'):
                self.memory.chains = data['chains']
            if data.get('base_url'):
                self.base_url = data['base_url']
            if data.get('session'):
                self.session = data['session']
            
            print(f"  {C.GREEN}loaded:{C.RST} {name}")
            print(f"  {C.MUTED}findings: {len(self.memory.findings)} | conversation: {len(self.memory.conversation)} turns{C.RST}")
            if self.base_url:
                print(f"  {C.MUTED}target: {self.base_url}{C.RST}")
            print()
        except Exception as e:
            log.error(f"Load session error: {e}")
            print(f"  {C.ERR}load failed{C.RST}")
    
    def cmd_login(self):
        """Login to ***REMOVED***"""
        import getpass
        print(f"\n  {C.CYAN}***REMOVED*** Login{C.RST}")
        print(f"  {C.MUTED}{self.config.***REMOVED***}{C.RST}\n")
        
        username = input(f"  {C.MUTED}username:{C.RST} ")
        password = getpass.getpass(f"  {C.MUTED}password:{C.RST} ")
        
        if self.***REMOVED***(username, password):
            print(f"  {C.GREEN}logged in{C.RST}\n")
        else:
            print(f"  {C.ERR}login failed{C.RST}\n")
    
    # ══════════════════════════════════════════════════════════════════════════
    # MAIN LOOP
    # ══════════════════════════════════════════════════════════════════════════
    
    def run(self):
        """Main loop"""
        banner()
        self.show_status()
        print(f"  {C.MUTED}type /help for commands{C.RST}\n")
        
        while True:
            try:
                # Build prompt with cost tracking
                cost_str = self.vexor.get_cost_display()
                findings_count = len(self.filed_findings)
                
                # Show cost and findings in prompt line
                if cost_str or findings_count:
                    status_parts = []
                    if findings_count:
                        status_parts.append(f"{C.GREEN}{findings_count} findings{C.RST}")
                    if cost_str:
                        status_parts.append(f"{C.MUTED}{cost_str}{C.RST}")
                    print(f"  {' | '.join(status_parts)}")
                
                cmd = input(f"{C.PROMPT}vexor ▸{C.RST} ").strip()
                
                if not cmd:
                    continue
                
                if cmd.startswith('/'):
                    parts = cmd[1:].split(maxsplit=1)
                    command = parts[0].lower()
                    arg = parts[1] if len(parts) > 1 else ""
                    
                    # ═══ CORE COMMANDS ═══
                    if command in ['exit', 'quit', 'q']:
                        break
                    elif command == 'help':
                        self.help(arg if arg else None)
                    elif command == 'load':
                        self.cmd_load(arg)
                    elif command == 'connect':
                        self.cmd_connect(arg)
                    elif command == 'login':
                        self.cmd_login()
                    elif command == 'findings':
                        self.cmd_findings()
                    elif command == 'show':
                        self.cmd_show(arg)
                    elif command == 'filed':
                        self.cmd_filed()
                    elif command == 'cost':
                        self.cmd_cost()
                    elif command == 'save':
                        self.cmd_save(arg if arg else None)
                    elif command == 'report':
                        self.cmd_report(arg)
                    elif command == 'status':
                        self.show_status()
                    elif command == 'clear':
                        self.memory.clear_conversation()
                        print(f"  {C.GREEN}cleared{C.RST}")
                    # Steering commands (keep - useful for manual triage)
                    elif command in ['note', 'flag', 'unflag', 'priority', 
                                    'recall', 'flagged', 'notes']:
                        if self.steering:
                            result = parse_steering_command(cmd, self.steering, self.memory.findings)
                            if result:
                                print(f"  {result}")
                        else:
                            print(f"  {C.WARN}steering not available{C.RST}")
                    else:
                        print(f"  {C.WARN}unknown command - /help{C.RST}")
                else:
                    # Natural language - AI handles everything
                    self._handle_natural_input(cmd)
                    
            except KeyboardInterrupt:
                print(f"\n  {C.MUTED}use /exit to quit{C.RST}")
            except EOFError:
                break
        
        print(f"\n  {C.MUTED}session saved. goodbye.{C.RST}\n")


# ══════════════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="Vexor - AI Security Analysis")
    parser.add_argument('-p', '--project', default='default', help='Project name')
    parser.add_argument('-l', '--load', help='Load findings on startup')
    args = parser.parse_args()
    
    cli = VexorCLI(project=args.project)
    
    if args.load:
        cli.cmd_load(args.load)
    
    cli.run()


if __name__ == '__main__':
    main()
