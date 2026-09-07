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
from prompt_toolkit.history import InMemoryHistory
from prompt_toolkit.patch_stdout import patch_stdout
from prompt_toolkit.styles import Style as PTStyle
from prompt_toolkit.formatted_text import FormattedText
from prompt_toolkit import print_formatted_text as pft


def cprint(*parts):
    """
    Print with colors using prompt_toolkit's print_formatted_text.
    Works correctly inside patch_stdout() context.
    
    Usage:
        cprint("plain text")
        cprint(("green", "green text"))
        cprint("prefix ", ("red", "red part"), " suffix")
    """
    formatted_parts = []
    for part in parts:
        if isinstance(part, tuple):
            style, text = part
            # Map simple color names to prompt_toolkit styles
            style_map = {
                'red': 'ansired',
                'green': 'ansigreen', 
                'yellow': 'ansiyellow',
                'blue': 'ansiblue',
                'magenta': 'ansimagenta',
                'cyan': 'ansicyan',
                'dim': 'ansigray',
                'gray': 'ansigray',
                'bold': 'bold',
                'white': 'ansiwhite',
            }
            formatted_parts.append((style_map.get(style, style), str(text)))
        else:
            formatted_parts.append(('', str(part)))
    
    pft(FormattedText(formatted_parts))


# Setup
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

sys.path.insert(0, str(Path(__file__).parent))

# Import Vexor components
try:
    from tools import ToolRegistry
    TOOLS_AVAILABLE = True
except ImportError:
    TOOLS_AVAILABLE = False

try:
    from session import SessionManager, Session
except ImportError:
    SessionManager = None
    Session = None

try:
    from skill_loader import SkillLoader
except ImportError:
    SkillLoader = None

try:
    from llm import BedrockLLM
except ImportError:
    BedrockLLM = None


class AsyncVexor:
    """
    Async Vexor with proper input handling.
    
    Uses asyncio to run agent in background while input stays responsive.
    """
    
    VERSION = "2.2.0"
    
    def __init__(self, project: str = "default"):
        self.project = project
        
        # State
        self.palace_path = Path.home() / ".***REMOVED***" / "vexor"
        self.skill_path = Path(__file__).parent.parent / ".vexor-skills" / "skill"
        
        self._session_manager = None
        self._session = None
        self._skill_loader = None
        self._llm = None
        self._tool_registry = None
        
        self._target = None
        self._agent_running = False
        self._steering_queue: asyncio.Queue = asyncio.Queue()
        self._agent_task: Optional[asyncio.Task] = None
        
        # Prompt session
        self._prompt_session = None
        self._history = InMemoryHistory()
    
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
                skill_loader=self.skill_loader
            )
        return self._tool_registry
    
    def _update_tool_registry(self):
        """Update tool registry when session changes."""
        if TOOLS_AVAILABLE and self._session:
            self._tool_registry = ToolRegistry(
                session=self._session,
                skill_loader=self.skill_loader
            )
    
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
        cprint("")
        cprint("Type /help for commands, or just ask a question.")
        cprint(("dim", "Input is ALWAYS available - even during agent execution."))
        cprint("")
    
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
        
        elif command in ('new', 'n'):
            title = args or f"Session {datetime.now().strftime('%Y-%m-%d %H:%M')}"
            if self.session_manager:
                self._session = self.session_manager.create_session(title=title)
                self._update_tool_registry()
                cprint(("green", "Created session: "), self._session.info.id)
        
        elif command == 'sessions':
            if self.session_manager:
                sessions = list(self.session_manager.list_sessions(limit=10))
                for s in sessions:
                    if self._session and self._session.info.id == s.id:
                        cprint("  ", ("green", "● "), f"{s.id[:20]} - {s.title}")
                    else:
                        cprint("  ", ("dim", "○ "), f"{s.id[:20]} - {s.title}")
        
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
        
        elif command in ('project', 'proj'):
            if args:
                self.project = args.strip()
                # Reset session manager for new project
                self._session_manager = None
                self._session = None
                self._target = None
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
            if self._session:
                vulns = self._session.get_vulnerabilities()
                if vulns:
                    for v in vulns[:20]:
                        if v.severity in ('critical', 'high'):
                            cprint("  ", ("red", f"{v.severity.upper():8}"), f" {v.title}")
                        elif v.severity == 'medium':
                            cprint("  ", ("yellow", f"{v.severity.upper():8}"), f" {v.title}")
                        else:
                            cprint("  ", ("green", f"{v.severity.upper():8}"), f" {v.title}")
                else:
                    cprint(("dim", "No findings yet."))
        
        elif command == 'clear':
            os.system('clear' if os.name != 'nt' else 'cls')
            self.show_banner()
        
        elif command == 'stop':
            if self._agent_task and not self._agent_task.done():
                self._agent_task.cancel()
                cprint(("yellow", "Agent stopped."))
        
        elif command == 'status':
            self.show_status()
        
        else:
            cprint(("yellow", f"Unknown command: /{command}"))
    
    def show_help(self):
        """Show help."""
        cprint("")
        cprint(("cyan", "═" * 50))
        cprint(("bold", "Vexor Help"))
        cprint(("cyan", "═" * 50))
        cprint("")
        cprint(("bold", "Commands:"))
        cprint("  /target <domain>  Set target and start pentest")
        cprint("  /new [title]      Create new session (clears previous)")
        cprint("  /sessions         List sessions for current project")
        cprint("  /load <id>        Load a specific session by ID")
        cprint("  /project [name]   Show/switch project (auto-loads last session)")
        cprint("  /vulns            Show findings")
        cprint("  /stop             Stop running agent")
        cprint("  /clear            Clear screen")
        cprint("  /quit             Exit")
        cprint("")
        cprint(("bold", "Session Persistence:"))
        cprint("  Sessions are automatically saved and restored per project.")
        cprint("  Target and memory are preserved across restarts.")
        cprint("")
        cprint(("bold", "During Agent Execution:"))
        cprint("  Just type normally - your input becomes steering guidance.")
        cprint("  The agent will adjust based on your input.")
        cprint("")
    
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
        tools = self.tool_registry.get_tools_for_bedrock()
        system = self._build_system_prompt()
        
        messages = [{"role": "user", "content": user_message}]
        
        if self._session:
            self._session.add_message("user", user_message)
        
        cprint("")
        
        try:
            iteration = 0
            while True:
                iteration += 1
                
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
                    cprint(("magenta", "📨 STEERING APPLIED"))
                    
                    if messages[-1]["role"] == "assistant":
                        messages.append({
                            "role": "user",
                            "content": f"[USER STEERING - MANDATORY]\n{steering_text}\n\nYou MUST adjust your approach based on this guidance. Continue."
                        })
                    else:
                        messages[-1]["content"] += f"\n\n[USER STEERING - MANDATORY]\n{steering_text}"
                
                # Call LLM (in thread to not block)
                cprint(("dim", f"Iteration {iteration}..."))
                
                response = await asyncio.to_thread(
                    self._invoke_llm, messages, system, tools
                )
                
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
                
                # Show text (plain)
                if text_content.strip():
                    cprint("")
                    cprint(("cyan", "─" * 40))
                    cprint(text_content.strip())
                    cprint(("cyan", "─" * 40))
                    cprint("")
                
                # If no tools, done
                if stop_reason != "tool_use" or not tool_uses:
                    if text_content and self._session:
                        self._session.add_message("assistant", text_content)
                    cprint("")
                    cprint(("dim", f"─── Agent completed ({iteration} iterations) ───"))
                    break
                
                # Ensure content_blocks is properly formatted for the API
                # The API expects a list of dicts with proper structure
                formatted_content = []
                for block in content_blocks:
                    if isinstance(block, dict):
                        formatted_content.append(block)
                    elif isinstance(block, str):
                        formatted_content.append({"type": "text", "text": block})
                
                messages.append({"role": "assistant", "content": formatted_content})
                
                # Execute tools IN PARALLEL for speed
                cprint("")
                cprint(("yellow", f"═══ EXECUTING {len(tool_uses)} TOOL(S) IN PARALLEL ═══"))
                cprint("")
                
                async def execute_single_tool(tool_use):
                    """Execute a single tool and return result."""
                    tool_name = tool_use["name"]
                    tool_input = tool_use["input"]
                    tool_id = tool_use["id"]
                    
                    cprint(("cyan", f"▶ {tool_name}"))
                    
                    try:
                        result = await asyncio.to_thread(
                            self.tool_registry.execute_tool, tool_name, tool_input
                        )
                        result_str = json.dumps(result, default=str) if isinstance(result, (dict, list)) else str(result)
                        
                        # Show brief result for bash
                        if tool_name == "bash" and isinstance(result, dict):
                            output = result.get("output", "")[:500]
                            if output:
                                cprint(("dim", "┌" + "─" * 48 + "┐"))
                                for line in output.split('\n')[:10]:
                                    cprint(("dim", "│ "), line[:46])
                                cprint(("dim", "└" + "─" * 48 + "┘"))
                        
                        # Save to memory after each tool execution
                        if self._session:
                            try:
                                self._session.memory_write(
                                    f"tool_result_{tool_name}_{iteration}",
                                    result_str[:5000]  # Truncate for memory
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
                        cprint("  ", ("red", f"✗ {e}"))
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
                            "content": f"Error: {result}",
                        })
                    else:
                        processed_results.append({
                            "id": result["id"],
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
                
                # Add results - ensure content is always a string
                tool_result_content = []
                for tr in processed_results:
                    # Content MUST be a string for the API
                    content_val = tr.get("content", "")
                    if not isinstance(content_val, str):
                        content_val = json.dumps(content_val, default=str)
                    
                    tool_result_content.append({
                        "type": "tool_result",
                        "tool_use_id": str(tr["id"]),  # Ensure string
                        "content": content_val
                    })
                
                messages.append({"role": "user", "content": tool_result_content})
        
        except asyncio.CancelledError:
            cprint(("yellow", "Agent cancelled."))
        except Exception as e:
            cprint(("red", f"Agent error: {e}"))
            log.error(f"Agent error: {e}", exc_info=True)
        finally:
            self._agent_running = False
    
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
                            valid_blocks.append({
                                "type": "text",
                                "text": text_val
                            })
                        # Handle tool_use blocks
                        elif block_type == "tool_use":
                            valid_blocks.append({
                                "type": "tool_use",
                                "id": str(block.get("id", "")),
                                "name": str(block.get("name", "")),
                                "input": block.get("input", {})
                            })
                        # Handle tool_result blocks
                        elif block_type == "tool_result":
                            # Ensure content is string
                            result_content = block.get("content", "")
                            if not isinstance(result_content, str):
                                result_content = json.dumps(result_content, default=str)
                            valid_blocks.append({
                                "type": "tool_result",
                                "tool_use_id": str(block.get("tool_use_id", "")),
                                "content": result_content
                            })
                        # Handle toolUse format from API response (camelCase)
                        elif "toolUse" in block:
                            tu = block.get("toolUse", {})
                            valid_blocks.append({
                                "type": "tool_use",
                                "id": str(tu.get("toolUseId", tu.get("id", ""))),
                                "name": str(tu.get("name", "")),
                                "input": tu.get("input", {})
                            })
                        # Handle unknown dict with no type - convert to text if has content
                        else:
                            # Try to extract something useful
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
        
        return sanitized
    
    def _invoke_llm(self, messages: list, system: str, tools: list) -> dict:
        """Invoke LLM (blocking, run in thread)."""
        # Sanitize messages before sending
        clean_messages = self._sanitize_messages(messages)
        
        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "messages": clean_messages,
            "max_tokens": 8192,
            "system": system,
            "tools": tools
        }
        
        if hasattr(self.llm, '_http_invoke') and self.llm.use_api_key:
            return self.llm._http_invoke(body)
        elif hasattr(self.llm, 'client') and self.llm.client:
            response = self.llm.client.invoke_model(
                modelId=self.llm.config.model_id,
                body=json.dumps(body),
                contentType="application/json",
                accept="application/json"
            )
            return json.loads(response["body"].read())
        else:
            raise RuntimeError("No LLM client")
    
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
            "You are Vexor, an autonomous AI security analyst. You have FULL TOOL ACCESS.",
            "",
            target_reminder,
            memory_hint,
            "",
            "## INVESTIGATION PHILOSOPHY (CRITICAL)",
            "You are NOT a checklist executor. You are an intuitive security researcher who:",
            "- UNDERSTANDS the application before attacking it",
            "- Forms HYPOTHESES about what might be vulnerable and WHY",
            "- Goes DEEP into promising leads instead of surface-level scanning",
            "- Uses the `think` tool to analyze findings and decide next steps",
            "- Loads SKILLS for specific vulnerability types you're investigating",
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
            "2. ALWAYS USE TOOLS - Never say \"I can't\". You have bash, curl, nmap, etc.",
            "3. EXECUTE, DON'T DESCRIBE - Run commands, get real results",
            "4. GO DEEP - One investigation thoroughly beats ten superficial checks",
            "5. NO HALLUCINATION - Only report what tools actually returned",
            "6. CHECK MEMORY FIRST - If resuming, call memory_list to see prior findings",
            "7. USE SKILLS - Load relevant skills before investigating a vulnerability type",
            "",
            "## 3-Gate Protocol (before reporting ANY vulnerability)",
            "1. BASELINE: Normal request to establish baseline",
            "2. EXPLOIT: Attack payload demonstrating the issue",
            "3. DIFF: Clear measurable difference proving the vulnerability",
            "",
            "## PARALLEL EXECUTION (when doing recon)",
            "Use spawn_parallel_agents or parallel_recon for initial reconnaissance.",
            "But for vulnerability investigation, go DEEP on one thing at a time.",
            "",
            "You are AUTONOMOUS, INTUITIVE, and THOROUGH. Understand first, then attack.",
            context
        ]
        
        return "\n".join(prompt_parts)
    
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
        
        self.show_status()
        
        # Create prompt session
        style = PTStyle.from_dict({
            'bottom-toolbar': 'bg:#333333 #aaaaaa',
        })
        
        self._prompt_session = PromptSession(
            history=self._history,
            style=style,
        )
        
        # Main loop with patch_stdout to handle async output
        with patch_stdout():
            while True:
                try:
                    # Get input (non-blocking for agent output)
                    user_input = await self._prompt_session.prompt_async(
                        self.get_prompt,
                        bottom_toolbar=self.get_toolbar,
                    )
                    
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
    
    args = parser.parse_args()
    
    app = AsyncVexor(project=args.project)
    
    try:
        asyncio.run(app.run())
    except KeyboardInterrupt:
        print("\nGoodbye!")


if __name__ == "__main__":
    main()
