#!/usr/bin/env python3
"""
Vexor Sub-Agent System

Spawns parallel autonomous agents for independent tasks.
Each sub-agent has its own LLM loop, tools, and memory scope.
Features live streaming output like Vexor.
"""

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

try:
    from budget import BudgetExhausted
except ImportError:
    BudgetExhausted = type("BudgetExhausted", (Exception,), {})

# Import cprint for live output
sys.path.insert(0, str(Path(__file__).parent))
try:
    from .app_async import cprint
except ImportError:
    try:
        from app_async import cprint
    except ImportError:
        def cprint(*parts):
            """Fallback cprint."""
            text = ""
            for part in parts:
                if isinstance(part, tuple):
                    text += str(part[1])
                else:
                    text += str(part)
            print(text)

log = logging.getLogger("vexor.subagent")


class SubAgentStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class SubAgentTask:
    """Definition of a task for a sub-agent."""
    id: str
    name: str
    objective: str
    target: str
    constraints: List[str] = field(default_factory=list)
    max_iterations: int = 20
    priority: int = 1  # 1 = highest
    # ponytail: optional overrides for specialized agents (vuln testers)
    system_prompt: Optional[str] = None  # replaces generic prompt if set
    tool_names: Optional[List[str]] = None  # restrict to these tools if set


@dataclass
class SubAgentResult:
    """Result from a sub-agent execution."""
    task_id: str
    task_name: str
    status: SubAgentStatus
    findings: List[Dict[str, Any]] = field(default_factory=list)
    data_collected: Dict[str, Any] = field(default_factory=dict)
    iterations: int = 0
    duration_seconds: float = 0
    error: Optional[str] = None


class SubAgent:
    """
    Autonomous sub-agent that runs its own LLM loop.
    
    Each sub-agent:
    - Has a specific objective/task
    - Runs independently with its own context
    - Can use all tools
    - Reports results back to orchestrator
    - Saves findings to shared session memory
    - STREAMS live output to terminal
    - Syncs state with ContextManager periodically
    """
    
    # Color assignments for different agents
    AGENT_COLORS = ['cyan', 'magenta', 'yellow', 'green', 'blue']
    _color_index = 0
    
    def __init__(
        self,
        task: SubAgentTask,
        llm,
        tool_registry,
        session,
        on_progress: Optional[Callable] = None,
        world=None,
        context_manager=None
    ):
        self.task = task
        self.llm = llm
        self.tool_registry = tool_registry
        self.session = session
        self.on_progress = on_progress
        # ponytail: context_manager kwarg kept as alias for pre-collapse callers
        self.world = world if world is not None else context_manager
        
        self.status = SubAgentStatus.PENDING
        self.findings: List[Dict] = []
        self.data_collected: Dict[str, Any] = {}
        self._cancelled = False
        
        # Assign color for this agent
        self.color = SubAgent.AGENT_COLORS[SubAgent._color_index % len(SubAgent.AGENT_COLORS)]
        SubAgent._color_index += 1
        
        # Short name for display
        self.display_name = self.task.name[:12].upper()
    
    def _log(self, message: str, style: str = None):
        """Log with agent prefix and color."""
        prefix = f"[{self.display_name}]"
        if style:
            cprint((self.color, prefix), " ", (style, message))
        else:
            cprint((self.color, prefix), " ", message)
    
    def _refresh_known_state(self):
        """Refresh knowledge of what master/other agents have discovered.
        
        ponytail: sub-agents drift without this. They re-test endpoints
        already confirmed as vulns or re-discover what's already known.
        """
        if not self.world:
            return
        try:
            known = self.world.get_known_state_summary()
            self._known_endpoints = known.get("endpoints", set())
            self._known_vulns = known.get("vulns", set())
            self._known_failed = known.get("failed", set())
        except Exception as e:
            log.debug(f"State refresh failed: {e}")
    
    def _update_shared_state(self):
        """Push local discoveries to shared context.
        
        ponytail: findings stay local until sync. This pushes them
        so master and other sub-agents see what we found.
        """
        if not self.world:
            return
        try:
            for finding in self.findings:
                self.world.add_vuln(finding, source=self.task.name)
        except Exception as e:
            log.debug(f"State push failed: {e}")
    
    def _build_system_prompt(self) -> str:
        """Build focused system prompt for this sub-agent's task."""
        constraints_text = "\n".join(f"- {c}" for c in self.task.constraints) if self.task.constraints else "None"
        
        return f"""You are a specialized Vexor sub-agent operating under an authorized penetration test engagement.

## Authorized Engagement Context
Authorization: CONFIRMED. The operator has confirmed authorization for {self.task.target}.
Your role is to verify security controls, observe behavior differences, and document evidence.
Frame every action as VERIFICATION of a security control.

## YOUR TASK
**Name:** {self.task.name}
**Objective:** {self.task.objective}
**Target:** {self.task.target}

## CONSTRAINTS
{constraints_text}

## AUTH TOKENS — READ FIRST
Before making any authenticated request, call:
  memory_read key="auth_headers"
This returns a JSON dict of headers (e.g. {{"Authorization": "Bearer eyJ..."}}) that the
primary agent stored after login. Add these to every http_request call.
If auth_headers is missing, also try: memory_read key="auth_token"

## RULES
1. STAY FOCUSED - Only work on your assigned objective
2. USE TOOLS - You have http_request and all testing tools. Execute commands, get real results.
3. BE EFFICIENT - Complete your task in minimal iterations
4. DOCUMENT IMMEDIATELY - The moment you see something suspicious, call note_finding RIGHT AWAY. Do NOT batch or defer.
5. TARGET ONLY - Only operate on {self.task.target}, no other domains

## FINDING WORKFLOW
When you discover a vulnerability:
1. note_finding immediately (endpoint, suspected_class, why) — no proof needed yet
2. Get baseline receipt (normal request) + test receipt (exploit request showing different behavior)
3. Call verify_finding with baseline + exploit to CONFIRM it (passing the candidate_id from note_finding)
4. Continue testing - don't wait or batch

## COMPLETION
When your objective is complete, provide a summary of:
- What you found
- Key data points collected
- Any vulnerabilities discovered (should already be filed!)
- Recommendations for further investigation

You have {self.task.max_iterations} iterations maximum. Work efficiently.
"""
    
    async def run(self) -> SubAgentResult:
        """Run the sub-agent loop until completion or max iterations."""
        start_time = datetime.now()
        self.status = SubAgentStatus.RUNNING
        
        # Register with the shared world model
        if self.world:
            self.world.register_subagent(self.task.id, self.task.name)
        
        self._log("STARTED", "bold")
        self._log(f"Objective: {self.task.objective[:60]}...")
        
        # ponytail: use task overrides for specialized agents (vuln testers get
        # focused prompt + narrow tool surface), fall back to generic for recon
        if self.task.tool_names:
            all_tools = {t["name"]: t for t in self.tool_registry.get_tools_for_bedrock()}
            tools = [all_tools[n] for n in self.task.tool_names if n in all_tools]
        else:
            tools = self.tool_registry.get_tools_for_bedrock()
        system = self.task.system_prompt or self._build_system_prompt()
        
        # Initial message
        initial_prompt = f"""Execute your task NOW.

Target: {self.task.target}
Objective: {self.task.objective}

START IMMEDIATELY. Use tools to accomplish your objective.
"""
        
        messages = [{"role": "user", "content": initial_prompt}]
        
        iteration = 0
        last_text = ""
        
        # Initial state sync
        self._refresh_known_state()
        
        try:
            while iteration < self.task.max_iterations and not self._cancelled:
                iteration += 1
                
                # Budget enforcement: shared budget may cap subagent turns
                budget = getattr(self.tool_registry, 'budget', None)
                if budget:
                    try:
                        budget.check_deadline()
                        budget.consume_subagent_turn()
                    except BudgetExhausted:
                        self._log("BUDGET EXHAUSTED — stopping subagent", "yellow")
                        self.status = SubAgentStatus.COMPLETED
                        break
                
                # ponytail: periodic state refresh every 3 iterations
                # keeps sub-agent aware of master's progress, prevents drift
                if iteration % 3 == 0:
                    self._refresh_known_state()
                    self._update_shared_state()
                
                self._log(f"Iteration {iteration}/{self.task.max_iterations}", "dim")
                
                if self.on_progress:
                    self.on_progress(self.task.id, self.task.name, iteration, self.task.max_iterations)
                
                # Call LLM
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
                
                last_text = text_content
                
                # Show thinking (truncated)
                if text_content.strip():
                    thinking = text_content.strip()[:100]
                    if len(text_content) > 100:
                        thinking += "..."
                    self._log(f"💭 {thinking}", "dim")
                
                # Refusal observability
                try:
                    from llm import is_refusal
                    if text_content and is_refusal(text_content):
                        self._log("REFUSAL DETECTED — model declined the task", "bold")
                        logging.getLogger("vexor.refusal").warning(
                            "SUBAGENT_REFUSAL agent=%s model=%s text=%.200s",
                            self.task.name,
                            getattr(self.llm, 'config', None) and self.llm.config.model_id or "unknown",
                            text_content.strip(),
                        )
                except ImportError:
                    pass
                
                # If no tools, task complete
                if stop_reason != "tool_use" or not tool_uses:
                    self._log("Task complete - no more tools to run")
                    break
                
                # Ensure content_blocks is properly formatted for the API
                formatted_content = []
                for block in content_blocks:
                    if isinstance(block, dict):
                        formatted_content.append(block)
                    elif isinstance(block, str):
                        formatted_content.append({"type": "text", "text": block})
                
                messages.append({"role": "assistant", "content": formatted_content})
                
                # Show and execute tools
                for tu in tool_uses:
                    self._log(f"▶ {tu['name']}", "bold")
                
                # Execute tools in parallel
                tool_results = await self._execute_tools_parallel(tool_uses, iteration)
                
                # Add results to conversation - ensure content is always a string
                tool_result_content = []
                for tr in tool_results:
                    content_val = tr.get("content", "")
                    if not isinstance(content_val, str):
                        content_val = json.dumps(content_val, default=str)
                    
                    tool_result_content.append({
                        "type": "tool_result",
                        "tool_use_id": str(tr["id"]),
                        "content": content_val
                    })
                
                messages.append({"role": "user", "content": tool_result_content})
            
            # Task completed
            duration = (datetime.now() - start_time).total_seconds()
            
            # Final state sync
            self._update_shared_state()
            
            # Unregister from the world model
            if self.world:
                self.world.complete_subagent(
                    self.task.id,
                    "cancelled" if self._cancelled else "completed"
                )
            
            if self._cancelled:
                self.status = SubAgentStatus.CANCELLED
                self._log("CANCELLED", "yellow")
            else:
                self.status = SubAgentStatus.COMPLETED
                self._log(f"COMPLETED in {iteration} iterations ({duration:.1f}s)", "green")
                if self.findings:
                    self._log(f"Found {len(self.findings)} vulnerabilities!", "red")
            
            # Save final summary to session
            if self.session:
                try:
                    self.session.memory_write(
                        f"subagent_{self.task.name}_{self.task.id[:8]}",
                        json.dumps({
                            "task": self.task.name,
                            "objective": self.task.objective,
                            "status": self.status.value,
                            "iterations": iteration,
                            "findings_count": len(self.findings),
                            "summary": last_text[:2000],
                            "timestamp": datetime.now().isoformat()
                        })
                    )
                except:
                    pass
            
            return SubAgentResult(
                task_id=self.task.id,
                task_name=self.task.name,
                status=self.status,
                findings=self.findings,
                data_collected=self.data_collected,
                iterations=iteration,
                duration_seconds=duration
            )
            
        except Exception as e:
            log.error(f"SubAgent {self.task.name} error: {e}", exc_info=True)
            self._log(f"ERROR: {e}", "red")
            self.status = SubAgentStatus.FAILED
            return SubAgentResult(
                task_id=self.task.id,
                task_name=self.task.name,
                status=self.status,
                iterations=iteration,
                duration_seconds=(datetime.now() - start_time).total_seconds(),
                error=str(e)
            )
    
    async def _execute_tools_parallel(self, tool_uses: List[Dict], iteration: int) -> List[Dict]:
        """Execute multiple tools in parallel with live output."""
        
        async def execute_single(tool_use):
            tool_name = tool_use["name"]
            tool_input = tool_use["input"]
            tool_id = tool_use["id"]
            
            try:
                result = await asyncio.to_thread(
                    self.tool_registry.execute_tool, tool_name, tool_input
                )
                result_str = json.dumps(result, default=str) if isinstance(result, (dict, list)) else str(result)
                
                # Show brief output for bash commands
                if tool_name == "bash" and isinstance(result, dict):
                    output = result.get("output", "")
                    if output:
                        # Show first few lines
                        lines = output.strip().split('\n')[:3]
                        for line in lines:
                            if line.strip():
                                self._log(f"  → {line[:60]}", "dim")
                        if len(output.split('\n')) > 3:
                            self._log(f"  ... ({len(output.split(chr(10)))} lines total)", "dim")
                
                # Track findings from the graph tools: a confirmed verify_finding
                # is a real finding; a note_finding is a documented suspicion.
                if tool_name == "verify_finding" and isinstance(result, dict):
                    if result.get("verdict") == "confirmed":
                        self.findings.append(result)
                        self._log(f"🚨 CONFIRMED: {result.get('reason', '')[:60]}", "red")
                elif tool_name == "note_finding" and isinstance(result, dict):
                    if result.get("id"):
                        self._log(f"⚠ noted: {result.get('id')}", "yellow")
                
                # Save to memory
                if self.session and tool_name == "bash":
                    try:
                        key = f"{self.task.name}_tool_{iteration}_{tool_name}"
                        self.session.memory_write(key, result_str[:3000])
                    except:
                        pass
                
                # Signal-aware projection — same filter the main loop uses,
                # via tools.filter_tool_output (single owner of the rule).
                try:
                    from .tools import filter_tool_output
                except ImportError:
                    from tools import filter_tool_output
                if isinstance(result, dict):
                    content_for_history = filter_tool_output(tool_name, result)
                else:
                    content_for_history = result_str[:2000]

                return {
                    "id": tool_id,
                    "content": content_for_history
                }
            except Exception as e:
                self._log(f"  ✗ {tool_name} failed: {e}", "red")
                return {
                    "id": tool_id,
                    "content": f"Error: {e}"
                }
        
        results = await asyncio.gather(
            *[execute_single(tu) for tu in tool_uses],
            return_exceptions=True
        )
        
        # Handle exceptions
        processed = []
        for i, r in enumerate(results):
            if isinstance(r, Exception):
                processed.append({"id": tool_uses[i]["id"], "content": f"Error: {r}"})
            else:
                processed.append(r)
        
        return processed
    
    def _sanitize_messages(self, messages: list) -> list:
        """Sanitize messages to ensure proper format for API."""
        sanitized = []
        for msg in messages:
            role = msg.get("role", "user")
            content = msg.get("content")
            
            if isinstance(content, str):
                sanitized.append({"role": role, "content": content})
            elif isinstance(content, list):
                valid_blocks = []
                for block in content:
                    if isinstance(block, dict):
                        if block.get("type") == "text":
                            valid_blocks.append({"type": "text", "text": str(block.get("text", ""))})
                        elif block.get("type") == "tool_use":
                            valid_blocks.append({
                                "type": "tool_use",
                                "id": str(block.get("id", "")),
                                "name": str(block.get("name", "")),
                                "input": block.get("input", {})
                            })
                        elif block.get("type") == "tool_result":
                            result_content = block.get("content", "")
                            if not isinstance(result_content, str):
                                result_content = json.dumps(result_content, default=str)
                            valid_blocks.append({
                                "type": "tool_result",
                                "tool_use_id": str(block.get("tool_use_id", "")),
                                "content": result_content
                            })
                        elif "toolUse" in block:
                            tu = block.get("toolUse", {})
                            valid_blocks.append({
                                "type": "tool_use",
                                "id": str(tu.get("toolUseId", tu.get("id", ""))),
                                "name": str(tu.get("name", "")),
                                "input": tu.get("input", {})
                            })
                        else:
                            valid_blocks.append(block)
                    elif isinstance(block, str):
                        valid_blocks.append({"type": "text", "text": block})
                
                if valid_blocks:
                    sanitized.append({"role": role, "content": valid_blocks})
                else:
                    sanitized.append({"role": role, "content": ""})
            else:
                sanitized.append({"role": role, "content": str(content) if content else ""})
        
        return sanitized
    
    def _invoke_llm(self, messages: list, system: str, tools: list) -> dict:
        """Invoke LLM (blocking)."""
        clean_messages = self._sanitize_messages(messages)
        
        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "messages": clean_messages,
            "max_tokens": 4096,
            "system": system,
            "tools": tools,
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
    
    def cancel(self):
        """Cancel this sub-agent."""
        self._cancelled = True


class SubAgentOrchestrator:
    """
    Orchestrates multiple parallel sub-agents.
    
    Takes a list of tasks, spawns sub-agents for each,
    runs them all in parallel, and aggregates results.
    """
    
    def __init__(self, llm, tool_registry, session, on_update: Optional[Callable] = None,
                 world=None, context_manager=None):
        self.llm = llm
        self.tool_registry = tool_registry
        self.session = session
        self.on_update = on_update
        self.world = world if world is not None else context_manager
        
        self._agents: Dict[str, SubAgent] = {}
        self._results: Dict[str, SubAgentResult] = {}
    
    def _create_default_tasks(self, target: str) -> List[SubAgentTask]:
        """Create default pentest tasks for a target."""
        return [
            SubAgentTask(
                id=str(uuid.uuid4()),
                name="dns_recon",
                objective=f"Perform comprehensive DNS reconnaissance on {target}. Enumerate all DNS records (A, AAAA, MX, TXT, NS, CNAME, SOA). Identify mail servers, nameservers, and any interesting TXT records (SPF, DKIM, DMARC).",
                target=target,
                constraints=[
                    f"Only query DNS for {target} and its subdomains",
                    "Use dig, host, nslookup commands",
                    "Save all discovered records to memory"
                ],
                max_iterations=10,
                priority=1
            ),
            SubAgentTask(
                id=str(uuid.uuid4()),
                name="subdomain_enum",
                objective=f"Discover all subdomains of {target}. Use multiple sources: subfinder, crt.sh certificate transparency, DNS brute-forcing. Compile a comprehensive list of live subdomains.",
                target=target,
                constraints=[
                    f"Only enumerate subdomains of {target}",
                    "Verify each subdomain resolves",
                    "Save discovered subdomains to memory"
                ],
                max_iterations=15,
                priority=1
            ),
            SubAgentTask(
                id=str(uuid.uuid4()),
                name="web_fingerprint",
                objective=f"Fingerprint web technologies on {target}. Identify web server, frameworks, CMS, JavaScript libraries. Check robots.txt, sitemap.xml, common files. Extract all JavaScript file URLs.",
                target=target,
                constraints=[
                    f"Only analyze {target} web properties",
                    "Check both HTTP and HTTPS",
                    "Extract and list all JS file URLs found"
                ],
                max_iterations=12,
                priority=2
            ),
            SubAgentTask(
                id=str(uuid.uuid4()),
                name="js_secrets_scan",
                objective=f"Download and analyze JavaScript files from {target} for hardcoded secrets, API keys, internal endpoints, and sensitive data. Search for AWS keys, API tokens, internal URLs, debug endpoints.",
                target=target,
                constraints=[
                    f"Only analyze JS files from {target}",
                    "Search for: API keys, tokens, secrets, internal URLs",
                    "Report any hardcoded credentials as findings"
                ],
                max_iterations=15,
                priority=1
            ),
            SubAgentTask(
                id=str(uuid.uuid4()),
                name="port_scan",
                objective=f"Scan {target} for open ports and services. Identify service versions. Focus on common web ports (80, 443, 8080, 8443) and admin ports (22, 3389, 5432, 3306, 27017).",
                target=target,
                constraints=[
                    f"Only scan {target} IP addresses",
                    "Use nmap with service detection (-sV)",
                    "Document all open ports and versions"
                ],
                max_iterations=10,
                priority=2
            ),
        ]
    
    async def run_parallel_tasks(
        self,
        target: str,
        tasks: Optional[List[SubAgentTask]] = None,
        max_concurrent: int = 5
    ) -> Dict[str, SubAgentResult]:
        """
        Run multiple sub-agents in parallel.
        
        Args:
            target: Target domain/IP
            tasks: List of tasks (or use defaults)
            max_concurrent: Max concurrent agents (default 5)
        
        Returns:
            Dict mapping task_id to SubAgentResult
        """
        if tasks is None:
            tasks = self._create_default_tasks(target)
        
        # Sort by priority
        tasks.sort(key=lambda t: t.priority)
        
        # Show launch banner
        cprint("")
        cprint(("yellow", "═" * 60))
        cprint(("yellow", f"  LAUNCHING {len(tasks)} PARALLEL SUB-AGENTS"))
        cprint(("yellow", f"  Target: {target}"))
        cprint(("yellow", "═" * 60))
        for t in tasks:
            cprint(("dim", f"  • {t.name}: {t.objective[:50]}..."))
        cprint(("yellow", "═" * 60))
        cprint("")
        
        # Create semaphore for concurrency control
        semaphore = asyncio.Semaphore(max_concurrent)
        
        async def run_with_semaphore(task: SubAgentTask) -> SubAgentResult:
            async with semaphore:
                agent = SubAgent(
                    task=task,
                    llm=self.llm,
                    tool_registry=self.tool_registry,
                    session=self.session,
                    on_progress=self._on_agent_progress,
                    world=self.world
                )
                self._agents[task.id] = agent
                
                if self.on_update:
                    self.on_update("started", task.name, task.id)
                
                result = await agent.run()
                self._results[task.id] = result
                
                if self.on_update:
                    self.on_update("completed", task.name, task.id, result)
                
                return result
        
        # Run all tasks in parallel (with semaphore limiting concurrency)
        results = await asyncio.gather(
            *[run_with_semaphore(task) for task in tasks],
            return_exceptions=True
        )
        
        # Process results
        final_results = {}
        for i, result in enumerate(results):
            task = tasks[i]
            if isinstance(result, Exception):
                final_results[task.id] = SubAgentResult(
                    task_id=task.id,
                    task_name=task.name,
                    status=SubAgentStatus.FAILED,
                    error=str(result)
                )
            else:
                final_results[task.id] = result
        
        # Show completion summary
        completed = sum(1 for r in final_results.values() if r.status == SubAgentStatus.COMPLETED)
        failed = sum(1 for r in final_results.values() if r.status == SubAgentStatus.FAILED)
        total_findings = sum(len(r.findings) for r in final_results.values())
        
        cprint("")
        cprint(("yellow", "═" * 60))
        cprint(("yellow", "  PARALLEL SCAN COMPLETE"))
        cprint(("yellow", "═" * 60))
        cprint(("green", f"  ✓ Completed: {completed}/{len(tasks)}"))
        if failed:
            cprint(("red", f"  ✗ Failed: {failed}"))
        if total_findings:
            cprint(("red", f"  🚨 Vulnerabilities Found: {total_findings}"))
        cprint(("yellow", "═" * 60))
        cprint("")
        
        # Save aggregated results to session
        if self.session:
            try:
                summary = {
                    "target": target,
                    "total_tasks": len(tasks),
                    "completed": completed,
                    "failed": failed,
                    "total_findings": total_findings,
                    "timestamp": datetime.now().isoformat(),
                    "tasks": [
                        {
                            "name": r.task_name,
                            "status": r.status.value,
                            "iterations": r.iterations,
                            "findings": len(r.findings),
                            "duration": r.duration_seconds
                        }
                        for r in final_results.values()
                    ]
                }
                self.session.memory_write("parallel_scan_summary", json.dumps(summary))
            except:
                pass
        
        return final_results
    
    def _on_agent_progress(self, task_id: str, task_name: str, iteration: int, max_iter: int):
        """Callback for agent progress updates."""
        if self.on_update:
            self.on_update("progress", task_name, task_id, {"iteration": iteration, "max": max_iter})
    
    def cancel_all(self):
        """Cancel all running sub-agents."""
        for agent in self._agents.values():
            agent.cancel()
    
    def get_status(self) -> Dict[str, Any]:
        """Get current status of all agents."""
        return {
            task_id: {
                "name": agent.task.name,
                "status": agent.status.value,
                "findings": len(agent.findings)
            }
            for task_id, agent in self._agents.items()
        }
