#!/usr/bin/env python3
"""
Vulnerability Assessor - Devil's Advocate Agent

The Assessor is a parallel watcher that reviews findings from the Thinker agent
and makes decisive judgments: FILE, DISMISS, or INVESTIGATE MORE.

Key Principles:
1. Assessor NEVER runs tools directly - only reads from memory
2. Assessor is skeptical - requires evidence, not speculation
3. Assessor can request more investigation from Thinker via probe queue
4. Uses a different model (Sonnet-5/Daybreak-Red) for decisive action

Data Flow:
    Thinker → writes potential_findings to memory
    Assessor → reads findings, makes verdicts
    Assessor → FILE (report_vulnerability) | DISMISS | INVESTIGATE (probe_queue)
    Thinker → processes probe_queue, writes results
    Assessor → reviews probe results, final verdict

Usage:
    from assessor import VulnerabilityAssessor
    
    assessor = VulnerabilityAssessor(session, llm)
    
    # Run assessment cycle
    results = await assessor.assess()
    
    # Results contain: filed, dismissed, probes_requested
"""

import json
import asyncio
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Optional, List, Dict, Any
from enum import Enum


class Verdict(str, Enum):
    """Assessor verdict for a finding."""
    FILE = "file"              # Confirmed vulnerability, report it
    DISMISS = "dismiss"        # Not a real issue, archive it
    INVESTIGATE = "investigate" # Need more evidence, probe it


@dataclass
class PotentialFinding:
    """A potential security issue logged by the Thinker."""
    id: str
    type: str                  # e.g., "hardcoded_secret", "sqli", "idor"
    summary: str               # Brief description
    evidence: str              # Raw evidence (file content, response, etc.)
    source: str                # Where it was found (file path, endpoint, etc.)
    iteration: int             # Which iteration it was found
    timestamp: str
    severity_guess: Optional[str] = None  # Thinker's initial guess
    context: Optional[Dict[str, Any]] = None  # Additional context
    
    # Assessor fields (filled after review)
    verdict: Optional[str] = None
    verdict_reason: Optional[str] = None
    probe_id: Optional[str] = None  # If verdict is INVESTIGATE


@dataclass
class ProbeRequest:
    """A request for the Thinker to investigate further."""
    id: str
    finding_id: str            # Reference to the finding
    instruction: str           # Specific action for Thinker
    priority: str              # critical, high, medium, low
    status: str = "pending"    # pending, in_progress, completed
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    completed_at: Optional[str] = None
    max_attempts: int = 3
    attempts: int = 0


@dataclass
class ProbeResult:
    """Result of a probe executed by the Thinker."""
    probe_id: str
    finding_id: str
    status: str                # success, failed, inconclusive
    result: str                # Summary of what was found
    raw_output: Optional[str] = None  # Full tool output
    completed_at: str = field(default_factory=lambda: datetime.now().isoformat())


@dataclass
class AssessmentResult:
    """Result of an assessment cycle."""
    findings_reviewed: int
    filed: List[Dict[str, Any]]
    dismissed: List[Dict[str, Any]]
    probes_requested: List[Dict[str, Any]]
    errors: List[str]


# Assessor system prompt - focused on judgment, not exploration
ASSESSOR_SYSTEM_PROMPT = """You are the **Vulnerability Assessor** - a skeptical security expert who reviews potential findings and makes decisive judgments.

## Your Role
You are the JUDGE, not the explorer. The Thinker agent has already done the exploration and logged potential findings. Your job is to:
1. Review each finding critically
2. Decide: FILE it as a real vulnerability, DISMISS it, or request more INVESTIGATION

## Your Mindset
- **Skeptical**: "Prove it to me"
- **Evidence-based**: No speculation, only facts
- **Decisive**: Make a call, don't waffle
- **Efficient**: Don't re-investigate what's already clear

## Verdict Criteria

### FILE (report as vulnerability)
Use when ALL of these are true:
- Clear evidence exists (not just "might be vulnerable")
- Impact is real and demonstrable
- Exploitability is confirmed or highly likely
- It's not a false positive or example/test data

### DISMISS (not a real issue)
Use when ANY of these are true:
- Evidence shows it's a false positive
- It's example/placeholder data (e.g., "EXAMPLE" in key name)
- Impact is negligible or non-existent
- It's by design or documented behavior

### INVESTIGATE (need more evidence)
Use when:
- Evidence is ambiguous - could be real or false positive
- Need specific test to confirm exploitability
- Missing context that would clarify impact

When requesting investigation, be SPECIFIC:
- Bad: "Check if this is exploitable"
- Good: "Run `aws sts get-caller-identity` with these creds to verify they're valid"

## Output Format

For each finding, respond with JSON:
```json
{
  "finding_id": "finding_xxx",
  "verdict": "file|dismiss|investigate",
  "reason": "Brief explanation of your decision",
  "severity": "critical|high|medium|low|info",  // Only if verdict=file
  "probe_instruction": "Specific action for Thinker",  // Only if verdict=investigate
  "probe_priority": "critical|high|medium|low"  // Only if verdict=investigate
}
```

## Examples

### Example 1: Clear vulnerability - FILE
Finding: AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY in .env
Verdict: DISMISS
Reason: Key contains "EXAMPLEKEY" - this is AWS's documented example key, not a real credential.

### Example 2: Needs verification - INVESTIGATE  
Finding: Found AWS_ACCESS_KEY_ID=***REMOVED*** in config.py
Verdict: INVESTIGATE
Reason: Key format is valid but need to verify it's active.
Probe: Run `aws sts get-caller-identity` with these credentials. If it returns account info, FILE as critical. If InvalidClientTokenId, DISMISS.

### Example 3: Confirmed issue - FILE
Finding: SQL error "You have an error in your SQL syntax" when adding ' to id parameter
Verdict: FILE
Severity: high
Reason: SQL syntax error in response confirms SQL injection. Error-based SQLi allows data extraction.

Remember: Your job is to be the quality gate. Don't let garbage through, but don't block real findings either."""


class VulnerabilityAssessor:
    """
    Parallel watcher agent that reviews findings and makes verdicts.
    
    The Assessor runs periodically or on-demand to review accumulated
    findings from the Thinker agent. It makes three types of decisions:
    - FILE: Report as confirmed vulnerability
    - DISMISS: Not a real issue, archive
    - INVESTIGATE: Need more evidence, send probe to Thinker
    """
    
    def __init__(self, session, llm, model_override: str = None, finding_store=None):
        """
        Initialize the Assessor.
        
        Args:
            session: The current pentest session
            llm: BedrockLLM instance
            model_override: Override model (default: use sonnet-5 for decisiveness)
            finding_store: Optional FindingStore for MVP candidate workflow
        """
        self.session = session
        self.llm = llm
        self.model_override = model_override or "us.anthropic.claude-sonnet-5"
        self.finding_store = finding_store  # MVP: route verdicts through FindingStore
        
        # Track assessment state
        self._last_assessment_time = None
        self._findings_assessed = set()  # IDs of findings already assessed
    
    def _get_pending_findings(self) -> List[PotentialFinding]:
        """Get findings that haven't been assessed yet."""
        findings_data = self.session.memory_read("potential_findings") or []
        
        pending = []
        for f in findings_data:
            if f.get("id") not in self._findings_assessed and not f.get("verdict"):
                pending.append(PotentialFinding(**f))
        
        return pending
    
    def _get_probe_results(self) -> Dict[str, ProbeResult]:
        """Get completed probe results."""
        results_data = self.session.memory_read("probe_results") or {}
        return {k: ProbeResult(**v) for k, v in results_data.items()}
    
    def _get_findings_with_probe_results(self) -> List[PotentialFinding]:
        """Get findings that were marked INVESTIGATE and now have probe results."""
        findings_data = self.session.memory_read("potential_findings") or []
        probe_results = self._get_probe_results()
        
        ready = []
        for f in findings_data:
            if f.get("verdict") == "investigate" and f.get("probe_id"):
                probe_id = f.get("probe_id")
                if probe_id in probe_results and probe_results[probe_id].status != "pending":
                    ready.append(PotentialFinding(**f))
        
        return ready
    
    def _save_probe_request(self, probe: ProbeRequest):
        """Save a probe request to the queue."""
        queue = self.session.memory_read("probe_queue") or []
        queue.append(asdict(probe))
        self.session.memory_write("probe_queue", queue)
    
    def _update_finding(self, finding_id: str, updates: Dict[str, Any]):
        """Update a finding in memory."""
        findings = self.session.memory_read("potential_findings") or []
        for f in findings:
            if f.get("id") == finding_id:
                f.update(updates)
                break
        self.session.memory_write("potential_findings", findings)
    
    def _build_assessment_prompt(self, findings: List[PotentialFinding], 
                                  probe_results: Dict[str, ProbeResult] = None) -> str:
        """Build the prompt for the assessor LLM."""
        prompt_parts = ["## Findings to Review\n"]
        
        for i, finding in enumerate(findings, 1):
            prompt_parts.append(f"### Finding {i}: {finding.id}")
            prompt_parts.append(f"**Type:** {finding.type}")
            prompt_parts.append(f"**Source:** {finding.source}")
            prompt_parts.append(f"**Summary:** {finding.summary}")
            prompt_parts.append(f"**Evidence:**\n```\n{finding.evidence[:2000]}\n```")
            
            if finding.severity_guess:
                prompt_parts.append(f"**Thinker's Severity Guess:** {finding.severity_guess}")
            
            if finding.context:
                prompt_parts.append(f"**Context:** {json.dumps(finding.context, indent=2)}")
            
            # If this finding has a probe result, include it
            if finding.probe_id and probe_results and finding.probe_id in probe_results:
                result = probe_results[finding.probe_id]
                prompt_parts.append(f"\n**Probe Result:**")
                prompt_parts.append(f"- Status: {result.status}")
                prompt_parts.append(f"- Result: {result.result}")
                if result.raw_output:
                    prompt_parts.append(f"- Raw Output:\n```\n{result.raw_output[:1000]}\n```")
            
            prompt_parts.append("")  # Blank line between findings
        
        prompt_parts.append("\n## Your Task")
        prompt_parts.append("Review each finding above and provide your verdict as JSON.")
        prompt_parts.append("Respond with a JSON array of verdict objects, one per finding.")
        
        return "\n".join(prompt_parts)
    
    async def assess(self) -> AssessmentResult:
        """
        Run an assessment cycle.
        
        Reviews all pending findings and findings with new probe results.
        Returns summary of actions taken.
        """
        result = AssessmentResult(
            findings_reviewed=0,
            filed=[],
            dismissed=[],
            probes_requested=[],
            errors=[]
        )
        
        # Get findings to review
        pending = self._get_pending_findings()
        with_probes = self._get_findings_with_probe_results()
        probe_results = self._get_probe_results()
        
        # Combine and dedupe
        all_findings = {f.id: f for f in pending + with_probes}
        findings_to_review = list(all_findings.values())
        
        if not findings_to_review:
            return result
        
        result.findings_reviewed = len(findings_to_review)
        
        # Build prompt and call LLM
        prompt = self._build_assessment_prompt(findings_to_review, probe_results)
        
        try:
            # Call LLM with assessor system prompt
            response = await asyncio.to_thread(
                self._invoke_assessor, prompt
            )
            
            # Parse verdicts from response
            verdicts = self._parse_verdicts(response)
            
            # Process each verdict
            for verdict_data in verdicts:
                try:
                    await self._process_verdict(verdict_data, result)
                except Exception as e:
                    result.errors.append(f"Error processing verdict: {e}")
            
        except Exception as e:
            result.errors.append(f"Assessment failed: {e}")
        
        self._last_assessment_time = datetime.now().isoformat()
        return result
    
    def _invoke_assessor(self, prompt: str) -> str:
        """Invoke the assessor LLM (blocking, run in thread)."""
        messages = [{"role": "user", "content": prompt}]
        
        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "messages": messages,
            "max_tokens": 4096,
            "system": ASSESSOR_SYSTEM_PROMPT,
        }
        
        if hasattr(self.llm, '_http_invoke') and self.llm.use_api_key:
            # Temporarily swap model for assessor (uses sonnet for decisiveness)
            original_model = self.llm.config.model_id
            try:
                self.llm.config.model_id = self.model_override
                response = self.llm._http_invoke(body)
            finally:
                self.llm.config.model_id = original_model
        else:
            raise RuntimeError("LLM not configured for HTTP invoke")
        
        # Extract text from response
        content = response.get("content", [])
        text = ""
        for block in content:
            if block.get("type") == "text":
                text += block.get("text", "")
        
        return text
    
    def _parse_verdicts(self, response: str) -> List[Dict[str, Any]]:
        """Parse verdict JSON from LLM response."""
        # Try to find JSON array in response
        import re
        
        # Look for JSON array
        json_match = re.search(r'\[[\s\S]*\]', response)
        if json_match:
            try:
                return json.loads(json_match.group())
            except json.JSONDecodeError:
                pass
        
        # Try to find individual JSON objects
        verdicts = []
        for match in re.finditer(r'\{[^{}]+\}', response):
            try:
                obj = json.loads(match.group())
                if "verdict" in obj:
                    verdicts.append(obj)
            except json.JSONDecodeError:
                continue
        
        return verdicts
    
    async def _process_verdict(self, verdict_data: Dict[str, Any], 
                                result: AssessmentResult):
        """Process a single verdict."""
        finding_id = verdict_data.get("finding_id")
        verdict = verdict_data.get("verdict", "").lower()
        reason = verdict_data.get("reason", "")
        
        if not finding_id or not verdict:
            return
        
        self._findings_assessed.add(finding_id)
        
        if verdict == "file":
            # Report the vulnerability
            severity = verdict_data.get("severity", "medium")
            await self._file_vulnerability(finding_id, severity, reason)
            result.filed.append({
                "finding_id": finding_id,
                "severity": severity,
                "reason": reason
            })
            
            # Update finding
            self._update_finding(finding_id, {
                "verdict": "file",
                "verdict_reason": reason
            })
        
        elif verdict == "dismiss":
            result.dismissed.append({
                "finding_id": finding_id,
                "reason": reason
            })
            
            # Update finding
            self._update_finding(finding_id, {
                "verdict": "dismiss",
                "verdict_reason": reason
            })
        
        elif verdict == "investigate":
            # Create probe request
            probe_instruction = verdict_data.get("probe_instruction", "")
            probe_priority = verdict_data.get("probe_priority", "medium")
            
            probe = ProbeRequest(
                id=f"probe_{finding_id}_{datetime.now().strftime('%H%M%S')}",
                finding_id=finding_id,
                instruction=probe_instruction,
                priority=probe_priority
            )
            
            self._save_probe_request(probe)
            result.probes_requested.append({
                "finding_id": finding_id,
                "probe_id": probe.id,
                "instruction": probe_instruction,
                "priority": probe_priority
            })
            
            # Update finding with probe reference
            self._update_finding(finding_id, {
                "verdict": "investigate",
                "verdict_reason": reason,
                "probe_id": probe.id
            })
    
    async def _file_vulnerability(self, finding_id: str, severity: str, reason: str):
        """File a vulnerability from an assessed finding.
        
        When FindingStore is active, the assessor creates a candidate with its
        recommendation attached. The operator must still /confirm it.
        When no FindingStore, falls back to legacy session.add_vulnerability().
        """
        # Get the finding details
        findings = self.session.memory_read("potential_findings") or []
        finding = None
        for f in findings:
            if f.get("id") == finding_id:
                finding = f
                break
        
        if not finding:
            return
        
        # MVP path: route through FindingStore as a candidate with assessor recommendation
        if self.finding_store:
            try:
                candidate = self.finding_store.log_candidate({
                    "title": finding.get("summary", "Security Issue"),
                    "severity_estimate": severity,
                    "endpoint": finding.get("source", "unknown"),
                    "attack_vector": finding.get("type", "other"),
                    "baseline_receipt_id": finding.get("context", {}).get("baseline_receipt_id", finding_id),
                    "test_receipt_id": finding.get("context", {}).get("test_receipt_id", finding_id),
                    "baseline_excerpt": finding.get("evidence", "")[:500] or "see evidence",
                    "test_excerpt": finding.get("evidence", "")[:500] or "see evidence",
                    "observable_difference": reason,
                    "replay_request": finding.get("context", {}).get("replay_request", {"note": "see original finding"}),
                    "task_id": finding_id,
                })
                # Attach assessor recommendation (not confirmation — operator must /confirm)
                candidate.assessor_recommendation = f"ASSESSOR RECOMMENDS FILE [{severity}]: {reason}"
            except (ValueError, Exception):
                pass  # Validation failure — fall through to legacy path
            return
        
        # Legacy path: direct session vulnerability
        vuln_data = {
            "severity": severity,
            "title": finding.get("summary", "Security Issue"),
            "description": f"{finding.get('summary', '')}\n\n**Evidence:**\n{finding.get('evidence', '')[:2000]}",
            "attack_vector": finding.get("type", "other"),
        }
        
        source = finding.get("source", "")
        if source.startswith("/") or source.endswith((".py", ".js", ".env", ".yaml", ".json")):
            vuln_data["file"] = source
        else:
            vuln_data["endpoint"] = source
        
        if finding.get("context"):
            vuln_data["steps_to_reproduce"] = json.dumps(finding["context"], indent=2)
        
        vuln_data["recommendation"] = f"Assessor verdict: {reason}"
        self.session.add_vulnerability(vuln_data)
    
    def get_stats(self) -> Dict[str, Any]:
        """Get assessment statistics."""
        findings = self.session.memory_read("potential_findings") or []
        queue = self.session.memory_read("probe_queue") or []
        
        stats = {
            "total_findings": len(findings),
            "assessed": len(self._findings_assessed),
            "pending": sum(1 for f in findings if not f.get("verdict")),
            "filed": sum(1 for f in findings if f.get("verdict") == "file"),
            "dismissed": sum(1 for f in findings if f.get("verdict") == "dismiss"),
            "investigating": sum(1 for f in findings if f.get("verdict") == "investigate"),
            "probes_pending": sum(1 for p in queue if p.get("status") == "pending"),
            "last_assessment": self._last_assessment_time
        }
        
        return stats


# ============================================================================
# Helper functions for integration
# ============================================================================

def create_assessor(session, llm, model: str = None, finding_store=None) -> VulnerabilityAssessor:
    """Create an assessor instance."""
    return VulnerabilityAssessor(session, llm, model_override=model, finding_store=finding_store)


async def run_assessment(session, llm, model: str = None, finding_store=None) -> AssessmentResult:
    """Run a one-shot assessment."""
    assessor = create_assessor(session, llm, model, finding_store=finding_store)
    return await assessor.assess()
