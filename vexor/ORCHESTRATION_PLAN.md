# Vexor Orchestration Refactor Plan

Based on ***REMOVED***'s `pentest-agent` branch architecture.

## Current State (vexor)

```
┌─────────────────────────────────────────────────────────────────────┐
│                    VEXOR MAIN AGENT                                  │
│   ***REMOVED*** findings → Categorize → Spawn validation agents        │
└─────────────────────────────────────────────────────────────────────┘
                                    │
            ┌───────────────────────┼───────────────────────┐
            ▼                       ▼                       ▼
   ┌──────────────┐      ┌──────────────┐      ┌──────────────┐
   │ Injection    │      │ Secrets      │      │ Config       │
   │ Agent        │      │ Agent        │      │ Agent        │
   │ (generic)    │      │ (generic)    │      │ (generic)    │
   └──────────────┘      └──────────────┘      └──────────────┘
```

**Problems:**
1. Validation agents are generic - same prompt for all vuln types
2. No shared session context between agents
3. Skills loaded on-demand (expensive) instead of embedded
4. Rigid CWE-based categorization instead of intelligent analysis
5. Agents hit iteration limits without making decisions

## Target State (***REMOVED***)

```
┌─────────────────────────────────────────────────────────────────────┐
│                    VEXOR ORCHESTRATOR                                │
│   Pure orchestrator - analyzes findings, delegates to specialists   │
└─────────────────────────────────────────────────────────────────────┘
                                    │
           ┌────────────────────────┼────────────────────────┐
           ▼                        ▼                        ▼
  ┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
  │ finding-analyzer │    │ code-inspector  │    │ session-context │
  │ (extracts metadata)   │ (reads code)    │    │ (accumulates)   │
  └─────────────────┘    └─────────────────┘    └─────────────────┘
                                    │
    ┌───────────────┬───────────────┼───────────────┬───────────────┐
    ▼               ▼               ▼               ▼               ▼
┌─────────┐   ┌─────────┐   ┌─────────┐   ┌─────────┐   ┌─────────┐
│ vuln-   │   │ vuln-   │   │ vuln-   │   │ vuln-   │   │ vuln-   │
│ tester- │   │ tester- │   │ tester- │   │ tester- │   │ tester- │
│ ssrf    │   │ sqli    │   │ secrets │   │ authz   │   │ config  │
│ [skills]│   │ [skills]│   │ [skills]│   │ [skills]│   │ [skills]│
└─────────┘   └─────────┘   └─────────┘   └─────────┘   └─────────┘
```

## Key Changes

### 1. Embedded Skills per Agent

```python
VULN_AGENTS = {
    'ssrf': {
        'name': 'SSRF Validator',
        'skills': ['wstg-inpv-19', 'wstg-conf-13'],
        'prompt': PROMPT_SSRF_VALIDATOR,
        'cwe_ids': ['918', '610']
    },
    'sqli': {
        'name': 'SQL Injection Validator', 
        'skills': ['wstg-inpv-05', 'wstg-inpv-06'],
        'prompt': PROMPT_SQLI_VALIDATOR,
        'cwe_ids': ['89', '564']
    },
    'secrets': {
        'name': 'Secrets Validator',
        'skills': ['wstg-conf-05', 'wstg-athn-02'],
        'prompt': PROMPT_SECRETS_VALIDATOR,
        'cwe_ids': ['798', '259', '321']
    },
    'authz': {
        'name': 'Authorization Validator',
        'skills': ['wstg-authz-01', 'wstg-authz-02', 'wstg-authz-04'],
        'prompt': PROMPT_AUTHZ_VALIDATOR,
        'cwe_ids': ['639', '862', '863']
    },
    'config': {
        'name': 'Configuration Validator',
        'skills': ['wstg-conf-06', 'wstg-conf-10'],
        'prompt': PROMPT_CONFIG_VALIDATOR,
        'cwe_ids': ['319', '614', '311']
    }
}
```

### 2. Common Prompt Template

```python
COMMON_VALIDATION_PROMPT = """
## Common Instructions for Vulnerability Validators

### Input Context
You receive:
- Finding metadata (CWE, file, line, severity)
- Code snippet (if available)
- Session context (other findings, patterns discovered)

### Confirmation Protocol (MANDATORY)

Gate 1: BASELINE - Read the code, understand normal behavior
Gate 2: EXPLOIT  - Identify attack vector
Gate 3: DIFF     - Can this be exploited? Evidence required.

### Decision Format
<finding id="ID">
<decision>confirm|dismiss</decision>
<reason>Evidence-based explanation</reason>
<confidence>high|medium|low</confidence>
</finding>

### False Positive Indicators (DISMISS)
- Input is validated before use
- Parameterized queries in place
- Whitelisted values only
- Test/example code only
- Configuration templates with placeholders
- Hardcoded values that are non-sensitive

### True Positive Indicators (CONFIRM)
- User input flows to sink without sanitization
- Dynamic query construction with string concatenation
- Hardcoded secrets (real tokens, passwords, API keys)
- Missing authentication/authorization checks
"""
```

### 3. Session Context Sharing

```python
class ValidationSession:
    """Shared context across all validation agents"""
    
    def __init__(self):
        self.credentials = []      # Discovered auth patterns
        self.endpoints = []        # API endpoints found
        self.patterns = {}         # Code patterns (ORM usage, input validation)
        self.confirmed = []        # Confirmed vulnerabilities
        self.dismissed = []        # Dismissed findings
        self.pending = []          # Awaiting validation
        
    def add_pattern(self, pattern_type: str, evidence: str):
        """Record discovered code patterns"""
        if pattern_type not in self.patterns:
            self.patterns[pattern_type] = []
        self.patterns[pattern_type].append(evidence)
        
    def get_context_summary(self) -> str:
        """Return summary for agents"""
        return f"""
## Session Context

### Discovered Patterns
{self._format_patterns()}

### Confirmed Vulnerabilities ({len(self.confirmed)})
{self._format_findings(self.confirmed[:5])}

### Pending Validation ({len(self.pending)})
"""
```

### 4. Intelligent Routing (not rigid CWE mapping)

```python
def route_finding(finding: Dict, session: ValidationSession) -> List[str]:
    """Intelligently route finding to appropriate validators"""
    
    agents = []
    vuln_type = finding.get('vuln_id_from_tool', '').lower()
    cwe = str(finding.get('cwe', ''))
    file_path = finding.get('sast_source_file_path', '').lower()
    
    # Analyze finding characteristics
    has_url_param = 'url' in vuln_type or '918' in cwe
    has_sql_context = 'sql' in vuln_type or '89' in cwe or 'query' in file_path
    has_secret_pattern = 'credential' in vuln_type or '798' in cwe
    is_config_file = any(x in file_path for x in ['config', 'settings', '.env'])
    is_auth_related = any(x in file_path for x in ['auth', 'login', 'session'])
    
    # Priority-based selection (not exclusive)
    if has_url_param:
        agents.append('ssrf')
    if has_sql_context:
        agents.append('sqli')
    if has_secret_pattern:
        agents.append('secrets')
    if is_auth_related:
        agents.append('authz')
    if is_config_file:
        agents.append('config')
        
    # Check session context for additional routing
    if 'parameterized_queries' in session.patterns:
        # If parameterized queries are used elsewhere, SQLi findings need extra scrutiny
        if 'sqli' in agents:
            agents.append('sqli')  # Higher priority
            
    # Default fallback
    if not agents:
        agents.append('general')
        
    return agents
```

### 5. Parallel Agent Execution

```python
async def validate_findings_parallel(findings: List[Dict], session: ValidationSession):
    """Route findings to specialized validators and run in parallel"""
    
    # Group findings by target agent
    agent_queues = defaultdict(list)
    for finding in findings:
        target_agents = route_finding(finding, session)
        for agent in target_agents:
            agent_queues[agent].append(finding)
    
    # Launch agents in parallel
    tasks = []
    for agent_name, agent_findings in agent_queues.items():
        agent_config = VULN_AGENTS[agent_name]
        task = asyncio.create_task(
            run_validation_agent(agent_config, agent_findings, session)
        )
        tasks.append(task)
    
    # Wait for all to complete
    results = await asyncio.gather(*tasks, return_exceptions=True)
    return results
```

### 6. Agent-Specific Prompts with Embedded Skills

Example for SSRF Validator:

```python
PROMPT_SSRF_VALIDATOR = """
You are an SSRF (Server-Side Request Forgery) validation specialist.

## Your Mission
Validate ***REMOVED*** SSRF findings by analyzing source code.

## When to CONFIRM
- User-controlled URL/URI used in HTTP request
- URL constructed from user input without validation
- requests.get(user_input), urllib.request.urlopen(user_input)
- No URL scheme whitelist (http/https only)
- No destination whitelist (internal IPs accessible)

## When to DISMISS
- URL is hardcoded constant
- URL scheme/host from configuration (not user input)
- Strong URL validation in place (regex, urlparse check)
- Internal network blocked (cloud metadata blocked)
- Test/mock code only

## Testing Methodology
{EMBEDDED_SKILL_WSTG_INPV_19}

## Decision Required
For each finding, output:
<finding id="ID">
<decision>confirm|dismiss</decision>
<reason>Code analysis evidence</reason>
<attack_vector>If confirm: specific input → sink path</attack_vector>
</finding>
"""
```

## Implementation Steps

1. **Create agent prompt files** in `vexor/prompts/`:
   - `common.txt` - Shared validation instructions
   - `ssrf.txt` - SSRF validator prompt
   - `sqli.txt` - SQL injection validator prompt
   - `secrets.txt` - Secrets validator prompt
   - `authz.txt` - Authorization validator prompt
   - `config.txt` - Configuration validator prompt

2. **Embed skills at agent creation time** (not runtime):
   ```python
   def load_agent_with_skills(agent_config):
       prompt = agent_config['prompt']
       for skill_name in agent_config['skills']:
           skill_content = skills.get(skill_name).content
           prompt = prompt.replace(f"{{SKILL_{skill_name.upper()}}}", skill_content)
       return prompt
   ```

3. **Create ValidationSession class** for shared context

4. **Refactor validation loop** to use intelligent routing

5. **Add parallel execution** with asyncio

6. **Add 3-gate confirmation protocol** to all validator prompts

## Expected Benefits

| Metric | Current | Target |
|--------|---------|--------|
| Decision rate | 6% (6/100 findings) | >90% |
| False positive rate | Unknown | <10% |
| Agent iterations | 50 (max, often stalls) | <20 (decisive) |
| Skills loaded per agent | 0-3 (runtime) | 2-5 (embedded) |
| Context sharing | None | Full session context |

## Migration Path

1. Keep current system running
2. Build new orchestrator alongside
3. A/B test on same ***REMOVED*** findings
4. Switch when new system shows better results
