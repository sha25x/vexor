"""Prompt loader — reads specialist .md files from vexor-prompts/vuln/.

Moved from vexor_testers.prompts into the main package so the MCP server
can import directly without a second process.
"""
from pathlib import Path

_PROMPT_DIR = Path(__file__).resolve().parent.parent.parent / "vexor-prompts" / "vuln"

_TYPE_TO_FILE = {
    "idor": "idor.md",
    "injection": "injection.md",
    "authz": "authz.md",
    "authn": "authn.md",
    "ssrf": "ssrf.md",
    "business_logic": "business-logic.md",
    "mass_assignment": "mass-assignment.md",
    "file_attacks": "file-attacks.md",
    "jwt": "jwt.md",
    "graphql": "graphql.md",
    "race_condition": "race-condition.md",
}

_COMMON_FILE = "common-prompt.md"

# Cache loaded prompts (immutable after startup)
_cache: dict[str, str] = {}


def load_prompt(technique: str) -> str:
    """Load common-prompt + specialist prompt for a technique."""
    if technique in _cache:
        return _cache[technique]

    fname = _TYPE_TO_FILE.get(technique)
    if not fname:
        raise ValueError(f"Unknown technique: {technique}")

    common_path = _PROMPT_DIR / _COMMON_FILE
    spec_path = _PROMPT_DIR / fname

    parts = []
    if common_path.exists():
        parts.append(common_path.read_text(encoding="utf-8"))
    if spec_path.exists():
        parts.append(spec_path.read_text(encoding="utf-8"))
    else:
        raise FileNotFoundError(f"Specialist prompt not found: {spec_path}")

    prompt = "\n\n---\n\n".join(parts)
    _cache[technique] = prompt
    return prompt


VALID_TECHNIQUES = tuple(_TYPE_TO_FILE.keys())

# Max requests per technique — tuned to typical test depth
MAX_REQUESTS = {
    "idor": 15,
    "injection": 20,
    "authz": 15,
    "authn": 10,
    "ssrf": 10,
    "business_logic": 15,
    "mass_assignment": 10,
    "file_attacks": 10,
    "jwt": 10,
    "graphql": 15,
    "race_condition": 10,
}

BLUE_TEAM_PROMPT = """You are a defensive security architect reviewing penetration test results.

Your job is NOT to attack — it is to MODEL the target's security controls from observed test evidence,
then PREDICT where those controls have gaps.

## Workflow
1. Read the test coverage and facts provided
2. Identify patterns: which endpoints consistently block unauthorized access? Which don't?
3. Model the control boundaries (e.g., "authz middleware on /api/v2/* via path-prefix matching")
4. Predict bypasses: path confusion, method override, sibling routes without the middleware
5. Suggest specific falsifier tests that would disprove each control hypothesis

## Output
Report via defense_report with:
- control_model: each control you identified, with evidence and confidence
- predicted_bypasses: specific paths/methods to try
- suggested_tests: concrete endpoint + technique pairs for the red team
"""
