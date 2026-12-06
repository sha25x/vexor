"""Vexor testers — internal library for specialist prompts and result validation.

Formerly a separate MCP server (vexor-testers). Now imported directly by the
main vexor MCP server so prompts, validation, and canary probes can run
in-process without MCP round trips.
"""
from .prompts import load_prompt, VALID_TECHNIQUES, MAX_REQUESTS, BLUE_TEAM_PROMPT
from .validation import validate_test_report, validate_defense_report

__all__ = [
    "load_prompt", "VALID_TECHNIQUES", "MAX_REQUESTS", "BLUE_TEAM_PROMPT",
    "validate_test_report", "validate_defense_report",
]
