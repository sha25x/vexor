"""
Vexor - AI-Powered Security Testing Platform

One MCP server, two internal libraries:
- vexor.mcp_server: state, planning, skills, verification oracle, parallel scanning
- vexor.testers: specialist prompts + result validation (internal library)
- vexor.cve: NVD/EPSS lookups (internal library)
"""

from .skill_loader import SkillLoader, Skill
from .world_model import WorldModel
from .engagement import Engagement

__all__ = [
    "SkillLoader",
    "Skill",
    "WorldModel",
    "Engagement",
]

# Lazy imports for optional components
def get_llm():
    """Get LLM classes (Bedrock, OpenAI-compatible, model discovery)."""
    from .llm import (
        BedrockLLM,
        OpenRouterLLM,
        LLMConfig,
        Tool,
        create_llm,
        verify_openrouter_key,
        verify_nvidia_key,
        list_available_models,
    )
    return {
        "BedrockLLM": BedrockLLM,
        "OpenRouterLLM": OpenRouterLLM,
        "LLMConfig": LLMConfig,
        "Tool": Tool,
        "create_llm": create_llm,
        "verify_openrouter_key": verify_openrouter_key,
        "verify_nvidia_key": verify_nvidia_key,
        "list_available_models": list_available_models,
    }

