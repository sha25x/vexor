"""
Vexor - AI-Powered Security Testing Platform

NLP pentest pipeline with:
- Hierarchical agent orchestration
- 7600+ security testing skills
- JSON session persistence indexed by a SQLite catalog
- AWS Bedrock LLM integration
"""

from .session import Session, SessionManager
from .skill_loader import SkillLoader, Skill
from .catalog import Catalog

__all__ = [
    "Session",
    "SessionManager",
    "SkillLoader",
    "Skill",
    "Catalog",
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

