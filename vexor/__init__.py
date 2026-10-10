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
    """Get LLM classes (Bedrock or OpenRouter)."""
    from .llm import BedrockLLM, OpenRouterLLM, LLMConfig, Tool, create_llm, verify_openrouter_key
    return {
        "BedrockLLM": BedrockLLM,
        "OpenRouterLLM": OpenRouterLLM,
        "LLMConfig": LLMConfig,
        "Tool": Tool,
        "create_llm": create_llm,
        "verify_openrouter_key": verify_openrouter_key,
    }
