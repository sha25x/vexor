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
    """Get LLM classes (requires boto3)."""
    from .llm import BedrockLLM, LLMConfig, Tool, create_llm
    return {
        "BedrockLLM": BedrockLLM,
        "LLMConfig": LLMConfig,
        "Tool": Tool,
        "create_llm": create_llm,
    }
