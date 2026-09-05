"""
Vexor - AI-Powered Security Testing Platform

NLP pentest pipeline with:
- Hierarchical agent orchestration
- 7600+ security testing skills
- ***REMOVED*** session persistence
- AWS Bedrock LLM integration
"""

from .session import Session, SessionManager
from .skill_loader import SkillLoader, Skill
from .memory import ***REMOVED***, create_memory

__all__ = [
    "Session",
    "SessionManager", 
    "SkillLoader",
    "Skill",
    "***REMOVED***",
    "create_memory",
]

# Lazy imports for optional components
def get_agents():
    """Get agent classes (requires boto3)."""
    from .agents import (
        PentestAgent,
        WebProxyOrchestrator,
        VulnTesterAgent,
        AgentType,
        create_pentest_agent,
    )
    return {
        "PentestAgent": PentestAgent,
        "WebProxyOrchestrator": WebProxyOrchestrator,
        "VulnTesterAgent": VulnTesterAgent,
        "AgentType": AgentType,
        "create_pentest_agent": create_pentest_agent,
    }

def get_llm():
    """Get LLM classes (requires boto3)."""
    from .llm import BedrockLLM, LLMConfig, Tool, create_llm
    return {
        "BedrockLLM": BedrockLLM,
        "LLMConfig": LLMConfig,
        "Tool": Tool,
        "create_llm": create_llm,
    }
