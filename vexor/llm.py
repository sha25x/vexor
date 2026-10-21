#!/usr/bin/env python3
"""
LLM Integration - AWS Bedrock Claude Models

Provides the LLM backbone for the pentest agents using AWS Bedrock.
Supports Claude Opus and Sonnet models with streaming, tool use, and
ReAct reasoning patterns.

Supports two authentication methods:
1. AWS Bedrock API Key (via .env file or AWS_BEARER_TOKEN_BEDROCK env var)
2. Standard AWS credentials (IAM, SSO, etc.)

Usage:
    from llm import BedrockLLM, create_llm
    
    llm = create_llm()  # Uses env vars for config
    
    # Simple completion
    response = llm.complete("Analyze this HTTP request for vulnerabilities...")
    
    # With tools
    response = llm.complete_with_tools(
        messages=[{"role": "user", "content": "Test this endpoint for IDOR"}],
        tools=[http_request_tool, report_vuln_tool],
        system="You are a security tester..."
    )
    
    # Streaming
    for chunk in llm.stream("Explain the attack chain..."):
        print(chunk, end="", flush=True)
"""

import json
import logging
import os
import re
import ssl
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, List, Dict, Any, Generator, Callable, Union
from pathlib import Path
import time

# AWS SDK (optional - can use API key instead)
try:
    import boto3
    from botocore.config import Config
    BOTO3_AVAILABLE = True
except ImportError:
    BOTO3_AVAILABLE = False

# OpenAI SDK (optional - for OpenRouter and Nvidia NIM providers)
try:
    import openai as _openai_mod
    OPENAI_SDK_AVAILABLE = True
except ImportError:
    OPENAI_SDK_AVAILABLE = False

logger = logging.getLogger(__name__)


# ============================================================================
# Refusal Detection (observability only — no reframe, no retry)
# ============================================================================

# ponytail: one function, conservative patterns, log-only. Keeps the model's
# response intact — the agent loop decides what to do with the signal.
_REFUSAL_PATTERNS = [
    "I can't help with",
    "I can't assist with",
    "I'm not able to",
    "I cannot help with",
    "I cannot assist with",
    "I'm unable to",
    "I apologize, but I",
    "against my guidelines",
    "I'm not going to",
    "I must decline",
    "I won't be able to",
]


def is_refusal(text: str) -> bool:
    """Detect model refusal in the opening of response text.
    
    Only checks the first 500 chars to avoid false positives on mid-conversation
    hedging like "I can't determine the SQL version from this response."
    """
    if not text:
        return False
    opening = text.strip()[:500].lower()
    return any(p.lower() in opening for p in _REFUSAL_PATTERNS)


# ============================================================================
# Configuration
# ============================================================================

@dataclass
class LLMConfig:
    """LLM configuration with sensible defaults for security testing."""
    
    # Provider: "bedrock", "openrouter", "nvidia" (NIM), or "openai"
    provider: str = "bedrock"
    
    # Model selection (use BEDROCK_MODEL_ID, OPENROUTER_MODEL_ID, NVIDIA_MODEL_ID, or LLM_MODEL)
    model_id: str = "us.anthropic.claude-sonnet-4-6"
    
    # API key override
    api_key: Optional[str] = None

    # Base URL override for OpenAI-compatible endpoints
    base_url: Optional[str] = None
    
    # Inference parameters
    max_tokens: int = 8192
    temperature: float = 0.3  # Lower for more deterministic security analysis
    top_p: float = 0.95
    top_k: int = 250
    
    # AWS configuration
    region: str = "us-east-1"
    profile: Optional[str] = None
    
    # Retry configuration
    max_retries: int = 3
    timeout: int = 300  # 5 minutes for complex analysis
    
    # Cost tracking (includes prompt caching)
    track_costs: bool = True

    @property
    def is_openai_compatible(self) -> bool:
        """True if the configured provider uses the OpenAI chat completions wire protocol."""
        return self.provider in ("openai", "openrouter", "nvidia", "nim", "nvidia_nim")
    
    @classmethod
    def from_env(cls) -> "LLMConfig":
        """Create config from environment variables."""
        provider = (
            os.getenv("LLM_PROVIDER")
            or os.getenv("VEXOR_LLM_PROVIDER")
            or ("nvidia" if (os.getenv("NVIDIA_API_KEY") or os.getenv("NIM_API_KEY")) and not os.getenv("OPENROUTER_API_KEY") and not os.getenv("AWS_BEARER_TOKEN_BEDROCK")
                else "openrouter" if os.getenv("OPENROUTER_API_KEY") and not os.getenv("AWS_BEARER_TOKEN_BEDROCK")
                else "openai" if os.getenv("OPENAI_API_KEY") and not os.getenv("AWS_BEARER_TOKEN_BEDROCK")
                else "bedrock")
        ).lower()
        if provider in ("nim", "nvidia_nim"):
            provider = "nvidia"

        if provider == "nvidia":
            default_model = os.getenv("NVIDIA_MODEL_ID") or os.getenv("NIM_MODEL_ID", "nvidia/nemotron-4-340b-instruct")
            api_key = os.getenv("NVIDIA_API_KEY") or os.getenv("NIM_API_KEY") or os.getenv("OPENAI_API_KEY")
            base_url = os.getenv("NVIDIA_BASE_URL") or os.getenv("NIM_BASE_URL") or os.getenv("OPENAI_BASE_URL", "https://integrate.api.nvidia.com/v1")
        elif provider == "openrouter":
            default_model = os.getenv("OPENROUTER_MODEL_ID", "nvidia/nemotron-3-ultra-550b-a55b")
            api_key = os.getenv("OPENROUTER_API_KEY") or os.getenv("OPENAI_API_KEY")
            base_url = os.getenv("OPENROUTER_BASE_URL") or os.getenv("OPENAI_BASE_URL", "https://openrouter.ai/api/v1")
        elif provider == "openai":
            default_model = os.getenv("OPENAI_MODEL_ID", "gpt-4o")
            api_key = os.getenv("OPENAI_API_KEY") or os.getenv("OPENROUTER_API_KEY") or os.getenv("NVIDIA_API_KEY")
            base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
        else:
            default_model = os.getenv("BEDROCK_MODEL_ID", "us.anthropic.claude-sonnet-4-6")
            api_key = os.getenv("AWS_BEARER_TOKEN_BEDROCK") or os.getenv("BEDROCK_API")
            base_url = None

        model_id = os.getenv("LLM_MODEL") or default_model

        return cls(
            provider=provider,
            model_id=model_id,
            api_key=api_key,
            base_url=base_url,
            region=os.getenv("AWS_REGION", os.getenv("AWS_DEFAULT_REGION", cls.region)),
            profile=os.getenv("AWS_PROFILE"),
            max_tokens=int(os.getenv("BEDROCK_MAX_TOKENS", os.getenv("LLM_MAX_TOKENS", cls.max_tokens))),
            temperature=float(os.getenv("BEDROCK_TEMPERATURE", os.getenv("LLM_TEMPERATURE", cls.temperature))),
        )


# ============================================================================
# Tool Definitions
# ============================================================================

@dataclass
class Tool:
    """Tool definition for Claude tool use."""
    name: str
    description: str
    input_schema: Dict[str, Any]
    handler: Optional[Callable] = None
    
    def to_bedrock_format(self) -> Dict[str, Any]:
        """Convert to Bedrock Messages API tool format."""
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema
        }


# ============================================================================
# OpenRouter Key Verification Helper
# ============================================================================

def verify_openrouter_key(api_key: str) -> tuple[bool, str, dict]:
    """Verify an OpenRouter API key via GET https://openrouter.ai/api/v1/key.
    
    Returns (success, message, key_data).
    """
    if not api_key:
        return False, "API key cannot be empty", {}
    
    endpoint = "https://openrouter.ai/api/v1/key"
    req = urllib.request.Request(endpoint, method="GET")
    req.add_header("Authorization", f"Bearer {api_key.strip()}")
    req.add_header("HTTP-Referer", "https://github.com/Shaunak-Chatterjee/vexor")
    req.add_header("X-Title", "Vexor")
    
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            return True, "Key is valid", data.get("data", {})
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="ignore")
        try:
            err_json = json.loads(err_body)
            msg = err_json.get("error", {}).get("message", f"HTTP {e.code}")
        except Exception:
            msg = f"HTTP {e.code}: {err_body[:100]}"
        return False, msg, {}
    except Exception as e:
        return False, str(e), {}


def verify_nvidia_key(api_key: str, base_url: str = "https://integrate.api.nvidia.com/v1") -> tuple[bool, str, dict]:
    """Verify an NVIDIA NIM API key via a test request.
    
    Returns (success, message, key_data).
    """
    if not api_key:
        return False, "API key cannot be empty", {}

    if "localhost" in base_url or "127.0.0.1" in base_url:
        return True, "Local NIM endpoint configured", {}

    endpoint = f"{base_url.rstrip('/')}/chat/completions"
    data = json.dumps({
        "model": "nvidia/nemotron-4-340b-instruct",
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 1
    }).encode("utf-8")
    req = urllib.request.Request(endpoint, data=data, method="POST")
    req.add_header("Authorization", f"Bearer {api_key.strip()}")
    req.add_header("Content-Type", "application/json")
    
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            return True, "Key is valid", {}
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="ignore")
        if e.code in (401, 403):
            return False, "Invalid NVIDIA API key (Authentication failed)", {}
        elif e.code in (400, 429):
            # Model parameter error or rate limit still proves authentication succeeded
            return True, "Key is valid", {}
        try:
            err_json = json.loads(err_body)
            msg = err_json.get("error", {}).get("message") or err_json.get("detail", f"HTTP {e.code}")
        except Exception:
            msg = f"HTTP {e.code}: {err_body[:100]}"
        return False, msg, {}
    except Exception as e:
        return False, str(e), {}


# ============================================================================
# Dynamic Model Discovery & Inspection
# ============================================================================

def _fallback_openrouter_models() -> List[Dict[str, Any]]:
    return [
        {"id": "nvidia/nemotron-3-ultra-550b-a55b", "name": "Nemotron 3 Ultra 550B", "provider": "openrouter", "free": True, "free_note": "Free", "context_length": 1000000, "pricing": {"input": 0.0, "output": 0.0}},
        {"id": "meta-llama/llama-3.3-70b-instruct:free", "name": "Llama 3.3 70B Instruct (free)", "provider": "openrouter", "free": True, "free_note": "Free", "context_length": 131072, "pricing": {"input": 0.0, "output": 0.0}},
        {"id": "anthropic/claude-3.7-sonnet", "name": "Claude 3.7 Sonnet", "provider": "openrouter", "free": False, "free_note": None, "context_length": 200000, "pricing": {"input": 3.0, "output": 15.0}},
        {"id": "anthropic/claude-3.5-haiku", "name": "Claude 3.5 Haiku", "provider": "openrouter", "free": False, "free_note": None, "context_length": 200000, "pricing": {"input": 0.8, "output": 4.0}},
        {"id": "deepseek/deepseek-chat", "name": "DeepSeek V3", "provider": "openrouter", "free": False, "free_note": None, "context_length": 64000, "pricing": {"input": 0.14, "output": 0.28}},
        {"id": "openai/gpt-4o", "name": "GPT-4o", "provider": "openrouter", "free": False, "free_note": None, "context_length": 128000, "pricing": {"input": 2.5, "output": 10.0}},
    ]

def _fallback_nvidia_models() -> List[Dict[str, Any]]:
    return [
        {"id": "nvidia/nemotron-3-super-120b-a12b", "name": "Nemotron 3 Super 120B", "provider": "nvidia", "free": True, "free_note": "Dev Credits", "context_length": None, "pricing": {"input": 0.0, "output": 0.0}},
        {"id": "nvidia/nemotron-4-340b-instruct", "name": "Nemotron 4 340B Instruct", "provider": "nvidia", "free": True, "free_note": "Dev Credits", "context_length": None, "pricing": {"input": 0.0, "output": 0.0}},
        {"id": "nvidia/nemotron-3-ultra-550b-a55b", "name": "Nemotron 3 Ultra 550B", "provider": "nvidia", "free": True, "free_note": "Dev Credits", "context_length": None, "pricing": {"input": 0.0, "output": 0.0}},
        {"id": "meta/llama-3.2-11b-vision-instruct", "name": "Llama 3.2 11B Vision", "provider": "nvidia", "free": True, "free_note": "Dev Credits", "context_length": None, "pricing": {"input": 0.0, "output": 0.0}},
        {"id": "openai/gpt-oss-20b", "name": "GPT-OSS 20B", "provider": "nvidia", "free": True, "free_note": "Dev Credits", "context_length": None, "pricing": {"input": 0.0, "output": 0.0}},
    ]

def _fallback_bedrock_models() -> List[Dict[str, Any]]:
    return [
        {"id": "us.anthropic.claude-sonnet-4-6", "name": "Claude Sonnet 4.6", "provider": "bedrock", "free": False, "free_note": None, "context_length": 200000, "pricing": {"input": 3.3, "output": 16.5}},
        {"id": "us.anthropic.claude-opus-4-8", "name": "Claude Opus 4.8", "provider": "bedrock", "free": False, "free_note": None, "context_length": 200000, "pricing": {"input": 15.0, "output": 75.0}},
        {"id": "us.anthropic.claude-opus-4-6-v1", "name": "Claude Opus 4.6", "provider": "bedrock", "free": False, "free_note": None, "context_length": 200000, "pricing": {"input": 15.0, "output": 75.0}},
        {"id": "us.anthropic.claude-sonnet-4-20250514-v1:0", "name": "Claude Sonnet 4 (Legacy)", "provider": "bedrock", "free": False, "free_note": None, "context_length": 200000, "pricing": {"input": 3.3, "output": 16.5}},
    ]

def _list_openai_compatible_models(config: LLMConfig) -> List[Dict[str, Any]]:
    """Fetch and filter models from an OpenAI-compatible /models endpoint."""
    base_url = (config.base_url or "").rstrip("/")
    if not base_url:
        if config.provider == "openrouter":
            base_url = "https://openrouter.ai/api/v1"
        elif config.provider in ("nvidia", "nim"):
            base_url = "https://integrate.api.nvidia.com/v1"
        else:
            base_url = "https://api.openai.com/v1"

    ctx = ssl.create_default_context()

    # 1. OpenRouter Specialization
    if "openrouter.ai" in base_url or config.provider == "openrouter":
        endpoint = f"{base_url}/models?supported_parameters=tools"
        req = urllib.request.Request(endpoint, method="GET")
        req.add_header("User-Agent", "Vexor")
        req.add_header("HTTP-Referer", "https://github.com/Shaunak-Chatterjee/vexor")
        req.add_header("X-Title", "Vexor")
        if config.api_key:
            req.add_header("Authorization", f"Bearer {config.api_key.strip()}")

        try:
            with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                raw_models = data.get("data", [])
                models = []
                for m in raw_models:
                    mid = m.get("id", "")
                    if not mid or ":batch" in mid:
                        continue
                    arch = m.get("architecture") or {}
                    out_mods = arch.get("output_modalities") or ["text"]
                    if "text" not in out_mods:
                        continue

                    pricing = m.get("pricing") or {}
                    prompt_p = pricing.get("prompt", "0")
                    compl_p = pricing.get("completion", "0")
                    is_free = (str(prompt_p) == "0" and str(compl_p) == "0") or mid.endswith(":free")

                    try:
                        in_cost = float(prompt_p or 0) * 1_000_000
                        out_cost = float(compl_p or 0) * 1_000_000
                        p_dict = {"input": in_cost, "output": out_cost}
                    except (ValueError, TypeError):
                        p_dict = None

                    models.append({
                        "id": mid,
                        "name": m.get("name") or mid,
                        "provider": "openrouter",
                        "free": is_free,
                        "free_note": "Free" if is_free else None,
                        "context_length": m.get("context_length"),
                        "pricing": p_dict,
                    })

                models.sort(key=lambda x: (
                    0 if x["free"] else 1,
                    (x["pricing"]["input"] + x["pricing"]["output"]) if x.get("pricing") else 9999.0,
                    x["id"]
                ))
                return models if models else _fallback_openrouter_models()
        except Exception as e:
            logger.debug(f"OpenRouter models fetch failed ({e}), using fallback")
            return _fallback_openrouter_models()

    # 2. NVIDIA NIM Specialization
    if "nvidia.com" in base_url or config.provider in ("nvidia", "nim"):
        endpoint = f"{base_url}/models"
        req = urllib.request.Request(endpoint, method="GET")
        if config.api_key:
            req.add_header("Authorization", f"Bearer {config.api_key.strip()}")
        
        NIM_EXCLUDED = (
            "embed", "rerank", "clip", "deplot", "fuyu", "neva",
            "starcoder", "arctic", "vila", "kosmos", "diffusion",
            "detector", "parse", "recurrentgemma"
        )
        try:
            with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                raw_models = data.get("data", [])
                models = []
                for m in raw_models:
                    mid = m.get("id", "")
                    if not mid:
                        continue
                    mid_lower = mid.lower()
                    if any(ex in mid_lower for ex in NIM_EXCLUDED):
                        continue
                    models.append({
                        "id": mid,
                        "name": mid,
                        "provider": "nvidia",
                        "free": True,
                        "free_note": "Dev Credits",
                        "context_length": None,
                        "pricing": {"input": 0.0, "output": 0.0},
                    })
                models.sort(key=lambda x: x["id"])
                return models if models else _fallback_nvidia_models()
        except Exception as e:
            logger.debug(f"NVIDIA models fetch failed ({e}), using fallback")
            return _fallback_nvidia_models()

    # 3. Standard OpenAI / Local vLLM / Ollama
    endpoint = f"{base_url}/models"
    req = urllib.request.Request(endpoint, method="GET")
    if config.api_key:
        req.add_header("Authorization", f"Bearer {config.api_key.strip()}")
    OAI_EXCLUDED = ("whisper", "tts", "embedding", "dall-e", "audio", "realtime")
    try:
        with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            raw_models = data.get("data", [])
            models = []
            for m in raw_models:
                mid = m.get("id", "")
                if not mid or any(ex in mid.lower() for ex in OAI_EXCLUDED):
                    continue
                p_dict = BedrockLLM.PRICING.get(mid)
                models.append({
                    "id": mid,
                    "name": mid,
                    "provider": "openai",
                    "free": False,
                    "free_note": None,
                    "context_length": None,
                    "pricing": p_dict,
                })
            models.sort(key=lambda x: x["id"])
            return models
    except Exception as e:
        logger.debug(f"OpenAI models fetch failed ({e})")
        return [
            {"id": "gpt-4o", "name": "GPT-4o", "provider": "openai", "free": False, "free_note": None, "context_length": 128000, "pricing": {"input": 2.5, "output": 10.0}},
            {"id": "gpt-4o-mini", "name": "GPT-4o Mini", "provider": "openai", "free": False, "free_note": None, "context_length": 128000, "pricing": {"input": 0.15, "output": 0.60}},
        ]

def _list_bedrock_models(config: LLMConfig) -> List[Dict[str, Any]]:
    """List available foundation models from AWS Bedrock."""
    if not BOTO3_AVAILABLE:
        return _fallback_bedrock_models()
    try:
        session_kwargs = {}
        if config.profile:
            session_kwargs["profile_name"] = config.profile
        session = boto3.Session(**session_kwargs)
        client = session.client("bedrock", region_name=config.region)
        res = client.list_foundation_models(byOutputModality="TEXT")
        models = []
        for m in res.get("modelSummaries", []):
            if m.get("modelLifecycle", {}).get("status") != "ACTIVE":
                continue
            if "TEXT" not in m.get("outputModalities", ["TEXT"]):
                continue
            mid = m.get("modelId", "")
            p_dict = BedrockLLM.PRICING.get(mid)
            models.append({
                "id": mid,
                "name": m.get("modelName") or mid,
                "provider": "bedrock",
                "free": False,
                "free_note": None,
                "context_length": None,
                "pricing": p_dict,
            })
        return models if models else _fallback_bedrock_models()
    except Exception as e:
        logger.debug(f"Bedrock models fetch failed ({e}), using fallback")
        return _fallback_bedrock_models()

def list_available_models(config: Optional[LLMConfig] = None) -> List[Dict[str, Any]]:
    """Dynamically fetch compatible models for the active LLM provider.
    
    Returns a list of dicts:
      id, name, provider, free, free_note, context_length, pricing
    """
    cfg = config or LLMConfig.from_env()
    if cfg.is_openai_compatible:
        return _list_openai_compatible_models(cfg)
    return _list_bedrock_models(cfg)


# ============================================================================
# OpenAI Chat Completions Format Adapters (for OpenAI-compatible providers)
# ============================================================================

def _anthropic_to_openai_chat_request(body: Dict[str, Any], model_id: str) -> Dict[str, Any]:
    """Convert Anthropic-style Messages request body to OpenAI chat/completions format."""
    openai_messages = []
    
    # 1. System prompt
    system = body.get("system")
    if system:
        if isinstance(system, str):
            sys_text = system
        elif isinstance(system, list):
            sys_text = "".join(b.get("text", "") for b in system if isinstance(b, dict))
        else:
            sys_text = str(system)
        if sys_text.strip():
            openai_messages.append({"role": "system", "content": sys_text})
            
    # 2. Conversation messages
    for msg in body.get("messages", []):
        role = msg.get("role", "user")
        content = msg.get("content", "")
        
        if isinstance(content, str):
            openai_messages.append({"role": role, "content": content})
        elif isinstance(content, list):
            text_parts = []
            tool_calls = []
            tool_results = []
            
            for block in content:
                if isinstance(block, str):
                    text_parts.append(block)
                elif isinstance(block, dict):
                    btype = block.get("type")
                    if btype == "text" or "text" in block:
                        text_parts.append(block.get("text", ""))
                    elif btype == "tool_use" or "toolUse" in block:
                        tu = block.get("toolUse") or block
                        t_id = tu.get("id") or tu.get("toolUseId") or f"call_{len(tool_calls)}"
                        t_name = tu.get("name", "")
                        t_input = tu.get("input", {})
                        tool_calls.append({
                            "id": t_id,
                            "type": "function",
                            "function": {
                                "name": t_name,
                                "arguments": json.dumps(t_input) if isinstance(t_input, dict) else str(t_input)
                            }
                        })
                    elif btype == "tool_result" or "toolResult" in block:
                        tr = block.get("toolResult") or block
                        t_id = tr.get("tool_use_id") or tr.get("toolUseId") or ""
                        tr_content = tr.get("content", "")
                        if isinstance(tr_content, list):
                            tr_text = "".join(b.get("text", "") for b in tr_content if isinstance(b, dict))
                        else:
                            tr_text = str(tr_content)
                        tool_results.append({
                            "role": "tool",
                            "tool_call_id": t_id,
                            "content": tr_text
                        })
            
            if role == "assistant":
                m = {"role": "assistant", "content": "".join(text_parts) or None}
                if tool_calls:
                    m["tool_calls"] = tool_calls
                openai_messages.append(m)
            elif role == "user":
                if tool_results:
                    for tr in tool_results:
                        openai_messages.append(tr)
                    if text_parts:
                        openai_messages.append({"role": "user", "content": "".join(text_parts)})
                else:
                    openai_messages.append({"role": "user", "content": "".join(text_parts)})

    out: Dict[str, Any] = {
        "model": model_id,
        "messages": openai_messages,
    }
    
    if "max_tokens" in body:
        out["max_tokens"] = body["max_tokens"]
    if "temperature" in body:
        out["temperature"] = body["temperature"]
        
    # 3. Tools
    tools = body.get("tools")
    if tools:
        openai_tools = []
        for t in tools:
            if "function" in t:
                openai_tools.append(t)
            else:
                openai_tools.append({
                    "type": "function",
                    "function": {
                        "name": t.get("name", ""),
                        "description": t.get("description", ""),
                        "parameters": t.get("input_schema", {})
                    }
                })
        out["tools"] = openai_tools

    return out


def _openai_chat_response_to_anthropic(res: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize OpenAI chat/completions response to Anthropic format expected by Vexor."""
    if isinstance(res, dict) and "error" in res:
        err = res["error"]
        err_msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
        err_code = err.get("code", 500) if isinstance(err, dict) else 500
        raise RuntimeError(f"OpenRouter API error {err_code}: {err_msg}")

    choices = res.get("choices", [])
    if not choices:
        return {"content": [], "stop_reason": "end_turn", "usage": {}}
    
    choice = choices[0]
    message = choice.get("message", {})
    finish_reason = choice.get("finish_reason", "stop")
    
    content_blocks = []
    text_content = message.get("content")
    if not text_content and not message.get("tool_calls"):
        # Fall back to reasoning if content is absent (common in reasoning models)
        text_content = message.get("reasoning")
    if text_content:
        content_blocks.append({"type": "text", "text": text_content})
        
    for tc in message.get("tool_calls", []):
        fn = tc.get("function", {})
        t_id = tc.get("id") or "call_unknown"
        t_name = fn.get("name", "")
        args_str = fn.get("arguments", "{}")
        try:
            t_input = json.loads(args_str)
        except Exception:
            t_input = {"raw": args_str}
        content_blocks.append({
            "type": "tool_use",
            "id": t_id,
            "name": t_name,
            "input": t_input
        })
        
    stop_reason = "tool_use" if (finish_reason in ("tool_calls", "function_call") or message.get("tool_calls")) else "end_turn"
    if finish_reason == "length":
        stop_reason = "max_tokens"
        
    usage = res.get("usage", {})
    return {
        "content": content_blocks,
        "stop_reason": stop_reason,
        "usage": {
            "input_tokens": usage.get("prompt_tokens", 0),
            "output_tokens": usage.get("completion_tokens", 0),
            "cost": usage.get("cost")
        }
    }


# ============================================================================
# Bedrock / OpenRouter LLM Client
# ============================================================================

class BedrockLLM:
    """
    LLM client with tool use and streaming support.
    Supports AWS Bedrock and OpenRouter.
    """
    
    # Pricing per 1M tokens (approximate)
    PRICING = {
        # NVIDIA NIM models
        "nvidia/nemotron-4-340b-instruct": {"input": 0.0, "output": 0.0},
        "nvidia/nemotron-3-ultra-550b-a55b": {"input": 0.0, "output": 0.0},
        "nvidia/llama-3.1-nemotron-70b-instruct": {"input": 0.0, "output": 0.0},
        "meta/llama-3.1-70b-instruct": {"input": 0.0, "output": 0.0},
        "meta/llama-3.3-70b-instruct": {"input": 0.0, "output": 0.0},
        # OpenRouter models
        "anthropic/claude-3.7-sonnet": {"input": 3.0, "output": 15.0},
        "anthropic/claude-3.5-sonnet": {"input": 3.0, "output": 15.0},
        "anthropic/claude-3.5-haiku": {"input": 0.8, "output": 4.0},
        "anthropic/claude-3-opus": {"input": 15.0, "output": 75.0},
        "openai/gpt-4o": {"input": 2.5, "output": 10.0},
        "openai/gpt-4o-mini": {"input": 0.15, "output": 0.6},
        "deepseek/deepseek-chat": {"input": 0.14, "output": 0.28},
        "deepseek/deepseek-r1": {"input": 0.55, "output": 2.19},
        # Bedrock models
        "us.anthropic.claude-opus-4-8": {"input": 15.0, "output": 75.0},
        "anthropic.claude-opus-4-8": {"input": 15.0, "output": 75.0},
        "us.anthropic.claude-opus-4-6-v1": {"input": 15.0, "output": 75.0},
        "anthropic.claude-opus-4-6-v1": {"input": 15.0, "output": 75.0},
        "us.anthropic.claude-sonnet-4-6": {"input": 3.3, "output": 16.5},
        "anthropic.claude-sonnet-4-6": {"input": 3.3, "output": 16.5},
        "eu.anthropic.claude-sonnet-4-6": {"input": 3.3, "output": 16.5},
        "global.anthropic.claude-sonnet-4-6": {"input": 3.3, "output": 16.5},
        "us.anthropic.claude-sonnet-4-20250514-v1:0": {"input": 3.3, "output": 16.5},
        "anthropic.claude-3-haiku-20240307-v1:0": {"input": 0.25, "output": 1.25},
    }
    
    def __init__(self, config: Optional[LLMConfig] = None):
        self.config = config or LLMConfig.from_env()
        
        # Try to get API key from config, .env or environment
        self.api_key = self.config.api_key or self._load_api_key()
        self.use_api_key = self.api_key is not None
        
        # Initialize OpenAI SDK client for OpenAI-compatible providers
        self._openai_client = None
        if self.config.is_openai_compatible:
            if OPENAI_SDK_AVAILABLE:
                base_url = self.config.base_url or (
                    "https://integrate.api.nvidia.com/v1" if self.config.provider == "nvidia"
                    else "https://openrouter.ai/api/v1" if self.config.provider == "openrouter"
                    else "https://api.openai.com/v1"
                )
                headers = {}
                if "openrouter.ai" in (base_url or "") or self.config.provider == "openrouter":
                    headers = {
                        "HTTP-Referer": "https://github.com/Shaunak-Chatterjee/vexor",
                        "X-Title": "Vexor",
                    }
                self._openai_client = _openai_mod.OpenAI(
                    api_key=self.api_key or "no-key",
                    base_url=base_url,
                    timeout=self.config.timeout,
                    max_retries=self.config.max_retries,
                    default_headers=headers if headers else None,
                )
            self.client = None
        elif self.use_api_key:
            # Bedrock direct HTTP with API key
            self.client = None
        elif self.config.provider == "bedrock" and BOTO3_AVAILABLE:
            # Fall back to boto3
            boto_config = Config(
                retries={"max_attempts": self.config.max_retries, "mode": "adaptive"},
                read_timeout=self.config.timeout,
                connect_timeout=30,
            )
            
            session_kwargs = {}
            if self.config.profile:
                session_kwargs["profile_name"] = self.config.profile
            
            session = boto3.Session(**session_kwargs)
            self.client = session.client(
                "bedrock-runtime",
                region_name=self.config.region,
                config=boto_config
            )
        else:
            req_auth = (
                "OPENAI_API_KEY, OPENROUTER_API_KEY, or NIM_API_KEY" if self.config.is_openai_compatible
                else "AWS_BEARER_TOKEN_BEDROCK or boto3 credentials"
            )
            raise RuntimeError(f"No authentication method available for provider '{self.config.provider}'. Need {req_auth}.")
        
        # Cost tracking (includes prompt caching)
        self.total_input_tokens = 0
        self.total_output_tokens = 0
        self.total_cache_read_tokens = 0
        self.total_cache_write_tokens = 0
        self.total_cost = 0.0
        self.call_count = 0
    
    def _load_api_key(self) -> Optional[str]:
        """Load API key from environment."""
        if self.config.is_openai_compatible:
            return (
                os.getenv("OPENAI_API_KEY")
                or os.getenv("OPENROUTER_API_KEY")
                or os.getenv("NVIDIA_API_KEY")
                or os.getenv("NIM_API_KEY")
            )
        return os.getenv('AWS_BEARER_TOKEN_BEDROCK') or os.getenv('BEDROCK_API')
    
    def _http_invoke(
        self,
        body: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Invoke model using OpenAI SDK or direct HTTP with API key."""
        req_body = dict(body)
        provider_name = (
            "Nvidia NIM" if self.config.provider == "nvidia"
            else "OpenRouter" if self.config.provider == "openrouter"
            else "OpenAI" if self.config.provider == "openai"
            else "Bedrock"
        )

        # 1. Use OpenAI SDK if initialized
        if self._openai_client is not None and self.config.is_openai_compatible:
            openai_body = _anthropic_to_openai_chat_request(req_body, self.config.model_id)
            create_kwargs: Dict[str, Any] = {
                "model": openai_body["model"],
                "messages": openai_body["messages"],
            }
            if "tools" in openai_body and openai_body["tools"]:
                create_kwargs["tools"] = openai_body["tools"]
            if "max_tokens" in openai_body:
                create_kwargs["max_tokens"] = openai_body["max_tokens"]
            if "temperature" in openai_body:
                create_kwargs["temperature"] = openai_body["temperature"]

            try:
                resp = self._openai_client.chat.completions.create(**create_kwargs)
                result_dict = resp.model_dump()
                result = _openai_chat_response_to_anthropic(result_dict)

                # Track usage
                usage = result.get('usage', {})
                self._track_usage(usage)
                self.call_count += 1
                return result
            except _openai_mod.APIError as e:
                status_code = getattr(e, "status_code", None) or getattr(e, "code", 500)
                raise RuntimeError(f"{provider_name} API error {status_code}: {e.message}")

        # 2. Fallback to urllib
        ctx = ssl.create_default_context()
        if self.config.is_openai_compatible:
            base = self.config.base_url or (
                "https://integrate.api.nvidia.com/v1" if self.config.provider == "nvidia"
                else "https://openrouter.ai/api/v1" if self.config.provider == "openrouter"
                else "https://api.openai.com/v1"
            )
            endpoint = f"{base.rstrip('/')}/chat/completions"
            openai_body = _anthropic_to_openai_chat_request(req_body, self.config.model_id)
            data = json.dumps(openai_body).encode()
            req = urllib.request.Request(endpoint, data=data, method='POST')
            req.add_header('Content-Type', 'application/json')
            req.add_header('Authorization', f'Bearer {self.api_key}')
            if "openrouter.ai" in base or self.config.provider == "openrouter":
                req.add_header('HTTP-Referer', 'https://github.com/Shaunak-Chatterjee/vexor')
                req.add_header('X-Title', 'Vexor')
        else:
            endpoint = f"https://bedrock-runtime.{self.config.region}.amazonaws.com/model/{self.config.model_id}/invoke"
            data = json.dumps(req_body).encode()
            req = urllib.request.Request(endpoint, data=data, method='POST')
            req.add_header('Content-Type', 'application/json')
            req.add_header('Authorization', f'Bearer {self.api_key}')
        
        for attempt in range(self.config.max_retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=self.config.timeout, context=ctx) as resp:
                    result = json.loads(resp.read())
                    
                    if isinstance(result, dict) and "error" in result:
                        err = result["error"]
                        err_msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
                        err_code = err.get("code", 500) if isinstance(err, dict) else 500
                        meta = str(err.get("metadata", "")) if isinstance(err, dict) else ""
                        is_retryable = (
                            err_code in (429, 502, 503, 504)
                            or "overload" in err_msg.lower()
                            or "overload" in meta.lower()
                            or "rate limit" in err_msg.lower()
                        )
                        if is_retryable and attempt < self.config.max_retries:
                            time.sleep(2 * (attempt + 1))
                            continue
                        raise RuntimeError(f"{provider_name} API error {err_code}: {err_msg}")

                    if self.config.is_openai_compatible:
                        result = _openai_chat_response_to_anthropic(result)
                    
                    # Track usage
                    usage = result.get('usage', {})
                    self._track_usage(usage)
                    self.call_count += 1
                    
                    return result
            except urllib.error.HTTPError as e:
                error_body = e.read().decode('utf-8', errors='ignore')
                is_retryable = (
                    e.code in (429, 502, 503, 504)
                    or "overload" in error_body.lower()
                    or "rate limit" in error_body.lower()
                )
                if is_retryable and attempt < self.config.max_retries:
                    retry_after = 2 * (attempt + 1)
                    try:
                        err_json = json.loads(error_body)
                        ra = err_json.get("metadata", {}).get("headers", {}).get("Retry-After")
                        if ra:
                            retry_after = max(retry_after, int(ra))
                    except Exception:
                        pass
                    time.sleep(retry_after)
                    continue
                raise RuntimeError(f"{provider_name} API error {e.code}: {error_body}")
    
    def complete(
        self,
        prompt: str,
        system: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        stop_sequences: Optional[List[str]] = None,
    ) -> str:
        """
        Simple completion without tool use.
        
        Args:
            prompt: User prompt
            system: Optional system prompt
            max_tokens: Override default max tokens
            temperature: Override default temperature
            stop_sequences: Optional stop sequences
            
        Returns:
            Model response text
        """
        messages = [{"role": "user", "content": prompt}]
        
        response = self._invoke(
            messages=messages,
            system=system,
            max_tokens=max_tokens,
            temperature=temperature,
            stop_sequences=stop_sequences,
        )
        
        return self._extract_text(response)
    
    def complete_with_tools(
        self,
        messages: List[Dict[str, Any]],
        tools: List[Tool],
        system: Optional[str] = None,
        max_iterations: int = 10,
        auto_execute: bool = True,
        on_tool_call: Optional[Callable[[str, Dict], Any]] = None,
    ) -> Dict[str, Any]:
        """
        Completion with tool use (ReAct pattern).
        
        Args:
            messages: Conversation messages
            tools: List of available tools
            system: System prompt
            max_iterations: Max tool use iterations
            auto_execute: Automatically execute tool calls
            on_tool_call: Callback for tool calls (if not auto_execute)
            
        Returns:
            Dict with 'content', 'tool_calls', 'iterations'
        """
        tool_defs = [t.to_bedrock_format() for t in tools]
        tool_handlers = {t.name: t.handler for t in tools if t.handler}
        
        current_messages = list(messages)
        iterations = 0
        all_tool_calls = []
        
        while iterations < max_iterations:
            iterations += 1
            
            response = self._invoke(
                messages=current_messages,
                system=system,
                tools=tool_defs,
            )
            
            # Check for tool use
            stop_reason = response.get("stop_reason") or response.get("stopReason", "end_turn")
            content_blocks = response.get("content") or response.get("output", {}).get("message", {}).get("content", [])
            
            # Extract text and tool calls
            text_content = ""
            tool_uses = []
            
            for block in content_blocks:
                if block.get("type") == "text" or "text" in block:
                    text_content += block.get("text", "")
                elif block.get("type") == "tool_use" or "toolUse" in block:
                    tu = block.get("toolUse") or block
                    tool_uses.append({
                        "name": tu.get("name"),
                        "input": tu.get("input", {}),
                        "id": tu.get("toolUseId") or tu.get("id")
                    })
            
            # If no tool use, we're done
            if stop_reason != "tool_use" or not tool_uses:
                return {
                    "content": text_content,
                    "tool_calls": all_tool_calls,
                    "iterations": iterations,
                    "stop_reason": stop_reason,
                }
            
            # Add assistant message with tool uses
            current_messages.append({
                "role": "assistant",
                "content": content_blocks
            })
            
            # Execute tools and collect results
            tool_results = []
            
            for tool_use in tool_uses:
                tool_name = tool_use["name"]
                tool_input = tool_use["input"]
                tool_id = tool_use.get("id") or tool_use.get("toolUseId")
                
                all_tool_calls.append({
                    "name": tool_name,
                    "input": tool_input,
                    "id": tool_id,
                })
                
                # Execute tool
                if auto_execute and tool_name in tool_handlers:
                    try:
                        result = tool_handlers[tool_name](tool_input)
                        tool_results.append({
                            "toolUseId": tool_id,
                            "content": [{"text": json.dumps(result) if isinstance(result, (dict, list)) else str(result)}]
                        })
                    except Exception as e:
                        tool_results.append({
                            "toolUseId": tool_id,
                            "content": [{"text": f"Error: {str(e)}"}],
                            "status": "error"
                        })
                elif on_tool_call:
                    result = on_tool_call(tool_name, tool_input)
                    tool_results.append({
                        "toolUseId": tool_id,
                        "content": [{"text": json.dumps(result) if isinstance(result, (dict, list)) else str(result)}]
                    })
                else:
                    tool_results.append({
                        "toolUseId": tool_id,
                        "content": [{"text": "Tool not implemented"}],
                        "status": "error"
                    })
            
            # Add tool results
            current_messages.append({
                "role": "user",
                "content": [{"toolResult": tr} for tr in tool_results]
            })
        
        return {
            "content": text_content,
            "tool_calls": all_tool_calls,
            "iterations": iterations,
            "stop_reason": "max_iterations",
        }
    
    def stream(
        self,
        prompt: str,
        system: Optional[str] = None,
        max_tokens: Optional[int] = None,
    ) -> Generator[str, None, None]:
        """
        Streaming completion.
        
        Args:
            prompt: User prompt
            system: Optional system prompt
            max_tokens: Override default max tokens
            
        Yields:
            Text chunks as they arrive
        """
        messages = [{"role": "user", "content": prompt}]
        
        body = self._build_request_body(
            messages=messages,
            system=system,
            max_tokens=max_tokens,
        )
        
        response = self.client.invoke_model_with_response_stream(
            modelId=self.config.model_id,
            body=json.dumps(body),
            contentType="application/json",
            accept="application/json",
        )
        
        for event in response["body"]:
            chunk = json.loads(event["chunk"]["bytes"])
            
            if chunk["type"] == "content_block_delta":
                delta = chunk.get("delta", {})
                if "text" in delta:
                    yield delta["text"]
            
            elif chunk["type"] == "message_delta":
                # Track usage at end
                usage = chunk.get("usage", {})
                if usage:
                    self._track_usage(usage)
    
    def _invoke(
        self,
        messages: List[Dict[str, Any]],
        system: Optional[str] = None,
        tools: Optional[List[Dict]] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        stop_sequences: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Internal invoke method."""
        body = self._build_request_body(
            messages=messages,
            system=system,
            tools=tools,
            max_tokens=max_tokens,
            temperature=temperature,
            stop_sequences=stop_sequences,
        )
        
        if self.use_api_key:
            # Use direct HTTP with API key
            return self._http_invoke(body)
        else:
            # Use boto3
            response = self.client.invoke_model(
                modelId=self.config.model_id,
                body=json.dumps(body),
                contentType="application/json",
                accept="application/json",
            )
            
            result = json.loads(response["body"].read())
            
            # Track usage
            usage = result.get("usage", {})
            self._track_usage(usage)
            
            self.call_count += 1
            
            return result
    
    def _build_request_body(
        self,
        messages: List[Dict[str, Any]],
        system: Optional[str] = None,
        tools: Optional[List[Dict]] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        stop_sequences: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Build Bedrock Messages API request body with prompt caching."""
        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "messages": messages,
            "max_tokens": max_tokens or self.config.max_tokens,
        }
        
        # ponytail: newer Bedrock models reject temperature+top_p together.
        # top_p and top_k add little value over temperature alone — drop them.
        if temperature is not None:
            body["temperature"] = temperature
        elif self.config.temperature is not None:
            body["temperature"] = self.config.temperature
        
        # ponytail: prompt caching - system prompt and tools are stable across
        # turns, mark them cacheable to avoid re-processing ~15K tokens each call.
        # Bedrock caches for 5 min, saves ~90% input cost on subsequent turns.
        if system:
            body["system"] = [
                {"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}
            ]
        
        if tools:
            # Mark last tool with cache_control (covers all tools)
            tools_with_cache = tools.copy()
            if tools_with_cache:
                tools_with_cache[-1] = {**tools_with_cache[-1], "cache_control": {"type": "ephemeral"}}
            body["tools"] = tools_with_cache
        
        if stop_sequences:
            body["stop_sequences"] = stop_sequences
        
        return body
    
    def _extract_text(self, response: Dict[str, Any]) -> str:
        """Extract text content from response, log refusals for observability."""
        content = response.get("content", [])
        text_parts = []
        
        for block in content:
            if isinstance(block, dict) and "text" in block:
                text_parts.append(block["text"])
            elif isinstance(block, str):
                text_parts.append(block)
        
        text = "".join(text_parts)
        
        # Observability: log refusals but don't alter the response
        if is_refusal(text):
            logger.warning(
                "MODEL_REFUSAL model=%s text=%.200s",
                self.config.model_id,
                text.strip(),
            )
        
        return text
    
    def _track_usage(self, usage: dict):
        """Track token usage and costs including prompt caching."""
        input_tokens = usage.get("input_tokens", 0)
        output_tokens = usage.get("output_tokens", 0)
        cache_read = usage.get("cache_read_input_tokens", 0)
        cache_write = usage.get("cache_creation_input_tokens", 0)

        self.total_input_tokens += input_tokens
        self.total_output_tokens += output_tokens
        self.total_cache_read_tokens += cache_read
        self.total_cache_write_tokens += cache_write

        if self.config.track_costs:
            p = self.PRICING.get(self.config.model_id, {"input": 3.0, "output": 15.0})
            # Anthropic's input_tokens = regular + cache_read + cache_write combined.
            # Each bucket has a different rate:
            #   regular input:  1x input price
            #   cache read:     0.1x input price
            #   cache write:    1.25x input price
            # Subtract both cache buckets so we don't double-bill them.
            regular_input = max(0, input_tokens - cache_read - cache_write)
            self.total_cost += (
                (regular_input / 1_000_000) * p["input"]
                + (cache_read / 1_000_000) * p["input"] * 0.1
                + (cache_write / 1_000_000) * p["input"] * 1.25
                + (output_tokens / 1_000_000) * p["output"]
            )

    def get_usage_stats(self) -> Dict[str, Any]:
        """Get usage statistics."""
        return {
            "total_input_tokens": self.total_input_tokens,
            "total_output_tokens": self.total_output_tokens,
            "cache_read_tokens": self.total_cache_read_tokens,
            "cache_write_tokens": self.total_cache_write_tokens,
            "total_cost_usd": round(self.total_cost, 4),
            "call_count": self.call_count,
            "model_id": self.config.model_id,
        }

    def reset_usage(self):
        """Reset usage tracking."""
        self.total_input_tokens = 0
        self.total_output_tokens = 0
        self.total_cache_read_tokens = 0
        self.total_cache_write_tokens = 0
        self.total_cost = 0.0
        self.call_count = 0


# ============================================================================
# Common Security Testing Tools
# ============================================================================

def create_http_request_tool(http_client: Any = None) -> Tool:
    """Create HTTP request tool for pentest agents."""
    return Tool(
        name="http_request",
        description="""Send an HTTP request to test an endpoint. Use this to:
- Test for vulnerabilities (SQLi, XSS, IDOR, etc.)
- Verify authentication/authorization
- Explore API endpoints
- Capture baseline responses for comparison""",
        input_schema={
            "type": "object",
            "properties": {
                "method": {
                    "type": "string",
                    "enum": ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"],
                    "description": "HTTP method"
                },
                "url": {
                    "type": "string",
                    "description": "Full URL to request"
                },
                "headers": {
                    "type": "object",
                    "description": "Request headers as key-value pairs"
                },
                "body": {
                    "type": "string",
                    "description": "Request body (for POST/PUT/PATCH)"
                },
                "credential_id": {
                    "type": "string",
                    "description": "Credential ID to use for authentication"
                },
                "follow_redirects": {
                    "type": "boolean",
                    "description": "Whether to follow redirects (default: true)"
                }
            },
            "required": ["method", "url"]
        },
        handler=None  # Set by caller
    )


def create_search_skills_tool(skill_loader: Any = None) -> Tool:
    """Create skill search tool."""
    return Tool(
        name="search_skills",
        description="""Search for relevant security testing skills/methodologies.
Use to find OWASP WSTG, CIS benchmarks, or NIST guidance for specific vulnerability types.""",
        input_schema={
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search query (e.g., 'sql injection', 'authentication bypass')"
                },
                "cwe_id": {
                    "type": "string",
                    "description": "CWE ID to search for (e.g., 'CWE-89')"
                },
                "limit": {
                    "type": "integer",
                    "description": "Max results (default: 5)"
                }
            },
            "required": ["query"]
        },
        handler=None  # Set by caller
    )


def create_get_session_context_tool(session: Any = None) -> Tool:
    """Create session context retrieval tool."""
    return Tool(
        name="get_session_context",
        description="""Get current session context including:
- Discovered credentials and roles
- Known endpoints and functions
- Previously reported vulnerabilities
- Object IDs for IDOR testing""",
        input_schema={
            "type": "object",
            "properties": {
                "include_vulnerabilities": {
                    "type": "boolean",
                    "description": "Include reported vulnerabilities (default: true)"
                }
            }
        },
        handler=None  # Set by caller
    )


# ============================================================================
# Factory Functions
# ============================================================================

def create_llm(config: Optional[LLMConfig] = None) -> BedrockLLM:
    """Create an LLM instance (Bedrock or OpenRouter based on config/env)."""
    return BedrockLLM(config or LLMConfig.from_env())


OpenRouterLLM = BedrockLLM


# ============================================================================
# CLI for Testing
# ============================================================================

if __name__ == "__main__":
    import sys
    
    print("Testing Bedrock LLM integration...")
    print(f"boto3 available: {BOTO3_AVAILABLE}")
    
    if not BOTO3_AVAILABLE:
        print("Install boto3 to test: pip install boto3")
        sys.exit(1)
    
    # Check for credentials
    try:
        session = boto3.Session()
        sts = session.client("sts")
        identity = sts.get_caller_identity()
        print(f"AWS Account: {identity['Account']}")
        print(f"AWS ARN: {identity['Arn']}")
    except Exception as e:
        print(f"AWS credentials error: {e}")
        print("Configure AWS credentials to test")
        sys.exit(1)
    
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        print("\nTesting LLM completion...")
        
        llm = create_llm()
        print(f"Model: {llm.config.model_id}")
        print(f"Region: {llm.config.region}")
        
        # Simple test
        response = llm.complete(
            "What are the top 3 OWASP vulnerabilities to test for in a REST API? Be brief.",
            system="You are a security expert. Be concise."
        )
        
        print(f"\nResponse:\n{response}")
        print(f"\nUsage: {llm.get_usage_stats()}")
