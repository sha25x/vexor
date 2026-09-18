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

# AWS SDK (optional - can use API key instead)
try:
    import boto3
    from botocore.config import Config
    BOTO3_AVAILABLE = True
except ImportError:
    BOTO3_AVAILABLE = False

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
    
    # Model selection - Claude Sonnet 4.6 (use BEDROCK_MODEL_ID env var to override)
    model_id: str = "us.anthropic.claude-sonnet-4-6"
    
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
    
    @classmethod
    def from_env(cls) -> "LLMConfig":
        """Create config from environment variables."""
        return cls(
            model_id=os.getenv("BEDROCK_MODEL_ID", cls.model_id),
            region=os.getenv("AWS_REGION", os.getenv("AWS_DEFAULT_REGION", cls.region)),
            profile=os.getenv("AWS_PROFILE"),
            max_tokens=int(os.getenv("BEDROCK_MAX_TOKENS", cls.max_tokens)),
            temperature=float(os.getenv("BEDROCK_TEMPERATURE", cls.temperature)),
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
# Bedrock LLM Client
# ============================================================================

class BedrockLLM:
    """
    AWS Bedrock Claude client with tool use and streaming support.
    
    Supports two authentication methods:
    1. Bedrock API Key (from .env or AWS_BEARER_TOKEN_BEDROCK env var)
    2. Standard AWS credentials (boto3)
    
    Features:
    - ReAct-style reasoning with tool calls
    - Automatic tool execution loop
    - Cost tracking
    - Error recovery
    """
    
    # Pricing per 1M tokens (approximate, check AWS for current)
    PRICING = {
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
        
        # Try to get API key from .env or environment
        self.api_key = self._load_api_key()
        self.use_api_key = self.api_key is not None
        
        if self.use_api_key:
            # Use direct HTTP with API key
            self.client = None
        elif BOTO3_AVAILABLE:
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
            raise RuntimeError("No authentication method available. Need API key or boto3.")
        
        # Cost tracking (includes prompt caching)
        self.total_input_tokens = 0
        self.total_output_tokens = 0
        self.total_cache_read_tokens = 0
        self.total_cache_write_tokens = 0
        self.total_cost = 0.0
        self.call_count = 0
    
    def _load_api_key(self) -> Optional[str]:
        """Load API key from environment. Expects load_dotenv() called at startup."""
        # ponytail: app_async.py calls load_dotenv() before we're imported,
        # so .env vars are already in os.environ. No custom parsing needed.
        return os.getenv('AWS_BEARER_TOKEN_BEDROCK') or os.getenv('BEDROCK_API')
    
    def _http_invoke(
        self,
        body: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Invoke model using direct HTTP with API key."""
        endpoint = f"https://bedrock-runtime.{self.config.region}.amazonaws.com/model/{self.config.model_id}/invoke"
        
        ctx = ssl.create_default_context()
        data = json.dumps(body).encode()
        
        req = urllib.request.Request(endpoint, data=data, method='POST')
        req.add_header('Content-Type', 'application/json')
        req.add_header('Authorization', f'Bearer {self.api_key}')
        
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout, context=ctx) as resp:
                result = json.loads(resp.read())
                
                # Track usage
                usage = result.get('usage', {})
                self._track_usage(usage)
                self.call_count += 1
                
                return result
        except urllib.error.HTTPError as e:
            error_body = e.read().decode('utf-8', errors='ignore')
            raise RuntimeError(f"Bedrock API error {e.code}: {error_body}")
    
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
            stop_reason = response.get("stopReason", "end_turn")
            content_blocks = response.get("output", {}).get("message", {}).get("content", [])
            
            # Extract text and tool calls
            text_content = ""
            tool_uses = []
            
            for block in content_blocks:
                if "text" in block:
                    text_content += block["text"]
                elif "toolUse" in block:
                    tool_uses.append(block["toolUse"])
            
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
                tool_id = tool_use["toolUseId"]
                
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


def create_report_vulnerability_tool(session: Any = None) -> Tool:
    """Create vulnerability reporting tool."""
    return Tool(
        name="report_vulnerability",
        description="""Report a confirmed vulnerability. Only use after:
1. Establishing a baseline (normal behavior)
2. Triggering the vulnerability (exploit attempt)
3. Confirming the difference (vulnerability confirmed)

Include all evidence in the report.""",
        input_schema={
            "type": "object",
            "properties": {
                "title": {
                    "type": "string",
                    "description": "Clear, descriptive title"
                },
                "severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                    "description": "Severity rating"
                },
                "endpoint": {
                    "type": "string",
                    "description": "Affected endpoint (e.g., 'GET /api/users/{id}')"
                },
                "attack_vector": {
                    "type": "string",
                    "description": "Attack type (e.g., 'idor', 'sqli', 'xss')"
                },
                "description": {
                    "type": "string",
                    "description": "Detailed description of the vulnerability"
                },
                "steps_to_reproduce": {
                    "type": "string",
                    "description": "Step-by-step reproduction instructions"
                },
                "business_impact": {
                    "type": "string",
                    "description": "Business impact of exploitation"
                },
                "poc": {
                    "type": "string",
                    "description": "Proof of concept (curl command, request/response)"
                },
                "recommendation": {
                    "type": "string",
                    "description": "Remediation recommendation"
                },
                "cwe_id": {
                    "type": "string",
                    "description": "CWE identifier (e.g., 'CWE-89')"
                }
            },
            "required": ["title", "severity", "description"]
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
    """Create a Bedrock LLM instance."""
    return BedrockLLM(config or LLMConfig.from_env())


def create_tools_for_session(session: Any, skill_loader: Any = None) -> List[Tool]:
    """Create standard tools for a pentest session."""
    tools = [
        create_http_request_tool(),
        create_report_vulnerability_tool(session),
        create_get_session_context_tool(session),
    ]
    
    if skill_loader:
        tools.append(create_search_skills_tool(skill_loader))
    
    return tools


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
