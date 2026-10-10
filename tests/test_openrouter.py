"""Tests for OpenRouter integration, Nemotron 3 Ultra, key verification, and auth flow."""

import io
import json
import os
import tempfile
import urllib.error
from unittest.mock import MagicMock, patch

import pytest

from vexor.llm import LLMConfig, BedrockLLM, verify_openrouter_key
from vexor.app_async import AsyncVexor


def test_openrouter_config_from_env():
    with patch.dict(os.environ, {
        "LLM_PROVIDER": "openrouter",
        "OPENROUTER_API_KEY": "sk-or-test-key-123",
        "OPENROUTER_MODEL_ID": "nvidia/nemotron-3-ultra-550b-a55b"
    }, clear=True):
        cfg = LLMConfig.from_env()
        assert cfg.provider == "openrouter"
        assert cfg.api_key == "sk-or-test-key-123"
        assert cfg.model_id == "nvidia/nemotron-3-ultra-550b-a55b"


def test_openrouter_default_model_is_nemotron():
    with patch.dict(os.environ, {
        "LLM_PROVIDER": "openrouter",
        "OPENROUTER_API_KEY": "sk-or-test-key-123"
    }, clear=True):
        cfg = LLMConfig.from_env()
        assert cfg.provider == "openrouter"
        assert cfg.model_id == "nvidia/nemotron-3-ultra-550b-a55b"


def test_verify_openrouter_key_success():
    fake_response = io.BytesIO(json.dumps({
        "data": {
            "label": "my-key",
            "limit_remaining": 50.0
        }
    }).encode("utf-8"))

    mock_resp = MagicMock()
    mock_resp.read.return_value = fake_response.getvalue()
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        ok, msg, data = verify_openrouter_key("sk-or-valid")
        assert ok is True
        assert data.get("label") == "my-key"
        assert data.get("limit_remaining") == 50.0


def test_verify_openrouter_key_invalid():
    http_err = urllib.error.HTTPError(
        url="https://openrouter.ai/api/v1/key",
        code=401,
        msg="Unauthorized",
        hdrs={},
        fp=io.BytesIO(json.dumps({"error": {"message": "Invalid API key"}}).encode("utf-8"))
    )

    with patch("urllib.request.urlopen", side_effect=http_err):
        ok, msg, data = verify_openrouter_key("sk-or-invalid")
        assert ok is False
        assert "Invalid API key" in msg


def test_openrouter_nemotron_chat_completions_invoke():
    cfg = LLMConfig(
        provider="openrouter",
        model_id="nvidia/nemotron-3-ultra-550b-a55b",
        api_key="sk-or-test-123"
    )
    llm = BedrockLLM(cfg)

    mock_resp_data = {
        "id": "gen-abc123",
        "choices": [
            {
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": "Running reconnaissance on target...",
                    "tool_calls": [
                        {
                            "id": "call_999",
                            "type": "function",
                            "function": {
                                "name": "http_request",
                                "arguments": json.dumps({"method": "GET", "url": "https://target.local"})
                            }
                        }
                    ]
                }
            }
        ],
        "usage": {
            "prompt_tokens": 12,
            "completion_tokens": 24,
            "cost": 0.0
        }
    }

    mock_obj = MagicMock()
    mock_obj.model_dump.return_value = mock_resp_data
    llm._openai_client = MagicMock()
    llm._openai_client.chat.completions.create.return_value = mock_obj

    body = {
        "anthropic_version": "bedrock-2023-05-31",
        "messages": [{"role": "user", "content": "Scan target.local"}],
        "system": "You are a pentest agent.",
        "tools": [
            {
                "name": "http_request",
                "description": "Send an HTTP request",
                "input_schema": {"type": "object", "properties": {"url": {"type": "string"}}}
            }
        ],
        "max_tokens": 4096
    }
    res = llm._http_invoke(body)

    llm._openai_client.chat.completions.create.assert_called_once()
    call_kwargs = llm._openai_client.chat.completions.create.call_args.kwargs
    assert call_kwargs["model"] == "nvidia/nemotron-3-ultra-550b-a55b"
    assert call_kwargs["messages"][0] == {"role": "system", "content": "You are a pentest agent."}
    assert call_kwargs["messages"][1] == {"role": "user", "content": "Scan target.local"}
    assert call_kwargs["tools"][0]["function"]["name"] == "http_request"

    # Normalized response check
    assert res["stop_reason"] == "tool_use"
    assert res["content"][0]["type"] == "text"
    assert "Running reconnaissance" in res["content"][0]["text"]
    assert res["content"][1]["type"] == "tool_use"
    assert res["content"][1]["name"] == "http_request"
    assert res["content"][1]["input"] == {"method": "GET", "url": "https://target.local"}
    assert res["usage"]["input_tokens"] == 12
    assert res["usage"]["output_tokens"] == 24


def test_save_env_var():
    with tempfile.NamedTemporaryFile("w+", delete=False) as tf:
        tf.write("EXISTING_KEY=old\n")
        tf_name = tf.name

    try:
        AsyncVexor._save_env_var("EXISTING_KEY", "new", tf_name)
        AsyncVexor._save_env_var("NEW_KEY", "value123", tf_name)

        with open(tf_name, "r") as f:
            content = f.read()

        assert "EXISTING_KEY=new" in content
        assert "NEW_KEY=value123" in content
    finally:
        if os.path.exists(tf_name):
            os.unlink(tf_name)


def test_openrouter_overloaded_error_retried_and_succeeds():
    cfg = LLMConfig(
        provider="openrouter",
        model_id="nvidia/nemotron-3-ultra-550b-a55b:free",
        api_key="sk-or-test",
        max_retries=1
    )
    llm = BedrockLLM(cfg)
    llm._openai_client = None  # test urllib fallback path

    err_payload = json.dumps({
        "id": "gen-err",
        "error": {
            "message": "Upstream error from Nvidia: Service temporarily overloaded",
            "code": 503,
            "metadata": {"error_type": "provider_overloaded"}
        }
    }).encode("utf-8")

    success_payload = json.dumps({
        "id": "gen-ok",
        "choices": [{
            "finish_reason": "stop",
            "message": {"role": "assistant", "content": "Recon complete."}
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5}
    }).encode("utf-8")

    resp1 = MagicMock()
    resp1.read.return_value = err_payload
    resp1.__enter__.return_value = resp1

    resp2 = MagicMock()
    resp2.read.return_value = success_payload
    resp2.__enter__.return_value = resp2

    with patch("urllib.request.urlopen", side_effect=[resp1, resp2]), patch("time.sleep"):
        res = llm._http_invoke({"messages": [{"role": "user", "content": "hello"}]})

    assert res["stop_reason"] == "end_turn"
    assert res["content"][0]["text"] == "Recon complete."


def test_openrouter_persistent_error_raises_runtime_error():
    cfg = LLMConfig(
        provider="openrouter",
        model_id="nvidia/nemotron-3-ultra-550b-a55b:free",
        api_key="sk-or-test",
        max_retries=1
    )
    llm = BedrockLLM(cfg)
    llm._openai_client = None  # test urllib fallback path

    err_payload = json.dumps({
        "id": "gen-err",
        "error": {
            "message": "Model not available",
            "code": 404
        }
    }).encode("utf-8")

    resp = MagicMock()
    resp.read.return_value = err_payload
    resp.__enter__.return_value = resp

    with patch("urllib.request.urlopen", return_value=resp):
        with pytest.raises(RuntimeError, match="OpenRouter API error 404: Model not available"):
            llm._http_invoke({"messages": [{"role": "user", "content": "hello"}]})


def test_openrouter_reasoning_fallback_when_content_empty():
    from vexor.llm import _openai_chat_response_to_anthropic
    raw_res = {
        "id": "gen-123",
        "choices": [{
            "finish_reason": "stop",
            "message": {
                "role": "assistant",
                "content": None,
                "reasoning": "Thought process analyzing target",
                "tool_calls": []
            }
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5}
    }
    normalized = _openai_chat_response_to_anthropic(raw_res)
    assert len(normalized["content"]) == 1
    assert normalized["content"][0]["text"] == "Thought process analyzing target"


def test_nvidia_nim_config_from_env():
    with patch.dict(os.environ, {
        "LLM_PROVIDER": "nvidia",
        "NVIDIA_API_KEY": "nvapi-test-key-123",
        "NVIDIA_MODEL_ID": "nvidia/nemotron-4-340b-instruct"
    }, clear=True):
        cfg = LLMConfig.from_env()
        assert cfg.provider == "nvidia"
        assert cfg.api_key == "nvapi-test-key-123"
        assert cfg.model_id == "nvidia/nemotron-4-340b-instruct"
        assert cfg.base_url == "https://integrate.api.nvidia.com/v1"


def test_verify_nvidia_key():
    from vexor.llm import verify_nvidia_key

    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        ok, msg, data = verify_nvidia_key("nvapi-valid-123")
        assert ok is True

    # Empty key fails
    ok, msg, data = verify_nvidia_key("")
    assert ok is False
    assert "empty" in msg.lower()


def test_nvidia_nim_invoke_uses_openai_sdk():
    cfg = LLMConfig(
        provider="nvidia",
        model_id="nvidia/nemotron-4-340b-instruct",
        api_key="nvapi-test-123"
    )
    llm = BedrockLLM(cfg)
    assert llm._openai_client is not None
    assert str(llm._openai_client.base_url).rstrip("/") == "https://integrate.api.nvidia.com/v1"

    mock_resp_data = {
        "id": "gen-nim-1",
        "choices": [{
            "finish_reason": "stop",
            "message": {
                "role": "assistant",
                "content": "Target analyzed.",
                "tool_calls": []
            }
        }],
        "usage": {"prompt_tokens": 15, "completion_tokens": 8}
    }
    mock_obj = MagicMock()
    mock_obj.model_dump.return_value = mock_resp_data
    llm._openai_client.chat.completions.create = MagicMock(return_value=mock_obj)

    body = {
        "messages": [{"role": "user", "content": "Analyze target"}],
        "max_tokens": 100
    }
    res = llm._http_invoke(body)
    assert res["content"][0]["text"] == "Target analyzed."
    assert res["usage"]["input_tokens"] == 15

