"""Tests for dynamic model discovery, provider filtering, pricing math, and /model switching."""

import io
import json
import os
import tempfile
import urllib.error
from unittest.mock import MagicMock, patch
import pytest

from vexor.llm import (
    LLMConfig,
    BedrockLLM,
    list_available_models,
    _list_openai_compatible_models,
    _list_bedrock_models,
    _fallback_openrouter_models,
    _fallback_nvidia_models,
    _fallback_bedrock_models,
)
from vexor.app_async import AsyncVexor


def test_openrouter_model_listing_parsing():
    """Verify OpenRouter parsing: tool support, free detection, pricing scale (*1M)."""
    fake_openrouter_payload = {
        "data": [
            {
                "id": "meta-llama/llama-3.3-70b-instruct:free",
                "name": "Llama 3.3 70B Instruct (free)",
                "context_length": 131072,
                "architecture": {"output_modalities": ["text"]},
                "pricing": {"prompt": "0", "completion": "0"},
            },
            {
                "id": "anthropic/claude-3.7-sonnet",
                "name": "Claude 3.7 Sonnet",
                "context_length": 200000,
                "architecture": {"output_modalities": ["text"]},
                "pricing": {"prompt": "0.000003", "completion": "0.000015"},
            },
            {
                "id": "anthropic/claude-3.7-sonnet:batch",
                "name": "Claude 3.7 Sonnet Batch",
                "context_length": 200000,
                "architecture": {"output_modalities": ["text"]},
                "pricing": {"prompt": "0.0000015", "completion": "0.0000075"},
            },
            {
                "id": "black-forest-labs/flux-1-schnell",
                "name": "Flux Schnell",
                "context_length": 1024,
                "architecture": {"output_modalities": ["image"]},
                "pricing": {"prompt": "0.000001", "completion": "0"},
            },
        ]
    }

    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps(fake_openrouter_payload).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp

    cfg = LLMConfig(provider="openrouter", base_url="https://openrouter.ai/api/v1")
    with patch("urllib.request.urlopen", return_value=mock_resp):
        models = _list_openai_compatible_models(cfg)

    # 1. Batch model and image-only model must be filtered out
    ids = [m["id"] for m in models]
    assert "anthropic/claude-3.7-sonnet:batch" not in ids
    assert "black-forest-labs/flux-1-schnell" not in ids
    assert "meta-llama/llama-3.3-70b-instruct:free" in ids
    assert "anthropic/claude-3.7-sonnet" in ids

    # 2. Free model must be first and marked free
    free_m = next(m for m in models if m["id"] == "meta-llama/llama-3.3-70b-instruct:free")
    assert free_m["free"] is True
    assert free_m["pricing"] == {"input": 0.0, "output": 0.0}

    # 3. Paid model pricing must be scaled by 1,000,000 ($3.00 and $15.00)
    paid_m = next(m for m in models if m["id"] == "anthropic/claude-3.7-sonnet")
    assert paid_m["free"] is False
    assert round(paid_m["pricing"]["input"], 2) == 3.00
    assert round(paid_m["pricing"]["output"], 2) == 15.00


def test_nvidia_nim_model_listing_filtering():
    """Verify NVIDIA NIM filtering: non-chat models stripped, chat models tagged free dev credits."""
    fake_nim_payload = {
        "data": [
            {"id": "nvidia/nemotron-3-super-120b-a12b"},
            {"id": "nvidia/llama-3.1-nemotron-70b-instruct"},
            {"id": "nvidia/nvclip"},
            {"id": "snowflake/arctic-embed-l"},
            {"id": "google/deplot"},
            {"id": "nvidia/nemotron-parse"},
            {"id": "openai/gpt-oss-20b"},
        ]
    }

    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps(fake_nim_payload).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp

    cfg = LLMConfig(provider="nvidia", base_url="https://integrate.api.nvidia.com/v1")
    with patch("urllib.request.urlopen", return_value=mock_resp):
        models = _list_openai_compatible_models(cfg)

    ids = [m["id"] for m in models]
    assert "nvidia/nemotron-3-super-120b-a12b" in ids
    assert "openai/gpt-oss-20b" in ids
    assert "nvidia/nvclip" not in ids
    assert "snowflake/arctic-embed-l" not in ids
    assert "google/deplot" not in ids
    assert "nvidia/nemotron-parse" not in ids

    for m in models:
        assert m["free"] is True
        assert m["free_note"] == "Dev Credits"


def test_fallback_on_network_error():
    """Verify graceful fallback baseline when network fails."""
    cfg = LLMConfig(provider="openrouter", base_url="https://openrouter.ai/api/v1")
    with patch("urllib.request.urlopen", side_effect=OSError("Network unreachable")):
        models = list_available_models(cfg)

    assert len(models) > 0
    fallback_ids = [m["id"] for m in _fallback_openrouter_models()]
    assert [m["id"] for m in models] == fallback_ids


def test_bedrock_model_listing_with_boto3():
    """Verify Bedrock listing filters for ACTIVE status and TEXT modality."""
    fake_bedrock_response = {
        "modelSummaries": [
            {
                "modelId": "anthropic.claude-3-5-sonnet-20241022-v2:0",
                "modelName": "Claude 3.5 Sonnet v2",
                "outputModalities": ["TEXT"],
                "modelLifecycle": {"status": "ACTIVE"},
            },
            {
                "modelId": "amazon.titan-embed-text-v2:0",
                "modelName": "Titan Text Embeddings v2",
                "outputModalities": ["EMBEDDING"],
                "modelLifecycle": {"status": "ACTIVE"},
            },
            {
                "modelId": "anthropic.claude-v1",
                "modelName": "Claude 1.0",
                "outputModalities": ["TEXT"],
                "modelLifecycle": {"status": "LEGACY"},
            },
        ]
    }

    mock_client = MagicMock()
    mock_client.list_foundation_models.return_value = fake_bedrock_response

    mock_session = MagicMock()
    mock_session.client.return_value = mock_client

    cfg = LLMConfig(provider="bedrock")
    with patch("vexor.llm.BOTO3_AVAILABLE", True):
        with patch("boto3.Session", return_value=mock_session):
            models = _list_bedrock_models(cfg)

    ids = [m["id"] for m in models]
    assert "anthropic.claude-3-5-sonnet-20241022-v2:0" in ids
    assert "amazon.titan-embed-text-v2:0" not in ids
    assert "anthropic.claude-v1" not in ids


def test_app_model_command_caching_and_switch():
    """Verify AsyncVexor /model renders, caches _last_model_map, and allows 0ms number switch."""
    import asyncio

    async def _run():
        app = AsyncVexor()
        cfg = LLMConfig(provider="openrouter", model_id="initial/model")
        app._llm = BedrockLLM(cfg)

        sample_models = [
            {"id": "meta-llama/llama-3.3-70b-instruct:free", "name": "Llama 3.3 (free)", "provider": "openrouter", "free": True, "free_note": "Free", "pricing": {"input": 0.0, "output": 0.0}},
            {"id": "anthropic/claude-3.7-sonnet", "name": "Claude 3.7", "provider": "openrouter", "free": False, "free_note": None, "pricing": {"input": 3.0, "output": 15.0}},
        ]

        with patch("vexor.llm.list_available_models", return_value=sample_models):
            with patch.object(app, "_save_env_var") as mock_save_env:
                # 1. Run /model with no args -> displays and seeds _last_model_map
                await app.handle_command("/model")
                assert "1" in app._last_model_map
                assert app._last_model_map["1"]["id"] == "meta-llama/llama-3.3-70b-instruct:free"
                assert "2" in app._last_model_map
                assert app._last_model_map["2"]["id"] == "anthropic/claude-3.7-sonnet"

                # 2. Run /model 2 -> switches without re-querying network
                await app.handle_command("/model 2")
                assert app.llm.config.model_id == "anthropic/claude-3.7-sonnet"
                assert app.llm.PRICING["anthropic/claude-3.7-sonnet"] == {"input": 3.0, "output": 15.0}
                assert os.environ["LLM_MODEL"] == "anthropic/claude-3.7-sonnet"

                # 3. Verifies persistence was called
                mock_save_env.assert_any_call("LLM_MODEL", "anthropic/claude-3.7-sonnet")
                mock_save_env.assert_any_call("OPENROUTER_MODEL_ID", "anthropic/claude-3.7-sonnet")

    asyncio.run(_run())

