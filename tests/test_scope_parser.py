"""Tests for LLM-assisted and heuristic scope resolution."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from metis.core.scope_parser import (
    parse_scope_heuristics,
    resolve_scope_and_targets_with_llm,
)


def test_parse_scope_heuristics_single_in_scope():
    prompt = "Pentest https://juice-shop.herokuapp.com focusing on SQL injection"
    result = parse_scope_heuristics(prompt)
    assert result["in_scope_targets"] == ["https://juice-shop.herokuapp.com"]
    assert result["out_of_scope_targets"] == []
    assert result["hunt_duration_seconds"] is None


def test_parse_scope_heuristics_with_out_of_scope_clause():
    prompt = (
        "Scan https://target.company.com/api. "
        "Out of scope: https://target.company.com/auth and https://admin.company.com. "
        "Do not touch them."
    )
    result = parse_scope_heuristics(prompt)
    assert "https://target.company.com/api" in result["in_scope_targets"]
    assert "https://target.company.com/auth" in result["out_of_scope_targets"]
    assert "https://admin.company.com" in result["out_of_scope_targets"]
    assert "https://target.company.com/auth" not in result["in_scope_targets"]
    assert "https://admin.company.com" not in result["in_scope_targets"]


def test_parse_scope_heuristics_with_exclusion_words():
    prompt = "Test https://store.local. Exclude https://internal.local and https://db.local"
    result = parse_scope_heuristics(prompt)
    assert result["in_scope_targets"] == ["https://store.local"]
    assert "https://internal.local" in result["out_of_scope_targets"]
    assert "https://db.local" in result["out_of_scope_targets"]


def test_parse_scope_heuristics_extracts_duration():
    prompt = "Hunt for 2 hours on https://app.example.com. Exclude https://staging.example.com"
    result = parse_scope_heuristics(prompt)
    assert result["in_scope_targets"] == ["https://app.example.com"]
    assert result["out_of_scope_targets"] == ["https://staging.example.com"]
    assert result["hunt_duration_seconds"] == 7200.0


@pytest.mark.asyncio
async def test_resolve_scope_with_mocked_llm_json_response():
    mock_json = """
    {
        "in_scope_targets": ["https://production.example.com/v2"],
        "out_of_scope_targets": ["https://internal.example.com", "https://production.example.com/logout"],
        "clean_instruction": "Test production API v2 for BOLA/IDOR",
        "hunt_duration_seconds": 3600
    }
    """
    mock_item = type("Item", (), {"content": [type("Chunk", (), {"text": mock_json})()]})()
    mock_resp = type("ModelResponse", (), {"output": [mock_item]})()

    with patch("metis.config.models.MetisProvider.get_model") as mock_get_model:
        mock_model = AsyncMock()
        mock_model.get_response = AsyncMock(return_value=mock_resp)
        mock_get_model.return_value = mock_model

        result = await resolve_scope_and_targets_with_llm(
            prompt=(
                "Scan https://production.example.com/v2 for 1 hour. "
                "Do not scan https://internal.example.com or logout"
            ),
            candidate_targets=["https://production.example.com/v2", "https://internal.example.com"],
            model_name="test-model",
        )

        assert result["in_scope_targets"] == ["https://production.example.com/v2"]
        assert "https://internal.example.com" in result["out_of_scope_targets"]
        assert result["hunt_duration_seconds"] == 3600.0


@pytest.mark.asyncio
async def test_resolve_scope_fallback_on_llm_exception():
    with patch(
        "metis.config.models.MetisProvider.get_model",
        side_effect=RuntimeError("API error"),
    ):
        result = await resolve_scope_and_targets_with_llm(
            prompt="Scan https://main.site.com. Exclude https://forbidden.site.com",
            candidate_targets=["https://main.site.com", "https://forbidden.site.com"],
            model_name="test-model",
        )
        assert result["in_scope_targets"] == ["https://main.site.com"]
        assert result["out_of_scope_targets"] == ["https://forbidden.site.com"]
