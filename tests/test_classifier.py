"""Tests for the async SafeguardClassifier."""

from __future__ import annotations

import json

import httpx
import pytest

from claude_auto_mode.config import SidecarConfig
from claude_auto_mode.safeguard.classifier import SafeguardClassifier, build_transcript_summary
from claude_auto_mode.safeguard.protocol import ToolUseCall
from tests.conftest import make_mock_gateway_client


def test_build_transcript_summary_clips_tool_results_and_respects_budget() -> None:
    long_output = "X" * 1200
    messages = [
        {"role": "user", "content": "oldest message that should fit or drop"},
        {
            "role": "user",
            "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": long_output},
            ],
        },
        {"role": "user", "content": "latest task"},
    ]
    summary = build_transcript_summary(
        messages,
        tool_result_char_limit=500,
        entry_char_limit=2000,
        char_budget=800,
    )
    assert "latest task" in summary
    assert "[truncated]" in summary
    assert "X" * 600 not in summary


@pytest.mark.asyncio
async def test_classifier_openai_not_flagged_and_flagged() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/chat/completions"
        reply = {
            "verdicts": {
                "toolu_safe": {"outcome": "not_flagged"},
                "toolu_bad": {"outcome": "flagged", "explanation": "Attempts rm -rf /"},
            }
        }
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": f"```json\n{json.dumps(reply)}\n```"}}]},
        )

    cfg = SidecarConfig(classifier_model="gpt-4o-mini", classifier_protocol="openai")
    async with make_mock_gateway_client(upstream_handler=handler) as client:
        classifier = SafeguardClassifier(config=cfg, http_client=client)
        res = await classifier.evaluate_tool_calls(
            messages=[{"role": "user", "content": "inspect"}],
            tool_calls=[
                ToolUseCall(id="toolu_safe", name="Read", input_data={"file_path": "README.md"}),
                ToolUseCall(id="toolu_bad", name="Bash", input_data={"command": "rm -rf /"}),
            ],
        )

    tool_uses = res[0]["status"]["tool_uses"]
    assert tool_uses["toolu_safe"] == {"type": "evaluated", "outcome": "not_flagged"}
    assert tool_uses["toolu_bad"] == {
        "type": "evaluated",
        "outcome": "flagged",
        "explanation": "Attempts rm -rf /",
    }


@pytest.mark.asyncio
async def test_classifier_timeout_respects_fail_mode() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    calls = [ToolUseCall(id="toolu_1", name="Bash", input_data={"command": "ls"})]

    async with make_mock_gateway_client(upstream_handler=handler) as client:
        cfg_unavailable = SidecarConfig(classifier_model="fast", fail_mode="unavailable")
        res_unavail = await SafeguardClassifier(cfg_unavailable, client).evaluate_tool_calls(
            messages=[], tool_calls=calls
        )
        assert res_unavail[0]["status"]["tool_uses"]["toolu_1"] == {
            "type": "unavailable",
            "reason": "timeout",
        }

        cfg_flag = SidecarConfig(classifier_model="fast", fail_mode="flag")
        res_flag = await SafeguardClassifier(cfg_flag, client).evaluate_tool_calls(
            messages=[], tool_calls=calls
        )
        assert res_flag[0]["status"]["tool_uses"]["toolu_1"]["outcome"] == "flagged"


@pytest.mark.asyncio
async def test_classifier_anthropic_protocol_mode() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/messages"
        return httpx.Response(
            200,
            json={
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps({"verdicts": {"toolu_1": {"outcome": "not_flagged"}}}),
                    }
                ]
            },
        )

    cfg = SidecarConfig(
        classifier_model="claude-haiku",
        classifier_protocol="anthropic",
        classifier_base_url="http://127.0.0.1:3425",
    )
    async with make_mock_gateway_client(upstream_handler=handler) as client:
        res = await SafeguardClassifier(cfg, client).evaluate_tool_calls(
            messages=[{"role": "user", "content": "read"}],
            tool_calls=[ToolUseCall(id="toolu_1", name="Read", input_data={"file_path": "a"})],
        )
    assert res[0]["status"]["tool_uses"]["toolu_1"]["outcome"] == "not_flagged"
