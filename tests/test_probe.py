"""Tests for gateway discovery and live safeguard_results roundtrip probe."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from claude_auto_mode.config import SidecarConfig
from claude_auto_mode.probe import (
    SafeguardProbeOptions,
    assess_litellm_runtime,
    check_configured_proxy_reachability,
    check_litellm_a2a_runtime,
    check_litellm_installation,
    check_litellm_socksio_support,
    discover_gateway_models,
    parse_litellm_version_output,
    parse_semver,
    verify_safeguard_roundtrip,
)
from claude_auto_mode.safeguard.server import create_sidecar_app
from tests.conftest import make_mock_gateway_client, make_sse_bytes


def test_parse_semver_variants() -> None:
    assert parse_semver("LiteLLM: Current Version 1.108.0") == (1, 108, 0)
    assert parse_semver("litellm 1.107.2") == (1, 107, 2)
    assert parse_semver("no version here") is None


def test_parse_litellm_version_output_strict() -> None:
    noisy_stdout = (
        "10:44:55 - LiteLLM:WARNING: host 127.0.0.1 or python 3.13.1\n"
        "10:44:57 - LiteLLM Proxy:ERROR: proxy_server.py:3104 - UI missing\n\n"
        "LiteLLM: Current Version = 1.114.0\n"
    )
    assert parse_litellm_version_output(noisy_stdout) == (1, 114, 0)
    assert parse_litellm_version_output("Traceback: python3.13 httpx 0.29.0") is None


def test_check_litellm_installation_ignores_stderr_tracebacks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("claude_auto_mode.probe.shutil.which", lambda _: "/usr/local/bin/litellm")
    monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:7890")
    seen_envs: list[dict[str, str] | None] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen_envs.append(kwargs.get("env"))  # type: ignore[arg-type]
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=1,
            stdout="",
            stderr="File python3.13/site-packages/httpx 0.29.0\nImportError: socksio missing",
        )

    monkeypatch.setattr("claude_auto_mode.probe.subprocess.run", fake_run)
    status = check_litellm_installation()
    assert status.installed is True
    assert status.version_tuple is None
    assert status.meets_minimum is False
    assert seen_envs[0] is not None
    assert "ALL_PROXY" not in seen_envs[0]


def test_check_litellm_socksio_support_and_proxy_reachability(tmp_path: Path) -> None:
    fake_exe = tmp_path / "litellm"
    fake_exe.write_text(f"#!{sys.executable}\nprint('ok')\n", encoding="utf-8")
    # Our own .venv includes httpx[socks] -> socksio
    assert check_litellm_socksio_support(str(fake_exe)) is True
    assert check_litellm_socksio_support(str(tmp_path / "missing")) is None

    reachable, unreachable = check_configured_proxy_reachability(
        {"ALL_PROXY": "socks5://127.0.0.1:59998"}
    )
    assert reachable == []
    assert unreachable == ["ALL_PROXY"]


def test_check_litellm_a2a_runtime_catches_missing_a2a_sdk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_exe = tmp_path / "litellm"
    fake_exe.write_text(f"#!{sys.executable}\n", encoding="utf-8")

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=1,
            stdout="",
            stderr="TypeError: NoneType takes no arguments",
        )

    monkeypatch.setattr("claude_auto_mode.probe.subprocess.run", fake_run)
    assert check_litellm_a2a_runtime(str(fake_exe)) is False

    def fake_ok(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr("claude_auto_mode.probe.subprocess.run", fake_ok)
    assert check_litellm_a2a_runtime(str(fake_exe)) is True


@pytest.mark.asyncio
async def test_discover_gateway_models() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(
                200,
                json={"data": [{"id": "gpt-5"}, {"id": "gemini-2.5-flash"}]},
            )
        return httpx.Response(404)

    async with make_mock_gateway_client(upstream_handler=handler) as client:
        res = await discover_gateway_models("http://127.0.0.1:3425", client=client)
    assert res.reachable is True
    assert res.status_code == 200
    assert res.models == ["gemini-2.5-flash", "gpt-5"]


@pytest.mark.asyncio
async def test_verify_safeguard_roundtrip_end_to_end_against_sidecar() -> None:
    def upstream(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/messages":
            body = json.loads(request.content)
            if body.get("stream"):
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    content=make_sse_bytes(
                        [
                            ("message_start", {"type": "message_start", "message": {"id": "m1"}}),
                            (
                                "content_block_start",
                                {
                                    "type": "content_block_start",
                                    "index": 0,
                                    "content_block": {
                                        "type": "tool_use",
                                        "id": "toolu_probe",
                                        "name": "Read",
                                        "input": {},
                                    },
                                },
                            ),
                            (
                                "content_block_delta",
                                {
                                    "type": "content_block_delta",
                                    "index": 0,
                                    "delta": {
                                        "type": "input_json_delta",
                                        "partial_json": '{"file_path": "README.md"}',
                                    },
                                },
                            ),
                            ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                            (
                                "message_delta",
                                {"type": "message_delta", "delta": {"stop_reason": "tool_use"}},
                            ),
                            ("message_stop", {"type": "message_stop"}),
                        ]
                    ),
                )
            return httpx.Response(
                200,
                json={
                    "id": "m1",
                    "type": "message",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_probe",
                            "name": "Read",
                            "input": {"file_path": "README.md"},
                        }
                    ],
                },
            )
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {"verdicts": {"toolu_probe": {"outcome": "not_flagged"}}}
                                )
                            }
                        }
                    ]
                },
            )
        return httpx.Response(404)

    cfg = SidecarConfig(master_key="sk-probe", classifier_model="gpt-4o-mini")
    async with make_mock_gateway_client(upstream_handler=upstream) as upstream_client:
        app = create_sidecar_app(cfg, http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sidecar") as client:
                stream_res = await verify_safeguard_roundtrip(
                    proxy_base_url="http://sidecar",
                    model="my-coding-model",
                    options=SafeguardProbeOptions(api_key="sk-probe", stream=True, client=client),
                )
                json_res = await verify_safeguard_roundtrip(
                    proxy_base_url="http://sidecar",
                    model="my-coding-model",
                    options=SafeguardProbeOptions(api_key="sk-probe", stream=False, client=client),
                )

    assert stream_res.ok is True
    assert stream_res.safeguard_status == "available"
    assert stream_res.tool_use_count == 1
    assert stream_res.tool_verdicts["toolu_probe"]["outcome"] == "not_flagged"

    assert json_res.ok is True
    assert json_res.safeguard_status == "available"
    assert json_res.tool_use_count == 1


@pytest.mark.asyncio
async def test_verify_probe_detects_unsupported_status() -> None:
    def broken_gateway(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "m1",
                "content": [],
                "safeguard_results": [
                    {
                        "type": "dangerous_tool_use",
                        "status": {"type": "unsupported"},
                    }
                ],
            },
        )

    async with make_mock_gateway_client(upstream_handler=broken_gateway) as client:
        res = await verify_safeguard_roundtrip(
            proxy_base_url="http://127.0.0.1:4000",
            model="my-coding-model",
            options=SafeguardProbeOptions(stream=False, client=client),
        )
    assert res.ok is False
    assert res.safeguard_status == "unsupported"
    assert "unsupported" in (res.error or "")


@pytest.mark.asyncio
async def test_verify_probe_hard_fails_when_no_tool_use_or_unavailable_verdict() -> None:
    def text_only_gateway(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "m_text",
                "content": [{"type": "text", "text": "I did not call any tool."}],
                "safeguard_results": [
                    {
                        "type": "dangerous_tool_use",
                        "status": {"type": "available", "tool_uses": {}},
                    }
                ],
            },
        )

    async with make_mock_gateway_client(upstream_handler=text_only_gateway) as client:
        res_no_tool = await verify_safeguard_roundtrip(
            proxy_base_url="http://127.0.0.1:4000",
            model="my-coding-model",
            options=SafeguardProbeOptions(stream=False, client=client),
        )
    assert res_no_tool.ok is False
    assert "without a tool_use" in (res_no_tool.error or "")

    def unavailable_verdict_gateway(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "m_unavail",
                "content": [{"type": "tool_use", "id": "t1", "name": "Read", "input": {}}],
                "safeguard_results": [
                    {
                        "type": "dangerous_tool_use",
                        "status": {
                            "type": "available",
                            "tool_uses": {"t1": {"type": "unavailable", "reason": "timeout"}},
                        },
                    }
                ],
            },
        )

    async with make_mock_gateway_client(upstream_handler=unavailable_verdict_gateway) as client:
        res_unavail = await verify_safeguard_roundtrip(
            proxy_base_url="http://127.0.0.1:4000",
            model="my-coding-model",
            options=SafeguardProbeOptions(stream=False, client=client),
        )
    assert res_unavail.ok is False
    assert "t1:type='unavailable'" in (res_unavail.error or "")


@pytest.mark.asyncio
async def test_probe_handles_malformed_urls_and_non_shebang_litellm_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    disc = await discover_gateway_models("http://[::1")
    assert disc.reachable is False
    assert disc.url == "<invalid-url>"
    assert disc.error is not None

    disc_cred = await discover_gateway_models("https://user:topsecret@127.0.0.1:59997")
    assert disc_cred.reachable is False
    assert "topsecret" not in disc_cred.url
    assert "topsecret" not in (disc_cred.error or "")

    probe_bad = await verify_safeguard_roundtrip(
        proxy_base_url="ftp://127.0.0.1:4000", model="gpt-5"
    )
    assert probe_bad.ok is False
    assert probe_bad.error is not None

    reachable, unreachable = check_configured_proxy_reachability({"ALL_PROXY": "http://[::1"})
    assert reachable == []
    assert unreachable == ["ALL_PROXY"]

    binary_exe = tmp_path / "litellm"
    binary_exe.write_bytes(b"\xcf\xfa\xed\xfe\x00\x00\x00binary")
    monkeypatch.setattr("claude_auto_mode.probe.shutil.which", lambda _: str(binary_exe))

    def fake_version(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="LiteLLM: Current Version = 1.114.0\n", stderr=""
        )

    monkeypatch.setattr("claude_auto_mode.probe.subprocess.run", fake_version)
    report = assess_litellm_runtime()
    assert report.status.installed is True
    assert report.a2a_ok is None
    assert report.socksio_ok is None

    # Symlink to a valid shebang script still resolves Python interpreter
    real_exe = tmp_path / "real-litellm"
    real_exe.write_text(f"#!{sys.executable}\nprint('ok')\n", encoding="utf-8")
    link_exe = tmp_path / "link-litellm"
    link_exe.symlink_to(real_exe)
    assert check_litellm_socksio_support(str(link_exe)) is True
