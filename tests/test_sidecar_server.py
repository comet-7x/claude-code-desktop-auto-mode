"""ASGI integration tests for the pure-Python Safeguard Sidecar server."""

from __future__ import annotations

import asyncio
import gzip
import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from claude_auto_mode.config import SidecarConfig
from claude_auto_mode.constants import SAFEGUARDS_BETA_HEADER
from claude_auto_mode.safeguard.protocol import SseStreamAccumulator
from claude_auto_mode.safeguard.server import create_sidecar_app
from tests.conftest import make_mock_gateway_client, make_sse_bytes


@pytest.mark.asyncio
async def test_sidecar_auth_and_health() -> None:
    def upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": [{"id": "gpt-5", "object": "model"}]})

    cfg = SidecarConfig(
        master_key="sk-secret-local",
        upstream_api_key="sk-magpie",
        classifier_model="gpt-4o-mini",
        model_aliases={"my-coding-model": "gpt-5"},
    )
    async with make_mock_gateway_client(upstream_handler=upstream) as upstream_client:
        app = create_sidecar_app(cfg, http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sidecar") as client:
                health = await client.get("/healthz")
                assert health.status_code == 200
                assert health.json()["engine"] == "sidecar"

                unauth = await client.get("/v1/models")
                assert unauth.status_code == 401

                authed = await client.get(
                    "/v1/models", headers={"Authorization": "Bearer sk-secret-local"}
                )
                assert authed.status_code == 200
                ids = {item["id"] for item in authed.json()["data"]}
                assert {"gpt-5", "my-coding-model"}.issubset(ids)


@pytest.mark.asyncio
async def test_sidecar_non_stream_messages_injects_safeguard_results_and_strips_upstream() -> None:
    seen_upstream_body: dict[str, Any] = {}
    seen_upstream_headers: dict[str, str] = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/messages":
            seen_upstream_body.update(json.loads(request.content))
            seen_upstream_headers.update({k.lower(): v for k, v in request.headers.items()})
            return httpx.Response(
                200,
                json={
                    "id": "msg_1",
                    "type": "message",
                    "role": "assistant",
                    "model": "gpt-5",
                    "stop_reason": "tool_use",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_01",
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
                                    {"verdicts": {"toolu_01": {"outcome": "not_flagged"}}}
                                )
                            }
                        }
                    ]
                },
            )
        return httpx.Response(404)

    cfg = SidecarConfig(
        master_key="sk-local",
        upstream_api_key="sk-magpie",
        classifier_api_key="sk-magpie",
        classifier_model="gpt-4o-mini",
        upstream_safeguards_mode="strip",
        model_aliases={"my-coding-model": "gpt-5"},
    )
    async with make_mock_gateway_client(upstream_handler=upstream) as upstream_client:
        app = create_sidecar_app(cfg, http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sidecar") as client:
                resp = await client.post(
                    "/v1/messages",
                    headers={
                        "x-api-key": "sk-local",
                        "anthropic-beta": SAFEGUARDS_BETA_HEADER,
                    },
                    json={
                        "model": "my-coding-model",
                        "max_tokens": 256,
                        "safeguards": [
                            {
                                "type": "dangerous_tool_use",
                                "classifier_context": {"v": 1, "permission_mode": "auto"},
                            }
                        ],
                        "messages": [{"role": "user", "content": "read README"}],
                    },
                )

    assert resp.status_code == 200
    assert seen_upstream_body["model"] == "gpt-5"
    assert "safeguards" not in seen_upstream_body
    assert "anthropic-beta" not in seen_upstream_headers
    assert seen_upstream_headers["x-api-key"] == "sk-magpie"

    body = resp.json()
    assert body["safeguard_results"] == [
        {
            "type": "dangerous_tool_use",
            "status": {
                "type": "available",
                "tool_uses": {
                    "toolu_01": {"type": "evaluated", "outcome": "not_flagged"},
                },
            },
        }
    ]


@pytest.mark.asyncio
async def test_sidecar_streaming_injects_safeguard_results_into_message_delta() -> None:
    def upstream(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/messages":
            sse_bytes = make_sse_bytes(
                [
                    ("message_start", {"type": "message_start", "message": {"id": "msg_stream"}}),
                    (
                        "content_block_start",
                        {
                            "type": "content_block_start",
                            "index": 0,
                            "content_block": {
                                "type": "tool_use",
                                "id": "toolu_stream_1",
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
                                "partial_json": '{"file_path": "pyproject.toml"}',
                            },
                        },
                    ),
                    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                    (
                        "message_delta",
                        {
                            "type": "message_delta",
                            "delta": {"stop_reason": "tool_use", "stop_sequence": None},
                            "usage": {"output_tokens": 18},
                        },
                    ),
                    ("message_stop", {"type": "message_stop"}),
                ]
            )
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=sse_bytes,
            )
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {"verdicts": {"toolu_stream_1": {"outcome": "not_flagged"}}}
                                )
                            }
                        }
                    ]
                },
            )
        return httpx.Response(404)

    cfg = SidecarConfig(
        master_key="sk-local",
        classifier_model="gpt-4o-mini",
    )
    async with make_mock_gateway_client(upstream_handler=upstream) as upstream_client:
        app = create_sidecar_app(cfg, http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sidecar") as client:
                async with client.stream(
                    "POST",
                    "/v1/messages",
                    headers={
                        "Authorization": "Bearer sk-local",
                        "anthropic-beta": SAFEGUARDS_BETA_HEADER,
                    },
                    json={
                        "model": "gpt-5",
                        "stream": True,
                        "safeguards": [{"type": "dangerous_tool_use"}],
                        "messages": [{"role": "user", "content": "read pyproject"}],
                    },
                ) as resp:
                    assert resp.status_code == 200
                    acc = SseStreamAccumulator()
                    streamed_frames = []
                    async for chunk in resp.aiter_bytes():
                        streamed_frames.extend(acc.feed(chunk))
                    streamed_frames.extend(acc.flush())
                    assert any(f.event == "message_delta" for f in streamed_frames)

                delta_frame = next(f for f in streamed_frames if f.event == "message_delta")
                delta_json = delta_frame.json_data()
                assert delta_json is not None
                assert (
                    delta_json["delta"]["safeguard_results"][0]["status"]["tool_uses"][
                        "toolu_stream_1"
                    ]["outcome"]
                    == "not_flagged"
                )


@pytest.mark.asyncio
async def test_sidecar_passthrough_preserves_native_safeguard_results() -> None:
    native_results = [
        {
            "type": "dangerous_tool_use",
            "status": {
                "type": "available",
                "tool_uses": {
                    "toolu_native": {
                        "type": "evaluated",
                        "outcome": "flagged",
                        "explanation": "Upstream native block",
                    }
                },
            },
        }
    ]
    classifier_called = False

    def upstream(request: httpx.Request) -> httpx.Response:
        nonlocal classifier_called
        if request.url.path == "/v1/messages":
            return httpx.Response(
                200,
                json={
                    "id": "msg_native",
                    "content": [
                        {"type": "tool_use", "id": "toolu_native", "name": "Bash", "input": {}}
                    ],
                    "safeguard_results": native_results,
                },
            )
        classifier_called = True
        return httpx.Response(500)

    cfg = SidecarConfig(
        master_key="sk-local",
        classifier_model="gpt-4o-mini",
        upstream_safeguards_mode="passthrough",
    )
    async with make_mock_gateway_client(upstream_handler=upstream) as upstream_client:
        app = create_sidecar_app(cfg, http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sidecar") as client:
                resp = await client.post(
                    "/v1/messages",
                    headers={"x-api-key": "sk-local", "anthropic-beta": SAFEGUARDS_BETA_HEADER},
                    json={
                        "model": "claude-sonnet",
                        "safeguards": [{"type": "dangerous_tool_use"}],
                        "messages": [],
                    },
                )

    assert resp.status_code == 200
    assert classifier_called is False
    assert resp.json()["safeguard_results"] == native_results


@pytest.mark.asyncio
async def test_sidecar_upstream_unreachable_returns_502_anthropic_error() -> None:
    def failing_upstream(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    cfg = SidecarConfig(master_key="sk-local", classifier_model="gpt-4o-mini")
    async with make_mock_gateway_client(upstream_handler=failing_upstream) as upstream_client:
        app = create_sidecar_app(cfg, http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sidecar") as client:
                resp = await client.post(
                    "/v1/messages",
                    headers={"x-api-key": "sk-local"},
                    json={"model": "gpt-5", "messages": [{"role": "user", "content": "hi"}]},
                )
    assert resp.status_code == 502
    assert resp.json()["error"]["type"] == "api_connection_error"


@pytest.mark.asyncio
async def test_sidecar_fail_closed_startup_body_limit_rate_limit_and_auth_strip() -> None:
    with pytest.raises(ValueError, match="MISSING_MASTER_KEY"):
        create_sidecar_app(SidecarConfig(master_key="", classifier_model="gpt-4o-mini"))

    with pytest.raises(ValueError, match="NON_LOOPBACK_BIND"):
        create_sidecar_app(
            SidecarConfig(host="0.0.0.0", master_key="sk-local", classifier_model="gpt-4o-mini")
        )

    seen_auth_headers: list[str | None] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        seen_auth_headers.append(request.headers.get("authorization"))
        return httpx.Response(200, json={"data": [{"id": "gpt-5"}]})

    cfg = SidecarConfig(
        master_key="",
        allow_unauthenticated=True,
        classifier_model="gpt-4o-mini",
        max_request_body_bytes=64,
        rate_limit_rpm=2,
    )
    async with make_mock_gateway_client(upstream_handler=upstream) as upstream_client:
        app = create_sidecar_app(cfg, http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sidecar") as client:
                # 1. Strips inbound authorization even when allow_unauthenticated=True
                ok_resp = await client.get(
                    "/v1/models", headers={"Authorization": "Bearer secret-client-token"}
                )
                assert ok_resp.status_code == 200
                assert seen_auth_headers == [None]

                # 2. Enforces body size limit (413)
                big_resp = await client.post(
                    "/v1/messages",
                    json={"model": "gpt-5", "messages": [{"role": "user", "content": "X" * 200}]},
                )
                assert big_resp.status_code == 413

                # 3. Enforces RPM rate limit (429 on 3rd request)
                rate_resp = await client.get("/v1/models")
                assert rate_resp.status_code == 429
                assert rate_resp.json()["error"]["type"] == "rate_limit_error"


@pytest.mark.asyncio
async def test_sidecar_p0_p1_hardening_regressions() -> None:
    seen_upstream_paths: list[str] = []
    seen_upstream_queries: list[str] = []
    seen_accept_encodings: list[str | None] = []
    mode = "non_json"

    def upstream(request: httpx.Request) -> httpx.Response:
        seen_upstream_paths.append(request.url.path)
        seen_upstream_queries.append(request.url.query.decode("ascii"))

        if request.url.path == "/v1/messages":
            seen_accept_encodings.append(request.headers.get("accept-encoding"))
            if mode == "non_json":
                return httpx.Response(200, headers={"content-type": "text/plain"}, content=b"ok")
            if mode == "json_list":
                return httpx.Response(200, json=[{"id": "not-a-dict"}])
            if mode == "bad_json":
                return httpx.Response(
                    200, headers={"content-type": "application/json"}, content=b"{truncated"
                )
            if mode == "trailing_slash_tool":
                payload_bytes = json.dumps(
                    {
                        "id": "msg_trailing",
                        "content": [
                            {"type": "tool_use", "id": "toolu_tr", "name": "Read", "input": {}}
                        ],
                    }
                ).encode()
                return httpx.Response(
                    200,
                    headers={"content-type": "application/json", "content-encoding": "gzip"},
                    content=gzip.compress(payload_bytes),
                )
            if mode == "malformed_delta_stream":
                sse = (
                    b'event: message_start\ndata: {"type":"message_start","message":{"id":"m"}}\n\n'
                    b"event: message_delta\ndata: {malformed\n\n"
                    b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
                )
                return httpx.Response(
                    200, headers={"content-type": "text/event-stream"}, content=sse
                )
            if mode == "connect_error":
                raise httpx.ConnectError("down", request=request)
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {"verdicts": {"toolu_tr": {"outcome": "not_flagged"}}}
                                )
                            }
                        }
                    ]
                },
            )
        return httpx.Response(200, json={"proxied": True})

    cfg = SidecarConfig(
        master_key="sk-local",
        upstream_base_url="http://user:topsecret@127.0.0.1:3425",
        classifier_model="gpt-4o-mini",
        max_concurrent_requests=1,
    )
    async with make_mock_gateway_client(upstream_handler=upstream) as upstream_client:
        app = create_sidecar_app(cfg, http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sidecar") as client:
                # P1-11: /healthz omits upstream/classifier topology
                health = await client.get("/healthz")
                assert health.status_code == 200
                assert health.json() == {"status": "ok", "engine": "sidecar"}

                # P1-3: Non-ASCII auth header / key returns 401 cleanly (not 500)
                non_ascii = await client.get(
                    "/v1/models",
                    headers=[(b"authorization", b"Bearer \xe5\xaf\x86\xe9\x92\xa5-secret")],
                )
                assert non_ascii.status_code == 401

                headers = {"x-api-key": "sk-local", "anthropic-beta": SAFEGUARDS_BETA_HEADER}
                sg_payload = {
                    "model": "gpt-5",
                    "safeguards": [{"type": "dangerous_tool_use"}],
                    "messages": [{"role": "user", "content": "hi"}],
                }

                # P0-3: Non-JSON, JSON list, and truncated JSON 200 responses become 502
                for bad_mode in ("non_json", "json_list", "bad_json"):
                    mode = bad_mode
                    bad_resp = await client.post("/v1/messages", headers=headers, json=sg_payload)
                    assert bad_resp.status_code == 502
                    assert bad_resp.json()["error"]["type"] == "api_error"

                # P0-4 + P1-4: /v1/messages/ safeguard enforcement and content-encoding strip
                mode = "trailing_slash_tool"
                tr_resp = await client.post("/v1/messages/", headers=headers, json=sg_payload)
                assert tr_resp.status_code == 200
                assert "content-encoding" not in {k.lower() for k in tr_resp.headers}
                assert (
                    tr_resp.json()["safeguard_results"][0]["status"]["tool_uses"]["toolu_tr"][
                        "outcome"
                    ]
                    == "not_flagged"
                )
                assert seen_accept_encodings[-1] == "identity"

                # P1-1: Malformed message_delta triggers synthetic fallback before message_stop
                mode = "malformed_delta_stream"
                stream_payload = {**sg_payload, "stream": True}
                async with client.stream(
                    "POST", "/v1/messages", headers=headers, json=stream_payload
                ) as s_resp:
                    assert s_resp.status_code == 200
                    acc = SseStreamAccumulator()
                    frames = []
                    async for chunk in s_resp.aiter_bytes():
                        frames.extend(acc.feed(chunk))
                    frames.extend(acc.flush())
                synth = [
                    f
                    for f in frames
                    if f.event == "message_delta"
                    and f.json_data()
                    and isinstance(f.json_data().get("delta", {}).get("safeguard_results"), list)  # type: ignore[union-attr]
                ]
                assert len(synth) == 1

                # P1-11: Upstream connect failure sanitizes URL credentials in 502 body
                mode = "connect_error"
                err_resp = await client.post("/v1/messages", headers=headers, json=sg_payload)
                assert err_resp.status_code == 502
                assert "topsecret" not in err_resp.text

                # Repeated query parameters survive catch-all proxy forwarding
                q_resp = await client.get(
                    "/v1/custom?tag=a&tag=b", headers={"x-api-key": "sk-local"}
                )
                assert q_resp.status_code == 200
                assert seen_upstream_paths[-1] == "/v1/custom"
                assert seen_upstream_queries[-1] == "tag=a&tag=b"

                # Concurrency slot saturation returns 429 cleanly and releases slot afterward
                gate_entered = asyncio.Event()
                gate_release = asyncio.Event()

                async def blocking_upstream(request: httpx.Request) -> httpx.Response:
                    gate_entered.set()
                    await gate_release.wait()
                    return httpx.Response(200, json={"ok": True})

                slow_cfg = SidecarConfig(
                    master_key="sk-local",
                    classifier_model="gpt-4o-mini",
                    max_concurrent_requests=1,
                )
                async with make_mock_gateway_client(upstream_handler=blocking_upstream) as s_client:
                    slow_app = create_sidecar_app(slow_cfg, http_client=s_client)
                    async with slow_app.router.lifespan_context(slow_app):
                        s_transport = httpx.ASGITransport(app=slow_app)
                        async with httpx.AsyncClient(
                            transport=s_transport, base_url="http://sidecar"
                        ) as slow_http:
                            first_task = asyncio.create_task(
                                slow_http.post(
                                    "/v1/messages",
                                    headers={"x-api-key": "sk-local"},
                                    json={"model": "gpt-5", "messages": []},
                                )
                            )
                            await gate_entered.wait()
                            second_resp = await slow_http.post(
                                "/v1/messages",
                                headers={"x-api-key": "sk-local"},
                                json={"model": "gpt-5", "messages": []},
                            )
                            assert second_resp.status_code == 429
                            gate_release.set()
                            first_resp = await first_task
                            assert first_resp.status_code == 200

                            third_resp = await slow_http.post(
                                "/v1/messages",
                                headers={"x-api-key": "sk-local"},
                                json={"model": "gpt-5", "messages": []},
                            )
                            assert third_resp.status_code == 200


@pytest.mark.asyncio
async def test_sidecar_streaming_non_sse_error_closes_response_and_maps_read_errors() -> None:
    close_calls = 0

    class FailingReadStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            if close_calls < 0:
                yield b""
            raise httpx.ReadTimeout("stream body read timed out")

        async def aclose(self) -> None:
            nonlocal close_calls
            close_calls += 1

    def upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            500,
            headers={"content-type": "application/json"},
            stream=FailingReadStream(),
        )

    cfg = SidecarConfig(master_key="sk-local", classifier_model="gpt-4o-mini")
    async with make_mock_gateway_client(upstream_handler=upstream) as upstream_client:
        app = create_sidecar_app(cfg, http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sidecar") as client:
                resp = await client.post(
                    "/v1/messages",
                    headers={"x-api-key": "sk-local", "anthropic-beta": SAFEGUARDS_BETA_HEADER},
                    json={
                        "model": "gpt-5",
                        "stream": True,
                        "safeguards": [{"type": "dangerous_tool_use"}],
                        "messages": [],
                    },
                )
    assert resp.status_code == 502
    assert resp.json()["error"]["type"] == "api_connection_error"
    assert close_calls == 1
