"""Lightweight pure-Python Safeguard Sidecar ASGI server."""

from __future__ import annotations

import hmac
import json
import logging
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from typing import Any

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from claude_auto_mode.config import SidecarConfig, is_loopback_url
from claude_auto_mode.safeguard.classifier import SafeguardClassifier
from claude_auto_mode.safeguard.protocol import (
    SseStreamAccumulator as _SseAccumulator,
)
from claude_auto_mode.safeguard.protocol import (
    build_safeguard_results,
    build_synthetic_message_delta_frame,
    extract_tool_uses_from_message,
    has_safeguard_results,
    inject_safeguard_results_into_message_delta,
    inspect_safeguard_request,
    strip_safeguards_for_upstream,
)

logger = logging.getLogger(__name__)

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "content-length",
        "host",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "accept-encoding",
    }
)


def _anthropic_error(status_code: int, error_type: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "type": "error",
            "error": {
                "type": error_type,
                "message": message,
            },
        },
    )


def _extract_client_token(headers: Mapping[str, str]) -> str | None:
    x_api_key = headers.get("x-api-key")
    if x_api_key:
        return x_api_key.strip()
    auth = headers.get("authorization")
    if auth and auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


def _is_authorized(headers: Mapping[str, str], master_key: str) -> bool:
    if not master_key:
        return True
    token = _extract_client_token(headers)
    if token is None:
        return False
    return hmac.compare_digest(token, master_key)


def _prepare_upstream_headers(
    incoming: Mapping[str, str],
    config: SidecarConfig,
) -> dict[str, str]:
    forwarded: dict[str, str] = {}
    for key, value in incoming.items():
        lower = key.lower()
        if lower in _HOP_BY_HOP_HEADERS:
            continue
        if lower in ("x-api-key", "authorization") and config.master_key:
            continue
        forwarded[key] = value

    if config.upstream_api_key:
        forwarded["x-api-key"] = config.upstream_api_key
        forwarded["authorization"] = f"Bearer {config.upstream_api_key}"

    return forwarded


def _filter_response_headers(headers: httpx.Headers) -> dict[str, str]:
    return {key: value for key, value in headers.items() if key.lower() not in _HOP_BY_HOP_HEADERS}


def create_sidecar_app(
    config: SidecarConfig,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> Starlette:
    """Create a Starlette ASGI application implementing the Safeguard Sidecar Proxy."""
    owns_client = http_client is None

    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        if owns_client:
            trust_env = not (
                is_loopback_url(config.upstream_base_url)
                and is_loopback_url(config.classifier_base_url)
            )
            client = httpx.AsyncClient(
                timeout=httpx.Timeout(300.0, connect=10.0),
                trust_env=trust_env,
            )
            app.state.http_client = client
        else:
            app.state.http_client = http_client
        app.state.classifier = SafeguardClassifier(config=config, http_client=app.state.http_client)
        try:
            yield
        finally:
            if owns_client:
                await app.state.http_client.aclose()

    async def healthz(request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "engine": "sidecar",
                "classifier_model": config.classifier_model,
                "upstream_base_url": config.upstream_base_url,
            }
        )

    async def list_models(request: Request) -> Response:
        if not _is_authorized(request.headers, config.master_key):
            return _anthropic_error(401, "authentication_error", "Invalid API key.")

        client: httpx.AsyncClient = request.app.state.http_client
        headers = _prepare_upstream_headers(request.headers, config)
        target_url = f"{config.upstream_base_url}/v1/models"
        try:
            upstream_resp = await client.get(
                target_url, headers=headers, params=request.query_params
            )
        except httpx.RequestError as exc:
            return _anthropic_error(
                502,
                "api_connection_error",
                f"Failed to reach upstream gateway at {config.upstream_base_url}: {exc}",
            )
        content_type = upstream_resp.headers.get("content-type", "application/json")
        if "application/json" in content_type and upstream_resp.status_code == 200:
            try:
                payload = upstream_resp.json()
                if (
                    isinstance(payload, dict)
                    and isinstance(payload.get("data"), list)
                    and config.model_aliases
                ):
                    existing_ids = {
                        item.get("id") for item in payload["data"] if isinstance(item, dict)
                    }
                    for alias in config.model_aliases:
                        if alias not in existing_ids:
                            payload["data"].append(
                                {
                                    "id": alias,
                                    "object": "model",
                                    "owned_by": "claude-auto-mode-sidecar",
                                }
                            )
                    return JSONResponse(payload, status_code=200)
            except ValueError:
                pass
        return Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
            media_type=content_type,
        )

    async def handle_messages(request: Request) -> Response:
        if not _is_authorized(request.headers, config.master_key):
            return _anthropic_error(401, "authentication_error", "Invalid API key.")

        raw_body = await request.body()
        try:
            body_obj = json.loads(raw_body)
        except json.JSONDecodeError:
            return _anthropic_error(
                400, "invalid_request_error", "Request body must be valid JSON."
            )
        if not isinstance(body_obj, dict):
            return _anthropic_error(400, "invalid_request_error", "JSON body must be an object.")

        safeguard_ctx = inspect_safeguard_request(request.headers, body_obj)
        upstream_body = dict(body_obj)
        model_name = upstream_body.get("model")
        if isinstance(model_name, str) and model_name in config.model_aliases:
            upstream_body["model"] = config.model_aliases[model_name]

        upstream_headers = _prepare_upstream_headers(request.headers, config)
        if safeguard_ctx.enabled and config.upstream_safeguards_mode == "strip":
            upstream_headers, upstream_body = strip_safeguards_for_upstream(
                upstream_headers,
                upstream_body,
            )

        target_url = f"{config.upstream_base_url}/v1/messages"
        client: httpx.AsyncClient = request.app.state.http_client
        classifier: SafeguardClassifier = request.app.state.classifier
        is_stream = bool(upstream_body.get("stream"))
        messages = body_obj.get("messages")
        message_seq = messages if isinstance(messages, list) else []

        if not is_stream:
            try:
                upstream_resp = await client.post(
                    target_url,
                    headers=upstream_headers,
                    json=upstream_body,
                )
            except httpx.RequestError as exc:
                return _anthropic_error(
                    502,
                    "api_connection_error",
                    f"Failed to reach upstream gateway at {config.upstream_base_url}: {exc}",
                )
            resp_headers = _filter_response_headers(upstream_resp.headers)
            content_type = upstream_resp.headers.get("content-type", "application/json")
            if (
                upstream_resp.status_code == 200
                and safeguard_ctx.enabled
                and "application/json" in content_type
            ):
                try:
                    data = upstream_resp.json()
                    if isinstance(data, dict) and not has_safeguard_results(data):
                        tool_calls = extract_tool_uses_from_message(data)
                        if tool_calls:
                            results = await classifier.evaluate_tool_calls(
                                messages=message_seq,
                                tool_calls=tool_calls,
                                permission_mode=safeguard_ctx.permission_mode,
                            )
                        else:
                            results = build_safeguard_results([])
                        data["safeguard_results"] = results
                        return JSONResponse(data, status_code=200)
                except ValueError:
                    pass
            return Response(
                content=upstream_resp.content,
                status_code=upstream_resp.status_code,
                headers=resp_headers,
                media_type=content_type,
            )

        # Streaming SSE path: hold only message_delta until classifier verdict is ready.
        if not safeguard_ctx.enabled:
            return await _stream_passthrough(client, target_url, upstream_headers, upstream_body)

        return await _stream_with_safeguards(
            client=client,
            classifier=classifier,
            target_url=target_url,
            upstream_headers=upstream_headers,
            upstream_body=upstream_body,
            messages=message_seq,
            permission_mode=safeguard_ctx.permission_mode,
        )

    async def proxy_fallback(request: Request) -> Response:
        if not _is_authorized(request.headers, config.master_key):
            return _anthropic_error(401, "authentication_error", "Invalid API key.")

        client: httpx.AsyncClient = request.app.state.http_client
        headers = _prepare_upstream_headers(request.headers, config)
        target_url = f"{config.upstream_base_url}{request.url.path}"
        body = await request.body()
        try:
            upstream_resp = await client.request(
                method=request.method,
                url=target_url,
                headers=headers,
                params=request.query_params,
                content=body,
            )
        except httpx.RequestError as exc:
            return _anthropic_error(
                502,
                "api_connection_error",
                f"Failed to reach upstream gateway at {config.upstream_base_url}: {exc}",
            )
        return Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
            headers=_filter_response_headers(upstream_resp.headers),
            media_type=upstream_resp.headers.get("content-type"),
        )

    routes = [
        Route("/health", healthz, methods=["GET"]),
        Route("/healthz", healthz, methods=["GET"]),
        Route("/v1/models", list_models, methods=["GET"]),
        Route("/v1/messages", handle_messages, methods=["POST"]),
        Route("/{path:path}", proxy_fallback, methods=["GET", "POST", "PUT", "PATCH", "DELETE"]),
    ]
    return Starlette(routes=routes, lifespan=lifespan)


async def _stream_passthrough(
    client: httpx.AsyncClient,
    target_url: str,
    upstream_headers: dict[str, str],
    upstream_body: dict[str, Any],
) -> Response:
    req = client.build_request("POST", target_url, headers=upstream_headers, json=upstream_body)
    try:
        upstream_resp = await client.send(req, stream=True)
    except httpx.RequestError as exc:
        return _anthropic_error(
            502,
            "api_connection_error",
            f"Failed to connect to upstream stream at {target_url}: {exc}",
        )
    if upstream_resp.status_code != 200:
        body = await upstream_resp.aread()
        await upstream_resp.aclose()
        return Response(
            content=body,
            status_code=upstream_resp.status_code,
            headers=_filter_response_headers(upstream_resp.headers),
            media_type=upstream_resp.headers.get("content-type", "application/json"),
        )

    async def body_iter() -> AsyncIterator[bytes]:
        try:
            async for chunk in upstream_resp.aiter_bytes():
                yield chunk
        finally:
            await upstream_resp.aclose()

    return StreamingResponse(
        body_iter(),
        status_code=upstream_resp.status_code,
        headers=_filter_response_headers(upstream_resp.headers),
        media_type=upstream_resp.headers.get("content-type", "text/event-stream"),
    )


async def _stream_with_safeguards(
    *,
    client: httpx.AsyncClient,
    classifier: SafeguardClassifier,
    target_url: str,
    upstream_headers: dict[str, str],
    upstream_body: dict[str, Any],
    messages: list[Any],
    permission_mode: str,
) -> Response:
    req = client.build_request("POST", target_url, headers=upstream_headers, json=upstream_body)
    try:
        upstream_resp = await client.send(req, stream=True)
    except httpx.RequestError as exc:
        return _anthropic_error(
            502,
            "api_connection_error",
            f"Failed to connect to upstream stream at {target_url}: {exc}",
        )
    content_type = upstream_resp.headers.get("content-type", "")
    if upstream_resp.status_code != 200 or "text/event-stream" not in content_type:
        body = await upstream_resp.aread()
        await upstream_resp.aclose()
        return Response(
            content=body,
            status_code=upstream_resp.status_code,
            headers=_filter_response_headers(upstream_resp.headers),
            media_type=content_type or "application/json",
        )

    accumulator = _SseAccumulator()
    cached_results: list[dict[str, Any]] | None = None
    injected = False

    async def ensure_results() -> list[dict[str, Any]]:
        nonlocal cached_results
        if cached_results is not None:
            return cached_results
        tool_calls = accumulator.finalize_pending_tool_uses()
        if tool_calls:
            cached_results = await classifier.evaluate_tool_calls(
                messages=messages,
                tool_calls=tool_calls,
                permission_mode=permission_mode,
            )
        else:
            cached_results = build_safeguard_results([])
        return cached_results

    async def emit_frame(frame: Any) -> list[bytes]:
        nonlocal injected
        payload = frame.json_data()
        msg_type = (payload.get("type") if payload else None) or frame.event
        if msg_type == "message_delta":
            if payload and has_safeguard_results(payload):
                injected = True
                return [frame.encode()]
            results = await ensure_results()
            injected = True
            return [inject_safeguard_results_into_message_delta(frame, results).encode()]
        if msg_type == "message_stop" and not injected:
            results = await ensure_results()
            injected = True
            stop_reason = "tool_use" if accumulator.completed_tool_uses else "end_turn"
            return [
                build_synthetic_message_delta_frame(results, stop_reason=stop_reason).encode(),
                frame.encode(),
            ]
        return [frame.encode()]

    async def sse_iter() -> AsyncIterator[bytes]:
        try:
            async for chunk in upstream_resp.aiter_bytes():
                for frame in accumulator.feed(chunk):
                    for out in await emit_frame(frame):
                        yield out

            for frame in accumulator.flush():
                for out in await emit_frame(frame):
                    yield out

            if not injected:
                results = await ensure_results()
                stop_reason = "tool_use" if accumulator.completed_tool_uses else "end_turn"
                yield build_synthetic_message_delta_frame(results, stop_reason=stop_reason).encode()
        finally:
            await upstream_resp.aclose()

    return StreamingResponse(
        sse_iter(),
        status_code=200,
        headers=_filter_response_headers(upstream_resp.headers),
        media_type="text/event-stream",
    )


def run_sidecar_server(config: SidecarConfig, *, log_level: str = "info") -> None:
    """Run the Sidecar Proxy ASGI server synchronously via Uvicorn."""
    app = create_sidecar_app(config)
    uvicorn.run(app, host=config.host, port=config.port, log_level=log_level)
