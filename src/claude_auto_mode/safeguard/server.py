"""Lightweight pure-Python Safeguard Sidecar ASGI server."""

from __future__ import annotations

import hmac
import json
import logging
import time
from collections import deque
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from typing import Any

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from claude_auto_mode.config import (
    SidecarConfig,
    is_loopback_url,
    sanitize_url_for_display,
    validate_sidecar_config,
)
from claude_auto_mode.safeguard.classifier import SafeguardClassifier
from claude_auto_mode.safeguard.protocol import (
    SseBufferOverflowError,
    build_safeguard_results,
    build_synthetic_message_delta_frame,
    extract_tool_uses_from_message,
    has_safeguard_results,
    inject_safeguard_results_into_message_delta,
    inspect_safeguard_request,
    strip_safeguards_for_upstream,
)
from claude_auto_mode.safeguard.protocol import (
    SseStreamAccumulator as _SseAccumulator,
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
_RESPONSE_STRIP_HEADERS = _HOP_BY_HOP_HEADERS | frozenset({"content-encoding"})


class _BodyTooLargeError(Exception):
    """Raised when an incoming HTTP body exceeds max_request_body_bytes."""


class _RateAndConcurrencyGuard:
    """Bounded concurrency counter + sliding-window RPM rate limiter."""

    def __init__(self, *, max_concurrent: int, rate_limit_rpm: int) -> None:
        self._max_concurrent = max_concurrent
        self._in_flight = 0
        self._rate_limit_rpm = rate_limit_rpm
        self._timestamps: deque[float] = deque()

    def check_rate_limit(self) -> bool:
        if self._rate_limit_rpm <= 0:
            return True
        now = time.monotonic()
        cutoff = now - 60.0
        while self._timestamps and self._timestamps[0] <= cutoff:
            self._timestamps.popleft()
        if len(self._timestamps) >= self._rate_limit_rpm:
            return False
        self._timestamps.append(now)
        return True

    def try_acquire_slot(self) -> bool:
        if self._in_flight >= self._max_concurrent:
            return False
        self._in_flight += 1
        return True

    def release_slot(self) -> None:
        if self._in_flight > 0:
            self._in_flight -= 1


def _anthropic_error(
    status_code: int,
    error_type: str,
    message: str,
    *,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        headers=headers,
        content={
            "type": "error",
            "error": {
                "type": error_type,
                "message": message,
            },
        },
    )


def _upstream_connection_error(upstream_url: str, exc: httpx.RequestError) -> JSONResponse:
    safe_url = sanitize_url_for_display(upstream_url)
    logger.warning("Upstream connection error (%s): %s", safe_url, type(exc).__name__)
    return _anthropic_error(
        502,
        "api_connection_error",
        f"Failed to reach upstream gateway at {safe_url}.",
    )


def _extract_client_token(headers: Mapping[str, str]) -> str | None:
    x_api_key = headers.get("x-api-key")
    if x_api_key:
        return x_api_key.strip()
    auth = headers.get("authorization")
    if auth and auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


def _is_authorized(headers: Mapping[str, str], config: SidecarConfig) -> bool:
    master_key = config.master_key.strip()
    if not master_key:
        return config.allow_unauthenticated
    token = _extract_client_token(headers)
    if token is None:
        return False
    return hmac.compare_digest(token.encode("utf-8"), master_key.encode("utf-8"))


def _prepare_upstream_headers(
    incoming: Mapping[str, str],
    config: SidecarConfig,
) -> dict[str, str]:
    forwarded: dict[str, str] = {}
    for key, value in incoming.items():
        lower = key.lower()
        # Strip hop-by-hop and inbound auth headers so client tokens never leak upstream.
        if lower in _HOP_BY_HOP_HEADERS or lower in ("x-api-key", "authorization"):
            continue
        forwarded[key] = value

    # Request uncompressed responses so response headers never contradict rewritten payloads.
    forwarded["accept-encoding"] = "identity"
    if config.upstream_api_key:
        forwarded["x-api-key"] = config.upstream_api_key
        forwarded["authorization"] = f"Bearer {config.upstream_api_key}"

    return forwarded


def _filter_response_headers(headers: httpx.Headers) -> dict[str, str]:
    return {
        key: value for key, value in headers.items() if key.lower() not in _RESPONSE_STRIP_HEADERS
    }


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared = int(content_length)
        except ValueError:
            declared = -1
        if declared > max_bytes:
            raise _BodyTooLargeError

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise _BodyTooLargeError
        chunks.append(chunk)
    return b"".join(chunks)


def create_sidecar_app(
    config: SidecarConfig,
    *,
    http_client: httpx.AsyncClient | None = None,
    classifier_http_client: httpx.AsyncClient | None = None,
) -> Starlette:
    """Create a Starlette ASGI application implementing the Safeguard Sidecar Proxy."""
    validation_errors = [
        issue for issue in validate_sidecar_config(config) if issue.severity == "error"
    ]
    if validation_errors:
        joined = "; ".join(f"{e.code}: {e.message}" for e in validation_errors)
        raise ValueError(f"Refusing to initialize Sidecar with invalid config: {joined}")

    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        owned_upstream: httpx.AsyncClient | None = None
        if http_client is None:
            owned_upstream = httpx.AsyncClient(
                timeout=httpx.Timeout(300.0, connect=10.0),
                trust_env=not is_loopback_url(config.upstream_base_url),
            )
            active_upstream = owned_upstream
        else:
            active_upstream = http_client

        owned_classifier: httpx.AsyncClient | None = None
        if classifier_http_client is not None:
            active_classifier = classifier_http_client
        elif http_client is not None:
            active_classifier = http_client
        else:
            owned_classifier = httpx.AsyncClient(
                timeout=httpx.Timeout(config.classifier_timeout_seconds + 5.0, connect=10.0),
                trust_env=not is_loopback_url(config.classifier_base_url),
            )
            active_classifier = owned_classifier

        app.state.http_client = active_upstream
        app.state.classifier_http_client = active_classifier
        app.state.classifier = SafeguardClassifier(
            config=config,
            http_client=active_classifier,
        )
        app.state.guard = _RateAndConcurrencyGuard(
            max_concurrent=config.max_concurrent_requests,
            rate_limit_rpm=config.rate_limit_rpm,
        )
        try:
            yield
        finally:
            if owned_upstream is not None:
                await owned_upstream.aclose()
            if owned_classifier is not None:
                await owned_classifier.aclose()

    def _admit_request(request: Request) -> JSONResponse | None:
        if not _is_authorized(request.headers, config):
            return _anthropic_error(401, "authentication_error", "Invalid API key.")
        guard: _RateAndConcurrencyGuard = request.app.state.guard
        if not guard.check_rate_limit():
            logger.warning("Sidecar RPM rate limit exceeded (%d rpm)", config.rate_limit_rpm)
            return _anthropic_error(
                429,
                "rate_limit_error",
                "Local gateway RPM rate limit exceeded.",
                headers={"Retry-After": "5"},
            )
        if not guard.try_acquire_slot():
            logger.warning(
                "Sidecar concurrency limit reached (%d in-flight)", config.max_concurrent_requests
            )
            return _anthropic_error(
                429,
                "overloaded_error",
                "Local gateway max_concurrent_requests reached.",
                headers={"Retry-After": "1"},
            )
        return None

    async def _read_body_or_error(request: Request) -> bytes | JSONResponse:
        try:
            return await _read_bounded_body(request, config.max_request_body_bytes)
        except _BodyTooLargeError:
            logger.warning(
                "Rejected oversized request body (> %d bytes)", config.max_request_body_bytes
            )
            return _anthropic_error(
                413,
                "invalid_request_error",
                f"Request body exceeds limit of {config.max_request_body_bytes} bytes.",
            )

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "engine": "sidecar"})

    async def list_models(request: Request) -> Response:
        rejection = _admit_request(request)
        if rejection is not None:
            return rejection

        guard: _RateAndConcurrencyGuard = request.app.state.guard
        try:
            client: httpx.AsyncClient = request.app.state.http_client
            headers = _prepare_upstream_headers(request.headers, config)
            target_url = f"{config.upstream_base_url}/v1/models"
            try:
                upstream_resp = await client.get(
                    target_url,
                    headers=headers,
                    params=list(request.query_params.multi_items()),
                )
            except httpx.RequestError as exc:
                return _upstream_connection_error(config.upstream_base_url, exc)

            resp_headers = _filter_response_headers(upstream_resp.headers)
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
                        return JSONResponse(payload, status_code=200, headers=resp_headers)
                except ValueError:
                    pass
            return Response(
                content=upstream_resp.content,
                status_code=upstream_resp.status_code,
                headers=resp_headers,
                media_type=content_type,
            )
        finally:
            guard.release_slot()

    async def handle_messages(request: Request) -> Response:
        rejection = _admit_request(request)
        if rejection is not None:
            return rejection

        guard: _RateAndConcurrencyGuard = request.app.state.guard
        released_by_stream = False
        try:
            raw_or_err = await _read_body_or_error(request)
            if isinstance(raw_or_err, JSONResponse):
                return raw_or_err

            try:
                body_obj = json.loads(raw_or_err)
            except json.JSONDecodeError:
                return _anthropic_error(
                    400, "invalid_request_error", "Request body must be valid JSON."
                )
            if not isinstance(body_obj, dict):
                return _anthropic_error(
                    400, "invalid_request_error", "JSON body must be an object."
                )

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
                    return _upstream_connection_error(config.upstream_base_url, exc)

                resp_headers = _filter_response_headers(upstream_resp.headers)
                content_type = upstream_resp.headers.get("content-type", "application/json")
                if upstream_resp.status_code == 200 and safeguard_ctx.enabled:
                    if "application/json" not in content_type:
                        logger.warning(
                            "Upstream returned non-JSON 200 (%s) for safeguard-enabled request",
                            content_type,
                        )
                        return _anthropic_error(
                            502,
                            "api_error",
                            "Upstream returned non-JSON 200 response for safeguard request.",
                        )
                    try:
                        data = upstream_resp.json()
                    except ValueError:
                        logger.warning("Upstream returned malformed JSON on 200 response")
                        return _anthropic_error(
                            502,
                            "api_error",
                            "Upstream returned malformed JSON on 200 safeguard-enabled response.",
                        )
                    if not isinstance(data, dict):
                        logger.warning(
                            "Upstream returned non-object JSON (%s) on 200 response",
                            type(data).__name__,
                        )
                        return _anthropic_error(
                            502,
                            "api_error",
                            "Upstream returned non-object JSON for safeguard-enabled request.",
                        )
                    if not has_safeguard_results(data):
                        tool_calls = extract_tool_uses_from_message(data)
                        if tool_calls:
                            results = await classifier.evaluate_tool_calls(
                                messages=message_seq,
                                tool_calls=tool_calls,
                                permission_mode=safeguard_ctx.permission_mode,
                                classifier_context=safeguard_ctx.classifier_context,
                            )
                        else:
                            results = build_safeguard_results([])
                        data["safeguard_results"] = results
                    return JSONResponse(data, status_code=200, headers=resp_headers)

                return Response(
                    content=upstream_resp.content,
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                    media_type=content_type,
                )

            if not safeguard_ctx.enabled:
                resp = await _stream_passthrough(
                    client,
                    target_url,
                    upstream_headers,
                    upstream_body,
                    upstream_base_url=config.upstream_base_url,
                    on_close=guard.release_slot,
                )
                released_by_stream = isinstance(resp, StreamingResponse)
                return resp

            resp = await _stream_with_safeguards(
                client=client,
                classifier=classifier,
                target_url=target_url,
                upstream_base_url=config.upstream_base_url,
                upstream_headers=upstream_headers,
                upstream_body=upstream_body,
                messages=message_seq,
                permission_mode=safeguard_ctx.permission_mode,
                classifier_context=safeguard_ctx.classifier_context,
                on_close=guard.release_slot,
            )
            released_by_stream = isinstance(resp, StreamingResponse)
            return resp
        finally:
            if not released_by_stream:
                guard.release_slot()

    async def proxy_fallback(request: Request) -> Response:
        if request.url.path.rstrip("/") == "/v1/messages" and request.method == "POST":
            return await handle_messages(request)
        if request.url.path.rstrip("/") == "/v1/models" and request.method == "GET":
            return await list_models(request)

        rejection = _admit_request(request)
        if rejection is not None:
            return rejection

        guard: _RateAndConcurrencyGuard = request.app.state.guard
        try:
            raw_or_err = await _read_body_or_error(request)
            if isinstance(raw_or_err, JSONResponse):
                return raw_or_err

            client: httpx.AsyncClient = request.app.state.http_client
            headers = _prepare_upstream_headers(request.headers, config)
            target_url = f"{config.upstream_base_url}{request.url.path}"
            try:
                upstream_resp = await client.request(
                    method=request.method,
                    url=target_url,
                    headers=headers,
                    params=list(request.query_params.multi_items()),
                    content=raw_or_err,
                )
            except httpx.RequestError as exc:
                return _upstream_connection_error(config.upstream_base_url, exc)
            return Response(
                content=upstream_resp.content,
                status_code=upstream_resp.status_code,
                headers=_filter_response_headers(upstream_resp.headers),
                media_type=upstream_resp.headers.get("content-type"),
            )
        finally:
            guard.release_slot()

    routes = [
        Route("/health", healthz, methods=["GET"]),
        Route("/health/", healthz, methods=["GET"]),
        Route("/healthz", healthz, methods=["GET"]),
        Route("/healthz/", healthz, methods=["GET"]),
        Route("/v1/models", list_models, methods=["GET"]),
        Route("/v1/models/", list_models, methods=["GET"]),
        Route("/v1/messages", handle_messages, methods=["POST"]),
        Route("/v1/messages/", handle_messages, methods=["POST"]),
        Route("/{path:path}", proxy_fallback, methods=["GET", "POST", "PUT", "PATCH", "DELETE"]),
    ]
    return Starlette(routes=routes, lifespan=lifespan)


async def _stream_passthrough(
    client: httpx.AsyncClient,
    target_url: str,
    upstream_headers: dict[str, str],
    upstream_body: dict[str, Any],
    *,
    upstream_base_url: str,
    on_close: Callable[[], None],
) -> Response:
    req = client.build_request("POST", target_url, headers=upstream_headers, json=upstream_body)
    try:
        upstream_resp = await client.send(req, stream=True)
    except httpx.RequestError as exc:
        return _upstream_connection_error(upstream_base_url, exc)
    if upstream_resp.status_code != 200:
        return await _read_non_sse_upstream_response(
            upstream_resp, upstream_base_url=upstream_base_url
        )

    async def body_iter() -> AsyncIterator[bytes]:
        try:
            async for chunk in upstream_resp.aiter_bytes():
                yield chunk
        finally:
            await upstream_resp.aclose()
            on_close()

    return StreamingResponse(
        body_iter(),
        status_code=upstream_resp.status_code,
        headers=_filter_response_headers(upstream_resp.headers),
        media_type=upstream_resp.headers.get("content-type", "text/event-stream"),
    )


async def _read_non_sse_upstream_response(
    upstream_resp: httpx.Response,
    *,
    upstream_base_url: str,
    reject_200_non_sse: bool = False,
) -> Response:
    content_type = upstream_resp.headers.get("content-type", "")
    try:
        body = await upstream_resp.aread()
    except httpx.RequestError as exc:
        return _upstream_connection_error(upstream_base_url, exc)
    finally:
        await upstream_resp.aclose()

    if reject_200_non_sse and upstream_resp.status_code == 200:
        logger.warning(
            "Upstream returned non-SSE 200 (%s) for streaming safeguard request",
            content_type,
        )
        return _anthropic_error(
            502,
            "api_error",
            "Upstream returned non-SSE 200 response for streaming safeguard request.",
        )
    return Response(
        content=body,
        status_code=upstream_resp.status_code,
        headers=_filter_response_headers(upstream_resp.headers),
        media_type=content_type or "application/json",
    )


async def _stream_with_safeguards(
    *,
    client: httpx.AsyncClient,
    classifier: SafeguardClassifier,
    target_url: str,
    upstream_base_url: str,
    upstream_headers: dict[str, str],
    upstream_body: dict[str, Any],
    messages: list[Any],
    permission_mode: str,
    classifier_context: dict[str, Any],
    on_close: Callable[[], None],
) -> Response:
    req = client.build_request("POST", target_url, headers=upstream_headers, json=upstream_body)
    try:
        upstream_resp = await client.send(req, stream=True)
    except httpx.RequestError as exc:
        return _upstream_connection_error(upstream_base_url, exc)
    content_type = upstream_resp.headers.get("content-type", "")
    if upstream_resp.status_code != 200 or "text/event-stream" not in content_type:
        return await _read_non_sse_upstream_response(
            upstream_resp,
            upstream_base_url=upstream_base_url,
            reject_200_non_sse=True,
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
                classifier_context=classifier_context,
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
            updated = inject_safeguard_results_into_message_delta(frame, results)
            if updated is None:
                logger.warning("Upstream emitted non-JSON message_delta; deferring injection")
                return [frame.encode()]
            injected = True
            return [updated.encode()]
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
        except SseBufferOverflowError as exc:
            logger.warning("Aborted SSE stream on buffer overflow: %s", exc)
            err_payload = {
                "type": "error",
                "error": {
                    "type": "api_error",
                    "message": "Upstream SSE frame exceeded buffer limit.",
                },
            }
            yield f"event: error\ndata: {json.dumps(err_payload)}\n\n".encode()
        finally:
            await upstream_resp.aclose()
            on_close()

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
