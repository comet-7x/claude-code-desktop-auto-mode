"""Lightweight pure-Python Safeguard Sidecar ASGI server."""

from __future__ import annotations

import hmac
import json
import logging
import time
from collections import deque
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from claude_auto_mode.config import (
    SidecarConfig,
    format_bearer_header,
    is_loopback_url,
    sanitize_url_for_display,
    validate_sidecar_config,
)
from claude_auto_mode.constants import (
    AUTH_HEADER_NAME,
    BEARER_PREFIX,
    HTTP_BAD_GATEWAY,
    HTTP_BAD_REQUEST,
    HTTP_OK,
    HTTP_PAYLOAD_TOO_LARGE,
    HTTP_TOO_MANY_REQUESTS,
    HTTP_UNAUTHORIZED,
    JSON_MEDIA_TYPE,
    MESSAGES_PATH,
    MODELS_PATH,
    SSE_MEDIA_TYPE,
)
from claude_auto_mode.safeguard.classifier import SafeguardClassifier
from claude_auto_mode.safeguard.protocol import (
    SafeguardRequestContext,
    SseBufferOverflowError,
    SseFrame,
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

_RATE_WINDOW_SECONDS = 60.0
_UPSTREAM_TIMEOUT_SECONDS = 300.0
_CONNECT_TIMEOUT_SECONDS = 10.0
_CLASSIFIER_TIMEOUT_BUFFER_SECONDS = 5.0
_BEARER_LOWER_PREFIX = BEARER_PREFIX.lower()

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
        cutoff = now - _RATE_WINDOW_SECONDS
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


@dataclass(slots=True)
class _SafeguardStreamSpec:
    client: httpx.AsyncClient
    classifier: SafeguardClassifier
    config: SidecarConfig
    upstream_headers: dict[str, str]
    upstream_body: dict[str, Any]
    messages: list[Any]
    safeguard_ctx: SafeguardRequestContext
    on_close: Callable[[], None]


@dataclass(slots=True)
class _SseSafeguardProcessor:
    classifier: SafeguardClassifier
    messages: list[Any]
    permission_mode: str
    classifier_context: dict[str, Any]
    accumulator: _SseAccumulator = field(default_factory=_SseAccumulator)
    cached_results: list[dict[str, Any]] | None = None
    injected: bool = False

    async def ensure_results(self) -> list[dict[str, Any]]:
        if self.cached_results is not None:
            return self.cached_results
        tool_calls = self.accumulator.finalize_pending_tool_uses()
        if tool_calls:
            self.cached_results = await self.classifier.evaluate_tool_calls(
                messages=self.messages,
                tool_calls=tool_calls,
                permission_mode=self.permission_mode,
                classifier_context=self.classifier_context,
            )
        else:
            self.cached_results = build_safeguard_results([])
        return self.cached_results

    async def _handle_message_delta(
        self, frame: SseFrame, payload: dict[str, Any] | None
    ) -> list[bytes]:
        if payload and has_safeguard_results(payload):
            self.injected = True
            return [frame.encode()]
        results = await self.ensure_results()
        updated = inject_safeguard_results_into_message_delta(frame, results)
        if updated is None:
            logger.warning("Upstream emitted non-JSON message_delta; deferring injection")
            return [frame.encode()]
        self.injected = True
        return [updated.encode()]

    async def emit_frame(self, frame: SseFrame) -> list[bytes]:
        payload = frame.json_data()
        msg_type = (payload.get("type") if payload else None) or frame.event
        if msg_type == "message_delta":
            return await self._handle_message_delta(frame, payload)
        if msg_type == "message_stop" and not self.injected:
            results = await self.ensure_results()
            self.injected = True
            stop_reason = "tool_use" if self.accumulator.completed_tool_uses else "end_turn"
            synthetic = build_synthetic_message_delta_frame(
                results, stop_reason=stop_reason
            ).encode()
            return [synthetic, frame.encode()]
        return [frame.encode()]

    async def finalize_tail(self) -> bytes | None:
        if self.injected:
            return None
        results = await self.ensure_results()
        self.injected = True
        stop_reason = "tool_use" if self.accumulator.completed_tool_uses else "end_turn"
        return build_synthetic_message_delta_frame(results, stop_reason=stop_reason).encode()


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
        HTTP_BAD_GATEWAY,
        "api_connection_error",
        f"Failed to reach upstream gateway at {safe_url}.",
    )


def _extract_client_token(headers: Mapping[str, str]) -> str | None:
    x_api_key = headers.get(AUTH_HEADER_NAME)
    if x_api_key:
        return x_api_key.strip()
    auth = headers.get("authorization")
    if auth and auth.lower().startswith(_BEARER_LOWER_PREFIX):
        return auth[len(BEARER_PREFIX) :].strip()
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
        if lower in _HOP_BY_HOP_HEADERS or lower in (AUTH_HEADER_NAME, "authorization"):
            continue
        forwarded[key] = value

    # Request uncompressed responses so response headers never contradict rewritten payloads.
    forwarded["accept-encoding"] = "identity"
    if config.upstream_api_key:
        forwarded[AUTH_HEADER_NAME] = config.upstream_api_key
        forwarded["authorization"] = format_bearer_header(config.upstream_api_key)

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


def _admit_request(request: Request, config: SidecarConfig) -> JSONResponse | None:
    if not _is_authorized(request.headers, config):
        return _anthropic_error(HTTP_UNAUTHORIZED, "authentication_error", "Invalid API key.")
    guard: _RateAndConcurrencyGuard = request.app.state.guard
    if not guard.check_rate_limit():
        logger.warning("Sidecar RPM rate limit exceeded (%d rpm)", config.rate_limit_rpm)
        return _anthropic_error(
            HTTP_TOO_MANY_REQUESTS,
            "rate_limit_error",
            "Local gateway RPM rate limit exceeded.",
            headers={"Retry-After": "5"},
        )
    if not guard.try_acquire_slot():
        logger.warning(
            "Sidecar concurrency limit reached (%d in-flight)", config.max_concurrent_requests
        )
        return _anthropic_error(
            HTTP_TOO_MANY_REQUESTS,
            "overloaded_error",
            "Local gateway max_concurrent_requests reached.",
            headers={"Retry-After": "1"},
        )
    return None


async def _read_body_or_error(request: Request, config: SidecarConfig) -> bytes | JSONResponse:
    try:
        return await _read_bounded_body(request, config.max_request_body_bytes)
    except _BodyTooLargeError:
        logger.warning(
            "Rejected oversized request body (> %d bytes)", config.max_request_body_bytes
        )
        return _anthropic_error(
            HTTP_PAYLOAD_TOO_LARGE,
            "invalid_request_error",
            f"Request body exceeds limit of {config.max_request_body_bytes} bytes.",
        )


def _parse_json_object_body(raw_body: bytes) -> dict[str, Any] | JSONResponse:
    try:
        body_obj = json.loads(raw_body)
    except json.JSONDecodeError:
        return _anthropic_error(
            HTTP_BAD_REQUEST, "invalid_request_error", "Request body must be valid JSON."
        )
    if not isinstance(body_obj, dict):
        return _anthropic_error(
            HTTP_BAD_REQUEST, "invalid_request_error", "JSON body must be an object."
        )
    return body_obj


def _inject_model_aliases(
    payload: object, model_aliases: Mapping[str, str]
) -> dict[str, Any] | None:
    if not isinstance(payload, dict) or not model_aliases:
        return None
    data_list = payload.get("data")
    if not isinstance(data_list, list):
        return None
    existing_ids = {item.get("id") for item in data_list if isinstance(item, dict)}
    for alias in model_aliases:
        if alias not in existing_ids:
            data_list.append(
                {
                    "id": alias,
                    "object": "model",
                    "owned_by": "claude-auto-mode-sidecar",
                }
            )
    return payload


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

    if reject_200_non_sse and upstream_resp.status_code == HTTP_OK:
        logger.warning(
            "Upstream returned non-SSE 200 (%s) for streaming safeguard request",
            content_type,
        )
        return _anthropic_error(
            HTTP_BAD_GATEWAY,
            "api_error",
            "Upstream returned non-SSE 200 response for streaming safeguard request.",
        )
    return Response(
        content=body,
        status_code=upstream_resp.status_code,
        headers=_filter_response_headers(upstream_resp.headers),
        media_type=content_type or JSON_MEDIA_TYPE,
    )


async def _stream_passthrough(spec: _SafeguardStreamSpec) -> Response:
    target_url = f"{spec.config.upstream_base_url}{MESSAGES_PATH}"
    req = spec.client.build_request(
        "POST", target_url, headers=spec.upstream_headers, json=spec.upstream_body
    )
    try:
        upstream_resp = await spec.client.send(req, stream=True)
    except httpx.RequestError as exc:
        return _upstream_connection_error(spec.config.upstream_base_url, exc)
    if upstream_resp.status_code != HTTP_OK:
        return await _read_non_sse_upstream_response(
            upstream_resp, upstream_base_url=spec.config.upstream_base_url
        )

    async def body_iter() -> AsyncIterator[bytes]:
        try:
            async for chunk in upstream_resp.aiter_bytes():
                yield chunk
        finally:
            await upstream_resp.aclose()
            spec.on_close()

    return StreamingResponse(
        body_iter(),
        status_code=upstream_resp.status_code,
        headers=_filter_response_headers(upstream_resp.headers),
        media_type=upstream_resp.headers.get("content-type", SSE_MEDIA_TYPE),
    )


def _sse_buffer_overflow_event() -> bytes:
    err_payload = {
        "type": "error",
        "error": {
            "type": "api_error",
            "message": "Upstream SSE frame exceeded buffer limit.",
        },
    }
    return f"event: error\ndata: {json.dumps(err_payload)}\n\n".encode()


async def _emit_frames(
    processor: _SseSafeguardProcessor, frames: list[SseFrame]
) -> AsyncIterator[bytes]:
    for frame in frames:
        for out in await processor.emit_frame(frame):
            yield out


async def _stream_sse_events(
    upstream_resp: httpx.Response,
    processor: _SseSafeguardProcessor,
    on_close: Callable[[], None],
) -> AsyncIterator[bytes]:
    try:
        async for chunk in upstream_resp.aiter_bytes():
            async for out in _emit_frames(processor, processor.accumulator.feed(chunk)):
                yield out
        async for out in _emit_frames(processor, processor.accumulator.flush()):
            yield out
        tail = await processor.finalize_tail()
        if tail is not None:
            yield tail
    except SseBufferOverflowError as exc:
        logger.warning("Aborted SSE stream on buffer overflow: %s", exc)
        yield _sse_buffer_overflow_event()
    finally:
        await upstream_resp.aclose()
        on_close()


async def _stream_with_safeguards(spec: _SafeguardStreamSpec) -> Response:
    target_url = f"{spec.config.upstream_base_url}{MESSAGES_PATH}"
    req = spec.client.build_request(
        "POST", target_url, headers=spec.upstream_headers, json=spec.upstream_body
    )
    try:
        upstream_resp = await spec.client.send(req, stream=True)
    except httpx.RequestError as exc:
        return _upstream_connection_error(spec.config.upstream_base_url, exc)
    content_type = upstream_resp.headers.get("content-type", "")
    if upstream_resp.status_code != HTTP_OK or SSE_MEDIA_TYPE not in content_type:
        return await _read_non_sse_upstream_response(
            upstream_resp,
            upstream_base_url=spec.config.upstream_base_url,
            reject_200_non_sse=True,
        )

    processor = _SseSafeguardProcessor(
        classifier=spec.classifier,
        messages=spec.messages,
        permission_mode=spec.safeguard_ctx.permission_mode,
        classifier_context=spec.safeguard_ctx.classifier_context,
    )
    return StreamingResponse(
        _stream_sse_events(upstream_resp, processor, spec.on_close),
        status_code=HTTP_OK,
        headers=_filter_response_headers(upstream_resp.headers),
        media_type=SSE_MEDIA_TYPE,
    )


async def _parse_safeguard_json_response(
    upstream_resp: httpx.Response, content_type: str
) -> dict[str, Any] | JSONResponse:
    if JSON_MEDIA_TYPE not in content_type:
        logger.warning(
            "Upstream returned non-JSON 200 (%s) for safeguard-enabled request",
            content_type,
        )
        return _anthropic_error(
            HTTP_BAD_GATEWAY,
            "api_error",
            "Upstream returned non-JSON 200 response for safeguard request.",
        )
    try:
        data = upstream_resp.json()
    except ValueError:
        logger.warning("Upstream returned malformed JSON on 200 response")
        return _anthropic_error(
            HTTP_BAD_GATEWAY,
            "api_error",
            "Upstream returned malformed JSON on 200 safeguard-enabled response.",
        )
    if not isinstance(data, dict):
        logger.warning(
            "Upstream returned non-object JSON (%s) on 200 response", type(data).__name__
        )
        return _anthropic_error(
            HTTP_BAD_GATEWAY,
            "api_error",
            "Upstream returned non-object JSON for safeguard-enabled request.",
        )
    return data


async def _handle_non_streaming_messages(spec: _SafeguardStreamSpec) -> Response:
    target_url = f"{spec.config.upstream_base_url}{MESSAGES_PATH}"
    try:
        upstream_resp = await spec.client.post(
            target_url, headers=spec.upstream_headers, json=spec.upstream_body
        )
    except httpx.RequestError as exc:
        return _upstream_connection_error(spec.config.upstream_base_url, exc)

    resp_headers = _filter_response_headers(upstream_resp.headers)
    content_type = upstream_resp.headers.get("content-type", JSON_MEDIA_TYPE)
    if upstream_resp.status_code != HTTP_OK or not spec.safeguard_ctx.enabled:
        return Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
            headers=resp_headers,
            media_type=content_type,
        )

    parsed_or_err = await _parse_safeguard_json_response(upstream_resp, content_type)
    if isinstance(parsed_or_err, JSONResponse):
        return parsed_or_err

    if not has_safeguard_results(parsed_or_err):
        tool_calls = extract_tool_uses_from_message(parsed_or_err)
        if tool_calls:
            results = await spec.classifier.evaluate_tool_calls(
                messages=spec.messages,
                tool_calls=tool_calls,
                permission_mode=spec.safeguard_ctx.permission_mode,
                classifier_context=spec.safeguard_ctx.classifier_context,
            )
        else:
            results = build_safeguard_results([])
        parsed_or_err["safeguard_results"] = results
    return JSONResponse(parsed_or_err, status_code=HTTP_OK, headers=resp_headers)


async def _healthz(_request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "engine": "sidecar"})


async def _list_models(request: Request) -> Response:
    config: SidecarConfig = request.app.state.config
    rejection = _admit_request(request, config)
    if rejection is not None:
        return rejection

    guard: _RateAndConcurrencyGuard = request.app.state.guard
    try:
        client: httpx.AsyncClient = request.app.state.http_client
        headers = _prepare_upstream_headers(request.headers, config)
        target_url = f"{config.upstream_base_url}{MODELS_PATH}"
        try:
            upstream_resp = await client.get(
                target_url,
                headers=headers,
                params=list(request.query_params.multi_items()),
            )
        except httpx.RequestError as exc:
            return _upstream_connection_error(config.upstream_base_url, exc)

        resp_headers = _filter_response_headers(upstream_resp.headers)
        content_type = upstream_resp.headers.get("content-type", JSON_MEDIA_TYPE)
        if JSON_MEDIA_TYPE in content_type and upstream_resp.status_code == HTTP_OK:
            try:
                aliased = _inject_model_aliases(upstream_resp.json(), config.model_aliases)
            except ValueError:
                aliased = None
            if aliased is not None:
                return JSONResponse(aliased, status_code=HTTP_OK, headers=resp_headers)
        return Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
            headers=resp_headers,
            media_type=content_type,
        )
    finally:
        guard.release_slot()


def _prepare_stream_spec(
    request: Request,
    config: SidecarConfig,
    body_obj: dict[str, Any],
) -> _SafeguardStreamSpec:
    guard: _RateAndConcurrencyGuard = request.app.state.guard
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
    messages = body_obj.get("messages")
    return _SafeguardStreamSpec(
        client=request.app.state.http_client,
        classifier=request.app.state.classifier,
        config=config,
        upstream_headers=upstream_headers,
        upstream_body=upstream_body,
        messages=messages if isinstance(messages, list) else [],
        safeguard_ctx=safeguard_ctx,
        on_close=guard.release_slot,
    )


async def _handle_messages(request: Request) -> Response:
    config: SidecarConfig = request.app.state.config
    rejection = _admit_request(request, config)
    if rejection is not None:
        return rejection

    guard: _RateAndConcurrencyGuard = request.app.state.guard
    released_by_stream = False
    try:
        raw_or_err = await _read_body_or_error(request, config)
        if isinstance(raw_or_err, JSONResponse):
            return raw_or_err

        body_or_err = _parse_json_object_body(raw_or_err)
        if isinstance(body_or_err, JSONResponse):
            return body_or_err

        spec = _prepare_stream_spec(request, config, body_or_err)
        if not bool(spec.upstream_body.get("stream")):
            return await _handle_non_streaming_messages(spec)

        resp = (
            await _stream_with_safeguards(spec)
            if spec.safeguard_ctx.enabled
            else await _stream_passthrough(spec)
        )
        released_by_stream = isinstance(resp, StreamingResponse)
        return resp
    finally:
        if not released_by_stream:
            guard.release_slot()


async def _proxy_fallback(request: Request) -> Response:
    if request.url.path.rstrip("/") == MESSAGES_PATH and request.method == "POST":
        return await _handle_messages(request)
    if request.url.path.rstrip("/") == MODELS_PATH and request.method == "GET":
        return await _list_models(request)

    config: SidecarConfig = request.app.state.config
    rejection = _admit_request(request, config)
    if rejection is not None:
        return rejection

    guard: _RateAndConcurrencyGuard = request.app.state.guard
    try:
        raw_or_err = await _read_body_or_error(request, config)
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


def _build_lifespan(
    config: SidecarConfig,
    *,
    http_client: httpx.AsyncClient | None,
    classifier_http_client: httpx.AsyncClient | None,
) -> Callable[[Starlette], AbstractAsyncContextManager[None]]:
    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        owned_upstream: httpx.AsyncClient | None = None
        if http_client is None:
            owned_upstream = httpx.AsyncClient(
                timeout=httpx.Timeout(_UPSTREAM_TIMEOUT_SECONDS, connect=_CONNECT_TIMEOUT_SECONDS),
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
                timeout=httpx.Timeout(
                    config.classifier_timeout_seconds + _CLASSIFIER_TIMEOUT_BUFFER_SECONDS,
                    connect=_CONNECT_TIMEOUT_SECONDS,
                ),
                trust_env=not is_loopback_url(config.classifier_base_url),
            )
            active_classifier = owned_classifier

        app.state.config = config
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

    return lifespan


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

    routes = [
        Route("/health", _healthz, methods=["GET"]),
        Route("/health/", _healthz, methods=["GET"]),
        Route("/healthz", _healthz, methods=["GET"]),
        Route("/healthz/", _healthz, methods=["GET"]),
        Route(MODELS_PATH, _list_models, methods=["GET"]),
        Route(f"{MODELS_PATH}/", _list_models, methods=["GET"]),
        Route(MESSAGES_PATH, _handle_messages, methods=["POST"]),
        Route(f"{MESSAGES_PATH}/", _handle_messages, methods=["POST"]),
        Route("/{path:path}", _proxy_fallback, methods=["GET", "POST", "PUT", "PATCH", "DELETE"]),
    ]
    lifespan = _build_lifespan(
        config,
        http_client=http_client,
        classifier_http_client=classifier_http_client,
    )
    app = Starlette(routes=routes, lifespan=lifespan)
    app.state.config = config
    return app


def run_sidecar_server(config: SidecarConfig, *, log_level: str = "info") -> None:
    """Run the Sidecar Proxy ASGI server synchronously via Uvicorn."""
    app = create_sidecar_app(config)
    uvicorn.run(app, host=config.host, port=config.port, log_level=log_level)
