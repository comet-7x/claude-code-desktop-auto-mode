"""Shared test fixtures and mock Magpie/classifier HTTP transports."""

from __future__ import annotations

import json
from collections.abc import Callable, Coroutine
from typing import Any

import httpx


def make_sse_bytes(events: list[tuple[str, dict[str, Any]]]) -> bytes:
    """Serialize Anthropic-style (event, payload) pairs into SSE wire bytes."""
    chunks: list[str] = []
    for event_name, payload in events:
        chunks.append(f"event: {event_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n")
    return "".join(chunks).encode("utf-8")


def make_mock_gateway_client(
    *,
    upstream_handler: (
        Callable[[httpx.Request], httpx.Response]
        | Callable[[httpx.Request], Coroutine[Any, Any, httpx.Response]]
    ),
) -> httpx.AsyncClient:
    """Build an httpx.AsyncClient backed by an in-memory MockTransport."""
    return httpx.AsyncClient(transport=httpx.MockTransport(upstream_handler))
