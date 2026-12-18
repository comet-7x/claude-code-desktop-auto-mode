"""Anthropic Messages API safeguard protocol helpers and SSE parser."""

from __future__ import annotations

import codecs
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from claude_auto_mode.constants import (
    DEFAULT_PERMISSION_MODE,
    SAFEGUARD_STATUS_AVAILABLE,
    SAFEGUARD_TYPE_DANGEROUS_TOOL_USE,
    SAFEGUARDS_BETA_HEADER,
    VERDICT_STATUS_EVALUATED,
    VERDICT_STATUS_UNAVAILABLE,
)

VerdictStatus = Literal["evaluated", "unavailable"]
VerdictOutcome = Literal["not_flagged", "flagged"]

DEFAULT_MAX_SSE_BUFFER_CHARS = 8 * 1024 * 1024


class SseBufferOverflowError(ValueError):
    """Raised when an SSE stream exceeds max_buffer_chars without frame boundaries."""


@dataclass(frozen=True, slots=True)
class ToolUseCall:
    """Single assistant tool_use block extracted from an Anthropic response."""

    id: str
    name: str
    input_data: Any


@dataclass(frozen=True, slots=True)
class ToolVerdict:
    """Safeguard verdict for one tool_use ID."""

    tool_use_id: str
    status: VerdictStatus
    outcome: VerdictOutcome | None = None
    explanation: str | None = None
    reason: str | None = None

    def __post_init__(self) -> None:
        if self.status == VERDICT_STATUS_EVALUATED and self.outcome is None:
            raise ValueError("Evaluated ToolVerdict requires an explicit outcome.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict into Anthropic safeguard_results tool_uses entry format."""
        if self.status == VERDICT_STATUS_EVALUATED:
            payload: dict[str, Any] = {
                "type": VERDICT_STATUS_EVALUATED,
                "outcome": self.outcome or "flagged",
            }
            if self.explanation:
                payload["explanation"] = self.explanation
            return payload
        payload = {"type": VERDICT_STATUS_UNAVAILABLE}
        if self.reason:
            payload["reason"] = self.reason
        return payload


_ALLOWED_CLASSIFIER_CONTEXT_KEYS = (
    "permission_mode",
    "platform",
    "live_cwd",
    "home_dir",
    "trusted_directories",
    "rules",
    "auto_mode",
)
_PERMISSION_MODE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CONTROL_WHITESPACE_RE = re.compile(r"[\r\n\x00-\x1f\x7f]+")
_MAX_CONTEXT_STRING_CHARS = 256
_MAX_CONTEXT_COLLECTION_ITEMS = 20
_MAX_CONTEXT_DEPTH = 3


def _sanitize_permission_mode(raw: object) -> str:
    if not isinstance(raw, str):
        return DEFAULT_PERMISSION_MODE
    cleaned = raw.strip()
    if _PERMISSION_MODE_RE.fullmatch(cleaned):
        return cleaned
    return DEFAULT_PERMISSION_MODE


def _sanitize_context_string(text: str, *, max_len: int = _MAX_CONTEXT_STRING_CHARS) -> str:
    flattened = _CONTROL_WHITESPACE_RE.sub(" ", text).strip()
    if len(flattened) > max_len:
        return flattened[:max_len] + "...[truncated]"
    return flattened


def _sanitize_context_value(value: object, *, depth: int = 0) -> object:
    if depth > _MAX_CONTEXT_DEPTH:
        return "<truncated>"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _sanitize_context_string(value)
    if isinstance(value, list):
        return [
            _sanitize_context_value(item, depth=depth + 1)
            for item in value[:_MAX_CONTEXT_COLLECTION_ITEMS]
        ]
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                continue
            clean_key = _sanitize_context_string(k, max_len=64)
            if not clean_key or v is None:
                continue
            sanitized[clean_key] = _sanitize_context_value(v, depth=depth + 1)
            if len(sanitized) >= _MAX_CONTEXT_COLLECTION_ITEMS:
                break
        return sanitized
    return _sanitize_context_string(str(value), max_len=128)


@dataclass(frozen=True, slots=True)
class SafeguardRequestContext:
    """Extracted safeguard metadata from an incoming /v1/messages request."""

    enabled: bool
    permission_mode: str = DEFAULT_PERMISSION_MODE
    has_beta_header: bool = False
    has_safeguards_body: bool = False
    classifier_context: dict[str, Any] = field(default_factory=dict)


def parse_beta_header(header_value: str | None) -> list[str]:
    """Split a comma-separated anthropic-beta header into trimmed tokens."""
    if not header_value:
        return []
    return [token.strip() for token in header_value.split(",") if token.strip()]


def _extract_classifier_context(safeguards: object) -> tuple[bool, str, dict[str, Any]]:
    if not isinstance(safeguards, list):
        return False, DEFAULT_PERMISSION_MODE, {}
    for entry in safeguards:
        if not isinstance(entry, dict) or entry.get("type") != SAFEGUARD_TYPE_DANGEROUS_TOOL_USE:
            continue
        ctx = entry.get("classifier_context")
        if not isinstance(ctx, dict):
            return True, DEFAULT_PERMISSION_MODE, {}
        sanitized = {
            key: (
                _sanitize_permission_mode(ctx[key])
                if key == "permission_mode"
                else _sanitize_context_value(ctx[key])
            )
            for key in _ALLOWED_CLASSIFIER_CONTEXT_KEYS
            if key in ctx and ctx[key] is not None
        }
        return True, _sanitize_permission_mode(ctx.get("permission_mode")), sanitized
    return False, DEFAULT_PERMISSION_MODE, {}


def inspect_safeguard_request(
    headers: Mapping[str, str],
    body: Mapping[str, Any],
) -> SafeguardRequestContext:
    """Determine whether an incoming /v1/messages request expects server-side safeguards."""
    beta_value = _get_header_ci(headers, "anthropic-beta")
    has_beta = SAFEGUARDS_BETA_HEADER in parse_beta_header(beta_value)
    has_body, permission_mode, sanitized_ctx = _extract_classifier_context(body.get("safeguards"))

    return SafeguardRequestContext(
        enabled=has_beta or has_body,
        permission_mode=permission_mode,
        has_beta_header=has_beta,
        has_safeguards_body=has_body,
        classifier_context=sanitized_ctx,
    )


def has_dangerous_tool_use_safeguard(
    headers: Mapping[str, str],
    body: Mapping[str, Any],
) -> bool:
    """Return True if the request asks for dangerous_tool_use server-side evaluation."""
    return inspect_safeguard_request(headers, body).enabled


def strip_safeguards_for_upstream(
    headers: Mapping[str, str],
    body: dict[str, Any],
) -> tuple[dict[str, str], dict[str, Any]]:
    """Return copies of headers and body without dangerous_tool_use safeguard fields."""
    cleaned_headers = dict(headers)
    beta_key = _find_header_key_ci(cleaned_headers, "anthropic-beta")
    if beta_key is not None:
        remaining = [
            token
            for token in parse_beta_header(cleaned_headers[beta_key])
            if token != SAFEGUARDS_BETA_HEADER
        ]
        if remaining:
            cleaned_headers[beta_key] = ",".join(remaining)
        else:
            del cleaned_headers[beta_key]

    cleaned_body = dict(body)
    cleaned_body.pop("safeguards", None)
    return cleaned_headers, cleaned_body


def extract_tool_uses_from_message(message: Mapping[str, Any]) -> list[ToolUseCall]:
    """Extract tool_use blocks from a non-streaming Anthropic Messages response."""
    content = message.get("content")
    if not isinstance(content, list):
        return []

    calls: list[ToolUseCall] = []
    for block in content:
        if not isinstance(block, dict):
            continue
        if block.get("type") != "tool_use":
            continue
        tool_id = block.get("id")
        tool_name = block.get("name")
        if isinstance(tool_id, str) and tool_id and isinstance(tool_name, str) and tool_name:
            calls.append(
                ToolUseCall(
                    id=tool_id,
                    name=tool_name,
                    input_data=block.get("input", {}),
                )
            )
    return calls


def has_safeguard_results(payload: Mapping[str, Any]) -> bool:
    """Return True if a response or message_delta object already carries safeguard_results."""
    if isinstance(payload.get("safeguard_results"), list):
        return True
    delta = payload.get("delta")
    return isinstance(delta, Mapping) and isinstance(delta.get("safeguard_results"), list)


def build_safeguard_results(verdicts: list[ToolVerdict]) -> list[dict[str, Any]]:
    """Construct an Anthropic-compliant safeguard_results array."""
    return [
        {
            "type": SAFEGUARD_TYPE_DANGEROUS_TOOL_USE,
            "status": {
                "type": SAFEGUARD_STATUS_AVAILABLE,
                "tool_uses": {verdict.tool_use_id: verdict.to_dict() for verdict in verdicts},
            },
        }
    ]


@dataclass(frozen=True, slots=True)
class SseFrame:
    """Parsed Server-Sent Events frame."""

    event: str | None
    data: str
    id: str | None = None
    retry: str | None = None
    comments: tuple[str, ...] = ()

    def json_data(self) -> dict[str, Any] | None:
        """Decode frame data as JSON dictionary when valid."""
        if not self.data or self.data == "[DONE]":
            return None
        try:
            parsed = json.loads(self.data)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None

    def encode(self) -> bytes:
        """Serialize frame back to SSE wire bytes without splitting on U+2028/U+2029."""
        lines: list[str] = list(self.comments)
        if self.id is not None:
            lines.append(f"id: {self.id}")
        if self.retry is not None:
            lines.append(f"retry: {self.retry}")
        if self.event:
            lines.append(f"event: {self.event}")
        if self.data or (self.event is None and self.id is None and self.retry is None):
            for data_line in self.data.split("\n"):
                lines.append(f"data: {data_line}")
        return ("\n".join(lines) + "\n\n").encode("utf-8")


@dataclass(slots=True)
class _ActiveToolBlock:
    id: str
    name: str
    partial_json_chunks: list[str] = field(default_factory=list)
    initial_input: Any = None

    def build_call(self) -> ToolUseCall:
        raw_joined = "".join(self.partial_json_chunks).strip()
        if raw_joined:
            try:
                parsed_input: Any = json.loads(raw_joined)
            except json.JSONDecodeError:
                parsed_input = {"_raw_partial_json": raw_joined}
        elif self.initial_input is not None:
            parsed_input = self.initial_input
        else:
            parsed_input = {}
        return ToolUseCall(id=self.id, name=self.name, input_data=parsed_input)


class SseStreamAccumulator:
    """Incremental SSE frame decoder that also collects streamed tool_use blocks."""

    def __init__(self, *, max_buffer_chars: int = DEFAULT_MAX_SSE_BUFFER_CHARS) -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._buffer = ""
        self._pending_cr = False
        self._max_buffer_chars = max_buffer_chars
        self._tool_blocks: dict[int, _ActiveToolBlock] = {}
        self.completed_tool_uses: list[ToolUseCall] = []

    def finalize_pending_tool_uses(self) -> list[ToolUseCall]:
        """Close any tool_use blocks that did not receive content_block_stop yet."""
        for index in sorted(self._tool_blocks):
            block = self._tool_blocks.pop(index)
            self.completed_tool_uses.append(block.build_call())
        return self.completed_tool_uses

    def _normalize_newlines(self, text: str, *, final: bool) -> str:
        if self._pending_cr:
            text = "\r" + text
            self._pending_cr = False
        if not final and text.endswith("\r"):
            # Hold trailing CR across chunk boundary so split CRLF pairs normalize cleanly.
            self._pending_cr = True
            text = text[:-1]
        return text.replace("\r\n", "\n").replace("\r", "\n")

    def feed(self, chunk: bytes) -> list[SseFrame]:
        """Feed raw UTF-8 chunk bytes and emit any complete SSE frames."""
        decoded = self._decoder.decode(chunk, final=False)
        self._buffer += self._normalize_newlines(decoded, final=False)
        if len(self._buffer) > self._max_buffer_chars:
            raise SseBufferOverflowError(
                f"SSE buffer exceeded max_buffer_chars={self._max_buffer_chars}"
            )

        frames: list[SseFrame] = []
        while "\n\n" in self._buffer:
            raw_frame, self._buffer = self._buffer.split("\n\n", 1)
            frame = self._parse_raw_frame(raw_frame)
            if frame is not None:
                self._observe_frame(frame)
                frames.append(frame)
        return frames

    def flush(self) -> list[SseFrame]:
        """Flush any trailing incomplete-delimited SSE frame at EOF."""
        frames: list[SseFrame] = []
        tail_decoded = self._decoder.decode(b"", final=True)
        self._buffer += self._normalize_newlines(tail_decoded, final=True)
        if len(self._buffer) > self._max_buffer_chars:
            raise SseBufferOverflowError(
                f"SSE buffer exceeded max_buffer_chars={self._max_buffer_chars}"
            )

        while "\n\n" in self._buffer:
            raw_frame, self._buffer = self._buffer.split("\n\n", 1)
            frame = self._parse_raw_frame(raw_frame)
            if frame is not None:
                self._observe_frame(frame)
                frames.append(frame)

        trailing = self._buffer.strip("\n")
        self._buffer = ""
        if trailing:
            frame = self._parse_raw_frame(trailing)
            if frame is not None:
                self._observe_frame(frame)
                frames.append(frame)
        self.finalize_pending_tool_uses()
        return frames

    def _parse_raw_frame(self, raw_frame: str) -> SseFrame | None:
        if not raw_frame.strip():
            return None
        event_name: str | None = None
        frame_id: str | None = None
        retry_val: str | None = None
        data_lines: list[str] = []
        comments: list[str] = []
        for line in raw_frame.split("\n"):
            if line.startswith(":"):
                comments.append(line)
            elif line.startswith("event:"):
                event_name = line[6:].lstrip(" ")
            elif line.startswith("data:"):
                data_lines.append(line[5:].lstrip(" "))
            elif line.startswith("id:"):
                frame_id = line[3:].lstrip(" ")
            elif line.startswith("retry:"):
                retry_val = line[6:].lstrip(" ")
        if not data_lines and event_name is None and frame_id is None and retry_val is None:
            if comments:
                return SseFrame(event=None, data="", comments=tuple(comments))
            return None
        return SseFrame(
            event=event_name,
            data="\n".join(data_lines),
            id=frame_id,
            retry=retry_val,
            comments=tuple(comments),
        )

    def _observe_frame(self, frame: SseFrame) -> None:
        payload = frame.json_data()
        if payload is None:
            return
        msg_type = payload.get("type") or frame.event

        if msg_type == "content_block_start":
            idx = payload.get("index")
            block = payload.get("content_block")
            if isinstance(idx, int) and isinstance(block, dict) and block.get("type") == "tool_use":
                tool_id = block.get("id")
                tool_name = block.get("name")
                if isinstance(tool_id, str) and isinstance(tool_name, str):
                    self._tool_blocks[idx] = _ActiveToolBlock(
                        id=tool_id,
                        name=tool_name,
                        initial_input=block.get("input"),
                    )

        elif msg_type == "content_block_delta":
            idx = payload.get("index")
            delta = payload.get("delta")
            if (
                isinstance(idx, int)
                and idx in self._tool_blocks
                and isinstance(delta, dict)
                and delta.get("type") == "input_json_delta"
            ):
                partial = delta.get("partial_json")
                if isinstance(partial, str):
                    self._tool_blocks[idx].partial_json_chunks.append(partial)

        elif msg_type == "content_block_stop":
            idx = payload.get("index")
            if isinstance(idx, int) and idx in self._tool_blocks:
                block = self._tool_blocks.pop(idx)
                self.completed_tool_uses.append(block.build_call())


def inject_safeguard_results_into_message_delta(
    frame: SseFrame,
    safeguard_results: list[dict[str, Any]],
) -> SseFrame | None:
    """Insert safeguard_results into a message_delta frame; return None if frame is non-JSON."""
    payload = frame.json_data()
    if payload is None:
        return None
    if has_safeguard_results(payload):
        return frame

    updated = dict(payload)
    delta = updated.get("delta")
    delta_copy = dict(delta) if isinstance(delta, dict) else {}
    delta_copy["safeguard_results"] = safeguard_results
    updated["delta"] = delta_copy

    return SseFrame(
        event=frame.event or "message_delta",
        data=json.dumps(updated, ensure_ascii=False),
        id=frame.id,
        retry=frame.retry,
        comments=frame.comments,
    )


def build_synthetic_message_delta_frame(
    safeguard_results: list[dict[str, Any]],
    *,
    stop_reason: str = "end_turn",
) -> SseFrame:
    """Build a fallback message_delta SSE frame if upstream omitted one."""
    payload = {
        "type": "message_delta",
        "delta": {
            "stop_reason": stop_reason,
            "stop_sequence": None,
            "safeguard_results": safeguard_results,
        },
        "usage": {"output_tokens": 0},
    }
    return SseFrame(
        event="message_delta",
        data=json.dumps(payload, ensure_ascii=False),
    )


def _get_header_ci(headers: Mapping[str, str], target: str) -> str | None:
    target_lower = target.lower()
    for key, value in headers.items():
        if key.lower() == target_lower:
            return value
    return None


def _find_header_key_ci(headers: Mapping[str, str], target: str) -> str | None:
    target_lower = target.lower()
    for key in headers:
        if key.lower() == target_lower:
            return key
    return None
