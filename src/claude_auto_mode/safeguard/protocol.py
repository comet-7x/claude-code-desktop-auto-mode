"""Anthropic Messages API safeguard protocol helpers and SSE parser."""

from __future__ import annotations

import codecs
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from claude_auto_mode.constants import (
    SAFEGUARD_TYPE_DANGEROUS_TOOL_USE,
    SAFEGUARDS_BETA_HEADER,
)

VerdictStatus = Literal["evaluated", "unavailable", "skipped"]
VerdictOutcome = Literal["not_flagged", "flagged"]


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

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict into Anthropic safeguard_results tool_uses entry format."""
        if self.status == "evaluated":
            payload: dict[str, Any] = {
                "type": "evaluated",
                "outcome": self.outcome or "not_flagged",
            }
            if self.explanation:
                payload["explanation"] = self.explanation
            return payload
        if self.status == "skipped":
            return {"type": "skipped"}
        payload = {"type": "unavailable"}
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


@dataclass(frozen=True, slots=True)
class SafeguardRequestContext:
    """Extracted safeguard metadata from an incoming /v1/messages request."""

    enabled: bool
    permission_mode: str = "auto"
    has_beta_header: bool = False
    has_safeguards_body: bool = False
    classifier_context: dict[str, Any] = field(default_factory=dict)


def parse_beta_header(header_value: str | None) -> list[str]:
    """Split a comma-separated anthropic-beta header into trimmed tokens."""
    if not header_value:
        return []
    return [token.strip() for token in header_value.split(",") if token.strip()]


def inspect_safeguard_request(
    headers: Mapping[str, str],
    body: Mapping[str, Any],
) -> SafeguardRequestContext:
    """Determine whether an incoming /v1/messages request expects server-side safeguards."""
    beta_value = _get_header_ci(headers, "anthropic-beta")
    beta_tokens = parse_beta_header(beta_value)
    has_beta = SAFEGUARDS_BETA_HEADER in beta_tokens

    safeguards = body.get("safeguards")
    has_body = False
    permission_mode = "auto"
    sanitized_ctx: dict[str, Any] = {}

    if isinstance(safeguards, list):
        for entry in safeguards:
            if not isinstance(entry, dict):
                continue
            if entry.get("type") == SAFEGUARD_TYPE_DANGEROUS_TOOL_USE:
                has_body = True
                ctx = entry.get("classifier_context")
                if isinstance(ctx, dict):
                    for key in _ALLOWED_CLASSIFIER_CONTEXT_KEYS:
                        if key in ctx and ctx[key] is not None:
                            sanitized_ctx[key] = ctx[key]
                    if isinstance(ctx.get("permission_mode"), str):
                        permission_mode = ctx["permission_mode"]
                break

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


def build_safeguard_results(
    verdicts: list[ToolVerdict],
    *,
    status_type: Literal["available", "unavailable"] = "available",
    unavailable_reason: str | None = None,
) -> list[dict[str, Any]]:
    """Construct an Anthropic-compliant safeguard_results array."""
    if status_type == "unavailable":
        status_obj: dict[str, Any] = {"type": "unavailable"}
        if unavailable_reason:
            status_obj["reason"] = unavailable_reason
    else:
        status_obj = {
            "type": "available",
            "tool_uses": {verdict.tool_use_id: verdict.to_dict() for verdict in verdicts},
        }

    return [
        {
            "type": SAFEGUARD_TYPE_DANGEROUS_TOOL_USE,
            "status": status_obj,
        }
    ]


@dataclass(frozen=True, slots=True)
class SseFrame:
    """Parsed Server-Sent Events frame."""

    event: str | None
    data: str
    raw_lines: tuple[str, ...] = ()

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
        """Serialize frame back to SSE wire bytes."""
        lines: list[str] = []
        if self.event:
            lines.append(f"event: {self.event}")
        for data_line in self.data.splitlines() or [""]:
            lines.append(f"data: {data_line}")
        return ("\n".join(lines) + "\n\n").encode("utf-8")


@dataclass(slots=True)
class _ActiveToolBlock:
    index: int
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

    def __init__(self) -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._buffer = ""
        self._tool_blocks: dict[int, _ActiveToolBlock] = {}
        self.completed_tool_uses: list[ToolUseCall] = []
        self.saw_message_delta = False

    def finalize_pending_tool_uses(self) -> list[ToolUseCall]:
        """Close any tool_use blocks that did not receive content_block_stop yet."""
        for index in sorted(self._tool_blocks):
            block = self._tool_blocks.pop(index)
            self.completed_tool_uses.append(block.build_call())
        return self.completed_tool_uses

    def feed(self, chunk: bytes) -> list[SseFrame]:
        """Feed raw UTF-8 chunk bytes and emit any complete SSE frames."""
        text = self._decoder.decode(chunk, final=False).replace("\r\n", "\n")
        self._buffer += text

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
        tail_decoded = self._decoder.decode(b"", final=True).replace("\r\n", "\n")
        self._buffer += tail_decoded
        trailing = self._buffer.strip()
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
        data_lines: list[str] = []
        raw_lines = tuple(raw_frame.splitlines())
        for line in raw_lines:
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                event_name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
        if not data_lines and event_name is None:
            return None
        return SseFrame(event=event_name, data="\n".join(data_lines), raw_lines=raw_lines)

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
                        index=idx,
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

        elif msg_type == "message_delta":
            self.saw_message_delta = True


def inject_safeguard_results_into_message_delta(
    frame: SseFrame,
    safeguard_results: list[dict[str, Any]],
) -> SseFrame:
    """Insert safeguard_results into a message_delta SSE frame unless already present."""
    payload = frame.json_data()
    if payload is None:
        return frame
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
