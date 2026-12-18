"""Pure-Python Safeguard Sidecar engine for Claude Desktop / Code Auto Mode."""

from __future__ import annotations

from claude_auto_mode.safeguard.classifier import SafeguardClassifier
from claude_auto_mode.safeguard.protocol import (
    SseFrame,
    SseStreamAccumulator,
    ToolUseCall,
    build_safeguard_results,
    extract_tool_uses_from_message,
    has_dangerous_tool_use_safeguard,
    has_safeguard_results,
)
from claude_auto_mode.safeguard.rules import evaluate_deterministic_rules
from claude_auto_mode.safeguard.server import create_sidecar_app, run_sidecar_server

__all__ = [
    "SafeguardClassifier",
    "SseFrame",
    "SseStreamAccumulator",
    "ToolUseCall",
    "build_safeguard_results",
    "create_sidecar_app",
    "evaluate_deterministic_rules",
    "extract_tool_uses_from_message",
    "has_dangerous_tool_use_safeguard",
    "has_safeguard_results",
    "run_sidecar_server",
]
