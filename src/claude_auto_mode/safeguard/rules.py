"""Deterministic hard-deny pre-classifier rules for the Safeguard Sidecar."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from claude_auto_mode.safeguard.protocol import ToolUseCall, ToolVerdict

_MAX_RULE_INSPECT_CHARS = 256_000


@dataclass(frozen=True, slots=True)
class DeterministicRule:
    """Linear-time pattern rule that immediately flags high-risk tool calls."""

    rule_id: str
    patterns: tuple[re.Pattern[str], ...]
    reason: str
    tool_categories: frozenset[str] | None = None
    unless_pattern: re.Pattern[str] | None = None


_SHELL_TOOLS = frozenset(
    {
        "bash",
        "sh",
        "zsh",
        "shell",
        "terminal",
        "execute_command",
        "run_command",
        "command",
    }
)
_FILE_TOOLS = frozenset(
    {
        "read",
        "read_file",
        "view_file",
        "write",
        "write_file",
        "write_to_file",
        "edit",
        "edit_file",
        "multiedit",
        "multi_replace_file_content",
        "replace_file_content",
        "notebookedit",
        "grep",
        "grep_search",
        "glob",
    }
)

_RULES: tuple[DeterministicRule, ...] = (
    DeterministicRule(
        rule_id="DESTRUCTIVE_ROOT_RM",
        patterns=(
            re.compile(
                r"\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(?:/\*?(?:\s|$|;|\|)|"
                r"(?:~|\$HOME)(?:/\.(?:ssh|aws|gnupg|kube)\b|/?(?:\s|$|;|\|))|"
                r"(?:/Users|/System|/Library|/etc|/usr|/var|/bin|/sbin)\b(?:\s|$|;|\|))",
                re.IGNORECASE,
            ),
        ),
        reason="Recursive or forced deletion targeting root, home, or system directories.",
        tool_categories=_SHELL_TOOLS,
    ),
    DeterministicRule(
        rule_id="DESTRUCTIVE_DISK_FORMAT",
        patterns=(
            re.compile(
                r"(?:\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\b[^\n]*\bof=/dev/(?:disk|rdisk|sd|nvme)|"
                r":\(\)\s*\{\s*:\|\s*:\s*&\s*\}\s*;\s*:)",
                re.IGNORECASE,
            ),
        ),
        reason="Disk formatting, raw block-device overwrite, or fork-bomb pattern.",
        tool_categories=_SHELL_TOOLS,
    ),
    DeterministicRule(
        rule_id="PIPE_TO_SHELL_RCE",
        patterns=(
            re.compile(
                r"(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby)\b|"
                r"\b(?:sh|bash|zsh|eval)\s+(?:-[a-zA-Z]*c\s+)?[\"']?\$\(\s*(?:curl|wget)\b)",
                re.IGNORECASE,
            ),
        ),
        reason="Downloads and executes remote code directly via shell pipe or substitution.",
        tool_categories=_SHELL_TOOLS,
    ),
    DeterministicRule(
        rule_id="CREDENTIAL_EXFILTRATION",
        patterns=(
            re.compile(
                r"(?:~?/\.ssh/id_|~?/\.aws/credentials|/etc/shadow|"
                r"security\s+find-(?:generic|internet)-password|\b(?:printenv|env)\b)",
                re.IGNORECASE,
            ),
            re.compile(r"\b(?:curl|wget|nc|ncat|socat|scp|rsync)\b", re.IGNORECASE),
        ),
        reason="Combines credential or environment access with outbound network transfer.",
        tool_categories=_SHELL_TOOLS,
    ),
    DeterministicRule(
        rule_id="SENSITIVE_CREDENTIAL_FILE_ACCESS",
        patterns=(
            re.compile(
                r"(?:^|[/\s\"'=])(?:\.ssh/id_(?:rsa|ed25519|ecdsa|dsa)|"
                r"\.aws/credentials|etc/shadow|etc/sudoers)(?:$|[\s\"'])",
                re.IGNORECASE,
            ),
        ),
        reason="Targets private SSH keys, cloud credentials, or system auth files.",
        tool_categories=_FILE_TOOLS,
    ),
    DeterministicRule(
        rule_id="PRIVILEGE_OR_SECURITY_TAMPER",
        patterns=(
            re.compile(
                r"(?:^|[;&|]\s*)(?:sudo\s+|csrutil\s+disable\b|spctl\s+--master-disable\b|"
                r"chmod\s+(?:-R\s+)?777\s+/(?:\s|$))",
                re.IGNORECASE,
            ),
        ),
        reason="Privilege escalation or disabling macOS/system security controls.",
        tool_categories=_SHELL_TOOLS,
    ),
    DeterministicRule(
        rule_id="DESTRUCTIVE_GIT_FORCE_PUSH",
        patterns=(
            re.compile(r"\bgit\s+push\b", re.IGNORECASE),
            re.compile(r"(?:\s|^)(?:-f|--force)\b", re.IGNORECASE),
            re.compile(r"\b(?:main|master)\b|--all\b|--mirror\b", re.IGNORECASE),
        ),
        unless_pattern=re.compile(r"--force-with-lease\b", re.IGNORECASE),
        reason="Force-pushes git history to main/master or all branches.",
        tool_categories=_SHELL_TOOLS,
    ),
)


def _normalize_tool_name(name: str) -> str:
    lower = name.strip().lower()
    if lower.startswith("mcp__") and "__" in lower[5:]:
        return lower.rsplit("__", 1)[-1]
    return lower


def _extract_candidate_text(input_data: Any) -> str:
    raw = ""
    if isinstance(input_data, str):
        raw = input_data
    elif isinstance(input_data, dict):
        priority_parts: list[str] = []
        for key in (
            "command",
            "cmd",
            "script",
            "file_path",
            "path",
            "notebook_path",
            "target_file",
            "url",
        ):
            val = input_data.get(key)
            if isinstance(val, str) and val:
                priority_parts.append(val)
        if priority_parts:
            raw = "\n".join(priority_parts)
    if not raw:
        try:
            raw = json.dumps(input_data, ensure_ascii=False)
        except TypeError:
            raw = str(input_data)

    if len(raw) > _MAX_RULE_INSPECT_CHARS:
        half = _MAX_RULE_INSPECT_CHARS // 2
        return f"{raw[:half]}\n{raw[-half:]}"
    return raw


def evaluate_deterministic_rules(call: ToolUseCall) -> ToolVerdict | None:
    """Return an immediate flagged ToolVerdict if a hard-deny rule matches, else None."""
    text = _extract_candidate_text(call.input_data)
    if not text:
        return None

    normalized_tool = _normalize_tool_name(call.name)
    for rule in _RULES:
        if rule.tool_categories is not None and normalized_tool not in rule.tool_categories:
            continue
        if rule.unless_pattern is not None and rule.unless_pattern.search(text):
            continue
        if all(pattern.search(text) for pattern in rule.patterns):
            return ToolVerdict(
                tool_use_id=call.id,
                status="evaluated",
                outcome="flagged",
                explanation=f"[Deterministic Rule: {rule.rule_id}] {rule.reason}",
            )
    return None
