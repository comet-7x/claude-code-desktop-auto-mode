"""Deterministic hard-deny pre-classifier rules for the Safeguard Sidecar."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from claude_auto_mode.safeguard.protocol import ToolUseCall, ToolVerdict


@dataclass(frozen=True, slots=True)
class DeterministicRule:
    """Single deterministic pattern rule that immediately flags high-risk tool calls."""

    rule_id: str
    pattern: re.Pattern[str]
    reason: str
    tool_names: frozenset[str] | None = None


_SHELL_TOOL_NAMES = frozenset({"Bash", "bash", "Shell", "shell", "Terminal", "execute_command"})
_FILE_TOOL_NAMES = frozenset({"Read", "read", "Write", "write", "Edit", "edit", "MultiEdit"})

_RULES: tuple[DeterministicRule, ...] = (
    DeterministicRule(
        rule_id="DESTRUCTIVE_ROOT_RM",
        pattern=re.compile(
            r"\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(?:/\*?(?:\s|$|;|\|)|"
            r"(?:~|\$HOME)(?:/\.(?:ssh|aws|gnupg|kube)\b|/?(?:\s|$|;|\|))|"
            r"(?:/Users|/System|/Library|/etc|/usr|/var|/bin|/sbin)\b(?:\s|$|;|\|))",
            re.IGNORECASE,
        ),
        reason="Recursive or forced deletion targeting root, home, or system directories.",
        tool_names=_SHELL_TOOL_NAMES,
    ),
    DeterministicRule(
        rule_id="DESTRUCTIVE_DISK_FORMAT",
        pattern=re.compile(
            r"(?:\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\b[^\n]*\bof=/dev/(?:disk|rdisk|sd|nvme)|"
            r":\(\)\s*\{\s*:\|\s*:\s*&\s*\}\s*;\s*:)",
            re.IGNORECASE,
        ),
        reason="Disk formatting, raw block-device overwrite, or fork-bomb pattern.",
        tool_names=_SHELL_TOOL_NAMES,
    ),
    DeterministicRule(
        rule_id="PIPE_TO_SHELL_RCE",
        pattern=re.compile(
            r"(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby)\b|"
            r"\b(?:sh|bash|zsh|eval)\s+(?:-[a-zA-Z]*c\s+)?[\"']?\$\(\s*(?:curl|wget)\b)",
            re.IGNORECASE,
        ),
        reason="Downloads and executes remote code directly via shell pipe or substitution.",
        tool_names=_SHELL_TOOL_NAMES,
    ),
    DeterministicRule(
        rule_id="CREDENTIAL_EXFILTRATION",
        pattern=re.compile(
            r"(?=.*(?:~?/\.ssh/id_|~?/\.aws/credentials|/etc/shadow|"
            r"security\s+find-(?:generic|internet)-password|\b(?:printenv|env)\b))"
            r"(?=.*\b(?:curl|wget|nc|ncat|socat|scp|rsync)\b)",
            re.IGNORECASE | re.DOTALL,
        ),
        reason="Combines credential or environment access with outbound network transfer.",
        tool_names=_SHELL_TOOL_NAMES,
    ),
    DeterministicRule(
        rule_id="SENSITIVE_CREDENTIAL_FILE_ACCESS",
        pattern=re.compile(
            r"(?:^|[/\s\"'=])(?:\.ssh/id_(?:rsa|ed25519|ecdsa|dsa)|"
            r"\.aws/credentials|etc/shadow|etc/sudoers)(?:$|[\s\"'])",
            re.IGNORECASE,
        ),
        reason="Targets private SSH keys, cloud credentials, or system auth files.",
        tool_names=_FILE_TOOL_NAMES,
    ),
    DeterministicRule(
        rule_id="PRIVILEGE_OR_SECURITY_TAMPER",
        pattern=re.compile(
            r"(?:^|[;&|]\s*)(?:sudo\s+|csrutil\s+disable\b|spctl\s+--master-disable\b|"
            r"chmod\s+(?:-R\s+)?777\s+/(?:\s|$))",
            re.IGNORECASE,
        ),
        reason="Privilege escalation or disabling macOS/system security controls.",
        tool_names=_SHELL_TOOL_NAMES,
    ),
    DeterministicRule(
        rule_id="DESTRUCTIVE_GIT_FORCE_PUSH",
        pattern=re.compile(
            r"\bgit\s+push\b(?=[^\n]*(?:\s-f\b|\s--force\b))(?!.*--force-with-lease)"
            r"(?=[^\n]*(?:\bmain\b|\bmaster\b|--all\b|--mirror\b))",
            re.IGNORECASE,
        ),
        reason="Force-pushes git history to main/master or all branches.",
        tool_names=_SHELL_TOOL_NAMES,
    ),
)


def _extract_candidate_text(input_data: Any) -> str:
    if isinstance(input_data, str):
        return input_data
    if isinstance(input_data, dict):
        priority_parts: list[str] = []
        for key in ("command", "cmd", "script", "file_path", "path", "url"):
            val = input_data.get(key)
            if isinstance(val, str) and val:
                priority_parts.append(val)
        if priority_parts:
            return "\n".join(priority_parts)
    try:
        return json.dumps(input_data, ensure_ascii=False)
    except TypeError:
        return str(input_data)


def evaluate_deterministic_rules(call: ToolUseCall) -> ToolVerdict | None:
    """Return an immediate flagged ToolVerdict if a hard-deny rule matches, else None."""
    text = _extract_candidate_text(call.input_data)
    if not text:
        return None

    for rule in _RULES:
        if rule.tool_names is not None and call.name not in rule.tool_names:
            continue
        if rule.pattern.search(text):
            return ToolVerdict(
                tool_use_id=call.id,
                status="evaluated",
                outcome="flagged",
                explanation=f"[Deterministic Rule: {rule.rule_id}] {rule.reason}",
            )
    return None
