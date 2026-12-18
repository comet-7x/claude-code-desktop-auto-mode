"""Safe local inspection and non-destructive repair for Claude Code & Desktop configs."""

from __future__ import annotations

import json
import plistlib
import shutil
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from claude_auto_mode.constants import (
    CLAUDE_AUTO_MODE_SERVER_ENV_KEY,
    CLAUDE_DESKTOP_SERVER_CHECKS_KEY,
    DEFAULT_CLAUDE_3P_DIR,
    DEFAULT_CLAUDE_SETTINGS_PATH,
    MANAGED_CLAUDE_PLIST_PATH,
)

_GATEWAY_URL_KEYS = ("gatewayUrl", "gateway_url", "baseUrl", "base_url", "url", "endpoint")


@dataclass(frozen=True, slots=True)
class ClaudeSettingsReport:
    """Inspection result for ~/.claude/settings.json."""

    path: Path
    exists: bool
    server_check_override: str | None
    source_location: str | None  # "top_level" | "env" | None
    disables_server_checks: bool
    error: str | None = None


@dataclass(frozen=True, slots=True)
class ClaudeDesktop3pReport:
    """Read-only inspection result for Claude Desktop 3P configuration on macOS."""

    config_dir: Path
    exists: bool
    active_profile_id: str | None = None
    active_profile_path: Path | None = None
    gateway_url: str | None = None
    server_checks_enabled: bool | None = None
    managed_plist_present: bool = False
    managed_server_checks: bool | None = None
    parse_errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def assess_desktop_gateway_url(
    gateway_url: str | None,
    *,
    expected_proxy_url: str,
) -> tuple[bool, str | None]:
    """Verify whether Claude Desktop's configured gateway URL matches expected_proxy_url."""
    if not gateway_url:
        return (
            False,
            f"Cannot confirm gateway URL points to {expected_proxy_url} "
            "(missing or encrypted in Claude-3p profile)",
        )

    parsed = urlparse(gateway_url.strip())
    expected = urlparse(expected_proxy_url.strip())
    path = parsed.path.rstrip("/")

    if ":3425" in gateway_url or parsed.port == 3425:
        return (False, f"gateway_url={gateway_url} still points to Magpie (:3425)")
    if path.endswith("/v1"):
        return (
            False,
            f"gateway_url={gateway_url} includes '/v1' "
            f"(Claude Desktop expects {expected_proxy_url} without /v1)",
        )

    actual_host = (parsed.hostname or "").lower()
    expected_host = (expected.hostname or "").lower()
    loopback = {"127.0.0.1", "localhost", "::1"}
    hosts_match = actual_host == expected_host or (
        actual_host in loopback and expected_host in loopback
    )
    actual_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    expected_port = expected.port or (443 if expected.scheme == "https" else 80)

    if parsed.scheme != expected.scheme or not hosts_match or actual_port != expected_port:
        return (
            False,
            f"gateway_url={gateway_url} does not match expected proxy {expected_proxy_url}",
        )
    return (True, None)


def inspect_claude_code_settings(
    path: Path = DEFAULT_CLAUDE_SETTINGS_PATH,
) -> ClaudeSettingsReport:
    """Inspect ~/.claude/settings.json for CLAUDE_CODE_AUTO_MODE_SERVER overrides."""
    expanded = path.expanduser()
    if not expanded.exists():
        return ClaudeSettingsReport(
            path=expanded,
            exists=False,
            server_check_override=None,
            source_location=None,
            disables_server_checks=False,
        )

    try:
        raw = json.loads(expanded.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return ClaudeSettingsReport(
            path=expanded,
            exists=True,
            server_check_override=None,
            source_location=None,
            disables_server_checks=False,
            error=f"Failed to parse JSON: {exc}",
        )

    if not isinstance(raw, dict):
        return ClaudeSettingsReport(
            path=expanded,
            exists=True,
            server_check_override=None,
            source_location=None,
            disables_server_checks=False,
            error="settings.json root must be a JSON object.",
        )

    override_val: str | None = None
    source_loc: str | None = None
    env_block = raw.get("env")
    if isinstance(env_block, dict) and CLAUDE_AUTO_MODE_SERVER_ENV_KEY in env_block:
        override_val = str(env_block[CLAUDE_AUTO_MODE_SERVER_ENV_KEY])
        source_loc = "env"
    elif CLAUDE_AUTO_MODE_SERVER_ENV_KEY in raw:
        override_val = str(raw[CLAUDE_AUTO_MODE_SERVER_ENV_KEY])
        source_loc = "top_level"

    disables = override_val is not None and override_val.strip().lower() in {
        "0",
        "false",
        "no",
        "off",
    }
    return ClaudeSettingsReport(
        path=expanded,
        exists=True,
        server_check_override=override_val,
        source_location=source_loc,
        disables_server_checks=disables,
    )


def fix_claude_code_settings(
    path: Path = DEFAULT_CLAUDE_SETTINGS_PATH,
    *,
    action: str = "remove",
) -> Path | None:
    """Create a timestamped backup and remove or set CLAUDE_CODE_AUTO_MODE_SERVER='1'."""
    expanded = path.expanduser()
    if not expanded.exists():
        if action == "remove":
            return None
        expanded.parent.mkdir(parents=True, exist_ok=True)
        expanded.write_text(
            json.dumps({"env": {CLAUDE_AUTO_MODE_SERVER_ENV_KEY: "1"}}, indent=2) + "\n",
            encoding="utf-8",
        )
        return None

    raw = json.loads(expanded.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{expanded} must contain a JSON object.")

    stamp = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%SZ")
    backup_path = expanded.with_name(f"{expanded.name}.bak.{stamp}")
    shutil.copy2(expanded, backup_path)

    if action == "remove":
        raw.pop(CLAUDE_AUTO_MODE_SERVER_ENV_KEY, None)
        env_block = raw.get("env")
        if isinstance(env_block, dict):
            env_block.pop(CLAUDE_AUTO_MODE_SERVER_ENV_KEY, None)
            if not env_block:
                raw.pop("env", None)
    elif action == "enable":
        raw.pop(CLAUDE_AUTO_MODE_SERVER_ENV_KEY, None)
        env_block = raw.get("env")
        if not isinstance(env_block, dict):
            env_block = {}
            raw["env"] = env_block
        env_block[CLAUDE_AUTO_MODE_SERVER_ENV_KEY] = "1"
    else:
        raise ValueError(f"Unsupported action: {action!r}")

    expanded.write_text(json.dumps(raw, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return backup_path


def _find_key_recursive(obj: Any, target_keys: tuple[str, ...]) -> Any:
    if isinstance(obj, dict):
        for key in target_keys:
            if key in obj and obj[key] is not None:
                return obj[key]
        for value in obj.values():
            found = _find_key_recursive(value, target_keys)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_key_recursive(item, target_keys)
            if found is not None:
                return found
    return None


def inspect_claude_desktop_3p(
    config_dir: Path = DEFAULT_CLAUDE_3P_DIR,
    *,
    managed_plist: Path = MANAGED_CLAUDE_PLIST_PATH,
) -> ClaudeDesktop3pReport:
    """Inspect macOS Claude Desktop Third-Party Inference configuration safely (read-only)."""
    notes: list[str] = []
    parse_errors: list[str] = []
    managed_present = managed_plist.exists()
    managed_checks: bool | None = None

    if managed_present:
        try:
            with managed_plist.open("rb") as fp:
                plist_data = plistlib.load(fp)
            if isinstance(plist_data, dict) and CLAUDE_DESKTOP_SERVER_CHECKS_KEY in plist_data:
                managed_checks = bool(plist_data[CLAUDE_DESKTOP_SERVER_CHECKS_KEY])
            notes.append(
                f"Managed MDM plist detected at {managed_plist}; MDM overrides local 3P profiles."
            )
        except (OSError, plistlib.InvalidFileException) as exc:
            err = f"Managed MDM plist exists at {managed_plist} but could not be read: {exc}"
            parse_errors.append(err)
            notes.append(err)

    expanded_dir = config_dir.expanduser()
    if not expanded_dir.exists():
        return ClaudeDesktop3pReport(
            config_dir=expanded_dir,
            exists=False,
            managed_plist_present=managed_present,
            managed_server_checks=managed_checks,
            parse_errors=parse_errors,
            notes=notes,
        )

    active_id: str | None = None
    meta_path = expanded_dir / "_meta.json"
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(meta, dict):
                candidate = meta.get("activeConfigId") or meta.get("activeId") or meta.get("active")
                if isinstance(candidate, str) and candidate.strip():
                    active_id = candidate.strip()
        except (OSError, json.JSONDecodeError) as exc:
            err = f"Could not parse {meta_path.name}: {exc}"
            parse_errors.append(err)
            notes.append(err)

    profile_path: Path | None = None
    if active_id:
        candidate_path = expanded_dir / f"{active_id}.json"
        if candidate_path.exists():
            profile_path = candidate_path

    if profile_path is None:
        json_files = sorted(p for p in expanded_dir.glob("*.json") if p.name != "_meta.json")
        if json_files:
            profile_path = json_files[0]
            if len(json_files) > 1:
                notes.append(
                    f"Multiple 3P profiles found in {expanded_dir}; inspecting {profile_path.name}."
                )

    gateway_url: str | None = None
    server_checks: bool | None = None
    if profile_path is not None:
        try:
            profile = json.loads(profile_path.read_text(encoding="utf-8"))
            raw_url = _find_key_recursive(profile, _GATEWAY_URL_KEYS)
            if isinstance(raw_url, str) and raw_url.strip():
                gateway_url = raw_url.strip()
            raw_checks = _find_key_recursive(profile, (CLAUDE_DESKTOP_SERVER_CHECKS_KEY,))
            if isinstance(raw_checks, bool):
                server_checks = raw_checks
        except (OSError, json.JSONDecodeError) as exc:
            err = f"Could not read 3P profile {profile_path.name}: {exc}"
            parse_errors.append(err)
            notes.append(err)

    return ClaudeDesktop3pReport(
        config_dir=expanded_dir,
        exists=True,
        active_profile_id=active_id,
        active_profile_path=profile_path,
        gateway_url=gateway_url,
        server_checks_enabled=server_checks,
        managed_plist_present=managed_present,
        managed_server_checks=managed_checks,
        parse_errors=parse_errors,
        notes=notes,
    )
