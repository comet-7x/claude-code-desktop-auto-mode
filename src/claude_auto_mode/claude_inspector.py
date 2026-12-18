"""Safe local inspection and non-destructive repair for Claude Code & Desktop configs."""

from __future__ import annotations

import json
import os
import plistlib
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from claude_auto_mode.config import (
    ALLOWED_URL_SCHEMES,
    default_port_for_scheme,
    is_loopback_host,
    safe_parse_url,
    safe_url_port,
)
from claude_auto_mode.constants import (
    API_V1_PREFIX,
    CLAUDE_AUTO_MODE_SERVER_ENV_KEY,
    CLAUDE_DESKTOP_SERVER_CHECKS_KEY,
    DEFAULT_CLAUDE_3P_DIR,
    DEFAULT_CLAUDE_SETTINGS_PATH,
    DEFAULT_MAGPIE_PORT,
    MANAGED_CLAUDE_PLIST_PATH,
    SECURE_FILE_MODE,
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

    parsed = safe_parse_url(gateway_url)
    expected = safe_parse_url(expected_proxy_url)
    if parsed is None or parsed.scheme not in ALLOWED_URL_SCHEMES or not parsed.hostname:
        return (False, f"gateway_url={gateway_url!r} is not a valid HTTP(S) URL")
    if expected is None or not expected.scheme or not expected.hostname:
        return (False, f"expected_proxy_url={expected_proxy_url!r} is not a valid URL")

    path = parsed.path.rstrip("/")
    parsed_port = safe_url_port(parsed)
    expected_port = safe_url_port(expected)

    if parsed_port == DEFAULT_MAGPIE_PORT:
        return (
            False,
            f"gateway_url={gateway_url} still points to Magpie (:{DEFAULT_MAGPIE_PORT})",
        )
    if path.endswith(API_V1_PREFIX):
        return (
            False,
            f"gateway_url={gateway_url} includes '{API_V1_PREFIX}' "
            f"(Claude Desktop expects {expected_proxy_url} without {API_V1_PREFIX})",
        )

    actual_host = parsed.hostname.lower()
    expected_host = expected.hostname.lower()
    hosts_match = actual_host == expected_host or (
        is_loopback_host(actual_host) and is_loopback_host(expected_host)
    )
    resolved_actual_port = parsed_port or default_port_for_scheme(parsed.scheme)
    resolved_expected_port = expected_port or default_port_for_scheme(expected.scheme)

    if (
        parsed.scheme != expected.scheme
        or not hosts_match
        or resolved_actual_port != resolved_expected_port
    ):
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


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, SECURE_FILE_MODE)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(rendered)
        tmp_path.replace(path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def fix_claude_code_settings(
    path: Path = DEFAULT_CLAUDE_SETTINGS_PATH,
    *,
    action: str = "remove",
) -> Path | None:
    """Validate action, create a timestamped backup, and update CLAUDE_CODE_AUTO_MODE_SERVER."""
    if action not in ("remove", "enable"):
        raise ValueError(f"Unsupported action: {action!r}")

    expanded = path.expanduser()
    if not expanded.exists():
        if action == "remove":
            return None
        _atomic_write_json(expanded, {"env": {CLAUDE_AUTO_MODE_SERVER_ENV_KEY: "1"}})
        return None

    try:
        raw = json.loads(expanded.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not parse {expanded} as JSON: {exc}") from exc

    if not isinstance(raw, dict):
        raise TypeError(f"{expanded} must contain a JSON object.")

    stamp = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    backup_path = expanded.with_name(f"{expanded.name}.bak.{stamp}")
    shutil.copy2(expanded, backup_path)

    if action == "remove":
        raw.pop(CLAUDE_AUTO_MODE_SERVER_ENV_KEY, None)
        env_block = raw.get("env")
        if isinstance(env_block, dict):
            env_block.pop(CLAUDE_AUTO_MODE_SERVER_ENV_KEY, None)
            if not env_block:
                raw.pop("env", None)
    else:
        raw.pop(CLAUDE_AUTO_MODE_SERVER_ENV_KEY, None)
        env_block = raw.get("env")
        if not isinstance(env_block, dict):
            env_block = {}
            raw["env"] = env_block
        env_block[CLAUDE_AUTO_MODE_SERVER_ENV_KEY] = "1"

    _atomic_write_json(expanded, raw)
    return backup_path


def _find_key_recursive(obj: object, target_keys: tuple[str, ...]) -> object:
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


def _is_safe_profile_id(profile_id: str) -> bool:
    return (
        bool(profile_id)
        and "/" not in profile_id
        and "\\" not in profile_id
        and ".." not in profile_id
        and Path(profile_id).name == profile_id
    )


def _read_managed_plist(
    managed_plist: Path,
    notes: list[str],
    parse_errors: list[str],
) -> tuple[bool, bool | None]:
    if not managed_plist.exists():
        return False, None
    managed_checks: bool | None = None
    try:
        with managed_plist.open("rb") as fp:
            plist_data = plistlib.load(fp)
        if isinstance(plist_data, dict) and CLAUDE_DESKTOP_SERVER_CHECKS_KEY in plist_data:
            managed_checks = bool(plist_data[CLAUDE_DESKTOP_SERVER_CHECKS_KEY])
        notes.append(
            f"Managed MDM plist detected at {managed_plist}; MDM overrides local 3P profiles."
        )
    except (OSError, plistlib.InvalidFileException) as exc:
        parse_errors.append(
            f"Managed MDM plist exists at {managed_plist} but could not be read: {exc}"
        )
    return True, managed_checks


def _resolve_active_profile_id(meta_path: Path, parse_errors: list[str]) -> str | None:
    if not meta_path.exists():
        return None
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        parse_errors.append(f"Could not parse {meta_path.name}: {exc}")
        return None
    if not isinstance(meta, dict):
        return None
    candidate = meta.get("activeConfigId") or meta.get("activeId") or meta.get("active")
    if not isinstance(candidate, str) or not candidate.strip():
        return None
    cleaned_id = candidate.strip()
    if not _is_safe_profile_id(cleaned_id):
        parse_errors.append(f"Invalid active profile id {cleaned_id!r} in {meta_path.name}")
        return None
    return cleaned_id


def _select_profile_path(
    expanded_dir: Path,
    active_id: str | None,
    notes: list[str],
    parse_errors: list[str],
) -> Path | None:
    if active_id is not None:
        candidate_path = expanded_dir / f"{active_id}.json"
        if candidate_path.exists():
            return candidate_path
        parse_errors.append(f"Active 3P profile '{active_id}.json' in _meta.json was not found.")
        return None

    json_files = sorted(p for p in expanded_dir.glob("*.json") if p.name != "_meta.json")
    if not json_files:
        return None
    profile_path = json_files[0]
    if len(json_files) > 1:
        notes.append(
            f"Multiple 3P profiles found in {expanded_dir}; inspecting {profile_path.name}."
        )
    return profile_path


def _read_profile_settings(
    profile_path: Path | None,
    parse_errors: list[str],
) -> tuple[str | None, bool | None]:
    if profile_path is None:
        return None, None
    gateway_url: str | None = None
    server_checks: bool | None = None
    try:
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        raw_url = _find_key_recursive(profile, _GATEWAY_URL_KEYS)
        if isinstance(raw_url, str) and raw_url.strip():
            gateway_url = raw_url.strip()
        raw_checks = _find_key_recursive(profile, (CLAUDE_DESKTOP_SERVER_CHECKS_KEY,))
        if isinstance(raw_checks, bool):
            server_checks = raw_checks
    except (OSError, json.JSONDecodeError) as exc:
        parse_errors.append(f"Could not read 3P profile {profile_path.name}: {exc}")
    return gateway_url, server_checks


def inspect_claude_desktop_3p(
    config_dir: Path = DEFAULT_CLAUDE_3P_DIR,
    *,
    managed_plist: Path = MANAGED_CLAUDE_PLIST_PATH,
) -> ClaudeDesktop3pReport:
    """Inspect macOS Claude Desktop Third-Party Inference configuration safely (read-only)."""
    notes: list[str] = []
    parse_errors: list[str] = []
    managed_present, managed_checks = _read_managed_plist(managed_plist, notes, parse_errors)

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

    active_id = _resolve_active_profile_id(expanded_dir / "_meta.json", parse_errors)
    profile_path = _select_profile_path(expanded_dir, active_id, notes, parse_errors)
    gateway_url, server_checks = _read_profile_settings(profile_path, parse_errors)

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
