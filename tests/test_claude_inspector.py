"""Tests for Claude Code settings.json and Claude Desktop 3P inspector."""

from __future__ import annotations

import json
import plistlib
from pathlib import Path

from claude_auto_mode.claude_inspector import (
    assess_desktop_gateway_url,
    fix_claude_code_settings,
    inspect_claude_code_settings,
    inspect_claude_desktop_3p,
)


def test_inspect_and_fix_claude_code_settings(tmp_path: Path) -> None:
    settings_path = tmp_path / ".claude" / "settings.json"
    settings_path.parent.mkdir(parents=True)
    settings_path.write_text(
        json.dumps(
            {
                "theme": "dark",
                "env": {
                    "CLAUDE_CODE_AUTO_MODE_SERVER": "0",
                    "OTHER_VAR": "keep",
                },
            }
        ),
        encoding="utf-8",
    )

    report = inspect_claude_code_settings(settings_path)
    assert report.exists is True
    assert report.disables_server_checks is True
    assert report.source_location == "env"

    backup = fix_claude_code_settings(settings_path, action="remove")
    assert backup is not None
    assert backup.exists()

    reloaded = json.loads(settings_path.read_text(encoding="utf-8"))
    assert "CLAUDE_CODE_AUTO_MODE_SERVER" not in reloaded["env"]
    assert reloaded["env"]["OTHER_VAR"] == "keep"

    report_after = inspect_claude_code_settings(settings_path)
    assert report_after.disables_server_checks is False


def test_inspect_claude_desktop_3p_and_mdm(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "Claude-3p" / "configLibrary"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "_meta.json").write_text(
        json.dumps({"activeConfigId": "prof-1"}),
        encoding="utf-8",
    )
    (cfg_dir / "prof-1.json").write_text(
        json.dumps(
            {
                "name": "Local Magpie",
                "gatewayUrl": "http://127.0.0.1:3425",
                "inferenceGatewayAutoModeServerChecks": False,
                "encryptedApiKey": "DO_NOT_EXPOSE",
            }
        ),
        encoding="utf-8",
    )
    plist_file = tmp_path / "managed.plist"
    plist_file.write_bytes(plistlib.dumps({"inferenceGatewayAutoModeServerChecks": True}))

    report = inspect_claude_desktop_3p(cfg_dir, managed_plist=plist_file)
    assert report.exists is True
    assert report.active_profile_id == "prof-1"
    assert report.gateway_url == "http://127.0.0.1:3425"
    assert report.server_checks_enabled is False
    assert report.managed_plist_present is True
    assert report.managed_server_checks is True
    assert report.parse_errors == []

    assert assess_desktop_gateway_url(None, expected_proxy_url="http://127.0.0.1:4000")[0] is False
    assert (
        assess_desktop_gateway_url(
            "http://127.0.0.1:3425", expected_proxy_url="http://127.0.0.1:4000"
        )[0]
        is False
    )
    assert (
        assess_desktop_gateway_url(
            "http://127.0.0.1:4000/v1", expected_proxy_url="http://127.0.0.1:4000"
        )[0]
        is False
    )
    assert assess_desktop_gateway_url(
        "http://127.0.0.1:4000", expected_proxy_url="http://127.0.0.1:4000"
    ) == (True, None)


def test_inspect_claude_desktop_3p_records_parse_errors(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "Claude-3p" / "configLibrary"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "_meta.json").write_text("{not-json", encoding="utf-8")
    (cfg_dir / "broken.json").write_text("{also-broken", encoding="utf-8")

    report = inspect_claude_desktop_3p(cfg_dir, managed_plist=tmp_path / "absent.plist")
    assert len(report.parse_errors) == 2
