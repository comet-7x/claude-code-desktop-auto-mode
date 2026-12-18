"""CLI runner tests for claude-auto-mode (cam)."""

from __future__ import annotations

import json
import plistlib
from pathlib import Path

import pytest
from typer.testing import CliRunner

from claude_auto_mode import __version__
from claude_auto_mode.cli import app

runner = CliRunner()


def test_cli_version() -> None:
    res = runner.invoke(app, ["--version"])
    assert res.exit_code == 0
    assert __version__ in res.output


def test_cli_init_and_validate_both_engines(tmp_path: Path) -> None:
    litellm_cfg = tmp_path / "litellm.yaml"
    res1 = runner.invoke(
        app,
        [
            "init",
            "--engine",
            "litellm",
            "--yes",
            "--magpie-url",
            "http://127.0.0.1:59999",
            "--magpie-key",
            "test-magpie",
            "--upstream-model",
            "gpt-5",
            "--classifier-model",
            "gpt-4o-mini",
            "--config",
            str(litellm_cfg),
        ],
    )
    assert res1.exit_code == 0
    assert litellm_cfg.exists()

    val1 = runner.invoke(app, ["validate", "--engine", "litellm", "--config", str(litellm_cfg)])
    assert val1.exit_code == 0
    assert "OK:" in val1.output

    sidecar_cfg = tmp_path / "sidecar.yaml"
    res2 = runner.invoke(
        app,
        [
            "init",
            "--engine",
            "sidecar",
            "--yes",
            "--magpie-url",
            "http://127.0.0.1:59999",
            "--magpie-key",
            "test-magpie",
            "--upstream-model",
            "gpt-5",
            "--classifier-model",
            "gpt-4o-mini",
            "--config",
            str(sidecar_cfg),
        ],
    )
    assert res2.exit_code == 0
    assert sidecar_cfg.exists()

    val2 = runner.invoke(app, ["validate", "--engine", "sidecar", "--config", str(sidecar_cfg)])
    assert val2.exit_code == 0


def test_cli_service_print_plist(tmp_path: Path) -> None:
    cfg = tmp_path / "sidecar.yaml"
    res = runner.invoke(
        app,
        ["service", "print-plist", "--engine", "sidecar", "--config", str(cfg)],
    )
    assert res.exit_code == 0
    parsed = plistlib.loads(res.stdout.encode("utf-8"))
    assert parsed["Label"] == "io.github.claude-auto-mode.proxy"


def test_cli_serve_sidecar_rejects_invalid_config(tmp_path: Path) -> None:
    cfg = tmp_path / "bad-sidecar.yaml"
    cfg.write_text(
        "server:\n  host: 127.0.0.1\n  port: 4000\n  master_key: ''\n"
        "classifier:\n  model: gpt-4o-mini\n",
        encoding="utf-8",
    )
    res = runner.invoke(app, ["serve-sidecar", "--config", str(cfg)])
    assert res.exit_code != 0
    assert "MISSING_MASTER_KEY" in res.output


def test_cli_doctor_flags_claude_desktop_3p_gateway_v1_or_3425(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "sidecar.yaml"
    runner.invoke(
        app,
        [
            "init",
            "--engine",
            "sidecar",
            "--yes",
            "--magpie-url",
            "http://127.0.0.1:59999",
            "--magpie-key",
            "test-magpie",
            "--upstream-model",
            "gpt-5",
            "--classifier-model",
            "gpt-4o-mini",
            "--config",
            str(cfg),
        ],
    )

    cfg_dir = tmp_path / "Claude-3p" / "configLibrary"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "_meta.json").write_text(json.dumps({"activeConfigId": "p1"}), encoding="utf-8")
    (cfg_dir / "p1.json").write_text(
        json.dumps({"gatewayUrl": "http://127.0.0.1:4000/v1"}), encoding="utf-8"
    )

    from claude_auto_mode.claude_inspector import ClaudeDesktop3pReport, ClaudeSettingsReport

    monkeypatch.setattr(
        "claude_auto_mode.cli.inspect_claude_code_settings",
        lambda: ClaudeSettingsReport(
            path=tmp_path / "settings.json",
            exists=False,
            server_check_override=None,
            source_location=None,
            disables_server_checks=False,
        ),
    )
    monkeypatch.setattr(
        "claude_auto_mode.cli.inspect_claude_desktop_3p",
        lambda: ClaudeDesktop3pReport(
            config_dir=cfg_dir,
            exists=True,
            active_profile_id="p1",
            active_profile_path=cfg_dir / "p1.json",
            gateway_url="http://127.0.0.1:4000/v1",
            server_checks_enabled=None,
        ),
    )

    res = runner.invoke(
        app,
        [
            "doctor",
            "--engine",
            "sidecar",
            "--config",
            str(cfg),
            "--magpie-url",
            "http://127.0.0.1:59999",
        ],
    )
    assert res.exit_code != 0
    assert "ACTION NEEDED" in res.output
    assert "/v1" in res.output
