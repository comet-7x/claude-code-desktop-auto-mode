"""CLI runner tests for claude-auto-mode (cam)."""

from __future__ import annotations

import plistlib
from pathlib import Path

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
