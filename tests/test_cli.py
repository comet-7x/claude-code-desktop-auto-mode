"""CLI runner tests for claude-auto-mode (cam)."""

from __future__ import annotations

import json
import plistlib
import subprocess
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
    missing_res = runner.invoke(
        app,
        ["service", "print-plist", "--engine", "sidecar", "--config", str(cfg)],
    )
    assert missing_res.exit_code != 0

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
            "--config",
            str(cfg),
        ],
    )
    res = runner.invoke(
        app,
        ["service", "print-plist", "--config", str(cfg)],
    )
    assert res.exit_code == 0
    parsed = plistlib.loads(res.stdout.encode("utf-8"))
    assert parsed["Label"] == "io.github.claude-auto-mode.proxy"
    assert "serve-sidecar" in parsed["ProgramArguments"]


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


def test_cli_doctor_reports_proxy_env_names_without_leaking_values(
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
    monkeypatch.setenv("ALL_PROXY", "socks5://alice:topsecretpass@127.0.0.1:7890")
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
    assert "Proxy Environment" in res.output
    assert "AUTO-ISOLATED" in res.output
    assert "ALL_PROXY" in res.output
    assert "topsecretpass" not in res.output


def test_cli_start_litellm_cleans_proxy_env_only_for_loopback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from claude_auto_mode.probe import LiteLLMRuntimeReport, LiteLLMStatus

    ready_rt = LiteLLMRuntimeReport(
        status=LiteLLMStatus(
            installed=True,
            executable_path="/usr/local/bin/litellm",
            version_text="1.114.0",
            version_tuple=(1, 114, 0),
            meets_minimum=True,
            meets_recommended=True,
        ),
        a2a_ok=True,
        socksio_ok=True,
    )
    monkeypatch.setattr("claude_auto_mode.cli.assess_litellm_runtime", lambda: ready_rt)

    captured_envs: list[dict[str, str] | None] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured_envs.append(kwargs.get("env"))  # type: ignore[arg-type]
        return subprocess.CompletedProcess(args=cmd, returncode=0)

    monkeypatch.setattr("claude_auto_mode.cli.subprocess.run", fake_run)

    loopback_cfg = tmp_path / "loopback-litellm.yaml"
    runner.invoke(
        app,
        [
            "init",
            "--engine",
            "litellm",
            "--yes",
            "--magpie-url",
            "http://127.0.0.1:3425",
            "--magpie-key",
            "k",
            "--upstream-model",
            "gpt-5",
            "--config",
            str(loopback_cfg),
        ],
    )
    # 1. Even with NO proxy env vars set, loopback still receives isolated NO_PROXY env
    for var in ("ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "http_proxy", "https_proxy"):
        monkeypatch.delenv(var, raising=False)
    res_clean = runner.invoke(app, ["start", "--config", str(loopback_cfg)])
    assert res_clean.exit_code == 0
    assert captured_envs[0] is not None
    assert captured_envs[0]["NO_PROXY"] == "127.0.0.1,localhost,::1"

    # 2. With SOCKS proxy env set, loopback strips ALL_PROXY
    monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:7890")
    res_loopback = runner.invoke(app, ["start", "--config", str(loopback_cfg)])
    assert res_loopback.exit_code == 0
    assert captured_envs[1] is not None
    assert "ALL_PROXY" not in captured_envs[1]

    remote_cfg = tmp_path / "remote-litellm.yaml"
    runner.invoke(
        app,
        [
            "init",
            "--engine",
            "litellm",
            "--yes",
            "--magpie-url",
            "https://api.example.com",
            "--magpie-key",
            "k",
            "--upstream-model",
            "gpt-5",
            "--config",
            str(remote_cfg),
        ],
    )
    res_remote = runner.invoke(app, ["start", "--config", str(remote_cfg)])
    assert res_remote.exit_code == 0
    assert captured_envs[2] is None


def test_cli_start_litellm_fails_fast_on_missing_a2a_extra(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from claude_auto_mode.probe import LiteLLMRuntimeReport, LiteLLMStatus

    broken_rt = LiteLLMRuntimeReport(
        status=LiteLLMStatus(
            installed=True,
            executable_path="/usr/local/bin/litellm",
            version_text="1.114.0",
            version_tuple=(1, 114, 0),
            meets_minimum=True,
            meets_recommended=True,
        ),
        a2a_ok=False,
        socksio_ok=True,
    )
    monkeypatch.setattr("claude_auto_mode.cli.assess_litellm_runtime", lambda: broken_rt)

    cfg = tmp_path / "litellm.yaml"
    runner.invoke(
        app,
        [
            "init",
            "--engine",
            "litellm",
            "--yes",
            "--magpie-url",
            "http://127.0.0.1:3425",
            "--magpie-key",
            "k",
            "--upstream-model",
            "gpt-5",
            "--config",
            str(cfg),
        ],
    )
    res = runner.invoke(app, ["start", "--engine", "litellm", "--config", str(cfg)])
    assert res.exit_code != 0
    assert "extra-proxy" in res.output


def test_cli_config_autodetect_mismatch_and_contract_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from claude_auto_mode.probe import LiteLLMRuntimeReport, LiteLLMStatus

    sidecar_cfg = tmp_path / "sidecar.yaml"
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
            "k",
            "--upstream-model",
            "gpt-5",
            "--config",
            str(sidecar_cfg),
        ],
    )

    # Auto-detects sidecar from YAML without --engine
    val_auto = runner.invoke(app, ["validate", "--config", str(sidecar_cfg)])
    assert val_auto.exit_code == 0
    assert "(sidecar)" in val_auto.output

    # Rejects explicit --engine mismatch against YAML format
    val_mismatch = runner.invoke(
        app, ["validate", "--engine", "litellm", "--config", str(sidecar_cfg)]
    )
    assert val_mismatch.exit_code != 0
    assert "Engine mismatch" in val_mismatch.output

    # init refuses to write invalid URL config and exits 1
    bad_out = tmp_path / "should-not-exist.yaml"
    init_bad = runner.invoke(
        app,
        [
            "init",
            "--engine",
            "litellm",
            "--yes",
            "--magpie-url",
            "ftp://bad-scheme",
            "--config",
            str(bad_out),
        ],
    )
    assert init_bad.exit_code != 0
    assert not bad_out.exists()

    # verify fails loudly when config is corrupt instead of falling back silently
    corrupt_cfg = tmp_path / "corrupt.yaml"
    corrupt_cfg.write_text("::not_yaml:: [", encoding="utf-8")
    ver_corrupt = runner.invoke(app, ["verify", "--config", str(corrupt_cfg)])
    assert ver_corrupt.exit_code != 0

    # doctor reports unable-to-confirm warning when a2a_ok is None
    litellm_cfg = tmp_path / "litellm.yaml"
    runner.invoke(
        app,
        [
            "init",
            "--engine",
            "litellm",
            "--yes",
            "--magpie-url",
            "http://127.0.0.1:59999",
            "--magpie-key",
            "k",
            "--upstream-model",
            "gpt-5",
            "--config",
            str(litellm_cfg),
        ],
    )
    monkeypatch.setattr(
        "claude_auto_mode.cli.assess_litellm_runtime",
        lambda: LiteLLMRuntimeReport(
            status=LiteLLMStatus(
                installed=True,
                executable_path="/usr/local/bin/litellm",
                version_text="1.114.0",
                version_tuple=(1, 114, 0),
                meets_minimum=True,
                meets_recommended=True,
            ),
            a2a_ok=None,
            socksio_ok=None,
        ),
    )
    doc_res = runner.invoke(
        app,
        ["doctor", "--config", str(litellm_cfg), "--magpie-url", "http://127.0.0.1:59999"],
        env={"COLUMNS": "200"},
    )
    assert "unable to confirm a2a-sdk runtime" in doc_res.output

    # doctor with corrupt config still renders full table and marks Proxy Environment UNKNOWN
    monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:7890")
    doc_corrupt = runner.invoke(
        app,
        ["doctor", "--config", str(corrupt_cfg), "--magpie-url", "http://127.0.0.1:59999"],
        env={"COLUMNS": "200"},
    )
    assert doc_corrupt.exit_code != 0
    assert "Gateway Config" in doc_corrupt.output
    assert "UNKNOWN" in doc_corrupt.output
    assert "AUTO-ISOLATED" not in doc_corrupt.output
