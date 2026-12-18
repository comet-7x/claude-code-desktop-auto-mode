"""Tests for LaunchAgent plist rendering, command resolution, and log redaction."""

from __future__ import annotations

import plistlib
import subprocess
from pathlib import Path

import pytest

from claude_auto_mode.config import SidecarConfig, write_yaml_file
from claude_auto_mode.service import (
    build_launch_agent_plist,
    install_launch_agent,
    launch_agent_plist_path,
    prepare_launch_agent_spec,
    read_recent_logs,
    redact_secrets,
    resolve_engine_command,
)


def test_resolve_engine_command_and_plist(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.yaml"
    cmd = resolve_engine_command(
        engine="litellm",
        config_path=cfg_path,
        host="127.0.0.1",
        port=4000,
        litellm_bin="/opt/homebrew/bin/litellm",
    )
    assert cmd == [
        "/opt/homebrew/bin/litellm",
        "--config",
        str(cfg_path),
        "--host",
        "127.0.0.1",
        "--port",
        "4000",
    ]

    sidecar_cmd = resolve_engine_command(
        engine="sidecar",
        config_path=cfg_path,
        host="127.0.0.1",
        port=4001,
    )
    assert "serve-sidecar" in sidecar_cmd

    plist_bytes = build_launch_agent_plist(
        program_arguments=cmd,
        logs_dir=tmp_path / "logs",
        loopback_only=True,
    )
    parsed = plistlib.loads(plist_bytes)
    assert parsed["RunAtLoad"] is True
    assert parsed["KeepAlive"] is True
    assert parsed["ProgramArguments"] == cmd
    assert parsed["EnvironmentVariables"]["NO_PROXY"] == "127.0.0.1,localhost,::1"
    assert parsed["EnvironmentVariables"]["ALL_PROXY"] == ""
    assert parsed["EnvironmentVariables"]["HTTP_PROXY"] == ""

    remote_plist = plistlib.loads(
        build_launch_agent_plist(
            program_arguments=cmd,
            logs_dir=tmp_path / "logs",
            loopback_only=False,
        )
    )
    assert remote_plist["EnvironmentVariables"]["NO_PROXY"] == "127.0.0.1,localhost,::1"
    assert "ALL_PROXY" not in remote_plist["EnvironmentVariables"]


def test_redact_secrets_and_read_recent_logs(tmp_path: Path) -> None:
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    (logs_dir / "proxy.stdout.log").write_text(
        "Authorization: Bearer sk-secret-token-123\n"
        "Using key sk-proj-abcdef123456\n"
        "Normal startup message\n",
        encoding="utf-8",
    )
    lines = read_recent_logs(logs_dir=logs_dir, lines=10)["proxy.stdout.log"]
    assert len(lines) == 3
    assert "sk-secret-token-123" not in lines[0]
    assert "sk-proj-abcdef123456" not in lines[1]
    assert lines[2] == "Normal startup message"
    assert "<REDACTED>" in redact_secrets("x-api-key: supersecret")


def test_install_launch_agent_rejects_invalid_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("claude_auto_mode.service.sys.platform", "darwin")
    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text(
        "server:\n  host: 127.0.0.1\n  port: 4000\n  master_key: ''\n"
        "classifier:\n  model: gpt-4o-mini\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="MISSING_MASTER_KEY"):
        install_launch_agent(
            engine="sidecar",
            config_path=bad_cfg,
            agents_dir=tmp_path / "agents",
            logs_dir=tmp_path / "logs",
            load_now=False,
        )


def test_install_launch_agent_rolls_back_previous_plist_and_rebootstraps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("claude_auto_mode.service.sys.platform", "darwin")
    monkeypatch.setattr("claude_auto_mode.service.shutil.which", lambda _: None)

    cfg = tmp_path / "sidecar.yaml"
    write_yaml_file(
        cfg,
        SidecarConfig(master_key="sk-local-valid", classifier_model="gpt-4o-mini").to_dict(),
    )

    cfg_litellm = tmp_path / "litellm.yaml"
    write_yaml_file(
        cfg_litellm,
        {
            "model_list": [
                {
                    "model_name": "my-coding-model",
                    "litellm_params": {
                        "model": "openai/gpt-5",
                        "api_base": "http://127.0.0.1:3425/v1",
                        "api_key": "k",
                    },
                }
            ],
            "general_settings": {
                "master_key": "sk-local-valid-9999",
                "safeguards_classifier_model": "my-coding-model",
            },
        },
    )
    spec_preview = prepare_launch_agent_spec(
        engine="litellm",
        config_path=cfg_litellm,
        allow_missing_litellm_bin=True,
    )
    assert spec_preview.program_arguments[0] == "litellm"
    with pytest.raises(FileNotFoundError, match="Could not find 'litellm'"):
        prepare_launch_agent_spec(
            engine="litellm",
            config_path=cfg_litellm,
            allow_missing_litellm_bin=False,
        )

    agents_dir = tmp_path / "agents"
    plist_file = launch_agent_plist_path(agents_dir=agents_dir)
    agents_dir.mkdir(parents=True)
    previous_bytes = b"<plist>previous-valid</plist>"
    plist_file.write_bytes(previous_bytes)

    calls: list[list[str]] = []

    def fake_launchctl(args: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if args[0] == "bootstrap" and len(calls) == 2:
            return subprocess.CompletedProcess(args=args, returncode=1, stdout="", stderr="boom")
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr("claude_auto_mode.service._run_launchctl", fake_launchctl)

    with pytest.raises(RuntimeError, match="launchctl bootstrap failed"):
        install_launch_agent(
            engine="sidecar",
            config_path=cfg,
            agents_dir=agents_dir,
            logs_dir=tmp_path / "logs",
            load_now=True,
        )

    assert plist_file.read_bytes() == previous_bytes
    assert [c[0] for c in calls] == ["bootout", "bootstrap", "bootstrap"]
