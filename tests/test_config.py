"""Tests for configuration generation, loading, and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from claude_auto_mode.config import (
    LiteLLMConfigSpec,
    SidecarConfig,
    build_clean_subprocess_env,
    build_litellm_config,
    build_v1_endpoint_url,
    default_port_for_scheme,
    detect_config_engine,
    detect_proxy_env_vars,
    engine_config_targets_loopback_only,
    ensure_v1_base_url,
    format_bearer_header,
    generate_master_key,
    has_socks_proxy_env,
    is_loopback_url,
    load_yaml_file,
    mask_secret,
    normalize_openai_model_for_litellm,
    sanitize_url_for_display,
    strip_v1_suffix,
    validate_litellm_config,
    validate_sidecar_config,
    write_yaml_file,
)
from claude_auto_mode.constants import (
    CHAT_COMPLETIONS_PATH,
    EXAMPLE_LITELLM_MASTER_KEYS,
    EXAMPLE_SIDECAR_MASTER_KEYS,
    MESSAGES_PATH,
    SECURE_FILE_MODE,
)


def test_build_and_validate_litellm_config_separate_classifier() -> None:
    cfg = build_litellm_config(
        LiteLLMConfigSpec(
            coding_model_name="my-coding-model",
            upstream_coding_model_id="gpt-5",
            magpie_api_key="magpie-key",
            master_key="sk-custom-key-9999",
            classifier_model_name="fast-judge",
            upstream_classifier_model_id="gpt-4o-mini",
        )
    )
    assert len(cfg["model_list"]) == 2
    assert cfg["model_list"][0]["litellm_params"]["model"] == "openai/gpt-5"
    assert cfg["model_list"][1]["litellm_params"]["model"] == "openai/gpt-4o-mini"
    assert cfg["general_settings"]["safeguards_classifier_model"] == "fast-judge"
    assert validate_litellm_config(cfg) == []


def test_validate_litellm_detects_classifier_mismatch_and_magpie_prefix() -> None:
    raw = {
        "model_list": [
            {
                "model_name": "my-coding-model",
                "litellm_params": {
                    "model": "gpt-5",
                    "api_base": "http://127.0.0.1:3425/v1",
                    "api_key": "k",
                },
            }
        ],
        "general_settings": {
            "master_key": next(iter(sorted(EXAMPLE_LITELLM_MASTER_KEYS))),
            "safeguards_classifier_model": "typo-model-name",
        },
    }
    issues = validate_litellm_config(raw)
    codes = {i.code for i in issues}
    assert "CLASSIFIER_MODEL_MISMATCH" in codes
    assert "MISSING_OPENAI_PREFIX" in codes
    assert "DEFAULT_MASTER_KEY" in codes


def test_sidecar_config_yaml_roundtrip_and_permissions(tmp_path: Path) -> None:
    cfg = SidecarConfig(
        master_key=generate_master_key(),
        upstream_api_key="magpie-secret",
        classifier_api_key="magpie-secret",
        classifier_model="openai/gpt-4o-mini",
        model_aliases={"my-coding-model": "gpt-5"},
    )
    dest = tmp_path / "nested" / "sidecar.yaml"
    write_yaml_file(dest, cfg.to_dict())
    assert (dest.stat().st_mode & 0o777) == SECURE_FILE_MODE

    loaded = SidecarConfig.from_dict(load_yaml_file(dest))
    assert loaded.classifier_model == "gpt-4o-mini"
    assert loaded.model_aliases == {"my-coding-model": "gpt-5"}
    assert validate_sidecar_config(loaded) == []


def test_validate_litellm_rejects_empty_master_key_and_warns_claude_name() -> None:
    raw = {
        "model_list": [
            {
                "model_name": "claude-proxy",
                "litellm_params": {
                    "model": "openai/gpt-5",
                    "api_base": "http://127.0.0.1:3425/v1",
                    "api_key": "k",
                },
            }
        ],
        "general_settings": {
            "master_key": "",
            "safeguards_classifier_model": "claude-proxy",
        },
    }
    issues = validate_litellm_config(raw)
    by_code = {i.code: i.severity for i in issues}
    assert by_code["MISSING_MASTER_KEY"] == "error"
    assert by_code["CLAUDE_NAME_SKIPS_CLASSIFIER"] == "warning"


def test_validate_sidecar_enforces_fail_closed_auth_urls_and_loopback() -> None:
    cfg = SidecarConfig(
        host="0.0.0.0",
        port=4000,
        master_key="",
        upstream_base_url="http://",
        classifier_model="gpt-4o-mini",
        classifier_timeout_seconds=35.0,
        fail_mode="unavailable",
    )
    by_code = {i.code: i.severity for i in validate_sidecar_config(cfg)}
    assert by_code["TIMEOUT_EXCEEDS_CLIENT_BUDGET"] == "warning"
    assert by_code["NON_LOOPBACK_BIND"] == "error"
    assert by_code["MISSING_MASTER_KEY"] == "error"
    assert by_code["INVALID_URL"] == "error"
    assert by_code["FAIL_OPEN_UNAVAILABLE"] == "warning"


def test_helpers_mask_and_normalize() -> None:
    assert normalize_openai_model_for_litellm("kimi-k2") == "openai/kimi-k2"
    assert (
        normalize_openai_model_for_litellm("anthropic/claude-sonnet") == "anthropic/claude-sonnet"
    )
    assert mask_secret("os.environ/MAGPIE_API_KEY") == "os.environ/MAGPIE_API_KEY"
    assert mask_secret("sk-local-1234567890abcd") == "sk-l...abcd"
    assert mask_secret("12345678901") == "***********"
    assert mask_secret("") == "<empty>"
    assert is_loopback_url("http://127.0.0.1:3425") is True
    assert is_loopback_url("http://127.0.0.2:3425") is True
    assert is_loopback_url("http://[0:0:0:0:0:0:0:1]:3425") is True
    assert is_loopback_url("http://localhost:4000/v1") is True
    assert is_loopback_url("http://[::1") is False
    assert is_loopback_url("https://api.example.com/v1") is False
    assert (
        sanitize_url_for_display("https://user:secret@api.example.com:8443/v1?k=1#frag")
        == "https://api.example.com:8443"
    )
    assert sanitize_url_for_display("http://[::1") == "<invalid-url>"


def test_proxy_env_detection_and_loopback_target_inspection() -> None:
    sample_env = {
        "PATH": "/usr/bin",
        "HTTP_PROXY": "http://user:pw@127.0.0.1:7890",
        "all_proxy": "socks5://127.0.0.1:7891",
        "HTTPS_PROXY": "",
    }
    assert detect_proxy_env_vars(sample_env) == ["HTTP_PROXY", "all_proxy"]
    assert has_socks_proxy_env(sample_env) is True
    assert has_socks_proxy_env({"HTTP_PROXY": "http://127.0.0.1:7890"}) is False
    assert has_socks_proxy_env({"ALL_PROXY": "http://127.0.0.1:7890"}) is False

    cleaned = build_clean_subprocess_env(sample_env)
    assert "HTTP_PROXY" not in cleaned
    assert "all_proxy" not in cleaned
    assert cleaned["NO_PROXY"] == "127.0.0.1,localhost,::1"
    assert cleaned["no_proxy"] == "127.0.0.1,localhost,::1"

    loopback_cfg = build_litellm_config(
        LiteLLMConfigSpec(
            coding_model_name="my-coding-model",
            upstream_coding_model_id="gpt-5",
            magpie_openai_base_url="http://127.0.0.1:3425/v1",
        )
    )
    assert engine_config_targets_loopback_only("litellm", loopback_cfg) is True
    assert detect_config_engine(loopback_cfg) == "litellm"

    remote_cfg = build_litellm_config(
        LiteLLMConfigSpec(
            coding_model_name="my-coding-model",
            upstream_coding_model_id="gpt-5",
            magpie_openai_base_url="https://api.openai.com/v1",
        )
    )
    assert engine_config_targets_loopback_only("litellm", remote_cfg) is False
    assert (
        detect_config_engine(SidecarConfig(master_key="sk", classifier_model="m").to_dict())
        == "sidecar"
    )


def test_sidecar_strict_from_dict_literal_limits_and_classifier_key_isolation() -> None:
    with pytest.raises(TypeError, match="master_key"):
        SidecarConfig.from_dict({"server": {"master_key": None}, "classifier": {"model": "m"}})
    with pytest.raises(TypeError, match="allow_non_loopback"):
        SidecarConfig.from_dict(
            {
                "server": {"master_key": "sk", "allow_non_loopback": "false"},
                "classifier": {"model": "m"},
            }
        )
    with pytest.raises(TypeError, match="port"):
        SidecarConfig.from_dict(
            {"server": {"master_key": "sk", "port": True}, "classifier": {"model": "m"}}
        )
    with pytest.raises(TypeError, match="rate_limit_rpm"):
        SidecarConfig.from_dict(
            {"server": {"master_key": "sk", "rate_limit_rpm": 0.9}, "classifier": {"model": "m"}}
        )

    # Loopback classifier inherits loopback upstream api_key
    lb_loaded = SidecarConfig.from_dict(
        {
            "server": {"master_key": "sk-1"},
            "upstream": {"base_url": "http://127.0.0.1:3425", "api_key": "magpie-secret"},
            "classifier": {"base_url": "http://127.0.0.1:3425/v1", "model": "gpt-4o-mini"},
        }
    )
    assert lb_loaded.classifier_api_key == "magpie-secret"

    # Non-loopback classifier MUST NOT inherit upstream api_key
    remote_cls = SidecarConfig.from_dict(
        {
            "server": {"master_key": "sk-1"},
            "upstream": {"base_url": "http://127.0.0.1:3425", "api_key": "magpie-secret"},
            "classifier": {"base_url": "https://external.example/v1", "model": "gpt-4o-mini"},
        }
    )
    assert remote_cls.classifier_api_key == ""
    codes = {i.code for i in validate_sidecar_config(remote_cls)}
    assert "MISSING_CLASSIFIER_API_KEY" in codes

    # Invalid runtime Literal overrides and non-positive transcript limits fail validation
    bad_cfg = SidecarConfig(
        master_key="sk-1",
        classifier_model="gpt-4o-mini",
        fail_mode="allow",  # type: ignore[arg-type]
        classifier_protocol="grpc",  # type: ignore[arg-type]
        upstream_safeguards_mode="bypass",  # type: ignore[arg-type]
        transcript_char_budget=0,
        transcript_entry_char_limit=-5,
        tool_result_char_limit=0,
    )
    bad_codes = {i.code for i in validate_sidecar_config(bad_cfg)}
    assert {
        "INVALID_FAIL_MODE",
        "INVALID_CLASSIFIER_PROTOCOL",
        "INVALID_SAFEGUARDS_MODE",
        "INVALID_TRANSCRIPT_LIMIT",
    }.issubset(bad_codes)

    example_sidecar = SidecarConfig(
        master_key=next(iter(sorted(EXAMPLE_SIDECAR_MASTER_KEYS))),
        classifier_model="gpt-4o-mini",
    )
    assert "DEFAULT_MASTER_KEY" in {i.code for i in validate_sidecar_config(example_sidecar)}


def test_shared_url_and_scheme_helpers() -> None:
    assert default_port_for_scheme("https") == 443
    assert default_port_for_scheme("http") == 80
    assert default_port_for_scheme("socks5h") == 1080
    assert strip_v1_suffix("http://127.0.0.1:3425/v1/") == "http://127.0.0.1:3425"
    assert ensure_v1_base_url("http://127.0.0.1:3425/") == "http://127.0.0.1:3425/v1"
    assert (
        build_v1_endpoint_url("http://127.0.0.1:4000", MESSAGES_PATH)
        == "http://127.0.0.1:4000/v1/messages"
    )
    assert (
        build_v1_endpoint_url("http://127.0.0.1:4000/v1", MESSAGES_PATH)
        == "http://127.0.0.1:4000/v1/messages"
    )
    assert (
        build_v1_endpoint_url("http://127.0.0.1:4000/v1/messages", MESSAGES_PATH)
        == "http://127.0.0.1:4000/v1/messages"
    )
    assert (
        build_v1_endpoint_url("http://127.0.0.1:3425/v1", CHAT_COMPLETIONS_PATH)
        == "http://127.0.0.1:3425/v1/chat/completions"
    )
    assert format_bearer_header("tok-1") == "Bearer tok-1"
