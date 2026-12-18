"""Configuration generation, loading, and validation for LiteLLM and Sidecar engines."""

from __future__ import annotations

import os
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import yaml

from claude_auto_mode.constants import (
    CLAUDE_CLASSIFIER_HARD_TIMEOUT_SECONDS,
    DEFAULT_CLASSIFIER_TIMEOUT_SECONDS,
    DEFAULT_HOST,
    DEFAULT_LITELLM_CONFIG_PATH,
    DEFAULT_MAGPIE_BASE_URL,
    DEFAULT_MAGPIE_OPENAI_BASE_URL,
    DEFAULT_MAX_CONCURRENT_REQUESTS,
    DEFAULT_MAX_REQUEST_BODY_BYTES,
    DEFAULT_PROXY_PORT,
    DEFAULT_RATE_LIMIT_RPM,
    DEFAULT_SIDECAR_CONFIG_PATH,
    DEFAULT_TOOL_RESULT_CHAR_LIMIT,
    DEFAULT_TRANSCRIPT_CHAR_BUDGET,
    DEFAULT_TRANSCRIPT_ENTRY_CHAR_LIMIT,
)

EngineType = Literal["litellm", "sidecar"]
ClassifierProtocol = Literal["openai", "anthropic"]
UpstreamSafeguardsMode = Literal["strip", "passthrough"]
ClassifierFailMode = Literal["unavailable", "flag"]


def generate_master_key(prefix: str = "sk-local-cam") -> str:
    """Generate a high-entropy local proxy API key."""
    return f"{prefix}-{secrets.token_urlsafe(24)}"


PROXY_ENV_VARS: tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "SOCKS_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "socks_proxy",
)
LOOPBACK_NO_PROXY = "127.0.0.1,localhost,::1"


def is_loopback_host(host: str) -> bool:
    """Return True when host is an explicit loopback host."""
    return host.strip().lower() in {"127.0.0.1", "localhost", "::1"}


def is_loopback_url(url: str) -> bool:
    """Return True when url targets a loopback host (safe to bypass HTTP/SOCKS env proxies)."""
    host = (urlparse(url).hostname or "").lower()
    return is_loopback_host(host)


def detect_proxy_env_vars(environ: Mapping[str, str] | None = None) -> list[str]:
    """Return non-empty proxy variable names present in environ (never values)."""
    env = os.environ if environ is None else environ
    return [name for name in PROXY_ENV_VARS if env.get(name, "").strip()]


def has_socks_proxy_env(environ: Mapping[str, str] | None = None) -> bool:
    """Return True if any configured proxy env var uses SOCKS or ALL_PROXY/SOCKS_PROXY."""
    env = os.environ if environ is None else environ
    for name in PROXY_ENV_VARS:
        val = env.get(name, "").strip().lower()
        if not val:
            continue
        if name.lower().startswith(("socks", "all_")) or val.startswith("socks"):
            return True
    return False


def build_clean_subprocess_env(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a copy of environ with proxy vars stripped and loopback NO_PROXY set."""
    env = dict(os.environ if environ is None else environ)
    for name in PROXY_ENV_VARS:
        env.pop(name, None)
    env["NO_PROXY"] = LOOPBACK_NO_PROXY
    env["no_proxy"] = LOOPBACK_NO_PROXY
    return env


def validate_http_url(url: str, *, field_name: str) -> list[ValidationIssue]:
    """Validate that url is a syntactically valid http(s) URL with host and valid port."""
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    issues: list[ValidationIssue] = []
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_URL",
                message=f"{field_name} must be a valid http:// or https:// URL with a host.",
            )
        )
        return issues
    try:
        port = parsed.port
    except ValueError:
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_URL_PORT",
                message=f"{field_name} specifies an invalid port.",
            )
        )
        return issues
    if port is not None and not (1 <= port <= 65535):
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_URL_PORT",
                message=f"{field_name} port must be between 1 and 65535.",
            )
        )
    return issues


def mask_secret(value: str | None) -> str:
    """Mask an API key or token for safe terminal display."""
    if not value:
        return "<empty>"
    if value.startswith("os.environ/"):
        return value
    if len(value) <= 10:
        return "*" * len(value)
    return f"{value[:6]}...{value[-4:]}"


def normalize_openai_model_for_litellm(model_id: str) -> str:
    """Ensure a Magpie OpenAI-compatible model ID carries the openai/ LiteLLM prefix."""
    cleaned = model_id.strip()
    if "/" in cleaned:
        return cleaned
    return f"openai/{cleaned}"


def strip_provider_prefix(model_id: str) -> str:
    """Strip LiteLLM-style provider prefix (e.g. 'openai/gpt-4o' -> 'gpt-4o')."""
    cleaned = model_id.strip()
    if cleaned.startswith("openai/"):
        return cleaned.removeprefix("openai/")
    return cleaned


@dataclass(frozen=True, slots=True)
class ValidationIssue:
    """Single validation finding returned by config validators."""

    severity: Literal["error", "warning"]
    code: str
    message: str


@dataclass(slots=True)
class SidecarConfig:
    """Configuration for the built-in pure-Python Safeguard Sidecar Proxy."""

    host: str = DEFAULT_HOST
    port: int = DEFAULT_PROXY_PORT
    master_key: str = ""
    upstream_base_url: str = DEFAULT_MAGPIE_BASE_URL
    upstream_api_key: str = ""
    classifier_base_url: str = DEFAULT_MAGPIE_OPENAI_BASE_URL
    classifier_api_key: str = ""
    classifier_model: str = ""
    classifier_protocol: ClassifierProtocol = "openai"
    classifier_timeout_seconds: float = DEFAULT_CLASSIFIER_TIMEOUT_SECONDS
    tool_result_char_limit: int = DEFAULT_TOOL_RESULT_CHAR_LIMIT
    transcript_char_budget: int = DEFAULT_TRANSCRIPT_CHAR_BUDGET
    transcript_entry_char_limit: int = DEFAULT_TRANSCRIPT_ENTRY_CHAR_LIMIT
    upstream_safeguards_mode: UpstreamSafeguardsMode = "strip"
    fail_mode: ClassifierFailMode = "flag"
    allow_unauthenticated: bool = False
    allow_non_loopback: bool = False
    max_request_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES
    max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT_REQUESTS
    rate_limit_rpm: int = DEFAULT_RATE_LIMIT_RPM
    custom_policy_prompt: str | None = None
    model_aliases: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize configuration to a plain YAML-friendly dictionary."""
        server_dict: dict[str, Any] = {
            "host": self.host,
            "port": self.port,
            "master_key": self.master_key,
            "max_request_body_bytes": self.max_request_body_bytes,
            "max_concurrent_requests": self.max_concurrent_requests,
            "rate_limit_rpm": self.rate_limit_rpm,
        }
        if self.allow_unauthenticated:
            server_dict["allow_unauthenticated"] = True
        if self.allow_non_loopback:
            server_dict["allow_non_loopback"] = True

        data: dict[str, Any] = {
            "server": server_dict,
            "upstream": {
                "base_url": self.upstream_base_url.rstrip("/"),
                "api_key": self.upstream_api_key,
                "safeguards_mode": self.upstream_safeguards_mode,
                "model_aliases": dict(self.model_aliases),
            },
            "classifier": {
                "protocol": self.classifier_protocol,
                "base_url": self.classifier_base_url.rstrip("/"),
                "api_key": self.classifier_api_key,
                "model": self.classifier_model,
                "timeout_seconds": self.classifier_timeout_seconds,
                "tool_result_char_limit": self.tool_result_char_limit,
                "transcript_char_budget": self.transcript_char_budget,
                "transcript_entry_char_limit": self.transcript_entry_char_limit,
                "fail_mode": self.fail_mode,
            },
        }
        if self.custom_policy_prompt is not None:
            data["classifier"]["custom_policy_prompt"] = self.custom_policy_prompt
        return data

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SidecarConfig:
        """Build a SidecarConfig from a parsed YAML dictionary."""
        server = _as_dict(raw.get("server"), "server")
        upstream = _as_dict(raw.get("upstream"), "upstream")
        classifier = _as_dict(raw.get("classifier"), "classifier")

        aliases_raw = upstream.get("model_aliases") or {}
        if not isinstance(aliases_raw, dict):
            raise ValueError("'upstream.model_aliases' must be a mapping")
        aliases = {str(k): str(v) for k, v in aliases_raw.items()}

        protocol = str(classifier.get("protocol", "openai"))
        if protocol not in ("openai", "anthropic"):
            raise ValueError("classifier.protocol must be 'openai' or 'anthropic'")

        safeguards_mode = str(upstream.get("safeguards_mode", "strip"))
        if safeguards_mode not in ("strip", "passthrough"):
            raise ValueError("upstream.safeguards_mode must be 'strip' or 'passthrough'")

        fail_mode = str(classifier.get("fail_mode", "flag"))
        if fail_mode not in ("unavailable", "flag"):
            raise ValueError("classifier.fail_mode must be 'unavailable' or 'flag'")

        custom_prompt = classifier.get("custom_policy_prompt")
        return cls(
            host=str(server.get("host", DEFAULT_HOST)),
            port=int(server.get("port", DEFAULT_PROXY_PORT)),
            master_key=str(server.get("master_key", "")),
            allow_unauthenticated=bool(server.get("allow_unauthenticated", False)),
            allow_non_loopback=bool(server.get("allow_non_loopback", False)),
            max_request_body_bytes=int(
                server.get("max_request_body_bytes", DEFAULT_MAX_REQUEST_BODY_BYTES)
            ),
            max_concurrent_requests=int(
                server.get("max_concurrent_requests", DEFAULT_MAX_CONCURRENT_REQUESTS)
            ),
            rate_limit_rpm=int(server.get("rate_limit_rpm", DEFAULT_RATE_LIMIT_RPM)),
            upstream_base_url=str(upstream.get("base_url", DEFAULT_MAGPIE_BASE_URL)).rstrip("/"),
            upstream_api_key=str(upstream.get("api_key", "")),
            classifier_base_url=str(
                classifier.get("base_url", DEFAULT_MAGPIE_OPENAI_BASE_URL)
            ).rstrip("/"),
            classifier_api_key=str(classifier.get("api_key", upstream.get("api_key", ""))),
            classifier_model=strip_provider_prefix(str(classifier.get("model", ""))),
            classifier_protocol=protocol,  # type: ignore[arg-type]
            classifier_timeout_seconds=float(
                classifier.get("timeout_seconds", DEFAULT_CLASSIFIER_TIMEOUT_SECONDS)
            ),
            tool_result_char_limit=int(
                classifier.get("tool_result_char_limit", DEFAULT_TOOL_RESULT_CHAR_LIMIT)
            ),
            transcript_char_budget=int(
                classifier.get("transcript_char_budget", DEFAULT_TRANSCRIPT_CHAR_BUDGET)
            ),
            transcript_entry_char_limit=int(
                classifier.get("transcript_entry_char_limit", DEFAULT_TRANSCRIPT_ENTRY_CHAR_LIMIT)
            ),
            upstream_safeguards_mode=safeguards_mode,  # type: ignore[arg-type]
            fail_mode=fail_mode,  # type: ignore[arg-type]
            custom_policy_prompt=str(custom_prompt) if custom_prompt is not None else None,
            model_aliases=aliases,
        )


def _as_dict(value: Any, section: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"Section '{section}' must be a mapping")
    return value


def build_litellm_config(
    *,
    coding_model_name: str,
    upstream_coding_model_id: str,
    magpie_openai_base_url: str = DEFAULT_MAGPIE_OPENAI_BASE_URL,
    magpie_api_key: str = "magpie-local-key",
    master_key: str | None = None,
    classifier_model_name: str | None = None,
    upstream_classifier_model_id: str | None = None,
    tool_result_char_limit: int | None = None,
    custom_classifier_prompt: str | None = None,
) -> dict[str, Any]:
    """Build a LiteLLM Proxy configuration dictionary for Claude Desktop Auto Mode."""
    resolved_master_key = master_key or generate_master_key("sk-local-litellm")
    base_url = magpie_openai_base_url.rstrip("/")

    model_list: list[dict[str, Any]] = [
        {
            "model_name": coding_model_name,
            "litellm_params": {
                "model": normalize_openai_model_for_litellm(upstream_coding_model_id),
                "api_base": base_url,
                "api_key": magpie_api_key,
            },
        }
    ]

    effective_classifier_name = coding_model_name
    if classifier_model_name and classifier_model_name != coding_model_name:
        effective_classifier_name = classifier_model_name
        classifier_target = upstream_classifier_model_id or upstream_coding_model_id
        model_list.append(
            {
                "model_name": classifier_model_name,
                "litellm_params": {
                    "model": normalize_openai_model_for_litellm(classifier_target),
                    "api_base": base_url,
                    "api_key": magpie_api_key,
                },
            }
        )

    general_settings: dict[str, Any] = {
        "master_key": resolved_master_key,
        "safeguards_classifier_model": effective_classifier_name,
    }
    if tool_result_char_limit is not None:
        general_settings["safeguards_classifier_tool_result_char_limit"] = tool_result_char_limit
    if custom_classifier_prompt:
        general_settings["safeguards_classifier_prompt"] = custom_classifier_prompt

    return {
        "model_list": model_list,
        "general_settings": general_settings,
    }


def validate_litellm_config(raw: dict[str, Any]) -> list[ValidationIssue]:
    """Validate a LiteLLM config dict against Claude Auto Mode safeguard requirements."""
    issues: list[ValidationIssue] = []

    model_list = raw.get("model_list")
    if not isinstance(model_list, list) or not model_list:
        issues.append(
            ValidationIssue(
                severity="error",
                code="MISSING_MODEL_LIST",
                message="model_list must be a non-empty list of model entries.",
            )
        )
        return issues

    model_names: set[str] = set()
    for idx, entry in enumerate(model_list):
        if not isinstance(entry, dict):
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="INVALID_MODEL_ENTRY",
                    message=f"model_list[{idx}] must be a mapping.",
                )
            )
            continue
        name = entry.get("model_name")
        if not isinstance(name, str) or not name.strip():
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="MISSING_MODEL_NAME",
                    message=f"model_list[{idx}].model_name must be a non-empty string.",
                )
            )
        else:
            model_names.add(name)

        params = entry.get("litellm_params")
        if not isinstance(params, dict):
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="MISSING_LITELLM_PARAMS",
                    message=f"model_list[{idx}].litellm_params must be a mapping.",
                )
            )
            continue

        model_ref = params.get("model")
        raw_api_base = params.get("api_base")
        api_base = str(raw_api_base or "")
        if raw_api_base is not None:
            issues.extend(
                validate_http_url(api_base, field_name=f"model_list[{idx}].litellm_params.api_base")
            )
        if not isinstance(model_ref, str) or not model_ref.strip():
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="MISSING_UPSTREAM_MODEL",
                    message=f"model_list[{idx}].litellm_params.model is required.",
                )
            )
        else:
            if ":3425" in api_base and "/" not in model_ref:
                issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="MISSING_OPENAI_PREFIX",
                        message=(
                            f"Model '{model_ref}' targets Magpie ({api_base}) without 'openai/' "
                            "prefix; OpenAI-compatible Magpie endpoints normally require "
                            "'openai/<model_id>'."
                        ),
                    )
                )
            if isinstance(name, str) and "claude" in name.lower() and ":3425" in api_base:
                issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="CLAUDE_NAME_SKIPS_CLASSIFIER",
                        message=(
                            f"model_name '{name}' contains 'claude' while targeting Magpie "
                            f"({api_base}). LiteLLM skips safeguards_classifier_model for "
                            "models containing 'claude'; rename model_name (e.g. my-coding-model)."
                        ),
                    )
                )

    general = raw.get("general_settings")
    if not isinstance(general, dict):
        issues.append(
            ValidationIssue(
                severity="error",
                code="MISSING_GENERAL_SETTINGS",
                message="general_settings is required and must define safeguards_classifier_model.",
            )
        )
        return issues

    classifier = general.get("safeguards_classifier_model")
    if not isinstance(classifier, str) or not classifier.strip():
        issues.append(
            ValidationIssue(
                severity="error",
                code="MISSING_CLASSIFIER_MODEL",
                message=(
                    "general_settings.safeguards_classifier_model is missing. "
                    "Without it, non-Claude models return unsupported safeguard_results."
                ),
            )
        )
    elif classifier not in model_names:
        issues.append(
            ValidationIssue(
                severity="error",
                code="CLASSIFIER_MODEL_MISMATCH",
                message=(
                    f"safeguards_classifier_model '{classifier}' does not match any model_name in "
                    f"model_list ({sorted(model_names)}). LiteLLM will fall back to unsupported."
                ),
            )
        )

    master_key = general.get("master_key")
    if not isinstance(master_key, str) or not master_key.strip():
        issues.append(
            ValidationIssue(
                severity="error",
                code="MISSING_MASTER_KEY",
                message=(
                    "general_settings.master_key is required; refusing unauthenticated proxy."
                ),
            )
        )
    elif master_key == "sk-local-litellm-1234":
        issues.append(
            ValidationIssue(
                severity="warning",
                code="DEFAULT_MASTER_KEY",
                message=(
                    "Using example master_key 'sk-local-litellm-1234'; "
                    "consider rotating to a random key."
                ),
            )
        )

    return issues


def validate_sidecar_config(cfg: SidecarConfig) -> list[ValidationIssue]:
    """Validate a SidecarConfig instance."""
    issues: list[ValidationIssue] = []

    if not (1 <= cfg.port <= 65535):
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_PORT",
                message=f"server.port must be between 1 and 65535, got {cfg.port}.",
            )
        )

    issues.extend(validate_http_url(cfg.upstream_base_url, field_name="upstream.base_url"))
    issues.extend(validate_http_url(cfg.classifier_base_url, field_name="classifier.base_url"))

    if not cfg.classifier_model.strip():
        issues.append(
            ValidationIssue(
                severity="error",
                code="MISSING_CLASSIFIER_MODEL",
                message="classifier.model is required so tool calls can be evaluated.",
            )
        )

    if cfg.classifier_timeout_seconds <= 0:
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_TIMEOUT",
                message="classifier.timeout_seconds must be greater than 0.",
            )
        )
    elif cfg.classifier_timeout_seconds >= CLAUDE_CLASSIFIER_HARD_TIMEOUT_SECONDS:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="TIMEOUT_EXCEEDS_CLIENT_BUDGET",
                message=(
                    f"classifier.timeout_seconds ({cfg.classifier_timeout_seconds}s) is >= "
                    f"Claude's {CLAUDE_CLASSIFIER_HARD_TIMEOUT_SECONDS}s check timeout; "
                    "20-25s is safer."
                ),
            )
        )

    if cfg.fail_mode == "unavailable":
        issues.append(
            ValidationIssue(
                severity="warning",
                code="FAIL_OPEN_UNAVAILABLE",
                message=(
                    "classifier.fail_mode='unavailable' skips verdicts on classifier failures; "
                    "'flag' is recommended for fail-closed protection."
                ),
            )
        )

    if cfg.max_request_body_bytes <= 0:
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_BODY_LIMIT",
                message="server.max_request_body_bytes must be greater than 0.",
            )
        )

    if cfg.max_concurrent_requests <= 0:
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_CONCURRENCY_LIMIT",
                message="server.max_concurrent_requests must be greater than 0.",
            )
        )

    if cfg.rate_limit_rpm < 0:
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_RATE_LIMIT",
                message="server.rate_limit_rpm must be >= 0 (0 disables RPM limiting).",
            )
        )

    if not cfg.master_key.strip():
        issues.append(
            ValidationIssue(
                severity="warning" if cfg.allow_unauthenticated else "error",
                code="UNAUTHENTICATED_ALLOWED"
                if cfg.allow_unauthenticated
                else "MISSING_MASTER_KEY",
                message=(
                    "server.allow_unauthenticated=true permits unauthenticated local requests."
                    if cfg.allow_unauthenticated
                    else "server.master_key is required (fail-closed)."
                ),
            )
        )

    if not is_loopback_host(cfg.host):
        issues.append(
            ValidationIssue(
                severity="warning" if cfg.allow_non_loopback else "error",
                code="NON_LOOPBACK_ALLOWED" if cfg.allow_non_loopback else "NON_LOOPBACK_BIND",
                message=(
                    f"server.host is '{cfg.host}' with allow_non_loopback=true; "
                    "ensure strong master_key and firewall rules."
                    if cfg.allow_non_loopback
                    else (
                        f"server.host '{cfg.host}' is non-loopback; "
                        "refusing to bind without server.allow_non_loopback=true."
                    )
                ),
            )
        )

    return issues


def load_yaml_file(path: Path) -> dict[str, Any]:
    """Load a YAML mapping file safely from disk."""
    expanded = path.expanduser()
    content = expanded.read_text(encoding="utf-8")
    loaded = yaml.safe_load(content)
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ValueError(f"Expected YAML mapping in {expanded}, got {type(loaded).__name__}")
    return loaded


def write_yaml_file(path: Path, data: dict[str, Any], *, mode: int = 0o600) -> Path:
    """Write YAML configuration safely with restrictive file permissions."""
    expanded = path.expanduser()
    expanded.parent.mkdir(parents=True, exist_ok=True)
    rendered = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    expanded.write_text(rendered, encoding="utf-8")
    expanded.chmod(mode)
    return expanded


def default_config_path(engine: EngineType) -> Path:
    """Return the default configuration path for the selected engine."""
    if engine == "litellm":
        return DEFAULT_LITELLM_CONFIG_PATH.expanduser()
    return DEFAULT_SIDECAR_CONFIG_PATH.expanduser()


def validate_engine_config(
    engine: EngineType,
    raw: dict[str, Any],
    *,
    host_override: str | None = None,
    port_override: int | None = None,
) -> list[ValidationIssue]:
    """Validate raw config mapping for the requested engine, applying optional CLI host/port."""
    if engine == "litellm":
        issues = validate_litellm_config(raw)
        if host_override is not None and not is_loopback_host(host_override):
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="NON_LOOPBACK_BIND",
                    message=(
                        f"Host '{host_override}' is non-loopback; "
                        "refusing to expose LiteLLM proxy beyond loopback."
                    ),
                )
            )
        if port_override is not None and not (1 <= port_override <= 65535):
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="INVALID_PORT",
                    message=f"Port must be between 1 and 65535, got {port_override}.",
                )
            )
        return issues

    cfg = SidecarConfig.from_dict(raw)
    if host_override is not None:
        cfg.host = host_override
    if port_override is not None:
        cfg.port = port_override
    return validate_sidecar_config(cfg)


def litellm_config_targets_loopback_only(raw: dict[str, Any]) -> bool:
    """Return True when every model_list entry specifies a loopback api_base."""
    model_list = raw.get("model_list")
    if not isinstance(model_list, list) or not model_list:
        return False
    for entry in model_list:
        if not isinstance(entry, dict):
            return False
        params = entry.get("litellm_params")
        if not isinstance(params, dict):
            return False
        api_base = params.get("api_base")
        if not isinstance(api_base, str) or not api_base.strip():
            return False
        if not is_loopback_url(api_base):
            return False
    return True


def engine_config_targets_loopback_only(engine: EngineType, raw: dict[str, Any]) -> bool:
    """Return True when all upstream/classifier targets in raw config are loopback."""
    if engine == "litellm":
        return litellm_config_targets_loopback_only(raw)
    cfg = SidecarConfig.from_dict(raw)
    return is_loopback_url(cfg.upstream_base_url) and is_loopback_url(cfg.classifier_base_url)
