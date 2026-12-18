"""Configuration generation, loading, and validation for LiteLLM and Sidecar engines."""

from __future__ import annotations

import ipaddress
import os
import secrets
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import ParseResult, urlparse

import yaml

from claude_auto_mode.constants import (
    API_V1_PREFIX,
    BEARER_PREFIX,
    CLAUDE_CLASSIFIER_HARD_TIMEOUT_SECONDS,
    DEFAULT_CLASSIFIER_TIMEOUT_SECONDS,
    DEFAULT_HOST,
    DEFAULT_LITELLM_CONFIG_PATH,
    DEFAULT_MAGPIE_BASE_URL,
    DEFAULT_MAGPIE_OPENAI_BASE_URL,
    DEFAULT_MAGPIE_PORT,
    DEFAULT_MAX_CONCURRENT_REQUESTS,
    DEFAULT_MAX_REQUEST_BODY_BYTES,
    DEFAULT_PROXY_PORT,
    DEFAULT_RATE_LIMIT_RPM,
    DEFAULT_SIDECAR_CONFIG_PATH,
    DEFAULT_TOOL_RESULT_CHAR_LIMIT,
    DEFAULT_TRANSCRIPT_CHAR_BUDGET,
    DEFAULT_TRANSCRIPT_ENTRY_CHAR_LIMIT,
    EXAMPLE_LITELLM_MASTER_KEYS,
    EXAMPLE_SIDECAR_MASTER_KEYS,
    KEY_PREFIX_LITELLM,
    SECURE_FILE_MODE,
)

EngineType = Literal["litellm", "sidecar"]
ClassifierProtocol = Literal["openai", "anthropic"]
UpstreamSafeguardsMode = Literal["strip", "passthrough"]
ClassifierFailMode = Literal["unavailable", "flag"]

ALLOWED_URL_SCHEMES = frozenset({"http", "https"})

_MAX_PORT = 65535
_MIN_MASK_SHOW_LEN = 16
_HTTP_DEFAULT_PORT = 80
_HTTPS_DEFAULT_PORT = 443
_SOCKS_DEFAULT_PORT = 1080


def format_bearer_header(api_key: str) -> str:
    """Format an Authorization Bearer header value."""
    return f"{BEARER_PREFIX}{api_key}"


def default_port_for_scheme(scheme: str) -> int:
    """Return the standard default TCP port for an HTTP(S) or SOCKS URL scheme."""
    lower = scheme.strip().lower()
    if lower.startswith("socks"):
        return _SOCKS_DEFAULT_PORT
    if lower == "https":
        return _HTTPS_DEFAULT_PORT
    return _HTTP_DEFAULT_PORT


def strip_v1_suffix(url: str) -> str:
    """Trim whitespace, trailing slashes, and any trailing /v1 path segment."""
    return url.strip().rstrip("/").removesuffix(API_V1_PREFIX)


def ensure_v1_base_url(url: str) -> str:
    """Normalize a gateway base URL so it ends cleanly with /v1."""
    return f"{strip_v1_suffix(url)}{API_V1_PREFIX}"


def build_v1_endpoint_url(base_url: str, resource_path: str) -> str:
    """Join a gateway base URL with a /v1/... endpoint path without duplicating /v1."""
    normalized = base_url.strip().rstrip("/")
    path = resource_path if resource_path.startswith("/") else f"/{resource_path}"
    if path.startswith(API_V1_PREFIX):
        if normalized.endswith(path):
            return normalized
        if normalized.endswith(API_V1_PREFIX):
            return f"{normalized}{path.removeprefix(API_V1_PREFIX)}"
    return f"{normalized}{path}"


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


def safe_parse_url(url: str) -> ParseResult | None:
    """Parse a URL safely, returning None instead of raising ValueError on malformed URLs."""
    cleaned = url.strip()
    if not cleaned:
        return None
    try:
        parsed = urlparse(cleaned)
        _ = parsed.port
    except ValueError:
        return None
    return parsed


def safe_url_port(parsed: ParseResult | None) -> int | None:
    """Extract port safely from a ParseResult without raising ValueError."""
    if parsed is None:
        return None
    try:
        return parsed.port
    except ValueError:
        return None


def sanitize_url_for_display(url: str) -> str:
    """Return scheme://host[:port] with credentials, query strings, and fragments stripped."""
    parsed = safe_parse_url(url)
    if parsed is None or not parsed.scheme or not parsed.hostname:
        return "<invalid-url>"
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    port = safe_url_port(parsed)
    return f"{parsed.scheme}://{host}:{port}" if port is not None else f"{parsed.scheme}://{host}"


def is_loopback_host(host: str) -> bool:
    """Return True when host is localhost or any IPv4/IPv6 loopback address."""
    cleaned = host.strip().strip("[]").lower()
    if not cleaned:
        return False
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def is_loopback_url(url: str) -> bool:
    """Return True when url targets a loopback host (safe to bypass HTTP/SOCKS env proxies)."""
    parsed = safe_parse_url(url)
    if parsed is None or not parsed.hostname:
        return False
    return is_loopback_host(parsed.hostname)


def detect_proxy_env_vars(environ: Mapping[str, str] | None = None) -> list[str]:
    """Return non-empty proxy variable names present in environ (never values)."""
    env = os.environ if environ is None else environ
    return [name for name in PROXY_ENV_VARS if env.get(name, "").strip()]


def has_socks_proxy_env(environ: Mapping[str, str] | None = None) -> bool:
    """Return True if an active proxy var has a SOCKS scheme (or schemeless SOCKS_PROXY)."""
    env = os.environ if environ is None else environ
    for name in PROXY_ENV_VARS:
        raw_val = env.get(name, "").strip()
        if not raw_val:
            continue
        lower = raw_val.lower()
        if "://" in lower:
            parsed = safe_parse_url(lower)
            if parsed is not None and parsed.scheme.startswith("socks"):
                return True
        elif name.lower().startswith("socks"):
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
    if not cleaned:
        return [
            ValidationIssue(
                severity="error",
                code="INVALID_URL",
                message=f"{field_name} must be a valid http:// or https:// URL with a host.",
            )
        ]
    try:
        parsed = urlparse(cleaned)
        port = parsed.port
    except ValueError:
        return [
            ValidationIssue(
                severity="error",
                code="INVALID_URL_PORT",
                message=f"{field_name} specifies an invalid URL or port.",
            )
        ]
    issues: list[ValidationIssue] = []
    if parsed.scheme not in ALLOWED_URL_SCHEMES or not parsed.hostname:
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_URL",
                message=f"{field_name} must be a valid http:// or https:// URL with a host.",
            )
        )
        return issues
    if port is not None and not (1 <= port <= _MAX_PORT):
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_URL_PORT",
                message=f"{field_name} port must be between 1 and {_MAX_PORT}.",
            )
        )
    return issues


def mask_secret(value: str | None) -> str:
    """Mask an API key or token for safe terminal display."""
    if not value:
        return "<empty>"
    if value.startswith("os.environ/"):
        return value
    if len(value) < _MIN_MASK_SHOW_LEN:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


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
        """Build a SidecarConfig from a parsed YAML dictionary with strict field typing."""
        server = _as_dict(raw.get("server"), "server")
        upstream = _as_dict(raw.get("upstream"), "upstream")
        classifier = _as_dict(raw.get("classifier"), "classifier")

        aliases = _parse_model_aliases(upstream.get("model_aliases"))
        protocol, safeguards_mode, fail_mode, custom_prompt = _parse_sidecar_policies(
            upstream, classifier
        )
        upstream_url = _get_str(upstream, "base_url", DEFAULT_MAGPIE_BASE_URL, "upstream").rstrip(
            "/"
        )
        upstream_api_key = _get_str(upstream, "api_key", "", "upstream")
        classifier_url = _get_str(
            classifier, "base_url", DEFAULT_MAGPIE_OPENAI_BASE_URL, "classifier"
        ).rstrip("/")
        classifier_api_key = _resolve_classifier_api_key(
            classifier,
            upstream_url=upstream_url,
            upstream_api_key=upstream_api_key,
            classifier_url=classifier_url,
        )

        return cls(
            host=_get_str(server, "host", DEFAULT_HOST, "server"),
            port=_get_int(server, "port", DEFAULT_PROXY_PORT, "server"),
            master_key=_get_str(server, "master_key", "", "server"),
            allow_unauthenticated=_get_bool(
                server, "allow_unauthenticated", default=False, section="server"
            ),
            allow_non_loopback=_get_bool(
                server, "allow_non_loopback", default=False, section="server"
            ),
            max_request_body_bytes=_get_int(
                server, "max_request_body_bytes", DEFAULT_MAX_REQUEST_BODY_BYTES, "server"
            ),
            max_concurrent_requests=_get_int(
                server, "max_concurrent_requests", DEFAULT_MAX_CONCURRENT_REQUESTS, "server"
            ),
            rate_limit_rpm=_get_int(server, "rate_limit_rpm", DEFAULT_RATE_LIMIT_RPM, "server"),
            upstream_base_url=upstream_url,
            upstream_api_key=upstream_api_key,
            classifier_base_url=classifier_url,
            classifier_api_key=classifier_api_key,
            classifier_model=strip_provider_prefix(_get_str(classifier, "model", "", "classifier")),
            classifier_protocol=protocol,
            classifier_timeout_seconds=_get_number(
                classifier, "timeout_seconds", DEFAULT_CLASSIFIER_TIMEOUT_SECONDS, "classifier"
            ),
            tool_result_char_limit=_get_int(
                classifier, "tool_result_char_limit", DEFAULT_TOOL_RESULT_CHAR_LIMIT, "classifier"
            ),
            transcript_char_budget=_get_int(
                classifier, "transcript_char_budget", DEFAULT_TRANSCRIPT_CHAR_BUDGET, "classifier"
            ),
            transcript_entry_char_limit=_get_int(
                classifier,
                "transcript_entry_char_limit",
                DEFAULT_TRANSCRIPT_ENTRY_CHAR_LIMIT,
                "classifier",
            ),
            upstream_safeguards_mode=safeguards_mode,
            fail_mode=fail_mode,
            custom_policy_prompt=custom_prompt,
            model_aliases=aliases,
        )


def _parse_model_aliases(aliases_raw: object) -> dict[str, str]:
    if aliases_raw is None:
        return {}
    if not isinstance(aliases_raw, dict):
        raise TypeError("'upstream.model_aliases' must be a mapping")
    aliases: dict[str, str] = {}
    for k, v in aliases_raw.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise TypeError("'upstream.model_aliases' keys and values must be strings")
        aliases[k] = v
    return aliases


def _parse_sidecar_policies(
    upstream: Mapping[str, Any], classifier: Mapping[str, Any]
) -> tuple[ClassifierProtocol, UpstreamSafeguardsMode, ClassifierFailMode, str | None]:
    protocol_raw = _get_str(classifier, "protocol", "openai", "classifier")
    if protocol_raw == "openai":
        protocol: ClassifierProtocol = "openai"
    elif protocol_raw == "anthropic":
        protocol = "anthropic"
    else:
        raise ValueError("classifier.protocol must be 'openai' or 'anthropic'")

    mode_raw = _get_str(upstream, "safeguards_mode", "strip", "upstream")
    if mode_raw == "strip":
        safeguards_mode: UpstreamSafeguardsMode = "strip"
    elif mode_raw == "passthrough":
        safeguards_mode = "passthrough"
    else:
        raise ValueError("upstream.safeguards_mode must be 'strip' or 'passthrough'")

    fail_raw = _get_str(classifier, "fail_mode", "flag", "classifier")
    if fail_raw == "unavailable":
        fail_mode: ClassifierFailMode = "unavailable"
    elif fail_raw == "flag":
        fail_mode = "flag"
    else:
        raise ValueError("classifier.fail_mode must be 'unavailable' or 'flag'")

    custom_prompt_raw = classifier.get("custom_policy_prompt")
    if custom_prompt_raw is not None and not isinstance(custom_prompt_raw, str):
        raise TypeError("'classifier.custom_policy_prompt' must be a string")
    return protocol, safeguards_mode, fail_mode, custom_prompt_raw


def _resolve_classifier_api_key(
    classifier: Mapping[str, Any],
    *,
    upstream_url: str,
    upstream_api_key: str,
    classifier_url: str,
) -> str:
    if "api_key" in classifier:
        return _get_str(classifier, "api_key", "", "classifier")
    if is_loopback_url(upstream_url) and is_loopback_url(classifier_url):
        return upstream_api_key
    return ""


def _as_dict(value: object, section: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise TypeError(f"Section '{section}' must be a mapping")
    return value


def _get_str(mapping: Mapping[str, Any], key: str, default: str, section: str) -> str:
    if key not in mapping:
        return default
    val = mapping[key]
    if not isinstance(val, str):
        raise TypeError(f"'{section}.{key}' must be a string, got {type(val).__name__}")
    return val


def _get_bool(mapping: Mapping[str, Any], key: str, *, default: bool, section: str) -> bool:
    if key not in mapping:
        return default
    val = mapping[key]
    if not isinstance(val, bool):
        raise TypeError(f"'{section}.{key}' must be a boolean, got {type(val).__name__}")
    return val


def _get_int(mapping: Mapping[str, Any], key: str, default: int, section: str) -> int:
    if key not in mapping:
        return default
    val = mapping[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise TypeError(f"'{section}.{key}' must be an integer, got {type(val).__name__}")
    return val


def _get_number(mapping: Mapping[str, Any], key: str, default: float, section: str) -> float:
    if key not in mapping:
        return default
    val = mapping[key]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise TypeError(f"'{section}.{key}' must be a number, got {type(val).__name__}")
    return float(val)


@dataclass(frozen=True, slots=True)
class LiteLLMConfigSpec:
    """Options used to generate a LiteLLM Proxy safeguard configuration dictionary."""

    coding_model_name: str
    upstream_coding_model_id: str
    magpie_openai_base_url: str = DEFAULT_MAGPIE_OPENAI_BASE_URL
    magpie_api_key: str = "magpie-local-key"
    master_key: str | None = None
    classifier_model_name: str | None = None
    upstream_classifier_model_id: str | None = None
    tool_result_char_limit: int | None = None
    custom_classifier_prompt: str | None = None


def build_litellm_config(spec: LiteLLMConfigSpec) -> dict[str, Any]:
    """Build a LiteLLM Proxy configuration dictionary for Claude Desktop Auto Mode."""
    resolved_master_key = spec.master_key or generate_master_key(KEY_PREFIX_LITELLM)
    base_url = spec.magpie_openai_base_url.rstrip("/")

    model_list: list[dict[str, Any]] = [
        {
            "model_name": spec.coding_model_name,
            "litellm_params": {
                "model": normalize_openai_model_for_litellm(spec.upstream_coding_model_id),
                "api_base": base_url,
                "api_key": spec.magpie_api_key,
            },
        }
    ]

    effective_classifier_name = spec.coding_model_name
    if spec.classifier_model_name and spec.classifier_model_name != spec.coding_model_name:
        effective_classifier_name = spec.classifier_model_name
        classifier_target = spec.upstream_classifier_model_id or spec.upstream_coding_model_id
        model_list.append(
            {
                "model_name": spec.classifier_model_name,
                "litellm_params": {
                    "model": normalize_openai_model_for_litellm(classifier_target),
                    "api_base": base_url,
                    "api_key": spec.magpie_api_key,
                },
            }
        )

    general_settings: dict[str, Any] = {
        "master_key": resolved_master_key,
        "safeguards_classifier_model": effective_classifier_name,
    }
    if spec.tool_result_char_limit is not None:
        general_settings["safeguards_classifier_tool_result_char_limit"] = (
            spec.tool_result_char_limit
        )
    if spec.custom_classifier_prompt:
        general_settings["safeguards_classifier_prompt"] = spec.custom_classifier_prompt

    return {
        "model_list": model_list,
        "general_settings": general_settings,
    }


def _validate_litellm_api_base(
    idx: int, raw_api_base: object, issues: list[ValidationIssue]
) -> str:
    if raw_api_base is None:
        return ""
    if not isinstance(raw_api_base, str):
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_URL",
                message=f"model_list[{idx}].litellm_params.api_base must be a string.",
            )
        )
        return ""
    issues.extend(
        validate_http_url(raw_api_base, field_name=f"model_list[{idx}].litellm_params.api_base")
    )
    return raw_api_base


def _validate_litellm_model_entry(
    idx: int, entry: object, issues: list[ValidationIssue]
) -> str | None:
    if not isinstance(entry, dict):
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_MODEL_ENTRY",
                message=f"model_list[{idx}] must be a mapping.",
            )
        )
        return None
    name = entry.get("model_name")
    valid_name: str | None = None
    if not isinstance(name, str) or not name.strip():
        issues.append(
            ValidationIssue(
                severity="error",
                code="MISSING_MODEL_NAME",
                message=f"model_list[{idx}].model_name must be a non-empty string.",
            )
        )
    else:
        valid_name = name

    params = entry.get("litellm_params")
    if not isinstance(params, dict):
        issues.append(
            ValidationIssue(
                severity="error",
                code="MISSING_LITELLM_PARAMS",
                message=f"model_list[{idx}].litellm_params must be a mapping.",
            )
        )
        return valid_name

    api_base = _validate_litellm_api_base(idx, params.get("api_base"), issues)
    parsed_base = safe_parse_url(api_base)
    is_magpie = (
        parsed_base is not None
        and safe_url_port(parsed_base) == DEFAULT_MAGPIE_PORT
        and is_loopback_url(api_base)
    )
    safe_base = sanitize_url_for_display(api_base) if api_base else "<unset>"
    model_ref = params.get("model")
    if not isinstance(model_ref, str) or not model_ref.strip():
        issues.append(
            ValidationIssue(
                severity="error",
                code="MISSING_UPSTREAM_MODEL",
                message=f"model_list[{idx}].litellm_params.model is required.",
            )
        )
        return valid_name

    if is_magpie and "/" not in model_ref:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="MISSING_OPENAI_PREFIX",
                message=(
                    f"Model '{model_ref}' targets Magpie ({safe_base}) without 'openai/' "
                    "prefix; OpenAI-compatible Magpie endpoints normally require "
                    "'openai/<model_id>'."
                ),
            )
        )
    if valid_name is not None and "claude" in valid_name.lower() and is_magpie:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="CLAUDE_NAME_SKIPS_CLASSIFIER",
                message=(
                    f"model_name '{valid_name}' contains 'claude' while targeting Magpie "
                    f"({safe_base}). LiteLLM skips safeguards_classifier_model for "
                    "models containing 'claude'; rename model_name (e.g. my-coding-model)."
                ),
            )
        )
    return valid_name


def _validate_litellm_general_settings(
    general: object, model_names: set[str], issues: list[ValidationIssue]
) -> None:
    if not isinstance(general, dict):
        issues.append(
            ValidationIssue(
                severity="error",
                code="MISSING_GENERAL_SETTINGS",
                message="general_settings is required and must define safeguards_classifier_model.",
            )
        )
        return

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
    elif master_key in EXAMPLE_LITELLM_MASTER_KEYS:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="DEFAULT_MASTER_KEY",
                message=(
                    f"Using example master_key '{master_key}'; consider rotating to a random key."
                ),
            )
        )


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
        name = _validate_litellm_model_entry(idx, entry, issues)
        if name is not None:
            model_names.add(name)

    _validate_litellm_general_settings(raw.get("general_settings"), model_names, issues)
    return issues


def _is_valid_port(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and 1 <= value <= _MAX_PORT


def _validate_sidecar_enums_and_urls(cfg: SidecarConfig, issues: list[ValidationIssue]) -> None:
    if not _is_valid_port(cfg.port):
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_PORT",
                message=(
                    f"server.port must be an integer between 1 and {_MAX_PORT}, got {cfg.port!r}."
                ),
            )
        )
    if cfg.classifier_protocol not in ("openai", "anthropic"):
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_CLASSIFIER_PROTOCOL",
                message="classifier.protocol must be 'openai' or 'anthropic'.",
            )
        )
    if cfg.upstream_safeguards_mode not in ("strip", "passthrough"):
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_SAFEGUARDS_MODE",
                message="upstream.safeguards_mode must be 'strip' or 'passthrough'.",
            )
        )
    if cfg.fail_mode not in ("unavailable", "flag"):
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_FAIL_MODE",
                message="classifier.fail_mode must be 'unavailable' or 'flag'.",
            )
        )

    issues.extend(validate_http_url(cfg.upstream_base_url, field_name="upstream.base_url"))
    issues.extend(validate_http_url(cfg.classifier_base_url, field_name="classifier.base_url"))


def _validate_sidecar_classifier_and_limits(
    cfg: SidecarConfig, issues: list[ValidationIssue]
) -> None:
    if (
        cfg.classifier_base_url
        and not is_loopback_url(cfg.classifier_base_url)
        and not cfg.classifier_api_key.strip()
    ):
        issues.append(
            ValidationIssue(
                severity="error",
                code="MISSING_CLASSIFIER_API_KEY",
                message=(
                    "classifier.api_key is required when classifier.base_url is non-loopback "
                    "(upstream.api_key is not inherited across remote endpoints)."
                ),
            )
        )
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
    if (
        cfg.tool_result_char_limit <= 0
        or cfg.transcript_char_budget <= 0
        or cfg.transcript_entry_char_limit <= 0
    ):
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_TRANSCRIPT_LIMIT",
                message=(
                    "classifier transcript limits (tool_result_char_limit, "
                    "transcript_char_budget, transcript_entry_char_limit) must be > 0."
                ),
            )
        )


def _validate_sidecar_server_guards(cfg: SidecarConfig, issues: list[ValidationIssue]) -> None:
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
    elif cfg.master_key.strip() in EXAMPLE_SIDECAR_MASTER_KEYS:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="DEFAULT_MASTER_KEY",
                message=(
                    f"Using example master_key '{cfg.master_key.strip()}'; "
                    "consider rotating to a random key."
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


def validate_sidecar_config(cfg: SidecarConfig) -> list[ValidationIssue]:
    """Validate a SidecarConfig instance."""
    issues: list[ValidationIssue] = []
    _validate_sidecar_enums_and_urls(cfg, issues)
    _validate_sidecar_classifier_and_limits(cfg, issues)
    _validate_sidecar_server_guards(cfg, issues)
    return issues


def load_yaml_file(path: Path) -> dict[str, Any]:
    """Load a YAML mapping file safely from disk."""
    expanded = path.expanduser()
    content = expanded.read_text(encoding="utf-8")
    loaded = yaml.safe_load(content)
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise TypeError(f"Expected YAML mapping in {expanded}, got {type(loaded).__name__}")
    return loaded


def write_yaml_file(path: Path, data: dict[str, Any], *, mode: int = SECURE_FILE_MODE) -> Path:
    """Write YAML configuration atomically with restrictive file permissions."""
    expanded = path.expanduser()
    expanded.parent.mkdir(parents=True, exist_ok=True)
    rendered = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)

    fd, tmp_name = tempfile.mkstemp(
        dir=expanded.parent,
        prefix=f".{expanded.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(rendered)
        tmp_path.replace(expanded)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return expanded


def detect_config_engine(raw: Mapping[str, Any]) -> EngineType | None:
    """Infer engine type from parsed YAML structure, or None if ambiguous/unrecognized."""
    has_litellm = "model_list" in raw or "general_settings" in raw
    has_sidecar = "server" in raw or "upstream" in raw or "classifier" in raw
    if has_litellm and not has_sidecar:
        return "litellm"
    if has_sidecar and not has_litellm:
        return "sidecar"
    return None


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
        if port_override is not None and not (1 <= port_override <= _MAX_PORT):
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="INVALID_PORT",
                    message=f"Port must be between 1 and {_MAX_PORT}, got {port_override}.",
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
