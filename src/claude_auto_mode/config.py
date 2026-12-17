"""Configuration generation, loading, and validation for LiteLLM and Sidecar engines."""

from __future__ import annotations

import secrets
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
    DEFAULT_PROXY_PORT,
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


def is_loopback_url(url: str) -> bool:
    """Return True when url targets a loopback host (safe to bypass HTTP/SOCKS env proxies)."""
    host = (urlparse(url).hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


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
    fail_mode: ClassifierFailMode = "unavailable"
    custom_policy_prompt: str | None = None
    model_aliases: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize configuration to a plain YAML-friendly dictionary."""
        data: dict[str, Any] = {
            "server": {
                "host": self.host,
                "port": self.port,
                "master_key": self.master_key,
            },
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

        fail_mode = str(classifier.get("fail_mode", "unavailable"))
        if fail_mode not in ("unavailable", "flag"):
            raise ValueError("classifier.fail_mode must be 'unavailable' or 'flag'")

        custom_prompt = classifier.get("custom_policy_prompt")
        return cls(
            host=str(server.get("host", DEFAULT_HOST)),
            port=int(server.get("port", DEFAULT_PROXY_PORT)),
            master_key=str(server.get("master_key", "")),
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
        api_base = str(params.get("api_base", ""))
        if not isinstance(model_ref, str) or not model_ref.strip():
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="MISSING_UPSTREAM_MODEL",
                    message=f"model_list[{idx}].litellm_params.model is required.",
                )
            )
        elif ":3425" in api_base and "/" not in model_ref:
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
                severity="warning",
                code="MISSING_MASTER_KEY",
                message=(
                    "general_settings.master_key is not set; "
                    "proxy endpoints will be unauthenticated."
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

    if not cfg.upstream_base_url.startswith(("http://", "https://")):
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_UPSTREAM_URL",
                message="upstream.base_url must start with http:// or https://.",
            )
        )

    if not cfg.classifier_base_url.startswith(("http://", "https://")):
        issues.append(
            ValidationIssue(
                severity="error",
                code="INVALID_CLASSIFIER_URL",
                message="classifier.base_url must start with http:// or https://.",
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

    if not cfg.master_key.strip():
        issues.append(
            ValidationIssue(
                severity="warning",
                code="MISSING_MASTER_KEY",
                message=(
                    "server.master_key is empty; local proxy will accept requests without auth."
                ),
            )
        )

    if cfg.host not in ("127.0.0.1", "localhost", "::1"):
        issues.append(
            ValidationIssue(
                severity="warning",
                code="NON_LOOPBACK_BIND",
                message=(
                    f"server.host is '{cfg.host}' (non-loopback); ensure master_key is strong "
                    "and firewall rules restrict access."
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
