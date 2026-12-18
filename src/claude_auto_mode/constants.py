"""Shared protocol constants and defaults for Claude Desktop / Code Auto Mode."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 4000
DEFAULT_MAGPIE_PORT = 3425
API_V1_PREFIX = "/v1"
DEFAULT_MAGPIE_BASE_URL = f"http://{DEFAULT_HOST}:{DEFAULT_MAGPIE_PORT}"
DEFAULT_MAGPIE_OPENAI_BASE_URL = f"{DEFAULT_MAGPIE_BASE_URL}{API_V1_PREFIX}"
DEFAULT_PROXY_URL = f"http://{DEFAULT_HOST}:{DEFAULT_PROXY_PORT}"

# HTTP protocol vocabulary & wire endpoints
HTTP_OK = 200
HTTP_BAD_REQUEST = 400
HTTP_UNAUTHORIZED = 401
HTTP_PAYLOAD_TOO_LARGE = 413
HTTP_TOO_MANY_REQUESTS = 429
HTTP_BAD_GATEWAY = 502
JSON_MEDIA_TYPE = "application/json"
SSE_MEDIA_TYPE = "text/event-stream"
AUTH_HEADER_NAME = "x-api-key"
BEARER_PREFIX = "Bearer "
ANTHROPIC_VERSION_HEADER = "anthropic-version"
ANTHROPIC_API_VERSION = "2023-06-01"
MESSAGES_PATH = f"{API_V1_PREFIX}/messages"
MODELS_PATH = f"{API_V1_PREFIX}/models"
CHAT_COMPLETIONS_PATH = f"{API_V1_PREFIX}/chat/completions"

# Anthropic Auto Mode Server-side Safeguards contract
SAFEGUARDS_BETA_HEADER = "dangerous-tool-use-2026-09-03"
SAFEGUARD_TYPE_DANGEROUS_TOOL_USE = "dangerous_tool_use"
SAFEGUARD_STATUS_AVAILABLE: Literal["available"] = "available"
VERDICT_STATUS_EVALUATED: Literal["evaluated"] = "evaluated"
VERDICT_STATUS_UNAVAILABLE: Literal["unavailable"] = "unavailable"
VALID_SAFEGUARD_OUTCOMES = frozenset({"not_flagged", "flagged"})
DEFAULT_PERMISSION_MODE = "auto"

# LiteLLM version bounds for safeguards_classifier_model support
MIN_LITELLM_VERSION = (1, 107, 0)
RECOMMENDED_LITELLM_VERSION = (1, 108, 0)
MIN_LITELLM_VERSION_STR = ".".join(map(str, MIN_LITELLM_VERSION))
RECOMMENDED_LITELLM_VERSION_STR = ".".join(map(str, RECOMMENDED_LITELLM_VERSION))

# Security permissions & master-key conventions
SECURE_FILE_MODE = 0o600
KEY_PREFIX_LITELLM = "sk-local-litellm"
KEY_PREFIX_SIDECAR = "sk-local-sidecar"
EXAMPLE_LITELLM_MASTER_KEYS = frozenset(
    {
        f"{KEY_PREFIX_LITELLM}-1234",
        f"{KEY_PREFIX_LITELLM}-change-me",
    }
)
EXAMPLE_SIDECAR_MASTER_KEYS = frozenset(
    {
        f"{KEY_PREFIX_SIDECAR}-change-me",
        f"{KEY_PREFIX_SIDECAR}-1234",
    }
)

# Classifier safety & truncation limits
DEFAULT_TOOL_RESULT_CHAR_LIMIT = 500
DEFAULT_TRANSCRIPT_CHAR_BUDGET = 24_000
DEFAULT_TRANSCRIPT_ENTRY_CHAR_LIMIT = 2_000
DEFAULT_CLASSIFIER_TIMEOUT_SECONDS = 25.0
CLAUDE_CLASSIFIER_HARD_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_CONCURRENT_REQUESTS = 32
DEFAULT_RATE_LIMIT_RPM = 120

# Deprecation milestone displayed by Claude Desktop / Claude Code when server checks are disabled
BUILTIN_CLASSIFIER_DEPRECATION_DATE = "2027-02-16"

# Standard local config and macOS paths
DEFAULT_LITELLM_CONFIG_PATH = Path("~/.config/litellm/config.yaml")
DEFAULT_SIDECAR_CONFIG_PATH = Path("~/.config/claude-auto-mode/sidecar.yaml")
DEFAULT_CLAUDE_SETTINGS_PATH = Path("~/.claude/settings.json")
DEFAULT_CLAUDE_3P_DIR = Path("~/Library/Application Support/Claude-3p/configLibrary")
MANAGED_CLAUDE_PLIST_PATH = Path(
    "/Library/Managed Preferences/com.anthropic.claudefordesktop.plist"
)
LAUNCH_AGENT_LABEL = "io.github.claude-auto-mode.proxy"
DEFAULT_LAUNCH_AGENTS_DIR = Path("~/Library/LaunchAgents")
DEFAULT_LOGS_DIR = Path("~/Library/Logs/claude-auto-mode")

CLAUDE_AUTO_MODE_SERVER_ENV_KEY = "CLAUDE_CODE_AUTO_MODE_SERVER"
CLAUDE_DESKTOP_SERVER_CHECKS_KEY = "inferenceGatewayAutoModeServerChecks"
