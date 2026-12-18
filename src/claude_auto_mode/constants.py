"""Shared protocol constants and defaults for Claude Desktop / Code Auto Mode."""

from __future__ import annotations

from pathlib import Path

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 4000
DEFAULT_MAGPIE_PORT = 3425
DEFAULT_MAGPIE_BASE_URL = f"http://{DEFAULT_HOST}:{DEFAULT_MAGPIE_PORT}"
DEFAULT_MAGPIE_OPENAI_BASE_URL = f"{DEFAULT_MAGPIE_BASE_URL}/v1"
DEFAULT_PROXY_URL = f"http://{DEFAULT_HOST}:{DEFAULT_PROXY_PORT}"

# Anthropic Auto Mode Server-side Safeguards contract
SAFEGUARDS_BETA_HEADER = "dangerous-tool-use-2026-09-03"
SAFEGUARD_TYPE_DANGEROUS_TOOL_USE = "dangerous_tool_use"
VALID_SAFEGUARD_OUTCOMES = frozenset({"not_flagged", "flagged"})

# LiteLLM version bounds for safeguards_classifier_model support
MIN_LITELLM_VERSION = (1, 107, 0)
RECOMMENDED_LITELLM_VERSION = (1, 108, 0)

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
