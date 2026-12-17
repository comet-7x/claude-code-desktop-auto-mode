# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-17

### Added

- Dual-mode Auto Mode safeguard gateway architecture:
  - **LiteLLM + Magpie orchestrator (`--engine litellm`)**: generates and validates `~/.config/litellm/config.yaml`, enforces `litellm >= 1.107.0` (`>= 1.108.0 LTS` recommended), checks exact `safeguards_classifier_model` alignment, and enforces `openai/` prefixing on Magpie OpenAI-compatible routes.
  - **Pure-Python Safeguard Sidecar (`--engine sidecar`)**: zero-LiteLLM Starlette + httpx ASGI proxy supporting `/v1/models` and `/v1/messages` (both JSON and streaming SSE `message_delta` `safeguard_results` injection).
- Live end-to-end verification probe (`cam verify`) testing synthetic `dangerous-tool-use-2026-09-03` + `safeguards` requests in streaming SSE and non-streaming modes, detecting `unsupported` fallbacks and near-30s classifier latency.
- Environment diagnostics (`cam doctor`) and safe Claude Code / Claude Desktop 3P inspector (`cam claude-config`) with timestamped `.bak` backups for `~/.claude/settings.json`.
- macOS `launchd` LaunchAgent lifecycle management (`cam service install/uninstall/status/logs/print-plist`).
- Bilingual documentation (`README.md`, `README.zh-CN.md`, `docs/architecture.md`, `docs/architecture.zh-CN.md`, and `ADR-001`).
