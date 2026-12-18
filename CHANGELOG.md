# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security & Reliability Hardening

- **Fail-closed `cam verify` probe**: require at least one emitted `tool_use` block and a valid `evaluated` verdict (`not_flagged` or `flagged`) for every tool call instead of warning on missing evaluations.
- **Fail-closed Sidecar defaults & startup validation**: default `classifier.fail_mode` to `flag`, require non-empty `master_key` and loopback binding by default (`allow_unauthenticated` and `allow_non_loopback` opt-in only), validate config inside `serve-sidecar` and `install_launch_agent`, and strip inbound client `x-api-key` / `Authorization` headers unconditionally before forwarding upstream.
- **Sidecar resource & proxy isolation**: enforce bounded request body size (`10 MiB`, HTTP `413`), concurrency and RPM rate limits (HTTP `429`), strict HTTP(S) URL syntax/port checks, and separate `upstream` / `classifier` `httpx.AsyncClient` proxy-env isolation for loopback hosts.
- **Deterministic pre-classifier rules**: added prompt-injection-immune hard-deny patterns in `safeguard/rules.py` evaluated prior to LLM calls.
- **Stricter `cam doctor` inspection**: treat unreadable/malformed Claude Desktop 3P configs, `:3425` or `/v1` gateway URLs, and unconfirmed `127.0.0.1:4000` setups as `ACTION NEEDED`, while treating unset `inferenceGatewayAutoModeServerChecks` as enabled-by-default only when `:4000` is confirmed.
- **LiteLLM config lint**: warn when `model_name` contains `claude` against Magpie `:3425` (as LiteLLM skips local classification for `claude*` model names).
- **Network & proxy environment automation**:
  - Added Section 6 network/proxy rules to `AGENTS.md` and `CLAUDE.md`.
  - `cam start --engine litellm` automatically strips `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`SOCKS_PROXY` (and lowercase variants) for loopback-only configs without altering global shell env, and advises `--with socksio` when non-loopback targets use SOCKS proxies.
  - `cam service install` & `print-plist` inject `NO_PROXY=127.0.0.1,localhost,::1` and blank out proxy variables in LaunchAgent `EnvironmentVariables` for loopback-only targets.
  - `cam doctor` adds a `Proxy Environment` check displaying variable names only (never values/credentials): marks loopback setups as `AUTO-ISOLATED`, and checks proxy reachability + `socksio` availability in LiteLLM's Python env for non-loopback targets.
  - Core package bundles `httpx[socks]` (`socksio`) so CLI probes and Sidecar work out of the box with or without SOCKS proxies.
  - Hardened LiteLLM version detection to parse strictly from `LiteLLM: Current Version = ...` stdout lines rather than arbitrary stderr text.
  - Added preflight detection (`check_litellm_a2a_runtime`) in `cam doctor` and `cam start` for LiteLLM 1.114+ missing `a2a-sdk` (`extra-proxy`) `card_resolver` `TypeError`.

## [0.1.0] - 2026-12-17

### Added

- Dual-mode Auto Mode safeguard gateway architecture:
  - **LiteLLM + Magpie orchestrator (`--engine litellm`)**: generates and validates `~/.config/litellm/config.yaml`, enforces `litellm >= 1.107.0` (`>= 1.108.0 LTS` recommended), checks exact `safeguards_classifier_model` alignment, and enforces `openai/` prefixing on Magpie OpenAI-compatible routes.
  - **Pure-Python Safeguard Sidecar (`--engine sidecar`)**: zero-LiteLLM Starlette + httpx ASGI proxy supporting `/v1/models` and `/v1/messages` (both JSON and streaming SSE `message_delta` `safeguard_results` injection).
- Live end-to-end verification probe (`cam verify`) testing synthetic `dangerous-tool-use-2026-09-03` + `safeguards` requests in streaming SSE and non-streaming modes, detecting `unsupported` fallbacks and near-30s classifier latency.
- Environment diagnostics (`cam doctor`) and safe Claude Code / Claude Desktop 3P inspector (`cam claude-config`) with timestamped `.bak` backups for `~/.claude/settings.json`.
- macOS `launchd` LaunchAgent lifecycle management (`cam service install/uninstall/status/logs/print-plist`).
- Bilingual documentation (`README.md`, `README.zh-CN.md`, `docs/architecture.md`, `docs/architecture.zh-CN.md`, and `ADR-001`).
