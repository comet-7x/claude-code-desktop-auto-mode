# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed & Hardened

- **Linear-time deterministic rules & broader tool coverage (`safeguard/rules.py`)**: replaced quadratic regex lookaheads on `CREDENTIAL_EXFILTRATION` and `DESTRUCTIVE_GIT_FORCE_PUSH`, bounded inspected input size (`256 KiB` head+tail window), and added case-insensitive + `mcp__*` normalized matching (including `NotebookEdit` and `Grep`).
- **Fail-closed Sidecar protocol & proxy enforcement (`safeguard/protocol.py`, `safeguard/server.py`)**:
  - Normalized split-chunk CRLF sequences safely with `_pending_cr` and switched line splitting to `.split("\n")` to preserve `U+2028`/`U+2029` inside JSON frames.
  - Enforced `8 MiB` SSE buffer caps (`SseBufferOverflowError`), preserved SSE `id` / `retry` / comment lines, required non-null `outcome` when `ToolVerdict.status == "evaluated"`, and deferred `injected = True` until `inject_safeguard_results_into_message_delta` succeeds.
  - Normalized trailing slashes (`/v1/messages/`, `/v1/models/`), returned `502 api_error` when upstream returns non-JSON/list/malformed-JSON `200` on safeguard-enabled requests, stripped `content-encoding` + sent `accept-encoding: identity`, used UTF-8 `hmac.compare_digest` in bearer auth, preserved repeated query parameters in fallback forwarding, sanitized error URLs, and removed topology fields from unauthenticated `/health` / `/healthz`.
- **Strict config parsing & secret isolation (`config.py`)**: rejected `null`/coerced booleans/floats in `SidecarConfig.from_dict`, re-validated `Literal` modes and positive transcript limits, prevented remote `classifier.base_url` from inheriting loopback `upstream.api_key`, fixed IPv4/IPv6 loopback (`ipaddress`) and SOCKS scheme checks, avoided exposing short secrets in `mask_secret`, and made `write_yaml_file` + `.claude/settings.json` writes atomic (`0600` temp file + rename).
- **CLI, Probe & LaunchAgent reliability (`cli.py`, `probe.py`, `service.py`, `claude_inspector.py`)**:
  - Auto-detected engine from YAML structure when `--config` is passed and rejected conflicting `--engine` flags.
  - Unified LiteLLM runtime diagnostics (`assess_litellm_runtime`) across `start`, `doctor`, and `service install`, surfacing `None` (unconfirmable) probes cleanly and always applying clean loopback `NO_PROXY` env in `cam start`.
  - Shared `prepare_launch_agent_spec` between `service print-plist` and `service install`, and rolled back + re-bootstrapped prior LaunchAgent plists on `launchctl bootstrap` failure.
  - Hardened URL parsing (`safe_parse_url`, `sanitize_url_for_display`) across `config`, `probe`, `claude_inspector`, and `doctor`; validated `cam init` before writing files and surfaced corrupt config errors in `cam verify`; stopped duplicating `parse_errors` into `notes` in `inspect_claude_desktop_3p`; validated `action` before backup in `fix_claude_code_settings`.
  - Wrapped client-supplied `permission_mode` & sanitized `classifier_context` inside `<untrusted_client_context>` delimiters with `</untrusted_` tag breakout escaping; tightened `--force-with-lease` matching so compound shell commands with `--force` are not suppressed; added `--allow-unverified-runtime` opt-in protection on `cam service install`, permission preservation on LaunchAgent rollback, `bootout` failure checks on `uninstall`, symlink-safe LiteLLM shebang probing, and `DEFAULT_MASTER_KEY` warning parity for Sidecar example keys.
  - Enabled `[tool.ruff.lint] preview = true`, `DTZ`, and `G` cleanly without formatter preview warnings, added `pyright` to `dev` / `make typecheck` / pre-commit and fixed all Pyright diagnostics across `src/` & `tests/`, guarded streaming error response reads with `try/finally: aclose()` (`server.py`), fixed `cam doctor` corrupt-config `loopback_only` unknown proxy reporting (`cli.py`), handled multiline `\nsudo` vs `env -u ... curl` in `rules.py`, and surfaced rollback `bootstrap` errors in `service.py`.
  - Refactored `safeguard/server.py` (`create_sidecar_app`), `safeguard/protocol.py` (`inspect_safeguard_request`), and `cli.py` (`init`, `start`, `doctor`) into focused helpers to satisfy McCabe/nesting limits without behavior changes, and removed the corresponding grandfathered complexity/nesting/magic-number `per-file-ignores` in `pyproject.toml`.
  - Eliminated all remaining grandfathered hotspot `per-file-ignores` in `pyproject.toml` by decomposing `config.py` (`LiteLLMConfigSpec`, validator helpers, `TypeError` field-type enforcement), `probe.py` (`SafeguardProbeOptions`, probe execution/evaluation helpers), `claude_inspector.py` (`inspect_claude_desktop_3p` helpers), `service.py` (`LaunchAgentOptions`), `safeguard/*` (`object` narrowing & explicit classifier exception bounds), `cli.py` (declarative Typer option dataclasses & keyword-only flags), and splitting `tests/test_sidecar_server.py` regressions.
  - Removed the unused `S105` `per-file-ignore` on `constants.py` (leaving zero `per-file-ignores` across `src/`) and removed the legacy grandfathered-hotspots guidance from `AGENTS.md`.
  - Consolidated cross-module HTTP/Anthropic protocol vocabulary (`HTTP_OK`, headers, paths, media types, verdict status tokens, `DEFAULT_PERMISSION_MODE`) and ops/security constants (`SECURE_FILE_MODE`, version strings, key prefixes, example master-key sets) into `constants.py` with shared URL/auth helpers in `config.py`, and aligned `test_cli.py`/`test_config.py` fixtures with source constants.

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
