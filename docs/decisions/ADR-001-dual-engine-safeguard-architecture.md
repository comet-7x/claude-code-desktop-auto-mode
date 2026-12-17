# ADR-001: Dual-Engine Safeguard Gateway Architecture (LiteLLM Orchestrator + Pure-Python Sidecar)

## Status

Accepted

## Date

2026-12-17

## Context

When using **Claude Desktop** or **Claude Code** in **Auto Mode** against non-Claude models routed through **Magpie** (`127.0.0.1:3425`), client requests include:

- Header: `anthropic-beta: dangerous-tool-use-2026-09-03`
- Body: `safeguards: [{"type": "dangerous_tool_use", "classifier_context": {...}}]`

Because external non-Claude upstreams (GPT, Gemini, GLM, Kimi, etc.) do not generate Anthropic's `safeguard_results` response structure, and Magpie declines to fabricate synthetic safety verdicts:

1. Keeping server-side Auto mode checks enabled directly against Magpie causes long hangs (up to 300s) or prompt interruptions (`Continue` cards).
2. Disabling server-side checks (`inferenceGatewayAutoModeServerChecks = false` or `CLAUDE_CODE_AUTO_MODE_SERVER=0`) falls back to Claude's legacy client-side check, which displays a hardcoded deprecation banner (**February 16, 2027**) and will cease allowing unattended Auto Mode after that cutoff.

A local gateway layer between Claude Desktop and Magpie is required to evaluate tool calls and return compliant `safeguard_results`.

## Decision

Adopt a **dual-engine architecture** managed by a single CLI (`claude-auto-mode` / `cam`):

1. **Primary / Recommended Engine (`--engine litellm`)**: Orchestrate upstream **LiteLLM Proxy (`>= 1.108.0` LTS, minimum `1.107.0`)** in front of Magpie. Provide config generation, strict validation (ensuring `safeguards_classifier_model` matches `model_list` verbatim), macOS `launchd` service management, and live E2E `safeguard_results` verification.
2. **Optional Built-in Engine (`--engine sidecar`)**: Provide a lightweight pure-Python ASGI Safeguard Sidecar (`starlette` + `httpx` + `uvicorn`) with zero runtime dependency on `litellm[proxy]`, implementing `/v1/messages` JSON and streaming SSE `message_delta` `safeguard_results` injection directly against Magpie.

## Alternatives Considered

### Option A: LiteLLM Wrapper Only
- **Pros**: Delegates proxy routing and updates to upstream LiteLLM.
- **Cons**: Users who do not want LiteLLM's large dependency tree or want tight local control over `safeguards` stripping/fail-closed behavior (`fail_mode: flag`) have no lightweight alternative.

### Option B: Custom Proxy Only
- **Pros**: Minimal footprint.
- **Cons**: Reinvents features for users who already rely on LiteLLM Proxy `>= 1.108.0` LTS and want official upstream safeguard behavior with better macOS ergonomics.

## Consequences

- Core package installation (`uv tool install claude-code-desktop-auto-mode`) stays lightweight and fast because `litellm[proxy]` is an optional extra / external tool.
- Users get shared diagnostics (`cam doctor`), Claude config inspection (`cam claude-config`), macOS `launchd` daemonization (`cam service`), and real `safeguard_results` roundtrip verification (`cam verify`) regardless of which engine runs on `:4000`.
- The Sidecar engine requires disciplined maintenance against future Anthropic `safeguards` schema revisions; strict protocol and ASGI integration tests guard against regressions.
