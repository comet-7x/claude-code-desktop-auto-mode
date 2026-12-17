# claude-code-desktop-auto-mode

> Keep **Claude Desktop** and **Claude Code** Auto Mode working with non-Claude models routed via **Magpie** (`127.0.0.1:3425`)—without the **February 16, 2027** built-in classifier deprecation warning or 300-second hangs.

English | [简体中文](README.zh-CN.md)

---

## Why This Project Exists

When running **Claude Desktop** or **Claude Code** in **Auto Mode** against a third-party gateway:

1. Claude sends `anthropic-beta: dangerous-tool-use-2026-09-03` and `safeguards` on `POST /v1/messages`, expecting a compliant `safeguard_results` verdict back.
2. External non-Claude models (GPT, Gemini, GLM, Kimi, etc.) routed through **Magpie** (`127.0.0.1:3425`) do not return Anthropic `safeguard_results`, and Magpie intentionally does not forge this field.
3. Disabling **Server-side Auto mode checks** (`inferenceGatewayAutoModeServerChecks = false` or `CLAUDE_CODE_AUTO_MODE_SERVER=0`) stops the 300s blocking prompt, but triggers a hardcoded client notice stating that built-in checks will be retired on **February 16, 2027**—after which sessions without gateway-side `safeguard_results` will fall back to manual confirmation or block execution.

The clean fix is to insert a local safeguard gateway on `127.0.0.1:4000` in front of Magpie:

```text
Claude Desktop (Server-side Auto mode checks ON)
   └─► http://127.0.0.1:4000  [LiteLLM >= 1.108.0 LTS  OR  Built-in Sidecar]
          └─► http://127.0.0.1:3425  [Magpie]
                 └─► External Models (GPT / Gemini / GLM / Kimi / etc.)
```

---

## Dual-Engine Architecture

| Aspect | Engine A: `litellm` (Recommended) | Engine B: `sidecar` (Built-in Python) |
| :--- | :--- | :--- |
| **How it works** | Generates, validates, and runs **LiteLLM Proxy** (`>= 1.108.0` LTS) with `safeguards_classifier_model` | Pure-Python ASGI proxy (`starlette` + `httpx` + `uvicorn`) evaluating tool calls and injecting `safeguard_results` |
| **Dependencies** | Requires `litellm[proxy]>=1.108.0` (`>=1.107.0` min) | Zero LiteLLM runtime dependency |
| **Best for** | Production parity with upstream LiteLLM features (`safeguards_classifier_prompt`, LTS support) | Minimal footprint, quick debugging, custom `fail_mode: flag`, or model aliasing |
| **Shared CLI tools** | `cam init`, `cam validate`, `cam doctor`, `cam verify`, `cam claude-config`, `cam service` | Same unified CLI, diagnostics, LaunchAgent, and live probe |

> **Using native Claude models through Magpie?** You do not need LiteLLM or the Sidecar—just ensure your Magpie route group (main, fallback, and compaction models) passes `anthropic-beta`, `safeguards`, and `safeguard_results` natively, and re-enable Server-side Auto mode checks.

---

## Quickstart (macOS + Magpie)

### 1. Install

Using `uv` (recommended):

```bash
# Install the toolkit CLI (`claude-auto-mode` / `cam`)
uv tool install /path/to/claude-code-desktop-auto-mode

# For the recommended LiteLLM engine, also install LiteLLM Proxy >= 1.108.0:
uv tool install --upgrade "litellm[proxy]>=1.108.0"
litellm --version
```

Or with `pip` in a virtual environment:

```bash
pip install -e ".[litellm]"
```

### 2. Initialize Configuration

Make sure **Magpie** is running on `http://127.0.0.1:3425`, then run:

```bash
# Recommended: LiteLLM + Magpie (writes ~/.config/litellm/config.yaml with 0600 permissions)
cam init --engine litellm

# Or zero-LiteLLM pure-Python Sidecar (writes ~/.config/claude-auto-mode/sidecar.yaml)
cam init --engine sidecar
```

`cam init` probes `127.0.0.1:3425/v1/models` to help you pick both your coding model and a fast `safeguards_classifier_model`, generates a strong random `master_key`, and validates exact name alignment so LiteLLM never falls back to `unsupported`.

### 3. Start the Gateway (Foreground or macOS Background Service)

Foreground:

```bash
cam start
```

Or install as a macOS `launchd` LaunchAgent (auto-starts on login and stays alive):

```bash
cam service install
cam service status
```

### 4. Point Claude Desktop at `127.0.0.1:4000`

1. In macOS menu bar: **Developer → Configure Third-Party Inference…**
2. Set **Gateway URL** to `http://127.0.0.1:4000` (replacing `http://127.0.0.1:3425`).
3. Paste the generated `master_key` printed by `cam init` into **API Key**.
4. Re-enable **Server-side Auto mode checks** (`inferenceGatewayAutoModeServerChecks = true`).
5. Clean up any legacy override in `~/.claude/settings.json` (`"CLAUDE_CODE_AUTO_MODE_SERVER": "0"`):
   ```bash
   cam claude-config --fix-settings remove
   ```
6. Click **Test connection** → **Apply Changes** → **Save & Restart** in Claude Desktop.

### 5. Run Diagnostics & End-to-End `safeguard_results` Verification

Before opening a coding session, verify both the environment and a live tool-calling round-trip:

```bash
cam doctor
cam verify --both
```

> **Important:** Claude Desktop `/status` can report `Auto mode server: Enabled` optimistically before the first tool-calling turn completes. `cam verify --both` sends real streaming SSE and JSON `/v1/messages` requests carrying `anthropic-beta: dangerous-tool-use-2026-09-03` + `safeguards` and confirms `status.type == "available"` and evaluated tool verdicts under the 30-second budget.

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `cam init [--engine litellm\|sidecar]` | Discover Magpie models, generate `0600` YAML config, and validate classifier alignment |
| `cam validate` | Offline config validation (checks `safeguards_classifier_model`, `openai/` prefix, timeouts) |
| `cam start [--engine litellm\|sidecar]` | Validate config and run the chosen gateway in the foreground |
| `cam doctor` | Check LiteLLM version, config health, Magpie, proxy, `~/.claude/settings.json`, Claude Desktop 3P, and LaunchAgent |
| `cam verify [--both] [--model NAME]` | Send synthetic Auto Mode `/v1/messages` probe and inspect `safeguard_results` & latency |
| `cam claude-config [--fix-settings remove\|enable]` | Inspect `~/.claude/settings.json` & `Claude-3p/configLibrary` safely (backs up before modifying) |
| `cam service install\|uninstall\|status\|logs\|print-plist` | Manage the `~/Library/LaunchAgents/io.github.claude-auto-mode.proxy.plist` daemon |

---

## Security & Operational Notes

- **Data sent to classifier:** When evaluating a tool call, both LiteLLM and the built-in Sidecar send bounded conversation context and up to the first `500` characters of each `tool_result` to your configured classifier model. Pick a trusted provider channel and a fast model so classification stays well below Claude's 30-second timeout.
- **Secret handling:** Generated config files use `0600` permissions. `cam doctor` and `cam service logs` mask API keys and bearer tokens, and `cam claude-config` never reads or prints encrypted keys from `Claude-3p`.

## Development & Code Quality

Engineering standards, `ruff` / `mypy` / `pytest` rules, and `uvx pre-commit` workflows are documented in [AGENTS.md](AGENTS.md) (with a companion [CLAUDE.md](CLAUDE.md) and [Makefile](Makefile)):

```bash
make sync               # Install project + dev dependencies via uv
make precommit-install  # Install pre-commit & pre-push git hooks via uvx
make check              # Run ruff check, ruff format --check, mypy src, and pytest
make precommit-run      # Run all pre-commit hooks across the repository
```

## Documentation

- [Architecture & Safeguard Wire Protocol](docs/architecture.md)
- [ADR-001: Dual-Engine Safeguard Architecture](docs/decisions/ADR-001-dual-engine-safeguard-architecture.md)
- [LiteLLM Example Config](examples/litellm.magpie.yaml)
- [Sidecar Example Config](examples/sidecar.magpie.yaml)

## License

[MIT](LICENSE)
