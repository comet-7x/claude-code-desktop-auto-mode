# AGENTS.md — Repository Engineering Guidelines

This file defines the canonical Python development workflow, lint/typecheck rules, and security boundaries for **claude-code-desktop-auto-mode**. Both human contributors and AI coding agents must follow these conventions before committing or opening a PR.

---

## 1. Environment & Single-Command Gates

Always manage the environment with `uv` and verify changes through `Makefile` targets:

```bash
# Bootstrap virtual environment & dev tools
make sync                  # uv sync --extra dev

# Fast check cycle during development
make format                # uv run ruff format src tests
make lint-fix              # uv run ruff check --fix src tests

# Required gate before every commit / PR
make check                 # runs: lint + format-check + typecheck + test

# Git hooks via uvx (no global pip install needed)
make precommit-install     # uvx pre-commit install --hook-type pre-commit --hook-type pre-push
make precommit-run         # uvx pre-commit run --all-files
```

> **Tooling alignment:** `.pre-commit-config.yaml` uses `repo: local` hooks for `ruff`, `mypy`, and `pytest` (`pre-push` stage) backed by `uv run`, ensuring pre-commit, `Makefile`, and GitHub Actions CI always execute the exact pinned versions in `uv.lock`.

---

## 2. Python Coding Standards (`pyproject.toml`)

- **Target Python:** `>=3.11` (developed and tested across Python 3.11, 3.12, and 3.13). Always begin modules with `from __future__ import annotations`.
- **Formatting:** Ruff formatter with `line-length = 100`, LF line endings (`.editorconfig`), and 4-space indentation.
- **Ruff Rules Enforced:**
  - `E`, `W`, `F`, `I`: PEP 8 style, pyflakes correctness, and import sorting (`isort`).
  - `N`: PEP 8 naming conventions.
  - `B`, `C4`, `PIE`, `RET`, `SIM`, `UP`, `RUF`: bugbear checks, modern Python 3.11+ syntax (`datetime.UTC`, union `|`), early returns, and comprehension clarity.
  - `ASYNC`: prevents accidental blocking calls inside `async def` functions.
  - `PTH`: prefer `pathlib.Path` over `os.path`.
  - `PT`: consistent `pytest` style and assertions.
  - `S`: Bandit security checks (never use `shell=True`, bind non-loopback carelessly, or ignore unsafe subprocess calls).
- **Strict Type Checking:** `mypy --strict` must pass on `src/` with zero errors.
  - Prefer exact return annotations and narrow dataclasses over `# type: ignore`.
  - Keep CLI option handlers (`cli.py`) and protocol structures (`protocol.py`) strongly typed.

---

## 3. Architecture & Module Boundaries

Keep modules small, single-purpose, and cleanly separated:

| Module | Responsibility |
| :--- | :--- |
| `src/claude_auto_mode/constants.py` | Protocol constants, header/key names, version bounds, and default paths |
| `src/claude_auto_mode/config.py` | Dual-engine YAML schema, validation (`validate_litellm_config`, `validate_sidecar_config`), key masking, `is_loopback_url` |
| `src/claude_auto_mode/probe.py` | `litellm --version` checks, `/v1/models` discovery, and live E2E `safeguard_results` verification probe |
| `src/claude_auto_mode/claude_inspector.py` | Safe inspection of `~/.claude/settings.json` (with `.bak` backups) and read-only inspection of `Claude-3p` / MDM plists |
| `src/claude_auto_mode/service.py` | Command resolution, macOS `launchd` LaunchAgent lifecycle, and secret-redacted log tailing |
| `src/claude_auto_mode/safeguard/protocol.py` | `anthropic-beta` parsing, `safeguard_results` builders, and chunk-safe SSE `message_delta` accumulator |
| `src/claude_auto_mode/safeguard/classifier.py` | Deterministic pre-filter + bounded transcript builder (`500`-char `tool_result` cap) and async classifier client |
| `src/claude_auto_mode/safeguard/rules.py` | Prompt-injection-immune deterministic hard-deny rules evaluated prior to LLM calls |
| `src/claude_auto_mode/safeguard/server.py` | Pure-Python Starlette + httpx + Uvicorn ASGI Sidecar Proxy (fail-closed auth, body/rate limits) |
| `src/claude_auto_mode/cli.py` | Typer CLI (`claude-auto-mode` / `cam`) |

---

## 4. Security & Privacy Rules (Mandatory)

1. **Loopback Proxy Isolation:** Upstream and classifier `httpx.AsyncClient` instances evaluate `trust_env=not is_loopback_url(...)` independently so loopback targets (`127.0.0.1`, `localhost`, `::1`) never route through user `HTTP_PROXY` / `ALL_PROXY` env vars even when the peer endpoint is remote.
2. **Fail-Closed Auth & Bind Policy:** Both engines require non-empty `master_key` unless `allow_unauthenticated=true` is explicitly configured; Sidecar refuses non-loopback hosts without `allow_non_loopback=true`, strips inbound client auth headers unconditionally before forwarding upstream, enforces `max_request_body_bytes` (`413`) and concurrency/RPM limits (`429`), and validates configs inside `serve-sidecar` and `install_launch_agent`.
3. **Secret Protection:**
   - Write generated configs containing `master_key` or `api_key` with `0600` permissions (`write_yaml_file`).
   - Mask secrets in diagnostic summaries (`mask_secret`) and redact tokens/keys in log output (`redact_secrets`).
   - Never decrypt, read, or print encrypted API keys stored in `~/Library/Application Support/Claude-3p/`.
4. **Classifier Safety Boundaries:**
   - Sidecar defaults to `fail_mode: flag` (fail-closed on timeout/error) and applies deterministic hard-deny rules (`rules.py`) before any LLM call.
   - Always wrap untrusted conversation history and tool arguments inside `<untrusted_transcript>` / `<untrusted_tool_calls>` delimiters and validate LLM verdicts against `{"not_flagged", "flagged"}`.
   - Prompt-based LLM classification is **not** a standalone strong security boundary; treat Sidecar as a prototype/fallback engine behind LiteLLM `>= 1.108.0` LTS.
5. **No Destructive Edits Without Backups:** Always create a timestamped `.bak` copy before modifying `~/.claude/settings.json`.

---

## 5. Testing & Documentation Discipline

- Unit and ASGI integration tests live in `tests/` and must remain network-free using `httpx.MockTransport`, `httpx.ASGITransport`, and `tmp_path`.
- Use `codecs.getincrementaldecoder("utf-8")` when testing or extending SSE chunked streams so multi-byte UTF-8 boundaries never corrupt.
- Whenever CLI options, config fields, or architecture change:
  - Update both `README.md` and `README.zh-CN.md`.
  - Add an ADR under `docs/decisions/` for significant architectural decisions.
  - Run `make check` and `make precommit-run` before committing.
