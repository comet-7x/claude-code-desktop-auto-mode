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
- **Ruff Rules Enforced:** `pyproject.toml` is the source of truth. The enforced set covers:
  - Correctness/dead code: `E`, `W`, `F`, `I`, `UP`, `B`, `RUF100`, plus existing `N`, `C4`, `PIE`, `PT`, `PTH`, `S`, `RUF`.
  - Structure/nesting: `C90`, `PLR0912`, `PLR0913`, `PLR0915`, `PLR1702`, `RET`, `SIM`.
  - Contracts/boundaries: `ANN401`, `PLR2004`, `FBT`, `ARG`, `BLE`, `TRY`, `DTZ`, `G`, `S110`, `S112`, `S113`, `ASYNC`, `SLF001`, `ERA001`.
  - Thresholds: cyclomatic complexity `10`, nested blocks `4`, arguments `5`, branches `10`, statements `40`.
  - Preview policy: `[tool.ruff.lint]` sets `preview = true` and `explicit-preview-rules = true` so only explicitly selected preview rules (`PLR1702`) run in the linter without switching `[tool.ruff]` / formatter preview behavior. Avoid `--no-preview` on `ruff format`, which emits stale selection warnings for `PLR1702`.
  - Tests have focused per-file ignores for magic numbers, boolean fixtures, white-box access, unused fixture parameters, and asserts; do not widen them to hide production issues.
- **Static analysis boundary:** Ruff and Pyright catch syntax-shape, type-boundary, and known-runtime-risk issues only; they are not semantic reviewers. The following remain manual/AI review responsibilities:
  - Business semantics: whether a fallback, cache, retry, or fail-open/fail-closed path is correct for this product.
  - Abstraction quality: whether module boundaries and interfaces are justified, not merely free of lint errors.
  - Implicit side effects: config mutation, subprocess/env changes, file writes, network calls, logging of secrets, and ordering hazards.
- **Type Checking:** Both `mypy --strict` (`src/`) and `pyright` (`src/` and `tests/`, configured in `[tool.pyright]`) must pass with zero errors as part of `make typecheck` / `make check` and pre-commit.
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
   - Always wrap untrusted client metadata, conversation history, and tool arguments inside `<untrusted_client_context>`, `<untrusted_transcript>`, and `<untrusted_tool_calls>` delimiters (escaping `</untrusted_` closing tags) and validate LLM verdicts against `{"not_flagged", "flagged"}`.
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

---

## 6. Network and Proxy Environment Rules

When running or debugging the local gateway, treat proxy environment variables as a known
failure source. LiteLLM/httpx may read `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
`SOCKS_PROXY`, and their lowercase variants even when the actual upstream is loopback
(`127.0.0.1:3425`). If the LiteLLM tool environment does not include `socksio`, startup
(and even `litellm --version`) fails with:

`ImportError: Using SOCKS proxy, but the 'socksio' package is not installed`

Mandatory workflow:

1. Do not misdiagnose this as an invalid `config.yaml` or as a LiteLLM version problem.
2. Check proxy variables by name only; never print proxy credentials or full sensitive URLs.
3. If upstream and classifier URLs are loopback, `cam start --engine litellm` automatically strips
   proxy environment variables for its subprocess without altering the user's global shell. If
   invoking `litellm` directly, run with proxy variables removed:

   ```bash
   env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
       -u http_proxy -u https_proxy -u all_proxy \
       -u SOCKS_PROXY -u socks_proxy \
       cam start --engine litellm
   ```

4. For persistent LaunchAgent usage, `cam service install` generates a sanitized environment:
   - sets `NO_PROXY=127.0.0.1,localhost,::1` and `no_proxy=127.0.0.1,localhost,::1`
   - sets proxy variables to empty strings when all inference targets are loopback
5. If any upstream or classifier URL is non-loopback, do not silently strip proxy settings.
   Instead require the proxy stack to be functional and install `socksio` into the LiteLLM tool env:

   ```bash
   uv tool install --force --with socksio "litellm[proxy,extra-proxy]>=1.108.0"
   ```

6. `cam doctor` must inspect `Proxy Environment` / `PROXY_ENVIRONMENT` (listing variable names
   only, never values): show `AUTO-ISOLATED` when targets are loopback (handled automatically
   by `cam`), and `ACTION NEEDED` only when non-loopback targets face an unreachable proxy port
   or missing `socksio` in the LiteLLM tool env. (Core `cam` + Sidecar bundle `httpx[socks]`.)
7. `cam` must parse LiteLLM versions only from the explicit `LiteLLM: Current Version = ...`
   stdout line. Never infer the version from arbitrary stderr text or tracebacks.
8. After any proxy-related fix, require:

   ```bash
   lsof -nP -iTCP:4000 -sTCP:LISTEN
   cam doctor --engine litellm
   cam verify --both
   ```

Do not consider gateway setup complete until `4000` is listening and `cam verify --both` passes.

---

## 7. Agent Workspace & Workflow Directory Conventions

Keep committed workflow definitions, ephemeral agent scratch files, and local tool state strictly separated:

1. **Agent temporary files & one-off verification scripts (`.scratch/`, gitignored):**
   - Prefer the agent runtime's external session temp directory (or system tempdir) for zero-footprint checks.
   - When temporary reproducers, diagnostic outputs, one-off verification scripts, or draft plans must live inside the repository for inspection, place them exclusively under **`.scratch/`** (never in the repository root, `src/`, or `tests/`).
   - `.gitignore` excludes `.scratch/` from Git and search tools (`ripgrep`), **not** from direct file reads—never store real `master_key`, `api_key`, proxy credential URLs, or personal `~/.claude` files inside `.scratch/`.
   - Remove `.scratch/` artifacts when finished, or promote verified code/docs into `src/`, `tests/`, or `docs/` and pass `make check`.
2. **Workflow definitions vs. execution outputs (never mix):**
   - **`.github/workflows/`** (committed): authoritative location for GitHub Actions CI (`ci.yml`) and any future GitHub Agentic Workflows (`gh-aw` `.md` + `.lock.yml`). Never place execution logs or temporary runs here.
   - **`workflows/`** (optional top-level directory, committed if ever introduced): reserved solely for version-controlled agent workflow definitions; runtime snapshots or execution outputs belong under `.scratch/` (e.g. `.scratch/runs/`).
3. **Coding-agent tool state & personal overrides (gitignored):**
   - Local agent tool state, caches, worktrees, and personal instructions (`.claude/`, `CLAUDE.local.md`, `.opencode/`, `.codex/`, `.cursor/`, `.aider*`) are gitignored in `.gitignore` and must never be committed.
   - Keep personal local-only exclusions (such as private audit notes not intended for upstream) in `.git/info/exclude` or `.scratch/` rather than cluttering shared `.gitignore`.
