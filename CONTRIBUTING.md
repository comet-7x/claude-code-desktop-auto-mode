# Contributing to claude-code-desktop-auto-mode

Thank you for helping improve `claude-code-desktop-auto-mode`.

## Development Setup

```bash
git clone https://github.com/comet-7x/claude-code-desktop-auto-mode.git
cd claude-code-desktop-auto-mode
make sync
make precommit-install
```

## Quality Checks

Before opening a pull request, run the single-command gate or individual targets defined in `Makefile` and [AGENTS.md](AGENTS.md):

```bash
make check          # ruff check + ruff format --check + mypy src + pytest
make precommit-run  # uvx pre-commit run --all-files
```

For quick formatting and auto-fixes during editing:

```bash
make format
make lint-fix
```

## Coding Rules

All Python rules (`ruff`, `mypy --strict`, `pytest`, loopback proxy isolation, and secret handling) are documented in [AGENTS.md](AGENTS.md) and mirrored in [CLAUDE.md](CLAUDE.md) for AI coding assistants.

## Security & Privacy Guidelines

- Never commit real API keys, `master_key` values, or personal `~/.claude/settings.json` / `Claude-3p` files.
- Keep local gateway configs with `0600` permissions and redact bearer/API tokens from diagnostic output and log tailing.
- Treat all LLM outputs and tool arguments evaluated by the Sidecar classifier as untrusted input.

## Pull Request Process

1. Keep PRs focused on a single bug fix or feature.
2. Add tests for protocol parsing, config validation, or server behavior under `tests/`.
3. Update both `README.md` and `README.zh-CN.md` when user-facing CLI options or configuration fields change.
