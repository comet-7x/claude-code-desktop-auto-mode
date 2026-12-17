# Contributing to claude-code-desktop-auto-mode

Thank you for helping improve `claude-code-desktop-auto-mode`.

## Development Setup

```bash
git clone https://github.com/comet-7x/claude-code-desktop-auto-mode.git
cd claude-code-desktop-auto-mode
uv sync --extra dev
```

## Quality Checks

Before opening a pull request, run:

```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src
uv run pytest
```

## Security & Privacy Guidelines

- Never commit real API keys, `master_key` values, or personal `~/.claude/settings.json` / `Claude-3p` files.
- Keep local gateway configs with `0600` permissions and redact bearer/API tokens from diagnostic output and log tailing.
- Treat all LLM outputs and tool arguments evaluated by the Sidecar classifier as untrusted input.

## Pull Request Process

1. Keep PRs focused on a single bug fix or feature.
2. Add tests for protocol parsing, config validation, or server behavior under `tests/`.
3. Update both `README.md` and `README.zh-CN.md` when user-facing CLI options or configuration fields change.
