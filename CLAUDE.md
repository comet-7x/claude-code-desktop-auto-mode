# CLAUDE.md

Read and follow [AGENTS.md](AGENTS.md) for all architecture, Python style, security, and verification rules in this repository.

## Quick Verification Commands

```bash
make sync          # Install dependencies via uv
make format        # Format code with Ruff
make check         # Run Ruff lint + format-check + Mypy strict + Pytest
make precommit-run # Run uvx pre-commit hooks across all files
```

Key invariants:
- Follow [AGENTS.md](AGENTS.md) Section 2 for the complete Ruff + Pyright + Mypy static-analysis policy (`make lint` uses `[tool.ruff.lint] preview = true` cleanly without affecting formatter preview).
- `from __future__ import annotations`, zero `mypy src` strict errors, and zero `pyright` errors across source and tests.
- Loopback `httpx.AsyncClient` calls must disable env proxy inheritance (`trust_env=not is_loopback_url(...)`).
- Loopback `litellm` subprocesses and LaunchAgents must run with sanitized proxy env (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`SOCKS_PROXY` stripped or cleared, `NO_PROXY=127.0.0.1,localhost,::1`); never print proxy values/credentials, and parse `litellm --version` only from `LiteLLM: Current Version = ...`.
- Never print or commit `master_key`, `api_key`, or `Claude-3p` credentials.
- Keep `README.md` and `README.zh-CN.md` synchronized with any CLI or config changes.
