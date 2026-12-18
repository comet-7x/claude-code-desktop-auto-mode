.DEFAULT_GOAL := help

UV ?= uv
UVX ?= uvx
PYTHON_DIRS := src tests

.PHONY: help sync lint lint-fix format format-check typecheck test check ci \
	precommit-install precommit-run precommit-update build clean

help: ## Show available targets for humans and AI agents
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

sync: ## Install project and dev dependencies into .venv via uv
	$(UV) sync --extra dev

lint: ## Run Ruff linter across src and tests
	$(UV) run ruff check $(PYTHON_DIRS)

lint-fix: ## Run Ruff linter with auto-fixes
	$(UV) run ruff check --fix $(PYTHON_DIRS)

format: ## Format Python files with Ruff
	$(UV) run ruff format $(PYTHON_DIRS)

format-check: ## Verify formatting without modifying files
	$(UV) run ruff format --check $(PYTHON_DIRS)

typecheck: ## Run strict Mypy and Pyright type checks
	$(UV) run mypy src
	$(UV) run pyright

test: ## Run pytest suite
	$(UV) run pytest -v

check: lint format-check typecheck test ## Run full quality gate (lint, format-check, typecheck, test)

ci: check ## Alias for check (matches GitHub Actions CI)

precommit-install: ## Install pre-commit and pre-push git hooks via uvx
	$(UVX) pre-commit install --hook-type pre-commit --hook-type pre-push

precommit-run: ## Run pre-commit hooks on all files via uvx
	$(UVX) pre-commit run --all-files

precommit-update: ## Update pre-commit hook revisions via uvx
	$(UVX) pre-commit autoupdate

build: ## Build wheel and sdist artifacts
	$(UV) build

clean: ## Remove local caches and build artifacts
	rm -rf .pytest_cache .mypy_cache .ruff_cache dist build *.egg-info
	find . -type d -name "__pycache__" -prune -exec rm -rf {} +
