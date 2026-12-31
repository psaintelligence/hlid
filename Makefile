# Makefile for hlid
# Enforces isolated Python virtual environments using uv to prevent local .venv leakage.

.PHONY: help \
	setup sync \
	test test-verbose test-cov coverage \
	lint format lint-fix typecheck \
	build smoke-wheel clean \
	docs-sync docs-build docs-serve

.DEFAULT_GOAL := help

# Isolated uv execution prefix — keeps the venv out of the repo directory.
PROJECT := hlid
VENV := $(HOME)/.local/venvs/$(PROJECT)
CACHE := /tmp/.uv-cache-$(PROJECT)
UV := UV_PROJECT_ENVIRONMENT=$(VENV) UV_CACHE_DIR=$(CACHE) UV_LINK_MODE=copy uv

# UV configuration for documentation (isolated to prevent package dev conflict)
DOCS_VENV := $(HOME)/.local/venvs/$(PROJECT)-docs
DOCS_CACHE := /tmp/.uv-cache-$(PROJECT)-docs
DOCS_UV := UV_PROJECT_ENVIRONMENT=$(DOCS_VENV) UV_CACHE_DIR=$(DOCS_CACHE) UV_LINK_MODE=copy uv

help:
	@echo "Setup & Environment:"
	@echo "  make setup         - Create isolated venv and sync dev dependencies"
	@echo "  make sync          - Sync Python dev dependencies"
	@echo ""
	@echo "Testing:"
	@echo "  make test          - Run pytest suite"
	@echo "  make test-verbose  - Run pytest verbosely"
	@echo "  make test-cov      - Run tests with coverage report (htmlcov/)"
	@echo "  make coverage      - Alias for test-cov"
	@echo ""
	@echo "Code Quality:"
	@echo "  make lint          - Run ruff lint and format checks"
	@echo "  make format        - Format code with ruff"
	@echo "  make lint-fix      - Auto-fix ruff issues and format"
	@echo "  make typecheck     - Run basedpyright strict type checking"
	@echo ""
	@echo "Build & Packaging:"
	@echo "  make build         - Build wheel and source distributions"
	@echo "  make smoke-wheel   - Build wheel, install into throwaway venv, verify import/API"
	@echo "  make clean         - Remove build and cache artifacts"
	@echo ""
	@echo "Documentation:"
	@echo "  make docs-sync     - Sync documentation dependencies"
	@echo "  make docs-build    - Build Zensical site (--clean --strict)"
	@echo "  make docs-serve    - Serve documentation locally"
	@echo ""

setup:
	@echo "Initializing isolated virtual environment at $(VENV)..."
	$(UV) venv --clear $(VENV)
	@echo "Syncing dependencies..."
	$(UV) sync --group dev

sync:
	$(UV) sync --group dev

test:
	$(UV) run --group dev pytest

test-verbose:
	$(UV) run --group dev pytest -v

test-cov coverage:
	$(UV) run --group dev pytest --cov=hlid --cov-report=term-missing --cov-report=html
	@echo "Coverage report generated in htmlcov/"

lint:
	$(UV) run --group dev ruff check src tests
	$(UV) run --group dev ruff format --check src tests

format:
	$(UV) run --group dev ruff format src tests

lint-fix:
	$(UV) run --group dev ruff check --fix src tests
	$(UV) run --group dev ruff format src tests

typecheck:
	$(UV) run --group dev basedpyright

build:
	$(UV) build

smoke-wheel: clean build
	@tmpdir=$$(mktemp -d); \
	trap 'rm -rf $$tmpdir' EXIT; \
	$(UV) venv $$tmpdir/venv \
	&& $(UV) pip install --python $$tmpdir/venv/bin/python dist/hlid-*.whl \
	&& echo "-> wheel install OK" \
	&& $$tmpdir/venv/bin/python -c "from hlid import HLID, HLIDGenerator, hlid, hlid_monotonic, __version__; h = hlid(user_data='ab'); assert h.user_data == 'ab' and HLID(h.hex) == h and HLID.from_uuid(h.to_uuid()) == h; m1, m2 = hlid_monotonic(), hlid_monotonic(); assert m1 < m2; print('-> hlid', __version__, h)" \
	&& $$tmpdir/venv/bin/hlid --version

clean:
	rm -rf dist build *.egg-info src/*.egg-info
	find src tests -type d \( -name __pycache__ -o -name .pytest_cache -o -name .ruff_cache \) -prune -exec rm -rf {} +
	rm -rf .pytest_cache .ruff_cache htmlcov .coverage docs/site docs/.cache

docs-sync:
	cd docs && $(DOCS_UV) sync

docs-build:
	cd docs && $(DOCS_UV) run zensical build --clean --strict

docs-serve:
	cd docs && $(DOCS_UV) run zensical serve
