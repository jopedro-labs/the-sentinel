.PHONY: help venv install format lint typecheck test check audit audit-with-report

VENV := .venv
PYTHON := $(VENV)/bin/python
PIP := $(VENV)/bin/pip
RUFF := $(VENV)/bin/ruff
MYPY := $(VENV)/bin/mypy
PYTEST := $(VENV)/bin/pytest
SENTINEL := $(VENV)/bin/the-sentinel

help:
	@echo "Available targets:"
	@echo "  venv               Create local .venv virtual environment"
	@echo "  install            Install package in editable mode with [dev] extras"
	@echo "  format             Format code and fix safe Ruff lint rules"
	@echo "  lint               Run Ruff linter"
	@echo "  typecheck          Run Mypy in strict mode"
	@echo "  test               Run Pytest test suite"
	@echo "  check              Run lint, typecheck, and tests"
	@echo "  audit              Run the-sentinel in audit mode against current repo"
	@echo "  audit-with-report  Run audit and write Markdown report to audit-report.md"

venv:
	python3 -m venv $(VENV)

install:
	$(PIP) install --upgrade pip
	$(PIP) install -e ".[dev]"

format:
	$(RUFF) check --fix src tests
	$(RUFF) format src tests

lint:
	$(RUFF) check src tests
	$(RUFF) format --check src tests

typecheck:
	$(MYPY) src tests

test:
	$(PYTEST)

check: lint typecheck test

audit:
	$(SENTINEL) audit . --mode audit

audit-with-report:
	$(SENTINEL) audit . --mode audit --output audit-report.json --output-md audit-report.md