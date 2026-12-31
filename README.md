# the-sentinel

![Python 3.14+](https://img.shields.io/badge/python-3.14+-3776AB?style=flat-square&logo=python&logoColor=white)
![Version](https://img.shields.io/badge/version-0.1.0-58a6ff?style=flat-square)
![CI](https://github.com/jopedro-labs/finances-services/actions/workflows/ci.yml/badge.svg?branch=main)
![License](https://img.shields.io/badge/license-MIT-607D8B?style=flat-square)
<br />
![Linter](https://img.shields.io/badge/linter-Ruff-000000?style=flat-square&logo=ruff&logoColor=white)
![Type Check](https://img.shields.io/badge/types-mypy%20strict-2A6DB2?style=flat-square&logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/tests-pytest-0A9EDC?style=flat-square&logo=pytest&logoColor=white)
![GNU Make](https://img.shields.io/badge/env-GNU%20Make-active?style=flat-square&logo=gnu-make&logoColor=white)
![Gemini AI](https://img.shields.io/badge/Gemini_AI-8E75B2?style=flat-square&logo=googlegemini&logoColor=white)
<br />
![Security](https://img.shields.io/badge/security-Bandit-D97706?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/deps-pip--audit-2563EB?style=flat-square&logo=python&logoColor=white)
![Secrets](https://img.shields.io/badge/secrets-Gitleaks-DC2626?style=flat-square&logo=git&logoColor=white)

Deterministic, local-first repository governance, configuration drift detection, and automated quality auditing engine for Python 3.14+ projects.

`the-sentinel` validates target repositories against a canonical engineering
baseline (`pyproject.toml` and `Makefile` structural rules) and orchestrates
static analysis, dependency vulnerability auditing, and secret scanning into
contract-validated JSON and Markdown reports.

---

## Core Capabilities

- **Configuration Drift Detection (`drift`):** Compares target `pyproject.toml`
  and `Makefile` files against the packaged canonical baseline
  (`src/the_sentinel/baseline/pyproject.base.toml`, `baseline-v1`) or a custom
  TOML baseline (`--baseline`), including `$(VAR)` / `${VAR}` Makefile variable
  expansion.
- **Deterministic Tool Orchestration:** Runs `ruff`, `mypy`, `bandit`, `pip-audit`, and `gitleaks` (when enabled in the baseline), resolving executables from the target repository's `.venv/bin` first and falling back to `PATH`, while recording exit codes, tool versions, and `duration_ms`.
- **Typed Report Contract (`AuditReportV1`):** Validates normalized findings with Pydantic v2 (`frozen=True`, `extra="forbid"`, `schema_version = "1.0"`), attaches a per-run UUID (`run_id`) in CLI output, and renders human-readable Markdown reports.
- **Local & CI Quality Parity:** Exposes a standard `Makefile` workflow (`make check`, `make audit`, `make audit-with-report`) aligned with `.github/workflows/ci.yml`.
- **Centralized Credential Resolution (`config.py`):** Provides strict credential loading from `${CONFIG_DIR}/credentials/api.env` (default `~/.config/credentials/api.env`) without falling back to project-level `.env` files or hardcoded model names.

---

## Requirements

- **Python:** `>=3.14`
- **Runtime Dependency:** `pydantic>=2.7.0`
- **Required System Tool:** `git` (target path must be inside a Git repository with at least one commit)
- **Audit & Development Tooling:**
  - `ruff>=0.9.0`, `mypy>=1.14.0`, `bandit>=1.8.0`, `pip-audit>=2.7.3`, `pytest>=8.3.0`, `pytest-cov>=6.0.0` (installed via `.[dev]`)
  - `gitleaks` CLI binary in `PATH` (required when
    `tool.the_sentinel.tools.gitleaks.enabled = true`, which is the default)
  - GNU `make` (for `Makefile` workflow commands)

---

## Installation

Create the local virtual environment and install the package in editable mode with development dependencies:

```bash
make venv
make install
```

Or run the commands manually:

```bash
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e ".[dev]"
```

---

## Development Workflow

Standard repository commands are defined in `Makefile`:

| Target | Command | Description |
| :--- | :--- | :--- |
| `make help` | Echo target summary | Display available `Makefile` targets. |
| `make venv` | `python3 -m venv .venv` | Create the local `.venv` virtual environment. |
| `make install` | `.venv/bin/pip install --upgrade pip` + `install -e ".[dev]"` | Upgrade `pip` and install the package with `[dev]` extras. |
| `make format` | `.venv/bin/ruff check --fix src tests` + `ruff format src tests` | Auto-fix safe Ruff issues and format `src` and `tests`. |
| `make lint` | `.venv/bin/ruff check src tests` + `ruff format --check src tests` | Verify Ruff lint rules and code formatting. |
| `make typecheck` | `.venv/bin/mypy src tests` | Run Mypy in strict mode across `src` and `tests`. |
| `make test` | `.venv/bin/pytest` | Run the Pytest suite (`-ra -q --strict-markers`). |
| `make check` | `lint typecheck test` | Run lint, typecheck, and test gates together. |
| `make audit` | `.venv/bin/the-sentinel audit . --mode audit` | Run an audit against the current repository and print JSON to `stdout`. |
| `make audit-with-report` | `.venv/bin/the-sentinel audit . --mode audit --output audit-report.json --output-md audit-report.md` | Run an audit and write both JSON (`audit-report.json`) and Markdown (`audit-report.md`) reports. |

---

## CLI Usage

```bash
.venv/bin/the-sentinel audit [path] [options]
```

Examples:

```bash
# Audit the current repository and print JSON to stdout
.venv/bin/the-sentinel audit .

# Audit another repository in enforce mode and write JSON + Markdown reports
.venv/bin/the-sentinel audit /path/to/target-repo \
  --mode enforce \
  --output audit-report.json \
  --output-md audit-report.md
```

### Options

| Argument / Flag | Default | Description |
| :--- | :--- | :--- |
| `path` | `.` | Positional target repository path. |
| `--mode {audit,enforce}` | `audit` | `audit` emits a non-blocking report for findings; `enforce` fails with exit code `1` on blocking (`CRITICAL`) violations. |
| `--baseline <path>` | Packaged `pyproject.base.toml` | Override the canonical baseline TOML file. |
| `--python-version <version>` | Runtime Python version | Override the `python_version` metadata recorded in the report. |
| `--output <path>` | `stdout` | Write the `AuditReportV1` JSON payload (including `run_id`) to a file. |
| `--output-md <path>` | Disabled | Write the rendered Markdown audit report to a file. |

### Checks Executed by `audit`

1. **`drift`:** Static `pyproject.toml` and `Makefile` comparison against the loaded baseline profile.
2. **`ruff`:** `ruff check --output-format json .`
3. **`mypy`:** `mypy --strict --output json .`
4. **`bandit`:** `bandit -r . -f json -q` (adds `-c pyproject.toml` when `pyproject.toml` exists in the repository root).
5. **`pip-audit`:** `pip-audit --format json --local --skip-editable` (injects
   `PIPAPI_PYTHON_LOCATION` and `VIRTUAL_ENV` when `.venv` is present in the
   target repository; filters IDs listed in
   `tool.the_sentinel.tools.pip_audit.ignore_vulns`).
6. **`gitleaks`:** When `tool.the_sentinel.tools.gitleaks.enabled` is `true`,
   runs `gitleaks detect --source . --report-format json --report-path -` with
   `--no-git` and/or `--redact` as configured in the baseline.

### Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Audit completed with zero tool execution errors (`error_tools == 0`), and in `enforce` mode with zero `CRITICAL` violations (`summary.passed == true`). |
| `1` | `enforce` mode failed due to one or more blocking (`CRITICAL`) violations with zero tool execution errors. |
| `2` | One or more tools exited with `status = "error"` (e.g., missing binary, timeout, JSON parse/schema failure, unexpected non-zero exit without findings, or a `CRITICAL` drift violation) or invalid CLI arguments/command. |

---

## Configuration Drift Rules

The drift engine evaluates `pyproject.toml` and `Makefile` compliance against
`baseline-v1` (`src/the_sentinel/baseline/pyproject.base.toml` and
`MakefileBaselineConfig` defaults in `src/the_sentinel/baseline/rules.py`).
Baseline metadata and tool options are configured under `[tool.the_sentinel]`.

### `pyproject.toml` Rules

| Code | Severity | Condition |
| :--- | :--- | :--- |
| `DRIFT-001` | `CRITICAL` | Missing `pyproject.toml` in the target repository root (short-circuits further drift checks). |
| `DRIFT-002` | `CRITICAL` | Unreadable or malformed TOML in `pyproject.toml` (short-circuits further drift checks). |
| `DRIFT-010` | `WARNING` | Missing required section from `tool.the_sentinel.required_sections` (`project.requires-python`, `tool.ruff`, `tool.ruff.lint`, `tool.ruff.format`, `tool.mypy`, `tool.bandit`). |
| `DRIFT-020` | `WARNING` | `project.requires-python` (when present) does not match the baseline (`>=3.14`). |
| `DRIFT-030` | `WARNING` | Missing required development dependency in `[project.optional-dependencies].dev` (`bandit`, `mypy`, `pip-audit`, `pytest`, `pytest-cov`, `ruff`). |
| `DRIFT-040` | `WARNING` | `tool.ruff.line-length` does not match the baseline (`100`). |
| `DRIFT-041` | `WARNING` | `tool.ruff.target-version` does not match the baseline (`py314`). |
| `DRIFT-042` | `WARNING` | Missing Ruff rule families in `tool.ruff.lint.select` (`E`, `W`, `F`, `I`, `B`, `C4`, `UP`, `SIM`, `RUF`, `S`, `ANN`). |
| `DRIFT-050` | `CRITICAL` | `tool.mypy.strict` does not match the baseline (`true`). |
| `DRIFT-051` | `WARNING` | `tool.mypy.python_version` does not match the baseline (`3.14`). |

### `Makefile` Structural Rules

| Code | Severity | Condition |
| :--- | :--- | :--- |
| `DRIFT-100` | `WARNING` / `CRITICAL` | Missing `Makefile` (`WARNING`) or unreadable `Makefile` (`CRITICAL`) in the target repository root. |
| `DRIFT-101` | `WARNING` | Missing mandatory target (`venv`, `install`, `format`, `lint`, `typecheck`, `test`, `check`). |
| `DRIFT-102` | `WARNING` | Mandatory target is not declared in `.PHONY` (when `require_phony = true`). |
| `DRIFT-103` | `WARNING` | Target recipe or prerequisites are missing an expected command/step or contain a disallowed pattern (e.g., `install` requires `pip install -e ".[dev]"` and forbids `.installed`; `format` requires `ruff check --fix` and `ruff format`; `lint` requires `ruff check` and `ruff format --check`; `typecheck` requires `mypy`; `test` requires `pytest`; `check` requires `lint`, `typecheck`, `test`). |

---

## Credentials & Environment Configuration

`the-sentinel audit` runs locally and deterministically without requiring API
credentials. For credentialed consumers, `the_sentinel.config` exposes
`get_config_dir()`, `get_credentials_dir()`, `get_gemini_env_path()`, and
`load_gemini_credentials()` (see `.env.example`):

| Variable | Default / Resolution | Purpose |
| :--- | :--- | :--- |
| `CONFIG_DIR` | `~/.config` | Base user configuration directory. |
| `GEMINI_ENV_PATH` | `${CONFIG_DIR}/credentials/api.env` | Credentials file defining `GEMINI_API_KEY` and `GEMINI_MODEL`. Relative paths and `${CONFIG_DIR}/` or `$CONFIG_DIR/` prefixes resolve against `CONFIG_DIR`. |

> **Migration note:** The legacy `CORE_LIB_CONFIG_DIR` fallback has been
> removed. Set `CONFIG_DIR` directly if you need a custom configuration
> directory.

`load_gemini_credentials()` reads strictly from the resolved credentials file without falling back to project-level `.env` files, process environment variables for the key/model, or hardcoded model identifiers. A missing or unreadable credentials file raises `RuntimeError`, and missing or empty `GEMINI_API_KEY` / `GEMINI_MODEL` values raise `ValueError`.

---

## Continuous Integration (CI)

GitHub Actions (`.github/workflows/ci.yml`) runs on pushes and pull requests targeting `main` across two jobs:

- **`quality-and-tests` (Python 3.14):** Installs `.[dev]` locally in editable
  mode and runs `ruff check src tests`, `ruff format --check src tests`,
  `mypy src tests`, `pytest`, `bandit -r . -f json -q -ll -c pyproject.toml`,
  and `pip-audit --strict --no-deps` against `pip freeze --exclude-editable`
  so the local editable `the-sentinel` package is excluded.
- **`secret-scan` (`fetch-depth: 0`):** Installs pinned `gitleaks`
  `v8.30.1` with SHA-256 checksum verification and runs
  `gitleaks detect --source . --redact --verbose`.

---

## Project Architecture

```text
the-sentinel/
├── .env.example
├── .gitignore
├── Makefile
├── README.md
├── pyproject.toml
├── .github/
│   ├── CODEOWNERS
│   └── workflows/
│       └── ci.yml                       # CI workflow (quality-and-tests, secret-scan)
├── src/
│   └── the_sentinel/
│       ├── __init__.py                  # Public package exports and __version__
│       ├── cli.py                       # CLI parser, audit orchestration, and exit codes
│       ├── config.py                    # Centralized CONFIG_DIR and credential path resolver
│       ├── baseline/
│       │   ├── pyproject.base.toml      # Canonical baseline profile (baseline-v1)
│       │   └── rules.py                 # Pydantic v2 baseline profile & Makefile rule models
│       ├── contracts/
│       │   ├── markdown.py              # Markdown report renderer
│       │   └── report_v1.py             # Versioned AuditReportV1 & Violation schemas
│       ├── engine/
│       │   ├── drift.py                 # pyproject.toml and unified drift detector
│       │   ├── git_meta.py              # Git repository metadata resolver
│       │   ├── makefile_drift.py        # Structural Makefile parser & validator
│       │   └── runner.py                # Subprocess execution wrapper with duration metrics
│       └── parsers/
│           ├── bandit.py                # Bandit JSON parser
│           ├── gitleaks.py              # Gitleaks JSON parser
│           ├── mypy.py                  # Mypy JSON-lines and text diagnostic parser
│           ├── pip_audit.py             # pip-audit JSON parser & DependencyRecord extractor
│           └── ruff.py                  # Ruff JSON parser
└── tests/
    ├── conftest.py
    ├── test_config.py
    ├── test_contracts.py
    ├── test_drift.py
    ├── test_parsers.py
    └── test_runner_and_pip_audit.py
```

---

## License

Distributed under the MIT License.

Developed and maintained by **João Pedro** ([@JoPedro15](https://github.com/JoPedro15)).
