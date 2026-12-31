import subprocess
from pathlib import Path

import pytest

from the_sentinel.baseline.rules import BaselineProfile, load_baseline_profile
from the_sentinel.engine.runner import CommandOutput


@pytest.fixture
def canonical_baseline() -> BaselineProfile:
    """Load the packaged canonical baseline profile."""
    return load_baseline_profile()


@pytest.fixture
def make_command_output() -> type[CommandOutput]:
    """Expose CommandOutput factory for deterministic parser tests."""
    return CommandOutput


def _init_git_repo(repo_dir: Path) -> None:
    """Initialize a minimal local Git repository with an initial commit."""
    subprocess.run(["git", "init", "-b", "main"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@jopedro-labs.local"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "The Sentinel Test"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "Initial test commit"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def compliant_repo(tmp_path: Path) -> Path:
    """Create a temporary Git repository aligned with the canonical baseline."""
    repo_dir: Path = tmp_path / "compliant-sample"
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "src").mkdir()
    (repo_dir / "tests").mkdir()

    pyproject_content: str = """
[project]
name = "compliant-sample"
version = "0.1.0"
requires-python = ">=3.14"

[project.optional-dependencies]
dev = [
    "bandit>=1.8.0",
    "mypy>=1.14.0",
    "pip-audit>=2.7.3",
    "pytest>=8.3.0",
    "pytest-cov>=6.0.0",
    "ruff>=0.9.0",
]

[tool.ruff]
target-version = "py314"
line-length = 100

[tool.ruff.lint]
select = ["E", "W", "F", "I", "B", "C4", "UP", "SIM", "RUF", "S", "ANN"]

[tool.ruff.format]
quote-style = "double"

[tool.mypy]
python_version = "3.14"
strict = true

[tool.bandit]
exclude_dirs = ["tests", ".venv"]
""".strip()

    makefile_content: str = (
        ".PHONY: venv install format lint typecheck test check\n\n"
        "venv:\n"
        "\tpython3 -m venv .venv\n\n"
        "install:\n"
        '\t.venv/bin/pip install -e ".[dev]"\n\n'
        "format:\n"
        "\t.venv/bin/ruff check --fix src tests\n"
        "\t.venv/bin/ruff format src tests\n\n"
        "lint:\n"
        "\t.venv/bin/ruff check src tests\n"
        "\t.venv/bin/ruff format --check src tests\n\n"
        "typecheck:\n"
        "\t.venv/bin/mypy src tests\n\n"
        "test:\n"
        "\t.venv/bin/pytest\n\n"
        "check: lint typecheck test\n"
    )

    (repo_dir / "pyproject.toml").write_text(pyproject_content + "\n", encoding="utf-8")
    (repo_dir / "Makefile").write_text(makefile_content, encoding="utf-8")
    _init_git_repo(repo_dir)
    return repo_dir


@pytest.fixture
def drifted_repo(tmp_path: Path) -> Path:
    """Create a temporary Git repository exhibiting multiple configuration drifts."""
    repo_dir: Path = tmp_path / "drifted-sample"
    repo_dir.mkdir(parents=True, exist_ok=True)

    pyproject_content: str = """
[project]
name = "drifted-sample"
version = "0.1.0"
requires-python = ">=3.10"

[project.optional-dependencies]
dev = [
    "pytest>=7.0",
    "ruff>=0.4",
]

[tool.ruff]
target-version = "py310"
line-length = 88

[tool.ruff.lint]
select = ["E", "F"]

[tool.mypy]
python_version = "3.10"
strict = false
""".strip()

    (repo_dir / "pyproject.toml").write_text(pyproject_content + "\n", encoding="utf-8")
    _init_git_repo(repo_dir)
    return repo_dir
