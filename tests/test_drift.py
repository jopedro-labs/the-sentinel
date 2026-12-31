from pathlib import Path

from the_sentinel.baseline.rules import BaselineProfile
from the_sentinel.contracts.report_v1 import Severity, Violation
from the_sentinel.engine.drift import detect_configuration_drift


def test_drift_none_on_compliant_repo(
    compliant_repo: Path,
    canonical_baseline: BaselineProfile,
) -> None:
    violations: list[Violation] = detect_configuration_drift(
        target_repo_path=compliant_repo,
        baseline=canonical_baseline,
    )
    assert violations == []


def test_drift_missing_pyproject_is_critical(
    tmp_path: Path,
    canonical_baseline: BaselineProfile,
) -> None:
    empty_repo: Path = tmp_path / "empty-repo"
    empty_repo.mkdir()

    violations: list[Violation] = detect_configuration_drift(
        target_repo_path=empty_repo,
        baseline=canonical_baseline,
    )
    assert len(violations) == 1
    assert violations[0].code == "DRIFT-001"
    assert violations[0].severity == Severity.CRITICAL


def test_drift_detects_multiple_mismatches(
    drifted_repo: Path,
    canonical_baseline: BaselineProfile,
) -> None:
    violations: list[Violation] = detect_configuration_drift(
        target_repo_path=drifted_repo,
        baseline=canonical_baseline,
    )
    codes: set[str] = {v.code for v in violations}

    assert "DRIFT-010" in codes  # missing tool.ruff.format / tool.bandit
    assert "DRIFT-020" in codes  # requires-python mismatch
    assert "DRIFT-030" in codes  # missing dev tools (mypy, bandit, pip-audit, pytest-cov)
    assert "DRIFT-040" in codes  # line-length mismatch
    assert "DRIFT-041" in codes  # target-version mismatch
    assert "DRIFT-042" in codes  # missing ruff lint rules
    assert "DRIFT-050" in codes  # mypy strict = false (CRITICAL)
    assert "DRIFT-051" in codes  # mypy python_version mismatch

    mypy_strict_violation: Violation = next(v for v in violations if v.code == "DRIFT-050")
    assert mypy_strict_violation.severity == Severity.CRITICAL


def test_drift_detects_makefile_non_phony_and_skip_pattern(
    compliant_repo: Path,
    canonical_baseline: BaselineProfile,
) -> None:
    bad_makefile: str = """
install:
\ttouch .venv/.installed
\t@echo "skipping install"
"""
    (compliant_repo / "Makefile").write_text(bad_makefile.lstrip(), encoding="utf-8")

    violations: list[Violation] = detect_configuration_drift(
        target_repo_path=compliant_repo,
        baseline=canonical_baseline,
    )
    codes: set[str] = {v.code for v in violations}
    assert "DRIFT-101" in codes
    assert "DRIFT-102" in codes
    assert "DRIFT-103" in codes
