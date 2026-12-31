import tomllib
from pathlib import Path
from typing import Any

from the_sentinel.baseline.rules import BaselineProfile
from the_sentinel.contracts.report_v1 import Severity, Violation
from the_sentinel.engine.makefile_drift import detect_makefile_drift


def _resolve_dotted(data: dict[str, Any], dotted_path: str) -> tuple[bool, Any]:
    """Return whether a dot-separated path exists in a nested dictionary and its value."""
    current: Any = data
    for segment in dotted_path.split("."):
        if not isinstance(current, dict) or segment not in current:
            return False, None
        current = current[segment]
    return True, current


def _extract_package_name(spec: str) -> str:
    """Extract normalized package name from a PEP 508 dependency specifier."""
    cleaned: str = spec.strip()
    for sep in (">=", "<=", "==", "!=", "~=", ">", "<", "[", ";", "@"):
        if sep in cleaned:
            cleaned = cleaned.split(sep, maxsplit=1)[0]
    return cleaned.strip().lower().replace("_", "-")


def detect_configuration_drift(
    target_repo_path: Path,
    baseline: BaselineProfile,
) -> list[Violation]:
    """Detect configuration drift between a target repository and the canonical baseline."""
    violations: list[Violation] = []
    repo_root: Path = target_repo_path.resolve()
    pyproject_path: Path = repo_root / "pyproject.toml"

    if not pyproject_path.exists() or not pyproject_path.is_file():
        violations.append(
            Violation(
                tool="drift",
                code="DRIFT-001",
                severity=Severity.CRITICAL,
                message="Missing required pyproject.toml file in target repository.",
                file_path="pyproject.toml",
            )
        )
        return violations

    try:
        raw_text: str = pyproject_path.read_text(encoding="utf-8")
        target_data: dict[str, Any] = tomllib.loads(raw_text)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        violations.append(
            Violation(
                tool="drift",
                code="DRIFT-002",
                severity=Severity.CRITICAL,
                message=f"Failed to read or parse pyproject.toml: {exc}",
                file_path="pyproject.toml",
            )
        )
        return violations

    # 1. Check required sections declared in baseline
    for section_path in baseline.sentinel.required_sections:
        exists, _ = _resolve_dotted(target_data, section_path)
        if not exists:
            violations.append(
                Violation(
                    tool="drift",
                    code="DRIFT-010",
                    severity=Severity.WARNING,
                    message=f"Missing baseline section '{section_path}' in pyproject.toml.",
                    file_path="pyproject.toml",
                )
            )

    # 2. Check requires-python
    has_req_py, target_requires_python = _resolve_dotted(target_data, "project.requires-python")
    if has_req_py and str(target_requires_python) != baseline.requires_python:
        violations.append(
            Violation(
                tool="drift",
                code="DRIFT-020",
                severity=Severity.WARNING,
                message=(
                    f"requires-python is '{target_requires_python}', "
                    f"expected '{baseline.requires_python}'."
                ),
                file_path="pyproject.toml",
            )
        )

    # 3. Check dev optional dependencies
    optional_deps: dict[str, Any] = target_data.get("project", {}).get("optional-dependencies", {})
    target_dev_raw: list[str] = (
        list(optional_deps.get("dev", [])) if isinstance(optional_deps, dict) else []
    )
    target_dev_packages: set[str] = {_extract_package_name(item) for item in target_dev_raw}

    for expected_dep in baseline.dev_dependencies:
        pkg_name: str = _extract_package_name(expected_dep)
        if pkg_name not in target_dev_packages:
            violations.append(
                Violation(
                    tool="drift",
                    code="DRIFT-030",
                    severity=Severity.WARNING,
                    message=(
                        f"Missing expected dev dependency '{pkg_name}' "
                        f"(baseline spec: '{expected_dep}')."
                    ),
                    file_path="pyproject.toml",
                )
            )

    # 4. Check Ruff key settings
    ruff_target: dict[str, Any] = target_data.get("tool", {}).get("ruff", {})
    if isinstance(ruff_target, dict):
        expected_line_length: Any = baseline.ruff.get("line-length")
        if (
            expected_line_length is not None
            and ruff_target.get("line-length") != expected_line_length
        ):
            violations.append(
                Violation(
                    tool="drift",
                    code="DRIFT-040",
                    severity=Severity.WARNING,
                    message=(
                        f"ruff line-length is '{ruff_target.get('line-length')}', "
                        f"expected '{expected_line_length}'."
                    ),
                    file_path="pyproject.toml",
                )
            )

        expected_target_version: Any = baseline.ruff.get("target-version")
        if (
            expected_target_version is not None
            and ruff_target.get("target-version") != expected_target_version
        ):
            violations.append(
                Violation(
                    tool="drift",
                    code="DRIFT-041",
                    severity=Severity.WARNING,
                    message=(
                        f"ruff target-version is '{ruff_target.get('target-version')}', "
                        f"expected '{expected_target_version}'."
                    ),
                    file_path="pyproject.toml",
                )
            )

        ruff_lint_target: dict[str, Any] = ruff_target.get("lint", {})
        expected_select: list[str] = list(baseline.ruff.get("lint", {}).get("select", []))
        if isinstance(ruff_lint_target, dict) and expected_select:
            actual_select: set[str] = set(ruff_lint_target.get("select", []))
            missing_rules: list[str] = [
                rule for rule in expected_select if rule not in actual_select
            ]
            if missing_rules:
                violations.append(
                    Violation(
                        tool="drift",
                        code="DRIFT-042",
                        severity=Severity.WARNING,
                        message=f"Missing ruff lint rules: {', '.join(missing_rules)}.",
                        file_path="pyproject.toml",
                    )
                )

    # 5. Check Mypy strictness baseline
    mypy_target: dict[str, Any] = target_data.get("tool", {}).get("mypy", {})
    if isinstance(mypy_target, dict):
        expected_strict: bool = bool(baseline.mypy.get("strict", True))
        if mypy_target.get("strict") is not expected_strict:
            violations.append(
                Violation(
                    tool="drift",
                    code="DRIFT-050",
                    severity=Severity.CRITICAL,
                    message=(
                        f"mypy strict is '{mypy_target.get('strict')}', "
                        f"expected '{expected_strict}'."
                    ),
                    file_path="pyproject.toml",
                )
            )

        expected_py_ver: Any = baseline.mypy.get("python_version")
        if expected_py_ver is not None and mypy_target.get("python_version") != expected_py_ver:
            violations.append(
                Violation(
                    tool="drift",
                    code="DRIFT-051",
                    severity=Severity.WARNING,
                    message=(
                        f"mypy python_version is '{mypy_target.get('python_version')}', "
                        f"expected '{expected_py_ver}'."
                    ),
                    file_path="pyproject.toml",
                )
            )
    # 6. Check Makefile structural rules
    violations.extend(
        detect_makefile_drift(
            target_repo_path=repo_root,
            config=baseline.sentinel.makefile,
        )
    )

    return violations
