import json
import re
from pathlib import Path
from typing import Any

from the_sentinel.contracts.report_v1 import (
    Severity,
    ToolExecutionResult,
    ToolStatus,
    Violation,
)
from the_sentinel.engine.runner import CommandOutput


def parse_ruff_version(raw_version_output: str) -> str | None:
    """Extract semantic version string from `ruff --version` output."""
    cleaned: str = raw_version_output.strip()
    if not cleaned:
        return None
    match: re.Match[str] | None = re.search(r"\b(\d+\.\d+\.\d+(?:[-+._a-zA-Z0-9]+)?)\b", cleaned)
    if match:
        return match.group(1)
    return cleaned


def _map_ruff_severity(code: str) -> Severity:
    """Map Ruff rule codes deterministically to normalized report severities."""
    normalized: str = code.strip().upper()
    if normalized.startswith("S"):
        return Severity.CRITICAL
    if normalized.startswith(("E", "F", "B", "ANN", "UP", "RUF")):
        return Severity.WARNING
    return Severity.INFO


def _to_relative_path(filename: str | None, repo_root: Path | None) -> str | None:
    """Normalize file paths to be relative to repo_root when possible."""
    if not filename:
        return None
    path: Path = Path(filename)
    if repo_root is not None:
        try:
            resolved_file: Path = path.resolve()
            resolved_root: Path = repo_root.resolve()
            return str(resolved_file.relative_to(resolved_root))
        except ValueError:
            pass
    return str(path)


def parse_ruff_output(
    output: CommandOutput,
    tool_version: str | None = None,
    repo_root: Path | None = None,
) -> ToolExecutionResult:
    """Convert Ruff JSON output and subprocess status into a normalized ToolExecutionResult."""
    if not output.executable_found or output.timed_out:
        message: str = output.stderr.strip() or "Ruff executable unavailable or timed out."
        return ToolExecutionResult(
            tool="ruff",
            status=ToolStatus.ERROR,
            exit_code=output.exit_code,
            duration_ms=output.duration_ms,
            tool_version=tool_version,
            violations=[
                Violation(
                    tool="ruff",
                    code="RUFF-EXEC-ERR",
                    severity=Severity.CRITICAL,
                    message=message,
                )
            ],
        )

    raw_stdout: str = output.stdout.strip()
    violations: list[Violation] = []

    if raw_stdout:
        try:
            decoded: Any = json.loads(raw_stdout)
        except json.JSONDecodeError as exc:
            return ToolExecutionResult(
                tool="ruff",
                status=ToolStatus.ERROR,
                exit_code=output.exit_code,
                duration_ms=output.duration_ms,
                tool_version=tool_version,
                violations=[
                    Violation(
                        tool="ruff",
                        code="RUFF-PARSE-ERR",
                        severity=Severity.CRITICAL,
                        message=f"Failed to parse Ruff JSON output: {exc}",
                    )
                ],
            )

        if not isinstance(decoded, list):
            return ToolExecutionResult(
                tool="ruff",
                status=ToolStatus.ERROR,
                exit_code=output.exit_code,
                duration_ms=output.duration_ms,
                tool_version=tool_version,
                violations=[
                    Violation(
                        tool="ruff",
                        code="RUFF-SCHEMA-ERR",
                        severity=Severity.CRITICAL,
                        message="Unexpected Ruff JSON payload format: expected a list.",
                    )
                ],
            )

        for item in decoded:
            if not isinstance(item, dict):
                continue

            code: str = str(item.get("code") or "UNKNOWN")
            message_text: str = str(item.get("message") or "Ruff rule violation.")
            rel_path: str | None = _to_relative_path(item.get("filename"), repo_root)

            raw_location: Any = item.get("location")
            location: dict[str, Any] = raw_location if isinstance(raw_location, dict) else {}
            raw_row: Any = location.get("row")
            raw_col: Any = location.get("column")
            line: int | None = raw_row if isinstance(raw_row, int) and raw_row >= 1 else None
            column: int | None = raw_col if isinstance(raw_col, int) and raw_col >= 1 else None

            violations.append(
                Violation(
                    tool="ruff",
                    code=code,
                    severity=_map_ruff_severity(code),
                    message=message_text,
                    file_path=rel_path,
                    line=line,
                    column=column,
                )
            )

    # Ruff exits with 0 when no lint violations are found, 1 when violations exist,
    # and >=2 (or unexpected non-zero without violations) on CLI/config/IO errors.
    if output.exit_code == 0 and not violations:
        status: ToolStatus = ToolStatus.PASSED
    elif output.exit_code in (0, 1) and violations:
        status = ToolStatus.FAILED
    elif output.exit_code == 1 and not violations:
        status = ToolStatus.ERROR
        violations.append(
            Violation(
                tool="ruff",
                code="RUFF-EXIT-1",
                severity=Severity.CRITICAL,
                message=output.stderr.strip() or "Ruff exited with code 1 without findings.",
            )
        )
    else:
        status = ToolStatus.ERROR
        if not violations:
            violations.append(
                Violation(
                    tool="ruff",
                    code=f"RUFF-EXIT-{output.exit_code}",
                    severity=Severity.CRITICAL,
                    message=(
                        output.stderr.strip() or f"Ruff failed with exit code {output.exit_code}."
                    ),
                )
            )

    return ToolExecutionResult(
        tool="ruff",
        status=status,
        exit_code=output.exit_code,
        duration_ms=output.duration_ms,
        tool_version=tool_version,
        violations=violations,
    )
