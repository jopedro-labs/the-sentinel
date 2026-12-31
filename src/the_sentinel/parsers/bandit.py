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


def parse_bandit_version(raw_version_output: str) -> str | None:
    """Extract semantic version string from `bandit --version` output."""
    cleaned: str = raw_version_output.strip()
    if not cleaned:
        return None
    match: re.Match[str] | None = re.search(r"\b(\d+\.\d+\.\d+(?:[-+._a-zA-Z0-9]+)?)\b", cleaned)
    if match:
        return match.group(1)
    return cleaned


def _map_bandit_severity(issue_severity: str) -> Severity:
    """Map Bandit issue severity ('LOW', 'MEDIUM', 'HIGH') to normalized Severity."""
    normalized: str = issue_severity.strip().upper()
    if normalized == "HIGH":
        return Severity.CRITICAL
    if normalized == "MEDIUM":
        return Severity.WARNING
    return Severity.INFO


def _to_relative_path(filename: str | None, repo_root: Path | None) -> str | None:
    """Normalize file paths relative to repo_root when possible."""
    if not filename:
        return None
    path: Path = Path(filename)
    if repo_root is not None:
        try:
            return str(path.resolve().relative_to(repo_root.resolve()))
        except ValueError:
            pass
    return str(path)


def parse_bandit_output(
    output: CommandOutput,
    tool_version: str | None = None,
    repo_root: Path | None = None,
) -> ToolExecutionResult:
    """Convert Bandit JSON output and subprocess status into a normalized ToolExecutionResult."""
    if not output.executable_found or output.timed_out:
        message: str = output.stderr.strip() or "Bandit executable unavailable or timed out."
        return ToolExecutionResult(
            tool="bandit",
            status=ToolStatus.ERROR,
            exit_code=output.exit_code,
            duration_ms=output.duration_ms,
            tool_version=tool_version,
            violations=[
                Violation(
                    tool="bandit",
                    code="BANDIT-EXEC-ERR",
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
                tool="bandit",
                status=ToolStatus.ERROR,
                exit_code=output.exit_code,
                duration_ms=output.duration_ms,
                tool_version=tool_version,
                violations=[
                    Violation(
                        tool="bandit",
                        code="BANDIT-PARSE-ERR",
                        severity=Severity.CRITICAL,
                        message=f"Failed to parse Bandit JSON output: {exc}",
                    )
                ],
            )

        if not isinstance(decoded, dict):
            return ToolExecutionResult(
                tool="bandit",
                status=ToolStatus.ERROR,
                exit_code=output.exit_code,
                duration_ms=output.duration_ms,
                tool_version=tool_version,
                violations=[
                    Violation(
                        tool="bandit",
                        code="BANDIT-SCHEMA-ERR",
                        severity=Severity.CRITICAL,
                        message="Unexpected Bandit JSON payload format: expected an object.",
                    )
                ],
            )

        raw_results: Any = decoded.get("results", [])
        if isinstance(raw_results, list):
            for item in raw_results:
                if not isinstance(item, dict):
                    continue

                code: str = str(item.get("test_id") or "BANDIT-ISSUE")
                issue_sev: str = str(item.get("issue_severity") or "LOW")
                confidence: str = str(item.get("issue_confidence") or "").strip()
                base_msg: str = str(item.get("issue_text") or "Security issue detected by Bandit.")
                violation_message: str = (
                    f"{base_msg} [confidence: {confidence}]" if confidence else base_msg
                )

                rel_path: str | None = _to_relative_path(item.get("filename"), repo_root)

                raw_line: Any = item.get("line_number")
                line: int | None = raw_line if isinstance(raw_line, int) and raw_line >= 1 else None

                raw_col: Any = item.get("col_offset")
                column: int | None = (
                    raw_col + 1 if isinstance(raw_col, int) and raw_col >= 0 else None
                )

                violations.append(
                    Violation(
                        tool="bandit",
                        code=code,
                        severity=_map_bandit_severity(issue_sev),
                        message=violation_message,
                        file_path=rel_path,
                        line=line,
                        column=column,
                    )
                )

    # Bandit exits with 0 when no issues are found, 1 when issues are found,
    # and >=2 (or unexpected non-zero without findings) on CLI/runtime errors.
    if output.exit_code == 0 and not violations:
        status: ToolStatus = ToolStatus.PASSED
    elif output.exit_code in (0, 1) and violations:
        status = ToolStatus.FAILED
    elif output.exit_code == 1 and not violations:
        status = ToolStatus.ERROR
        violations.append(
            Violation(
                tool="bandit",
                code="BANDIT-EXIT-1",
                severity=Severity.CRITICAL,
                message=output.stderr.strip() or "Bandit exited with code 1 without findings.",
            )
        )
    else:
        status = ToolStatus.ERROR
        if not violations:
            violations.append(
                Violation(
                    tool="bandit",
                    code=f"BANDIT-EXIT-{output.exit_code}",
                    severity=Severity.CRITICAL,
                    message=(
                        output.stderr.strip() or f"Bandit failed with exit code {output.exit_code}."
                    ),
                )
            )

    return ToolExecutionResult(
        tool="bandit",
        status=status,
        exit_code=output.exit_code,
        duration_ms=output.duration_ms,
        tool_version=tool_version,
        violations=violations,
    )
