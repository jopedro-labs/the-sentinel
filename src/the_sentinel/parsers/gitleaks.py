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


def parse_gitleaks_version(raw_version_output: str) -> str | None:
    """Extract semantic version string from `gitleaks version` output."""
    cleaned: str = raw_version_output.strip()
    if not cleaned:
        return None
    match: re.Match[str] | None = re.search(r"v?(\d+\.\d+\.\d+(?:[-+._a-zA-Z0-9]+)?)", cleaned)
    if match:
        return match.group(1)
    return cleaned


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


def parse_gitleaks_output(
    output: CommandOutput,
    tool_version: str | None = None,
    repo_root: Path | None = None,
) -> ToolExecutionResult:
    """Convert Gitleaks JSON output and subprocess status into a normalized ToolExecutionResult."""
    if not output.executable_found or output.timed_out:
        message: str = output.stderr.strip() or "Gitleaks executable unavailable or timed out."
        return ToolExecutionResult(
            tool="gitleaks",
            status=ToolStatus.ERROR,
            exit_code=output.exit_code,
            duration_ms=output.duration_ms,
            tool_version=tool_version,
            violations=[
                Violation(
                    tool="gitleaks",
                    code="GITLEAKS-EXEC-ERR",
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
                tool="gitleaks",
                status=ToolStatus.ERROR,
                exit_code=output.exit_code,
                duration_ms=output.duration_ms,
                tool_version=tool_version,
                violations=[
                    Violation(
                        tool="gitleaks",
                        code="GITLEAKS-PARSE-ERR",
                        severity=Severity.CRITICAL,
                        message=f"Failed to parse Gitleaks JSON output: {exc}",
                    )
                ],
            )

        if not isinstance(decoded, list):
            return ToolExecutionResult(
                tool="gitleaks",
                status=ToolStatus.ERROR,
                exit_code=output.exit_code,
                duration_ms=output.duration_ms,
                tool_version=tool_version,
                violations=[
                    Violation(
                        tool="gitleaks",
                        code="GITLEAKS-SCHEMA-ERR",
                        severity=Severity.CRITICAL,
                        message="Unexpected Gitleaks JSON payload format: expected a list.",
                    )
                ],
            )

        for item in decoded:
            if not isinstance(item, dict):
                continue

            rule_id: str = str(item.get("RuleID") or item.get("rule_id") or "SECRET-DETECTED")
            description: str = str(
                item.get("Description") or item.get("description") or "Potential secret detected."
            ).strip()
            raw_file: str | None = (
                str(item["File"])
                if item.get("File")
                else (str(item["file"]) if item.get("file") else None)
            )
            rel_path: str | None = _to_relative_path(raw_file, repo_root)

            raw_line: Any = item.get("StartLine") if "StartLine" in item else item.get("line")
            line: int | None = raw_line if isinstance(raw_line, int) and raw_line >= 1 else None

            raw_col: Any = item.get("StartColumn") if "StartColumn" in item else item.get("column")
            column: int | None = raw_col if isinstance(raw_col, int) and raw_col >= 1 else None

            violations.append(
                Violation(
                    tool="gitleaks",
                    code=rule_id,
                    severity=Severity.CRITICAL,
                    message=description,
                    file_path=rel_path,
                    line=line,
                    column=column,
                )
            )

    # Gitleaks exits with 0 when no leaks are found, 1 when leaks are detected,
    # and >=2 (or unexpected non-zero without findings) on CLI/runtime errors.
    if output.exit_code == 0 and not violations:
        status: ToolStatus = ToolStatus.PASSED
    elif output.exit_code in (0, 1) and violations:
        status = ToolStatus.FAILED
    elif output.exit_code == 1 and not violations:
        status = ToolStatus.ERROR
        violations.append(
            Violation(
                tool="gitleaks",
                code="GITLEAKS-EXIT-1",
                severity=Severity.CRITICAL,
                message=(
                    output.stderr.strip()
                    or "Gitleaks exited with code 1 without reported findings."
                ),
            )
        )
    else:
        status = ToolStatus.ERROR
        if not violations:
            violations.append(
                Violation(
                    tool="gitleaks",
                    code=f"GITLEAKS-EXIT-{output.exit_code}",
                    severity=Severity.CRITICAL,
                    message=(
                        output.stderr.strip()
                        or f"Gitleaks failed with exit code {output.exit_code}."
                    ),
                )
            )

    return ToolExecutionResult(
        tool="gitleaks",
        status=status,
        exit_code=output.exit_code,
        duration_ms=output.duration_ms,
        tool_version=tool_version,
        violations=violations,
    )
