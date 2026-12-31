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

_LINE_PATTERN: re.Pattern[str] = re.compile(
    r"^(?P<file>[^:\n]+):(?P<line>\d+)(?::(?P<col>\d+))?:\s*"
    r"(?P<level>error|warning|note):\s*(?P<message>.+?)"
    r"(?:\s+\[(?P<code>[a-zA-Z0-9_-]+)\])?\s*$"
)


def parse_mypy_version(raw_version_output: str) -> str | None:
    """Extract semantic version string from `mypy --version` output."""
    cleaned: str = raw_version_output.strip()
    if not cleaned:
        return None
    match: re.Match[str] | None = re.search(r"\b(\d+\.\d+\.\d+(?:[-+._a-zA-Z0-9]+)?)\b", cleaned)
    if match:
        return match.group(1)
    return cleaned


def _map_mypy_severity(level: str, code: str) -> Severity:
    """Map Mypy diagnostic severity and error code to normalized Severity."""
    normalized_level: str = level.strip().lower()
    normalized_code: str = code.strip().lower()
    if normalized_level == "error":
        if normalized_code in {"no-any-return", "arg-type", "assignment", "return-value"}:
            return Severity.CRITICAL
        return Severity.WARNING
    if normalized_level == "warning":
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


def _parse_json_lines(raw_text: str, repo_root: Path | None) -> list[Violation] | None:
    """Parse newline-delimited JSON objects emitted by `mypy --output json`."""
    violations: list[Violation] = []
    parsed_any: bool = False

    for raw_line in raw_text.splitlines():
        line_str: str = raw_line.strip()
        if not line_str:
            continue
        try:
            obj: Any = json.loads(line_str)
        except json.JSONDecodeError:
            if not parsed_any:
                return None
            continue

        if not isinstance(obj, dict):
            if not parsed_any:
                return None
            continue

        parsed_any = True
        severity_raw: str = str(obj.get("severity") or "error").lower()
        if severity_raw == "note":
            continue

        code: str = str(obj.get("code") or "mypy-error")
        message: str = str(obj.get("message") or "Mypy type check issue.")
        rel_path: str | None = _to_relative_path(obj.get("file"), repo_root)

        raw_line_no: Any = obj.get("line")
        raw_col_no: Any = obj.get("column")
        line_no: int | None = (
            raw_line_no if isinstance(raw_line_no, int) and raw_line_no >= 1 else None
        )
        col_no: int | None = raw_col_no if isinstance(raw_col_no, int) and raw_col_no >= 1 else None

        violations.append(
            Violation(
                tool="mypy",
                code=code,
                severity=_map_mypy_severity(severity_raw, code),
                message=message,
                file_path=rel_path,
                line=line_no,
                column=col_no,
            )
        )

    return violations if parsed_any else None


def _parse_text_lines(raw_text: str, repo_root: Path | None) -> list[Violation]:
    """Fallback parser for standard `file:line:col: severity: message [code]` output."""
    violations: list[Violation] = []
    for raw_line in raw_text.splitlines():
        match: re.Match[str] | None = _LINE_PATTERN.match(raw_line.strip())
        if not match:
            continue

        level: str = match.group("level")
        if level == "note":
            continue

        code: str = match.group("code") or "mypy-error"
        message: str = match.group("message").strip()
        rel_path: str | None = _to_relative_path(match.group("file"), repo_root)

        line_no: int = int(match.group("line"))
        col_raw: str | None = match.group("col")
        col_no: int | None = int(col_raw) if col_raw and int(col_raw) >= 1 else None

        violations.append(
            Violation(
                tool="mypy",
                code=code,
                severity=_map_mypy_severity(level, code),
                message=message,
                file_path=rel_path,
                line=line_no if line_no >= 1 else None,
                column=col_no,
            )
        )

    return violations


def parse_mypy_output(
    output: CommandOutput,
    tool_version: str | None = None,
    repo_root: Path | None = None,
) -> ToolExecutionResult:
    """Convert Mypy execution output into a normalized ToolExecutionResult."""
    if not output.executable_found or output.timed_out:
        message: str = output.stderr.strip() or "Mypy executable unavailable or timed out."
        return ToolExecutionResult(
            tool="mypy",
            status=ToolStatus.ERROR,
            exit_code=output.exit_code,
            duration_ms=output.duration_ms,
            tool_version=tool_version,
            violations=[
                Violation(
                    tool="mypy",
                    code="MYPY-EXEC-ERR",
                    severity=Severity.CRITICAL,
                    message=message,
                )
            ],
        )

    combined_text: str = "\n".join(part for part in (output.stdout, output.stderr) if part.strip())
    violations: list[Violation] | None = None

    if combined_text.strip():
        violations = _parse_json_lines(combined_text, repo_root)
        if violations is None:
            violations = _parse_text_lines(combined_text, repo_root)

    parsed_violations: list[Violation] = violations or []

    # Mypy exit codes: 0 = success, 1 = type errors found, >=2 = fatal/config error.
    if output.exit_code == 0 and not parsed_violations:
        status: ToolStatus = ToolStatus.PASSED
    elif output.exit_code in (0, 1) and parsed_violations:
        status = ToolStatus.FAILED
    elif output.exit_code == 1 and not parsed_violations:
        status = ToolStatus.ERROR
        parsed_violations.append(
            Violation(
                tool="mypy",
                code="MYPY-EXIT-1",
                severity=Severity.CRITICAL,
                message=output.stderr.strip() or "Mypy exited with code 1 without findings.",
            )
        )
    else:
        status = ToolStatus.ERROR
        if not parsed_violations:
            parsed_violations.append(
                Violation(
                    tool="mypy",
                    code=f"MYPY-EXIT-{output.exit_code}",
                    severity=Severity.CRITICAL,
                    message=(
                        output.stderr.strip() or f"Mypy failed with exit code {output.exit_code}."
                    ),
                )
            )

    return ToolExecutionResult(
        tool="mypy",
        status=status,
        exit_code=output.exit_code,
        duration_ms=output.duration_ms,
        tool_version=tool_version,
        violations=parsed_violations,
    )
