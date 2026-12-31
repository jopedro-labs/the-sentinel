import json
import re
from typing import Any

from the_sentinel.contracts.report_v1 import (
    DependencyRecord,
    Severity,
    ToolExecutionResult,
    ToolStatus,
    Violation,
)
from the_sentinel.engine.runner import CommandOutput


def parse_pip_audit_version(raw_version_output: str) -> str | None:
    """Extract semantic version string from `pip-audit --version` output."""
    cleaned: str = raw_version_output.strip()
    if not cleaned:
        return None
    match: re.Match[str] | None = re.search(r"\b(\d+\.\d+\.\d+(?:[-+._a-zA-Z0-9]+)?)\b", cleaned)
    if match:
        return match.group(1)
    return cleaned


def _format_vuln_message(
    package_name: str,
    installed_version: str | None,
    vuln: dict[str, Any],
) -> str:
    """Build a concise, deterministic message for a known dependency vulnerability."""
    vuln_id: str = str(vuln.get("id") or "UNKNOWN-CVE")
    description: str = str(vuln.get("description") or "").strip()
    raw_fixes: Any = vuln.get("fix_versions", [])
    fixes: list[str] = [str(item) for item in raw_fixes] if isinstance(raw_fixes, list) else []

    ver_label: str = installed_version or "unknown"
    fix_part: str = f" Fix versions: {', '.join(fixes)}." if fixes else " No fix version listed."
    if description:
        return f"{package_name}=={ver_label} affected by {vuln_id}: {description}{fix_part}"
    return f"{package_name}=={ver_label} affected by {vuln_id}.{fix_part}"


def parse_pip_audit_output(
    output: CommandOutput,
    tool_version: str | None = None,
    ignore_vulns: set[str] | None = None,
) -> tuple[ToolExecutionResult, list[DependencyRecord]]:
    """Convert `pip-audit -f json` output into ToolExecutionResult and DependencyRecord list.

    Handles skipped editable distributions gracefully both from JSON dependency payloads
    and exit-code-1 stderr messages.
    """
    ignored_ids: set[str] = {vuln_id.strip().upper() for vuln_id in (ignore_vulns or set())}
    dependencies: list[DependencyRecord] = []

    if not output.executable_found or output.timed_out:
        message: str = output.stderr.strip() or "pip-audit executable unavailable or timed out."
        result = ToolExecutionResult(
            tool="pip-audit",
            status=ToolStatus.ERROR,
            exit_code=output.exit_code,
            duration_ms=output.duration_ms,
            tool_version=tool_version,
            violations=[
                Violation(
                    tool="pip-audit",
                    code="PIP-AUDIT-EXEC-ERR",
                    severity=Severity.CRITICAL,
                    message=message,
                )
            ],
        )
        return result, dependencies

    raw_stdout: str = output.stdout.strip()
    violations: list[Violation] = []

    if raw_stdout:
        try:
            decoded: Any = json.loads(raw_stdout)
        except json.JSONDecodeError as exc:
            result = ToolExecutionResult(
                tool="pip-audit",
                status=ToolStatus.ERROR,
                exit_code=output.exit_code,
                duration_ms=output.duration_ms,
                tool_version=tool_version,
                violations=[
                    Violation(
                        tool="pip-audit",
                        code="PIP-AUDIT-PARSE-ERR",
                        severity=Severity.CRITICAL,
                        message=f"Failed to parse pip-audit JSON output: {exc}",
                    )
                ],
            )
            return result, dependencies

        raw_deps: list[Any]
        if isinstance(decoded, dict) and isinstance(decoded.get("dependencies"), list):
            raw_deps = decoded["dependencies"]
        elif isinstance(decoded, list):
            raw_deps = decoded
        else:
            result = ToolExecutionResult(
                tool="pip-audit",
                status=ToolStatus.ERROR,
                exit_code=output.exit_code,
                duration_ms=output.duration_ms,
                tool_version=tool_version,
                violations=[
                    Violation(
                        tool="pip-audit",
                        code="PIP-AUDIT-SCHEMA-ERR",
                        severity=Severity.CRITICAL,
                        message="Unexpected pip-audit JSON structure.",
                    )
                ],
            )
            return result, dependencies

        for dep_entry in raw_deps:
            if not isinstance(dep_entry, dict):
                continue

            pkg_name: str = str(dep_entry.get("name") or "").strip()
            if not pkg_name:
                continue

            raw_ver: Any = dep_entry.get("version")
            installed_ver: str | None = str(raw_ver).strip() if raw_ver else None

            dependencies.append(
                DependencyRecord(
                    name=pkg_name,
                    declared_spec=None,
                    installed_version=installed_ver,
                    group="environment",
                )
            )

            vulns_list: Any = dep_entry.get("vulns", [])
            if not isinstance(vulns_list, list):
                continue

            for vuln in vulns_list:
                if not isinstance(vuln, dict):
                    continue
                vuln_id: str = str(vuln.get("id") or "UNKNOWN-CVE").strip()
                if vuln_id.upper() in ignored_ids:
                    continue

                violations.append(
                    Violation(
                        tool="pip-audit",
                        code=vuln_id,
                        severity=Severity.CRITICAL,
                        message=_format_vuln_message(pkg_name, installed_ver, vuln),
                        file_path=None,
                        line=None,
                        column=None,
                    )
                )

    # pip-audit exits with 0 when no vulnerabilities are found and 1 when vulnerabilities exist.
    if output.exit_code == 0 and not violations:
        status: ToolStatus = ToolStatus.PASSED
    elif output.exit_code in (0, 1) and violations:
        status = ToolStatus.FAILED
    elif output.exit_code == 1 and not violations:
        stderr_lines: list[str] = [
            line.strip() for line in output.stderr.strip().splitlines() if line.strip()
        ]
        editable_only: bool = bool(stderr_lines) and all(
            "distribution marked as editable" in line
            or "requirement marked as editable" in line
            or "marked as editable" in line
            for line in stderr_lines
        )
        if editable_only:
            status = ToolStatus.PASSED
            for line in stderr_lines:
                parts: list[str] = line.split(":")
                if len(parts) >= 3 and "marked as editable" in parts[-1]:
                    pkg: str = parts[-2].strip()
                    if pkg and not any(d.name == pkg for d in dependencies):
                        dependencies.append(
                            DependencyRecord(
                                name=pkg,
                                declared_spec=None,
                                installed_version=None,
                                group="environment",
                            )
                        )
        else:
            status = ToolStatus.ERROR
            violations.append(
                Violation(
                    tool="pip-audit",
                    code="PIP-AUDIT-EXIT-1",
                    severity=Severity.CRITICAL,
                    message=(
                        output.stderr.strip()
                        or "pip-audit exited with code 1 without reported vulnerabilities."
                    ),
                )
            )
    else:
        status = ToolStatus.ERROR
        if not violations:
            violations.append(
                Violation(
                    tool="pip-audit",
                    code=f"PIP-AUDIT-EXIT-{output.exit_code}",
                    severity=Severity.CRITICAL,
                    message=(
                        output.stderr.strip()
                        or f"pip-audit failed with exit code {output.exit_code}."
                    ),
                )
            )

    result = ToolExecutionResult(
        tool="pip-audit",
        status=status,
        exit_code=output.exit_code,
        duration_ms=output.duration_ms,
        tool_version=tool_version,
        violations=violations,
    )
    return result, dependencies
