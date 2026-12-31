from the_sentinel.contracts.report_v1 import AuditReportV1, Severity, Violation

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.WARNING: 1,
    Severity.INFO: 2,
}


def _escape_md_cell(value: str) -> str:
    """Escape pipe characters and newlines for safe Markdown table rendering."""
    return value.replace("|", "\\|").replace("\n", " ").strip()


def _format_location(violation: Violation) -> str:
    """Format file path and optional line/column coordinates."""
    if not violation.file_path:
        return "-"
    if violation.line is not None and violation.column is not None:
        return f"`{violation.file_path}:{violation.line}:{violation.column}`"
    if violation.line is not None:
        return f"`{violation.file_path}:{violation.line}`"
    return f"`{violation.file_path}`"


def render_report_markdown(report: AuditReportV1, run_id: str | None = None) -> str:
    """Render an AuditReportV1 instance as a human-readable Markdown document."""
    overall_status: str = "PASSED" if report.summary.passed else "FAILED"
    repo = report.repository

    lines: list[str] = [
        f"# Repository Audit Report — `{repo.name}`",
        "",
        f"- **Status**: **{overall_status}**",
        f"- **Mode**: `{report.mode.value}`",
        f"- **Generated At**: `{report.generated_at.isoformat()}`",
    ]
    if run_id:
        lines.append(f"- **Run ID**: `{run_id}`")

    lines.extend(
        [
            f"- **Branch / Commit**: `{repo.branch}` @ `{repo.commit_hash}`"
            + (" (dirty working tree)" if repo.is_dirty else ""),
            f"- **Python Version**: `{repo.python_version}`",
            f"- **Root Path**: `{repo.root_path}`",
            "",
            "## Summary",
            "",
            "| Metric | Count |",
            "| :--- | ---: |",
            f"| Total Violations | {report.summary.total_violations} |",
            f"| Critical | {report.summary.critical_count} |",
            f"| Warning | {report.summary.warning_count} |",
            f"| Info | {report.summary.info_count} |",
            "",
            "## Tool Execution Results",
            "",
            "| Tool | Status | Version | Exit Code | Duration (ms) | Violations |",
            "| :--- | :--- | :--- | ---: | ---: | ---: |",
        ]
    )

    for res in report.results:
        version_str: str = res.tool_version or "-"
        lines.append(
            f"| `{res.tool}` | `{res.status.value}` | `{version_str}` | "
            f"{res.exit_code} | {res.duration_ms} | {len(res.violations)} |"
        )

    lines.extend(["", "## Findings", ""])

    all_violations: list[Violation] = [
        violation for res in report.results for violation in res.violations
    ]
    all_violations.sort(
        key=lambda v: (
            _SEVERITY_ORDER[v.severity],
            v.tool,
            v.file_path or "",
            v.line or 0,
            v.code,
        )
    )

    if not all_violations:
        lines.append("No violations detected.")
    else:
        lines.extend(
            [
                "| Severity | Tool | Code | Location | Message |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for viol in all_violations:
            location: str = _format_location(viol)
            message: str = _escape_md_cell(viol.message)
            lines.append(
                f"| `{viol.severity.value.upper()}` | `{viol.tool}` | `{viol.code}` | "
                f"{location} | {message} |"
            )

    lines.append("")
    return "\n".join(lines)
