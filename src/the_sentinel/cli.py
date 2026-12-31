import argparse
import json
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

from the_sentinel.baseline.rules import BaselineProfile, load_baseline_profile
from the_sentinel.contracts.markdown import render_report_markdown
from the_sentinel.contracts.report_v1 import (
    AuditReportV1,
    AuditSummary,
    DependencyRecord,
    EnforcementMode,
    RepositoryMetadata,
    Severity,
    ToolExecutionResult,
    ToolStatus,
    Violation,
)
from the_sentinel.engine.drift import detect_configuration_drift
from the_sentinel.engine.git_meta import resolve_git_metadata
from the_sentinel.engine.runner import CommandOutput, run_tool_command
from the_sentinel.parsers.bandit import parse_bandit_output, parse_bandit_version
from the_sentinel.parsers.gitleaks import parse_gitleaks_output, parse_gitleaks_version
from the_sentinel.parsers.mypy import parse_mypy_output, parse_mypy_version
from the_sentinel.parsers.pip_audit import parse_pip_audit_output, parse_pip_audit_version
from the_sentinel.parsers.ruff import parse_ruff_output, parse_ruff_version


def _detect_venv_bin(repo_root: Path) -> Path | None:
    """Return target repository's virtual environment bin directory if present."""
    candidate: Path = repo_root / ".venv" / "bin"
    if candidate.exists() and candidate.is_dir():
        return candidate
    return None


def _detect_target_python(venv_bin: Path | None) -> str | None:
    """Return target repository's virtual environment Python interpreter if present.

    Preserves the virtual environment path without dereferencing symlinks,
    ensuring pip-audit operates within the target environment prefix.
    """
    if venv_bin is None:
        return None
    for candidate_name in ("python", "python3"):
        candidate: Path = venv_bin / candidate_name
        if candidate.exists() and candidate.is_file():
            return str(candidate.absolute())
    return None


def _probe_tool_version(
    tool: str,
    version_args: list[str],
    cwd: Path,
    venv_bin: Path | None,
    extra_env: dict[str, str] | None = None,
) -> str | None:
    """Best-effort version lookup for a CLI tool; never fails the audit on error."""
    out: CommandOutput = run_tool_command(
        tool=tool,
        args=version_args,
        cwd=cwd,
        timeout_seconds=10.0,
        venv_bin=venv_bin,
        extra_env=extra_env,
    )
    if not out.executable_found:
        return None
    raw_text: str = (out.stdout or out.stderr).strip()
    parsers: dict[str, object] = {
        "ruff": parse_ruff_version,
        "mypy": parse_mypy_version,
        "bandit": parse_bandit_version,
        "pip-audit": parse_pip_audit_version,
        "gitleaks": parse_gitleaks_version,
    }
    parser = parsers.get(tool)
    if callable(parser):
        parsed_ver: object = parser(raw_text)
        return str(parsed_ver) if parsed_ver else None
    return raw_text or None


def _build_drift_result(drift_violations: list[Violation]) -> ToolExecutionResult:
    """Wrap configuration drift violations as a deterministic ToolExecutionResult."""
    has_critical: bool = any(v.severity == Severity.CRITICAL for v in drift_violations)
    if has_critical:
        status: ToolStatus = ToolStatus.ERROR
    elif drift_violations:
        status = ToolStatus.FAILED
    else:
        status = ToolStatus.PASSED

    return ToolExecutionResult(
        tool="drift",
        status=status,
        exit_code=1 if drift_violations else 0,
        duration_ms=0,
        tool_version="baseline-v1",
        violations=drift_violations,
    )


def _compute_summary(
    tool_results: list[ToolExecutionResult],
) -> tuple[AuditSummary, int]:
    """Compute aggregated counts and error_tools count for exit code handling."""
    total_violations: int = 0
    critical_count: int = 0
    warning_count: int = 0
    info_count: int = 0
    error_tools: int = 0

    for res in tool_results:
        if res.status == ToolStatus.ERROR:
            error_tools += 1

        for viol in res.violations:
            total_violations += 1
            if viol.severity == Severity.CRITICAL:
                critical_count += 1
            elif viol.severity == Severity.WARNING:
                warning_count += 1
            else:
                info_count += 1

    passed: bool = critical_count == 0 and error_tools == 0
    summary = AuditSummary(
        total_violations=total_violations,
        critical_count=critical_count,
        warning_count=warning_count,
        info_count=info_count,
        passed=passed,
    )
    return summary, error_tools


def run_audit(
    target_path: Path,
    mode: EnforcementMode = EnforcementMode.AUDIT,
    baseline_path: Path | None = None,
    python_version: str | None = None,
) -> tuple[AuditReportV1, int]:
    """Execute a full deterministic v0.1 repository audit and return report and error count."""
    baseline: BaselineProfile = load_baseline_profile(custom_path=baseline_path)
    repo_meta: RepositoryMetadata = resolve_git_metadata(
        target_path=target_path,
        python_version=python_version,
    )
    repo_root: Path = Path(repo_meta.root_path)
    venv_bin: Path | None = _detect_venv_bin(repo_root)

    drift_violations: list[Violation] = detect_configuration_drift(
        target_repo_path=repo_root,
        baseline=baseline,
    )
    tool_results: list[ToolExecutionResult] = [_build_drift_result(drift_violations)]
    dependencies: list[DependencyRecord] = []

    ruff_ver: str | None = _probe_tool_version("ruff", ["--version"], repo_root, venv_bin)
    ruff_out: CommandOutput = run_tool_command(
        tool="ruff",
        args=["check", "--output-format", "json", "."],
        cwd=repo_root,
        venv_bin=venv_bin,
    )
    tool_results.append(parse_ruff_output(ruff_out, tool_version=ruff_ver, repo_root=repo_root))

    mypy_ver: str | None = _probe_tool_version("mypy", ["--version"], repo_root, venv_bin)
    mypy_out: CommandOutput = run_tool_command(
        tool="mypy",
        args=["--strict", "--output", "json", "."],
        cwd=repo_root,
        venv_bin=venv_bin,
    )
    tool_results.append(parse_mypy_output(mypy_out, tool_version=mypy_ver, repo_root=repo_root))

    bandit_ver: str | None = _probe_tool_version("bandit", ["--version"], repo_root, venv_bin)
    bandit_args: list[str] = ["-r", ".", "-f", "json", "-q"]
    if (repo_root / "pyproject.toml").is_file():
        bandit_args.extend(["-c", "pyproject.toml"])
    bandit_out: CommandOutput = run_tool_command(
        tool="bandit",
        args=bandit_args,
        cwd=repo_root,
        venv_bin=venv_bin,
    )
    tool_results.append(
        parse_bandit_output(bandit_out, tool_version=bandit_ver, repo_root=repo_root)
    )

    pip_env: dict[str, str] = {}
    target_python: str | None = _detect_target_python(venv_bin)
    if target_python is not None:
        pip_env["PIPAPI_PYTHON_LOCATION"] = target_python
        target_venv_root: Path = repo_root / ".venv"
        if target_venv_root.is_dir():
            pip_env["VIRTUAL_ENV"] = str(target_venv_root.absolute())

    pip_audit_ver: str | None = _probe_tool_version(
        "pip-audit",
        ["--version"],
        repo_root,
        venv_bin,
        extra_env=pip_env or None,
    )
    pip_audit_args: list[str] = ["--format", "json", "--local", "--skip-editable"]
    pip_audit_out: CommandOutput = run_tool_command(
        tool="pip-audit",
        args=pip_audit_args,
        cwd=repo_root,
        venv_bin=venv_bin,
        extra_env=pip_env or None,
    )
    ignore_vulns_set: set[str] = set(baseline.sentinel.tools.pip_audit.ignore_vulns)
    pip_audit_res, dependencies = parse_pip_audit_output(
        pip_audit_out,
        tool_version=pip_audit_ver,
        ignore_vulns=ignore_vulns_set,
    )
    tool_results.append(pip_audit_res)

    if baseline.sentinel.tools.gitleaks.enabled:
        gitleaks_ver: str | None = _probe_tool_version("gitleaks", ["version"], repo_root, venv_bin)
        gitleaks_args: list[str] = [
            "detect",
            "--source",
            ".",
            "--report-format",
            "json",
            "--report-path",
            "-",
        ]
        if baseline.sentinel.tools.gitleaks.no_git:
            gitleaks_args.append("--no-git")
        if baseline.sentinel.tools.gitleaks.redact:
            gitleaks_args.append("--redact")
        gitleaks_out: CommandOutput = run_tool_command(
            tool="gitleaks",
            args=gitleaks_args,
            cwd=repo_root,
            venv_bin=venv_bin,
        )
        tool_results.append(
            parse_gitleaks_output(
                gitleaks_out,
                tool_version=gitleaks_ver,
                repo_root=repo_root,
            )
        )

    summary, error_tools = _compute_summary(tool_results)

    report = AuditReportV1(
        schema_version="1.0",
        generated_at=datetime.now(UTC),
        mode=mode,
        repository=repo_meta,
        summary=summary,
        results=tool_results,
        dependencies=dependencies,
    )
    return report, error_tools


def _exit_code_for_report(report: AuditReportV1, error_tools: int) -> int:
    """Compute CLI exit code according to mode ('audit' vs 'enforce') and findings."""
    if error_tools > 0:
        return 2
    if report.mode == EnforcementMode.ENFORCE and not report.summary.passed:
        return 1
    return 0


def _build_parser() -> argparse.ArgumentParser:
    """Build argument parser for the the-sentinel CLI."""
    parser = argparse.ArgumentParser(
        prog="the-sentinel",
        description="Deterministic repository governance and auditing tool (v0.1).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_parser = subparsers.add_parser(
        "audit",
        help="Run a static and security audit against a target repository.",
    )
    audit_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target repository path (defaults to current working directory).",
    )
    audit_parser.add_argument(
        "--mode",
        choices=[m.value for m in EnforcementMode],
        default=EnforcementMode.AUDIT.value,
        help="Execution mode: 'audit' (non-blocking report) or 'enforce' (fail on violations).",
    )
    audit_parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional custom baseline TOML path.",
    )
    audit_parser.add_argument(
        "--python-version",
        type=str,
        default=None,
        help="Optional target Python version override.",
    )
    audit_parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output path to write the AuditReportV1 JSON payload.",
    )
    audit_parser.add_argument(
        "--output-md",
        type=Path,
        default=None,
        help="Optional output path to write a human-readable Markdown audit report.",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the-sentinel."""
    parser: argparse.ArgumentParser = _build_parser()
    args: argparse.Namespace = parser.parse_args(argv)

    if args.command == "audit":
        mode = EnforcementMode(args.mode)
        report, error_tools = run_audit(
            target_path=Path(args.path),
            mode=mode,
            baseline_path=args.baseline,
            python_version=args.python_version,
        )
        run_id: str = str(uuid.uuid4())
        payload: dict[str, object] = report.model_dump(mode="json")
        payload["run_id"] = run_id
        serialized: str = json.dumps(payload, indent=2)

        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(serialized, encoding="utf-8")
        else:
            sys.stdout.write(serialized + "\n")

        if args.output_md is not None:
            markdown_content: str = render_report_markdown(report, run_id=run_id)
            args.output_md.parent.mkdir(parents=True, exist_ok=True)
            args.output_md.write_text(markdown_content, encoding="utf-8")

        return _exit_code_for_report(report, error_tools)

    return 2


if __name__ == "__main__":
    sys.exit(main())
