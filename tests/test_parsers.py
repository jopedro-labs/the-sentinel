import json
from pathlib import Path

from the_sentinel.contracts.report_v1 import Severity, ToolStatus
from the_sentinel.engine.runner import CommandOutput
from the_sentinel.parsers.bandit import parse_bandit_output
from the_sentinel.parsers.gitleaks import parse_gitleaks_output
from the_sentinel.parsers.mypy import parse_mypy_output
from the_sentinel.parsers.pip_audit import parse_pip_audit_output
from the_sentinel.parsers.ruff import parse_ruff_output


def test_parse_ruff_output_findings(tmp_path: Path) -> None:
    sample_file: Path = tmp_path / "src" / "app.py"
    payload: str = json.dumps(
        [
            {
                "code": "S105",
                "message": "Possible hardcoded password",
                "filename": str(sample_file),
                "location": {"row": 12, "column": 5},
            },
            {
                "code": "F401",
                "message": "'os' imported but unused",
                "filename": str(sample_file),
                "location": {"row": 1, "column": 8},
            },
        ]
    )
    out = CommandOutput(
        tool="ruff",
        command=["ruff", "check", "--output-format", "json", "."],
        exit_code=1,
        duration_ms=25,
        stdout=payload,
        stderr="",
        executable_found=True,
    )

    result = parse_ruff_output(out, tool_version="0.9.0", repo_root=tmp_path)
    assert result.status == ToolStatus.FAILED
    assert len(result.violations) == 2
    assert result.violations[0].severity == Severity.CRITICAL
    assert result.violations[0].file_path == "src/app.py"
    assert result.violations[1].severity == Severity.WARNING


def test_parse_mypy_output_json_and_text_fallback(tmp_path: Path) -> None:
    json_lines: str = "\n".join(
        [
            json.dumps(
                {
                    "file": str(tmp_path / "src" / "service.py"),
                    "line": 10,
                    "column": 4,
                    "severity": "error",
                    "message": "Incompatible return value type",
                    "code": "return-value",
                }
            ),
            json.dumps(
                {
                    "file": str(tmp_path / "src" / "service.py"),
                    "line": 10,
                    "column": 4,
                    "severity": "note",
                    "message": "See definition",
                    "code": None,
                }
            ),
        ]
    )
    out_json = CommandOutput(
        tool="mypy",
        command=["mypy", "--strict", "--output", "json", "."],
        exit_code=1,
        duration_ms=40,
        stdout=json_lines,
        stderr="",
        executable_found=True,
    )
    res_json = parse_mypy_output(out_json, tool_version="1.14.0", repo_root=tmp_path)
    assert res_json.status == ToolStatus.FAILED
    assert len(res_json.violations) == 1
    assert res_json.violations[0].severity == Severity.CRITICAL

    out_text = CommandOutput(
        tool="mypy",
        command=["mypy", "--strict", "."],
        exit_code=1,
        duration_ms=35,
        stdout="src/service.py:15:8: error: Argument 1 has incompatible type [arg-type]\n",
        stderr="",
        executable_found=True,
    )
    res_text = parse_mypy_output(out_text, tool_version="1.14.0", repo_root=tmp_path)
    assert res_text.status == ToolStatus.FAILED
    assert res_text.violations[0].code == "arg-type"


def test_parse_bandit_output_maps_severity_and_column(tmp_path: Path) -> None:
    payload: str = json.dumps(
        {
            "results": [
                {
                    "test_id": "B105",
                    "issue_severity": "HIGH",
                    "issue_confidence": "MEDIUM",
                    "issue_text": "Hardcoded password string",
                    "filename": str(tmp_path / "src" / "auth.py"),
                    "line_number": 22,
                    "col_offset": 0,
                }
            ]
        }
    )
    out = CommandOutput(
        tool="bandit",
        command=["bandit", "-r", ".", "-f", "json", "-q"],
        exit_code=1,
        duration_ms=30,
        stdout=payload,
        stderr="",
        executable_found=True,
    )
    result = parse_bandit_output(out, tool_version="1.8.0", repo_root=tmp_path)
    assert result.status == ToolStatus.FAILED
    assert len(result.violations) == 1
    assert result.violations[0].severity == Severity.CRITICAL
    assert result.violations[0].column == 1


def test_parse_pip_audit_output_extracts_vulns_and_dependencies() -> None:
    payload: str = json.dumps(
        {
            "dependencies": [
                {
                    "name": "requests",
                    "version": "2.31.0",
                    "vulns": [
                        {
                            "id": "GHSA-9wx4-h78v-vm56",
                            "fix_versions": ["2.32.0"],
                            "description": "Session verification issue",
                        },
                        {
                            "id": "CVE-IGNORED-001",
                            "fix_versions": [],
                            "description": "Ignored advisory",
                        },
                    ],
                },
                {
                    "name": "pydantic",
                    "version": "2.10.0",
                    "vulns": [],
                },
            ]
        }
    )
    out = CommandOutput(
        tool="pip-audit",
        command=["pip-audit", "--format", "json"],
        exit_code=1,
        duration_ms=110,
        stdout=payload,
        stderr="",
        executable_found=True,
    )

    result, deps = parse_pip_audit_output(
        out,
        tool_version="2.7.3",
        ignore_vulns={"CVE-IGNORED-001"},
    )
    assert result.status == ToolStatus.FAILED
    assert len(result.violations) == 1
    assert result.violations[0].code == "GHSA-9wx4-h78v-vm56"
    assert len(deps) == 2


def test_parse_pip_audit_output_handles_editable_skip_reason() -> None:
    payload: str = json.dumps(
        {
            "dependencies": [
                {
                    "name": "the-sentinel",
                    "skip_reason": "distribution marked as editable",
                },
                {
                    "name": "pydantic",
                    "version": "2.10.0",
                    "vulns": [],
                },
            ]
        }
    )
    out = CommandOutput(
        tool="pip-audit",
        command=["pip-audit", "--format", "json", "--local", "--skip-editable"],
        exit_code=0,
        duration_ms=100,
        stdout=payload,
        stderr="",
        executable_found=True,
    )

    result, deps = parse_pip_audit_output(out, tool_version="2.10.1")
    assert result.status == ToolStatus.PASSED
    assert len(result.violations) == 0
    assert len(deps) == 2
    assert deps[0].name == "the-sentinel"
    assert deps[0].installed_version is None


def test_parse_pip_audit_output_handles_editable_exit_1_in_stderr() -> None:
    out = CommandOutput(
        tool="pip-audit",
        command=["pip-audit", "--format", "json", "--local", "--skip-editable"],
        exit_code=1,
        duration_ms=80,
        stdout="",
        stderr="ERROR:pip_audit._cli:the-sentinel: distribution marked as editable",
        executable_found=True,
    )

    result, deps = parse_pip_audit_output(out, tool_version="2.10.1")
    assert result.status == ToolStatus.PASSED
    assert len(result.violations) == 0
    assert len(deps) == 1
    assert deps[0].name == "the-sentinel"


def test_parse_gitleaks_output_and_missing_binary(tmp_path: Path) -> None:
    payload: str = json.dumps(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "Generic API Key detected",
                "File": str(tmp_path / ".env.example"),
                "StartLine": 4,
                "StartColumn": 12,
                "Secret": "SHOULD_NEVER_APPEAR_IN_REPORT",
            }
        ]
    )
    out_leak = CommandOutput(
        tool="gitleaks",
        command=["gitleaks", "detect"],
        exit_code=1,
        duration_ms=18,
        stdout=payload,
        stderr="",
        executable_found=True,
    )
    res_leak = parse_gitleaks_output(out_leak, tool_version="8.21.0", repo_root=tmp_path)
    assert res_leak.status == ToolStatus.FAILED
    assert len(res_leak.violations) == 1
    assert res_leak.violations[0].severity == Severity.CRITICAL
    assert "SHOULD_NEVER_APPEAR_IN_REPORT" not in res_leak.violations[0].message

    out_missing = CommandOutput(
        tool="gitleaks",
        command=["gitleaks", "detect"],
        exit_code=127,
        duration_ms=0,
        stdout="",
        stderr="Executable 'gitleaks' not found",
        executable_found=False,
    )
    res_missing = parse_gitleaks_output(out_missing)
    assert res_missing.status == ToolStatus.ERROR
