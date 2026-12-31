from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from the_sentinel.baseline.rules import BaselineProfile, load_baseline_profile
from the_sentinel.contracts.report_v1 import (
    AuditReportV1,
    AuditSummary,
    EnforcementMode,
    RepositoryMetadata,
    Severity,
    ToolExecutionResult,
    ToolStatus,
    Violation,
)


def test_load_canonical_baseline_profile() -> None:
    profile: BaselineProfile = load_baseline_profile()
    assert profile.requires_python == ">=3.14"
    assert profile.sentinel.baseline_version == "1.0"
    assert profile.sentinel.target_python_version == "3.14"
    assert profile.mypy["strict"] is True
    assert "ruff" in profile.sentinel.required_dev_tools


def test_audit_report_v1_valid_and_frozen() -> None:
    report = AuditReportV1(
        schema_version="1.0",
        generated_at=datetime.now(UTC),
        mode=EnforcementMode.AUDIT,
        repository=RepositoryMetadata(
            name="demo-repo",
            root_path="/tmp/demo-repo",
            commit_hash="0123456789abcdef0123456789abcdef01234567",
            branch="main",
            is_dirty=False,
            python_version="3.14.0",
        ),
        summary=AuditSummary(
            total_violations=0,
            critical_count=0,
            warning_count=0,
            info_count=0,
            passed=True,
        ),
        results=[
            ToolExecutionResult(
                tool="drift",
                status=ToolStatus.PASSED,
                exit_code=0,
                duration_ms=1,
                tool_version="baseline-v1",
                violations=[],
            )
        ],
        dependencies=[],
    )

    assert report.schema_version == "1.0"
    with pytest.raises(ValidationError):
        report.mode = EnforcementMode.ENFORCE


def test_violation_rejects_zero_line_number() -> None:
    with pytest.raises(ValidationError):
        Violation(
            tool="ruff",
            code="E501",
            severity=Severity.WARNING,
            message="Line too long",
            line=0,
        )
