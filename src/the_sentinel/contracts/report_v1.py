from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class EnforcementMode(StrEnum):
    """Execution policy determining exit behavior on violations."""

    AUDIT = "audit"
    ENFORCE = "enforce"


class ToolStatus(StrEnum):
    """Deterministic execution outcome of a single audit check."""

    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"
    ERROR = "error"  # Tool crashed or failed to execute properly


class Severity(StrEnum):
    """Normalized violation severity aligned with Phase 2 compliance policies."""

    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class Violation(BaseModel):
    """Single normalized finding produced by a static tool or drift detector."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool: str = Field(..., description="Source check identifier (e.g., 'ruff', 'mypy', 'drift').")
    code: str = Field(
        ...,
        description="Rule or error code (e.g., 'E501', 'arg-type', 'DRIFT-001').",
    )
    severity: Severity
    message: str
    file_path: str | None = Field(default=None, description="Relative path from repository root.")
    line: int | None = Field(default=None, ge=1)
    column: int | None = Field(default=None, ge=1)


class ToolExecutionResult(BaseModel):
    """Execution metadata and parsed findings for an individual verification step."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool: str
    status: ToolStatus
    exit_code: int
    duration_ms: int = Field(..., ge=0)
    tool_version: str | None = None
    violations: list[Violation] = Field(default_factory=list)


class DependencyRecord(BaseModel):
    """Resolved package metadata extracted from the target repository environment."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    declared_spec: str | None = Field(default=None, description="Specifier in pyproject.toml.")
    installed_version: str | None = Field(default=None, description="Actual version in target env.")
    group: str = Field(
        default="main",
        description="Dependency group (e.g., 'main', 'dev', 'lint').",
    )


class RepositoryMetadata(BaseModel):
    """Immutable snapshot of the target repository state at audit time."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    root_path: str
    commit_hash: str = Field(..., min_length=7, max_length=40)
    branch: str
    is_dirty: bool = Field(..., description="True if uncommitted changes exist in working tree.")
    python_version: str


class AuditSummary(BaseModel):
    """Aggregated deterministic counters for fast querying and CLI output."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    total_violations: int = Field(..., ge=0)
    critical_count: int = Field(..., ge=0)
    warning_count: int = Field(..., ge=0)
    info_count: int = Field(..., ge=0)
    passed: bool = Field(..., description="True if zero blocking violations occurred.")


class AuditReportV1(BaseModel):
    """Root normalized audit report contract (Schema v1)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    mode: EnforcementMode
    repository: RepositoryMetadata
    summary: AuditSummary
    results: list[ToolExecutionResult]
    dependencies: list[DependencyRecord] = Field(default_factory=list)
