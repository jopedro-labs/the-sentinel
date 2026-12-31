import tomllib
from importlib import resources
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class PipAuditBaselineConfig(BaseModel):
    """Canonical configuration for pip-audit checks."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    strict: bool = True
    ignore_vulns: list[str] = Field(default_factory=list)


class GitleaksBaselineConfig(BaseModel):
    """Canonical configuration for gitleaks secret scanning."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool = True
    no_git: bool = True
    redact: bool = True


class MakefileTargetSpec(BaseModel):
    """Expected recipe fragments for a single Makefile target."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    required_substrings: list[str] = Field(default_factory=list)
    forbidden_substrings: list[str] = Field(default_factory=list)


class MakefileBaselineConfig(BaseModel):
    """Structural governance rules for target repository Makefiles."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    required_targets: list[str] = Field(
        default_factory=lambda: [
            "venv",
            "install",
            "format",
            "lint",
            "typecheck",
            "test",
            "check",
        ]
    )
    require_phony: bool = True
    targets: dict[str, MakefileTargetSpec] = Field(
        default_factory=lambda: {
            "install": MakefileTargetSpec(
                required_substrings=['pip install -e ".[dev]"'],
                forbidden_substrings=[".installed"],
            ),
            "format": MakefileTargetSpec(
                required_substrings=["ruff check --fix", "ruff format"],
            ),
            "lint": MakefileTargetSpec(
                required_substrings=["ruff check", "ruff format --check"],
            ),
            "typecheck": MakefileTargetSpec(
                required_substrings=["mypy"],
            ),
            "test": MakefileTargetSpec(
                required_substrings=["pytest"],
            ),
            "check": MakefileTargetSpec(
                required_substrings=["lint", "typecheck", "test"],
            ),
        }
    )


class SentinelToolsConfig(BaseModel):
    """Tool-specific baseline settings managed under [tool.the_sentinel.tools]."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pip_audit: PipAuditBaselineConfig = Field(default_factory=PipAuditBaselineConfig)
    gitleaks: GitleaksBaselineConfig = Field(default_factory=GitleaksBaselineConfig)


class SentinelMetaConfig(BaseModel):
    """Baseline metadata and drift rules under [tool.the_sentinel]."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    baseline_version: str
    target_python_version: str
    required_dev_tools: list[str] = Field(default_factory=list)
    required_sections: list[str] = Field(default_factory=list)
    tools: SentinelToolsConfig
    makefile: MakefileBaselineConfig = Field(default_factory=MakefileBaselineConfig)


class BaselineProfile(BaseModel):
    """Typed representation of the canonical pyproject.base.toml profile."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    requires_python: str
    dev_dependencies: list[str] = Field(default_factory=list)
    ruff: dict[str, Any] = Field(default_factory=dict)
    mypy: dict[str, Any] = Field(default_factory=dict)
    bandit: dict[str, Any] = Field(default_factory=dict)
    pytest: dict[str, Any] = Field(default_factory=dict)
    sentinel: SentinelMetaConfig
    raw_document: dict[str, Any] = Field(
        default_factory=dict,
        description="Full parsed TOML tree for structural drift comparisons.",
    )


def _extract_nested(data: dict[str, Any], dotted_path: str) -> Any:
    """Resolve a dot-separated key path from a nested mapping."""
    current: Any = data
    for part in dotted_path.split("."):
        if not isinstance(current, dict) or part not in current:
            raise KeyError(f"Missing required baseline key path: '{dotted_path}'")
        current = current[part]
    return current


def parse_baseline_toml(raw_toml: str) -> BaselineProfile:
    """Parse and validate raw TOML text into an immutable BaselineProfile."""
    parsed: dict[str, Any] = tomllib.loads(raw_toml)

    requires_python: str = str(_extract_nested(parsed, "project.requires-python"))
    optional_deps: dict[str, Any] = parsed.get("project", {}).get("optional-dependencies", {})
    dev_dependencies: list[str] = list(optional_deps.get("dev", []))

    tools_section: dict[str, Any] = parsed.get("tool", {})
    ruff_cfg: dict[str, Any] = dict(tools_section.get("ruff", {}))
    mypy_cfg: dict[str, Any] = dict(tools_section.get("mypy", {}))
    bandit_cfg: dict[str, Any] = dict(tools_section.get("bandit", {}))
    pytest_cfg: dict[str, Any] = dict(tools_section.get("pytest", {}).get("ini_options", {}))

    sentinel_raw: dict[str, Any] = dict(_extract_nested(parsed, "tool.the_sentinel"))
    sentinel_meta: SentinelMetaConfig = SentinelMetaConfig.model_validate(sentinel_raw)

    return BaselineProfile(
        requires_python=requires_python,
        dev_dependencies=dev_dependencies,
        ruff=ruff_cfg,
        mypy=mypy_cfg,
        bandit=bandit_cfg,
        pytest=pytest_cfg,
        sentinel=sentinel_meta,
        raw_document=parsed,
    )


def load_baseline_profile(custom_path: Path | None = None) -> BaselineProfile:
    """Load the canonical baseline profile from disk or package resources."""
    if custom_path is not None:
        raw_text: str = custom_path.read_text(encoding="utf-8")
        return parse_baseline_toml(raw_text)

    resource = resources.files("the_sentinel.baseline").joinpath("pyproject.base.toml")
    raw_text = resource.read_text(encoding="utf-8")
    return parse_baseline_toml(raw_text)
