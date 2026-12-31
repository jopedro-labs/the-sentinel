import re
from dataclasses import dataclass, field
from pathlib import Path

from the_sentinel.baseline.rules import MakefileBaselineConfig
from the_sentinel.contracts.report_v1 import Severity, Violation

_TARGET_LINE_RE: re.Pattern[str] = re.compile(r"^([A-Za-z0-9_.-]+(?:\s+[A-Za-z0-9_.-]+)*)\s*:(?!=)")
_VAR_ASSIGN_RE: re.Pattern[str] = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|\?=|=)\s*(.*)$")
_VAR_REF_RE: re.Pattern[str] = re.compile(
    r"\$\(([A-Za-z_][A-Za-z0-9_]*)\)"
    r"|\$\{([A-Za-z_][A-Za-z0-9_]*)\}"
)


@dataclass(frozen=True)
class ParsedMakefile:
    """Structural representation of targets, recipes, variables, and .PHONY declarations."""

    phony_targets: set[str]
    target_recipes: dict[str, list[str]]
    target_lines: dict[str, int]
    variables: dict[str, str] = field(default_factory=dict)


def _expand_make_vars(text: str, variables: dict[str, str], max_passes: int = 10) -> str:
    """Expand simple $(VAR) and ${VAR} references using parsed Makefile variables."""
    current: str = text

    def _replace(match: re.Match[str]) -> str:
        var_name: str = match.group(1) or match.group(2) or ""
        if var_name in variables:
            return variables[var_name]
        return match.group(0)

    for _ in range(max_passes):
        updated: str = _VAR_REF_RE.sub(_replace, current)
        if updated == current:
            break
        current = updated
    return current


def parse_makefile_structure(raw_text: str) -> ParsedMakefile:
    """Parse target definitions, recipe lines, variables, and .PHONY declarations."""
    phony_targets: set[str] = set()
    target_recipes: dict[str, list[str]] = {}
    target_lines: dict[str, int] = {}
    variables: dict[str, str] = {}

    current_targets: list[str] = []
    continuation_active: bool = False

    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        if raw_line.startswith("\t"):
            recipe_line: str = raw_line[1:].strip()
            for target_name in current_targets:
                if recipe_line:
                    target_recipes.setdefault(target_name, []).append(recipe_line)
            continuation_active = raw_line.rstrip().endswith("\\")
            continue

        if continuation_active:
            line_content: str = raw_line.strip()
            for target_name in current_targets:
                if line_content and target_recipes.get(target_name):
                    target_recipes[target_name][-1] = (
                        f"{target_recipes[target_name][-1]} {line_content}"
                    )
            continuation_active = raw_line.rstrip().endswith("\\")
            continue

        current_targets = []
        stripped: str = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if not _TARGET_LINE_RE.match(raw_line):
            var_match: re.Match[str] | None = _VAR_ASSIGN_RE.match(stripped)
            if var_match:
                var_name: str = var_match.group(1)
                var_val: str = var_match.group(2).split("#", maxsplit=1)[0].strip()
                variables[var_name] = var_val
                continue

        match: re.Match[str] | None = _TARGET_LINE_RE.match(raw_line)
        if not match:
            continue

        left_side: str = match.group(1).strip()
        names: list[str] = [part.strip() for part in left_side.split() if part.strip()]

        if ".PHONY" in names:
            _, _, right_side = raw_line.partition(":")
            right_clean: str = right_side.split("#", maxsplit=1)[0].strip()
            for target_name in right_clean.split():
                if target_name:
                    phony_targets.add(target_name)
            continue

        _, _, right_side = raw_line.partition(":")
        prereqs_text: str = right_side.split("#", maxsplit=1)[0].strip()
        prereqs: list[str] = [p for p in prereqs_text.split() if p and p != "\\"]

        for name in names:
            target_lines.setdefault(name, line_no)
            recipes_list: list[str] = target_recipes.setdefault(name, [])
            if prereqs:
                recipes_list.append(" ".join(prereqs))
        current_targets = names

    return ParsedMakefile(
        phony_targets=phony_targets,
        target_recipes=target_recipes,
        target_lines=target_lines,
        variables=variables,
    )


def detect_makefile_drift(
    target_repo_path: Path,
    config: MakefileBaselineConfig,
) -> list[Violation]:
    """Detect structural drift in the target repository's Makefile."""
    violations: list[Violation] = []
    makefile_path: Path = target_repo_path.resolve() / "Makefile"

    if not makefile_path.exists() or not makefile_path.is_file():
        violations.append(
            Violation(
                tool="drift",
                code="DRIFT-100",
                severity=Severity.WARNING,
                message="Missing Makefile in target repository.",
                file_path="Makefile",
            )
        )
        return violations

    try:
        raw_text: str = makefile_path.read_text(encoding="utf-8")
    except OSError as exc:
        violations.append(
            Violation(
                tool="drift",
                code="DRIFT-100",
                severity=Severity.CRITICAL,
                message=f"Failed to read Makefile: {exc}",
                file_path="Makefile",
            )
        )
        return violations

    parsed: ParsedMakefile = parse_makefile_structure(raw_text)

    for target_name in config.required_targets:
        if target_name not in parsed.target_recipes:
            violations.append(
                Violation(
                    tool="drift",
                    code="DRIFT-101",
                    severity=Severity.WARNING,
                    message=f"Missing required Makefile target '{target_name}'.",
                    file_path="Makefile",
                )
            )
            continue

        line_no: int | None = parsed.target_lines.get(target_name)
        if config.require_phony and target_name not in parsed.phony_targets:
            violations.append(
                Violation(
                    tool="drift",
                    code="DRIFT-102",
                    severity=Severity.WARNING,
                    message=f"Makefile target '{target_name}' is not declared in .PHONY.",
                    file_path="Makefile",
                    line=line_no,
                )
            )

        spec = config.targets.get(target_name)
        if spec is None:
            continue

        joined_recipe: str = "\n".join(parsed.target_recipes[target_name])
        expanded_recipe: str = _expand_make_vars(joined_recipe, parsed.variables)

        for required_cmd in spec.required_substrings:
            if required_cmd not in joined_recipe and required_cmd not in expanded_recipe:
                violations.append(
                    Violation(
                        tool="drift",
                        code="DRIFT-103",
                        severity=Severity.WARNING,
                        message=(
                            f"Makefile target '{target_name}' missing expected command/step "
                            f"'{required_cmd}'."
                        ),
                        file_path="Makefile",
                        line=line_no,
                    )
                )

        for forbidden_cmd in spec.forbidden_substrings:
            if forbidden_cmd in joined_recipe or forbidden_cmd in expanded_recipe:
                violations.append(
                    Violation(
                        tool="drift",
                        code="DRIFT-103",
                        severity=Severity.WARNING,
                        message=(
                            f"Makefile target '{target_name}' contains disallowed pattern "
                            f"'{forbidden_cmd}'."
                        ),
                        file_path="Makefile",
                        line=line_no,
                    )
                )

    return violations
