import platform
import shutil

# Subprocess execution is required for extracting Git repository metadata.
import subprocess  # nosec B404
from pathlib import Path

from the_sentinel.contracts.report_v1 import RepositoryMetadata


class GitMetadataError(RuntimeError):
    """Raised when Git metadata for the target repository cannot be resolved."""


def _run_git(repo_path: Path, args: list[str]) -> str:
    """Execute a read-only Git command inside repo_path and return trimmed stdout."""
    git_bin: str | None = shutil.which("git")
    if git_bin is None:
        raise GitMetadataError("Git executable not found in PATH.")
    # Invokes trusted system git executable with controlled arguments list.
    completed: subprocess.CompletedProcess[str] = subprocess.run(  # noqa: S603 # nosec B603
        [git_bin, "-C", str(repo_path), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        stderr: str = completed.stderr.strip() or "unknown git error"
        raise GitMetadataError(f"Git command failed ({' '.join(args)}): {stderr}")
    return completed.stdout.strip()


def resolve_git_metadata(
    target_path: Path,
    python_version: str | None = None,
) -> RepositoryMetadata:
    """Resolve immutable Git and runtime metadata for a target repository."""
    resolved_target: Path = target_path.resolve()
    if not resolved_target.exists() or not resolved_target.is_dir():
        raise GitMetadataError(
            f"Target path does not exist or is not a directory: {resolved_target}"
        )

    toplevel_raw: str = _run_git(resolved_target, ["rev-parse", "--show-toplevel"])
    repo_root: Path = Path(toplevel_raw).resolve()

    commit_hash: str = _run_git(repo_root, ["rev-parse", "HEAD"])
    branch: str = _run_git(repo_root, ["rev-parse", "--abbrev-ref", "HEAD"])
    if branch == "HEAD":
        branch = f"detached@{commit_hash[:7]}"

    porcelain_status: str = _run_git(repo_root, ["status", "--porcelain"])
    is_dirty: bool = bool(porcelain_status.strip())

    resolved_python_version: str = python_version or platform.python_version()

    return RepositoryMetadata(
        name=repo_root.name,
        root_path=str(repo_root),
        commit_hash=commit_hash,
        branch=branch,
        is_dirty=is_dirty,
        python_version=resolved_python_version,
    )
