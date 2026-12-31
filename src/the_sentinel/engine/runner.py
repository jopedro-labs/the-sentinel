import os
import shutil

# Subprocess execution is core functionality for running external tools.
import subprocess  # nosec B404
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CommandOutput:
    """Raw subprocess execution result before tool-specific parsing."""

    tool: str
    command: list[str]
    exit_code: int
    duration_ms: int
    stdout: str
    stderr: str
    executable_found: bool
    timed_out: bool = False


def resolve_executable(tool_name: str, venv_bin: Path | None = None) -> str | None:
    """Resolve an executable path, prioritizing a target virtual environment if provided."""
    if venv_bin is not None:
        candidate: Path = venv_bin / tool_name
        if candidate.exists() and candidate.is_file():
            return str(candidate)
    return shutil.which(tool_name)


def run_tool_command(
    tool: str,
    args: list[str],
    cwd: Path,
    timeout_seconds: float = 120.0,
    venv_bin: Path | None = None,
    extra_env: dict[str, str] | None = None,
) -> CommandOutput:
    """Run a verification tool in a target working directory and capture timing and output."""
    executable: str | None = resolve_executable(tool, venv_bin=venv_bin)
    resolved_cwd: Path = cwd.resolve()

    if executable is None:
        return CommandOutput(
            tool=tool,
            command=[tool, *args],
            exit_code=127,
            duration_ms=0,
            stdout="",
            stderr=f"Executable '{tool}' not found in PATH or target environment.",
            executable_found=False,
            timed_out=False,
        )

    full_command: list[str] = [executable, *args]
    start_ns: int = time.perf_counter_ns()
    cmd_env: dict[str, str] | None = None
    if extra_env is not None:
        cmd_env = {**os.environ, **extra_env}

    try:
        # Invokes validated tool executable with explicit arguments list.
        completed: subprocess.CompletedProcess[str] = subprocess.run(  # noqa: S603 # nosec B603
            full_command,
            cwd=str(resolved_cwd),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
            env=cmd_env,
        )
        elapsed_ms: int = max(0, (time.perf_counter_ns() - start_ns) // 1_000_000)
        return CommandOutput(
            tool=tool,
            command=full_command,
            exit_code=completed.returncode,
            duration_ms=elapsed_ms,
            stdout=completed.stdout,
            stderr=completed.stderr,
            executable_found=True,
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = max(0, (time.perf_counter_ns() - start_ns) // 1_000_000)
        stdout_text: str = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or "")
        )
        stderr_text: str = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else (exc.stderr or "")
        )
        timeout_msg: str = f"Command timed out after {timeout_seconds}s."
        combined_stderr: str = f"{stderr_text}\n{timeout_msg}".strip()
        return CommandOutput(
            tool=tool,
            command=full_command,
            exit_code=124,
            duration_ms=elapsed_ms,
            stdout=stdout_text,
            stderr=combined_stderr,
            executable_found=True,
            timed_out=True,
        )
    except OSError as exc:
        elapsed_ms = max(0, (time.perf_counter_ns() - start_ns) // 1_000_000)
        return CommandOutput(
            tool=tool,
            command=full_command,
            exit_code=1,
            duration_ms=elapsed_ms,
            stdout="",
            stderr=f"OS error executing '{tool}': {exc}",
            executable_found=True,
            timed_out=False,
        )
