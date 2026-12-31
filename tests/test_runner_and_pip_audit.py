from pathlib import Path

from the_sentinel.cli import _detect_target_python
from the_sentinel.engine.runner import CommandOutput, run_tool_command


def test_run_tool_command_supports_extra_env(tmp_path: Path) -> None:
    script: Path = tmp_path / "echo_env.py"
    script.write_text(
        "import os\nprint(os.environ.get('CUSTOM_SENTINEL_VAR', 'UNSET'))\n",
        encoding="utf-8",
    )
    out: CommandOutput = run_tool_command(
        tool="python3",
        args=[str(script)],
        cwd=tmp_path,
        extra_env={"CUSTOM_SENTINEL_VAR": "HELLO_SENTINEL"},
    )
    assert out.executable_found is True
    assert out.exit_code == 0
    assert "HELLO_SENTINEL" in out.stdout


def test_detect_target_python(tmp_path: Path) -> None:
    assert _detect_target_python(None) is None

    venv_bin: Path = tmp_path / ".venv" / "bin"
    venv_bin.mkdir(parents=True, exist_ok=True)
    assert _detect_target_python(venv_bin) is None

    # Create candidate python3
    py3: Path = venv_bin / "python3"
    py3.write_text("#!/bin/sh\n", encoding="utf-8")
    py3.chmod(0o755)
    assert _detect_target_python(venv_bin) == str(py3.absolute())

    # Priority python over python3
    py: Path = venv_bin / "python"
    py.write_text("#!/bin/sh\n", encoding="utf-8")
    py.chmod(0o755)
    assert _detect_target_python(venv_bin) == str(py.absolute())
