"""Publish the current GitHub Action report and record its findings exit code."""

import os
import shlex
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import click

from ca9.cli import main

_FORBIDDEN_EXTRA_FLAGS = frozenset({"-f", "--format", "-o", "--output"})


def _validate_extra_args(extra_args: list[str]) -> str | None:
    for arg in extra_args:
        flag = arg.split("=", 1)[0]
        if flag in _FORBIDDEN_EXTRA_FLAGS:
            return (
                f"Do not pass '{flag}' in extra-args; use the action's 'format' or 'output' input."
            )
    return None


def _write_exit_code(step_outputs, code: int) -> None:
    print(f"exit-code={code}", file=step_outputs)


def run(args: list[str]) -> int:
    raw_output = os.environ.get("CA9_OUTPUT", "").strip()
    github_output_path = Path(os.environ["GITHUB_OUTPUT"])
    if not raw_output:
        print("CA9_OUTPUT must be a non-empty file path.", file=sys.stderr)
        with github_output_path.open("a", encoding="utf-8") as step_outputs:
            _write_exit_code(step_outputs, 2)
        return 2
    output = Path(raw_output)

    extra_raw = os.environ.get("CA9_EXTRA_ARGS", "")
    extra_args: list[str] = []
    if extra_raw.strip():
        try:
            extra_args = shlex.split(extra_raw)
        except ValueError as exc:
            print(f"Invalid extra-args: {exc}", file=sys.stderr)
            with github_output_path.open("a", encoding="utf-8") as step_outputs:
                _write_exit_code(step_outputs, 2)
            return 2
        forbidden_err = _validate_extra_args(extra_args)
        if forbidden_err:
            print(forbidden_err, file=sys.stderr)
            with github_output_path.open("a", encoding="utf-8") as step_outputs:
                _write_exit_code(step_outputs, 2)
            return 2

    with github_output_path.open("a", encoding="utf-8") as step_outputs:
        output.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=output.parent) as staging:
            report = Path(staging) / "report"
            try:
                # In standalone mode Click turns usage errors into exit 2,
                # which is also ca9's exit code for an inconclusive report.
                status = main.main(
                    [*args, *extra_args, "-o", str(report)],
                    prog_name="ca9",
                    standalone_mode=False,
                )
            except click.ClickException as exc:
                exc.show()
                _write_exit_code(step_outputs, exc.exit_code)
                return exc.exit_code
            except SystemExit as exc:
                raw_code = exc.code
                if raw_code is None:
                    status = 0
                elif isinstance(raw_code, int) and not isinstance(raw_code, bool):
                    status = raw_code
                else:
                    print(str(raw_code), file=sys.stderr)
                    status = 1
            status = 0 if status is None else int(status)
            _write_exit_code(step_outputs, status)
            if status not in (0, 1, 2):
                return status
            if not report.is_file() or not report.stat().st_size:
                print("ca9 did not produce a report.", file=sys.stderr)
                return 1
            report.replace(output)
            print("report-written=true", file=step_outputs)
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
