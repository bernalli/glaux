"""Command-line protocol shared by the repository tools.

Every tool `<t>` reports in the same way:

- success: one stdout line `<t>: <message>`, return code 0;
- findings: one stderr line `<t>: <CODE>: <detail>` per finding, then
  `<t>: FAIL <k> findings`, return code 1;
- environment or input errors: one stderr line `<t>: <CODE>: <detail>`,
  return code 2. Invalid arguments are reported as `<t>: USAGE: invalid arguments`.

`main` functions return the code and never call `sys.exit`.
"""

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import NoReturn, TextIO

#: Repository root: the directory that holds `scripts/`.
REPO_ROOT = Path(__file__).resolve().parents[2]

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

#: A tool body maps parsed arguments to `(findings, success message)`.
ToolBody = Callable[[argparse.Namespace], tuple[list[str], str]]


class UsageError(Exception):
    """The command line does not match the tool's interface."""


class ToolError(Exception):
    """An environment or input error that ends a run with return code 2."""

    def __init__(self, code: str, detail: str) -> None:
        """Store the error code and its detail for the single output line."""
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class StrictArgumentParser(argparse.ArgumentParser):
    """An argument parser that raises `UsageError` instead of printing and exiting.

    Help options and prefix abbreviations are disabled, so every option must be
    spelled in full and none of argparse's own usage text reaches the output.
    """

    def __init__(self, prog: str) -> None:
        """Create a parser without help options or abbreviations."""
        super().__init__(prog=prog, add_help=False, allow_abbrev=False)

    def error(self, message: str) -> NoReturn:
        """Raise `UsageError` instead of printing usage text and exiting."""
        raise UsageError(message)

    def exit(self, status: int = 0, message: str | None = None) -> NoReturn:
        """Raise `UsageError` instead of terminating the process."""
        raise UsageError(message or f"exit status {status}")


def printable(text: str) -> str:
    """Escape every non-printable character so that one message stays one line.

    File names and JSON keys can contain line breaks or control characters; they
    are written as Python escapes (for example a line feed becomes `\\n`).
    """
    if text.isprintable():
        return text
    return "".join(char if char.isprintable() else repr(char)[1:-1] for char in text)


def _emit(stream: TextIO, tool: str, message: str) -> None:
    """Write one protocol line to `stream`."""
    stream.write(printable(f"{tool}: {message}") + "\n")


def succeed(tool: str, message: str) -> int:
    """Report success on stdout and return 0."""
    _emit(sys.stdout, tool, message)
    return EXIT_OK


def fail(tool: str, findings: Sequence[str]) -> int:
    """Report `findings` (each `CODE: detail`) and the final count on stderr; return 1."""
    for finding in findings:
        _emit(sys.stderr, tool, finding)
    _emit(sys.stderr, tool, f"FAIL {len(findings)} findings")
    return EXIT_FINDINGS


def error(tool: str, code: str, detail: str) -> int:
    """Report one environment or input error on stderr and return 2."""
    _emit(sys.stderr, tool, f"{code}: {detail}")
    return EXIT_ERROR


def run(tool: str, argv: Sequence[str], parser: StrictArgumentParser, body: ToolBody) -> int:
    """Parse `argv`, execute `body` and translate its outcome into the protocol.

    A non-empty findings list means return code 1; a `ToolError` raised by `body`
    means return code 2; a command line that does not parse, or that `body`
    rejects with `UsageError`, means `USAGE: invalid arguments` and return code 2.
    """
    try:
        args = parser.parse_args(list(argv))
        findings, message = body(args)
    except (UsageError, argparse.ArgumentError):
        return error(tool, "USAGE", "invalid arguments")
    except ToolError as exc:
        return error(tool, exc.code, exc.detail)
    if findings:
        return fail(tool, findings)
    return succeed(tool, message)
