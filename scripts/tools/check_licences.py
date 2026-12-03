"""Check the licence header and the import boundary of every Solidity file in `src/`.

Rules:

- no symbolic links anywhere under `src/` (linked directories are not entered);
- the first line of every `src/**/*.sol` file is exactly
  `// SPDX-License-Identifier: MIT` (no byte-order mark, no carriage return);
- every `import` resolves inside `src/`. Comments and string literals are
  skipped when looking for the keyword, and each statement must be one of the
  four Solidity import forms. Vendored code under `lib/` (some of it under
  copyleft licences) can therefore never reach the deployed contracts.

Usage::

    check_licences.py [--root DIR]

The default root is the repository root. A root without `src/` has no files to
check.
"""

import argparse
import os
import posixpath
import string
import sys
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path

if not __package__:
    # Run as a file: make the repository root importable for the imports below.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.tools import cli  # noqa: E402

TOOL = "check_licences"
SOURCE_DIR = "src"
SOLIDITY_SUFFIX = ".sol"
SPDX_HEADER = b"// SPDX-License-Identifier: MIT"
IMPORT_KEYWORD = "import"
#: Words that cannot be an alias or an imported symbol.
RESERVED_IN_IMPORT = frozenset({"as", "import"})

IDENTIFIER_START = frozenset(string.ascii_letters + "_$")
IDENTIFIER_PART = IDENTIFIER_START | frozenset(string.digits)
WHITESPACE = frozenset(" \t\r\n\f\v")
QUOTES = frozenset("\"'")
STRING_BREAKS = frozenset("\r\n")

IDENTIFIER = "identifier"
NUMBER = "number"
STRING = "string"
SYMBOL = "symbol"


@dataclass(frozen=True, slots=True)
class Token:
    """A lexical token: kind, text (the raw content for strings) and source offset."""

    kind: str
    text: str
    offset: int

    def is_symbol(self, text: str) -> bool:
        """True for the punctuation token `text`."""
        return self.kind == SYMBOL and self.text == text

    def is_word(self, text: str) -> bool:
        """True for the identifier token `text`."""
        return self.kind == IDENTIFIER and self.text == text

    @property
    def is_name(self) -> bool:
        """True for an identifier usable as a symbol or an alias."""
        return self.kind == IDENTIFIER and self.text not in RESERVED_IN_IMPORT


class LexError(Exception):
    """An unterminated comment or string literal."""

    def __init__(self, offset: int) -> None:
        """Record where the unterminated construct starts."""
        super().__init__(f"unterminated construct at offset {offset}")
        self.offset = offset


def _parser() -> cli.StrictArgumentParser:
    """Build the command-line parser."""
    parser = cli.StrictArgumentParser(TOOL)
    parser.add_argument("--root", default=str(cli.REPO_ROOT))
    return parser


def _scan_string(text: str, start: int) -> int:
    """Return the offset just past the string literal opened at `start`.

    A backslash escapes the next character, a line break inside the literal is
    an error (as in Solidity), and so is the end of the file.
    """
    quote = text[start]
    index = start + 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
        elif char == quote:
            return index + 1
        elif char in STRING_BREAKS:
            raise LexError(start)
        else:
            index += 1
    raise LexError(start)


def _scan_word(text: str, start: int) -> int:
    """Return the offset just past the identifier or number that starts at `start`."""
    index = start
    while index < len(text) and text[index] in IDENTIFIER_PART:
        index += 1
    return index


def tokenize(text: str) -> list[Token]:
    """Split Solidity source into tokens, dropping whitespace and comments.

    Comments act as separators, so tokens may be adjacent with no whitespace.
    Numbers swallow trailing identifier characters, so `1import` is not the
    keyword. A string prefix such as `unicode` or `hex` is an identifier token
    followed by the string token.
    """
    tokens: list[Token] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char in WHITESPACE:
            index += 1
        elif text.startswith("//", index):
            end = text.find("\n", index)
            index = len(text) if end < 0 else end
        elif text.startswith("/*", index):
            end = text.find("*/", index + 2)
            if end < 0:
                raise LexError(index)
            index = end + 2
        elif char in QUOTES:
            end = _scan_string(text, index)
            tokens.append(Token(STRING, text[index + 1 : end - 1], index))
            index = end
        elif char in IDENTIFIER_START or char in string.digits:
            end = _scan_word(text, index)
            kind = IDENTIFIER if char in IDENTIFIER_START else NUMBER
            tokens.append(Token(kind, text[index:end], index))
            index = end
        else:
            tokens.append(Token(SYMBOL, char, index))
            index += 1
    return tokens


def _symbol_list_end(body: list[Token], start: int) -> int | None:
    """Parse `{A, B as C}` starting at `body[start]`; return the index after `}`."""
    if start >= len(body) or not body[start].is_symbol("{"):
        return None
    index = start + 1
    while True:
        if index >= len(body) or not body[index].is_name:
            return None
        index += 1
        if index < len(body) and body[index].is_word("as"):
            if index + 1 >= len(body) or not body[index + 1].is_name:
                return None
            index += 2
        if index < len(body) and body[index].is_symbol(","):
            index += 1
            continue
        if index < len(body) and body[index].is_symbol("}"):
            return index + 1
        return None


def import_path(body: list[Token]) -> Token | None:
    """Return the path token of an import statement body, or None when malformed.

    `body` holds the tokens between `import` and `;`. The accepted forms are
    `"p"`, `"p" as X`, `* as X from "p"` and `{A, B as C} from "p"`.
    """
    if len(body) == 1 and body[0].kind == STRING:
        return body[0]
    if len(body) == 3 and body[0].kind == STRING and body[1].is_word("as") and body[2].is_name:
        return body[0]
    if (
        len(body) == 5
        and body[0].is_symbol("*")
        and body[1].is_word("as")
        and body[2].is_name
        and body[3].is_word("from")
        and body[4].kind == STRING
    ):
        return body[4]
    end = _symbol_list_end(body, 0)
    if end is not None and end + 2 == len(body) and body[end].is_word("from") and body[end + 1].kind == STRING:
        return body[end + 1]
    return None


def resolve_import(source: str, path: str) -> str:
    """Resolve an import path to a root-relative, normalised POSIX path.

    Paths starting with `./` or `../` are relative to the importing file; any
    other path is relative to the root. Both are normalised before use.
    """
    if path.startswith(("./", "../")):
        path = posixpath.join(posixpath.dirname(source), path)
    return posixpath.normpath(path)


def is_inside_source(resolved: str) -> bool:
    """True when a normalised path lies under `src/` without a `..` component."""
    return resolved.startswith(SOURCE_DIR + "/") and ".." not in resolved.split("/")


def _import_findings(source: str, text: str, tokens: list[Token]) -> list[str]:
    """Check every import statement of one file, in source order."""
    newlines = [index for index, char in enumerate(text) if char == "\n"]
    findings: list[str] = []
    for start, token in enumerate(tokens):
        if not token.is_word(IMPORT_KEYWORD):
            continue
        line = bisect_right(newlines, token.offset) + 1
        end = next((index for index in range(start + 1, len(tokens)) if tokens[index].is_symbol(";")), None)
        path_token = None if end is None else import_path(tokens[start + 1 : end])
        if path_token is None or "\\" in path_token.text:
            # A path with an escape sequence is never checked undecoded.
            findings.append(f"IMPORT_PARSE: {source}:{line}")
        elif not is_inside_source(resolve_import(source, path_token.text)):
            findings.append(f"IMPORT_OUTSIDE_SRC: {source}:{line}: {path_token.text}")
    return findings


def check_file(source: str, raw: bytes) -> list[str]:
    """Return the SPDX, LEX and import findings of one Solidity file."""
    findings: list[str] = []
    if raw.split(b"\n", 1)[0] != SPDX_HEADER:
        findings.append(f"SPDX: {source}")
    # Invalid UTF-8 bytes survive as escapes: they are not identifier characters.
    text = raw.decode("utf-8", errors="surrogateescape")
    try:
        tokens = tokenize(text)
    except LexError as exc:
        line = text.count("\n", 0, exc.offset) + 1
        findings.append(f"LEX: {source}:{line}")
        return findings
    return findings + _import_findings(source, text, tokens)


def _source_entries(root: Path) -> tuple[list[str], list[str]]:
    """Walk `src/` without following links: `(symlinks, Solidity files)`, root-relative."""
    source_dir = root / SOURCE_DIR
    if not os.path.lexists(source_dir):
        return [], []
    if source_dir.is_symlink():
        return [SOURCE_DIR], []
    if not source_dir.is_dir():
        raise cli.ToolError("UNREADABLE", SOURCE_DIR)
    symlinks: list[str] = []
    files: list[str] = []
    pending = [source_dir]
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                listed = list(entries)
        except OSError as exc:
            raise cli.ToolError("UNREADABLE", directory.relative_to(root).as_posix()) from exc
        for entry in listed:
            relative = Path(entry.path).relative_to(root).as_posix()
            if entry.is_symlink():
                symlinks.append(relative)
            elif entry.is_dir(follow_symlinks=False):
                pending.append(Path(entry.path))
            elif entry.is_file(follow_symlinks=False) and entry.name.endswith(SOLIDITY_SUFFIX):
                files.append(relative)
    return symlinks, files


def _run(args: argparse.Namespace) -> tuple[list[str], str]:
    """Check every Solidity file under `<root>/src`."""
    root = Path(args.root)
    symlinks, files = _source_entries(root)
    contents: dict[str, bytes] = {}
    for source in files:
        try:
            contents[source] = (root / source).read_bytes()
        except OSError as exc:
            raise cli.ToolError("UNREADABLE", source) from exc
    findings: list[str] = []
    for path in sorted([*symlinks, *files]):
        if path in contents:
            findings += check_file(path, contents[path])
        else:
            findings.append(f"SYMLINK: {path}")
    return findings, f"OK {len(files)} files"


def main(argv: list[str]) -> int:
    """Run the tool on `argv` (without the program name) and return its exit code."""
    return cli.run(TOOL, argv, _parser(), _run)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
