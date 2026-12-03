"""Black-box licence and import-boundary tests for temporary source trees."""

from pathlib import Path

import pytest

from scripts.tools.test_codehash_lock import Main, assert_cli, assert_result

HEADER = "// SPDX-License-Identifier: MIT\n"


@pytest.fixture
def licences_main() -> Main:
    """Defer the production dependency until test execution."""
    from scripts.tools import check_licences

    return check_licences.main


def write_source(root: Path, name: str, text: str | bytes) -> None:
    """Write exact source bytes, preserving BOM and CRLF fixtures."""
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)


def run_licences(
    main: Main,
    root: Path,
    capsys: pytest.CaptureFixture[str],
    rc: int,
    lines: list[str],
) -> None:
    """Use the public root option and compare both complete output streams."""
    assert_result(main, ["--root", str(root)], capsys, "check_licences", rc, lines)


def test_missing_src_and_empty_src(licences_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Both absent and empty source directories are valid empty inputs."""
    run_licences(licences_main, tmp_path, capsys, 0, ["OK 0 files"])
    (tmp_path / "src").mkdir()
    run_licences(licences_main, tmp_path, capsys, 0, ["OK 0 files"])


def test_realistic_multiple_contracts_and_non_sol_ignored(
    licences_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Only source Solidity files count, with recursive in-tree imports allowed."""
    write_source(
        tmp_path,
        "src/Alpha.sol",
        HEADER + 'import "./nested/Beta.sol";\ncontract Alpha {}\n',
    )
    write_source(tmp_path, "src/nested/Beta.sol", HEADER + "contract Beta {}\n")
    write_source(tmp_path, "src/notes.txt", "not Solidity")
    write_source(tmp_path, "test/Outside.sol", "not checked")
    run_licences(licences_main, tmp_path, capsys, 0, ["OK 2 files"])


@pytest.mark.parametrize(
    "text",
    [
        "",
        "contract A {}\n",
        "\ufeff" + HEADER,
        HEADER.replace("\n", "\r\n"),
        "// SPDX-License-Identifier: GPL-3.0-only\n",
        "// SPDX-License-Identifier: Apache-2.0\n",
        "\n" + HEADER,
        "// other comment\n" + HEADER,
        " " + HEADER,
        HEADER.rstrip("\n") + " \n",
        "// SPDX-License-Identifier: mit\n",
    ],
)
def test_spdx_exact_first_line(
    licences_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    """A substring, BOM, carriage return or alternate licence is insufficient."""
    write_source(tmp_path, "src/A.sol", text)
    run_licences(licences_main, tmp_path, capsys, 1, ["SPDX: src/A.sol"])


def test_header_without_final_newline(licences_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The exact first line remains valid when it is also the complete file."""
    write_source(tmp_path, "src/A.sol", HEADER.rstrip("\n"))
    run_licences(licences_main, tmp_path, capsys, 0, ["OK 1 files"])


@pytest.mark.parametrize(
    "statement",
    [
        'import "{p}";',
        'import "{p}" as Alias;',
        'import * as Alias from "{p}";',
        'import {{A, B as C}} from "{p}";',
        "import '{p}';",
        "import '{p}' as Alias;",
        "import * as Alias from '{p}';",
        "import {{A, B as C}} from '{p}';",
        'import\n\t{{ A , B as C }}\nfrom\n"{p}"\n;',
        'import/* separator */"{p}"/* separator */;',
    ],
)
@pytest.mark.parametrize("path", ["./B.sol", "../B.sol", "src/B.sol", "src/nested/../B.sol"])
def test_four_import_forms_inside_src(
    licences_main: Main,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    statement: str,
    path: str,
) -> None:
    """Quote style, comments and whitespace do not change in-tree resolution."""
    write_source(tmp_path, "src/nested/A.sol", HEADER + statement.format(p=path))
    run_licences(licences_main, tmp_path, capsys, 0, ["OK 1 files"])


@pytest.mark.parametrize(
    "path",
    [
        "../B.sol",
        "../../B.sol",
        "./../lib/x.sol",
        "lib/x.sol",
        "@x/A.sol",
        "forge-std/Test.sol",
        "src/../lib/x.sol",
        "src/../../x.sol",
        "src",
        "src2/x.sol",
        "/src/x.sol",
        "lib/account-abstraction/A.sol",
        "lib/openzeppelin-contracts/A.sol",
    ],
)
@pytest.mark.parametrize(
    "statement",
    [
        'import "{p}";',
        'import "{p}" as Alias;',
        'import * as Alias from "{p}";',
        'import {{A, B as C}} from "{p}";',
    ],
)
def test_import_outside_src_each_form(
    licences_main: Main,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    path: str,
    statement: str,
) -> None:
    """Normalize traversal before deciding whether the path stays in source."""
    write_source(tmp_path, "src/A.sol", HEADER + "\n" + statement.format(p=path))
    run_licences(licences_main, tmp_path, capsys, 1, [f"IMPORT_OUTSIDE_SRC: src/A.sol:3: {path}"])


@pytest.mark.parametrize(
    "body",
    [
        '// import "lib/x.sol";\n',
        '/* import "lib/x.sol"; */\n',
        "string constant s = 'import \"lib/x.sol\";';\n",
        "string constant s = \"import 'lib/x.sol';\";\n",
        "string constant s = unicode'import \"lib/x.sol\";';\n",
        "bytes constant s = hex'import \"lib/x.sol\";';\n",
        'string constant s = "escaped \\" import \'lib/x.sol\'; // still a string";\n',
        "string constant s = 'escaped \\' import \"lib/x.sol\"; /* still a string */';\n",
        "uint256 importer; uint256 preimport; uint256 _import; uint256 import_tail;\n",
        "uint256 $import; uint256 import$;\n",
        'string constant s = "// not a comment /* nor this */";\n',
    ],
)
def test_comments_strings_and_identifier_importer_ignored(
    licences_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], body: str
) -> None:
    """Only real keyword tokens outside comments and strings start imports."""
    write_source(tmp_path, "src/A.sol", HEADER + body)
    run_licences(licences_main, tmp_path, capsys, 0, ["OK 1 files"])


def test_import_outside_src_after_comments_preserves_line(
    licences_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Removing multiline comments must preserve subsequent source line numbers."""
    write_source(
        tmp_path,
        "src/A.sol",
        HEADER + '/* ignored\nimport "src/A.sol";\n*/\nimport "lib/x.sol";\n',
    )
    run_licences(
        licences_main,
        tmp_path,
        capsys,
        1,
        ["IMPORT_OUTSIDE_SRC: src/A.sol:5: lib/x.sol"],
    )


@pytest.mark.parametrize(
    "statement",
    [
        'import "src/B.sol"',
        "import;",
        "import src/B.sol;",
        'import "src/B.sol" junk;',
        'import "src/B.sol" as;',
        'import * from "src/B.sol";',
        'import * as X "src/B.sol";',
        'import {A as} from "src/B.sol";',
        'import {A B} from "src/B.sol";',
        'import {A} "src/B.sol";',
        'import "src/B.sol" as 7Alias;',
        'import {A} from "src/B.sol" trailing;',
        'import {} from "src/B.sol";',
        'import {A,} from "src/B.sol";',
        'import "src/B.sol" as A as B;',
        'import "src/B.sol" "src/C.sol";',
    ],
)
def test_import_parse_malformed_statement(
    licences_main: Main,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    statement: str,
) -> None:
    """Malformed syntax is a parse finding, even when its path would be allowed."""
    write_source(tmp_path, "src/A.sol", HEADER + "\n" + statement)
    run_licences(licences_main, tmp_path, capsys, 1, ["IMPORT_PARSE: src/A.sol:3"])


def test_import_outside_src_semicolon_inside_path_is_not_statement_end(
    licences_main: Main,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A semicolon inside a path literal is part of the path."""
    write_source(tmp_path, "src/A.sol", HEADER + 'import "lib/a;b.sol";')
    run_licences(
        licences_main,
        tmp_path,
        capsys,
        1,
        ["IMPORT_OUTSIDE_SRC: src/A.sol:2: lib/a;b.sol"],
    )


@pytest.mark.parametrize(
    "body",
    [
        "/* unclosed\ncomment",
        '"unclosed\nstring',
        "'unclosed\nstring",
        'unicode"unclosed',
        "hex'unclosed",
        '"escaped closing quote \\"',
    ],
)
def test_lex_unterminated_comment_or_string_start_line(
    licences_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], body: str
) -> None:
    """Lexical failure identifies its opening line and disables all import checks."""
    write_source(tmp_path, "src/A.sol", HEADER + 'import "lib/x.sol";\n\n' + body)
    run_licences(licences_main, tmp_path, capsys, 1, ["LEX: src/A.sol:4"])


def test_spdx_lex_and_import_findings_sorted_by_path(
    licences_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """SPDX precedes lexical or line-ordered import findings within each file."""
    write_source(tmp_path, "src/Z.sol", '// wrong\nimport "lib/x.sol";\n"unterminated')
    write_source(
        tmp_path,
        "src/A.sol",
        '// wrong\nimport "lib/a.sol";\nimport;\nimport "@x/B.sol";',
    )
    run_licences(
        licences_main,
        tmp_path,
        capsys,
        1,
        [
            "SPDX: src/A.sol",
            "IMPORT_OUTSIDE_SRC: src/A.sol:2: lib/a.sol",
            "IMPORT_PARSE: src/A.sol:3",
            "IMPORT_OUTSIDE_SRC: src/A.sol:4: @x/B.sol",
            "SPDX: src/Z.sol",
            "LEX: src/Z.sol:3",
        ],
    )


@pytest.mark.parametrize("kind", ["file", "directory", "dangling", "non-sol"])
def test_symlink_file_and_directory_never_followed(
    licences_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], kind: str
) -> None:
    """All source symlinks are findings and linked directory contents are not scanned."""
    source = tmp_path / "src"
    source.mkdir()
    target = tmp_path / "target"
    if kind == "directory":
        target.mkdir()
        (target / "Bad.sol").write_text("missing header", encoding="utf-8")
    elif kind != "dangling":
        target.write_text("missing header", encoding="utf-8")
    name = "link.txt" if kind == "non-sol" else "Link.sol"
    (source / name).symlink_to(target, target_is_directory=kind == "directory")
    run_licences(licences_main, tmp_path, capsys, 1, [f"SYMLINK: src/{name}"])


def test_symlink_findings_order_with_regular_file(
    licences_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Symlinks and normal-file findings share the same sorted path ordering."""
    write_source(tmp_path, "src/M.sol", "// wrong\n")
    for name in ("Z.sol", "A.sol"):
        (tmp_path / "src" / name).symlink_to(tmp_path / "absent")
    run_licences(
        licences_main,
        tmp_path,
        capsys,
        1,
        ["SYMLINK: src/A.sol", "SPDX: src/M.sol", "SYMLINK: src/Z.sol"],
    )


@pytest.mark.parametrize("argv", [["--unknown"], ["--root"]])
def test_usage_invalid_arguments_return_2(
    licences_main: Main, capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    """Invalid options do not terminate the embedding Python process."""
    assert_result(licences_main, argv, capsys, "check_licences", 2, ["USAGE: invalid arguments"])


def test_cli_standalone_missing_src(licences_main: Main, tmp_path: Path) -> None:
    """The direct script entry point accepts an empty source tree."""
    assert_cli(
        "check_licences",
        ["--root", str(tmp_path)],
        tmp_path,
        0,
        ["check_licences: OK 0 files"],
        [],
    )


def test_cli_standalone_spdx_finding_and_usage_propagate_return_code(licences_main: Main, tmp_path: Path) -> None:
    """The direct script exits 1 on findings and 2 on usage errors."""
    write_source(tmp_path, "src/A.sol", "contract A {}\n")
    assert_cli(
        "check_licences",
        ["--root", str(tmp_path)],
        tmp_path,
        1,
        [],
        ["check_licences: SPDX: src/A.sol", "check_licences: FAIL 1 findings"],
    )
    assert_cli("check_licences", ["--unknown"], tmp_path, 2, [], ["check_licences: USAGE: invalid arguments"])


def test_findings_sorted_by_path_across_directories(
    licences_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A file in a subdirectory sorts by full path, not after its parent's files."""
    write_source(tmp_path, "src/B.sol", "// wrong\n")
    write_source(tmp_path, "src/A/X.sol", "// wrong\n")
    run_licences(licences_main, tmp_path, capsys, 1, ["SPDX: src/A/X.sol", "SPDX: src/B.sol"])


def test_import_outside_src_multiline_reports_keyword_line(
    licences_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The finding line is the line of the import keyword, not of the path or semicolon."""
    write_source(tmp_path, "src/A.sol", HEADER + 'import\n{A}\nfrom\n"lib/x.sol"\n;\n')
    run_licences(licences_main, tmp_path, capsys, 1, ["IMPORT_OUTSIDE_SRC: src/A.sol:2: lib/x.sol"])


@pytest.mark.parametrize(
    "path",
    [
        "src/\\x2e\\x2e/lib/x.sol",
        "src/\\u002e\\u002e/lib/x.sol",
        "./\\x2e\\x2e/\\x2e\\x2e/lib/x.sol",
        "src/\\x41.sol",
        "./\\u0042.sol",
        "src/a\\\\b.sol",
    ],
)
@pytest.mark.parametrize(
    "statement",
    [
        'import "{p}";',
        'import "{p}" as Alias;',
        'import * as Alias from "{p}";',
        'import {{A, B as C}} from\n"{p}";',
    ],
)
def test_import_parse_backslash_in_path_never_resolved(
    licences_main: Main,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    path: str,
    statement: str,
) -> None:
    """Any escape in a path is a parse finding at the keyword line, never a boundary verdict."""
    write_source(tmp_path, "src/A.sol", HEADER + "\n" + statement.format(p=path))
    run_licences(licences_main, tmp_path, capsys, 1, ["IMPORT_PARSE: src/A.sol:3"])


def test_import_parse_escaped_quote_in_single_quoted_path(
    licences_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An escaped quote keeps the string open but still makes the path unparseable."""
    write_source(tmp_path, "src/A.sol", HEADER + "\n" + "import 'src/a\\'b.sol';")
    run_licences(licences_main, tmp_path, capsys, 1, ["IMPORT_PARSE: src/A.sol:3"])
