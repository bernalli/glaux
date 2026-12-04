"""Exercise the public licence gate against real Git indexes."""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

CHECK = Path(__file__).with_name("check_public_licences.py")
SPDX = "SPDX-License-Identifier"


def load_module() -> ModuleType:
    """Load the CLI module for tests that exercise its Git protocol reader."""
    spec = importlib.util.spec_from_file_location("check_public_licences", CHECK)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """Create a fresh repository containing a permitted tracked Solidity file."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    write(tmp_path, "src/Allowed.sol", f"// {SPDX}: MIT\n", tracked=True)
    return tmp_path


def write(repo: Path, name: str, text: str, *, tracked: bool) -> None:
    """Write a fixture and optionally add its contents to Git's index."""
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    if tracked:
        subprocess.run(["git", "add", "--", name], cwd=repo, check=True)


def check(cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run the same CLI used by CI from the fixture repository."""
    return subprocess.run([sys.executable, str(CHECK)], cwd=cwd, capture_output=True, text=True, check=False)


@pytest.mark.parametrize("identifier", ["GPL-3.0-only", "LGPL-2.1-or-later", "AGPL-3.0-only", "MIT OR GPL-2.0+"])
def test_rejects_tracked_spdx(repo: Path, identifier: str) -> None:
    name = "lib/Tracked file.sol"
    write(repo, name, f"/* {SPDX}: {identifier} */\n", tracked=True)

    result = check(repo)

    assert result.returncode == 1, result.stderr
    assert name in result.stdout


@pytest.mark.parametrize("kind", ["", "LESSER ", "AFFERO ", "LIBRARY "])
def test_rejects_tracked_license_text(repo: Path, kind: str) -> None:
    write(repo, "COPYING.txt", f"GNU {kind}GENERAL PUBLIC LICENSE\nVersion 3\n", tracked=True)

    result = check(repo)

    assert result.returncode == 1, result.stderr
    assert "COPYING.txt" in result.stdout


def test_rejects_wrapped_license_grant(repo: Path) -> None:
    write(
        repo,
        "library.c",
        "/* This library is free software. You can redistribute it under the terms\n"
        " * of the GNU Lesser General Public License as published by the FSF. */\n",
        tracked=True,
    )

    assert check(repo).returncode == 1


def test_rejects_redistributed_source_in_json(repo: Path) -> None:
    source = f"// {SPDX}: GPL-3.0-only\ncontract Example {{}}\n"
    write(repo, "artifact.json", json.dumps({"content": source}), tracked=True)

    assert check(repo).returncode == 1


def test_accepts_tracked_mit(repo: Path) -> None:
    result = check(repo)

    assert result.returncode == 0, result.stderr
    assert "OK" in result.stdout


def test_ignores_fetched_untracked_sources(repo: Path) -> None:
    name = "lib/account-abstraction/contracts/EntryPoint.sol"
    write(repo, name, f"// {SPDX}: GPL-3.0-only\n", tracked=False)

    assert check(repo).returncode == 0

    subprocess.run(["git", "add", "--", name], cwd=repo, check=True)
    assert check(repo).returncode == 1


def test_ignores_quoted_test_fixture(repo: Path) -> None:
    write(repo, "test_sample.py", f'example = "// {SPDX}: GPL-3.0-only\\n"\n', tracked=True)

    assert check(repo).returncode == 0


def test_rejects_gpl_inserted_at_an_exception_path(repo: Path) -> None:
    name = "test/vectors/acvp/MANIFEST.json"
    write(repo, name, f"// {SPDX}: GPL-3.0-only\n", tracked=True)

    assert check(repo).returncode == 1


def test_checks_index_even_if_worktree_has_different_content(repo: Path) -> None:
    name = "src/License.sol"
    write(repo, name, f"// {SPDX}: GPL-3.0-only\n", tracked=True)
    write(repo, name, f"// {SPDX}: MIT\n", tracked=False)

    assert check(repo).returncode == 1


def test_rejects_inline_spdx_comment(repo: Path) -> None:
    write(repo, "lib/Inline.sol", f"contract Inline {{}} // {SPDX}: GPL-3.0-only\n", tracked=True)

    assert check(repo).returncode == 1


def test_rejects_spdx_expression_in_package_metadata(repo: Path) -> None:
    write(repo, "package.json", json.dumps({"license": "MIT OR AGPL-3.0-only"}), tracked=True)

    assert check(repo).returncode == 1


def test_rejects_inline_spdx_after_quoted_string(repo: Path) -> None:
    write(repo, "lib/Import.sol", f'import "./Foo.sol"; // {SPDX}: GPL-3.0-only\n', tracked=True)

    assert check(repo).returncode == 1


@pytest.mark.parametrize("identifier", ["GPLv3", "GPLv2+", "LGPLv2.1", "AGPLv3", "GPL-v3", "GPL_3.0"])
def test_rejects_noncanonical_gpl_variants(repo: Path, identifier: str) -> None:
    write(repo, "lib/Variant.sol", f"// {SPDX}: {identifier}\n", tracked=True)

    assert check(repo).returncode == 1


def test_rejects_json_unicode_escape_uppercase_and_truncated(repo: Path) -> None:
    write(repo, "PACKAGE.JSON", '{"license": "\\u0047PL-3.0-only"}\n', tracked=True)
    assert check(repo).returncode == 1

    subprocess.run(["git", "rm", "-qf", "PACKAGE.JSON"], cwd=repo, check=True)
    write(repo, "broken.json", '{"license": "GPL-3.0-only', tracked=True)
    assert check(repo).returncode == 1


def test_rejects_toml_manifest_and_licensed_under_phrase(repo: Path) -> None:
    write(repo, "pyproject.toml", 'license = "GPL-3.0-only"\n', tracked=True)
    assert check(repo).returncode == 1

    subprocess.run(["git", "rm", "-qf", "pyproject.toml"], cwd=repo, check=True)
    write(repo, "NOTICE.txt", "Licensed under the " + "GNU General Public License.\n", tracked=True)
    assert check(repo).returncode == 1


@pytest.mark.parametrize(
    "payload",
    [
        b"\x80\xff" + f"// {SPDX}: GPL-3.0-only\n".encode(),
        f"// {SPDX}: GPL-3.0-only\n".encode("utf-16"),
        f"// {SPDX}: GPL-3.0-only\n".encode("utf-16") + b"\x00",
        b"\xff\xfe\x00\x00" + f"// {SPDX}: GPL-3.0-only\n".encode("utf-32-le"),
        b"\x00\x00\xfe\xff" + f"// {SPDX}: GPL-3.0-only\n".encode("utf-32-be"),
    ],
)
def test_rejects_malformed_utf8_and_utf16_utf32_blobs(repo: Path, payload: bytes) -> None:
    path = repo / "lib/Encoded.sol"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    subprocess.run(["git", "add", "--", "lib/Encoded.sol"], cwd=repo, check=True)

    assert check(repo).returncode == 1


def test_fails_closed_on_empty_index_and_non_git_dir(tmp_path: Path) -> None:
    assert check(tmp_path).returncode == 2

    empty_repo = tmp_path / "empty"
    subprocess.run(["git", "init", "-q", str(empty_repo)], check=True)
    assert check(empty_repo).returncode == 2


def test_fails_closed_on_unresolved_conflict_stage_and_gitlink(repo: Path) -> None:
    blob = subprocess.check_output(["git", "hash-object", "-w", "--stdin"], input=b"// ok\n", cwd=repo)
    blob_oid = blob.decode().strip()
    subprocess.run(
        ["git", "update-index", "--index-info"],
        input=f"100644 {blob_oid} 1\tsrc/Conflict.sol\n100644 {blob_oid} 2\tsrc/Conflict.sol\n",
        text=True,
        cwd=repo,
        check=True,
    )
    assert check(repo).returncode == 2

    subprocess.run(["git", "rm", "-qf", "--cached", "src/Conflict.sol"], cwd=repo, check=True)
    subprocess.run(
        ["git", "update-index", "--add", "--cacheinfo", f"160000,{blob_oid},lib/sub"],
        cwd=repo,
        check=True,
    )
    assert check(repo).returncode == 2


def test_scans_full_repo_when_invoked_from_subdirectory(repo: Path) -> None:
    write(repo, "lib/Bad.sol", f"// {SPDX}: GPL-3.0-only\n", tracked=True)

    result = check(repo / "src")

    assert result.returncode == 1
    assert "lib/Bad.sol" in result.stdout


def test_tracked_symlink_is_not_followed(repo: Path) -> None:
    write(repo, "lib/untracked.sol", f"// {SPDX}: GPL-3.0-only\n", tracked=False)
    os.symlink("untracked.sol", repo / "lib/link.sol")
    subprocess.run(["git", "add", "--", "lib/link.sol"], cwd=repo, check=True)

    assert check(repo).returncode == 0


@pytest.mark.parametrize(
    ("ls_output", "cat_output"),
    [
        (b"100644 " + b"a" * 40 + b" 0\tsrc/A.sol", b""),  # missing trailing NUL
        (b"100644 " + b"a" * 40 + b" 0 src/A.sol\0", b""),  # missing tab separator
        (b"100644 " + b"a" * 40 + b"\tsrc/A.sol\0", b""),  # missing stage field
        (b"100644 " + b"a" * 40 + b" 0\tsrc/A.sol\0", b"a" * 40 + b" missing\n"),  # wrong type
        (b"100644 " + b"a" * 40 + b" 0\tsrc/A.sol\0", b"a" * 40 + b" blob -1\n"),  # negative size
        (b"100644 " + b"a" * 40 + b" 0\tsrc/A.sol\0", b"a" * 40 + b" blob 5\nhi\n"),  # truncated payload
        (b"100644 " + b"a" * 40 + b" 0\tsrc/A.sol\0", b"a" * 40 + b" blob 2\nhi\nextra"),  # trailing bytes
    ],
)
def test_rejects_malformed_git_streams(monkeypatch: pytest.MonkeyPatch, ls_output: bytes, cat_output: bytes) -> None:
    module = load_module()

    def fake_check_output(cmd: list[str], *args: object, **kwargs: object) -> bytes:
        if "rev-parse" in cmd:
            return b"/repo\n"
        return ls_output

    def fake_run(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(cmd, 0, stdout=cat_output, stderr=b"")

    monkeypatch.setattr(module.subprocess, "check_output", fake_check_output)
    monkeypatch.setattr(module.subprocess, "run", fake_run)

    assert module.main() == 2


@pytest.mark.parametrize(
    "data",
    [
        f"// {SPDX}: Unlicense\n",
        "This is free and unencumbered software " + "released into the public domain.\n",
    ],
)
def test_exact_exception_oid_is_honored(repo: Path, monkeypatch: pytest.MonkeyPatch, data: str) -> None:
    module = load_module()
    name = "lib/Approved.sol"
    write(repo, name, data, tracked=True)
    assert check(repo).returncode == 1
    oid = subprocess.check_output(["git", "rev-parse", f":{name}"], cwd=repo, text=True).strip()
    monkeypatch.setitem(module.EXCEPTIONS, name, (oid, "test exact match"))
    monkeypatch.chdir(repo)

    assert module.scan_index() == 0

    write(repo, name, f"{data}\nChanged bytes.\n", tracked=True)
    assert module.scan_index() == 1


@pytest.mark.parametrize("identifier", ["UNLICENSED", "BUSL-1.1", "MPL-2.0", "SSPL-1.0", "Proprietary", "CC-BY-NC-4.0"])
def test_rejects_identifiers_outside_allowlist(repo: Path, identifier: str) -> None:
    write(repo, "lib/Disallowed.sol", f"// {SPDX}: {identifier}\n", tracked=True)

    assert check(repo).returncode == 1


def test_rejects_unlicensed_and_gpl_even_with_exact_oid(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    monkeypatch.chdir(repo)
    name = "lib/Disallowed.sol"
    for data in (f"// {SPDX}: UNLICENSED\n", "GNU GENERAL PUBLIC LICENSE\n"):
        write(repo, name, data, tracked=True)
        oid = subprocess.check_output(["git", "rev-parse", f":{name}"], cwd=repo, text=True).strip()
        monkeypatch.setitem(module.EXCEPTIONS, name, (oid, "test exact match"))

        assert module.scan_index() == 1


def test_accepts_composed_allowed_expression(repo: Path) -> None:
    expression = "(MIT OR Apache-2.0) AND (BSD-2-Clause OR BSD-3-Clause OR ISC)"
    write(repo, "lib/Allowed.sol", f"// {SPDX}: {expression}\n", tracked=True)

    assert check(repo).returncode == 0


@pytest.mark.parametrize("expression", ["MIT OR", "MIT Apache-2.0", "(MIT", "MIT WITH LLVM-exception"])
def test_rejects_malformed_or_unsupported_expression(repo: Path, expression: str) -> None:
    write(repo, "package.json", json.dumps({"license": expression}), tracked=True)

    assert check(repo).returncode == 1


def test_rejects_modified_pinned_exception_without_licence_text(repo: Path) -> None:
    write(repo, "test/vectors/acvp/sigver-tg31.json", '{"vectors": []}\n', tracked=True)

    result = check(repo)

    assert result.returncode == 1
    assert "does not match pinned exception" in result.stdout


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("pyproject.toml", 'license = """GPL-3.0-only"""\n'),
        ("pyproject.toml", "license = '''UNLICENSED'''\n"),
        ("pyproject.toml", 'license = ""\n'),
        ("manifest.yml", "license:\n  GPL-3.0-only\n"),
    ],
)
def test_rejects_multiline_and_empty_manifest_licence_bypass(repo: Path, name: str, content: str) -> None:
    write(repo, name, content, tracked=True)

    assert check(repo).returncode == 1
