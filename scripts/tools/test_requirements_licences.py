"""Check licences for the packages pinned in the universal Python lock.

Entries whose markers are false on the current interpreter are not checked.
"""

import re
from collections.abc import Mapping
from email.message import Message
from importlib import metadata
from pathlib import Path
from types import SimpleNamespace

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

REPO_ROOT = Path(__file__).resolve().parents[2]
ALLOWLIST = frozenset({"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"})
# Identifiers the expression parser knows. An expression naming anything else is
# unrecognised and needs an explicit exception, even next to an allowlisted option.
KNOWN_SPDX = ALLOWLIST | {"GPL-3.0-only", "CNRI-Python", "PSF-2.0", "MPL-2.0", "MIT-0"}
LICENCE_SPELLINGS = {
    "MIT": "MIT",
    "Apache-2.0": "Apache-2.0",
    "Apache 2.0": "Apache-2.0",
    "BSD-2-Clause": "BSD-2-Clause",
    "BSD-3-Clause": "BSD-3-Clause",
    "ISC": "ISC",
    "PSF-2.0": "PSF-2.0",
    "MPL-2.0": "MPL-2.0",
}
CLASSIFIER_PREFIX = "License :: "
CLASSIFIER_SPELLINGS = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
}
EXACT_PIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\s*==\s*[^\s;,=*]+(?:\s*;.+)?")
EXCEPTIONS = {
    "certifi@2026.10.19": "accepted by the project owner",
    "typing-extensions@4.16.0": "accepted by the project owner",
    "bitarray@3.12.2": "accepted by the project owner",
    "aiohappyeyeballs@2.7.1": "accepted by the project owner",
    "regex@2026.9.29": "accepted by the project owner",
    "pycryptodome@3.24.1": "accepted by the project owner",
    "cffi@2.1.1": "accepted by the project owner",
}

LicenceOptions = frozenset[frozenset[str]]


def resolve_licence(expression: str | None, licence: str | None, classifiers: list[str]) -> LicenceOptions | None:
    """Return alternative SPDX identifier sets, or None for unrecognised metadata.

    Each inner set requires every identifier (AND); the outer set offers choices
    (OR). AND binds more tightly than OR. Unknown expressions never fall back
    to older metadata fields.
    """
    if expression is not None:
        tokens = expression.split()
        if not tokens or len(tokens) % 2 == 0:
            return None
        if any(token not in KNOWN_SPDX for token in tokens[::2]):
            return None
        if any(token not in {"AND", "OR"} for token in tokens[1::2]):
            return None
        alternatives = []
        required = {tokens[0]}
        for operator, identifier in zip(tokens[1::2], tokens[2::2], strict=True):
            if operator == "OR":
                alternatives.append(frozenset(required))
                required = set()
            required.add(identifier)
        alternatives.append(frozenset(required))
        return frozenset(alternatives)

    if licence in LICENCE_SPELLINGS:
        return frozenset({frozenset({LICENCE_SPELLINGS[licence]})})
    licence_classifiers = [c for c in classifiers if c.startswith(CLASSIFIER_PREFIX)]
    if not licence_classifiers or any(c not in CLASSIFIER_SPELLINGS for c in licence_classifiers):
        return None
    return frozenset({frozenset(CLASSIFIER_SPELLINGS[c] for c in licence_classifiers)})


def licence_allowed(options: LicenceOptions | None) -> bool:
    """Accept any alternative whose required identifiers are all allowlisted."""
    return options is not None and any(identifiers <= ALLOWLIST for identifiers in options)


def parse_requirements(text: str) -> list[Requirement]:
    """Read exact pins from logical requirement lines, ignoring hashes and comments."""
    entries = []
    pending = ""
    for raw_line in text.splitlines():
        line = re.split(r"(?:^|\s)#", raw_line, maxsplit=1)[0].strip()
        if not line:
            continue
        continued = line.endswith("\\")
        pending += " " + (line[:-1] if continued else line)
        if continued:
            continue
        pin = re.sub(r"\s+--hash=\S+", "", pending).strip()
        pending = ""
        try:
            if not EXACT_PIN.fullmatch(pin):
                raise ValueError("expected name==version")
            requirement = Requirement(pin)
        except ValueError as exc:
            raise ValueError(f"not an exact pin: {pin}") from exc
        entries.append(requirement)
    if pending:
        raise ValueError(f"not an exact pin: unfinished continuation {pending.strip()}")
    return entries


def licence_report(lock_text: str, roots_text: str, exceptions: Mapping[str, str]) -> list[str]:
    """Report lock drift, environment drift, rejected licences and stale exceptions."""
    problems = []
    parsed = []
    for filename, text in (
        ("scripts/requirements.lock", lock_text),
        ("scripts/requirements.txt", roots_text),
    ):
        try:
            parsed.append(parse_requirements(text))
        except ValueError as exc:
            problems.append(f"{filename}: {exc}")
    if problems:
        return problems
    locked, roots = parsed
    locked_pins = {(canonicalize_name(req.name), next(iter(req.specifier)).version) for req in locked}
    for root in roots:
        name = canonicalize_name(root.name)
        version = next(iter(root.specifier)).version
        if (name, version) not in locked_pins:
            problems.append(f"{name}@{version}: root missing or different version in scripts/requirements.lock")

    applicable = set()
    for requirement in locked:
        if requirement.marker is not None and not requirement.marker.evaluate():
            continue
        name = canonicalize_name(requirement.name)
        version = next(iter(requirement.specifier)).version
        key = f"{name}@{version}"
        applicable.add(key)
        try:
            installed = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            problems.append(f"{key}: not installed; install scripts/requirements.lock")
            continue
        if installed.version != version:
            problems.append(f"{key}: installed version {installed.version}; install scripts/requirements.lock")
            continue
        fields = installed.metadata
        options = resolve_licence(
            fields.get("License-Expression"),
            fields.get("License"),
            fields.get_all("Classifier", []),
        )
        if key in exceptions:
            continue
        if options is None:
            problems.append(f"{key}: unrecognised licence")
        elif not licence_allowed(options):
            identifiers = sorted(set().union(*options))
            problems.append(f"{key}: licence outside allowlist: {', '.join(identifiers)}")
    problems.extend(f"{key}: unused exception" for key in sorted(set(exceptions) - applicable))
    return problems


@pytest.mark.parametrize(
    ("expression", "licence", "classifiers", "identifiers", "accepted"),
    [
        ("MIT", None, [], {"MIT"}, True),
        ("Apache-2.0 OR GPL-3.0-only", None, [], {"Apache-2.0", "GPL-3.0-only"}, True),
        ("Apache-2.0 AND CNRI-Python", None, [], {"Apache-2.0", "CNRI-Python"}, False),
        ("(MIT OR Apache-2.0)", None, [], None, False),
        ("MIT WITH X", None, [], None, False),
        ("MIT OR Unknown", "MIT", [], None, False),
        ("MIT AND", None, [], None, False),
        ("MIT Apache-2.0", None, [], None, False),
        (
            "MIT AND GPL-3.0-only OR Apache-2.0",
            None,
            [],
            {"MIT", "GPL-3.0-only", "Apache-2.0"},
            True,
        ),
        (
            "MIT OR Apache-2.0 AND CNRI-Python",
            None,
            [],
            {"MIT", "Apache-2.0", "CNRI-Python"},
            True,
        ),
        ("GPL-3.0-only", "MIT", ["MIT License"], {"GPL-3.0-only"}, False),
        (None, "Apache 2.0", [], {"Apache-2.0"}, True),
        (None, "BSD", [], None, False),
        (None, "MIT License", [], None, False),
        (None, None, ["MIT License"], {"MIT"}, True),
        (None, None, ["BSD License"], None, False),
        (None, None, ["MIT License", "BSD License"], None, False),
        (
            None,
            None,
            ["MIT License", "Python Software Foundation License"],
            {"MIT", "PSF-2.0"},
            False,
        ),
        (None, "Full licence\nwith multiple lines", ["MIT License"], {"MIT"}, True),
        (None, "MIT", ["Python Software Foundation License"], {"MIT"}, True),
        (None, None, [], None, False),
    ],
)
def test_licence_metadata_unrecognised_and_outside_allowlist(
    expression: str | None,
    licence: str | None,
    classifiers: list[str],
    identifiers: set[str] | None,
    accepted: bool,
) -> None:
    """Resolve only explicit spellings and preserve SPDX AND/OR semantics."""
    options = resolve_licence(expression, licence, [f"License :: OSI Approved :: {c}" for c in classifiers])
    if identifiers is None:
        assert options is None
    else:
        assert options is not None
        assert set().union(*options) == identifiers
    assert licence_allowed(options) is accepted


def test_unrecognised_licence_unlisted_classifier() -> None:
    """A listed classifier never vouches for a package that also declares an unlisted licence."""
    mit = "License :: OSI Approved :: MIT License"
    assert resolve_licence(None, None, [mit, "License :: Other/Proprietary License"]) is None
    assert resolve_licence(None, None, [mit, "Programming Language :: Python :: 3"]) == frozenset({frozenset({"MIT"})})


def test_lock_continuations() -> None:
    """Keep markers while discarding hash options on continuation lines."""
    entries = parse_requirements(
        "# universal lock\n\nTyping_Extensions==4.16.0 ; python_version >= '3.12' \\\n"
        "    --hash=sha256:abc \\\n"
        "    --hash=sha256:def\n    # via dependency\n"
    )
    assert len(entries) == 1
    entry = entries[0]
    assert canonicalize_name(entry.name) == "typing-extensions"
    assert str(entry.specifier) == "==4.16.0"
    assert str(entry.marker) == 'python_version >= "3.12"'


@pytest.mark.parametrize(
    "line",
    [
        "name>=1",
        "name==1.*",
        "name===1",
        "name==1,==2",
        "name[extra]==1",
        "name @ https://example.org/x",
        "name==abc",
        "name==1#x",
    ],
)
def test_lock_rejects_non_exact_pins(line: str) -> None:
    """Reject inputs that would turn a lock entry into a range or another source."""
    with pytest.raises(ValueError, match="exact pin"):
        parse_requirements(line)


def test_report_missing_version_outside_unrecognised_root_and_unused_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Report all failures together and never inspect a marker-excluded package."""
    inspected = []

    def distribution(name: str) -> SimpleNamespace:
        inspected.append(name)
        if name == "missing":
            raise metadata.PackageNotFoundError(name)
        if name == "excluded":
            pytest.fail("marker-excluded entry must not be inspected")
        fields = Message()
        if name != "unknown":
            fields["License-Expression"] = "MIT-0"
        return SimpleNamespace(version="2" if name == "mismatch" else "1", metadata=fields)

    monkeypatch.setattr(metadata, "distribution", distribution)
    problems = licence_report(
        "missing==1\nmismatch==1\nforbidden==1\nunknown==1\nexcluded==1; python_version < '0'\n",
        "root==1\nforbidden==2\n",
        {"excluded@1": "accepted by the project owner"},
    )
    assert problems == [
        "root@1: root missing or different version in scripts/requirements.lock",
        "forbidden@2: root missing or different version in scripts/requirements.lock",
        "missing@1: not installed; install scripts/requirements.lock",
        "mismatch@1: installed version 2; install scripts/requirements.lock",
        "forbidden@1: licence outside allowlist: MIT-0",
        "unknown@1: unrecognised licence",
        "excluded@1: unused exception",
    ]
    assert inspected == ["missing", "mismatch", "forbidden", "unknown"]


@pytest.mark.parametrize(("exception", "accepted"), [("cffi@2.1.1", True), ("cffi@2.1.0", False)])
def test_outside_allowlist_and_unused_exception_version_specific(
    monkeypatch: pytest.MonkeyPatch, exception: str, accepted: bool
) -> None:
    """Accept owner exceptions only for an applicable exact name and version."""
    fields = Message()
    fields["License-Expression"] = "MIT-0"
    monkeypatch.setattr(
        metadata,
        "distribution",
        lambda name: SimpleNamespace(version="2.1.1", metadata=fields),
    )
    problems = licence_report("cffi==2.1.1", "CFFI==2.1.1", {exception: "accepted by the project owner"})
    assert problems == (
        []
        if accepted
        else [
            "cffi@2.1.1: licence outside allowlist: MIT-0",
            "cffi@2.1.0: unused exception",
        ]
    )


def test_lock_and_environment_licences() -> None:
    """Gate the complete applicable lock, rather than the venv's package inventory."""
    problems = licence_report(
        (REPO_ROOT / "scripts/requirements.lock").read_text(encoding="utf-8"),
        (REPO_ROOT / "scripts/requirements.txt").read_text(encoding="utf-8"),
        EXCEPTIONS,
    )
    assert not problems, "Python requirements licence gate:\n" + "\n".join(problems)


def test_lock_rejects_truncated_continuation() -> None:
    """A lock cut off after a trailing backslash is malformed, not an empty entry."""
    with pytest.raises(ValueError, match="unfinished continuation"):
        parse_requirements("name==1 \\\n    --hash=sha256:abc \\\n")


def test_report_rejects_malformed_inputs() -> None:
    """Name the file that cannot be read instead of checking a partial lock."""
    assert licence_report("a>=1\n", "b==1 \\\n", {}) == [
        "scripts/requirements.lock: not an exact pin: a>=1",
        "scripts/requirements.txt: not an exact pin: unfinished continuation b==1",
    ]


def test_report_installed_version_mismatch_duplicate_lock_entries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two applicable pins of one package cannot both match the installed version."""
    fields = Message()
    fields["License-Expression"] = "MIT"
    monkeypatch.setattr(
        metadata,
        "distribution",
        lambda name: SimpleNamespace(version="1", metadata=fields),
    )
    assert licence_report("Dup_Pkg==1\ndup-pkg==2\n", "dup-pkg==1\n", {}) == [
        "dup-pkg@2: installed version 1; install scripts/requirements.lock"
    ]


ROOT_PINS = [
    "eth-account==0.13.7",
    "web3==7.16.0",
    "eth-abi==5.2.0",
    "eth-utils==6.0.0",
    "cryptography==50.0.0",
    "pytest==9.1.1",
    "ruff==0.16.1",
]


def test_repository_roots_exact_order_and_pins() -> None:
    """All runtime and development roots are pinned in the prescribed order."""
    requirements = parse_requirements((REPO_ROOT / "scripts/requirements.txt").read_text(encoding="utf-8"))
    assert [str(requirement) for requirement in requirements] == ROOT_PINS


def test_repository_lock_every_entry_hashed() -> None:
    """The universal lock supplies at least one SHA-256 digest for every pin."""
    text = (REPO_ROOT / "scripts/requirements.lock").read_text(encoding="utf-8")
    requirements = parse_requirements(text)
    logical = []
    pending = ""
    for raw in text.splitlines():
        line = re.split(r"(?:^|\s)#", raw, maxsplit=1)[0].strip()
        if not line:
            continue
        continued = line.endswith(chr(92))
        pending += " " + (line[:-1] if continued else line)
        if not continued:
            logical.append(pending)
            pending = ""
    assert pending == ""
    assert len(logical) == len(requirements)
    assert len(logical) > 0
    for line in logical:
        hashes = re.findall(r"--hash=(\S+)", line)
        assert any(re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None for value in hashes)


def test_unused_exception_report_sorted(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stale exceptions are errors even for an otherwise empty valid lock."""

    def distribution(name: str) -> SimpleNamespace:
        pytest.fail("an empty lock must not inspect installed distributions")

    monkeypatch.setattr(metadata, "distribution", distribution)
    assert licence_report("", "", {"z@1": "owner", "a@1": "owner"}) == [
        "a@1: unused exception",
        "z@1: unused exception",
    ]


def test_empty_lock_and_roots() -> None:
    """The model accepts an empty universe when no exception remains stale."""
    assert licence_report("", "", {}) == []
