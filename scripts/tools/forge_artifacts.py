"""Discovery and validation of Foundry build artifacts (`forge build` output).

Rules, in processing order:

1. Every `*.json` file under the output directory is visited in sorted
   POSIX-relative-path order; the top-level `build-info/` directory is skipped.
2. A file that is not strict JSON (see `strict_json`) is `ARTIFACT_PARSE`.
3. Every file must carry the fields the tools read, with the right types, or it
   is `ARTIFACT_SCHEMA`, whether it is selected or not.
4. A file is selected when its creation code is neither `""` nor `"0x"`
   (interfaces and abstract contracts are not selected) and its compilation
   target either lies under `src/` or is exactly `VENDORED_P256_TARGET`, key
   and value both equal with no normalisation. No other file outside `src/`
   is selected.
5. Both bytecode objects of a selected file must be `0x` followed by an even
   number of hex digits, or it is `ARTIFACT_SCHEMA`.

Processing stops at the first error. Duplicate names and unresolved library
links are not errors here: `group_by_name` exposes them for the tools to report.
"""

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, NoReturn

from eth_utils import keccak

from scripts.tools import strict_json
from scripts.tools.cli import ToolError

BUILD_INFO_DIR = "build-info"
SOURCE_PREFIX = "src/"
# The vendored P-256 verifier is deployed unmodified, so its code hashes are
# locked like those of `src/`. Only this one compilation target (source path,
# contract name) qualifies, compared exactly: a prefix, case or path rewrite
# would let other vendored code into the lock.
VENDORED_P256_TARGET = ("lib/p256-verifier/src/P256Verifier.sol", "P256Verifier")
EMPTY_CREATION_CODES = ("", "0x")
HEX_CODE = re.compile(r"0x(?:[0-9a-fA-F]{2})*")
CODE_FIELDS = ("bytecode", "deployedBytecode")


@dataclass(frozen=True, slots=True)
class Artifact:
    """A selected artifact: one concrete contract from `src/` or the vendored P-256 verifier."""

    relpath: str
    name: str
    creation_code: str
    runtime_code: str
    solc: str
    via_ir: bool
    unlinked: bool

    def lock_fields(self) -> dict[str, Any]:
        """Return the compared lock fields of this artifact, in schema order."""
        return {
            "runtime_keccak": keccak_hex(self.runtime_code),
            "initcode_keccak": keccak_hex(self.creation_code),
            "solc": self.solc,
            "via_ir": self.via_ir,
        }


@dataclass(frozen=True, slots=True)
class NameGroup:
    """All selected artifacts that share one contract name."""

    name: str
    artifacts: tuple[Artifact, ...]

    @property
    def duplicate(self) -> bool:
        """True when more than one selected artifact has this name."""
        return len(self.artifacts) > 1

    @property
    def unlinked(self) -> bool:
        """True when any artifact of this name has unresolved library links."""
        return any(artifact.unlinked for artifact in self.artifacts)

    @property
    def usable(self) -> bool:
        """True when the name maps to exactly one fully linked artifact."""
        return not self.duplicate and not self.unlinked


def keccak_hex(code: str) -> str:
    """Return keccak256 of the bytes of a `0x` hex string as `0x` + 64 lowercase hex."""
    return "0x" + keccak(bytes.fromhex(code[2:])).hex()


def discover(out: Path, label: str = "") -> list[Artifact]:
    """Return the selected artifacts under `out`, in sorted path order.

    `label` prefixes every relative path in error details (for example `a/`).
    Raises `ToolError` with code `ARTIFACT_PARSE` or `ARTIFACT_SCHEMA` on the
    first invalid file, or `OUT_UNREADABLE` when a directory cannot be listed.
    """
    selected: list[Artifact] = []
    for relpath in _json_files(out, label):
        detail = label + relpath
        document = _read(out / relpath, detail)
        artifact = _validate(document, relpath, detail)
        if artifact is not None:
            selected.append(artifact)
    return selected


def group_by_name(artifacts: Iterable[Artifact]) -> dict[str, NameGroup]:
    """Group selected artifacts by contract name, keeping discovery order."""
    grouped: dict[str, list[Artifact]] = {}
    for artifact in artifacts:
        grouped.setdefault(artifact.name, []).append(artifact)
    return {name: NameGroup(name, tuple(items)) for name, items in grouped.items()}


def _json_files(out: Path, label: str) -> list[str]:
    """List the relative POSIX paths of the `*.json` files under `out`, sorted."""

    def walk_error(exc: OSError) -> NoReturn:
        """Turn a directory that cannot be listed into a tool error."""
        location = Path(exc.filename) if exc.filename else out
        try:
            relative = location.relative_to(out).as_posix()
        except ValueError:
            relative = "."
        raise ToolError("OUT_UNREADABLE", label + relative) from exc

    found: list[str] = []
    for directory, subdirectories, filenames in os.walk(out, onerror=walk_error):
        relative_directory = PurePosixPath(Path(directory).relative_to(out).as_posix())
        if relative_directory == PurePosixPath("."):
            subdirectories[:] = [name for name in subdirectories if name != BUILD_INFO_DIR]
        found.extend((relative_directory / name).as_posix() for name in filenames if name.endswith(".json"))
    return sorted(found)


def _read(path: Path, detail: str) -> Any:
    """Read and strictly decode one artifact file."""
    try:
        text = path.read_bytes().decode("utf-8")
        return strict_json.loads(text)
    except (OSError, ValueError, RecursionError) as exc:
        # ValueError covers malformed JSON, invalid UTF-8 and the strict rules.
        raise ToolError("ARTIFACT_PARSE", detail) from exc


def _field(container: Any, key: str) -> Any:
    """Return `container[key]` when `container` is an object holding `key`, else None."""
    if isinstance(container, dict) and key in container:
        return container[key]
    return None


def _is_deployed_target(source: str, name: str) -> bool:
    """True when the compilation target lies under `src/` or is the vendored verifier."""
    return source.startswith(SOURCE_PREFIX) or (source, name) == VENDORED_P256_TARGET


def _validate(document: Any, relpath: str, detail: str) -> Artifact | None:
    """Check the schema of one artifact and return it when it is selected."""
    schema_error = ToolError("ARTIFACT_SCHEMA", detail)
    if not isinstance(document, dict):
        raise schema_error
    metadata = _field(document, "metadata")
    compiler = _field(metadata, "compiler")
    settings = _field(metadata, "settings")
    solc = _field(compiler, "version")
    target = _field(settings, "compilationTarget")
    if not isinstance(compiler, dict) or not isinstance(settings, dict):
        raise schema_error
    if not isinstance(solc, str) or not solc:
        raise schema_error
    if not isinstance(target, dict) or len(target) != 1:
        raise schema_error
    ((source, name),) = target.items()
    if not isinstance(name, str):
        raise schema_error
    via_ir = settings.get("viaIR", False)
    if type(via_ir) is not bool:
        raise schema_error

    objects: list[str] = []
    unlinked = False
    for field in CODE_FIELDS:
        code = _field(document, field)
        code_object = _field(code, "object")
        if not isinstance(code_object, str):
            raise schema_error
        links = code.get("linkReferences", {})
        if not isinstance(links, dict):
            raise schema_error
        objects.append(code_object)
        unlinked = unlinked or bool(links)
    creation_code, runtime_code = objects

    if not _is_deployed_target(source, name) or creation_code in EMPTY_CREATION_CODES:
        return None
    if not all(HEX_CODE.fullmatch(code_object) for code_object in objects):
        raise schema_error
    return Artifact(
        relpath=relpath,
        name=name,
        creation_code=creation_code,
        runtime_code=runtime_code,
        solc=solc,
        via_ir=via_ir,
        unlinked=unlinked,
    )
