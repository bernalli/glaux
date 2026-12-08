"""Deterministic CREATE2 deployment manifest for the six-contract account core.

The contracts go through the deterministic deployment proxy (`NICK`), whose
calldata is `salt || initcode`, in dependency order::

    F = P256Verifier()            V = GlauxSlhVerifier()
    C = GlauxChecks(F, V)         R = GlauxCold(F, C)       (SELF = R)
    I = GlauxAccount(F, R, C)     Entry = GlauxEntry(I)

Every address follows from the creation code, the constructor arguments and
the salt alone, so the manifest is computed offline. `P256_SOFT_HASH` and
`SLH_VERIFIER_HASH` are the keccak256 of the runtimes of `F` and `V`, which
carry no immutables. `CHECKS_HASH` and `COLD_HASH` are the keccak256 of the
runtimes of `C` and `R` with their address immutables written in. The runtimes
of `I` and `Entry` are materialized the same way; besides addresses they carry
`INIT_HASH`, the keccak256 of the 62-byte clone creation code of `I`
(`GlauxCommit.initHash`). Each of the four materialized hashes is computed
twice, by patching the immutable spans in place and by reassembling the runtime
from its untouched slices, and the two results must agree. A pin is deployable
only once the creation code of every contract that checks it embeds the
materialized value; `deployable` reports it.

Every step therefore reports the `runtime_codehash` of its deployed runtime,
none of them null. `nick_dag.nodes` lists the same six nodes with the entry
contract in role `E`; the manifest verifiers read the DAG from either list.

The salt is either one bytes32 value used on every step (`--salt`) or a named
scheme with one salt per role (`--salt-scheme`). Scheme `v1` gives each role
the salt `keccak256("glaux/deploy/v1/" || label)`, where the label is the role
and `Entry` is labelled `E`.

The manifest carries unsigned calldata and `cast send` templates that name a
keystore account. No key material is read, derived or written here.

Usage::

    python -m scripts.testnet.manifest (--salt 0x<bytes32> | --salt-scheme v1) [--out DIR] [--json-out FILE]

The return code is 0 for a deployable manifest, 1 when a pin is not embedded
yet and 2 on an input error.
"""

import argparse
import json
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from Crypto.Hash import keccak as streaming_keccak
from eth_utils import keccak, to_checksum_address

SCHEMA = "create2-dag-manifest/1"
NICK = "0x4e59b44847b379578588920cA78FbF26c0B4956C"
#: Placeholder addresses of the pre-canonical test world: a deployed `F`, `V`, `C` or `R` is never one of them.
PLACEHOLDERS = frozenset(
    {
        "0x000000000000000000000000000000000000a003",
        "0x000000000000000000000000000000000000a004",
        "0x000000000000000000000000000000000000a005",
        "0x000000000000000000000000000000000000a006",
    }
)
#: Roles whose deployed address is checked against `PLACEHOLDERS`.
PLACEHOLDER_ROLES = ("F", "V", "C", "R")
#: Prefix of the `v1` salt scheme; the label of the role follows it.
SALT_PREFIX_V1 = "glaux/deploy/v1/"
SLOT = 32
#: Deployment order: (role, contract, roles of the constructor arguments).
DAG = (
    ("F", "P256Verifier", ()),
    ("V", "GlauxSlhVerifier", ()),
    ("C", "GlauxChecks", ("F", "V")),
    ("R", "GlauxCold", ("F", "C")),
    ("I", "GlauxAccount", ("F", "R", "C")),
    ("Entry", "GlauxEntry", ("I",)),
)
CONTRACT = {role: contract for role, contract, _ in DAG}
#: Clone creation code of `GlauxCommit.cloneInitCode(impl)`: prefix (25 B) || impl (20 B) || suffix (17 B).
CLONE_INIT_PREFIX = bytes.fromhex("3d603480600a3d3981f33615603257363d3d373d3d3d363d73")
CLONE_INIT_SUFFIX = bytes.fromhex("5af43d82803e903d91603057fd5bf35b00")
#: Immutables of the materialized runtimes: role -> {declaration name: value written in}. A value is the address
#: of a role, or `INIT_HASH`, the keccak256 of the clone creation code of `I`.
IMMUTABLES = {
    "C": {"P256_SOFT": "F", "SLH_VERIFIER": "V"},
    "R": {"P256_SOFT": "F", "CHECKS": "C", "SELF": "R"},
    "I": {"P256_SOFT": "F", "COLD": "R", "CHECKS": "C", "INIT_HASH": "INIT_HASH"},
    "Entry": {"IMPL": "I", "INIT_HASH": "INIT_HASH"},
}
#: Hash pins: (name, role whose runtime is hashed, roles whose creation code must embed the hash).
PINS = (
    ("P256_SOFT_HASH", "F", ("C", "R", "I")),
    ("SLH_VERIFIER_HASH", "V", ("C",)),
    ("CHECKS_HASH", "C", ("R", "I")),
    ("COLD_HASH", "R", ("I",)),
)


class ManifestError(ValueError):
    """The artifacts, the salts or the derived addresses cannot form a valid manifest."""


@dataclass(frozen=True, slots=True)
class Artifact:
    """Creation code, runtime template (immutable slots zero) and slot starts by immutable declaration name."""

    creation: bytes
    runtime: bytes
    immutables: Mapping[str, tuple[int, ...]] = field(default_factory=dict)


def _word(address: str) -> bytes:
    """Return a `0x` address as a 32-byte ABI word."""
    if not isinstance(address, str) or len(address) != 42 or not address.startswith("0x"):
        raise ManifestError(f"invalid address {address!r}")
    raw = bytes.fromhex(address[2:])
    if len(raw) != 20:  # `fromhex` skips whitespace, so 40 characters may decode to fewer bytes
        raise ManifestError(f"invalid address {address!r}")
    return raw.rjust(SLOT, b"\0")


def create2_address(deployer: str, salt: bytes, initcode: bytes) -> str:
    """Return the checksummed CREATE2 address: `keccak256(0xff || deployer || salt || keccak256(initcode))[12:]`."""
    if len(salt) != SLOT:
        raise ManifestError("the salt must be 32 bytes")
    digest = keccak(b"\xff" + _word(deployer)[12:] + bytes(salt) + keccak(initcode))
    return to_checksum_address("0x" + digest[12:].hex())


def clone_init_hash(impl_address: str) -> bytes:
    """Return `GlauxCommit.initHash(impl)`: the keccak256 of the 62-byte clone creation code of `impl_address`."""
    raw_impl = _word(impl_address)[12:]
    return keccak(CLONE_INIT_PREFIX + raw_impl + CLONE_INIT_SUFFIX)


def _spans(artifact: Artifact, words: Mapping[str, bytes]) -> list[tuple[int, bytes]]:
    """Return every (slot start, word) pair of the bound immutables, unsorted."""
    return [(start, words[name]) for name, starts in artifact.immutables.items() for start in starts]


def check_spans(artifact: Artifact, words: Mapping[str, bytes]) -> None:
    """Require exactly the bound immutables, each with in-bounds, disjoint and zero 32-byte slots."""
    if set(artifact.immutables) != set(words) or not all(artifact.immutables.values()):
        raise ManifestError(f"immutable mismatch: runtime {sorted(artifact.immutables)}, bound {sorted(words)}")
    spans = _spans(artifact, words)
    if not all(type(start) is int and len(word) == SLOT for start, word in spans):
        raise ManifestError("invalid immutable span")
    end = 0
    for start, _ in sorted(spans):
        if start < end or start + SLOT > len(artifact.runtime):
            raise ManifestError(f"immutable slot at {start} is out of bounds or overlaps another slot")
        if any(artifact.runtime[start : start + SLOT]):
            raise ManifestError(f"immutable slot at {start} is not zero in the runtime template")
        end = start + SLOT


def hash_by_patching(artifact: Artifact, words: Mapping[str, bytes]) -> bytes:
    """Method 1: write each word over every span of its immutable in a copy of the template, then hash it."""
    code = bytearray(artifact.runtime)
    for start, word in _spans(artifact, words):
        code[start : start + SLOT] = word
    return keccak(bytes(code))


def hash_by_slices(artifact: Artifact, words: Mapping[str, bytes]) -> bytes:
    """Method 2: feed the untouched template slices and the words, in code order, to a streaming hash."""
    hasher = streaming_keccak.new(digest_bits=256)
    cursor = 0
    for start, word in sorted(_spans(artifact, words)):
        hasher.update(artifact.runtime[cursor:start])
        hasher.update(word)
        cursor = start + SLOT
    hasher.update(artifact.runtime[cursor:])
    return hasher.digest()


def materialized_hash(artifact: Artifact, words: Mapping[str, bytes]) -> bytes:
    """Return the keccak256 of the materialized runtime, computed by both methods, which must agree."""
    check_spans(artifact, words)
    patched, sliced = hash_by_patching(artifact, words), hash_by_slices(artifact, words)
    if patched != sliced:
        raise ManifestError("the two materialization methods disagree")
    return patched


def check_no_placeholder(addresses: Mapping[str, str]) -> None:
    """Refuse an `F`, a `V`, a `C` or an `R` that is a placeholder address of the pre-canonical test world."""
    for role in PLACEHOLDER_ROLES:
        if addresses[role].lower() in PLACEHOLDERS:
            raise ManifestError(f"{role} collides with the placeholder address {addresses[role].lower()}")


def v1_salts() -> dict[str, bytes]:
    """Return the `v1` salt of every role: `keccak256("glaux/deploy/v1/" || label)`, with `Entry` labelled `E`."""
    return {role: keccak(f"{SALT_PREFIX_V1}{'E' if role == 'Entry' else role}".encode()) for role in CONTRACT}


def _pin_embedded(creation: bytes, digest: bytes) -> bool:
    """Tell whether `creation` embeds `digest`, whole or as the shorter `PUSHn` of a digest with leading zero bytes.

    The compiler drops the leading zero bytes of a constant, so such a digest appears as `PUSHn || digest[32 - n:]`.
    The opcode is part of the match and at least 16 significant bytes are required, to keep a match unambiguous.
    """
    if digest in creation:
        return True
    trimmed = digest.lstrip(b"\x00")
    return 16 <= len(trimmed) < SLOT and (bytes([0x5F + len(trimmed)]) + trimmed) in creation


def compute_dag_manifest(
    artifacts: Mapping[str, Artifact], salts: Mapping[str, bytes], deployer: str = NICK
) -> dict[str, Any]:
    """Return the deterministic manifest of the DAG for `artifacts` (by contract name) and `salts` (by role)."""
    missing = [name for name in CONTRACT.values() if name not in artifacts] + [r for r in CONTRACT if r not in salts]
    if missing:
        raise ManifestError(f"missing artifacts or salts: {missing}")
    addresses: dict[str, str] = {}
    steps: list[dict[str, Any]] = []
    for index, (role, contract, arguments) in enumerate(DAG, start=1):
        if not artifacts[contract].creation:
            raise ManifestError(f"{contract}: empty creation code")
        salt = bytes(salts[role])
        initcode = artifacts[contract].creation + b"".join(_word(addresses[argument]) for argument in arguments)
        addresses[role] = create2_address(deployer, salt, initcode)
        calldata = "0x" + (salt + initcode).hex()
        steps.append(
            {
                "step": index,
                "role": role,
                "contract": contract,
                "salt": "0x" + salt.hex(),
                "constructor_args": [addresses[argument] for argument in arguments],
                "initcode_keccak": "0x" + keccak(initcode).hex(),
                "address": addresses[role],
                "to": deployer,
                "calldata": calldata,
                "cast_send": f"cast send {deployer} {calldata} --rpc-url <rpc-url> --account <keystore>",
            }
        )
    if len({address.lower() for address in addresses.values()}) != len(DAG):
        raise ManifestError("two roles share one address")
    check_no_placeholder(addresses)

    for fixed_role in ("F", "V"):
        if artifacts[CONTRACT[fixed_role]].immutables:
            raise ManifestError(f"{CONTRACT[fixed_role]}: unexpected immutables")
    hashes = {
        "F": keccak(artifacts[CONTRACT["F"]].runtime),
        "V": keccak(artifacts[CONTRACT["V"]].runtime),
    }
    word_values: dict[str, bytes] = {role: _word(address) for role, address in addresses.items()} | {
        "INIT_HASH": clone_init_hash(addresses["I"])
    }
    for role, binding in IMMUTABLES.items():
        words = {name: word_values[target] for name, target in binding.items()}
        hashes[role] = materialized_hash(artifacts[CONTRACT[role]], words)
    # `F` and `V` are hashed as built and the other four are materialized, so every step has a runtime code hash.
    for step in steps:
        step["runtime_codehash"] = "0x" + hashes[step["role"]].hex()
    pins = {
        name: {
            "value": "0x" + hashes[role].hex(),
            "embedded_in": {
                CONTRACT[user]: _pin_embedded(artifacts[CONTRACT[user]].creation, hashes[role]) for user in users
            },
        }
        for name, role, users in PINS
    }
    return {
        "schema": SCHEMA,
        "deployer": deployer,
        "addresses": addresses,
        "pins": pins,
        "deployable": all(all(pin["embedded_in"].values()) for pin in pins.values()),
        "steps": steps,
        "nick_dag": {
            "deployer": deployer,
            "nodes": [
                {
                    "role": "E" if step["role"] == "Entry" else step["role"],
                    "contract": step["contract"],
                    "address": step["address"],
                    "salt": step["salt"],
                    "args": list(step["constructor_args"]),
                    "initcode_keccak": step["initcode_keccak"],
                    "runtime_codehash": step["runtime_codehash"],
                }
                for step in steps
            ],
        },
    }


def _nodes(tree: Any) -> Iterator[dict[str, Any]]:
    """Yield every object of a decoded JSON tree."""
    stack = [tree]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            yield item
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def load_forge_artifacts(out: Path) -> dict[str, Artifact]:
    """Load the six artifacts from a clean Forge output directory built with the ASTs (`forge build --ast`).

    Immutable references are bound to declaration names through the ASTs. A declaration counts only when its scope
    is a linearized base of the contract, which also rejects an AST left over from another compilation. An AST whose
    `absolutePath` is outside `src/` is skipped: tests and libraries are compiled as separate jobs with their own
    node ids, which may repeat the ids of the core without being a mixed compilation.
    """
    declared: dict[Any, tuple[Any, Any]] = {}
    for path in sorted(out.glob("*.sol/*.json")):
        ast = json.loads(path.read_text(encoding="utf-8")).get("ast")
        source = ast.get("absolutePath") if isinstance(ast, dict) else None
        if isinstance(source, str) and not source.startswith("src/"):
            continue
        for node in _nodes(ast):
            if node.get("nodeType") == "VariableDeclaration" and node.get("mutability") == "immutable":
                entry = (node.get("name"), node.get("scope"))
                if declared.setdefault(node.get("id"), entry) != entry:
                    raise ManifestError(f"{path.name}: AST node ids of mixed compilations, rebuild from clean")
    artifacts: dict[str, Artifact] = {}
    for role, contract, _ in DAG:
        document = json.loads((out / f"{contract}.sol" / f"{contract}.json").read_text(encoding="utf-8"))
        codes = []
        for key in ("bytecode", "deployedBytecode"):
            if document[key].get("linkReferences"):
                raise ManifestError(f"{contract}: unresolved library links")
            codes.append(bytes.fromhex(document[key]["object"].removeprefix("0x")))
        references = document["deployedBytecode"].get("immutableReferences", {})
        slots = {ref: tuple(span["start"] for span in spans) for ref, spans in references.items()}
        if role in IMMUTABLES:
            definitions = (n for n in _nodes(document.get("ast")) if n.get("nodeType") == "ContractDefinition")
            bases = next((n.get("linearizedBaseContracts", []) for n in definitions if n.get("name") == contract), [])
            named: dict[str, tuple[int, ...]] = {}
            for ref, spans in references.items():
                name, scope = declared.get(int(ref), (None, None))
                if scope not in bases or name in named or any(span["length"] != SLOT for span in spans):
                    raise ManifestError(f"{contract}: immutable {ref} has no name, run a clean `forge build --ast`")
                named[name] = slots[ref]
            slots = named
        artifacts[contract] = Artifact(codes[0], codes[1], slots)
    return artifacts


def main(argv: list[str] | None = None) -> int:
    """Compute the manifest of a Forge build and return the exit code."""
    parser = argparse.ArgumentParser(description="Compute the deterministic CREATE2 deployment manifest.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--salt", help="bytes32 salt (0x hex) used for every deployment step")
    source.add_argument("--salt-scheme", choices=("v1",), help="named scheme that derives one salt per role")
    parser.add_argument("--out", type=Path, default=Path("out"), help="Forge output directory (default: out)")
    parser.add_argument("--json-out", type=Path, help="write the manifest to this file instead of stdout")
    args = parser.parse_args(argv)
    try:
        if args.salt is None:  # the group is required, so the only scheme, `v1`, was chosen
            salts = v1_salts()
        else:
            salts = dict.fromkeys(CONTRACT, bytes.fromhex(args.salt.removeprefix("0x")))
        manifest = compute_dag_manifest(load_forge_artifacts(args.out), salts)
    except (ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
        print(f"manifest: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    if args.json_out is not None:
        args.json_out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0 if manifest["deployable"] else 1


if __name__ == "__main__":
    sys.exit(main())
