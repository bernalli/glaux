"""Pinned manifest loader and fail-closed artifact verifier for E8."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from eth_utils import keccak, to_checksum_address

SCHEMA_VERSION = "glaux.e8-manifest.v2"
DEFAULT_MANIFEST_PATH = Path(__file__).resolve().with_name("manifest.json")
REPO_ROOT = Path(__file__).resolve().parents[2]

# Nick's deterministic deployment proxy: the only CREATE2 factory of the Glaux deployment DAG.
NICK_ADDRESS = "0x4e59b44847b379578588920cA78FbF26c0B4956C"
# Deployment order of the DAG: each node's constructor checks the code hash of the nodes it receives.
GLAUX_DAG_ROLES: tuple[str, ...] = ("F", "V", "C", "R", "I", "E")
# Constructor code-hash pin -> DAG role whose materialized runtime it must equal.
GLAUX_PIN_ROLES: dict[str, str] = {
    "P256_SOFT_HASH": "F",
    "SLH_VERIFIER_HASH": "V",
    "CHECKS_HASH": "C",
    "COLD_HASH": "R",
}
_GLAUX_KEYS = {"release", "canonical", "deployer", "salt_prefix", "dag", "pins"}
_GLAUX_NODE_KEYS = {
    "role",
    "key",
    "contract",
    "path",
    "runtime_keccak",
    "initcode_keccak",
    "args",
    "salt",
    "address",
    "deployed_initcode_keccak",
    "deployed_runtime_codehash",
}

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_KECCAK_RE = re.compile(r"^0x[0-9a-f]{64}$")
_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_DIR_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
_SOLC_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_RELEASE_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")
_NODE_KEY_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class ManifestError(ValueError):
    """Raised when the E8 manifest is malformed or violates pin constraints."""


class ArtifactVerificationError(RuntimeError):
    """Raised when a compiled artifact or upstream checkout fails verification."""


@dataclass(frozen=True)
class ArtifactPin:
    path: str
    creation_sha256: str
    deployed_sha256: str


@dataclass(frozen=True)
class ExtraBlobPin:
    source_path: str
    constant_name: str
    address: str
    deployed_sha256: str


@dataclass(frozen=True)
class GlauxDagNode:
    """One node of the Glaux Nick CREATE2 deployment DAG.

    ``runtime_keccak`` / ``initcode_keccak`` pin the compiled artifact exactly as ``codehash.lock`` records it.
    ``deployed_initcode_keccak`` is the keccak256 of the creation code followed by the ABI-encoded addresses of
    ``args`` (the roles the constructor receives), and ``deployed_runtime_codehash`` is the runtime hash at
    ``address`` once the constructor has materialized its immutables.
    """

    role: str
    key: str
    contract: str
    path: str
    runtime_keccak: str
    initcode_keccak: str
    args: tuple[str, ...]
    salt: str
    address: str
    deployed_initcode_keccak: str
    deployed_runtime_codehash: str


@dataclass(frozen=True)
class GlauxPin:
    release: str
    canonical: bool
    deployer: str
    salt_prefix: str
    dag: tuple[GlauxDagNode, ...]
    pins: dict[str, str]

    def node(self, role: str) -> GlauxDagNode:
        """Return the DAG node of ``role``."""
        for item in self.dag:
            if item.role == role:
                return item
        raise KeyError(role)


@dataclass(frozen=True)
class UpstreamPin:
    key: str
    name: str
    repo_url: str
    ref: str
    commit: str
    submodules: bool
    dir_name: str
    solc: str
    build_args: tuple[str, ...]
    artifacts: dict[str, ArtifactPin]
    extra_blobs: dict[str, ExtraBlobPin]


@dataclass(frozen=True)
class E8Manifest:
    schema: str
    glaux: GlauxPin
    upstreams: dict[str, UpstreamPin]


def _require_keys(obj: Any, expected: set[str], label: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ManifestError(f"{label} must be a JSON object")
    actual = set(obj.keys())
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise ManifestError(f"{label} keys mismatch: missing={missing}, extra={extra}")
    return obj


def _require_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ManifestError(f"{label} must be a non-empty string")
    return value


def _validate_rel_path(rel: str, label: str) -> str:
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts:
        raise ManifestError(f"{label} must be a relative path without '..': {rel!r}")
    return rel


def _parse_artifact_pin(raw: Any, label: str) -> ArtifactPin:
    obj = _require_keys(raw, {"path", "creation_sha256", "deployed_sha256"}, label)
    path = _validate_rel_path(_require_str(obj["path"], f"{label}.path"), f"{label}.path")
    creation = _require_str(obj["creation_sha256"], f"{label}.creation_sha256")
    deployed = _require_str(obj["deployed_sha256"], f"{label}.deployed_sha256")
    if not _HEX64_RE.match(creation):
        raise ManifestError(f"{label}.creation_sha256 must be 64 lowercase hex chars")
    if not _HEX64_RE.match(deployed):
        raise ManifestError(f"{label}.deployed_sha256 must be 64 lowercase hex chars")
    return ArtifactPin(path=path, creation_sha256=creation, deployed_sha256=deployed)


def _parse_extra_blob_pin(raw: Any, label: str) -> ExtraBlobPin:
    obj = _require_keys(raw, {"source_path", "constant_name", "address", "deployed_sha256"}, label)
    source_path = _validate_rel_path(_require_str(obj["source_path"], f"{label}.source_path"), f"{label}.source_path")
    constant_name = _require_str(obj["constant_name"], f"{label}.constant_name")
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", constant_name):
        raise ManifestError(f"{label}.constant_name must be a valid Solidity identifier")
    address = _require_str(obj["address"], f"{label}.address")
    if not _ADDR_RE.match(address):
        raise ManifestError(f"{label}.address must be a 0x-prefixed 20-byte hex address")
    deployed = _require_str(obj["deployed_sha256"], f"{label}.deployed_sha256")
    if not _HEX64_RE.match(deployed):
        raise ManifestError(f"{label}.deployed_sha256 must be 64 lowercase hex chars")
    return ExtraBlobPin(
        source_path=source_path,
        constant_name=constant_name,
        address=address,
        deployed_sha256=deployed,
    )


def dag_salt(salt_prefix: str, role: str) -> str:
    """Return the DAG salt ``keccak256(salt_prefix || role)`` as 0x-prefixed lowercase hex."""
    return "0x" + keccak(text=salt_prefix + role).hex()


def create2_address(deployer: str, salt: str, initcode_keccak: str) -> str:
    """Return the EIP-55 CREATE2 address ``keccak256(0xff || deployer || salt || initcode_keccak)[12:]``."""
    preimage = (
        b"\xff" + bytes.fromhex(deployer[2:]) + bytes.fromhex(salt[2:]) + bytes.fromhex(initcode_keccak[2:])
    )
    return to_checksum_address(keccak(preimage)[12:])


def _require_keccak(value: Any, label: str) -> str:
    text = _require_str(value, label)
    if not _KECCAK_RE.match(text):
        raise ManifestError(f"{label} must be 0x followed by 64 lowercase hex chars")
    return text


def _require_checksum_address(value: Any, label: str) -> str:
    text = _require_str(value, label)
    if not _ADDR_RE.match(text) or to_checksum_address(text) != text:
        raise ManifestError(f"{label} must be an EIP-55 checksummed 20-byte address: {text!r}")
    return text


def _parse_glaux_node(raw: Any, index: int, salt_prefix: str, deployer: str, earlier: list[str]) -> GlauxDagNode:
    label = f"manifest.glaux.dag[{index}]"
    obj = _require_keys(raw, _GLAUX_NODE_KEYS, label)
    role = _require_str(obj["role"], f"{label}.role")
    if role != GLAUX_DAG_ROLES[index]:
        raise ManifestError(
            f"{label}.role must be {GLAUX_DAG_ROLES[index]!r} (DAG order {GLAUX_DAG_ROLES}), got {role!r}"
        )
    key = _require_str(obj["key"], f"{label}.key")
    if not _NODE_KEY_RE.match(key):
        raise ManifestError(f"{label}.key must be a lowercase identifier: {key!r}")
    contract = _require_str(obj["contract"], f"{label}.contract")
    if not _IDENTIFIER_RE.match(contract):
        raise ManifestError(f"{label}.contract must be a Solidity identifier: {contract!r}")
    path = _validate_rel_path(_require_str(obj["path"], f"{label}.path"), f"{label}.path")
    runtime = _require_keccak(obj["runtime_keccak"], f"{label}.runtime_keccak")
    initcode = _require_keccak(obj["initcode_keccak"], f"{label}.initcode_keccak")
    args_raw = obj["args"]
    if not isinstance(args_raw, list) or not all(isinstance(arg, str) for arg in args_raw):
        raise ManifestError(f"{label}.args must be a list of DAG roles")
    for arg in args_raw:
        if arg not in earlier:
            raise ManifestError(f"{label}.args references {arg!r}, which is not an earlier DAG role {earlier}")
    salt = _require_keccak(obj["salt"], f"{label}.salt")
    expected_salt = dag_salt(salt_prefix, role)
    if salt != expected_salt:
        raise ManifestError(
            f"{label}.salt must be keccak256({salt_prefix + role!r}) = {expected_salt}, got {salt}"
        )
    address = _require_checksum_address(obj["address"], f"{label}.address")
    deployed_initcode = _require_keccak(obj["deployed_initcode_keccak"], f"{label}.deployed_initcode_keccak")
    deployed_runtime = _require_keccak(obj["deployed_runtime_codehash"], f"{label}.deployed_runtime_codehash")
    expected_address = create2_address(deployer, salt, deployed_initcode)
    if address != expected_address:
        raise ManifestError(f"{label}.address {address} differs from its CREATE2 address {expected_address}")
    if not args_raw and (deployed_initcode != initcode or deployed_runtime != runtime):
        raise ManifestError(
            f"{label} has no constructor arguments, so its deployed hashes must equal its artifact pins"
        )
    return GlauxDagNode(
        role=role,
        key=key,
        contract=contract,
        path=path,
        runtime_keccak=runtime,
        initcode_keccak=initcode,
        args=tuple(args_raw),
        salt=salt,
        address=address,
        deployed_initcode_keccak=deployed_initcode,
        deployed_runtime_codehash=deployed_runtime,
    )


def _parse_glaux_pin(raw: Any) -> GlauxPin:
    obj = _require_keys(raw, _GLAUX_KEYS, "manifest.glaux")
    release = _require_str(obj["release"], "manifest.glaux.release")
    if not _RELEASE_RE.match(release):
        raise ManifestError(f"manifest.glaux.release must be vX.Y.Z: {release!r}")
    if not isinstance(obj["canonical"], bool):
        raise ManifestError("manifest.glaux.canonical must be a boolean")
    deployer = _require_checksum_address(obj["deployer"], "manifest.glaux.deployer")
    if deployer != NICK_ADDRESS:
        raise ManifestError(f"manifest.glaux.deployer must be Nick's factory {NICK_ADDRESS}, got {deployer}")
    salt_prefix = _require_str(obj["salt_prefix"], "manifest.glaux.salt_prefix")
    dag_raw = obj["dag"]
    if not isinstance(dag_raw, list) or len(dag_raw) != len(GLAUX_DAG_ROLES):
        raise ManifestError(f"manifest.glaux.dag must list the {len(GLAUX_DAG_ROLES)} nodes {GLAUX_DAG_ROLES}")
    nodes: list[GlauxDagNode] = []
    for index, node_raw in enumerate(dag_raw):
        nodes.append(_parse_glaux_node(node_raw, index, salt_prefix, deployer, [n.role for n in nodes]))
    keys = [n.key for n in nodes]
    if len(set(keys)) != len(keys):
        raise ManifestError(f"manifest.glaux.dag keys must be distinct: {keys}")
    pins_obj = _require_keys(obj["pins"], set(GLAUX_PIN_ROLES), "manifest.glaux.pins")
    by_role = {n.role: n for n in nodes}
    pins: dict[str, str] = {}
    for pin_name, role in GLAUX_PIN_ROLES.items():
        value = _require_keccak(pins_obj[pin_name], f"manifest.glaux.pins.{pin_name}")
        if value != by_role[role].deployed_runtime_codehash:
            raise ManifestError(
                f"manifest.glaux.pins.{pin_name} must equal the runtime code hash of DAG node {role}: "
                f"{by_role[role].deployed_runtime_codehash}, got {value}"
            )
        pins[pin_name] = value
    return GlauxPin(
        release=release,
        canonical=obj["canonical"],
        deployer=deployer,
        salt_prefix=salt_prefix,
        dag=tuple(nodes),
        pins=pins,
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """``object_pairs_hook`` that refuses duplicated keys instead of keeping the last one."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError(f"Duplicate JSON key in E8 manifest: {key!r}")
        result[key] = value
    return result


def load_manifest(path: Path | None = None) -> E8Manifest:
    """Load and strictly validate ``scripts/e8/manifest.json``."""
    manifest_path = DEFAULT_MANIFEST_PATH if path is None else path
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError(f"Failed to read E8 manifest {manifest_path}: {exc}") from exc

    root = _require_keys(raw, {"schema", "glaux", "upstreams"}, "manifest")
    schema = _require_str(root["schema"], "manifest.schema")
    if schema != SCHEMA_VERSION:
        raise ManifestError(f"Unsupported E8 manifest schema: {schema!r} (expected {SCHEMA_VERSION!r})")

    glaux_pin = _parse_glaux_pin(root["glaux"])

    upstreams_raw = root["upstreams"]
    if not isinstance(upstreams_raw, dict) or not upstreams_raw:
        raise ManifestError("manifest.upstreams must be a non-empty object")

    upstreams: dict[str, UpstreamPin] = {}
    seen_dirs: set[str] = set()
    for key, u_raw in upstreams_raw.items():
        if not isinstance(key, str) or not _DIR_NAME_RE.match(key):
            raise ManifestError(f"Invalid upstream key: {key!r}")
        label = f"manifest.upstreams.{key}"
        u = _require_keys(
            u_raw,
            {
                "name",
                "repo_url",
                "ref",
                "commit",
                "submodules",
                "dir_name",
                "solc",
                "build_args",
                "artifacts",
                "extra_blobs",
            },
            label,
        )
        name = _require_str(u["name"], f"{label}.name")
        repo_url = _require_str(u["repo_url"], f"{label}.repo_url")
        if not repo_url.startswith("https://"):
            raise ManifestError(f"{label}.repo_url must use https://")
        ref = _require_str(u["ref"], f"{label}.ref")
        commit = _require_str(u["commit"], f"{label}.commit")
        if not _HEX40_RE.match(commit):
            raise ManifestError(f"{label}.commit must be a 40-char lowercase git commit SHA")
        if not isinstance(u["submodules"], bool):
            raise ManifestError(f"{label}.submodules must be a boolean")
        dir_name = _require_str(u["dir_name"], f"{label}.dir_name")
        if not _DIR_NAME_RE.match(dir_name) or dir_name in {".", ".."}:
            raise ManifestError(f"{label}.dir_name must be a single safe directory name: {dir_name!r}")
        if dir_name in seen_dirs:
            raise ManifestError(f"Duplicate dir_name in manifest: {dir_name!r}")
        seen_dirs.add(dir_name)
        solc = _require_str(u["solc"], f"{label}.solc")
        if not _SOLC_RE.match(solc):
            raise ManifestError(f"{label}.solc must be X.Y.Z: {solc!r}")
        build_args = u["build_args"]
        if (
            not isinstance(build_args, list)
            or not build_args
            or not all(isinstance(arg, str) and arg for arg in build_args)
        ):
            raise ManifestError(f"{label}.build_args must be a non-empty list of strings")
        if build_args[0] != "build":
            raise ManifestError(f"{label}.build_args[0] must be 'build'")
        if not isinstance(u["artifacts"], dict) or not u["artifacts"]:
            raise ManifestError(f"{label}.artifacts must be a non-empty object")
        artifacts = {ak: _parse_artifact_pin(av, f"{label}.artifacts.{ak}") for ak, av in u["artifacts"].items()}
        if not isinstance(u["extra_blobs"], dict):
            raise ManifestError(f"{label}.extra_blobs must be an object")
        extra_blobs = {
            ek: _parse_extra_blob_pin(ev, f"{label}.extra_blobs.{ek}") for ek, ev in u["extra_blobs"].items()
        }
        upstreams[key] = UpstreamPin(
            key=key,
            name=name,
            repo_url=repo_url,
            ref=ref,
            commit=commit,
            submodules=u["submodules"],
            dir_name=dir_name,
            solc=solc,
            build_args=tuple(build_args),
            artifacts=artifacts,
            extra_blobs=extra_blobs,
        )

    return E8Manifest(schema=schema, glaux=glaux_pin, upstreams=upstreams)


def _is_within(candidate: Path, root: Path) -> bool:
    """Return True if ``candidate`` is ``root`` or lies beneath it.

    A lexical comparison of resolved paths misses aliases that ``Path.resolve``
    does not canonicalise (for example case variants on case-insensitive APFS
    volumes), so every existing ancestor is also compared by device and inode.
    """
    if candidate == root or root in candidate.parents:
        return True
    try:
        root_stat = root.stat()
    except OSError:
        return False
    root_id = (root_stat.st_dev, root_stat.st_ino)
    for node in (candidate, *candidate.parents):
        try:
            node_stat = node.stat()
        except OSError:
            continue
        if (node_stat.st_dev, node_stat.st_ino) == root_id:
            return True
    return False


def ensure_outside_repo(cache_dir: Path, repo_root: Path = REPO_ROOT) -> Path:
    """Resolve ``cache_dir`` and refuse if it is inside ``repo_root``.

    Third-party E8 upstreams (including LGPL-3.0 Safe contracts) must stay
    strictly out-of-tree so they never enter the Glaux repository checkout.
    """
    resolved_cache = cache_dir.expanduser().resolve()
    resolved_root = repo_root.expanduser().resolve()
    if _is_within(resolved_cache, resolved_root):
        raise ArtifactVerificationError(
            f"Refusing to place E8 upstream cache inside repository tree: {resolved_cache} is within {resolved_root}"
        )
    return resolved_cache


def _resolve_confined(base_dir: Path, rel_path: str) -> Path:
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / rel_path).resolve()
    if candidate != base_resolved and base_resolved not in candidate.parents:
        raise ArtifactVerificationError(f"Path escape detected: {rel_path!r} resolves outside {base_resolved}")
    return candidate


def _decode_bytecode_hex(hex_str: Any, label: str) -> bytes:
    if not isinstance(hex_str, str) or not hex_str:
        raise ArtifactVerificationError(f"{label} is missing or empty")
    raw = hex_str[2:] if hex_str.startswith(("0x", "0X")) else hex_str
    if "__$" in raw or "$__" in raw:
        raise ArtifactVerificationError(f"{label} contains unlinked library placeholders")
    if len(raw) == 0 or len(raw) % 2 != 0:
        raise ArtifactVerificationError(f"{label} has invalid hex length ({len(raw)})")
    try:
        return bytes.fromhex(raw)
    except ValueError as exc:
        raise ArtifactVerificationError(f"{label} is not valid hex: {exc}") from exc


def read_artifact_bytecode(artifact_path: Path) -> tuple[bytes, bytes, list[dict[str, Any]]]:
    """Read creation bytecode, deployed bytecode, and ABI from a Foundry artifact JSON."""
    try:
        payload = json.loads(artifact_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ArtifactVerificationError(f"Cannot read Foundry artifact {artifact_path}: {exc}") from exc

    if not isinstance(payload, dict):
        raise ArtifactVerificationError(f"Artifact {artifact_path} must be a JSON object")
    abi = payload.get("abi")
    if not isinstance(abi, list):
        raise ArtifactVerificationError(f"Artifact {artifact_path} is missing a list 'abi'")

    bc_obj = payload.get("bytecode")
    dep_obj = payload.get("deployedBytecode")
    if not isinstance(bc_obj, dict) or not isinstance(dep_obj, dict):
        raise ArtifactVerificationError(f"Artifact {artifact_path} is missing bytecode/deployedBytecode objects")

    creation = _decode_bytecode_hex(bc_obj.get("object"), f"{artifact_path}:bytecode.object")
    deployed = _decode_bytecode_hex(dep_obj.get("object"), f"{artifact_path}:deployedBytecode.object")
    return creation, deployed, abi


def verify_artifact(base_dir: Path, pin: ArtifactPin) -> dict[str, Any]:
    """Load and SHA-256 verify a single Foundry artifact against its manifest pin."""
    artifact_path = _resolve_confined(base_dir, pin.path)
    if not artifact_path.is_file():
        raise ArtifactVerificationError(f"Missing compiled artifact: {artifact_path}")
    creation, deployed, abi = read_artifact_bytecode(artifact_path)
    creation_digest = hashlib.sha256(creation).hexdigest()
    deployed_digest = hashlib.sha256(deployed).hexdigest()
    if creation_digest != pin.creation_sha256:
        raise ArtifactVerificationError(
            f"Creation bytecode SHA-256 mismatch for {artifact_path}: "
            f"got {creation_digest}, expected {pin.creation_sha256}"
        )
    if deployed_digest != pin.deployed_sha256:
        raise ArtifactVerificationError(
            f"Deployed bytecode SHA-256 mismatch for {artifact_path}: "
            f"got {deployed_digest}, expected {pin.deployed_sha256}"
        )
    return {
        "path": artifact_path,
        "abi": abi,
        "creation_bytecode": creation,
        "deployed_bytecode": deployed,
        "creation_sha256": creation_digest,
        "deployed_sha256": deployed_digest,
    }


def extract_solidity_hex_constant(source_path: Path, constant_name: str) -> bytes:
    """Extract a ``bytes [internal|private|public] constant <NAME> = hex"...";`` blob from a Solidity file."""
    try:
        source = source_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ArtifactVerificationError(f"Cannot read Solidity source {source_path}: {exc}") from exc

    pattern = re.compile(
        rf"\bbytes\s+(?:(?:internal|private|public)\s+)?constant\s+{re.escape(constant_name)}"
        r"\s*=\s*((?:hex\"[0-9a-fA-F_]*\"\s*)+);",
        re.MULTILINE,
    )
    match = pattern.search(source)
    if not match:
        raise ArtifactVerificationError(f"Constant {constant_name!r} not found in {source_path}")
    literals = re.findall(r'hex"([0-9a-fA-F_]*)"', match.group(1))
    joined = "".join(literals).replace("_", "")
    if not joined or len(joined) % 2 != 0:
        raise ArtifactVerificationError(f"Constant {constant_name!r} in {source_path} has invalid hex length")
    try:
        return bytes.fromhex(joined)
    except ValueError as exc:
        raise ArtifactVerificationError(f"Constant {constant_name!r} in {source_path} is not valid hex: {exc}") from exc


def verify_git_commit(repo_dir: Path, expected_commit: str) -> str:
    """Verify ``repo_dir`` HEAD equals ``expected_commit``."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ArtifactVerificationError(f"Failed to read git HEAD in {repo_dir}: {exc}") from exc
    actual = proc.stdout.strip().lower()
    if actual != expected_commit:
        raise ArtifactVerificationError(
            f"Git commit mismatch in {repo_dir}: got {actual!r}, expected {expected_commit!r}"
        )
    return actual


def verify_upstream_artifacts(
    cache_dir: Path,
    upstream: UpstreamPin,
    *,
    verify_git: bool = True,
) -> dict[str, Any]:
    """Verify an upstream checkout and all of its pinned artifacts and extra blobs."""
    repo_dir = _resolve_confined(cache_dir, upstream.dir_name)
    if not repo_dir.is_dir():
        raise ArtifactVerificationError(f"Missing upstream directory for {upstream.key}: {repo_dir}")
    if verify_git:
        verify_git_commit(repo_dir, upstream.commit)

    artifacts = {name: verify_artifact(repo_dir, pin) for name, pin in upstream.artifacts.items()}
    extra_blobs: dict[str, dict[str, Any]] = {}
    for blob_key, blob_pin in upstream.extra_blobs.items():
        source_path = _resolve_confined(repo_dir, blob_pin.source_path)
        blob_bytes = extract_solidity_hex_constant(source_path, blob_pin.constant_name)
        digest = hashlib.sha256(blob_bytes).hexdigest()
        if digest != blob_pin.deployed_sha256:
            raise ArtifactVerificationError(
                f"Extra blob SHA-256 mismatch for {upstream.key}.{blob_key}: "
                f"got {digest}, expected {blob_pin.deployed_sha256}"
            )
        extra_blobs[blob_key] = {
            "source_path": source_path,
            "address": blob_pin.address,
            "deployed_bytecode": blob_bytes,
            "deployed_sha256": digest,
        }
    return {
        "key": upstream.key,
        "name": upstream.name,
        "commit": upstream.commit,
        "ref": upstream.ref,
        "solc": upstream.solc,
        "repo_dir": repo_dir,
        "artifacts": artifacts,
        "extra_blobs": extra_blobs,
    }


def verify_keccak_artifact(base_dir: Path, node: GlauxDagNode) -> dict[str, Any]:
    """Load one Glaux Foundry artifact and verify it against the keccak256 pins of ``codehash.lock``.

    ``initcode_keccak`` covers ``bytecode.object`` and ``runtime_keccak`` covers ``deployedBytecode.object``, the
    same fields ``scripts/tools/codehash_lock.py`` hashes. SHA-256 digests are returned for the report only.
    """
    artifact_path = _resolve_confined(base_dir, node.path)
    if not artifact_path.is_file():
        raise ArtifactVerificationError(f"Missing compiled Glaux artifact: {artifact_path}")
    creation, deployed, abi = read_artifact_bytecode(artifact_path)
    initcode_digest = "0x" + keccak(creation).hex()
    runtime_digest = "0x" + keccak(deployed).hex()
    if initcode_digest != node.initcode_keccak:
        raise ArtifactVerificationError(
            f"Initcode keccak256 mismatch for {node.contract} ({artifact_path}): "
            f"got {initcode_digest}, expected {node.initcode_keccak}"
        )
    if runtime_digest != node.runtime_keccak:
        raise ArtifactVerificationError(
            f"Runtime keccak256 mismatch for {node.contract} ({artifact_path}): "
            f"got {runtime_digest}, expected {node.runtime_keccak}"
        )
    return {
        "path": artifact_path,
        "abi": abi,
        "creation_bytecode": creation,
        "deployed_bytecode": deployed,
        "initcode_keccak": initcode_digest,
        "runtime_keccak": runtime_digest,
        "creation_sha256": hashlib.sha256(creation).hexdigest(),
        "deployed_sha256": hashlib.sha256(deployed).hexdigest(),
    }


def verify_glaux_artifacts(glaux_out_dir: Path, glaux_pin: GlauxPin) -> dict[str, dict[str, Any]]:
    """Verify all six compiled Glaux DAG artifacts in ``glaux_out_dir``, keyed by DAG node key."""
    out_resolved = glaux_out_dir.expanduser().resolve()
    if not out_resolved.is_dir():
        raise ArtifactVerificationError(f"Missing Glaux out directory: {out_resolved}")
    return {node.key: verify_keccak_artifact(out_resolved, node) for node in glaux_pin.dag}
