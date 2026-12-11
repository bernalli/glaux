"""Offline unit tests for the E8 pinned manifest and out-of-tree fetch/verify CLI."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import eth_abi
import pytest
from eth_utils import keccak

from scripts.e8 import fetch_and_build
from scripts.e8.adapters.glaux import plan_glaux_dag
from scripts.e8.fetch_and_build import main as cli_main
from scripts.e8.fetch_and_build import prepare_upstreams
from scripts.e8.manifest import (
    DEFAULT_MANIFEST_PATH,
    GLAUX_DAG_ROLES,
    NICK_ADDRESS,
    REPO_ROOT,
    ArtifactPin,
    ArtifactVerificationError,
    ExtraBlobPin,
    ManifestError,
    UpstreamPin,
    create2_address,
    dag_salt,
    ensure_outside_repo,
    extract_solidity_hex_constant,
    load_manifest,
    verify_artifact,
    verify_glaux_artifacts,
    verify_upstream_artifacts,
)

GLAUX_KEYS = {"p256_verifier", "slh_verifier", "checks", "cold", "account", "entry"}
# (role, key, contract, constructor args) of the DAG, in deployment order.
_DAG_SHAPE: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("F", "p256_verifier", "P256Verifier", ()),
    ("V", "slh_verifier", "GlauxSlhVerifier", ()),
    ("C", "checks", "GlauxChecks", ("F", "V")),
    ("R", "cold", "GlauxCold", ("F", "C")),
    ("I", "account", "GlauxAccount", ("F", "R", "C")),
    ("E", "entry", "GlauxEntry", ("I",)),
)
_PIN_ROLES = {"P256_SOFT_HASH": "F", "SLH_VERIFIER_HASH": "V", "CHECKS_HASH": "C", "COLD_HASH": "R"}


def _hex_keccak(data: bytes) -> str:
    return "0x" + keccak(data).hex()


def _synthetic_glaux_section(out_dir: Path) -> dict[str, Any]:
    """Write six synthetic Glaux artifacts under ``out_dir`` and return a consistent ``glaux`` manifest section."""
    salt_prefix = "glaux/deploy/v1/"
    addresses: dict[str, str] = {}
    nodes: list[dict[str, Any]] = []
    for idx, (role, key, contract, args) in enumerate(_DAG_SHAPE):
        creation = bytes([0x60, 0x10 + idx])
        deployed = bytes([0x60, 0x20 + idx])
        rel = f"{contract}.sol/{contract}.json"
        _write_synthetic_artifact(out_dir / rel, creation, deployed)
        arg_addresses = [addresses[r] for r in args]
        initcode = creation + eth_abi.encode(["address"] * len(arg_addresses), arg_addresses)
        salt = dag_salt(salt_prefix, role)
        address = create2_address(NICK_ADDRESS, salt, _hex_keccak(initcode))
        addresses[role] = address
        nodes.append(
            {
                "role": role,
                "key": key,
                "contract": contract,
                "path": rel,
                "runtime_keccak": _hex_keccak(deployed),
                "initcode_keccak": _hex_keccak(creation),
                "args": list(args),
                "salt": salt,
                "address": address,
                "deployed_initcode_keccak": _hex_keccak(initcode),
                # Constructor arguments materialize immutables: model that with a distinct runtime hash.
                "deployed_runtime_codehash": _hex_keccak(deployed + (b"\x01" if args else b"")),
            }
        )
    by_role = {n["role"]: n for n in nodes}
    return {
        "release": "v9.9.9",
        "canonical": False,
        "deployer": NICK_ADDRESS,
        "salt_prefix": salt_prefix,
        "dag": nodes,
        "pins": {name: by_role[role]["deployed_runtime_codehash"] for name, role in _PIN_ROLES.items()},
    }


def _walk_keys(obj: Any) -> list[str]:
    keys: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.append(str(k))
            keys.extend(_walk_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            keys.extend(_walk_keys(item))
    return keys


def _write_synthetic_artifact(path: Path, creation: bytes, deployed: bytes) -> tuple[str, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "abi": [],
        "bytecode": {"object": "0x" + creation.hex()},
        "deployedBytecode": {"object": "0x" + deployed.hex()},
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return hashlib.sha256(creation).hexdigest(), hashlib.sha256(deployed).hexdigest()


def _init_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(repo_dir)], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "test"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "test@example.com"], check=True)
    (repo_dir / "README.md").write_text("demo\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)
    return subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def _demo_upstream(commit: str, **overrides: Any) -> UpstreamPin:
    fields: dict[str, Any] = {
        "key": "demo",
        "name": "Demo Wallet",
        "repo_url": "https://github.com/example/demo.git",
        "ref": "v0.0.1",
        "commit": commit,
        "submodules": False,
        "dir_name": "demo-wallet",
        "solc": "0.8.28",
        "build_args": ("build", "src/Demo.sol"),
        "artifacts": {},
        "extra_blobs": {},
    }
    fields.update(overrides)
    return UpstreamPin(**fields)


def _live_env_path(name: str) -> Path | None:
    """Return the configured path, ``None`` when unset, and fail loudly when set but blank."""
    value = os.environ.get(name)
    if value is None:
        return None
    if not value.strip():
        pytest.fail(f"{name} is set but empty; unset it to skip or point it at a real directory")
    return Path(value)


def test_default_manifest_loads_and_contains_no_license_keys() -> None:
    raw = json.loads(DEFAULT_MANIFEST_PATH.read_text(encoding="utf-8"))
    all_keys = {k.lower() for k in _walk_keys(raw)}
    assert "license" not in all_keys
    assert "licence" not in all_keys

    manifest = load_manifest()
    assert manifest.schema == "glaux.e8-manifest.v2"
    assert set(manifest.upstreams.keys()) == {"coinbase", "safe", "sequence"}
    assert manifest.glaux.release == "v0.5.0"
    assert manifest.glaux.canonical is False
    assert manifest.glaux.deployer == NICK_ADDRESS
    assert tuple(node.role for node in manifest.glaux.dag) == GLAUX_DAG_ROLES
    assert {node.key for node in manifest.glaux.dag} == GLAUX_KEYS
    assert "entrypoint_v06" in manifest.upstreams["coinbase"].extra_blobs


def test_glaux_manifest_matches_codehash_lock_and_deploy_manifest() -> None:
    """The E8 pins are the v0.5.0 values of ``codehash.lock`` and of the Nick DAG in the deploy manifest."""
    manifest = load_manifest()
    lock = json.loads((REPO_ROOT / "codehash.lock").read_text(encoding="utf-8"))
    lock_by_name = {entry["name"]: entry for entry in lock["contracts"]}
    deploy = json.loads((REPO_ROOT / "deploy" / "glaux-k1-testnet-candidate.json").read_text(encoding="utf-8"))
    assert deploy["nick_dag"]["deployer"] == manifest.glaux.deployer
    deploy_nodes = deploy["nick_dag"]["nodes"]
    assert [n["role"] for n in deploy_nodes] == list(GLAUX_DAG_ROLES)

    addresses = {node.role: node.address for node in manifest.glaux.dag}
    for node, deployed in zip(manifest.glaux.dag, deploy_nodes, strict=True):
        assert node.contract == deployed["contract"]
        assert node.runtime_keccak == lock_by_name[node.contract]["runtime_keccak"]
        assert node.initcode_keccak == lock_by_name[node.contract]["initcode_keccak"]
        assert node.address == deployed["address"]
        assert node.salt == deployed["salt"]
        assert node.deployed_initcode_keccak == deployed["initcode_keccak"]
        assert node.deployed_runtime_codehash == deployed["runtime_codehash"]
        assert [addresses[role] for role in node.args] == deployed["args"]
    for pin_name, role in _PIN_ROLES.items():
        assert manifest.glaux.pins[pin_name] == manifest.glaux.node(role).deployed_runtime_codehash


def test_load_manifest_rejects_tampered_glaux_dag(tmp_path: Path) -> None:
    base = json.loads(DEFAULT_MANIFEST_PATH.read_text(encoding="utf-8"))

    def _expect(mutate: Any, match: str) -> None:
        doc = json.loads(json.dumps(base))
        mutate(doc["glaux"])
        p = tmp_path / "tampered.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(ManifestError, match=match):
            load_manifest(p)

    _expect(lambda g: g["dag"][2].__setitem__("salt", "0x" + "00" * 32), "salt must be keccak256")
    _expect(lambda g: g["dag"][4].__setitem__("address", NICK_ADDRESS), "differs from its CREATE2 address")
    _expect(lambda g: g["dag"][3].__setitem__("deployed_initcode_keccak", "0x" + "11" * 32), "CREATE2 address")
    _expect(lambda g: g["dag"][0].__setitem__("deployed_runtime_codehash", "0x" + "22" * 32), "artifact pins")
    _expect(lambda g: g["pins"].__setitem__("COLD_HASH", "0x" + "33" * 32), "COLD_HASH must equal")
    _expect(lambda g: g["dag"][5].__setitem__("args", ["E"]), "not an earlier DAG role")
    _expect(lambda g: g["dag"].reverse(), "role must be 'F'")
    _expect(lambda g: g.__setitem__("deployer", "0x" + "44" * 20), "EIP-55|Nick's factory")
    _expect(lambda g: g.__setitem__("release", "0.4.0"), "vX.Y.Z")
    _expect(lambda g: g["dag"][1].__setitem__("runtime_keccak", "0xABC"), "64 lowercase hex")


def test_plan_glaux_dag_checks_initcode_and_addresses(tmp_path: Path) -> None:
    out_dir = tmp_path / "glaux-out"
    section = _synthetic_glaux_section(out_dir)
    manifest_path = tmp_path / "manifest.json"
    doc = json.loads(DEFAULT_MANIFEST_PATH.read_text(encoding="utf-8"))
    doc["glaux"] = section
    manifest_path.write_text(json.dumps(doc), encoding="utf-8")
    pin = load_manifest(manifest_path).glaux

    verified = verify_glaux_artifacts(out_dir, pin)
    assert set(verified) == GLAUX_KEYS
    plan = plan_glaux_dag(pin, verified)
    assert [step.role for step in plan.steps] == list(GLAUX_DAG_ROLES)
    for step, node in zip(plan.steps, pin.dag, strict=True):
        assert step.address == node.address
        assert step.salt == bytes.fromhex(node.salt[2:])
        assert _hex_keccak(step.initcode) == node.deployed_initcode_keccak
    # GlauxEntry receives exactly the GlauxAccount address as its constructor argument.
    entry = plan.steps[-1]
    assert entry.initcode[-32:] == b"\x00" * 12 + plan.address_of("I")

    # A tampered artifact fails closed before any chain is touched.
    _write_synthetic_artifact(out_dir / "GlauxCold.sol/GlauxCold.json", b"\x60\xff", b"\x60\x23")
    with pytest.raises(ArtifactVerificationError, match="Initcode keccak256 mismatch"):
        verify_glaux_artifacts(out_dir, pin)
    tampered = dict(verified)
    tampered["cold"] = {**verified["cold"], "creation_bytecode": b"\x60\xff"}
    with pytest.raises(ArtifactVerificationError, match="creation code keccak256"):
        plan_glaux_dag(pin, tampered)
    missing = {k: v for k, v in verified.items() if k != "entry"}
    with pytest.raises(ArtifactVerificationError, match="was not verified"):
        plan_glaux_dag(pin, missing)


def test_load_manifest_rejects_malformed_inputs(tmp_path: Path) -> None:
    base = json.loads(DEFAULT_MANIFEST_PATH.read_text(encoding="utf-8"))

    # Bad schema
    bad_schema = json.loads(json.dumps(base))
    bad_schema["schema"] = "wrong.v0"
    p = tmp_path / "bad_schema.json"
    p.write_text(json.dumps(bad_schema), encoding="utf-8")
    with pytest.raises(ManifestError, match="Unsupported E8 manifest schema"):
        load_manifest(p)

    # Non-HTTPS URL
    bad_url = json.loads(json.dumps(base))
    bad_url["upstreams"]["safe"]["repo_url"] = "http://example.com/safe.git"
    p = tmp_path / "bad_url.json"
    p.write_text(json.dumps(bad_url), encoding="utf-8")
    with pytest.raises(ManifestError, match="https://"):
        load_manifest(p)

    # Path traversal in dir_name
    bad_dir = json.loads(json.dumps(base))
    bad_dir["upstreams"]["safe"]["dir_name"] = "../escape"
    p = tmp_path / "bad_dir.json"
    p.write_text(json.dumps(bad_dir), encoding="utf-8")
    with pytest.raises(ManifestError, match="dir_name"):
        load_manifest(p)

    # Path traversal in artifact path
    bad_art = json.loads(json.dumps(base))
    bad_art["upstreams"]["safe"]["artifacts"]["singleton"]["path"] = "../Safe.json"
    p = tmp_path / "bad_art.json"
    p.write_text(json.dumps(bad_art), encoding="utf-8")
    with pytest.raises(ManifestError, match="relative path without"):
        load_manifest(p)

    # Short commit SHA
    bad_commit = json.loads(json.dumps(base))
    bad_commit["upstreams"]["safe"]["commit"] = "deadbeef"
    p = tmp_path / "bad_commit.json"
    p.write_text(json.dumps(bad_commit), encoding="utf-8")
    with pytest.raises(ManifestError, match="40-char lowercase"):
        load_manifest(p)


def test_ensure_outside_repo_blocks_in_tree_and_symlinks(tmp_path: Path) -> None:
    fake_repo = tmp_path / "repo"
    fake_repo.mkdir()
    outside = tmp_path / "outside-cache"
    outside.mkdir()

    assert ensure_outside_repo(outside, repo_root=fake_repo) == outside.resolve()

    with pytest.raises(ArtifactVerificationError, match="inside repository tree"):
        ensure_outside_repo(fake_repo, repo_root=fake_repo)

    with pytest.raises(ArtifactVerificationError, match="inside repository tree"):
        ensure_outside_repo(fake_repo / "sub" / "cache", repo_root=fake_repo)

    symlink_into_repo = tmp_path / "sneaky-link"
    symlink_into_repo.symlink_to(fake_repo / "sub")
    with pytest.raises(ArtifactVerificationError, match="inside repository tree"):
        ensure_outside_repo(symlink_into_repo, repo_root=fake_repo)


def test_verify_artifact_success_and_failure_modes(tmp_path: Path) -> None:
    art_path = tmp_path / "out" / "Demo.sol" / "Demo.json"
    c_sha, d_sha = _write_synthetic_artifact(art_path, b"\x60\x00\x60\x00", b"\x60\x01")
    pin = ArtifactPin(path="out/Demo.sol/Demo.json", creation_sha256=c_sha, deployed_sha256=d_sha)

    verified = verify_artifact(tmp_path, pin)
    assert verified["creation_bytecode"] == b"\x60\x00\x60\x00"
    assert verified["deployed_bytecode"] == b"\x60\x01"

    # Tampered creation bytecode fails closed
    _write_synthetic_artifact(art_path, b"\x60\x00\x60\xff", b"\x60\x01")
    with pytest.raises(ArtifactVerificationError, match="Creation bytecode SHA-256 mismatch"):
        verify_artifact(tmp_path, pin)

    # Tampered deployed bytecode fails closed
    _write_synthetic_artifact(art_path, b"\x60\x00\x60\x00", b"\x60\xff")
    with pytest.raises(ArtifactVerificationError, match="Deployed bytecode SHA-256 mismatch"):
        verify_artifact(tmp_path, pin)

    # Unlinked library placeholder fails closed
    art_path.write_text(
        json.dumps(
            {
                "abi": [],
                "bytecode": {"object": "0x6000__$abcdef1234567890$__6000"},
                "deployedBytecode": {"object": "0x6001"},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ArtifactVerificationError, match="unlinked library placeholders"):
        verify_artifact(tmp_path, pin)

    # Symlink escape outside base_dir fails closed
    outside_art = tmp_path.parent / "escaped.json"
    _write_synthetic_artifact(outside_art, b"\x60\x00\x60\x00", b"\x60\x01")
    try:
        art_path.unlink()
        art_path.symlink_to(outside_art)
        with pytest.raises(ArtifactVerificationError, match="Path escape detected"):
            verify_artifact(tmp_path, pin)
    finally:
        outside_art.unlink(missing_ok=True)


def test_extract_solidity_hex_constant_single_and_multiline(tmp_path: Path) -> None:
    sol = tmp_path / "Static.sol"
    sol.write_text(
        """
        library Static {
            bytes constant BLOB =
                hex"60806040"
                hex"5200";
        }
        """,
        encoding="utf-8",
    )
    assert extract_solidity_hex_constant(sol, "BLOB") == bytes.fromhex("608060405200")
    with pytest.raises(ArtifactVerificationError, match="not found"):
        extract_solidity_hex_constant(sol, "MISSING")


def test_cli_refuses_cache_dir_inside_repo(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["--cache-dir", str(REPO_ROOT / "scripts" / "e8"), "--verify-only"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "inside repository tree" in captured.err


def test_prepare_upstreams_verify_only_with_synthetic_repo(tmp_path: Path) -> None:
    fake_repo_root = tmp_path / "glaux-repo"
    fake_repo_root.mkdir()
    cache_dir = tmp_path / "e8-cache"
    upstream_dir = cache_dir / "demo-wallet"
    upstream_dir.mkdir(parents=True)

    # Initialize a minimal git repo with a known commit SHA
    subprocess.run(["git", "init", "-q", str(upstream_dir)], check=True)
    subprocess.run(["git", "-C", str(upstream_dir), "config", "user.name", "test"], check=True)
    subprocess.run(["git", "-C", str(upstream_dir), "config", "user.email", "test@example.com"], check=True)
    (upstream_dir / "README.md").write_text("demo\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(upstream_dir), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(upstream_dir), "commit", "-q", "-m", "init"], check=True)
    commit = subprocess.run(
        ["git", "-C", str(upstream_dir), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()

    c_sha, d_sha = _write_synthetic_artifact(upstream_dir / "out/Demo.sol/Demo.json", b"\x60\xaa", b"\x60\xbb")
    glaux_section = _synthetic_glaux_section(tmp_path / "glaux-out")

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema": "glaux.e8-manifest.v2",
                "glaux": glaux_section,
                "upstreams": {
                    "demo": {
                        "name": "Demo Wallet",
                        "repo_url": "https://github.com/example/demo.git",
                        "ref": "v0.0.1",
                        "commit": commit,
                        "submodules": False,
                        "dir_name": "demo-wallet",
                        "solc": "0.8.28",
                        "build_args": ["build", "src/Demo.sol"],
                        "artifacts": {
                            "demo": {
                                "path": "out/Demo.sol/Demo.json",
                                "creation_sha256": c_sha,
                                "deployed_sha256": d_sha,
                            }
                        },
                        "extra_blobs": {},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    manifest = load_manifest(manifest_path)

    report = prepare_upstreams(
        cache_dir,
        manifest=manifest,
        verify_only=True,
        glaux_out=tmp_path / "glaux-out",
        repo_root=fake_repo_root,
    )
    assert report["upstreams"]["demo"]["commit"] == commit  # type: ignore[index]
    account_node = glaux_section["dag"][4]
    assert report["glaux"]["account"]["runtime_keccak"] == account_node["runtime_keccak"]  # type: ignore[index]
    assert report["glaux"]["account"]["address"] == account_node["address"]  # type: ignore[index]
    assert set(report["glaux"]) == GLAUX_KEYS  # type: ignore[arg-type]


def test_live_compiled_upstreams_match_manifest_when_configured() -> None:
    """When E8_UPSTREAM_DIR / GLAUX_OUT_DIR are set, verify real compiled artifacts."""
    upstream_dir_env = _live_env_path("E8_UPSTREAM_DIR")
    glaux_out_env = _live_env_path("GLAUX_OUT_DIR")
    if upstream_dir_env is None and glaux_out_env is None:
        pytest.skip("Set E8_UPSTREAM_DIR and/or GLAUX_OUT_DIR to verify real compiled E8 artifacts")

    manifest = load_manifest()
    if upstream_dir_env is not None:
        cache_dir = ensure_outside_repo(upstream_dir_env)
        for upstream in manifest.upstreams.values():
            verified = verify_upstream_artifacts(cache_dir, upstream, verify_git=True)
            assert verified["commit"] == upstream.commit
    if glaux_out_env is not None:
        glaux_verified = verify_glaux_artifacts(glaux_out_env, manifest.glaux)
        assert set(glaux_verified.keys()) == GLAUX_KEYS
        # The constructor-argument initcode of every node lands at its manifest address.
        plan = plan_glaux_dag(manifest.glaux, glaux_verified)
        assert [step.address for step in plan.steps] == [node.address for node in manifest.glaux.dag]


def test_live_env_set_but_empty_fails_loudly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("E8_UPSTREAM_DIR", "  ")
    with pytest.raises(pytest.fail.Exception, match="set but empty"):
        _live_env_path("E8_UPSTREAM_DIR")
    monkeypatch.delenv("E8_UPSTREAM_DIR")
    assert _live_env_path("E8_UPSTREAM_DIR") is None
    monkeypatch.setenv("E8_UPSTREAM_DIR", "/nonexistent/e8-upstream")
    assert _live_env_path("E8_UPSTREAM_DIR") == Path("/nonexistent/e8-upstream")


def test_load_manifest_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    dumped = json.dumps(json.loads(DEFAULT_MANIFEST_PATH.read_text(encoding="utf-8")))
    assert dumped.startswith('{"schema": ')
    # Without a duplicate-key guard the last "schema" silently wins and the file loads.
    shadowed = '{"schema": "wrong.v0", ' + dumped[1:]
    p = tmp_path / "dup.json"
    p.write_text(shadowed, encoding="utf-8")
    with pytest.raises(ManifestError, match="Duplicate JSON key"):
        load_manifest(p)


def test_ensure_outside_repo_blocks_case_alias(tmp_path: Path) -> None:
    fake_repo = tmp_path / "GlauxRepo"
    fake_repo.mkdir()
    alias = tmp_path / "glauxrepo"
    if not alias.exists():
        pytest.skip("Case-sensitive filesystem: the repository root has no case alias")
    with pytest.raises(ArtifactVerificationError, match="inside repository tree"):
        ensure_outside_repo(alias / "cache", repo_root=fake_repo)


def test_verify_upstream_artifacts_fails_closed_on_git_and_blob_mismatch(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    repo_dir = cache_dir / "demo-wallet"
    commit = _init_git_repo(repo_dir)
    (repo_dir / "Static.sol").write_text('library S { bytes constant BLOB = hex"6001"; }\n', encoding="utf-8")
    good_blob = ExtraBlobPin(
        source_path="Static.sol",
        constant_name="BLOB",
        address="0x" + "11" * 20,
        deployed_sha256=hashlib.sha256(b"\x60\x01").hexdigest(),
    )
    verified = verify_upstream_artifacts(cache_dir, _demo_upstream(commit, extra_blobs={"blob": good_blob}))
    assert verified["extra_blobs"]["blob"]["deployed_bytecode"] == b"\x60\x01"

    with pytest.raises(ArtifactVerificationError, match="Git commit mismatch"):
        verify_upstream_artifacts(cache_dir, _demo_upstream("0" * 40))

    bad_blob = ExtraBlobPin(
        source_path="Static.sol",
        constant_name="BLOB",
        address="0x" + "11" * 20,
        deployed_sha256="0" * 64,
    )
    with pytest.raises(ArtifactVerificationError, match="Extra blob SHA-256 mismatch"):
        verify_upstream_artifacts(cache_dir, _demo_upstream(commit, extra_blobs={"blob": bad_blob}))

    plain_cache = tmp_path / "plain-cache"
    (plain_cache / "demo-wallet").mkdir(parents=True)
    with pytest.raises(ArtifactVerificationError, match="Failed to read git HEAD|Git commit mismatch"):
        verify_upstream_artifacts(plain_cache, _demo_upstream(commit))


def test_cli_only_empty_selection_fails(capsys: pytest.CaptureFixture[str]) -> None:
    # Selection is rejected before the cache is used, even with an in-repo pytest basetemp.
    cache_dir = REPO_ROOT.parent / "unused-e8-cache"
    for value in ("", ",", " , "):
        rc = cli_main(["--cache-dir", str(cache_dir), "--verify-only", "--only", value])
        assert rc == 1, value
        assert "selected no upstreams" in capsys.readouterr().err, value


def test_prepare_upstreams_dedupes_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def fake_verify(cache_dir: Path, upstream: UpstreamPin, *, verify_git: bool = True) -> dict[str, Any]:
        seen.append(upstream.key)
        return {"artifacts": {}, "extra_blobs": {}}

    monkeypatch.setattr(fetch_and_build, "verify_upstream_artifacts", fake_verify)
    report = prepare_upstreams(
        tmp_path / "cache",
        only=["safe", "safe", "coinbase"],
        verify_only=True,
        repo_root=tmp_path / "repo",
    )
    assert seen == ["safe", "coinbase"]
    assert list(report["upstreams"]) == ["safe", "coinbase"]  # type: ignore[call-overload]


def test_ensure_checkout_refuses_symlinked_repo_dir(tmp_path: Path) -> None:
    fake_repo = tmp_path / "glaux-repo"
    inside = fake_repo / "vendored-demo"
    inside.mkdir(parents=True)
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    link = cache_dir / "demo-wallet"
    upstream = _demo_upstream("0" * 40)

    link.symlink_to(inside, target_is_directory=True)
    with pytest.raises(ArtifactVerificationError, match="symlinked upstream checkout"):
        fetch_and_build._ensure_checkout(cache_dir.resolve(), upstream, offline=True, repo_root=fake_repo)

    link.unlink()
    link.symlink_to(fake_repo / "missing", target_is_directory=True)
    with pytest.raises(ArtifactVerificationError, match="symlinked upstream checkout"):
        fetch_and_build._ensure_checkout(cache_dir.resolve(), upstream, offline=True, repo_root=fake_repo)
    assert not (fake_repo / "missing").exists()


def test_build_upstream_runs_forge_inside_checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(fetch_and_build.subprocess, "run", fake_run)
    fetch_and_build._build_upstream(tmp_path, _demo_upstream("0" * 40), offline=True)
    assert len(calls) == 1
    cmd, kwargs = calls[0]
    assert cmd[:4] == ["forge", "build", "--root", str(tmp_path)]
    assert "--offline" in cmd
    assert kwargs.get("cwd") == str(tmp_path)
