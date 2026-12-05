"""Offline unit tests for the E8 pinned manifest and out-of-tree fetch/verify CLI."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from scripts.e8 import fetch_and_build
from scripts.e8.fetch_and_build import main as cli_main
from scripts.e8.fetch_and_build import prepare_upstreams
from scripts.e8.manifest import (
    DEFAULT_MANIFEST_PATH,
    REPO_ROOT,
    ArtifactPin,
    ArtifactVerificationError,
    ExtraBlobPin,
    ManifestError,
    UpstreamPin,
    ensure_outside_repo,
    extract_solidity_hex_constant,
    load_manifest,
    verify_artifact,
    verify_glaux_artifacts,
    verify_upstream_artifacts,
)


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
    assert manifest.schema == "glaux.e8-manifest.v1"
    assert set(manifest.upstreams.keys()) == {"coinbase", "safe", "sequence"}
    assert set(manifest.glaux.artifacts.keys()) == {"cold", "entry", "account"}
    assert "entrypoint_v06" in manifest.upstreams["coinbase"].extra_blobs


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
    gc_sha, gd_sha = _write_synthetic_artifact(
        tmp_path / "glaux-out/GlauxAccount.sol/GlauxAccount.json", b"\x60\xcc", b"\x60\xdd"
    )

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema": "glaux.e8-manifest.v1",
                "glaux": {
                    "artifacts": {
                        "account": {
                            "path": "GlauxAccount.sol/GlauxAccount.json",
                            "creation_sha256": gc_sha,
                            "deployed_sha256": gd_sha,
                        }
                    }
                },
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
    assert report["glaux"]["account"]["deployed_sha256"] == gd_sha  # type: ignore[index]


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
        assert set(glaux_verified.keys()) == {"cold", "entry", "account"}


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


def test_cli_only_empty_selection_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cache_dir = tmp_path / "cache"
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
