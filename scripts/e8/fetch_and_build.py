"""Out-of-tree fetch, checkout, Forge build, and SHA-256 verification CLI for E8."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Sequence

from scripts.e8.manifest import (
    REPO_ROOT,
    ArtifactVerificationError,
    E8Manifest,
    ManifestError,
    UpstreamPin,
    ensure_outside_repo,
    load_manifest,
    verify_glaux_artifacts,
    verify_upstream_artifacts,
)


def _run(cmd: Sequence[str], *, cwd: Path | None = None) -> None:
    try:
        subprocess.run(list(cmd), cwd=str(cwd) if cwd is not None else None, check=True)
    except OSError as exc:
        raise ArtifactVerificationError(f"Command failed to launch {cmd[0]!r}: {exc}") from exc
    except subprocess.CalledProcessError as exc:
        raise ArtifactVerificationError(f"Command failed (exit {exc.returncode}): {' '.join(cmd)}") from exc


def _git_status_dirty(repo_dir: Path) -> bool:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain", "--untracked-files=no"],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ArtifactVerificationError(f"Cannot inspect git status of {repo_dir}: {exc}") from exc
    return bool(proc.stdout.strip())


def _git_head(repo_dir: Path) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--verify", "HEAD"],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.strip().lower()


def _ensure_checkout(cache_dir: Path, upstream: UpstreamPin, *, offline: bool, repo_root: Path = REPO_ROOT) -> Path:
    repo_dir = cache_dir / upstream.dir_name
    # A symlinked checkout could redirect clone/fetch/build writes anywhere (including
    # the Glaux tree) before verification gets a chance to reject the path.
    if repo_dir.is_symlink():
        raise ArtifactVerificationError(f"Refusing symlinked upstream checkout at {repo_dir}")
    ensure_outside_repo(repo_dir, repo_root=repo_root)
    if not repo_dir.exists():
        if offline:
            raise ArtifactVerificationError(
                f"Upstream {upstream.key} missing at {repo_dir} and --offline prevents cloning"
            )
        cache_dir.mkdir(parents=True, exist_ok=True)
        _run(["git", "clone", "--no-checkout", upstream.repo_url, str(repo_dir)])
        _run(["git", "-C", str(repo_dir), "checkout", "--detach", upstream.commit])
        if upstream.submodules:
            _run(["git", "-C", str(repo_dir), "submodule", "update", "--init", "--recursive"])
        return repo_dir

    if not (repo_dir / ".git").exists():
        raise ArtifactVerificationError(f"Existing directory {repo_dir} is not a git checkout")
    if _git_status_dirty(repo_dir):
        raise ArtifactVerificationError(f"Refusing to modify dirty upstream checkout at {repo_dir}")

    head = _git_head(repo_dir)
    if head != upstream.commit:
        if not offline:
            _run(["git", "-C", str(repo_dir), "fetch", "--tags", "origin"])
        _run(["git", "-C", str(repo_dir), "checkout", "--detach", upstream.commit])
    if upstream.submodules and not offline:
        _run(["git", "-C", str(repo_dir), "submodule", "update", "--init", "--recursive"])
    return repo_dir


def _build_upstream(repo_dir: Path, upstream: UpstreamPin, *, offline: bool) -> None:
    cmd = ["forge", upstream.build_args[0], "--root", str(repo_dir)]
    if offline:
        cmd.append("--offline")
    cmd.extend(upstream.build_args[1:])
    # Run inside the checkout so relative CLI paths (e.g. ``--out out``) can never
    # land in the caller's working directory, which is usually the Glaux tree.
    _run(cmd, cwd=repo_dir)


def prepare_upstreams(
    cache_dir: Path,
    *,
    manifest: E8Manifest | None = None,
    only: Sequence[str] | None = None,
    verify_only: bool = False,
    offline: bool = False,
    glaux_out: Path | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, object]:
    """Fetch (optional), build (optional), and verify pinned E8 artifacts."""
    resolved_cache = ensure_outside_repo(cache_dir, repo_root=repo_root)
    loaded = load_manifest() if manifest is None else manifest

    if only is None:
        selected_keys = list(loaded.upstreams.keys())
    else:
        selected_keys = list(dict.fromkeys(only))
        if not selected_keys:
            raise ManifestError(f"--only selected no upstreams (valid: {sorted(loaded.upstreams)})")
    unknown = [k for k in selected_keys if k not in loaded.upstreams]
    if unknown:
        raise ManifestError(f"Unknown upstream key(s): {unknown} (valid: {sorted(loaded.upstreams)})")

    report: dict[str, object] = {
        "schema": loaded.schema,
        "cache_dir": str(resolved_cache),
        "upstreams": {},
    }
    upstreams_report: dict[str, object] = {}

    for key in selected_keys:
        upstream = loaded.upstreams[key]
        if not verify_only:
            repo_dir = _ensure_checkout(resolved_cache, upstream, offline=offline, repo_root=repo_root)
            _build_upstream(repo_dir, upstream, offline=offline)
        verified = verify_upstream_artifacts(resolved_cache, upstream, verify_git=True)
        upstreams_report[key] = {
            "name": upstream.name,
            "ref": upstream.ref,
            "commit": upstream.commit,
            "solc": upstream.solc,
            "artifacts": {
                ak: {
                    "creation_sha256": av["creation_sha256"],
                    "deployed_sha256": av["deployed_sha256"],
                }
                for ak, av in verified["artifacts"].items()
            },
            "extra_blobs": {
                ek: {
                    "address": ev["address"],
                    "deployed_sha256": ev["deployed_sha256"],
                }
                for ek, ev in verified["extra_blobs"].items()
            },
        }
    report["upstreams"] = upstreams_report

    if glaux_out is not None:
        glaux_verified = verify_glaux_artifacts(glaux_out, loaded.glaux)
        report["glaux"] = {
            node.key: {
                "role": node.role,
                "contract": node.contract,
                "address": node.address,
                "initcode_keccak": glaux_verified[node.key]["initcode_keccak"],
                "runtime_keccak": glaux_verified[node.key]["runtime_keccak"],
            }
            for node in loaded.glaux.dag
        }

    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fetch, compile out-of-tree, and verify pinned E8 upstream smart-account stacks."
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        required=True,
        help="Directory strictly outside the Glaux repository tree for third-party clones and build artifacts.",
    )
    parser.add_argument(
        "--only",
        type=str,
        default=None,
        help="Comma-separated subset of upstreams to process (default: all).",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify existing checkouts and compiled artifact SHA-256 digests without cloning or building.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Disallow git clone/fetch and pass --offline to forge build.",
    )
    parser.add_argument(
        "--glaux-out",
        type=Path,
        default=None,
        help="Optional compiled Glaux Foundry out/ directory whose six DAG artifacts are verified by keccak256.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    # ``--only ""`` must not silently widen to "all upstreams": keep the empty
    # selection and let prepare_upstreams reject it.
    only = [part.strip() for part in args.only.split(",") if part.strip()] if args.only is not None else None
    try:
        report = prepare_upstreams(
            args.cache_dir,
            only=only,
            verify_only=args.verify_only,
            offline=args.offline,
            glaux_out=args.glaux_out,
        )
    except (ManifestError, ArtifactVerificationError, OSError) as exc:
        print(f"E8 error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
