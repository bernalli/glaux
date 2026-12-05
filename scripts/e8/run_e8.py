"""Live two-chain comparative benchmark runner for E8 (Issue #14)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from scripts.e8.adapters import (
    SCENARIO_FOUR_KEY,
    SCENARIO_THREE_KEY,
    run_coinbase_scenario,
    run_glaux_scenario,
    run_safe_scenario,
    run_sequence_scenario,
)
from scripts.e8.adapters.glaux import GLAUX_SUPPORT_ARTIFACTS, load_glaux_bytecode
from scripts.e8.anvil_world import CHAIN_A_ID, CHAIN_B_ID, StackScenarioResult
from scripts.e8.manifest import (
    ArtifactVerificationError,
    ManifestError,
    ensure_outside_repo,
    load_manifest,
    verify_glaux_artifacts,
    verify_upstream_artifacts,
)

ALL_SCENARIOS = (SCENARIO_THREE_KEY, SCENARIO_FOUR_KEY)
ALL_STACKS = ("glaux", "sequence", "safe", "coinbase")


def run_all_fixtures(
    *,
    cache_dir: Path,
    glaux_out_dir: Path,
    scenarios: Sequence[str] = ALL_SCENARIOS,
    stacks: Sequence[str] = ALL_STACKS,
    anvil_bin: str | None = None,
) -> dict[str, Any]:
    """Verify all pinned artifacts and run live two-chain E8 scenarios."""
    resolved_cache = ensure_outside_repo(cache_dir)
    manifest = load_manifest()

    selected_scenarios = list(dict.fromkeys(scenarios))
    unknown_scenarios = [s for s in selected_scenarios if s not in ALL_SCENARIOS]
    if not selected_scenarios or unknown_scenarios:
        raise ValueError(f"Invalid scenarios: {unknown_scenarios or 'empty'} (valid: {list(ALL_SCENARIOS)})")

    selected_stacks = list(dict.fromkeys(stacks))
    unknown_stacks = [s for s in selected_stacks if s not in ALL_STACKS]
    if not selected_stacks or unknown_stacks:
        raise ValueError(f"Invalid stacks: {unknown_stacks or 'empty'} (valid: {list(ALL_STACKS)})")

    resolved_glaux_out = glaux_out_dir.expanduser().resolve()
    verified_glaux: dict[str, dict[str, Any]] | None = None
    glaux_support: dict[str, dict[str, Any]] | None = None
    if "glaux" in selected_stacks:
        verified_glaux = verify_glaux_artifacts(resolved_glaux_out, manifest.glaux)
        # Fail closed on the unpinned support artifacts before launching any chain.
        glaux_support = load_glaux_bytecode(resolved_glaux_out, verified_glaux)
    verified_upstreams: dict[str, dict[str, Any]] = {}
    for key in ("sequence", "safe", "coinbase"):
        if key in selected_stacks:
            verified_upstreams[key] = verify_upstream_artifacts(
                resolved_cache, manifest.upstreams[key], verify_git=True
            )

    results: list[StackScenarioResult] = []
    for scenario in selected_scenarios:
        for stack in selected_stacks:
            if stack == "glaux":
                res = run_glaux_scenario(
                    scenario, glaux_out_dir=resolved_glaux_out, anvil_bin=anvil_bin, glaux_verified=verified_glaux
                )
            elif stack == "sequence":
                res = run_sequence_scenario(
                    scenario, sequence_artifacts=verified_upstreams["sequence"]["artifacts"], anvil_bin=anvil_bin
                )
            elif stack == "safe":
                res = run_safe_scenario(
                    scenario, safe_artifacts=verified_upstreams["safe"]["artifacts"], anvil_bin=anvil_bin
                )
            elif stack == "coinbase":
                res = run_coinbase_scenario(
                    scenario, coinbase_verified=verified_upstreams["coinbase"], anvil_bin=anvil_bin
                )
            else:
                raise ValueError(f"Unknown stack: {stack!r}")
            results.append(res)

    pins: dict[str, Any] = {}
    if verified_glaux is not None:
        pins["glaux"] = {
            k: {"creation_sha256": v["creation_sha256"], "deployed_sha256": v["deployed_sha256"]}
            for k, v in verified_glaux.items()
        }
    if glaux_support is not None:
        pins["glaux_unpinned_support"] = {
            k: {
                "creation_sha256": glaux_support[k]["creation_sha256"],
                "deployed_sha256": glaux_support[k]["deployed_sha256"],
            }
            for k in GLAUX_SUPPORT_ARTIFACTS
        }
    for key, v in verified_upstreams.items():
        pins[key] = {
            "name": v["name"],
            "ref": v["ref"],
            "commit": v["commit"],
            "solc": v["solc"],
            "artifacts": {
                ak: {"creation_sha256": av["creation_sha256"], "deployed_sha256": av["deployed_sha256"]}
                for ak, av in v["artifacts"].items()
            },
        }

    return {
        "schema": "glaux.e8-report.v1",
        "chain_a_id": CHAIN_A_ID,
        "chain_b_id": CHAIN_B_ID,
        "pins": pins,
        "results": [r.to_dict() for r in results],
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a deterministic Markdown summary table from an E8 JSON report."""
    lines = [
        "# E8 Live Comparative Run Summary",
        "",
        f"- Chain A ID: `{report['chain_a_id']}` (active)",
        f"- Chain B ID: `{report['chain_b_id']}` (untouched receive-only pre-fund)",
        "",
    ]
    by_scenario: dict[str, list[dict[str, Any]]] = {}
    for row in report["results"]:
        by_scenario.setdefault(row["scenario"], []).append(row)

    for scenario, rows in by_scenario.items():
        lines.append(f"## Scenario: `{scenario}`")
        lines.append("")
        lines.append(
            "| Stack | Authority | Chain B Recovered | Recovery Mode | Chain B Txs | Chain B Gas | "
            "Chain B Calldata (B) | Mandatory Off-Chain Archive (B) | Portable Artifact (B) | "
            "Cross-Chain Replay Revert |"
        )
        lines.append("|---|---|---:|---|---:|---:|---:|---:|---:|---|")
        for r in rows:
            recovered = "yes" if r["chain_b_recovered"] else "no (locked)"
            revert = r["chain_a_replay_revert_reason"] or "n/a"
            lines.append(
                f"| {r['stack_name']} | {r['authority_model']} | {recovered} | "
                f"`{r['chain_b_recovery_mode']}` | {r['chain_b_deploy_and_recovery_txs']} | "
                f"{r['chain_b_deploy_and_recovery_gas']:,} | "
                f"{r['chain_b_deploy_and_recovery_calldata_bytes']:,} | "
                f"{r['mandatory_offchain_archive_bytes']:,} | "
                f"{r['portable_artifact_bytes']:,} | `{revert}` |"
            )
        lines.append("")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run E8 live two-chain untouched-network comparative fixtures.")
    parser.add_argument("--cache-dir", type=Path, required=True, help="Out-of-tree E8 upstream cache directory.")
    parser.add_argument("--glaux-out", type=Path, required=True, help="Compiled Glaux Foundry out/ directory.")
    parser.add_argument("--scenarios", type=str, default=None, help="Comma-separated subset of scenarios.")
    parser.add_argument("--stacks", type=str, default=None, help="Comma-separated subset of stacks.")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write full JSON report.")
    parser.add_argument("--md-out", type=Path, default=None, help="Optional path to write Markdown summary.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    scenarios = (
        [p.strip() for p in args.scenarios.split(",") if p.strip()] if args.scenarios is not None else ALL_SCENARIOS
    )
    stacks = [p.strip() for p in args.stacks.split(",") if p.strip()] if args.stacks is not None else ALL_STACKS
    try:
        report = run_all_fixtures(
            cache_dir=args.cache_dir,
            glaux_out_dir=args.glaux_out,
            scenarios=scenarios,
            stacks=stacks,
        )
    except (ManifestError, ArtifactVerificationError, ValueError, RuntimeError, OSError) as exc:
        print(f"E8 runner error: {exc}", file=sys.stderr)
        return 1

    rendered_json = json.dumps(report, indent=2, sort_keys=True)
    rendered_md = render_markdown_report(report)
    try:
        for out_path, content in ((args.json_out, rendered_json), (args.md_out, rendered_md)):
            if out_path is None:
                continue
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(content + "\n", encoding="utf-8")
    except OSError as exc:
        # Still surface the completed run instead of losing it to a traceback.
        print(rendered_md)
        print(f"E8 runner error: cannot write report output: {exc}", file=sys.stderr)
        return 1
    print(rendered_md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
