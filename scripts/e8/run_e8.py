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
    GlauxDagPlan,
    plan_glaux_dag,
    run_coinbase_scenario,
    run_coinbase_webauthn,
    run_glaux_erc4337_empty_recipient,
    run_glaux_scenario,
    run_glaux_webauthn,
    run_safe_scenario,
    run_sequence_scenario,
)
from scripts.e8.anvil_world import (
    CHAIN_A_ID,
    CHAIN_B_ID,
    SUB_SCENARIO_ERC4337_EMPTY_RECIPIENT,
    SUB_SCENARIO_WEBAUTHN,
    SUPPORTED_HARDFORKS,
    StackScenarioResult,
    SubScenarioResult,
)
from scripts.e8.manifest import (
    ArtifactVerificationError,
    ManifestError,
    ensure_outside_repo,
    load_manifest,
    verify_glaux_artifacts,
    verify_upstream_artifacts,
)

REPORT_SCHEMA = "glaux.e8-report.v2"
ALL_SCENARIOS = (SCENARIO_THREE_KEY, SCENARIO_FOUR_KEY)
ALL_STACKS = ("glaux", "sequence", "safe", "coinbase")
ALL_SUB_SCENARIOS = (SUB_SCENARIO_WEBAUTHN, SUB_SCENARIO_ERC4337_EMPTY_RECIPIENT)
# Stacks that take part in each sub-scenario when selected with --stacks.
SUB_SCENARIO_STACKS: dict[str, tuple[str, ...]] = {
    SUB_SCENARIO_WEBAUTHN: ("glaux", "coinbase"),
    SUB_SCENARIO_ERC4337_EMPTY_RECIPIENT: ("glaux",),
}
WEBAUTHN_SIGNER_COUNTS = (3, 4)


def _select(values: Sequence[str], valid: Sequence[str], label: str, *, allow_empty: bool = False) -> list[str]:
    selected = list(dict.fromkeys(values))
    unknown = [v for v in selected if v not in valid]
    if (not selected and not allow_empty) or unknown:
        raise ValueError(f"Invalid {label}: {unknown or 'empty'} (valid: {list(valid)})")
    return selected


def run_all_fixtures(
    *,
    cache_dir: Path,
    glaux_out_dir: Path,
    scenarios: Sequence[str] = ALL_SCENARIOS,
    stacks: Sequence[str] = ALL_STACKS,
    sub_scenarios: Sequence[str] = ALL_SUB_SCENARIOS,
    anvil_bin: str | None = None,
) -> dict[str, Any]:
    """Verify all pinned artifacts and run the live two-chain E8 scenarios and the single-chain sub-scenarios."""
    resolved_cache = ensure_outside_repo(cache_dir)
    manifest = load_manifest()

    selected_scenarios = _select(scenarios, ALL_SCENARIOS, "scenarios", allow_empty=True)
    selected_stacks = _select(stacks, ALL_STACKS, "stacks")
    selected_subs = _select(sub_scenarios, ALL_SUB_SCENARIOS, "sub-scenarios", allow_empty=True)
    if not selected_scenarios and not selected_subs:
        raise ValueError("Nothing to run: select at least one scenario or sub-scenario")

    # Verify every artifact and build the deployment plan before any Anvil process is launched.
    resolved_glaux_out = glaux_out_dir.expanduser().resolve()
    verified_glaux: dict[str, dict[str, Any]] | None = None
    glaux_plan: GlauxDagPlan | None = None
    if "glaux" in selected_stacks:
        verified_glaux = verify_glaux_artifacts(resolved_glaux_out, manifest.glaux)
        glaux_plan = plan_glaux_dag(manifest.glaux, verified_glaux)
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
                assert glaux_plan is not None
                res = run_glaux_scenario(scenario, glaux_plan=glaux_plan, anvil_bin=anvil_bin)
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

    sub_results: list[SubScenarioResult] = []
    for sub in selected_subs:
        stacks_for_sub = [s for s in SUB_SCENARIO_STACKS[sub] if s in selected_stacks]
        if sub == SUB_SCENARIO_WEBAUTHN:
            for hardfork in SUPPORTED_HARDFORKS:
                for n in WEBAUTHN_SIGNER_COUNTS:
                    if "glaux" in stacks_for_sub:
                        assert glaux_plan is not None
                        sub_results.append(
                            run_glaux_webauthn(n, glaux_plan=glaux_plan, hardfork=hardfork, anvil_bin=anvil_bin)
                        )
                    if "coinbase" in stacks_for_sub:
                        sub_results.append(
                            run_coinbase_webauthn(
                                n,
                                coinbase_verified=verified_upstreams["coinbase"],
                                hardfork=hardfork,
                                anvil_bin=anvil_bin,
                            )
                        )
        elif sub == SUB_SCENARIO_ERC4337_EMPTY_RECIPIENT:
            if "glaux" in stacks_for_sub:
                assert glaux_plan is not None
                sub_results.append(run_glaux_erc4337_empty_recipient(glaux_plan=glaux_plan, anvil_bin=anvil_bin))
        else:
            raise ValueError(f"Unknown sub-scenario: {sub!r}")

    pins: dict[str, Any] = {}
    if verified_glaux is not None:
        pins["glaux"] = {
            "release": manifest.glaux.release,
            "canonical": manifest.glaux.canonical,
            "deployer": manifest.glaux.deployer,
            "dag": {
                node.key: {
                    "role": node.role,
                    "contract": node.contract,
                    "address": node.address,
                    "initcode_keccak": verified_glaux[node.key]["initcode_keccak"],
                    "runtime_keccak": verified_glaux[node.key]["runtime_keccak"],
                    "deployed_runtime_codehash": node.deployed_runtime_codehash,
                }
                for node in manifest.glaux.dag
            },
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
        "schema": REPORT_SCHEMA,
        "chain_a_id": CHAIN_A_ID,
        "chain_b_id": CHAIN_B_ID,
        "pins": pins,
        "results": [r.to_dict() for r in results],
        "sub_scenarios": [r.to_dict() for r in sub_results],
    }


def _render_sub_scenarios(rows: Sequence[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    by_sub: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_sub.setdefault(row["sub_scenario"], []).append(row)
    for sub, sub_rows in by_sub.items():
        lines.append(f"## Sub-scenario: `{sub}`")
        lines.append("")
        lines.append("| Stack | Authority | Hardfork | P-256 Backend | Steps (gas) | Metrics |")
        lines.append("|---|---|---|---|---|---|")
        for r in sub_rows:
            steps = "<br>".join(
                f"`{s['label']}` {s['gas_used']:,}{'' if s['succeeded'] else ' (op failed)'}" for s in r["steps"]
            )
            metrics = "<br>".join(f"`{k}` {v:,}" for k, v in r["metrics"].items())
            lines.append(
                f"| {r['stack_name']} | {r['authority_model']} | `{r['hardfork']}` | {r['p256_backend']} | "
                f"{steps} | {metrics} |"
            )
        lines.append("")
    return lines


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
    lines.extend(_render_sub_scenarios(report.get("sub_scenarios", [])))
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run E8 live two-chain untouched-network comparative fixtures.")
    parser.add_argument("--cache-dir", type=Path, required=True, help="Out-of-tree E8 upstream cache directory.")
    parser.add_argument("--glaux-out", type=Path, required=True, help="Compiled Glaux Foundry out/ directory.")
    parser.add_argument(
        "--scenarios", type=str, default=None, help="Comma-separated subset of scenarios ('none' for none)."
    )
    parser.add_argument("--stacks", type=str, default=None, help="Comma-separated subset of stacks.")
    parser.add_argument(
        "--sub-scenarios",
        type=str,
        default=None,
        help=f"Comma-separated subset of {list(ALL_SUB_SCENARIOS)} ('none' for none).",
    )
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write full JSON report.")
    parser.add_argument("--md-out", type=Path, default=None, help="Optional path to write Markdown summary.")
    return parser


def _parse_list(raw: str | None, default: Sequence[str], label: str) -> list[str]:
    """Parse a comma-separated selection: unset means ``default`` and ``none`` means an explicit empty selection.

    A blank value (``""``, ``" , "``) is refused rather than read as ``none``, so a typo cannot silently drop work.
    """
    if raw is None:
        return list(default)
    if raw.strip() == "none":
        return []
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts:
        raise ValueError(f"Invalid {label}: empty (use 'none' to select none)")
    return parts


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        report = run_all_fixtures(
            cache_dir=args.cache_dir,
            glaux_out_dir=args.glaux_out,
            scenarios=_parse_list(args.scenarios, ALL_SCENARIOS, "scenarios"),
            stacks=_parse_list(args.stacks, ALL_STACKS, "stacks"),
            sub_scenarios=_parse_list(args.sub_scenarios, ALL_SUB_SCENARIOS, "sub-scenarios"),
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
