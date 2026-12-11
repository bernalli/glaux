"""Command-line interface for independent glaux recovery (`E2–E4` prototype)."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path

from . import chain, codec, crypto, descriptor, journal, signers

RpcFactory = Callable[[str], chain.RpcClient]


def _parse_hex(value: str, label: str, expected_len: int | None = None) -> bytes:
    text = value.strip()
    if text.startswith(("0x", "0X")):
        text = text[2:]
    if len(text) % 2:
        raise ValueError(f"{label} must have even hex length")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError(f"{label} is not valid hex") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"{label} must be {expected_len} bytes, got {len(raw)}")
    return raw


_DEPLOYMENT_FIELDS = ("deployer", "implementation", "entry", "p256_soft", "slh_verifier", "checks", "cold", "init_hash")


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise descriptor.DescriptorError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def _deployment_hex(raw: dict[str, object], name: str, expected_len: int) -> bytes:
    value = raw[name]
    if type(value) is not str or not value.startswith(("0x", "0X")):
        raise descriptor.DescriptorError(f"deployment.{name} must be a 0x-prefixed hex string")
    return _parse_hex(value, f"deployment.{name}", expected_len)


def _warn(message: str) -> None:
    """Print a finding that does not fail the command; stdout stays the JSON result alone."""
    print(f"warning: {message}", file=sys.stderr)


def _load_release_file(path: Path) -> descriptor.ReleaseManifest:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
    except descriptor.DescriptorError:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise descriptor.DescriptorError(f"failed loading release manifest {path}: {exc}") from exc
    return descriptor.load_release_manifest(raw)


def _release_from_args(args: argparse.Namespace) -> descriptor.ReleaseManifest | None:
    """Load the manifest of `--release-manifest`, or return `None` when the option is absent.

    An option given with an empty path fails: it names no manifest, and reading it as absent would run the command
    unpinned when the caller asked for a pin.
    """
    if args.release_manifest is None:
        return None
    if not args.release_manifest.strip():
        raise descriptor.DescriptorError("--release-manifest was given an empty path")
    return _load_release_file(Path(args.release_manifest))


def _pin_deployment(dep: descriptor.DeploymentRef, release: descriptor.ReleaseManifest | None) -> None:
    """Validate `dep`, and against the release manifest when one was given: any difference fails the command."""
    descriptor.validate_deployment(dep, release=None if release is None else release.deployment)


def _release_report(release: descriptor.ReleaseManifest | None) -> dict[str, object]:
    """Return the release fields of a command result and print the matching warnings."""
    if release is None:
        _warn(
            "no --release-manifest was given: the deployment is only self-consistent, nothing pins its addresses "
            "and code to a published release"
        )
        return {"deployment_pinned": False}
    if not release.canonical:
        _warn("the release manifest is not canonical (canonical: false): it pins a candidate deployment")
    return {"deployment_pinned": True, "release_canonical": release.canonical}


def _module_report(config: crypto.ModuleConfig | None, epoch: int | None) -> dict[str, object]:
    return {
        "module": None if config is None else "0x" + config.module.hex(),
        "module_code_hash": None if config is None else "0x" + config.module_code_hash.hex(),
        "init_policy_hash": None if config is None else "0x" + config.init_policy_hash.hex(),
        "module_epoch": epoch,
    }


def _view_report(view: chain.ChainAccountView) -> dict[str, object]:
    """Return the authenticity fields of a view for a command result and print its warnings."""
    for warning in view.warnings:
        _warn(warning)
    return {
        **_module_report(view.module_config, view.module_epoch),
        "curve_view_authenticated": view.curve_view_authenticated,
        "indirect_publications": view.indirect_publications,
        "unauthenticated_configured_logs": view.unauthenticated_configured_logs,
        "warnings": list(view.warnings),
    }


def _load_deployment_file(
    path: Path, release: descriptor.ReleaseManifest | None = None
) -> descriptor.DeploymentRef:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
    except descriptor.DescriptorError:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise descriptor.DescriptorError(f"failed loading deployment JSON {path}: {exc}") from exc
    if type(raw) is not dict:
        raise descriptor.DescriptorError("deployment JSON must be an object")
    missing = [k for k in _DEPLOYMENT_FIELDS if k not in raw]
    if missing:
        raise descriptor.DescriptorError(f"deployment JSON missing fields: {missing}")
    unknown = sorted(set(raw) - set(_DEPLOYMENT_FIELDS))
    if unknown:
        raise descriptor.DescriptorError(f"deployment JSON contains unknown fields: {unknown}")
    dep = descriptor.DeploymentRef(
        deployer=_deployment_hex(raw, "deployer", crypto.ADDRESS_LEN),
        implementation=_deployment_hex(raw, "implementation", crypto.ADDRESS_LEN),
        entry=_deployment_hex(raw, "entry", crypto.ADDRESS_LEN),
        p256_soft=_deployment_hex(raw, "p256_soft", crypto.ADDRESS_LEN),
        slh_verifier=_deployment_hex(raw, "slh_verifier", crypto.ADDRESS_LEN),
        checks=_deployment_hex(raw, "checks", crypto.ADDRESS_LEN),
        cold=_deployment_hex(raw, "cold", crypto.ADDRESS_LEN),
        init_hash=_deployment_hex(raw, "init_hash", crypto.WORD_LEN),
    )
    _pin_deployment(dep, release)
    return dep


def _load_descriptor_file(path: Path) -> descriptor.RecoveryDescriptor:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise descriptor.DescriptorError(f"failed reading descriptor {path}: {exc}") from exc
    return descriptor.load_descriptor_json(text)


def _signer_from_env(kind: int, env_var: str, *, rp_id: str = "glaux.local") -> signers.CurveSigner:
    secret = os.environ.get(env_var)
    if not secret:
        raise signers.SignerError(f"environment variable {env_var!r} is unset or empty")
    return signers.signer_from_secret_hex(kind, secret, rp_id=rp_id)


def _emit_json(payload: dict[str, object]) -> None:
    print(json.dumps(payload, indent=2))


def _cmd_validate_descriptor(args: argparse.Namespace) -> int:
    release = _release_from_args(args)
    desc = _load_descriptor_file(Path(args.descriptor))
    _pin_deployment(desc.deployment, release)
    derived = descriptor.validate_descriptor(desc)
    _emit_json(
        {
            "schema": desc.schema,
            "account": "0x" + derived.account.hex(),
            "n": derived.n,
            **_module_report(derived.module_config, derived.module_epoch),
            "update_nonce": derived.update_nonce,
            "pq_epoch": derived.pq_epoch,
            "commitment": "0x" + derived.commitment.hex(),
            "pq_root": "0x" + derived.pq_root.hex(),
            "updates_count": len(desc.updates),
            "snapshots_count": len(desc.snapshots),
            **_release_report(release),
        }
    )
    return 0


def _cmd_inspect(args: argparse.Namespace, rpc_factory: RpcFactory) -> int:
    if args.descriptor and (args.account or args.deployment):
        raise ValueError("inspect takes either --descriptor or --account with --deployment, not both")
    if args.accept_reorg and not args.descriptor:
        raise ValueError("--accept-reorg applies to the snapshot of a descriptor: it requires --descriptor")
    release = _release_from_args(args)
    rpc = rpc_factory(args.rpc)
    if args.descriptor:
        desc = _load_descriptor_file(Path(args.descriptor))
        _pin_deployment(desc.deployment, release)
        view = chain.reconstruct_with_descriptor(
            rpc,
            desc,
            from_block=args.from_block,
            to_block=args.to_block,
            chunk_size=args.chunk_size,
            accept_reorg=args.accept_reorg,
        )
    else:
        if not args.account or not args.deployment:
            raise ValueError("inspect requires either --descriptor or both --account and --deployment")
        account = _parse_hex(args.account, "account", crypto.ADDRESS_LEN)
        dep = _load_deployment_file(Path(args.deployment), release)
        view = chain.reconstruct_chain_state(
            rpc, account, dep, from_block=args.from_block, to_block=args.to_block, chunk_size=args.chunk_size
        )
    if release is not None:
        # The components are checked at the block the view is pinned to.
        chain.verify_release_code(rpc, release, block_number=view.block_number)
    _emit_json(
        {
            "chain_id": view.chain_id,
            "account": "0x" + view.account.hex(),
            "block_number": view.block_number,
            "deployed": view.deployed,
            "anchored": False if view.state is None else view.state.anchored,
            "spend_nonce": 0 if view.state is None else view.state.nonce,
            "update_nonce": 0 if view.state is None else view.state.update_nonce,
            "mode_pq": False if view.state is None else view.state.mode_pq,
            "needs_birth": view.needs_birth,
            "applied_updates_count": len(view.updates),
            "pending_updates_count": len(view.pending_updates),
            "reconstructed_from_descriptor": view.reconstructed_from_descriptor,
            **_view_report(view),
            **_release_report(release),
        }
    )
    return 0


def _cmd_export_descriptor(args: argparse.Namespace, rpc_factory: RpcFactory) -> int:
    release = _release_from_args(args)
    rpc = rpc_factory(args.rpc)
    account = _parse_hex(args.account, "account", crypto.ADDRESS_LEN)
    dep = _load_deployment_file(Path(args.deployment), release)
    view = chain.reconstruct_chain_state(
        rpc, account, dep, from_block=args.from_block, to_block=args.to_block, chunk_size=args.chunk_size
    )
    if release is not None:
        chain.verify_release_code(rpc, release, block_number=view.block_number)
    desc = signers.export_descriptor_from_view(
        view, deployment=dep, protocol_version=args.protocol_version, allow_mode_pq=args.allow_mode_pq
    )
    out_path = Path(args.out)
    _write_descriptor_file(out_path, desc)
    _emit_json(
        {
            "written": str(out_path),
            "account": "0x" + desc.account.hex(),
            "update_nonce": len(desc.updates),
            "snapshots_count": len(desc.snapshots),
            **_view_report(view),
            **_release_report(release),
        }
    )
    return 0


def _write_descriptor_file(out_path: Path, desc: descriptor.RecoveryDescriptor) -> None:
    data = descriptor.dump_descriptor_json(desc)
    tmp_path: Path | None = None
    try:
        try:
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=out_path.parent, prefix=f".{out_path.name}.", suffix=".tmp", delete=False
            ) as handle:
                tmp_path = Path(handle.name)
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, out_path)
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
    except OSError as exc:
        raise descriptor.DescriptorError(f"failed writing descriptor {out_path}: {exc}") from exc


def _slot_hash_metrics_json(metrics: chain.SlotHashDiscoveryMetrics) -> dict[str, object]:
    return {
        "from_block": metrics.from_block,
        "to_block": metrics.to_block,
        "blocks_scanned": metrics.blocks_scanned,
        "rpc_chunks": metrics.rpc_chunks,
        "total_discover_logs": metrics.total_discover_logs,
        "unique_emitters": metrics.unique_emitters,
        "valid_clones": metrics.valid_clones,
        "rejected_non_clones": metrics.rejected_non_clones,
        "rejected_malformed_logs": metrics.rejected_malformed_logs,
        "rejected_unverified_clones": metrics.rejected_unverified_clones,
        "matched_accounts": metrics.matched_accounts,
    }


def _discover_by_slot_hash(
    args: argparse.Namespace,
    rpc: chain.RpcClient,
    dep: descriptor.DeploymentRef,
    slot_hashes: Sequence[bytes],
    release: descriptor.ReleaseManifest | None,
) -> int:
    """Run one authenticated `Discover(slotHash)` lookup per requested slot hash and aggregate by account."""
    if args.min_matching_keys <= 0:
        raise ValueError(f"min_matching_keys must be >= 1, got {args.min_matching_keys}")
    wanted = list(dict.fromkeys(slot_hashes))
    # Every lookup authenticates its emitters at the same fixed block (Specification §7.9).
    to_block = rpc.latest_block()[0] if args.to_block is None else args.to_block
    results = [
        chain.discover_accounts_by_slot_hash(
            rpc, dep, slot_hash, from_block=args.from_block, to_block=to_block, chunk_size=args.chunk_size
        )
        for slot_hash in wanted
    ]
    if release is not None:
        chain.verify_release_code(rpc, release, block_number=to_block)

    logs_by_account: dict[bytes, list[chain.SlotHashCandidate]] = {}
    for res in results:
        for cand in res.candidates:
            logs_by_account.setdefault(cand.account, []).append(cand)
    matched: list[tuple[bytes, set[bytes], list[chain.SlotHashCandidate]]] = []
    for account, logs in logs_by_account.items():
        held = {cand.slot_hash for cand in logs}
        if len(held) >= args.min_matching_keys:
            matched.append((account, held, sorted(logs, key=lambda cand: (cand.block_number, cand.log_index))))
    matched.sort(key=lambda item: (item[2][0].block_number, item[2][0].log_index, item[0]))

    _emit_json(
        {
            "candidates": [
                {
                    "account": "0x" + account.hex(),
                    "matching_slot_hashes": ["0x" + slot_hash.hex() for slot_hash in wanted if slot_hash in held],
                    "discover_logs": [
                        {
                            "slot_hash": "0x" + cand.slot_hash.hex(),
                            "block_number": cand.block_number,
                            "tx_hash": "0x" + cand.tx_hash.hex(),
                            "log_index": cand.log_index,
                        }
                        for cand in logs
                    ],
                }
                for account, held, logs in matched
            ],
            "metrics": {
                "from_block": args.from_block,
                "to_block": to_block,
                "blocks_scanned": to_block - args.from_block + 1,
                "rpc_chunks": sum(res.metrics.rpc_chunks for res in results),
                "total_discover_logs": sum(res.metrics.total_discover_logs for res in results),
                "rejected_malformed_logs": sum(res.metrics.rejected_malformed_logs for res in results),
                "matched_accounts": len(matched),
            },
            "queries": [
                {"slot_hash": "0x" + slot_hash.hex(), "metrics": _slot_hash_metrics_json(res.metrics)}
                for slot_hash, res in zip(wanted, results, strict=True)
            ],
            **_release_report(release),
        }
    )
    return 0


def _cmd_discover(args: argparse.Namespace, rpc_factory: RpcFactory) -> int:
    release = _release_from_args(args)
    rpc = rpc_factory(args.rpc)
    dep = _load_deployment_file(Path(args.deployment), release)
    slot_hashes = [_parse_hex(item, "slot_hash", crypto.WORD_LEN) for item in args.slot_hash]
    if slot_hashes:
        return _discover_by_slot_hash(args, rpc, dep, slot_hashes, release)
    res = chain.discover_accounts_by_topic0(
        rpc,
        dep,
        from_block=args.from_block,
        to_block=args.to_block,
        chunk_size=args.chunk_size,
    )
    if release is not None:
        # The components are checked at the fixed block the scan authenticated its emitters at.
        chain.verify_release_code(rpc, release, block_number=res.metrics.to_block)
    _emit_json(
        {
            "candidates": [
                {
                    "account": "0x" + cand.account.hex(),
                    "n": cand.n,
                    "pq_epoch": cand.pq_epoch,
                    "is_birth_event": cand.is_birth_event,
                    "matching_slot_indices": list(cand.matching_slot_indices),
                    "block_number": cand.block_number,
                    "tx_hash": "0x" + cand.tx_hash.hex(),
                }
                for cand in res.candidates
            ],
            "metrics": {
                "from_block": res.metrics.from_block,
                "to_block": res.metrics.to_block,
                "blocks_scanned": res.metrics.blocks_scanned,
                "rpc_chunks": res.metrics.rpc_chunks,
                "total_configured_logs": res.metrics.total_configured_logs,
                "unique_emitters": res.metrics.unique_emitters,
                "valid_clones": res.metrics.valid_clones,
                "rejected_non_clones": res.metrics.rejected_non_clones,
                "rejected_malformed_logs": res.metrics.rejected_malformed_logs,
                "rejected_unverified_clones": res.metrics.rejected_unverified_clones,
                "matched_accounts": res.metrics.matched_accounts,
            },
            **_release_report(release),
        }
    )
    return 0


def _cmd_plan_exit(args: argparse.Namespace, rpc_factory: RpcFactory) -> int:
    release = _release_from_args(args)
    rpc = rpc_factory(args.rpc)
    desc = _load_descriptor_file(Path(args.descriptor))
    _pin_deployment(desc.deployment, release)
    view = chain.reconstruct_with_descriptor(
        rpc, desc, chunk_size=args.log_chunk_size, accept_reorg=args.accept_reorg
    )
    if release is not None:
        # The planned transactions go to these components: their code is checked at the block of the view.
        chain.verify_release_code(rpc, release, block_number=view.block_number)
    pending_blocks = tuple(codec.parse_update_block(u.block_bytes, 0)[0] for u in view.pending_updates)
    # The certificates this copy has not run go out between the pending updates, each where the history places it.
    pending_changes = signers.pending_pq_changes(view, desc)
    txs = signers.build_catchup_transactions(
        view,
        deployment=desc.deployment,
        updates=pending_blocks,
        spend=None,
        chunk_size=args.chunk_size,
        pq_changes=pending_changes,
    )
    _emit_json(
        {
            "chain_id": view.chain_id,
            "account": "0x" + view.account.hex(),
            "deployed": view.deployed,
            "needs_birth": view.needs_birth,
            "pending_update_nonces": [u.update_nonce for u in view.pending_updates],
            "pending_pq_epochs": [change.pq_epoch for change in pending_changes],
            "tx_count": len(txs),
            "transactions": [
                {
                    "to": "0x" + tx.to.hex(),
                    "calldata_bytes": len(tx.calldata),
                    "description": tx.description,
                }
                for tx in txs
            ],
            **_view_report(view),
            **_release_report(release),
        }
    )
    return 0


def _cmd_sign_update(args: argparse.Namespace) -> int:
    release = _release_from_args(args)
    desc = _load_descriptor_file(Path(args.descriptor))
    _pin_deployment(desc.deployment, release)
    state = descriptor.validate_descriptor(desc)
    op_code = crypto.NAME_TO_OP.get(args.op.upper())
    if op_code is None or op_code == crypto.OP_INIT_RESERVE:
        raise signers.SignerError(f"unsupported op {args.op!r}")
    new_salt = _parse_hex(args.new_salt, "new_salt", crypto.WORD_LEN)
    if op_code == crypto.OP_REMOVE and (args.new_kind is not None or args.new_key_env):
        raise signers.SignerError("REMOVE takes no candidate key: drop --new-kind and --new-key-env")

    module_config = None
    module_args = (args.module, args.module_code_hash, args.init_policy_hash)
    if op_code == crypto.OP_SET_MODULE:
        if None in module_args or args.new_kind is not None or args.new_key_env:
            raise signers.SignerError("SET_MODULE requires --module, --module-code-hash, --init-policy-hash and no key")
        module_config = crypto.ModuleConfig(
            _parse_hex(args.module, "module", 20),
            _parse_hex(args.module_code_hash, "module_code_hash", 32),
            _parse_hex(args.init_policy_hash, "init_policy_hash", 32),
        )
    elif any(value is not None for value in module_args):
        raise signers.SignerError("only SET_MODULE takes module fields")

    journal_path = _sign_journal_path(args)
    out_path = Path(args.out)
    _require_separate_output(out_path, journal_path)

    v0 = _signer_from_env(args.voter0_kind, args.voter0_env, rp_id=args.rp_id)
    v1 = _signer_from_env(args.voter1_kind, args.voter1_env, rp_id=args.rp_id)
    new_signer: signers.CurveSigner | None = None
    if op_code in (crypto.OP_REPLACE, crypto.OP_ADD):
        if args.new_kind is None or not args.new_key_env:
            raise signers.SignerError("REPLACE and ADD require --new-kind and --new-key-env")
        new_signer = _signer_from_env(args.new_kind, args.new_key_env, rp_id=args.rp_id)

    journal_status: list[str] = []

    def _journal_before_sign(intent: signers.UpdateIntent) -> None:
        # Durable before the first signature: a conflicting intent is refused here and nothing gets signed.
        journal_status.append(journal.record_intent(journal_path, intent))
        # A newly created journal can reveal a filesystem alias that had no inode at preflight.
        _require_separate_output(out_path, journal_path)

    block, next_state = signers.build_update_block(
        state,
        voter0=(args.voter0_index, v0),
        voter1=(args.voter1_index, v1),
        op=op_code,
        index=args.index,
        new_salt=new_salt,
        new_signer=new_signer,
        module_config=module_config,
        before_sign=_journal_before_sign,
    )
    if journal_status != [journal.STATUS_RECORDED] and journal_status != [journal.STATUS_ALREADY_RECORDED]:
        raise journal.JournalError("the update was signed without passing the sign journal")
    new_rec = descriptor.UpdateRecord(
        update_nonce=next_state.update_nonce,
        op=crypto.OP_NAMES[op_code],
        block_bytes=codec.encode_update_block(block),
        published_on=(),
    )
    updated_desc = dataclasses.replace(desc, updates=desc.updates + (new_rec,))
    descriptor.validate_descriptor(updated_desc)
    _write_descriptor_file(out_path, updated_desc)
    _emit_json(
        {
            "written": str(out_path),
            "account": "0x" + next_state.account.hex(),
            "update_nonce": next_state.update_nonce,
            "op": new_rec.op,
            "commitment": "0x" + next_state.commitment.hex(),
            "calldata_bytes": len(codec.encode_config_calldata(block)),
            "journal": str(journal_path),
            "journal_entry": journal_status[0],
            **_release_report(release),
        }
    )
    return 0


def _require_separate_output(out_path: Path, journal_path: Path) -> None:
    if out_path.resolve() != journal_path.resolve():
        try:
            if not out_path.samefile(journal_path):
                return
        except FileNotFoundError:
            return
    raise journal.JournalError("--out and the sign journal must refer to different files")


def _sign_journal_path(args: argparse.Namespace) -> Path:
    """Return the sign journal of `sign-update`: `--journal`, or `<descriptor stem>.sign-journal.json` beside it.

    The default sits beside the input descriptor rather than `--out`, so two runs from the same descriptor share one
    journal whatever output path each one writes.
    """
    if args.journal is not None:
        if not args.journal.strip():
            raise journal.JournalError("--journal was given an empty path")
        return Path(args.journal)
    desc_path = Path(args.descriptor)
    return desc_path.with_name(desc_path.stem + ".sign-journal.json")


_SIGN_JOURNAL_HELP = (
    "Anti-equivocation journal, written durably before any key signs. It holds one entry per (account, "
    "update_nonce): re-signing the identical update is allowed, a different update at a journaled nonce is refused. "
    "A signed update carries no chain id, so one entry covers every chain. Default: "
    "<descriptor stem>.sign-journal.json beside --descriptor. Point every signing run for an account at the same "
    "journal."
)

_RELEASE_MANIFEST_HELP = (
    "Release manifest (JSON) that pins the deployment: every address must equal the one it lists and, with --rpc, "
    "the runtime code of every component must hash to the value it lists. Without it the result reports "
    '"deployment_pinned": false.'
)
_ACCEPT_REORG_HELP = (
    "Proceed when the block of the descriptor snapshot now has another hash on this chain (a reorganization past "
    "the snapshot): the difference becomes a warning instead of an error."
)


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level recovery CLI argument parser."""
    parser = argparse.ArgumentParser(prog="glaux-recovery", description="Independent recovery CLI prototype for glaux.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate-descriptor", help="Validate a versioned non-secret Recovery Descriptor.")
    p_val.add_argument("--descriptor", required=True)
    p_val.add_argument("--release-manifest", default=None, help=_RELEASE_MANIFEST_HELP)

    p_ins = sub.add_parser("inspect", help="Inspect account state via RPC (with or without a descriptor).")
    p_ins.add_argument("--rpc", required=True)
    p_ins.add_argument("--descriptor")
    p_ins.add_argument("--account")
    p_ins.add_argument("--deployment")
    p_ins.add_argument("--from-block", type=int, default=0)
    p_ins.add_argument("--to-block", type=int, default=None)
    p_ins.add_argument("--chunk-size", type=int, default=2000)
    p_ins.add_argument("--release-manifest", default=None, help=_RELEASE_MANIFEST_HELP)
    p_ins.add_argument("--accept-reorg", action="store_true", help=_ACCEPT_REORG_HELP)

    p_exp = sub.add_parser("export-descriptor", help="Reconstruct account history from RPC and write a descriptor.")
    p_exp.add_argument("--rpc", required=True)
    p_exp.add_argument("--account", required=True)
    p_exp.add_argument("--deployment", required=True)
    p_exp.add_argument("--out", required=True)
    p_exp.add_argument("--protocol-version", default=descriptor.DEFAULT_PROTOCOL_VERSION)
    p_exp.add_argument("--from-block", type=int, default=0)
    p_exp.add_argument("--to-block", type=int, default=None)
    p_exp.add_argument("--chunk-size", type=int, default=2000)
    p_exp.add_argument("--release-manifest", default=None, help=_RELEASE_MANIFEST_HELP)
    p_exp.add_argument(
        "--allow-mode-pq",
        action="store_true",
        help=(
            "Export an account under MODE_PQ. Refused by default: module code governs such an account, so its "
            "curve view and its pqRoot are not authenticated against the active module."
        ),
    )

    p_disc = sub.add_parser(
        "discover",
        help="Find authenticated accounts holding --slot-hash keys through Discover logs, or scan Configured topic0.",
    )
    p_disc.add_argument("--rpc", required=True)
    p_disc.add_argument("--deployment", required=True)
    p_disc.add_argument("--from-block", type=int, default=0)
    p_disc.add_argument("--to-block", type=int, default=None)
    p_disc.add_argument("--chunk-size", type=int, default=2000)
    p_disc.add_argument("--slot-hash", action="append", default=[])
    p_disc.add_argument("--min-matching-keys", type=int, default=1)
    p_disc.add_argument("--release-manifest", default=None, help=_RELEASE_MANIFEST_HELP)

    p_plan = sub.add_parser("plan-exit", help="Reconcile a descriptor against a target chain and plan catch-up txs.")
    p_plan.add_argument("--rpc", required=True)
    p_plan.add_argument("--descriptor", required=True)
    p_plan.add_argument("--chunk-size", type=int, default=14)
    p_plan.add_argument("--log-chunk-size", type=int, default=2000)
    p_plan.add_argument("--release-manifest", default=None, help=_RELEASE_MANIFEST_HELP)
    p_plan.add_argument("--accept-reorg", action="store_true", help=_ACCEPT_REORG_HELP)

    p_sign = sub.add_parser("sign-update", help="Sign a classical config update using env-var keys.")
    p_sign.add_argument("--descriptor", required=True)
    p_sign.add_argument("--out", required=True)
    p_sign.add_argument("--journal", default=None, help=_SIGN_JOURNAL_HELP)
    p_sign.add_argument("--release-manifest", default=None, help=_RELEASE_MANIFEST_HELP)
    p_sign.add_argument("--op", required=True, choices=("REPLACE", "ADD", "REMOVE", "SET_MODULE"))
    p_sign.add_argument("--module")
    p_sign.add_argument("--module-code-hash")
    p_sign.add_argument("--init-policy-hash")
    p_sign.add_argument("--index", type=int, required=True)
    p_sign.add_argument("--new-salt", required=True)
    kinds = sorted(crypto.VALID_KINDS)
    p_sign.add_argument("--voter0-index", type=int, required=True)
    p_sign.add_argument("--voter0-kind", type=int, required=True, choices=kinds)
    p_sign.add_argument("--voter0-env", required=True)
    p_sign.add_argument("--voter1-index", type=int, required=True)
    p_sign.add_argument("--voter1-kind", type=int, required=True, choices=kinds)
    p_sign.add_argument("--voter1-env", required=True)
    p_sign.add_argument("--new-kind", type=int, default=None, choices=kinds)
    p_sign.add_argument("--new-key-env", default=None)
    p_sign.add_argument("--rp-id", default="glaux.local")
    return parser


def main(argv: Sequence[str] | None = None, *, rpc_factory: RpcFactory | None = None) -> int:
    """Entry point for the independent recovery CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    factory: RpcFactory = chain.Web3RpcClient.from_rpc_url if rpc_factory is None else rpc_factory
    try:
        if args.command == "validate-descriptor":
            return _cmd_validate_descriptor(args)
        if args.command == "inspect":
            return _cmd_inspect(args, factory)
        if args.command == "export-descriptor":
            return _cmd_export_descriptor(args, factory)
        if args.command == "discover":
            return _cmd_discover(args, factory)
        if args.command == "plan-exit":
            return _cmd_plan_exit(args, factory)
        if args.command == "sign-update":
            return _cmd_sign_update(args)
    except (
        descriptor.DescriptorError,
        chain.ChainError,
        codec.CodecError,
        signers.SignerError,
        ValueError,
        TypeError,
        OSError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
