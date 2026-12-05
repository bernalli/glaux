"""Glaux v0.1.1 live two-chain comparative adapter for E8."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import eth_abi
from eth_utils import keccak, to_checksum_address

from scripts.e8.anvil_world import (
    FUND_CHAIN_A_WEI,
    KEY_BYTES,
    PREFUND_CHAIN_B_WEI,
    RECIPIENT_A,
    RECIPIENT_B,
    SPEND_CHAIN_A_WEI,
    SPEND_CHAIN_B_WEI,
    AnvilChain,
    StackScenarioResult,
    StepMeasurement,
    decode_revert_reason,
    etch_code,
    etch_constructed_at,
    eth_call_revert_data,
    send_tx,
    two_chain_world,
)
from scripts.recovery import chain as recovery_chain
from scripts.recovery import codec, crypto, descriptor, signers

P256_SOFT_ADDR = bytes.fromhex("000000000000000000000000000000000000a003")
SLH_VERIFIER_ADDR = bytes.fromhex("000000000000000000000000000000000000a004")
CHECKS_ADDR = bytes.fromhex("000000000000000000000000000000000000a005")
COLD_ADDR = bytes.fromhex("000000000000000000000000000000000000a006")

NICK_RUNTIME = bytes.fromhex(
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
)

ERR_BAD_CONFIG = keccak(text="BadConfig()")[:4]
ERR_BAD_AUTH = keccak(text="BadAuth()")[:4]


def _load_hex(out_dir: Path, subdir: str, filename: str, field: str) -> bytes:
    payload = json.loads((out_dir / subdir / filename).read_text(encoding="utf-8"))
    raw = payload[field]["object"]
    return bytes.fromhex(raw[2:] if raw.startswith("0x") else raw)


def _deploy_glaux_infra(chain: AnvilChain, out_dir: Path) -> descriptor.DeploymentRef:
    etch_code(chain, crypto.NICK, NICK_RUNTIME)
    etch_code(
        chain,
        SLH_VERIFIER_ADDR,
        _load_hex(out_dir, "GlauxSlhVerifier.sol", "GlauxSlhVerifier.json", "deployedBytecode"),
    )
    etch_code(chain, P256_SOFT_ADDR, _load_hex(out_dir, "P256Verifier.sol", "P256Verifier.json", "deployedBytecode"))

    checks_init = _load_hex(out_dir, "GlauxChecks.sol", "GlauxChecks.json", "bytecode") + eth_abi.encode(
        ["address", "address"],
        [to_checksum_address(P256_SOFT_ADDR), to_checksum_address(SLH_VERIFIER_ADDR)],
    )
    etch_constructed_at(chain, CHECKS_ADDR, checks_init)

    cold_init = _load_hex(out_dir, "GlauxCold.sol", "GlauxCold.json", "bytecode") + eth_abi.encode(
        ["address", "address"],
        [to_checksum_address(P256_SOFT_ADDR), to_checksum_address(CHECKS_ADDR)],
    )
    etch_constructed_at(chain, COLD_ADDR, cold_init)

    acct_init = _load_hex(out_dir, "GlauxAccount.sol", "GlauxAccount.json", "bytecode") + eth_abi.encode(
        ["address", "address", "address"],
        [to_checksum_address(P256_SOFT_ADDR), to_checksum_address(COLD_ADDR), to_checksum_address(CHECKS_ADDR)],
    )
    rc_impl = send_tx(chain, to=None, data=acct_init, sender=chain.deployer)
    assert rc_impl.status == 1 and rc_impl.contract_address is not None
    impl_addr = bytes.fromhex(rc_impl.contract_address[2:])

    entry_init = _load_hex(out_dir, "GlauxEntry.sol", "GlauxEntry.json", "bytecode") + eth_abi.encode(
        ["address"], [to_checksum_address(impl_addr)]
    )
    rc_entry = send_tx(chain, to=None, data=entry_init, sender=chain.deployer)
    assert rc_entry.status == 1 and rc_entry.contract_address is not None
    entry_addr = bytes.fromhex(rc_entry.contract_address[2:])

    init_h = crypto.init_hash(impl_addr)
    dep = descriptor.DeploymentRef(
        deployer=crypto.NICK,
        implementation=impl_addr,
        entry=entry_addr,
        p256_soft=P256_SOFT_ADDR,
        slh_verifier=SLH_VERIFIER_ADDR,
        checks=CHECKS_ADDR,
        cold=COLD_ADDR,
        init_hash=init_h,
    )
    descriptor.validate_deployment(dep)
    return dep


def _signer(label: str) -> signers.LocalSecp256k1Signer:
    return signers.LocalSecp256k1Signer(KEY_BYTES[label], kind=crypto.KIND_SECP256K1_RAW)


def run_glaux_scenario(
    scenario: str,
    *,
    glaux_out_dir: Path,
    anvil_bin: str | None = None,
) -> StackScenarioResult:
    """Execute Scenario 1 or Scenario 2 live on Glaux v0.1.1 across two Anvil chains."""
    if scenario not in {"three_key_sequential_retirement", "four_key_simultaneous_ab_loss"}:
        raise ValueError(f"Unsupported E8 scenario: {scenario!r}")

    with two_chain_world(anvil_bin=anvil_bin) as (chain_a, chain_b):
        dep_a = _deploy_glaux_infra(chain_a, glaux_out_dir)
        dep_b = _deploy_glaux_infra(chain_b, glaux_out_dir)
        assert dep_a == dep_b
        dep = dep_a

        s_a, s_b, s_c = _signer("A"), _signer("B"), _signer("C")
        s_d, s_e, s_f = _signer("D"), _signer("E"), _signer("F")

        if scenario == "three_key_sequential_retirement":
            birth_signers = (s_a, s_b, s_c)
            authority = "2-of-3 (secp256k1 raw)"
        else:
            birth_signers = (s_a, s_b, s_c, s_d)
            authority = "2-of-4 (secp256k1 raw)"

        account, c0, birth_seg = signers.build_birth_segment(birth_signers, deployment=dep)
        account_hex = to_checksum_address(account)
        steps: list[StepMeasurement] = []

        # Fund Chain A and pre-fund untouched Chain B (zero code on Chain B).
        assert send_tx(chain_a, to=account_hex, data=b"", value=FUND_CHAIN_A_WEI).status == 1
        assert send_tx(chain_b, to=account_hex, data=b"", value=PREFUND_CHAIN_B_WEI).status == 1
        assert bytes(chain_b.web3.eth.get_code(account_hex)) == b""

        state0 = descriptor.DerivedAccountState(
            account=account,
            n=len(birth_signers),
            slot_hashes=birth_seg.opening.slot_hashes,
            pq_epoch=0,
            key_ids=birth_seg.opening.key_ids,
            pq_root=crypto.ZERO_WORD,
            salt=crypto.ZERO_WORD,
            commitment=c0,
            update_nonce=0,
        )

        # Chain A: deploy + initial spend 0.25 ETH by A+B through GlauxEntry.
        valid_until_a = int(chain_a.web3.eth.get_block("latest")["timestamp"]) + 3600
        spend_a = signers.build_spend_payload(
            state0,
            chain_id=chain_a.chain_id,
            spend_nonce=0,
            valid_until=valid_until_a,
            voter0=(0, s_a),
            voter1=(1, s_b),
            calls=(
                crypto.CallSpec(
                    to=bytes.fromhex(RECIPIENT_A[2:]), value=SPEND_CHAIN_A_WEI, min_call_gas=30_000, data=b""
                ),
            ),
        )
        entry_birth_spend = codec.encode_entry_payload(
            codec.EntryPayload(c=c0, birth=birth_seg, account_calldata=codec.encode_spend_calldata(spend_a))
        )
        rc_a_spend = send_tx(chain_a, to=dep.entry, data=entry_birth_spend)
        assert rc_a_spend.status == 1
        assert chain_a.web3.eth.get_balance(RECIPIENT_A) == SPEND_CHAIN_A_WEI
        steps.append(
            StepMeasurement(
                label="chain_a_deploy_and_spend",
                chain="chain_a",
                tx_count=1,
                gas_used=rc_a_spend.gas_used,
                calldata_bytes=rc_a_spend.calldata_bytes,
                succeeded=True,
                detail="GlauxEntry atomic deploy + spend 0.25 ETH (A+B)",
            )
        )

        # Chain A rotations (chain-agnostic UpdateBlocks).
        if scenario == "three_key_sequential_retirement":
            # Rotation 1: B+C replace slot 0 (A -> D)
            block1, state1 = signers.build_update_block(
                state0,
                voter0=(1, s_b),
                voter1=(2, s_c),
                op=crypto.OP_REPLACE,
                index=0,
                new_salt=bytes.fromhex("a1" * 32),
                new_signer=s_d,
            )
            # Rotation 2: C+D replace slot 1 (B -> E)
            block2, state2 = signers.build_update_block(
                state1,
                voter0=(0, s_d),
                voter1=(2, s_c),
                op=crypto.OP_REPLACE,
                index=1,
                new_salt=bytes.fromhex("b2" * 32),
                new_signer=s_e,
            )
            spend_b_voters = ((0, s_d), (1, s_e))
            retired_pair_desc = "A+B"
        else:
            # Scenario 2: A+B lost simultaneously; C+D replace slot 0 (A -> E) and slot 1 (B -> F).
            block1, state1 = signers.build_update_block(
                state0,
                voter0=(2, s_c),
                voter1=(3, s_d),
                op=crypto.OP_REPLACE,
                index=0,
                new_salt=bytes.fromhex("a1" * 32),
                new_signer=s_e,
            )
            block2, state2 = signers.build_update_block(
                state1,
                voter0=(2, s_c),
                voter1=(3, s_d),
                op=crypto.OP_REPLACE,
                index=1,
                new_salt=bytes.fromhex("b2" * 32),
                new_signer=s_f,
            )
            spend_b_voters = ((0, s_e), (1, s_f))
            retired_pair_desc = "A+B"

        rc_rot1 = send_tx(chain_a, to=account, data=codec.encode_config_calldata(block1))
        assert rc_rot1.status == 1
        steps.append(
            StepMeasurement(
                label="chain_a_rotation_1",
                chain="chain_a",
                tx_count=1,
                gas_used=rc_rot1.gas_used,
                calldata_bytes=rc_rot1.calldata_bytes,
                succeeded=True,
                detail="GlauxAccount.update (updateNonce=1)",
            )
        )
        rc_rot2 = send_tx(chain_a, to=account, data=codec.encode_config_calldata(block2))
        assert rc_rot2.status == 1
        steps.append(
            StepMeasurement(
                label="chain_a_rotation_2",
                chain="chain_a",
                tx_count=1,
                gas_used=rc_rot2.gas_used,
                calldata_bytes=rc_rot2.calldata_bytes,
                succeeded=True,
                detail="GlauxAccount.update (updateNonce=2)",
            )
        )

        # Reconstruct portable history from Chain A public logs + tx inputs (zero private off-chain archive required).
        rpc_a = recovery_chain.Web3RpcClient(chain_a.web3)
        view_a = recovery_chain.reconstruct_chain_state(rpc_a, account, dep, from_block=0)
        portable_desc = signers.export_descriptor_from_view(view_a, deployment=dep)
        derived_a = descriptor.validate_descriptor(portable_desc)
        assert derived_a.commitment == state2.commitment
        assert len(portable_desc.updates) == 2

        u_blocks = tuple(codec.parse_update_block(u.block_bytes, 0)[0] for u in portable_desc.updates)
        desc_json_bytes = len(descriptor.dump_descriptor_json(portable_desc).encode("utf-8"))

        # Chain B recovery WITHOUT A or B: single atomic GlauxEntry tx deploys + replays both updates + spends 0.5 ETH.
        rpc_b = recovery_chain.Web3RpcClient(chain_b.web3)
        view_b = recovery_chain.reconstruct_with_descriptor(rpc_b, portable_desc)
        assert view_b.needs_birth is True
        assert [u.update_nonce for u in view_b.pending_updates] == [1, 2]

        valid_until_b = int(chain_b.web3.eth.get_block("latest")["timestamp"]) + 3600
        spend_b = signers.build_spend_payload(
            state2,
            chain_id=chain_b.chain_id,
            spend_nonce=0,
            valid_until=valid_until_b,
            voter0=spend_b_voters[0],
            voter1=spend_b_voters[1],
            calls=(
                crypto.CallSpec(
                    to=bytes.fromhex(RECIPIENT_B[2:]), value=SPEND_CHAIN_B_WEI, min_call_gas=30_000, data=b""
                ),
            ),
        )
        txs_b = signers.build_catchup_transactions(view_b, deployment=dep, updates=u_blocks, spend=spend_b)
        assert len(txs_b) == 1
        rc_b_recover = send_tx(chain_b, to=txs_b[0].to, data=txs_b[0].calldata)
        assert rc_b_recover.status == 1
        bal_b = int(chain_b.web3.eth.get_balance(RECIPIENT_B))
        assert bal_b == SPEND_CHAIN_B_WEI
        steps.append(
            StepMeasurement(
                label="chain_b_deploy_replay_and_spend",
                chain="chain_b",
                tx_count=1,
                gas_used=rc_b_recover.gas_used,
                calldata_bytes=rc_b_recover.calldata_bytes,
                succeeded=True,
                detail="Single atomic GlauxEntry tx: CREATE2 deploy + init + 2 updates + spend 0.5 ETH",
            )
        )

        # Verify retired pair A+B is rejected on Chain B (both stale opening -> BadConfig and forged sig -> BadAuth).
        probe_calls = (crypto.CallSpec(to=bytes.fromhex(RECIPIENT_B[2:]), value=1, min_call_gas=30_000, data=b""),)
        control_b = signers.build_spend_payload(
            state2,
            chain_id=chain_b.chain_id,
            spend_nonce=1,
            valid_until=valid_until_b,
            voter0=spend_b_voters[0],
            voter1=spend_b_voters[1],
            calls=probe_calls,
        )
        assert eth_call_revert_data(chain_b, to=account_hex, data=codec.encode_spend_calldata(control_b)) is None

        stale_ab = signers.build_spend_payload(
            state0,
            chain_id=chain_b.chain_id,
            spend_nonce=1,
            valid_until=valid_until_b,
            voter0=(0, s_a),
            voter1=(1, s_b),
            calls=probe_calls,
        )
        rev_stale = eth_call_revert_data(chain_b, to=account_hex, data=codec.encode_spend_calldata(stale_ab))
        assert rev_stale == ERR_BAD_CONFIG

        probe_digest = crypto.spend_digest(account, chain_b.chain_id, 1, valid_until_b, crypto.calls_hash(probe_calls))
        target_slot_hash = state2.slot_hashes[0]
        forged_sig0 = s_a.sign_digest(account, crypto.vote_digest(account, probe_digest, 0, target_slot_hash))
        forged_b = replace(control_b, sig0=forged_sig0)
        rev_forged = eth_call_revert_data(chain_b, to=account_hex, data=codec.encode_spend_calldata(forged_b))
        assert rev_forged == ERR_BAD_AUTH

        return StackScenarioResult(
            stack="glaux",
            stack_name="Glaux (v0.1.1)",
            scenario=scenario,
            authority_model=authority,
            counterfactual_address=account_hex,
            same_address_both_chains=True,
            chain_a_spend_ok=True,
            chain_b_recovered=True,
            chain_b_recovery_mode="atomic_chain_a_log_replay",
            chain_b_recipient_balance_wei=bal_b,
            retired_keys_rejected_on_b=True,
            chain_a_replay_revert_reason=None,
            chain_a_log_reconstructible=True,
            mandatory_offchain_archive_bytes=0,
            portable_artifact_bytes=desc_json_bytes,
            offchain_artifact_note=(
                f"0 B mandatory private archive: all replay data was reconstructed directly from Chain A public "
                f"GlauxConfigured logs + tx calldata (optional portable descriptor JSON is {desc_json_bytes} B)."
            ),
            chain_b_deploy_and_recovery_txs=1,
            chain_b_deploy_and_recovery_gas=rc_b_recover.gas_used,
            chain_b_deploy_and_recovery_calldata_bytes=rc_b_recover.calldata_bytes,
            steps=steps,
            notes=[
                f"Retired {retired_pair_desc} rejected on Chain B with BadConfig ({decode_revert_reason(rev_stale)}) "
                f"and BadAuth ({decode_revert_reason(rev_forged)}).",
                "Single atomic GlauxEntry transaction deploys the clone, replays both signed updates, and spends.",
            ],
        )
