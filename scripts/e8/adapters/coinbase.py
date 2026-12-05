"""Coinbase Smart Wallet v1.1.0 live two-chain comparative adapter for E8.

Deploys canonical EntryPoint v0.6 bytecode (verified via manifest SHA-256 from
upstream ``Static.sol``), ``CoinbaseSmartWallet`` implementation, and
``CoinbaseSmartWalletFactory`` on both Anvil chains, and executes real
chainless ``executeWithoutChainIdValidation`` UserOperations (nonce key 8453).
"""

from __future__ import annotations

from typing import Any

import eth_abi
from eth_account import Account
from eth_utils import keccak, to_checksum_address

from scripts.e8.anvil_world import (
    FUND_CHAIN_A_WEI,
    KEY_ADDRESSES,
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
    eth_call_revert_data,
    send_tx,
    two_chain_world,
)

REPLAYABLE_NONCE_KEY = 8453
USER_OP_TUPLE_TYPE = "(address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,bytes,bytes)"

SEL_CREATE_ACCOUNT = keccak(text="createAccount(bytes[],uint256)")[:4]
SEL_GET_ADDRESS = keccak(text="getAddress(bytes[],uint256)")[:4]
SEL_ADD_OWNER_ADDRESS = keccak(text="addOwnerAddress(address)")[:4]
SEL_REMOVE_OWNER_AT_INDEX = keccak(text="removeOwnerAtIndex(uint256,bytes)")[:4]
SEL_IS_OWNER_ADDRESS = keccak(text="isOwnerAddress(address)")[:4]
SEL_EXEC = keccak(text="execute(address,uint256,bytes)")[:4]
SEL_EXEC_WITHOUT_CHAIN_ID = keccak(text="executeWithoutChainIdValidation(bytes[])")[:4]
SEL_GET_USEROP_HASH_NO_CHAIN = keccak(text=f"getUserOpHashWithoutChainId({USER_OP_TUPLE_TYPE})")[:4]
SEL_EP_GET_USEROP_HASH = keccak(text=f"getUserOpHash({USER_OP_TUPLE_TYPE})")[:4]
SEL_EP_HANDLE_OPS = keccak(text=f"handleOps({USER_OP_TUPLE_TYPE}[],address)")[:4]


def _encode_owner_bytes(addr: str) -> bytes:
    return eth_abi.encode(["address"], [addr])


def _deploy_coinbase_infra(
    chain: AnvilChain,
    artifacts: dict[str, dict[str, Any]],
    extra_blobs: dict[str, dict[str, Any]],
) -> tuple[str, str, str]:
    ep_blob = extra_blobs["entrypoint_v06"]
    ep_addr = to_checksum_address(ep_blob["address"])
    etch_code(chain, ep_addr, ep_blob["deployed_bytecode"])

    rc_impl = send_tx(chain, to=None, data=artifacts["wallet"]["creation_bytecode"], sender=chain.deployer)
    assert rc_impl.status == 1 and rc_impl.contract_address is not None
    impl = rc_impl.contract_address

    factory_init = artifacts["factory"]["creation_bytecode"] + eth_abi.encode(["address"], [impl])
    rc_factory = send_tx(chain, to=None, data=factory_init, sender=chain.deployer)
    assert rc_factory.status == 1 and rc_factory.contract_address is not None
    return ep_addr, impl, rc_factory.contract_address


def _create_account(chain: AnvilChain, factory: str, owners: list[bytes], nonce: int = 0) -> tuple[str, Any]:
    pred_cd = SEL_GET_ADDRESS + eth_abi.encode(["bytes[]", "uint256"], [owners, nonce])
    (predicted,) = eth_abi.decode(
        ["address"], bytes(chain.web3.eth.call({"to": factory, "data": "0x" + pred_cd.hex()}))
    )
    create_cd = SEL_CREATE_ACCOUNT + eth_abi.encode(["bytes[]", "uint256"], [owners, nonce])
    rc = send_tx(chain, to=factory, data=create_cd)
    assert rc.status == 1
    return to_checksum_address(predicted), rc


def _is_owner(chain: AnvilChain, wallet: str, addr: str) -> bool:
    cd = SEL_IS_OWNER_ADDRESS + eth_abi.encode(["address"], [addr])
    (flag,) = eth_abi.decode(["bool"], bytes(chain.web3.eth.call({"to": wallet, "data": "0x" + cd.hex()})))
    return bool(flag)


def _build_signed_user_op(
    chain: AnvilChain,
    *,
    entry_point: str,
    wallet: str,
    nonce: int,
    call_data: bytes,
    signer_label: str,
    owner_index: int,
    chainless: bool,
) -> tuple[Any, ...]:
    unsigned_op = (
        wallet,
        nonce,
        b"",
        call_data,
        500_000,  # callGasLimit
        500_000,  # verificationGasLimit
        0,  # preVerificationGas
        0,  # maxFeePerGas
        0,  # maxPriorityFeePerGas
        b"",
        b"",
    )
    if chainless:
        hash_cd = SEL_GET_USEROP_HASH_NO_CHAIN + eth_abi.encode([USER_OP_TUPLE_TYPE], [unsigned_op])
        op_hash = bytes(chain.web3.eth.call({"to": wallet, "data": "0x" + hash_cd.hex()}))
    else:
        hash_cd = SEL_EP_GET_USEROP_HASH + eth_abi.encode([USER_OP_TUPLE_TYPE], [unsigned_op])
        op_hash = bytes(chain.web3.eth.call({"to": entry_point, "data": "0x" + hash_cd.hex()}))
    assert len(op_hash) == 32

    sig = Account._sign_hash(op_hash, KEY_BYTES[signer_label])  # noqa: SLF001
    sig_bytes = sig.r.to_bytes(32, "big") + sig.s.to_bytes(32, "big") + bytes([sig.v])
    wrapped_sig = eth_abi.encode(["(uint256,bytes)"], [(owner_index, sig_bytes)])
    return (*unsigned_op[:-1], wrapped_sig)


def _encode_handle_ops(ops: list[tuple[Any, ...]], beneficiary: str) -> bytes:
    return SEL_EP_HANDLE_OPS + eth_abi.encode([f"{USER_OP_TUPLE_TYPE}[]", "address"], [ops, beneficiary])


def _rotation_calldata(new_label: str, remove_index: int, remove_label: str) -> bytes:
    add_call = SEL_ADD_OWNER_ADDRESS + eth_abi.encode(["address"], [KEY_ADDRESSES[new_label]])
    rem_call = SEL_REMOVE_OWNER_AT_INDEX + eth_abi.encode(
        ["uint256", "bytes"], [remove_index, _encode_owner_bytes(KEY_ADDRESSES[remove_label])]
    )
    return SEL_EXEC_WITHOUT_CHAIN_ID + eth_abi.encode(["bytes[]"], [[add_call, rem_call]])


def run_coinbase_scenario(
    scenario: str,
    *,
    coinbase_verified: dict[str, Any],
    anvil_bin: str | None = None,
) -> StackScenarioResult:
    """Execute Scenario 1 or Scenario 2 live on Coinbase Smart Wallet v1.1.0 across two chains."""
    if scenario not in {"three_key_sequential_retirement", "four_key_simultaneous_ab_loss"}:
        raise ValueError(f"Unsupported E8 scenario: {scenario!r}")

    artifacts = coinbase_verified["artifacts"]
    extra_blobs = coinbase_verified["extra_blobs"]

    with two_chain_world(anvil_bin=anvil_bin) as (chain_a, chain_b):
        ep_a, impl_a, factory_a = _deploy_coinbase_infra(chain_a, artifacts, extra_blobs)
        ep_b, impl_b, factory_b = _deploy_coinbase_infra(chain_b, artifacts, extra_blobs)
        assert (ep_a, impl_a, factory_a) == (ep_b, impl_b, factory_b)

        if scenario == "three_key_sequential_retirement":
            birth_labels = ["A", "B", "C"]
            # B (index 1) replaces A (index 0) -> D (index 3); then C (index 2) replaces B (index 1) -> E (index 4).
            rot1 = ("B", 1, "D", 0, "A")
            rot2 = ("C", 2, "E", 1, "B")
            spend_b_signer = ("D", 3)
            authority = "1-of-3 (Coinbase MultiOwnable: fixed threshold 1, NOT 2-of-3)"
        else:
            birth_labels = ["A", "B", "C", "D"]
            # C (index 2) replaces A (index 0) -> E (index 4); D (index 3) replaces B (index 1) -> F (index 5).
            rot1 = ("C", 2, "E", 0, "A")
            rot2 = ("D", 3, "F", 1, "B")
            spend_b_signer = ("E", 4)
            authority = "1-of-4 (Coinbase MultiOwnable: fixed threshold 1, NOT 2-of-4)"

        birth_owners = [_encode_owner_bytes(KEY_ADDRESSES[lbl]) for lbl in birth_labels]
        steps: list[StepMeasurement] = []

        # Deploy proxy on Chain A.
        wallet_a, rc_deploy_a = _create_account(chain_a, factory_a, birth_owners)
        steps.append(
            StepMeasurement(
                label="chain_a_deploy",
                chain="chain_a",
                tx_count=1,
                gas_used=rc_deploy_a.gas_used,
                calldata_bytes=rc_deploy_a.calldata_bytes,
                succeeded=True,
                detail="CoinbaseSmartWalletFactory.createAccount",
            )
        )

        # Fund Chain A and pre-fund untouched Chain B (zero code on Chain B).
        assert send_tx(chain_a, to=wallet_a, data=b"", value=FUND_CHAIN_A_WEI).status == 1
        assert send_tx(chain_b, to=wallet_a, data=b"", value=PREFUND_CHAIN_B_WEI).status == 1
        assert bytes(chain_b.web3.eth.get_code(wallet_a)) == b""

        # Chain A initial spend 0.25 ETH via EntryPoint v0.6 signed by A (index 0, 1-of-n).
        spend_a_inner = SEL_EXEC + eth_abi.encode(
            ["address", "uint256", "bytes"], [RECIPIENT_A, SPEND_CHAIN_A_WEI, b""]
        )
        spend_a_op = _build_signed_user_op(
            chain_a,
            entry_point=ep_a,
            wallet=wallet_a,
            nonce=0,
            call_data=spend_a_inner,
            signer_label="A",
            owner_index=0,
            chainless=False,
        )
        rc_a_spend = send_tx(chain_a, to=ep_a, data=_encode_handle_ops([spend_a_op], chain_a.funder))
        assert rc_a_spend.status == 1
        assert chain_a.web3.eth.get_balance(RECIPIENT_A) == SPEND_CHAIN_A_WEI
        steps.append(
            StepMeasurement(
                label="chain_a_spend",
                chain="chain_a",
                tx_count=1,
                gas_used=rc_a_spend.gas_used,
                calldata_bytes=rc_a_spend.calldata_bytes,
                succeeded=True,
                detail="EntryPoint.handleOps -> execute 0.25 ETH (A, 1-of-n)",
            )
        )

        # Chain A chainless rotations (REPLAYABLE_NONCE_KEY = 8453, sequence 0 and 1).
        rot1_op = _build_signed_user_op(
            chain_a,
            entry_point=ep_a,
            wallet=wallet_a,
            nonce=(REPLAYABLE_NONCE_KEY << 64) | 0,
            call_data=_rotation_calldata(rot1[2], rot1[3], rot1[4]),
            signer_label=rot1[0],
            owner_index=rot1[1],
            chainless=True,
        )
        rc_rot1 = send_tx(chain_a, to=ep_a, data=_encode_handle_ops([rot1_op], chain_a.funder))
        assert rc_rot1.status == 1
        assert _is_owner(chain_a, wallet_a, KEY_ADDRESSES[rot1[2]]) is True
        assert _is_owner(chain_a, wallet_a, KEY_ADDRESSES[rot1[4]]) is False
        steps.append(
            StepMeasurement(
                label="chain_a_rotation_1",
                chain="chain_a",
                tx_count=1,
                gas_used=rc_rot1.gas_used,
                calldata_bytes=rc_rot1.calldata_bytes,
                succeeded=True,
                detail=f"executeWithoutChainIdValidation ({rot1[4]} -> {rot1[2]}, single signer {rot1[0]})",
            )
        )

        rot2_op = _build_signed_user_op(
            chain_a,
            entry_point=ep_a,
            wallet=wallet_a,
            nonce=(REPLAYABLE_NONCE_KEY << 64) | 1,
            call_data=_rotation_calldata(rot2[2], rot2[3], rot2[4]),
            signer_label=rot2[0],
            owner_index=rot2[1],
            chainless=True,
        )
        rc_rot2 = send_tx(chain_a, to=ep_a, data=_encode_handle_ops([rot2_op], chain_a.funder))
        assert rc_rot2.status == 1
        assert _is_owner(chain_a, wallet_a, KEY_ADDRESSES[rot2[2]]) is True
        assert _is_owner(chain_a, wallet_a, KEY_ADDRESSES[rot2[4]]) is False
        steps.append(
            StepMeasurement(
                label="chain_a_rotation_2",
                chain="chain_a",
                tx_count=1,
                gas_used=rc_rot2.gas_used,
                calldata_bytes=rc_rot2.calldata_bytes,
                succeeded=True,
                detail=f"executeWithoutChainIdValidation ({rot2[4]} -> {rot2[2]}, single signer {rot2[0]})",
            )
        )

        # Untouched Chain B recovery WITHOUT A or B:
        # 1) Deploy proxy at identical counterfactual address.
        wallet_b, rc_deploy_b = _create_account(chain_b, factory_b, birth_owners)
        assert wallet_b == wallet_a
        steps.append(
            StepMeasurement(
                label="chain_b_deploy",
                chain="chain_b",
                tx_count=1,
                gas_used=rc_deploy_b.gas_used,
                calldata_bytes=rc_deploy_b.calldata_bytes,
                succeeded=True,
                detail="CoinbaseSmartWalletFactory.createAccount on untouched Chain B",
            )
        )

        # 2) Replay the exact two chainless rotation UserOperations in one EntryPoint.handleOps batch.
        #    EntryPoint v0.6 validates all UserOps before executing any of them, so spend_b_op (signed by
        #    newly added owner D/E) cannot validate in the same batch and must follow in a separate tx.
        replay_cd = _encode_handle_ops([rot1_op, rot2_op], chain_b.funder)
        rc_b_replay = send_tx(chain_b, to=ep_b, data=replay_cd)
        assert rc_b_replay.status == 1
        assert _is_owner(chain_b, wallet_b, KEY_ADDRESSES["A"]) is False
        assert _is_owner(chain_b, wallet_b, KEY_ADDRESSES["B"]) is False
        assert _is_owner(chain_b, wallet_b, KEY_ADDRESSES[spend_b_signer[0]]) is True
        steps.append(
            StepMeasurement(
                label="chain_b_replay_rotations",
                chain="chain_b",
                tx_count=1,
                gas_used=rc_b_replay.gas_used,
                calldata_bytes=rc_b_replay.calldata_bytes,
                succeeded=True,
                detail="EntryPoint.handleOps([rot1_op, rot2_op]) replaying Chain A chainless UserOps",
            )
        )

        # 3) Spend 0.5 ETH via EntryPoint.handleOps signed by the newly added owner (1-of-n).
        spend_b_inner = SEL_EXEC + eth_abi.encode(
            ["address", "uint256", "bytes"], [RECIPIENT_B, SPEND_CHAIN_B_WEI, b""]
        )
        spend_b_op = _build_signed_user_op(
            chain_b,
            entry_point=ep_b,
            wallet=wallet_b,
            nonce=0,
            call_data=spend_b_inner,
            signer_label=spend_b_signer[0],
            owner_index=spend_b_signer[1],
            chainless=False,
        )
        rc_b_spend = send_tx(chain_b, to=ep_b, data=_encode_handle_ops([spend_b_op], chain_b.funder))
        assert rc_b_spend.status == 1
        bal_b = int(chain_b.web3.eth.get_balance(RECIPIENT_B))
        assert bal_b == SPEND_CHAIN_B_WEI
        steps.append(
            StepMeasurement(
                label="chain_b_spend",
                chain="chain_b",
                tx_count=1,
                gas_used=rc_b_spend.gas_used,
                calldata_bytes=rc_b_spend.calldata_bytes,
                succeeded=True,
                detail=f"EntryPoint.handleOps([spend_b_op({spend_b_signer[0]}, 1-of-n)])",
            )
        )

        # Verify retired owner A is rejected on Chain B (via EntryPoint FailedOp / InvalidOwnerBytesLength).
        stale_a_op = _build_signed_user_op(
            chain_b,
            entry_point=ep_b,
            wallet=wallet_b,
            nonce=1,
            call_data=SEL_EXEC + eth_abi.encode(["address", "uint256", "bytes"], [RECIPIENT_B, 1, b""]),
            signer_label="A",
            owner_index=0,
            chainless=False,
        )
        rev_a = eth_call_revert_data(chain_b, to=ep_b, data=_encode_handle_ops([stale_a_op], chain_b.funder))
        assert rev_a is not None and len(rev_a) >= 4

        replay_artifact_bytes = len(eth_abi.encode([f"{USER_OP_TUPLE_TYPE}[]"], [[rot1_op, rot2_op]]))
        total_b_gas = rc_deploy_b.gas_used + rc_b_replay.gas_used + rc_b_spend.gas_used
        total_b_cd = rc_deploy_b.calldata_bytes + rc_b_replay.calldata_bytes + rc_b_spend.calldata_bytes
        return StackScenarioResult(
            stack="coinbase",
            stack_name="Coinbase Smart Wallet (v1.1.0)",
            scenario=scenario,
            authority_model=authority,
            counterfactual_address=wallet_a,
            same_address_both_chains=True,
            chain_a_spend_ok=True,
            chain_b_recovered=True,
            chain_b_recovery_mode="chainless_userop_replay_1_of_n",
            chain_b_recipient_balance_wei=bal_b,
            retired_keys_rejected_on_b=True,
            chain_a_replay_revert_reason=None,
            chain_a_log_reconstructible=True,
            mandatory_offchain_archive_bytes=0,
            portable_artifact_bytes=replay_artifact_bytes,
            offchain_artifact_note=(
                f"Replayed two chainless UserOperations ({replay_artifact_bytes} B ABI-encoded, also present in "
                "Chain A EntryPoint.handleOps calldata) via EntryPoint v0.6; all owners act with 1-of-n authority."
            ),
            chain_b_deploy_and_recovery_txs=3,
            chain_b_deploy_and_recovery_gas=total_b_gas,
            chain_b_deploy_and_recovery_calldata_bytes=total_b_cd,
            steps=steps,
            notes=[
                "Authority model differs materially: Coinbase MultiOwnable enforces 1-of-n (threshold 1), not 2-of-n.",
                "Because any single surviving birth owner (C in Scenario 1; C or D in Scenario 2) has full unilateral "
                "authority, a single compromised key can also drain funds directly without a quorum.",
                f"Replaying both chainless rotations removes A and B on Chain B; "
                f"retired A is rejected ({decode_revert_reason(rev_a)}).",
            ],
        )
