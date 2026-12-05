"""Safe Smart Account v1.5.0 live two-chain comparative adapter for E8."""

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
    eth_call_revert_data,
    send_tx,
    two_chain_world,
)

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
SENTINEL_OWNERS = "0x0000000000000000000000000000000000000001"
SALT_NONCE = 42


def _selector(sig: str) -> bytes:
    return keccak(text=sig)[:4]


SEL_SETUP = _selector("setup(address[],uint256,address,bytes,address,address,uint256,address)")
SEL_CREATE_PROXY = _selector("createProxyWithNonce(address,bytes,uint256)")
SEL_GET_TX_HASH = _selector(
    "getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)"
)
SEL_EXEC_TX = _selector("execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)")
SEL_SWAP_OWNER = _selector("swapOwner(address,address,address)")
SEL_GET_OWNERS = _selector("getOwners()")


def _deploy_safe_infra(chain: AnvilChain, artifacts: dict[str, dict[str, Any]]) -> tuple[str, str]:
    rc_singleton = send_tx(chain, to=None, data=artifacts["singleton"]["creation_bytecode"], sender=chain.deployer)
    assert rc_singleton.status == 1 and rc_singleton.contract_address is not None
    rc_factory = send_tx(chain, to=None, data=artifacts["factory"]["creation_bytecode"], sender=chain.deployer)
    assert rc_factory.status == 1 and rc_factory.contract_address is not None
    return rc_singleton.contract_address, rc_factory.contract_address


def _encode_setup(owners: list[str], threshold: int) -> bytes:
    return SEL_SETUP + eth_abi.encode(
        ["address[]", "uint256", "address", "bytes", "address", "address", "uint256", "address"],
        [owners, threshold, ZERO_ADDRESS, b"", ZERO_ADDRESS, ZERO_ADDRESS, 0, ZERO_ADDRESS],
    )


def _deploy_proxy(chain: AnvilChain, factory: str, singleton: str, setup_data: bytes) -> tuple[str, Any]:
    calldata = SEL_CREATE_PROXY + eth_abi.encode(["address", "bytes", "uint256"], [singleton, setup_data, SALT_NONCE])
    raw_ret = bytes(chain.web3.eth.call({"to": factory, "data": "0x" + calldata.hex(), "from": chain.funder}))
    (predicted_proxy,) = eth_abi.decode(["address"], raw_ret)
    rc = send_tx(chain, to=factory, data=calldata)
    assert rc.status == 1
    return to_checksum_address(predicted_proxy), rc


def _sign_safe_tx(
    chain: AnvilChain,
    safe_addr: str,
    *,
    to: str,
    value: int,
    data: bytes,
    nonce: int,
    signer_labels: list[str],
) -> tuple[bytes, bytes]:
    hash_call = SEL_GET_TX_HASH + eth_abi.encode(
        ["address", "uint256", "bytes", "uint8", "uint256", "uint256", "uint256", "address", "address", "uint256"],
        [to, value, data, 0, 0, 0, 0, ZERO_ADDRESS, ZERO_ADDRESS, nonce],
    )
    tx_hash = bytes(chain.web3.eth.call({"to": safe_addr, "data": "0x" + hash_call.hex()}))
    assert len(tx_hash) == 32

    # Safe requires signatures sorted in strictly ascending order of owner address.
    ordered = sorted(signer_labels, key=lambda lbl: int(KEY_ADDRESSES[lbl], 16))
    packed_sigs = bytearray()
    for lbl in ordered:
        sig = Account._sign_hash(tx_hash, KEY_BYTES[lbl])  # noqa: SLF001
        packed_sigs.extend(sig.r.to_bytes(32, "big"))
        packed_sigs.extend(sig.s.to_bytes(32, "big"))
        packed_sigs.append(sig.v)

    exec_calldata = SEL_EXEC_TX + eth_abi.encode(
        ["address", "uint256", "bytes", "uint8", "uint256", "uint256", "uint256", "address", "address", "bytes"],
        [to, value, data, 0, 0, 0, 0, ZERO_ADDRESS, ZERO_ADDRESS, bytes(packed_sigs)],
    )
    return exec_calldata, bytes(packed_sigs)


def _get_owners(chain: AnvilChain, safe_addr: str) -> list[str]:
    raw = bytes(chain.web3.eth.call({"to": safe_addr, "data": "0x" + SEL_GET_OWNERS.hex()}))
    (owners,) = eth_abi.decode(["address[]"], raw)
    return [to_checksum_address(o) for o in owners]


def _prev_owner(owners: list[str], target: str) -> str:
    idx = owners.index(target)
    return SENTINEL_OWNERS if idx == 0 else owners[idx - 1]


def run_safe_scenario(
    scenario: str,
    *,
    safe_artifacts: dict[str, dict[str, Any]],
    anvil_bin: str | None = None,
) -> StackScenarioResult:
    """Execute Scenario 1 or Scenario 2 live on Safe v1.5.0 across two Anvil chains."""
    if scenario not in {"three_key_sequential_retirement", "four_key_simultaneous_ab_loss"}:
        raise ValueError(f"Unsupported E8 scenario: {scenario!r}")

    with two_chain_world(anvil_bin=anvil_bin) as (chain_a, chain_b):
        singleton_a, factory_a = _deploy_safe_infra(chain_a, safe_artifacts)
        singleton_b, factory_b = _deploy_safe_infra(chain_b, safe_artifacts)
        assert (singleton_a, factory_a) == (singleton_b, factory_b)

        if scenario == "three_key_sequential_retirement":
            birth_labels = ["A", "B", "C"]
            authority = "2-of-3 (base Safe v1.5.0, no custom module)"
        else:
            birth_labels = ["A", "B", "C", "D"]
            authority = "2-of-4 (base Safe v1.5.0, no custom module)"

        birth_owners = [KEY_ADDRESSES[lbl] for lbl in birth_labels]
        setup_data = _encode_setup(birth_owners, threshold=2)
        steps: list[StepMeasurement] = []

        # Deploy proxy on Chain A and verify counterfactual address.
        safe_a, rc_deploy_a = _deploy_proxy(chain_a, factory_a, singleton_a, setup_data)
        steps.append(
            StepMeasurement(
                label="chain_a_deploy",
                chain="chain_a",
                tx_count=1,
                gas_used=rc_deploy_a.gas_used,
                calldata_bytes=rc_deploy_a.calldata_bytes,
                succeeded=True,
                detail="SafeProxyFactory.createProxyWithNonce",
            )
        )

        # Fund Chain A and pre-fund untouched Chain B (zero code on Chain B).
        assert send_tx(chain_a, to=safe_a, data=b"", value=FUND_CHAIN_A_WEI).status == 1
        assert send_tx(chain_b, to=safe_a, data=b"", value=PREFUND_CHAIN_B_WEI).status == 1
        assert bytes(chain_b.web3.eth.get_code(safe_a)) == b""

        # Chain A normal spend 0.25 ETH signed by A+B (nonce 0).
        spend_a_cd, _ = _sign_safe_tx(
            chain_a, safe_a, to=RECIPIENT_A, value=SPEND_CHAIN_A_WEI, data=b"", nonce=0, signer_labels=["A", "B"]
        )
        rc_a_spend = send_tx(chain_a, to=safe_a, data=spend_a_cd)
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
                detail="Safe.execTransaction 0.25 ETH (A+B)",
            )
        )

        # Chain A rotations (nonce 1 and nonce 2).
        if scenario == "three_key_sequential_retirement":
            owners_now = _get_owners(chain_a, safe_a)
            swap1_inner = SEL_SWAP_OWNER + eth_abi.encode(
                ["address", "address", "address"],
                [_prev_owner(owners_now, KEY_ADDRESSES["A"]), KEY_ADDRESSES["A"], KEY_ADDRESSES["D"]],
            )
            swap1_a_cd, _ = _sign_safe_tx(
                chain_a, safe_a, to=safe_a, value=0, data=swap1_inner, nonce=1, signer_labels=["B", "C"]
            )
            rc_rot1 = send_tx(chain_a, to=safe_a, data=swap1_a_cd)
            assert rc_rot1.status == 1
            steps.append(
                StepMeasurement(
                    label="chain_a_rotation_1",
                    chain="chain_a",
                    tx_count=1,
                    gas_used=rc_rot1.gas_used,
                    calldata_bytes=rc_rot1.calldata_bytes,
                    succeeded=True,
                    detail="Safe.swapOwner(A -> D) signed by B+C on Chain A",
                )
            )

            owners_now = _get_owners(chain_a, safe_a)
            swap2_inner = SEL_SWAP_OWNER + eth_abi.encode(
                ["address", "address", "address"],
                [_prev_owner(owners_now, KEY_ADDRESSES["B"]), KEY_ADDRESSES["B"], KEY_ADDRESSES["E"]],
            )
            swap2_a_cd, _ = _sign_safe_tx(
                chain_a, safe_a, to=safe_a, value=0, data=swap2_inner, nonce=2, signer_labels=["C", "D"]
            )
            rc_rot2 = send_tx(chain_a, to=safe_a, data=swap2_a_cd)
            assert rc_rot2.status == 1
            steps.append(
                StepMeasurement(
                    label="chain_a_rotation_2",
                    chain="chain_a",
                    tx_count=1,
                    gas_used=rc_rot2.gas_used,
                    calldata_bytes=rc_rot2.calldata_bytes,
                    succeeded=True,
                    detail="Safe.swapOwner(B -> E) signed by C+D on Chain A",
                )
            )
        else:
            # Scenario 2: A+B lost simultaneously; C+D swap A -> E and B -> F on Chain A.
            owners_now = _get_owners(chain_a, safe_a)
            swap1_inner = SEL_SWAP_OWNER + eth_abi.encode(
                ["address", "address", "address"],
                [_prev_owner(owners_now, KEY_ADDRESSES["A"]), KEY_ADDRESSES["A"], KEY_ADDRESSES["E"]],
            )
            swap1_a_cd, _ = _sign_safe_tx(
                chain_a, safe_a, to=safe_a, value=0, data=swap1_inner, nonce=1, signer_labels=["C", "D"]
            )
            rc_rot1 = send_tx(chain_a, to=safe_a, data=swap1_a_cd)
            assert rc_rot1.status == 1
            steps.append(
                StepMeasurement(
                    label="chain_a_rotation_1",
                    chain="chain_a",
                    tx_count=1,
                    gas_used=rc_rot1.gas_used,
                    calldata_bytes=rc_rot1.calldata_bytes,
                    succeeded=True,
                    detail="Safe.swapOwner(A -> E) signed by C+D on Chain A",
                )
            )

            owners_now = _get_owners(chain_a, safe_a)
            swap2_inner = SEL_SWAP_OWNER + eth_abi.encode(
                ["address", "address", "address"],
                [_prev_owner(owners_now, KEY_ADDRESSES["B"]), KEY_ADDRESSES["B"], KEY_ADDRESSES["F"]],
            )
            swap2_a_cd, _ = _sign_safe_tx(
                chain_a, safe_a, to=safe_a, value=0, data=swap2_inner, nonce=2, signer_labels=["C", "D"]
            )
            rc_rot2 = send_tx(chain_a, to=safe_a, data=swap2_a_cd)
            assert rc_rot2.status == 1
            steps.append(
                StepMeasurement(
                    label="chain_a_rotation_2",
                    chain="chain_a",
                    tx_count=1,
                    gas_used=rc_rot2.gas_used,
                    calldata_bytes=rc_rot2.calldata_bytes,
                    succeeded=True,
                    detail="Safe.swapOwner(B -> F) signed by C+D on Chain A",
                )
            )

        # Deploy identical counterfactual Safe proxy on untouched Chain B (still at initial birth owners!).
        safe_b, rc_deploy_b = _deploy_proxy(chain_b, factory_b, singleton_b, setup_data)
        assert safe_b == safe_a
        assert _get_owners(chain_b, safe_b) == birth_owners
        steps.append(
            StepMeasurement(
                label="chain_b_deploy",
                chain="chain_b",
                tx_count=1,
                gas_used=rc_deploy_b.gas_used,
                calldata_bytes=rc_deploy_b.calldata_bytes,
                succeeded=True,
                detail="SafeProxyFactory.createProxyWithNonce deploys birth owners on Chain B",
            )
        )

        rot1_labels = ["B", "C"] if scenario == "three_key_sequential_retirement" else ["C", "D"]

        # (1) Literal replay: the exact calldata Chain A executed for rotation 1 (signed at Chain A nonce 1).
        #     It differs from Chain B's context in BOTH chainId and nonce (Chain B Safe nonce is 0).
        replay_rev_raw = eth_call_revert_data(chain_b, to=safe_b, data=swap1_a_cd)
        replay_reason = decode_revert_reason(replay_rev_raw)
        assert replay_reason == "GS026", f"Expected GS026 on literal Safe cross-chain replay, got {replay_reason!r}"

        # (2) Isolate chainId: same payload and signers under Chain A's domain but at Chain B's current nonce 0,
        #     so the ONLY difference from a valid Chain B signature is chainid() in domainSeparator.
        swap1_a_nonce0_cd, _ = _sign_safe_tx(
            chain_a, safe_a, to=safe_a, value=0, data=swap1_inner, nonce=0, signer_labels=rot1_labels
        )
        isolated_reason = decode_revert_reason(eth_call_revert_data(chain_b, to=safe_b, data=swap1_a_nonce0_cd))
        assert isolated_reason == "GS026", f"Expected GS026 with nonce isolated, got {isolated_reason!r}"

        # (3) Positive control: identical payload/signers/nonce under Chain B's domain is accepted (eth_call only),
        #     proving the GS026 above is caused by the chainId binding and not by encoding, ordering, or prevOwner.
        swap1_b_control_cd, _ = _sign_safe_tx(
            chain_b, safe_b, to=safe_b, value=0, data=swap1_inner, nonce=0, signer_labels=rot1_labels
        )
        control_rev = eth_call_revert_data(chain_b, to=safe_b, data=swap1_b_control_cd)
        assert control_rev is None, f"Chain B control reverted: {decode_revert_reason(control_rev)}"

        steps.append(
            StepMeasurement(
                label="chain_b_replay_chain_a_swap_attempt",
                chain="chain_b",
                tx_count=0,
                gas_used=0,
                calldata_bytes=len(swap1_a_cd),
                succeeded=False,
                detail=(
                    f"Literal replay of Chain A swapOwner calldata (nonce 1) reverts with {replay_reason}; "
                    f"Chain A-domain re-sign at nonce 0 also reverts ({isolated_reason}); "
                    "Chain B-domain control accepted (chainId bound in domainSeparator)"
                ),
            )
        )

        # Before any Chain B sync, the retired birth pair A+B is still a valid quorum on Chain B (eth_call only).
        ab_probe_cd, _ = _sign_safe_tx(
            chain_b, safe_b, to=RECIPIENT_B, value=1, data=b"", nonce=0, signer_labels=["A", "B"]
        )
        ab_probe_rev = eth_call_revert_data(chain_b, to=safe_b, data=ab_probe_cd)
        assert ab_probe_rev is None, f"pre-sync A+B probe reverted: {decode_revert_reason(ab_probe_rev)}"

        if scenario == "three_key_sequential_retirement":
            # Only C survives from birth owners [A, B, C] with threshold 2: cannot sign a fresh Chain B swap or spend.
            single_c_cd, _ = _sign_safe_tx(
                chain_b, safe_b, to=RECIPIENT_B, value=SPEND_CHAIN_B_WEI, data=b"", nonce=0, signer_labels=["C"]
            )
            single_c_rev = decode_revert_reason(eth_call_revert_data(chain_b, to=safe_b, data=single_c_cd))
            assert single_c_rev == "GS020"
            bal_b = int(chain_b.web3.eth.get_balance(RECIPIENT_B))
            assert bal_b == 0
            assert chain_b.web3.eth.get_balance(safe_b) == PREFUND_CHAIN_B_WEI
            return StackScenarioResult(
                stack="safe",
                stack_name="Safe Smart Account (v1.5.0)",
                scenario=scenario,
                authority_model=authority,
                counterfactual_address=safe_a,
                same_address_both_chains=True,
                chain_a_spend_ok=True,
                chain_b_recovered=False,
                chain_b_recovery_mode="locked_below_threshold",
                chain_b_recipient_balance_wei=bal_b,
                retired_keys_rejected_on_b=False,
                chain_a_replay_revert_reason=replay_reason,
                chain_a_log_reconstructible=False,
                mandatory_offchain_archive_bytes=0,
                portable_artifact_bytes=0,
                offchain_artifact_note=(
                    "No chain-agnostic rotation artifact exists in base Safe v1.5.0; "
                    "Chain A swapOwner signatures are bound to Chain A's chainId."
                ),
                chain_b_deploy_and_recovery_txs=1,
                chain_b_deploy_and_recovery_gas=rc_deploy_b.gas_used,
                chain_b_deploy_and_recovery_calldata_bytes=rc_deploy_b.calldata_bytes,
                steps=steps,
                notes=[
                    f"Replaying Chain A swapOwner on Chain B reverts with {replay_reason} (literal nonce-1 calldata "
                    "and nonce-isolated Chain A-domain re-sign); the Chain B-domain control is accepted.",
                    f"Single surviving birth owner C cannot meet threshold 2 on Chain B (reverts with {single_c_rev}).",
                    "Funds (2.0 ETH) remain locked on Chain B without retired keys A or B; "
                    "retired A+B remain a valid quorum on Chain B (verified via eth_call).",
                ],
            )

        # Scenario 2 (2-of-4): (a) the pre-sync A+B probe above already showed A+B are valid on Chain B before sync;
        # (b) while both C and D remain alive, C+D CAN recover Chain B by signing two fresh Chain-B-specific swaps.
        owners_b = _get_owners(chain_b, safe_b)
        swap1_b_inner = SEL_SWAP_OWNER + eth_abi.encode(
            ["address", "address", "address"],
            [_prev_owner(owners_b, KEY_ADDRESSES["A"]), KEY_ADDRESSES["A"], KEY_ADDRESSES["E"]],
        )
        swap1_b_cd, _ = _sign_safe_tx(
            chain_b, safe_b, to=safe_b, value=0, data=swap1_b_inner, nonce=0, signer_labels=["C", "D"]
        )
        rc_b_swap1 = send_tx(chain_b, to=safe_b, data=swap1_b_cd)
        assert rc_b_swap1.status == 1

        owners_b = _get_owners(chain_b, safe_b)
        swap2_b_inner = SEL_SWAP_OWNER + eth_abi.encode(
            ["address", "address", "address"],
            [_prev_owner(owners_b, KEY_ADDRESSES["B"]), KEY_ADDRESSES["B"], KEY_ADDRESSES["F"]],
        )
        swap2_b_cd, _ = _sign_safe_tx(
            chain_b, safe_b, to=safe_b, value=0, data=swap2_b_inner, nonce=1, signer_labels=["C", "D"]
        )
        rc_b_swap2 = send_tx(chain_b, to=safe_b, data=swap2_b_cd)
        assert rc_b_swap2.status == 1

        spend_b_cd, _ = _sign_safe_tx(
            chain_b, safe_b, to=RECIPIENT_B, value=SPEND_CHAIN_B_WEI, data=b"", nonce=2, signer_labels=["E", "F"]
        )
        rc_b_spend = send_tx(chain_b, to=safe_b, data=spend_b_cd)
        assert rc_b_spend.status == 1
        bal_b = int(chain_b.web3.eth.get_balance(RECIPIENT_B))
        assert bal_b == SPEND_CHAIN_B_WEI

        # After fresh Chain B swaps, A+B are rejected on Chain B with GS026.
        ab_after_cd, _ = _sign_safe_tx(
            chain_b, safe_b, to=RECIPIENT_B, value=1, data=b"", nonce=3, signer_labels=["A", "B"]
        )
        ab_after_rev = decode_revert_reason(eth_call_revert_data(chain_b, to=safe_b, data=ab_after_cd))
        assert ab_after_rev == "GS026"

        steps.extend(
            [
                StepMeasurement(
                    label="chain_b_fresh_swap_1",
                    chain="chain_b",
                    tx_count=1,
                    gas_used=rc_b_swap1.gas_used,
                    calldata_bytes=rc_b_swap1.calldata_bytes,
                    succeeded=True,
                    detail="Fresh Chain-B-specific swapOwner(A -> E) re-signed by live C+D",
                ),
                StepMeasurement(
                    label="chain_b_fresh_swap_2",
                    chain="chain_b",
                    tx_count=1,
                    gas_used=rc_b_swap2.gas_used,
                    calldata_bytes=rc_b_swap2.calldata_bytes,
                    succeeded=True,
                    detail="Fresh Chain-B-specific swapOwner(B -> F) re-signed by live C+D",
                ),
                StepMeasurement(
                    label="chain_b_spend",
                    chain="chain_b",
                    tx_count=1,
                    gas_used=rc_b_spend.gas_used,
                    calldata_bytes=rc_b_spend.calldata_bytes,
                    succeeded=True,
                    detail="Safe.execTransaction 0.5 ETH (E+F) after fresh Chain B swaps",
                ),
            ]
        )

        total_b_gas = rc_deploy_b.gas_used + rc_b_swap1.gas_used + rc_b_swap2.gas_used + rc_b_spend.gas_used
        total_b_cd = (
            rc_deploy_b.calldata_bytes
            + rc_b_swap1.calldata_bytes
            + rc_b_swap2.calldata_bytes
            + rc_b_spend.calldata_bytes
        )
        return StackScenarioResult(
            stack="safe",
            stack_name="Safe Smart Account (v1.5.0)",
            scenario=scenario,
            authority_model=authority,
            counterfactual_address=safe_a,
            same_address_both_chains=True,
            chain_a_spend_ok=True,
            chain_b_recovered=True,
            chain_b_recovery_mode="manual_resign_by_surviving_cd_only",
            chain_b_recipient_balance_wei=bal_b,
            retired_keys_rejected_on_b=True,
            chain_a_replay_revert_reason=replay_reason,
            chain_a_log_reconstructible=False,
            mandatory_offchain_archive_bytes=0,
            portable_artifact_bytes=0,
            offchain_artifact_note=(
                "Chain A swaps cannot be replayed (revert GS026); recovery requires live C+D to re-sign "
                "fresh Chain-B-specific swapOwner transactions."
            ),
            chain_b_deploy_and_recovery_txs=4,
            chain_b_deploy_and_recovery_gas=total_b_gas,
            chain_b_deploy_and_recovery_calldata_bytes=total_b_cd,
            steps=steps,
            notes=[
                f"Chain A swapOwner replay reverts on Chain B with {replay_reason} (literal nonce-1 calldata and "
                "nonce-isolated Chain A-domain re-sign); the Chain B-domain control is accepted.",
                "Before C+D land fresh Chain B swaps, lost/compromised A+B remain valid on Chain B "
                "(verified via eth_call). This pre-sync window exists on every stack (an untouched network keeps "
                "the birth keys until history is delivered); Safe differs in that Chain A rotations cannot be "
                "replayed and must be re-signed by live owners.",
                "Recovery succeeds ONLY while both C and D remain alive to re-sign fresh Chain B transactions; "
                "if C or D is later retired before touching Chain B, funds lock (as in Scenario 1).",
                f"After C+D execute both fresh Chain B swaps, A+B are rejected with {ab_after_rev}.",
            ],
        )
