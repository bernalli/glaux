"""Sequence v3 (wallet-contracts-v3) live two-chain comparative adapter for E8.

Operates strictly with local off-chain state (no hosted Key Machine or relayer
service), exercising real ``Factory`` + ``Stage1Module`` + ``Stage2Module``
contracts compiled out-of-tree from ``0xsequence/wallet-contracts-v3``.
"""

from __future__ import annotations

from dataclasses import dataclass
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
ZERO_BYTES32 = b"\x00" * 32

# EIP-712 constants from sequence-v3/src/modules/Payload.sol
EIP712_DOMAIN_TYPEHASH = keccak(
    text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
EIP712_DOMAIN_NAME_SEQUENCE = keccak(text="Sequence Wallet")
EIP712_DOMAIN_VERSION_SEQUENCE = keccak(text="3")
CALL_TYPEHASH = keccak(
    text=(
        "Call(address to,uint256 value,bytes data,uint256 gasLimit,"
        "bool delegateCall,bool onlyFallback,uint256 behaviorOnError)"
    )
)
CALLS_TYPEHASH = keccak(
    text=(
        "Calls(Call[] calls,uint256 space,uint256 nonce,address[] wallets)"
        "Call(address to,uint256 value,bytes data,uint256 gasLimit,"
        "bool delegateCall,bool onlyFallback,uint256 behaviorOnError)"
    )
)
CONFIG_UPDATE_TYPEHASH = keccak(text="ConfigUpdate(bytes32 imageHash,address[] wallets)")
EMPTY_WALLETS_HASH = keccak(b"")

BEHAVIOR_REVERT_ON_ERROR = 1

SEL_DEPLOY = keccak(text="deploy(address,bytes32)")[:4]
SEL_EXECUTE = keccak(text="execute(bytes,bytes)")[:4]
SEL_UPDATE_IMAGE_HASH = keccak(text="updateImageHash(bytes32)")[:4]
SEL_IMAGE_HASH = keccak(text="imageHash()")[:4]
TOPIC_IMAGE_HASH_UPDATED = keccak(text="ImageHashUpdated(bytes32)")

# Calls.InvalidSignature(Payload.Decoded _payload, bytes _signature)
_PAYLOAD_CALL_TUPLE = "(address,uint256,bytes,uint256,bool,bool,uint256)"
_PAYLOAD_DECODED_TUPLE = f"(uint8,bool,{_PAYLOAD_CALL_TUPLE}[],uint256,uint256,bytes,bytes32,bytes32,address[])"
ERR_INVALID_SIGNATURE = keccak(text=f"InvalidSignature({_PAYLOAD_DECODED_TUPLE},bytes)")[:4]


@dataclass(frozen=True)
class SeqCall:
    to: str | None  # None means self-call (address(this))
    value: int = 0
    data: bytes = b""
    gas_limit: int = 0
    delegate_call: bool = False
    only_fallback: bool = False
    behavior_on_error: int = BEHAVIOR_REVERT_ON_ERROR


@dataclass(frozen=True)
class SeqConfig:
    signers: tuple[tuple[str, int], ...]  # (key_label, weight)
    threshold: int
    checkpoint: int
    checkpointer: str = ZERO_ADDRESS


def leaf_for_signer(address_hex: str, weight: int) -> bytes:
    """Compute ``BaseSig._leafForAddressAndWeight``."""
    return keccak(b"Sequence signer:\n" + bytes.fromhex(address_hex[2:]) + weight.to_bytes(32, "big"))


def compute_image_hash(cfg: SeqConfig) -> bytes:
    """Compute Sequence v3 ``imageHash`` for a flat list of weighted signers."""
    if not cfg.signers:
        raise ValueError("Sequence config requires at least one signer")
    root = b""
    for label, weight in cfg.signers:
        node = leaf_for_signer(KEY_ADDRESSES[label], weight)
        root = keccak(root + node) if root else node
    h = keccak(root + cfg.threshold.to_bytes(32, "big"))
    h = keccak(h + cfg.checkpoint.to_bytes(32, "big"))
    h = keccak(h + int(cfg.checkpointer, 16).to_bytes(32, "big"))
    return h


def pack_calls(calls: list[SeqCall], *, space: int = 0, nonce: int = 0) -> bytes:
    """Encode calls into Sequence v3 ``Payload.fromPackedCalls`` wire format."""
    if space != 0:
        raise ValueError("E8 adapter uses space=0")
    nonce_bytes = b"" if nonce == 0 else nonce.to_bytes((nonce.bit_length() + 7) // 8, "big")
    if len(nonce_bytes) > 7:
        raise ValueError("nonce exceeds 7-byte packed width")

    global_flag = 0x01 | (len(nonce_bytes) << 1)
    out = bytearray()
    if len(calls) == 1:
        global_flag |= 0x10
        out.append(global_flag)
        out.extend(nonce_bytes)
    else:
        if len(calls) > 255:
            raise ValueError("too many calls for 1-byte count")
        out.append(global_flag)
        out.extend(nonce_bytes)
        out.append(len(calls))

    for call in calls:
        flags = (call.behavior_on_error & 0x03) << 6
        if call.to is None:
            flags |= 0x01
        if call.value:
            flags |= 0x02
        if call.data:
            flags |= 0x04
        if call.gas_limit:
            flags |= 0x08
        if call.delegate_call:
            flags |= 0x10
        if call.only_fallback:
            flags |= 0x20
        out.append(flags)
        if call.to is not None:
            out.extend(bytes.fromhex(call.to[2:]))
        if call.value:
            out.extend(call.value.to_bytes(32, "big"))
        if call.data:
            out.extend(len(call.data).to_bytes(3, "big"))
            out.extend(call.data)
        if call.gas_limit:
            out.extend(call.gas_limit.to_bytes(32, "big"))
    return bytes(out)


def _domain_separator(*, no_chain_id: bool, chain_id: int, wallet: str) -> bytes:
    return keccak(
        eth_abi.encode(
            ["bytes32", "bytes32", "bytes32", "uint256", "address"],
            [
                EIP712_DOMAIN_TYPEHASH,
                EIP712_DOMAIN_NAME_SEQUENCE,
                EIP712_DOMAIN_VERSION_SEQUENCE,
                0 if no_chain_id else chain_id,
                wallet,
            ],
        )
    )


def hash_calls_payload(
    calls: list[SeqCall],
    *,
    wallet: str,
    chain_id: int,
    space: int = 0,
    nonce: int = 0,
    no_chain_id: bool = False,
) -> bytes:
    """Compute Sequence v3 EIP-712 ``Payload.hash`` for ``KIND_TRANSACTIONS``."""
    call_hashes = []
    for c in calls:
        target = wallet if c.to is None else c.to
        call_hashes.append(
            keccak(
                eth_abi.encode(
                    ["bytes32", "address", "uint256", "bytes32", "uint256", "bool", "bool", "uint256"],
                    [
                        CALL_TYPEHASH,
                        target,
                        c.value,
                        keccak(c.data),
                        c.gas_limit,
                        c.delegate_call,
                        c.only_fallback,
                        c.behavior_on_error,
                    ],
                )
            )
        )
    struct_hash = keccak(
        eth_abi.encode(
            ["bytes32", "bytes32", "uint256", "uint256", "bytes32"],
            [CALLS_TYPEHASH, keccak(b"".join(call_hashes)), space, nonce, EMPTY_WALLETS_HASH],
        )
    )
    domain = _domain_separator(no_chain_id=no_chain_id, chain_id=chain_id, wallet=wallet)
    return keccak(b"\x19\x01" + domain + struct_hash)


def hash_config_update_payload(
    new_image_hash: bytes,
    *,
    wallet: str,
    chain_id: int = 0,
    no_chain_id: bool = True,
) -> bytes:
    """Compute Sequence v3 EIP-712 ``Payload.hash`` for ``KIND_CONFIG_UPDATE``."""
    struct_hash = keccak(
        eth_abi.encode(
            ["bytes32", "bytes32", "bytes32"],
            [CONFIG_UPDATE_TYPEHASH, new_image_hash, EMPTY_WALLETS_HASH],
        )
    )
    domain = _domain_separator(no_chain_id=no_chain_id, chain_id=chain_id, wallet=wallet)
    return keccak(b"\x19\x01" + domain + struct_hash)


def encode_single_signature(
    cfg: SeqConfig,
    *,
    op_hash: bytes,
    signing_labels: set[str],
    no_chain_id: bool,
) -> bytes:
    """Encode a Sequence v3 non-chained ``BaseSig`` signature with ERC-2098 compact sigs."""
    if cfg.threshold <= 0 or cfg.threshold > 255:
        raise ValueError("E8 adapter supports 1-byte thresholds (1..255)")
    ckpt_bytes = b"" if cfg.checkpoint == 0 else cfg.checkpoint.to_bytes((cfg.checkpoint.bit_length() + 7) // 8, "big")
    if len(ckpt_bytes) > 7:
        raise ValueError("checkpoint exceeds 7-byte width")
    sig_flag = (0x02 if no_chain_id else 0x00) | (len(ckpt_bytes) << 2)

    out = bytearray()
    out.append(sig_flag)
    out.extend(ckpt_bytes)
    out.append(cfg.threshold)

    for label, weight in cfg.signers:
        if not 1 <= weight <= 15:
            raise ValueError("E8 adapter uses inline 4-bit weights (1..15)")
        if label in signing_labels:
            sig = Account._sign_hash(op_hash, KEY_BYTES[label])  # noqa: SLF001
            y_parity = sig.v - 27
            if y_parity not in (0, 1) or sig.s >= (1 << 255):
                raise ValueError(f"Non-canonical ECDSA signature for {label}")
            y_parity_and_s = (y_parity << 255) | sig.s
            out.append(weight)  # FLAG_SIGNATURE_HASH (0x00) | weight
            out.extend(sig.r.to_bytes(32, "big"))
            out.extend(y_parity_and_s.to_bytes(32, "big"))
        else:
            out.append(0x10 | weight)  # FLAG_ADDRESS (0x01 << 4) | weight
            out.extend(bytes.fromhex(KEY_ADDRESSES[label][2:]))
    return bytes(out)


def encode_chained_signature(links_newest_first: list[bytes]) -> bytes:
    """Wrap ordered ``BaseSig`` links into a Sequence v3 chained signature (flag ``0x01``)."""
    out = bytearray([0x01])
    for link in links_newest_first:
        out.extend(len(link).to_bytes(3, "big"))
        out.extend(link)
    return bytes(out)


def _deploy_sequence_infra(chain: AnvilChain, artifacts: dict[str, dict[str, Any]]) -> tuple[str, str]:
    rc_factory = send_tx(chain, to=None, data=artifacts["factory"]["creation_bytecode"], sender=chain.deployer)
    assert rc_factory.status == 1 and rc_factory.contract_address is not None
    factory = rc_factory.contract_address

    stage1_init = artifacts["stage1"]["creation_bytecode"] + eth_abi.encode(
        ["address", "address"], [factory, ZERO_ADDRESS]
    )
    rc_stage1 = send_tx(chain, to=None, data=stage1_init, sender=chain.deployer)
    assert rc_stage1.status == 1 and rc_stage1.contract_address is not None
    return factory, rc_stage1.contract_address


def _deploy_wallet(chain: AnvilChain, factory: str, stage1: str, image_hash: bytes) -> tuple[str, Any]:
    calldata = SEL_DEPLOY + eth_abi.encode(["address", "bytes32"], [stage1, image_hash])
    raw_ret = bytes(chain.web3.eth.call({"to": factory, "data": "0x" + calldata.hex(), "from": chain.funder}))
    (predicted,) = eth_abi.decode(["address"], raw_ret)
    rc = send_tx(chain, to=factory, data=calldata)
    assert rc.status == 1
    return to_checksum_address(predicted), rc


def _encode_execute(packed_calls: bytes, signature: bytes) -> bytes:
    return SEL_EXECUTE + eth_abi.encode(["bytes", "bytes"], [packed_calls, signature])


def _update_image_hash_call(new_image_hash: bytes) -> SeqCall:
    return SeqCall(to=None, value=0, data=SEL_UPDATE_IMAGE_HASH + eth_abi.encode(["bytes32"], [new_image_hash]))


def run_sequence_scenario(
    scenario: str,
    *,
    sequence_artifacts: dict[str, dict[str, Any]],
    anvil_bin: str | None = None,
) -> StackScenarioResult:
    """Execute Scenario 1 or Scenario 2 live on Sequence v3 across two Anvil chains."""
    if scenario not in {"three_key_sequential_retirement", "four_key_simultaneous_ab_loss"}:
        raise ValueError(f"Unsupported E8 scenario: {scenario!r}")

    with two_chain_world(anvil_bin=anvil_bin) as (chain_a, chain_b):
        factory_a, stage1_a = _deploy_sequence_infra(chain_a, sequence_artifacts)
        factory_b, stage1_b = _deploy_sequence_infra(chain_b, sequence_artifacts)
        assert (factory_a, stage1_a) == (factory_b, stage1_b)

        if scenario == "three_key_sequential_retirement":
            cfg0 = SeqConfig(signers=(("A", 1), ("B", 1), ("C", 1)), threshold=2, checkpoint=0)
            cfg1 = SeqConfig(signers=(("D", 1), ("B", 1), ("C", 1)), threshold=2, checkpoint=1)
            cfg2 = SeqConfig(signers=(("D", 1), ("E", 1), ("C", 1)), threshold=2, checkpoint=2)
            rot1_signers = {"B", "C"}
            rot2_signers = {"C", "D"}
            spend_b_signers = {"D", "E"}
            authority = "2-of-3 (Sequence v3, local state / no Key Machine)"
        else:
            cfg0 = SeqConfig(signers=(("A", 1), ("B", 1), ("C", 1), ("D", 1)), threshold=2, checkpoint=0)
            cfg1 = SeqConfig(signers=(("E", 1), ("B", 1), ("C", 1), ("D", 1)), threshold=2, checkpoint=1)
            cfg2 = SeqConfig(signers=(("E", 1), ("F", 1), ("C", 1), ("D", 1)), threshold=2, checkpoint=2)
            rot1_signers = {"C", "D"}
            rot2_signers = {"C", "D"}
            spend_b_signers = {"E", "F"}
            authority = "2-of-4 (Sequence v3, local state / no Key Machine)"

        ih0 = compute_image_hash(cfg0)
        ih1 = compute_image_hash(cfg1)
        ih2 = compute_image_hash(cfg2)
        steps: list[StepMeasurement] = []

        # Deploy Stage 1 wallet on Chain A.
        wallet_a, rc_deploy_a = _deploy_wallet(chain_a, factory_a, stage1_a, ih0)
        steps.append(
            StepMeasurement(
                label="chain_a_deploy",
                chain="chain_a",
                tx_count=1,
                gas_used=rc_deploy_a.gas_used,
                calldata_bytes=rc_deploy_a.calldata_bytes,
                succeeded=True,
                detail="Factory.deploy(Stage1Module, imageHash_0)",
            )
        )

        # Fund Chain A and pre-fund untouched Chain B (zero code on Chain B).
        assert send_tx(chain_a, to=wallet_a, data=b"", value=FUND_CHAIN_A_WEI).status == 1
        assert send_tx(chain_b, to=wallet_a, data=b"", value=PREFUND_CHAIN_B_WEI).status == 1
        assert bytes(chain_b.web3.eth.get_code(wallet_a)) == b""

        # Chain A initial spend 0.25 ETH signed by A+B (nonce 0).
        spend_a_calls = [SeqCall(to=RECIPIENT_A, value=SPEND_CHAIN_A_WEI)]
        spend_a_packed = pack_calls(spend_a_calls, nonce=0)
        spend_a_hash = hash_calls_payload(spend_a_calls, wallet=wallet_a, chain_id=chain_a.chain_id, nonce=0)
        spend_a_sig = encode_single_signature(cfg0, op_hash=spend_a_hash, signing_labels={"A", "B"}, no_chain_id=False)
        rc_a_spend = send_tx(chain_a, to=wallet_a, data=_encode_execute(spend_a_packed, spend_a_sig))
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
                detail="Stage1Module.execute 0.25 ETH (A+B)",
            )
        )

        # Rotation 1 on Chain A: archive off-chain chainless ConfigUpdate(ih1) signed by rot1_signers under cfg0,
        # and update Chain A on-chain imageHash -> ih1 (transitions Chain A wallet from Stage 1 to Stage 2).
        link_c0_to_c1 = encode_single_signature(
            cfg0,
            op_hash=hash_config_update_payload(ih1, wallet=wallet_a, no_chain_id=True),
            signing_labels=rot1_signers,
            no_chain_id=True,
        )
        rot1_calls = [_update_image_hash_call(ih1)]
        rot1_packed = pack_calls(rot1_calls, nonce=1)
        rot1_hash = hash_calls_payload(rot1_calls, wallet=wallet_a, chain_id=chain_a.chain_id, nonce=1)
        rot1_sig = encode_single_signature(cfg0, op_hash=rot1_hash, signing_labels=rot1_signers, no_chain_id=False)
        rc_rot1 = send_tx(chain_a, to=wallet_a, data=_encode_execute(rot1_packed, rot1_sig))
        assert rc_rot1.status == 1
        steps.append(
            StepMeasurement(
                label="chain_a_rotation_1",
                chain="chain_a",
                tx_count=1,
                gas_used=rc_rot1.gas_used,
                calldata_bytes=rc_rot1.calldata_bytes,
                succeeded=True,
                detail="updateImageHash(imageHash_1) on Chain A + archive off-chain noChainId ConfigUpdate link",
            )
        )

        # Rotation 2 on Chain A: archive off-chain chainless ConfigUpdate(ih2) signed by rot2_signers under cfg1,
        # and update Chain A on-chain imageHash -> ih2.
        link_c1_to_c2 = encode_single_signature(
            cfg1,
            op_hash=hash_config_update_payload(ih2, wallet=wallet_a, no_chain_id=True),
            signing_labels=rot2_signers,
            no_chain_id=True,
        )
        rot2_calls = [_update_image_hash_call(ih2)]
        rot2_packed = pack_calls(rot2_calls, nonce=2)
        rot2_hash = hash_calls_payload(rot2_calls, wallet=wallet_a, chain_id=chain_a.chain_id, nonce=2)
        rot2_sig = encode_single_signature(cfg1, op_hash=rot2_hash, signing_labels=rot2_signers, no_chain_id=False)
        rc_rot2 = send_tx(chain_a, to=wallet_a, data=_encode_execute(rot2_packed, rot2_sig))
        assert rc_rot2.status == 1
        steps.append(
            StepMeasurement(
                label="chain_a_rotation_2",
                chain="chain_a",
                tx_count=1,
                gas_used=rc_rot2.gas_used,
                calldata_bytes=rc_rot2.calldata_bytes,
                succeeded=True,
                detail="updateImageHash(imageHash_2) on Chain A + archive off-chain noChainId ConfigUpdate link",
            )
        )

        # Verify Chain A ImageHashUpdated logs emit ONLY the 32-byte imageHash (not config tree or chained sigs).
        ih_logs = chain_a.web3.eth.get_logs(
            {
                "address": wallet_a,
                "topics": ["0x" + TOPIC_IMAGE_HASH_UPDATED.hex()],
                "fromBlock": 0,
                "toBlock": "latest",
            }
        )
        assert len(ih_logs) == 2
        assert all(len(bytes(log["data"])) == 32 for log in ih_logs)

        # Untouched Chain B recovery WITHOUT A or B:
        # 1) Deploy Stage 1 wallet on Chain B at exact same counterfactual address.
        wallet_b, rc_deploy_b = _deploy_wallet(chain_b, factory_b, stage1_b, ih0)
        assert wallet_b == wallet_a
        steps.append(
            StepMeasurement(
                label="chain_b_deploy",
                chain="chain_b",
                tx_count=1,
                gas_used=rc_deploy_b.gas_used,
                calldata_bytes=rc_deploy_b.calldata_bytes,
                succeeded=True,
                detail="Factory.deploy(Stage1Module, imageHash_0) on untouched Chain B",
            )
        )

        # Pre-sync window (common to every stack): before catch-up, the retired birth pair A+B under cfg0 is still
        # accepted on Chain B (eth_call only). This also proves the A+B signature encoding below is well-formed.
        probe_calls = [SeqCall(to=RECIPIENT_B, value=1)]
        presync_packed = pack_calls(probe_calls, nonce=0)
        presync_hash = hash_calls_payload(probe_calls, wallet=wallet_b, chain_id=chain_b.chain_id, nonce=0)
        presync_ab_sig = encode_single_signature(
            cfg0, op_hash=presync_hash, signing_labels={"A", "B"}, no_chain_id=False
        )
        presync_rev = eth_call_revert_data(chain_b, to=wallet_b, data=_encode_execute(presync_packed, presync_ab_sig))
        assert presync_rev is None, f"pre-sync A+B probe reverted: {decode_revert_reason(presync_rev)}"

        # 2) Execute atomic [updateImageHash(ih2), transfer 0.5 ETH to RECIPIENT_B] authorized by
        #    chained signature: [cfg2(tx on Chain B), link_c1_to_c2(noChainId), link_c0_to_c1(noChainId)].
        recover_calls = [
            _update_image_hash_call(ih2),
            SeqCall(to=RECIPIENT_B, value=SPEND_CHAIN_B_WEI),
        ]
        recover_packed = pack_calls(recover_calls, nonce=0)
        recover_hash = hash_calls_payload(recover_calls, wallet=wallet_b, chain_id=chain_b.chain_id, nonce=0)
        leaf_tx_sig = encode_single_signature(
            cfg2, op_hash=recover_hash, signing_labels=spend_b_signers, no_chain_id=False
        )
        chained_sig = encode_chained_signature([leaf_tx_sig, link_c1_to_c2, link_c0_to_c1])
        rc_b_recover = send_tx(chain_b, to=wallet_b, data=_encode_execute(recover_packed, chained_sig))
        assert rc_b_recover.status == 1
        bal_b = int(chain_b.web3.eth.get_balance(RECIPIENT_B))
        assert bal_b == SPEND_CHAIN_B_WEI

        # Confirm Chain B upgraded to Stage 2 and stored imageHash == ih2.
        live_ih_b = bytes(chain_b.web3.eth.call({"to": wallet_b, "data": "0x" + SEL_IMAGE_HASH.hex()}))
        assert live_ih_b == ih2
        steps.append(
            StepMeasurement(
                label="chain_b_chained_catchup_and_spend",
                chain="chain_b",
                tx_count=1,
                gas_used=rc_b_recover.gas_used,
                calldata_bytes=rc_b_recover.calldata_bytes,
                succeeded=True,
                detail=(
                    "execute([updateImageHash(ih2), send 0.5 ETH], chained_sig) with local archived ConfigUpdate links"
                ),
            )
        )

        # Verify retired pair A+B (under birth cfg0) is now rejected on Chain B after Stage 2 updateImageHash.
        probe_packed = pack_calls(probe_calls, nonce=1)
        probe_hash = hash_calls_payload(probe_calls, wallet=wallet_b, chain_id=chain_b.chain_id, nonce=1)
        # Positive control: the identical probe (same nonce/payload) signed by the current cfg2 quorum is accepted,
        # so the InvalidSignature below cannot come from a bad nonce, payload hash, or encoding.
        control_sig = encode_single_signature(
            cfg2, op_hash=probe_hash, signing_labels=spend_b_signers, no_chain_id=False
        )
        control_rev = eth_call_revert_data(chain_b, to=wallet_b, data=_encode_execute(probe_packed, control_sig))
        assert control_rev is None, f"cfg2 control probe reverted: {decode_revert_reason(control_rev)}"
        stale_ab_sig = encode_single_signature(cfg0, op_hash=probe_hash, signing_labels={"A", "B"}, no_chain_id=False)
        rev_ab = eth_call_revert_data(chain_b, to=wallet_b, data=_encode_execute(probe_packed, stale_ab_sig))
        assert rev_ab is not None and len(rev_ab) >= 4
        assert rev_ab[:4] == ERR_INVALID_SIGNATURE

        archived_bytes = len(link_c0_to_c1) + len(link_c1_to_c2)
        total_b_gas = rc_deploy_b.gas_used + rc_b_recover.gas_used
        total_b_cd = rc_deploy_b.calldata_bytes + rc_b_recover.calldata_bytes
        return StackScenarioResult(
            stack="sequence",
            stack_name="Sequence v3 (local state)",
            scenario=scenario,
            authority_model=authority,
            counterfactual_address=wallet_a,
            same_address_both_chains=True,
            chain_a_spend_ok=True,
            chain_b_recovered=True,
            chain_b_recovery_mode="chained_nochainid_local_archive",
            chain_b_recipient_balance_wei=bal_b,
            retired_keys_rejected_on_b=True,
            chain_a_replay_revert_reason=None,
            chain_a_log_reconstructible=False,
            mandatory_offchain_archive_bytes=archived_bytes,
            portable_artifact_bytes=archived_bytes,
            offchain_artifact_note=(
                f"Requires {archived_bytes} B of locally archived off-chain noChainId ConfigUpdate signatures "
                "(or a Key Machine service): Chain A ImageHashUpdated logs emit only the 32-byte imageHash."
            ),
            chain_b_deploy_and_recovery_txs=2,
            chain_b_deploy_and_recovery_gas=total_b_gas,
            chain_b_deploy_and_recovery_calldata_bytes=total_b_cd,
            steps=steps,
            notes=[
                "Recovers untouched Chain B without a hosted Key Machine when the user archives the two off-chain "
                f"noChainId ConfigUpdate links ({len(link_c0_to_c1)} B + {len(link_c1_to_c2)} B = {archived_bytes} B).",
                "Verified Chain A ImageHashUpdated logs carry only 32-byte hashes (preimage and chained signatures "
                "are not reconstructible from Chain A logs alone).",
                "Archive requirement is flow-dependent: this fixture rotates Chain A with chain-bound "
                "updateImageHash txs; a Chain A flow that embeds the noChainId links in a chained signature would "
                "publish them in Chain A calldata.",
                "Pre-sync window: before catch-up, birth pair A+B under cfg0 was accepted on Chain B "
                "(verified via eth_call), as on every stack.",
                f"Retired A+B signature rejected on Chain B with InvalidSignature ({decode_revert_reason(rev_ab)}) "
                "while the same probe signed by the current quorum is accepted.",
            ],
        )
