"""Coinbase Smart Wallet v1.1.0 live two-chain comparative adapter for E8.

Deploys canonical EntryPoint v0.6 bytecode (verified via manifest SHA-256 from
upstream ``Static.sol``), ``CoinbaseSmartWallet`` implementation, and
``CoinbaseSmartWalletFactory`` on both Anvil chains, and executes real
chainless ``executeWithoutChainIdValidation`` UserOperations (nonce key 8453).
"""

from __future__ import annotations

import base64
from collections.abc import Sequence
from typing import Any

import eth_abi
from eth_abi.exceptions import DecodingError
from eth_account import Account
from eth_utils import keccak, to_checksum_address

from scripts.e8.anvil_world import (
    FUND_CHAIN_A_WEI,
    KEY_ADDRESSES,
    KEY_BYTES,
    KEY_LABELS,
    PREFUND_CHAIN_B_WEI,
    RECIPIENT_A,
    RECIPIENT_B,
    SPEND_CHAIN_A_WEI,
    SPEND_CHAIN_B_WEI,
    SUB_SCENARIO_WEBAUTHN,
    AnvilChain,
    StackScenarioResult,
    StepMeasurement,
    SubScenarioResult,
    decode_revert_reason,
    etch_code,
    eth_call_revert_data,
    p256_backend_for,
    send_tx,
    single_chain_world,
    two_chain_world,
    webauthn_signer,
)
from scripts.recovery import codec, signers

REPLAYABLE_NONCE_KEY = 8453
# webauthn-sol `WebAuthnAuth(bytes authenticatorData, string clientDataJSON, uint256 challengeIndex,
# uint256 typeIndex, uint256 r, uint256 s)`.
WEBAUTHN_AUTH_TYPE = "(bytes,string,uint256,uint256,uint256,uint256)"
PASSKEY_VERIFICATION_GAS = 2_000_000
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
ERR_FAILED_OP = keccak(text="FailedOp(uint256,string)")[:4]
TOPIC_USER_OP_EVENT = keccak(text="UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")


def decode_failed_op(revert_data: bytes | None) -> tuple[int, str] | None:
    """Decode EntryPoint v0.6 ``FailedOp(uint256 opIndex, string reason)``; ``None`` for anything else."""
    if revert_data is None or len(revert_data) < 4 or revert_data[:4] != ERR_FAILED_OP:
        return None
    try:
        op_index, reason = eth_abi.decode(["uint256", "string"], revert_data[4:])
    except (DecodingError, ValueError, OverflowError):
        return None
    return int(op_index), str(reason)


def normalize_user_op(op: Sequence[Any]) -> tuple[Any, ...]:
    """Canonicalize a v0.6 ``UserOperation`` tuple so in-memory and ABI-decoded ops compare equal."""
    if len(op) != 11:
        raise ValueError(f"UserOperation tuple must have 11 fields, got {len(op)}")
    return (
        to_checksum_address(op[0]),
        int(op[1]),
        bytes(op[2]),
        bytes(op[3]),
        int(op[4]),
        int(op[5]),
        int(op[6]),
        int(op[7]),
        int(op[8]),
        bytes(op[9]),
        bytes(op[10]),
    )


def extract_user_ops_from_handle_ops(calldata: bytes, *, wallet: str, nonces: set[int]) -> list[tuple[Any, ...]]:
    """Return the ``UserOperation``s for ``wallet`` with a nonce in ``nonces`` from ``handleOps`` tx input."""
    if calldata[:4] != SEL_EP_HANDLE_OPS:
        raise ValueError("transaction input is not EntryPoint v0.6 handleOps")
    ops, _ = eth_abi.decode([f"{USER_OP_TUPLE_TYPE}[]", "address"], calldata[4:])
    target = to_checksum_address(wallet)
    return [normalize_user_op(op) for op in ops if to_checksum_address(op[0]) == target and int(op[1]) in nonces]


def reconstruct_chainless_ops_from_chain(chain: AnvilChain, *, entry_point: str, wallet: str) -> list[tuple[Any, ...]]:
    """Rebuild successful replayable-key UserOperations purely from public chain data.

    ``UserOperationEvent`` logs locate the transactions (they carry only hashes and the nonce); the
    signed operations themselves are recovered from each ``handleOps`` transaction's calldata.
    """
    sender_topic = "0x" + "00" * 12 + to_checksum_address(wallet)[2:].lower()
    logs = chain.web3.eth.get_logs(
        {
            "address": to_checksum_address(entry_point),
            "topics": ["0x" + TOPIC_USER_OP_EVENT.hex(), None, sender_topic],
            "fromBlock": 0,
            "toBlock": "latest",
        }
    )
    nonces_by_tx: dict[bytes, tuple[Any, set[int]]] = {}
    for log in logs:
        nonce, success, _, _ = eth_abi.decode(["uint256", "bool", "uint256", "uint256"], bytes(log["data"]))
        if success and int(nonce) >> 64 == REPLAYABLE_NONCE_KEY:
            tx_hash = log["transactionHash"]
            nonces_by_tx.setdefault(bytes(tx_hash), (tx_hash, set()))[1].add(int(nonce))
    ops: list[tuple[Any, ...]] = []
    for tx_hash, nonces in nonces_by_tx.values():
        tx_input = bytes(chain.web3.eth.get_transaction(tx_hash)["input"])
        ops.extend(extract_user_ops_from_handle_ops(tx_input, wallet=wallet, nonces=nonces))
    ops.sort(key=lambda op: op[1])
    return ops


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


def encode_webauthn_auth(challenge: bytes, sig: codec.CurveSig) -> bytes:
    """ABI-encode a webauthn-sol ``WebAuthnAuth`` for ``challenge`` from a WebAuthn ``CurveSig``.

    The clientDataJSON is rebuilt exactly as the passkey signed it: ``{"type":"webauthn.get","challenge":"<b64url>",``
    followed by the signer's extra fields and ``}``, where the challenge is ``challenge`` in unpadded base64url.
    """
    if len(challenge) != 32:
        raise ValueError(f"challenge must be 32 bytes, got {len(challenge)}")
    encoded = base64.urlsafe_b64encode(challenge).rstrip(b"=")
    client_data_json = b'{"type":"webauthn.get","challenge":"' + encoded + b'",' + sig.client_data_fields + b"}"
    auth = (
        sig.authenticator_data,
        client_data_json.decode("utf-8"),
        client_data_json.index(b'"challenge":"'),
        client_data_json.index(b'"type":"webauthn.get"'),
        int.from_bytes(sig.word0, "big"),
        int.from_bytes(sig.word1, "big"),
    )
    return eth_abi.encode([WEBAUTHN_AUTH_TYPE], [auth])


def _build_passkey_user_op(
    chain: AnvilChain,
    *,
    entry_point: str,
    wallet: str,
    nonce: int,
    call_data: bytes,
    passkey: signers.LocalWebAuthnP256Signer,
    owner_index: int,
) -> tuple[Any, ...]:
    """Build a v0.6 UserOperation signed by a passkey owner: the challenge is the raw ``userOpHash``."""
    unsigned_op = (
        wallet,
        nonce,
        b"",
        call_data,
        500_000,  # callGasLimit
        PASSKEY_VERIFICATION_GAS,  # verificationGasLimit: covers the software P-256 fallback
        0,  # preVerificationGas
        0,  # maxFeePerGas
        0,  # maxPriorityFeePerGas
        b"",
        b"",
    )
    hash_cd = SEL_EP_GET_USEROP_HASH + eth_abi.encode([USER_OP_TUPLE_TYPE], [unsigned_op])
    op_hash = bytes(chain.web3.eth.call({"to": entry_point, "data": "0x" + hash_cd.hex()}))
    assert len(op_hash) == 32
    # The passkey signs sha256(authenticatorData || sha256(clientDataJSON)) over the challenge base64url(op_hash).
    # `abi.encode(bytes32)` is the 32 hash bytes, so the webauthn-sol challenge is the same string.
    sig = passkey.sign_digest(bytes.fromhex(wallet[2:]), op_hash)
    wrapped_sig = eth_abi.encode(["(uint256,bytes)"], [(owner_index, encode_webauthn_auth(op_hash, sig))])
    return (*unsigned_op[:-1], wrapped_sig)


def _encode_handle_ops(ops: list[tuple[Any, ...]], beneficiary: str) -> bytes:
    return SEL_EP_HANDLE_OPS + eth_abi.encode([f"{USER_OP_TUPLE_TYPE}[]", "address"], [ops, beneficiary])


def _probe_handle_ops(
    chain: AnvilChain,
    entry_point: str,
    wallet: str,
    *,
    nonce: int,
    call_data: bytes,
    signer: str,
    index: int,
) -> bytes | None:
    """Simulate ``handleOps([op])`` via ``eth_call`` and return raw revert bytes (``None`` on success)."""
    op = _build_signed_user_op(
        chain,
        entry_point=entry_point,
        wallet=wallet,
        nonce=nonce,
        call_data=call_data,
        signer_label=signer,
        owner_index=index,
        chainless=False,
    )
    return eth_call_revert_data(chain, to=entry_point, data=_encode_handle_ops([op], chain.funder))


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

        # Rebuild the two chainless rotation UserOps from Chain A public data only (UserOperationEvent logs locate
        # the txs; the signed ops come from handleOps calldata) and use THOSE bytes for the Chain B replay.
        recon_ops = reconstruct_chainless_ops_from_chain(chain_a, entry_point=ep_a, wallet=wallet_a)
        assert recon_ops == [normalize_user_op(rot1_op), normalize_user_op(rot2_op)], "reconstruction mismatch"

        # Untouched Chain B recovery WITHOUT A or B:
        # 1) Deploy proxy at identical counterfactual address.
        wallet_b, rc_deploy_b = _create_account(chain_b, factory_b, birth_owners)
        assert wallet_b == wallet_a

        # Pre-sync window (common to every stack): before the replay, retired birth owner A (index 0) can still
        # spend alone on Chain B (eth_call only).
        probe_inner = SEL_EXEC + eth_abi.encode(["address", "uint256", "bytes"], [RECIPIENT_B, 1, b""])
        presync_rev = _probe_handle_ops(chain_b, ep_b, wallet_b, nonce=0, call_data=probe_inner, signer="A", index=0)
        assert presync_rev is None, f"pre-sync A probe reverted: {decode_revert_reason(presync_rev)}"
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
        replay_cd = _encode_handle_ops(recon_ops, chain_b.funder)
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
                detail="EntryPoint.handleOps([rot1_op, rot2_op]) replaying chainless UserOps rebuilt from Chain A",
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

        # Verify retired owner A is rejected on Chain B for the RIGHT reason.
        # Positive control: identical op (same nonce 1, calldata, gas fields) signed by the live owner is accepted,
        # so the rejections below cannot stem from a bad nonce (AA25), ABI, or prefund.
        control_rev = _probe_handle_ops(
            chain_b, ep_b, wallet_b, nonce=1, call_data=probe_inner, signer=spend_b_signer[0], index=spend_b_signer[1]
        )
        assert control_rev is None, f"live-owner control reverted: {decode_failed_op(control_rev) or control_rev!r}"
        # (a) A at its removed slot 0: ownerAtIndex(0) is empty -> InvalidOwnerBytesLength inside validateUserOp
        #     -> FailedOp(0, "AA23 reverted (or OOG)").
        rev_a = _probe_handle_ops(chain_b, ep_b, wallet_b, nonce=1, call_data=probe_inner, signer="A", index=0)
        failed_a = decode_failed_op(rev_a)
        assert failed_a is not None and failed_a[0] == 0 and failed_a[1].startswith("AA23 "), f"got {failed_a!r}"
        # (b) A claiming the live owner's slot: signature check fails -> validationData=1 -> AA24.
        rev_a_live_slot = _probe_handle_ops(
            chain_b, ep_b, wallet_b, nonce=1, call_data=probe_inner, signer="A", index=spend_b_signer[1]
        )
        failed_a_live = decode_failed_op(rev_a_live_slot)
        assert failed_a_live == (0, "AA24 signature error"), f"got {failed_a_live!r}"

        replay_artifact_bytes = len(eth_abi.encode([f"{USER_OP_TUPLE_TYPE}[]"], [recon_ops]))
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
                f"Replayed two chainless UserOperations ({replay_artifact_bytes} B ABI-encoded) rebuilt from "
                "Chain A public data: UserOperationEvent logs locate the txs, the signed ops come from "
                "handleOps calldata (logs alone carry only hashes); all owners act with 1-of-n authority."
            ),
            chain_b_deploy_and_recovery_txs=3,
            chain_b_deploy_and_recovery_gas=total_b_gas,
            chain_b_deploy_and_recovery_calldata_bytes=total_b_cd,
            steps=steps,
            notes=[
                "Authority model differs materially: Coinbase MultiOwnable enforces 1-of-n (threshold 1), not 2-of-n.",
                "Because any single surviving birth owner (C in Scenario 1; C or D in Scenario 2) has full unilateral "
                "authority, a single compromised key can also drain funds directly without a quorum.",
                "Pre-sync window: before the replay, retired birth owner A could still spend alone on Chain B "
                "(verified via eth_call), as on every stack.",
                "Replaying both chainless rotations removes A and B on Chain B; retired A is rejected with "
                f"FailedOp {failed_a[1]!r} at its removed slot and {failed_a_live[1]!r} at a live slot, while the "
                "same op signed by the live owner is accepted.",
            ],
        )


def run_coinbase_webauthn(
    n: int,
    *,
    coinbase_verified: dict[str, Any],
    hardfork: str,
    anvil_bin: str | None = None,
) -> SubScenarioResult:
    """Measure a Coinbase Smart Wallet with ``n`` passkey owners (1-of-``n``) on ``hardfork``.

    webauthn-sol tries the P-256 verifier at 0x100 and falls back to FreshCryptoLib when it does not answer, so
    Prague runs the software path and Osaka the EIP-7951 precompile.
    """
    if n not in (3, 4):
        raise ValueError(f"WebAuthn sub-scenario supports n=3 or n=4, got {n}")
    artifacts = coinbase_verified["artifacts"]
    extra_blobs = coinbase_verified["extra_blobs"]
    with single_chain_world(anvil_bin=anvil_bin, hardfork=hardfork) as chain:
        backend = p256_backend_for(hardfork, chain)
        ep, _, factory = _deploy_coinbase_infra(chain, artifacts, extra_blobs)
        passkeys = [webauthn_signer(label) for label in KEY_LABELS[:n]]
        # A passkey owner is abi.encode(uint256 x, uint256 y): the 64-byte uncompressed point.
        owners = [passkey.public_key for passkey in passkeys]
        wallet, rc_deploy = _create_account(chain, factory, owners)
        assert send_tx(chain, to=wallet, data=b"", value=FUND_CHAIN_A_WEI).status == 1
        steps = [
            StepMeasurement(
                label="deploy",
                chain="chain_a",
                tx_count=1,
                gas_used=rc_deploy.gas_used,
                calldata_bytes=rc_deploy.calldata_bytes,
                succeeded=True,
                detail=f"CoinbaseSmartWalletFactory.createAccount ({n} passkey owners)",
            )
        ]
        spend_gas: list[int] = []
        for nonce in (0, 1):
            call_data = SEL_EXEC + eth_abi.encode(
                ["address", "uint256", "bytes"], [RECIPIENT_A, SPEND_CHAIN_A_WEI, b""]
            )
            op = _build_passkey_user_op(
                chain,
                entry_point=ep,
                wallet=wallet,
                nonce=nonce,
                call_data=call_data,
                passkey=passkeys[nonce],
                owner_index=nonce,
            )
            rc = send_tx(chain, to=ep, data=_encode_handle_ops([op], chain.funder))
            assert rc.status == 1
            assert chain.web3.eth.get_balance(RECIPIENT_A) == (nonce + 1) * SPEND_CHAIN_A_WEI
            spend_gas.append(rc.gas_used)
            steps.append(
                StepMeasurement(
                    label="first_spend" if nonce == 0 else "spend",
                    chain="chain_a",
                    tx_count=1,
                    gas_used=rc.gas_used,
                    calldata_bytes=rc.calldata_bytes,
                    succeeded=True,
                    detail=f"EntryPoint v0.6 handleOps -> execute 0.25 ETH (passkey owner {nonce}, 1-of-n)",
                )
            )
        return SubScenarioResult(
            stack="coinbase",
            stack_name="Coinbase Smart Wallet (v1.1.0)",
            sub_scenario=SUB_SCENARIO_WEBAUTHN,
            hardfork=hardfork,
            p256_backend=backend,
            authority_model=f"1-of-{n} (WebAuthn P-256 passkeys; MultiOwnable threshold 1)",
            steps=steps,
            metrics={
                "deploy_gas": rc_deploy.gas_used,
                "first_spend_gas": spend_gas[0],
                "spend_gas": spend_gas[1],
            },
            notes=[
                f"P-256 backend checked against the 0x100 probe vector: {backend}.",
                "One passkey signature authorizes each spend (threshold 1); Glaux needs two votes for the same "
                "spend, so per-operation gas is not a like-for-like security comparison.",
                "The passkeys, authenticatorData and clientDataJSON fields are byte-identical to the Glaux "
                "sub-scenario.",
            ],
        )
