"""Glaux live comparative adapter for E8.

The six Glaux contracts are deployed through Nick's CREATE2 factory in DAG order
``F -> V -> C -> R -> I -> E`` at the addresses pinned in ``scripts/e8/manifest.json``, so the constructor code-hash
checks (``P256_SOFT_HASH``, ``SLH_VERIFIER_HASH``, ``CHECKS_HASH``, ``COLD_HASH``) and the ``GlauxEntry``
``initHash`` check run for real. Only code that already exists on public chains at a fixed address (Nick's factory,
EntryPoint v0.7 and its SenderCreator) is placed with ``anvil_setCode``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

import eth_abi
from eth_utils import keccak, to_checksum_address

from scripts.e8.anvil_world import (
    FUND_CHAIN_A_WEI,
    KEY_BYTES,
    KEY_LABELS,
    PREFUND_CHAIN_B_WEI,
    RECIPIENT_A,
    RECIPIENT_B,
    SPEND_CHAIN_A_WEI,
    SPEND_CHAIN_B_WEI,
    SUB_SCENARIO_ERC4337_EMPTY_RECIPIENT,
    SUB_SCENARIO_WEBAUTHN,
    AnvilChain,
    StackScenarioResult,
    StepMeasurement,
    SubScenarioResult,
    TxResult,
    decode_revert_reason,
    etch_code,
    eth_call_revert_data,
    p256_backend_for,
    send_tx,
    single_chain_world,
    two_chain_world,
    webauthn_signer,
)
from scripts.e8.manifest import (
    REPO_ROOT,
    ArtifactVerificationError,
    GlauxPin,
    create2_address,
    extract_solidity_hex_constant,
)
from scripts.recovery import chain as recovery_chain
from scripts.recovery import codec, crypto, descriptor, signers

# Runtime of Nick's deterministic deployment proxy: PUSH32 0xff..ffe0 followed by the 36-byte CREATE2 body.
NICK_RUNTIME = bytes.fromhex(
    "7f" + "ff" * 31 + "e0" + "3601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
)
NICK_RUNTIME_KECCAK = bytes.fromhex("2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989")

# EntryPoint v0.7 and its SenderCreator, as deployed on public chains; runtimes come from test/base/ChainCode.sol.
CHAIN_CODE_SOURCE = REPO_ROOT / "test" / "base" / "ChainCode.sol"
ENTRYPOINT_V07 = to_checksum_address(crypto.ENTRYPOINT)
ENTRYPOINT_V07_RUNTIME_KECCAK = bytes.fromhex("8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58")
SENDER_CREATOR_V07 = to_checksum_address("0xefc2c1444ebcc4db75e7613d20c6a62ff67a167c")
SENDER_CREATOR_V07_RUNTIME_KECCAK = bytes.fromhex(
    "283c9d14378f5f4c4e24045b87d621d48443fa5b4af7dd7180a599b3756a7689"
)

ERR_BAD_CONFIG = keccak(text="BadConfig()")[:4]
ERR_BAD_AUTH = keccak(text="BadAuth()")[:4]
ERR_BAD_STATE = keccak(text="BadState()")[:4]
SEL_INIT_HASH = keccak(text="initHash()")[:4]
SEL_EP_GET_USEROP_HASH = keccak(text=f"getUserOpHash({crypto.PACKED_USER_OP_ABI})")[:4]
SEL_EP_GET_NONCE = keccak(text="getNonce(address,uint192)")[:4]
USEROP_TYPEHASH = keccak(text="GlauxUserOp(bytes32 userOpHash,uint40 validUntil)")

# Base of the call guard in GlauxAccount._runCalls: CALL_OVERHEAD, or CALL_OVERHEAD_NEW_ACCOUNT for a value call to
# an account with no balance and no code.
CALL_OVERHEAD = 39_456
CALL_OVERHEAD_NEW_ACCOUNT = 250_000
NEW_ACCOUNT_OVERHEAD_DELTA = CALL_OVERHEAD_NEW_ACCOUNT - CALL_OVERHEAD
# The guard runs in the implementation, one EIP-150 63/64 hop (the clone's DELEGATECALL) below the transaction
# frame, so the least transaction gas limit moves by the delta plus its 1/63 share, up to a few words of rounding.
EMPTY_RECIPIENT_SHIFT_MIN = NEW_ACCOUNT_OVERHEAD_DELTA + NEW_ACCOUNT_OVERHEAD_DELTA // 63
EMPTY_RECIPIENT_SHIFT_MAX = EMPTY_RECIPIENT_SHIFT_MIN + 32

FUNDED_RECIPIENT_4337 = to_checksum_address(bytes.fromhex("c1" * 20))
EMPTY_RECIPIENT_4337 = to_checksum_address(bytes.fromhex("c2" * 20))
TRANSFER_MIN_CALL_GAS = 30_000
USEROP_VERIFICATION_GAS = 1_000_000
USEROP_GAS_MARGIN = 10_000
HANDLE_OPS_TX_GAS = 5_000_000
BISECT_GAS_HIGH = 2_000_000

SCENARIOS = ("three_key_sequential_retirement", "four_key_simultaneous_ab_loss")


@dataclass(frozen=True)
class DagStep:
    """One Nick CREATE2 deployment of the Glaux DAG: ``salt || initcode`` sent to the factory."""

    role: str
    key: str
    contract: str
    address: str
    salt: bytes
    initcode: bytes
    runtime_codehash: bytes


@dataclass(frozen=True)
class GlauxDagPlan:
    """Fully checked deployment plan: every initcode hashes to its pin and lands at its manifest address."""

    release: str
    steps: tuple[DagStep, ...]

    def address_of(self, role: str) -> bytes:
        """Return the 20-byte CREATE2 address of ``role``."""
        for step in self.steps:
            if step.role == role:
                return bytes.fromhex(step.address[2:])
        raise KeyError(role)


def plan_glaux_dag(pin: GlauxPin, verified: Mapping[str, Mapping[str, Any]]) -> GlauxDagPlan:
    """Build the Nick CREATE2 plan from manifest-verified artifacts, failing closed on any hash or address drift.

    ``verified`` is the output of ``verify_glaux_artifacts``: the creation code deployed is the code whose keccak256
    matches ``codehash.lock``. Each constructor receives the addresses of its ``args`` roles, ABI-encoded.
    """
    addresses: dict[str, str] = {}
    steps: list[DagStep] = []
    for node in pin.dag:
        art = verified.get(node.key)
        if art is None:
            raise ArtifactVerificationError(f"Glaux artifact {node.key!r} ({node.contract}) was not verified")
        creation = bytes(art["creation_bytecode"])
        creation_keccak = "0x" + keccak(creation).hex()
        if creation_keccak != node.initcode_keccak:
            raise ArtifactVerificationError(
                f"{node.contract} creation code keccak256 {creation_keccak} differs from pin {node.initcode_keccak}"
            )
        args = [addresses[role] for role in node.args]
        initcode = creation + eth_abi.encode(["address"] * len(args), args)
        initcode_keccak = "0x" + keccak(initcode).hex()
        if initcode_keccak != node.deployed_initcode_keccak:
            raise ArtifactVerificationError(
                f"{node.contract} initcode with constructor args {list(node.args)} hashes to {initcode_keccak}, "
                f"expected {node.deployed_initcode_keccak}"
            )
        address = create2_address(pin.deployer, node.salt, initcode_keccak)
        if address != node.address:
            raise ArtifactVerificationError(f"{node.contract} CREATE2 address {address} differs from {node.address}")
        addresses[node.role] = address
        steps.append(
            DagStep(
                role=node.role,
                key=node.key,
                contract=node.contract,
                address=address,
                salt=bytes.fromhex(node.salt[2:]),
                initcode=initcode,
                runtime_codehash=bytes.fromhex(node.deployed_runtime_codehash[2:]),
            )
        )
    return GlauxDagPlan(release=pin.release, steps=tuple(steps))


def deploy_glaux_dag(chain: AnvilChain, plan: GlauxDagPlan) -> tuple[descriptor.DeploymentRef, dict[str, int]]:
    """Deploy the DAG through Nick's factory and return the deployment and the gas of each role.

    A constructor whose code-hash pin check fails makes the factory revert, so a reverted step is fatal.
    """
    nick = to_checksum_address(crypto.NICK)
    etch_code(chain, nick, NICK_RUNTIME)
    if keccak(bytes(chain.web3.eth.get_code(nick))) != NICK_RUNTIME_KECCAK:
        raise RuntimeError("Nick factory runtime at its canonical address does not match its known keccak256")
    gas_by_role: dict[str, int] = {}
    for step in plan.steps:
        if bytes(chain.web3.eth.get_code(step.address)) != b"":
            raise RuntimeError(f"{step.contract} address {step.address} already carries code")
        rc = send_tx(chain, to=nick, data=step.salt + step.initcode, sender=chain.deployer)
        if rc.status != 1:
            raise RuntimeError(
                f"Nick CREATE2 of {step.contract} ({step.role}) reverted: a constructor code-hash pin check failed"
            )
        codehash = keccak(bytes(chain.web3.eth.get_code(step.address)))
        if codehash != step.runtime_codehash:
            raise RuntimeError(
                f"{step.contract} runtime code hash 0x{codehash.hex()} at {step.address} differs from the pin "
                f"0x{step.runtime_codehash.hex()}"
            )
        gas_by_role[step.role] = rc.gas_used

    implementation = plan.address_of("I")
    dep = descriptor.DeploymentRef(
        deployer=crypto.NICK,
        implementation=implementation,
        entry=plan.address_of("E"),
        p256_soft=plan.address_of("F"),
        slh_verifier=plan.address_of("V"),
        checks=plan.address_of("C"),
        cold=plan.address_of("R"),
        init_hash=crypto.init_hash(implementation),
    )
    descriptor.validate_deployment(dep)
    live_init_hash = bytes(
        chain.web3.eth.call({"to": to_checksum_address(implementation), "data": "0x" + SEL_INIT_HASH.hex()})
    )
    if live_init_hash != dep.init_hash:
        raise RuntimeError("GlauxAccount.initHash() disagrees with the clone init hash of the implementation")
    return dep, gas_by_role


def _signer(label: str) -> signers.LocalSecp256k1Signer:
    return signers.LocalSecp256k1Signer(KEY_BYTES[label], kind=crypto.KIND_SECP256K1_RAW)


def _birth_state(account: bytes, birth_seg: codec.BirthSegment, c0: bytes) -> descriptor.DerivedAccountState:
    return descriptor.DerivedAccountState(
        account=account,
        n=birth_seg.opening.n,
        slot_hashes=birth_seg.opening.slot_hashes,
        pq_epoch=0,
        key_ids=birth_seg.opening.key_ids,
        pq_root=crypto.ZERO_WORD,
        salt=crypto.ZERO_WORD,
        commitment=c0,
        update_nonce=0,
    )


def _valid_until(chain: AnvilChain) -> int:
    return int(chain.web3.eth.get_block("latest")["timestamp"]) + 3600


def _step(
    label: str, rc: TxResult, detail: str, *, chain_name: str = "chain_a", succeeded: bool | None = None
) -> StepMeasurement:
    return StepMeasurement(
        label=label,
        chain=chain_name,
        tx_count=1,
        gas_used=rc.gas_used,
        calldata_bytes=rc.calldata_bytes,
        succeeded=rc.status == 1 if succeeded is None else succeeded,
        detail=detail,
    )


def _transfer(to: str, value: int) -> crypto.CallSpec:
    return crypto.CallSpec(to=bytes.fromhex(to[2:]), value=value, min_call_gas=TRANSFER_MIN_CALL_GAS, data=b"")


def run_glaux_scenario(
    scenario: str,
    *,
    glaux_plan: GlauxDagPlan,
    anvil_bin: str | None = None,
) -> StackScenarioResult:
    """Execute Scenario 1 or Scenario 2 live on Glaux across two Anvil chains."""
    if scenario not in SCENARIOS:
        raise ValueError(f"Unsupported E8 scenario: {scenario!r}")

    with two_chain_world(anvil_bin=anvil_bin) as (chain_a, chain_b):
        dep_a, dag_gas_a = deploy_glaux_dag(chain_a, glaux_plan)
        dep_b, _ = deploy_glaux_dag(chain_b, glaux_plan)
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

        state0 = _birth_state(account, birth_seg, c0)

        # Chain A: deploy + initial spend 0.25 ETH by A+B through GlauxEntry.
        spend_a = signers.build_spend_payload(
            state0,
            chain_id=chain_a.chain_id,
            spend_nonce=0,
            valid_until=_valid_until(chain_a),
            voter0=(0, s_a),
            voter1=(1, s_b),
            calls=(_transfer(RECIPIENT_A, SPEND_CHAIN_A_WEI),),
        )
        entry_birth_spend = codec.encode_entry_payload(
            codec.EntryPayload(c=c0, birth=birth_seg, account_calldata=codec.encode_spend_calldata(spend_a))
        )
        rc_a_spend = send_tx(chain_a, to=dep.entry, data=entry_birth_spend)
        assert rc_a_spend.status == 1
        assert chain_a.web3.eth.get_balance(RECIPIENT_A) == SPEND_CHAIN_A_WEI
        steps.append(
            _step("chain_a_deploy_and_spend", rc_a_spend, "GlauxEntry atomic deploy + spend 0.25 ETH (A+B)")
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

        rc_rot1 = send_tx(chain_a, to=account, data=codec.encode_config_calldata(block1))
        assert rc_rot1.status == 1
        steps.append(_step("chain_a_rotation_1", rc_rot1, "GlauxAccount.update (updateNonce=1)"))
        rc_rot2 = send_tx(chain_a, to=account, data=codec.encode_config_calldata(block2))
        assert rc_rot2.status == 1
        steps.append(_step("chain_a_rotation_2", rc_rot2, "GlauxAccount.update (updateNonce=2)"))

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

        valid_until_b = _valid_until(chain_b)
        probe_calls = (_transfer(RECIPIENT_B, 1),)

        # Pre-sync window (common to every stack on an untouched network): before the history is delivered,
        # the birth pair A+B can still create the account on Chain B and spend there (eth_call simulation only).
        presync_ab = signers.build_spend_payload(
            state0,
            chain_id=chain_b.chain_id,
            spend_nonce=0,
            valid_until=valid_until_b,
            voter0=(0, s_a),
            voter1=(1, s_b),
            calls=probe_calls,
        )
        presync_ab_entry = codec.encode_entry_payload(
            codec.EntryPayload(c=c0, birth=birth_seg, account_calldata=codec.encode_spend_calldata(presync_ab))
        )
        presync_ab_rev = eth_call_revert_data(chain_b, to=dep.entry, data=presync_ab_entry)
        assert presync_ab_rev is None, f"pre-sync A+B birth spend unexpectedly reverted: {presync_ab_rev!r}"
        assert bytes(chain_b.web3.eth.get_code(account_hex)) == b""

        spend_b = signers.build_spend_payload(
            state2,
            chain_id=chain_b.chain_id,
            spend_nonce=0,
            valid_until=valid_until_b,
            voter0=spend_b_voters[0],
            voter1=spend_b_voters[1],
            calls=(_transfer(RECIPIENT_B, SPEND_CHAIN_B_WEI),),
        )
        txs_b = signers.build_catchup_transactions(view_b, deployment=dep, updates=u_blocks, spend=spend_b)
        assert len(txs_b) == 1
        rc_b_recover = send_tx(chain_b, to=txs_b[0].to, data=txs_b[0].calldata)
        assert rc_b_recover.status == 1
        bal_b = int(chain_b.web3.eth.get_balance(RECIPIENT_B))
        assert bal_b == SPEND_CHAIN_B_WEI
        steps.append(
            _step(
                "chain_b_deploy_replay_and_spend",
                rc_b_recover,
                "Single atomic GlauxEntry tx: CREATE2 deploy + init + 2 updates + spend 0.5 ETH",
                chain_name="chain_b",
            )
        )

        # Verify retired pair A+B is rejected on Chain B (both stale opening -> BadConfig and forged sig -> BadAuth).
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
            stack_name=f"Glaux ({glaux_plan.release})",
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
                f"Configured logs + tx calldata (optional portable descriptor JSON is {desc_json_bytes} B)."
            ),
            chain_b_deploy_and_recovery_txs=1,
            chain_b_deploy_and_recovery_gas=rc_b_recover.gas_used,
            chain_b_deploy_and_recovery_calldata_bytes=rc_b_recover.calldata_bytes,
            steps=steps,
            notes=[
                f"Retired A+B rejected on Chain B with BadConfig ({decode_revert_reason(rev_stale)}) "
                f"and BadAuth ({decode_revert_reason(rev_forged)}).",
                "Single atomic GlauxEntry transaction deploys the clone, replays both signed updates, and spends.",
                "Pre-sync window: before this recovery tx, birth pair A+B could still create the account on "
                "Chain B and spend (verified via eth_call); like every stack, a lagging network keeps old keys "
                "until the history is delivered.",
                f"Glaux {glaux_plan.release} was deployed on both chains through Nick CREATE2 in DAG order "
                "F -> V -> C -> R -> I -> E at the manifest addresses; every constructor code-hash pin check "
                f"passed (one-time infrastructure gas per chain: {sum(dag_gas_a.values()):,}, not counted above).",
            ],
        )


def run_glaux_webauthn(
    n: int,
    *,
    glaux_plan: GlauxDagPlan,
    hardfork: str,
    anvil_bin: str | None = None,
) -> SubScenarioResult:
    """Measure a 2-of-``n`` WebAuthn P-256 account on ``hardfork``: birth + spend, steady spend, and REPLACE.

    Prague has no P-256 precompile, so every assertion is checked by the software P256Verifier (role F); Osaka
    answers at 0x100 (EIP-7951).
    """
    if n not in (3, 4):
        raise ValueError(f"WebAuthn sub-scenario supports n=3 or n=4, got {n}")
    with single_chain_world(anvil_bin=anvil_bin, hardfork=hardfork) as chain:
        backend = p256_backend_for(hardfork, chain)
        dep, _ = deploy_glaux_dag(chain, glaux_plan)
        passkeys = tuple(webauthn_signer(label) for label in KEY_LABELS[:n])
        account, c0, birth_seg = signers.build_birth_segment(passkeys, deployment=dep)
        account_hex = to_checksum_address(account)
        assert send_tx(chain, to=account_hex, data=b"", value=FUND_CHAIN_A_WEI).status == 1
        state0 = _birth_state(account, birth_seg, c0)
        steps: list[StepMeasurement] = []

        spend0 = signers.build_spend_payload(
            state0,
            chain_id=chain.chain_id,
            spend_nonce=0,
            valid_until=_valid_until(chain),
            voter0=(0, passkeys[0]),
            voter1=(1, passkeys[1]),
            calls=(_transfer(RECIPIENT_A, SPEND_CHAIN_A_WEI),),
        )
        entry_cd = codec.encode_entry_payload(
            codec.EntryPayload(c=c0, birth=birth_seg, account_calldata=codec.encode_spend_calldata(spend0))
        )
        rc_birth = send_tx(chain, to=dep.entry, data=entry_cd)
        assert rc_birth.status == 1
        assert chain.web3.eth.get_balance(RECIPIENT_A) == SPEND_CHAIN_A_WEI
        steps.append(
            _step("birth_and_spend", rc_birth, f"GlauxEntry birth ({n} WebAuthn proofs) + spend (2 WebAuthn votes)")
        )

        spend1 = signers.build_spend_payload(
            state0,
            chain_id=chain.chain_id,
            spend_nonce=1,
            valid_until=_valid_until(chain),
            voter0=(0, passkeys[0]),
            voter1=(1, passkeys[1]),
            calls=(_transfer(RECIPIENT_A, SPEND_CHAIN_A_WEI),),
        )
        rc_spend = send_tx(chain, to=account_hex, data=codec.encode_spend_calldata(spend1))
        assert rc_spend.status == 1
        assert chain.web3.eth.get_balance(RECIPIENT_A) == 2 * SPEND_CHAIN_A_WEI
        steps.append(_step("spend", rc_spend, "GlauxAccount spend (2 WebAuthn votes)"))

        incoming = webauthn_signer(KEY_LABELS[n])
        block, _ = signers.build_update_block(
            state0,
            voter0=(1, passkeys[1]),
            voter1=(2, passkeys[2]),
            op=crypto.OP_REPLACE,
            index=0,
            new_salt=bytes.fromhex("a1" * 32),
            new_signer=incoming,
        )
        rc_replace = send_tx(chain, to=account_hex, data=codec.encode_config_calldata(block))
        assert rc_replace.status == 1
        steps.append(
            _step("replace", rc_replace, "GlauxAccount REPLACE slot 0 (2 WebAuthn votes + WebAuthn possession)")
        )

        return SubScenarioResult(
            stack="glaux",
            stack_name=f"Glaux ({glaux_plan.release})",
            sub_scenario=SUB_SCENARIO_WEBAUTHN,
            hardfork=hardfork,
            p256_backend=backend,
            authority_model=f"2-of-{n} (WebAuthn P-256, kind {crypto.KIND_P256_WEBAUTHN})",
            steps=steps,
            metrics={
                "birth_and_spend_gas": rc_birth.gas_used,
                "spend_gas": rc_spend.gas_used,
                "replace_gas": rc_replace.gas_used,
            },
            notes=[
                f"P-256 backend checked against the 0x100 probe vector: {backend}.",
                "Every assertion uses authenticatorData sha256('glaux.local') || UP|UV || signCount 1 and the "
                "clientDataJSON fields of scripts/recovery/signers.py.",
            ],
        )


def glaux_userop_digest(account: bytes, user_op_hash: bytes, valid_until: int) -> bytes:
    """Return the digest the two voters of an ERC-4337 operation vote on (``GlauxDigest.userOpDigest``)."""
    crypto.require_bytes("user_op_hash", user_op_hash, crypto.WORD_LEN)
    crypto.require_uint("valid_until", valid_until, 40)
    return crypto.wrap_eip191(account, keccak(USEROP_TYPEHASH + user_op_hash + valid_until.to_bytes(32, "big")))


def intrinsic_gas(data: bytes) -> int:
    """Return the standard intrinsic gas of a call transaction carrying ``data`` (no access list)."""
    zeros = data.count(0)
    return 21_000 + 4 * zeros + 16 * (len(data) - zeros)


def load_entrypoint_v07() -> tuple[bytes, bytes]:
    """Return the EntryPoint v0.7 and SenderCreator runtimes from ``ChainCode.sol``, checked by keccak256."""
    entry_point = extract_solidity_hex_constant(CHAIN_CODE_SOURCE, "ENTRYPOINT_V07_RUNTIME")
    sender_creator = extract_solidity_hex_constant(CHAIN_CODE_SOURCE, "SENDER_CREATOR_V07_RUNTIME")
    if keccak(entry_point) != ENTRYPOINT_V07_RUNTIME_KECCAK:
        raise ArtifactVerificationError("EntryPoint v0.7 runtime in ChainCode.sol does not match its keccak256")
    if keccak(sender_creator) != SENDER_CREATOR_V07_RUNTIME_KECCAK:
        raise ArtifactVerificationError("SenderCreator v0.7 runtime in ChainCode.sol does not match its keccak256")
    return entry_point, sender_creator


def _least_tx_gas(chain: AnvilChain, *, to: str, data: bytes, sender: str, low: int, high: int) -> int:
    """Return the least transaction gas limit in ``(low, high]`` at which ``eth_call`` succeeds."""
    if eth_call_revert_data(chain, to=to, data=data, sender=sender, gas=high) is not None:
        raise RuntimeError(f"call does not succeed even with {high:,} gas")
    if eth_call_revert_data(chain, to=to, data=data, sender=sender, gas=low) is None:
        raise RuntimeError(f"call already succeeds with {low:,} gas")
    while high - low > 1:
        mid = (low + high) // 2
        if eth_call_revert_data(chain, to=to, data=data, sender=sender, gas=mid) is None:
            high = mid
        else:
            low = mid
    return high


def _build_glaux_user_op(
    chain: AnvilChain,
    *,
    state: descriptor.DerivedAccountState,
    voters: Sequence[tuple[int, signers.CurveSigner]],
    call_data: bytes,
    call_gas_limit: int,
) -> tuple[tuple[Any, ...], bytes]:
    account = state.account
    account_hex = to_checksum_address(account)
    nonce_cd = SEL_EP_GET_NONCE + eth_abi.encode(["address", "uint192"], [account_hex, 0])
    (nonce,) = eth_abi.decode(
        ["uint256"], bytes(chain.web3.eth.call({"to": ENTRYPOINT_V07, "data": "0x" + nonce_cd.hex()}))
    )
    account_gas_limits = ((USEROP_VERIFICATION_GAS << 128) | call_gas_limit).to_bytes(32, "big")
    unsigned = (account_hex, int(nonce), b"", call_data, account_gas_limits, 0, crypto.ZERO_WORD, b"", b"")
    hash_cd = SEL_EP_GET_USEROP_HASH + eth_abi.encode([crypto.PACKED_USER_OP_ABI], [unsigned])
    op_hash = bytes(chain.web3.eth.call({"to": ENTRYPOINT_V07, "data": "0x" + hash_cd.hex()}))
    assert len(op_hash) == 32

    valid_until = _valid_until(chain)
    digest = glaux_userop_digest(account, op_hash, valid_until)
    (i0, s0), (i1, s1) = voters
    opening = codec.CurveOpening(
        n=state.n,
        i0=i0,
        i1=i1,
        kind0=s0.kind,
        key0=s0.public_key,
        kind1=s1.kind,
        key1=s1.public_key,
        slot_hashes=state.slot_hashes,
        x=crypto.x_hash(state.pq_root, state.salt),
        c=state.commitment,
    )
    signature = codec.encode_userop_signature(
        codec.UserOpSignature(
            valid_until=valid_until,
            opening=opening,
            sig0=s0.sign_digest(account, crypto.vote_digest(account, digest, i0, s0.slot_hash)),
            sig1=s1.sign_digest(account, crypto.vote_digest(account, digest, i1, s1.slot_hash)),
        )
    )
    return (*unsigned[:-1], signature), op_hash


def _handle_op(chain: AnvilChain, op: tuple[Any, ...], op_hash: bytes) -> tuple[TxResult, bool, int]:
    """Bundle ``op`` alone and return the receipt, the UserOperationEvent ``success`` and ``actualGasUsed``."""
    data = crypto.SEL_HANDLE_OPS + eth_abi.encode(list(crypto.HANDLE_OPS_ABI), [[op], chain.funder])
    rc = send_tx(chain, to=ENTRYPOINT_V07, data=data, gas=HANDLE_OPS_TX_GAS)
    assert rc.status == 1, "handleOps reverted: the operation failed validation"
    events: list[tuple[bool, int]] = []
    for log in rc.receipt["logs"]:
        topics = [bytes(t) for t in log["topics"]]
        if to_checksum_address(log["address"]) != ENTRYPOINT_V07 or not topics:
            continue
        if topics[0] != crypto.TOPIC_USER_OP_EVENT or topics[1] != op_hash:
            continue
        _, success, _, gas_used = eth_abi.decode(["uint256", "bool", "uint256", "uint256"], bytes(log["data"]))
        events.append((bool(success), int(gas_used)))
    assert len(events) == 1, f"expected one UserOperationEvent, got {len(events)}"
    return rc, events[0][0], events[0][1]


def run_glaux_erc4337_empty_recipient(
    *,
    glaux_plan: GlauxDagPlan,
    anvil_bin: str | None = None,
    hardfork: str = "prague",
) -> SubScenarioResult:
    """Measure the call-guard headroom of an ERC-4337 value transfer to an empty recipient.

    A value call to an account with no balance and no code is guarded with ``CALL_OVERHEAD_NEW_ACCOUNT`` instead of
    ``CALL_OVERHEAD``. The least gas of ``execute4337WithCallGas`` is bisected for a funded and an empty recipient
    (``eth_call`` from the EntryPoint address before its code is placed), then three real ``handleOps`` bundles show
    that the funded ``callGasLimit`` is too low for the empty recipient and that its own limit suffices.
    """
    with single_chain_world(anvil_bin=anvil_bin, hardfork=hardfork) as chain:
        backend = p256_backend_for(hardfork, chain)
        dep, _ = deploy_glaux_dag(chain, glaux_plan)
        s_a, s_b, s_c = _signer("A"), _signer("B"), _signer("C")
        account, c0, birth_seg = signers.build_birth_segment((s_a, s_b, s_c), deployment=dep)
        account_hex = to_checksum_address(account)
        state0 = _birth_state(account, birth_seg, c0)
        steps: list[StepMeasurement] = []

        birth_cd = codec.encode_entry_payload(codec.EntryPayload(c=c0, birth=birth_seg, account_calldata=b""))
        rc_birth = send_tx(chain, to=dep.entry, data=birth_cd)
        assert rc_birth.status == 1
        steps.append(_step("birth", rc_birth, "GlauxEntry birth only (2-of-3 secp256k1)"))
        assert send_tx(chain, to=account_hex, data=b"", value=FUND_CHAIN_A_WEI).status == 1
        assert send_tx(chain, to=FUNDED_RECIPIENT_4337, data=b"", value=1).status == 1
        assert chain.web3.eth.get_balance(EMPTY_RECIPIENT_4337) == 0
        assert bytes(chain.web3.eth.get_code(EMPTY_RECIPIENT_4337)) == b""

        def _execute_cd(recipient: str) -> bytes:
            payload = codec.Execute4337Payload(
                expected_config=state0.commitment,
                expected_update_nonce=state0.update_nonce,
                calls=(_transfer(recipient, 1),),
            )
            return codec.encode_execute4337_calldata(payload)

        funded_cd = _execute_cd(FUNDED_RECIPIENT_4337)
        empty_cd = _execute_cd(EMPTY_RECIPIENT_4337)
        assert intrinsic_gas(funded_cd) == intrinsic_gas(empty_cd)
        intrinsic = intrinsic_gas(funded_cd)

        # EIP-3607 does not apply yet: the EntryPoint address carries no code until the bisection is done.
        assert bytes(chain.web3.eth.get_code(ENTRYPOINT_V07)) == b""
        funded_tx_gas = _least_tx_gas(
            chain, to=account_hex, data=funded_cd, sender=ENTRYPOINT_V07, low=intrinsic, high=BISECT_GAS_HIGH
        )
        empty_tx_gas = _least_tx_gas(
            chain, to=account_hex, data=empty_cd, sender=ENTRYPOINT_V07, low=intrinsic, high=BISECT_GAS_HIGH
        )
        shift = empty_tx_gas - funded_tx_gas
        assert EMPTY_RECIPIENT_SHIFT_MIN <= shift <= EMPTY_RECIPIENT_SHIFT_MAX, f"shift {shift:,} out of range"
        rev_short = eth_call_revert_data(
            chain, to=account_hex, data=empty_cd, sender=ENTRYPOINT_V07, gas=funded_tx_gas + USEROP_GAS_MARGIN
        )
        assert rev_short == ERR_BAD_STATE, f"empty recipient under the funded limit: {rev_short!r}"

        entry_point_code, sender_creator_code = load_entrypoint_v07()
        etch_code(chain, ENTRYPOINT_V07, entry_point_code)
        etch_code(chain, SENDER_CREATOR_V07, sender_creator_code)

        # The frame of a transaction call is its gas limit minus the intrinsic gas; the EntryPoint gives the account
        # exactly callGasLimit, with the implementation and the state slot already warm from validation.
        funded_call_gas = funded_tx_gas - intrinsic + USEROP_GAS_MARGIN
        empty_call_gas = empty_tx_gas - intrinsic + USEROP_GAS_MARGIN
        voters = ((0, s_a), (1, s_b))

        op_funded, hash_funded = _build_glaux_user_op(
            chain, state=state0, voters=voters, call_data=funded_cd, call_gas_limit=funded_call_gas
        )
        rc_funded, ok_funded, used_funded = _handle_op(chain, op_funded, hash_funded)
        assert ok_funded
        assert chain.web3.eth.get_balance(FUNDED_RECIPIENT_4337) == 2
        detail = f"handleOps: 1 wei to a funded EOA, callGasLimit {funded_call_gas:,}"
        steps.append(_step("userop_funded_recipient", rc_funded, detail))

        op_short, hash_short = _build_glaux_user_op(
            chain, state=state0, voters=voters, call_data=empty_cd, call_gas_limit=funded_call_gas
        )
        rc_short, ok_short, used_short = _handle_op(chain, op_short, hash_short)
        assert not ok_short
        assert chain.web3.eth.get_balance(EMPTY_RECIPIENT_4337) == 0
        detail = f"handleOps: 1 wei to an empty account, callGasLimit {funded_call_gas:,}; execution reverts BadState"
        steps.append(_step("userop_empty_recipient_funded_limit", rc_short, detail, succeeded=False))

        op_empty, hash_empty = _build_glaux_user_op(
            chain, state=state0, voters=voters, call_data=empty_cd, call_gas_limit=empty_call_gas
        )
        rc_empty, ok_empty, used_empty = _handle_op(chain, op_empty, hash_empty)
        assert ok_empty
        assert chain.web3.eth.get_balance(EMPTY_RECIPIENT_4337) == 1
        detail = f"handleOps: 1 wei to an empty account, callGasLimit {empty_call_gas:,}"
        steps.append(_step("userop_empty_recipient", rc_empty, detail))

        return SubScenarioResult(
            stack="glaux",
            stack_name=f"Glaux ({glaux_plan.release})",
            sub_scenario=SUB_SCENARIO_ERC4337_EMPTY_RECIPIENT,
            hardfork=hardfork,
            p256_backend=backend,
            authority_model="2-of-3 (secp256k1 raw) via EntryPoint v0.7",
            steps=steps,
            metrics={
                "call_overhead": CALL_OVERHEAD,
                "call_overhead_new_account": CALL_OVERHEAD_NEW_ACCOUNT,
                "funded_recipient_least_tx_gas": funded_tx_gas,
                "empty_recipient_least_tx_gas": empty_tx_gas,
                "empty_recipient_shift": shift,
                "funded_call_gas_limit": funded_call_gas,
                "empty_call_gas_limit": empty_call_gas,
                "funded_userop_actual_gas_used": used_funded,
                "empty_userop_at_funded_limit_actual_gas_used": used_short,
                "empty_userop_actual_gas_used": used_empty,
            },
            notes=[
                f"A value call to an account with no balance and no code raises the guard base from "
                f"{CALL_OVERHEAD:,} to {CALL_OVERHEAD_NEW_ACCOUNT:,}; through the clone's 63/64 hop the least "
                f"transaction gas moves by {shift:,}.",
                "With the callGasLimit that suffices for a funded recipient, the same transfer to an empty account "
                "reverts with BadState inside execution (UserOperationEvent success=false); the bundle still lands.",
                "EntryPoint v0.7 charges 10% of the unused execution gas: a callGasLimit sized for a recipient that "
                f"may be empty carries about {shift:,} of headroom, a tenth of which is charged when it is funded.",
            ],
        )
