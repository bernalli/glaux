"""Tests for the versioned v1 recovery descriptor schema, validation, and equivocation checks."""

import copy
import dataclasses
import functools
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest

from scripts.oracle.glaux_oracle import slh as oracle_slh
from scripts.recovery import cli, codec, crypto, descriptor, signers

IMPL = bytes.fromhex("f1" * 20)
ENTRY = bytes.fromhex("e2" * 20)
P256_SOFT = bytes.fromhex("a3" * 20)
SLH_VERIFIER = bytes.fromhex("a4" * 20)
CHECKS = bytes.fromhex("a5" * 20)
COLD = bytes.fromhex("a6" * 20)

# Signers of fixed public test scalars, one per key kind. `validate_descriptor` verifies every birth proof, vote
# and possession proof offline by default, so the fixture below is signed for real.
SIGNER_A = signers.LocalP256Signer(int.from_bytes(bytes.fromhex("a1" * 32), "big"))
SIGNER_B = signers.LocalWebAuthnP256Signer(int.from_bytes(bytes.fromhex("b2" * 32), "big"))
SIGNER_C = signers.LocalSecp256k1Signer(bytes.fromhex("c3" * 32), kind=crypto.KIND_SECP256K1_RAW)
SIGNER_D = signers.LocalSecp256k1Signer(bytes.fromhex("d4" * 32), kind=crypto.KIND_SECP256K1_EIP712)
SIGNER_E = signers.LocalSecp256k1Signer(bytes.fromhex("e5" * 32), kind=crypto.KIND_SECP256K1_RAW)

SALT_0 = b"\x00" * 32
SALT_1 = bytes.fromhex("10" * 32)
SALT_2 = bytes.fromhex("20" * 32)
SALT_3 = bytes.fromhex("30" * 32)


@functools.lru_cache(maxsize=None)
def _slh_keypairs() -> tuple[tuple[bytes, bytes], tuple[bytes, bytes]]:
    """Two deterministic SLH-DSA-SHA2-128s `(sk, pk)` pairs, derived once: pure Python key generation is slow."""
    return oracle_slh.keypair(bytes([0xAA]) * 48), oracle_slh.keypair(bytes([0xBB]) * 48)


def _sign(signer: signers.CurveSigner, account: bytes, wrapped_digest: bytes, struct_hash: bytes) -> codec.CurveSig:
    """Sign the readable EIP-712 `struct_hash` with a kind 4 key, or the EIP-191 `wrapped_digest` with kinds 1-3."""
    typed = signer.kind == crypto.KIND_SECP256K1_EIP712
    return signer.sign_digest(account, struct_hash if typed else wrapped_digest)


def _commitment(seats: Sequence[signers.CurveSigner], pq_root: bytes, salt: bytes) -> bytes:
    slot_hashes = tuple(seat.slot_hash for seat in seats)
    return crypto.config_commitment(len(seats), slot_hashes, crypto.x_hash(pq_root, salt))


def _opening(
    seats: Sequence[signers.CurveSigner], voters: tuple[int, int], pq_root: bytes, salt: bytes, commitment: bytes
) -> codec.CurveOpening:
    i0, i1 = voters
    return codec.CurveOpening(
        n=len(seats),
        i0=i0,
        i1=i1,
        kind0=seats[i0].kind,
        key0=seats[i0].public_key,
        kind1=seats[i1].kind,
        key1=seats[i1].public_key,
        slot_hashes=tuple(seat.slot_hash for seat in seats),
        x=crypto.x_hash(pq_root, salt),
        c=commitment,
    )


def _votes(
    account: bytes,
    seats: Sequence[signers.CurveSigner],
    opening: codec.CurveOpening,
    op_digest: bytes,
    vote_struct: Callable[[int, bytes], bytes],
) -> tuple[codec.CurveSig, codec.CurveSig]:
    """Sign both votes of an update block: `GlauxVote` for kinds 1-3, the readable `vote_struct` for kind 4."""
    sig0, sig1 = (
        _sign(
            seats[voter],
            account,
            crypto.vote_digest(account, op_digest, voter, seats[voter].slot_hash),
            vote_struct(voter, seats[voter].slot_hash),
        )
        for voter in (opening.i0, opening.i1)
    )
    return sig0, sig1


def _classical_block(
    account: bytes,
    seats: Sequence[signers.CurveSigner],
    commitment: bytes,
    *,
    voters: tuple[int, int],
    update_nonce: int,
    op: int,
    index: int,
    pq_root: bytes,
    old_salt: bytes,
    new_salt: bytes,
    incoming: signers.CurveSigner | None = None,
) -> codec.UpdateBlock:
    """Build a `REPLACE`, `ADD` or `REMOVE` block with both votes and the incoming possession proof really signed."""
    opening = _opening(seats, voters, pq_root, old_salt, commitment)
    subject = crypto.ZERO_WORD if incoming is None else incoming.slot_hash
    op_digest = crypto.config_digest(account, update_nonce, op, index, subject, new_salt)
    sig0, sig1 = _votes(
        account,
        seats,
        opening,
        op_digest,
        lambda voter, slot: crypto.config_vote_struct_hash(update_nonce, op, index, subject, new_salt, voter, slot),
    )
    if incoming is None:
        return codec.UpdateBlock(
            opening=opening,
            sig0=sig0,
            sig1=sig1,
            op=op,
            index=index,
            pq_root=pq_root,
            old_salt=old_salt,
            new_salt=new_salt,
        )
    # The candidate signs the change itself: the `GlauxConfig` digest, or the struct as typed data for kind 4.
    change_struct = crypto.config_struct_hash(update_nonce, op, index, subject, new_salt)
    return codec.UpdateBlock(
        opening=opening,
        sig0=sig0,
        sig1=sig1,
        op=op,
        index=index,
        pq_root=pq_root,
        old_salt=old_salt,
        new_salt=new_salt,
        new_kind=incoming.kind,
        new_key=incoming.public_key,
        possession_sig=_sign(incoming, account, op_digest, change_struct),
    )


@functools.lru_cache(maxsize=None)
def _build_fixture_descriptor_cached(n: int, with_updates: bool) -> dict[str, object]:
    """Build the signed fixture once per `(n, with_updates)`: the two SLH-DSA signatures are slow in pure Python."""
    seats: list[signers.CurveSigner] = [SIGNER_A, SIGNER_B, SIGNER_C, SIGNER_D][:n]
    slot_hashes = tuple(seat.slot_hash for seat in seats)
    key_ids0 = (b"\x00" * 32,) * 4
    pq_epoch0 = 0
    pq_root0 = crypto.pq_root(pq_epoch0, key_ids0)
    x0 = crypto.x_hash(pq_root0, SALT_0)
    c0 = crypto.config_commitment(n, slot_hashes, x0)

    init_h = crypto.init_hash(IMPL)
    account = crypto.create2_address(c0, init_h, crypto.NICK)

    opening0 = codec.HashOpening(
        n=n,
        slot_hashes=slot_hashes,
        pq_epoch=pq_epoch0,
        key_ids=key_ids0,
        salt=SALT_0,
        pq_root=pq_root0,
        x=x0,
        c=c0,
    )
    birth_proofs = []
    for idx, seat in enumerate(seats):
        # Kinds 1-3 sign the EIP-191 wrapped `GlauxBirth` digest; kind 4 signs the struct as EIP-712 typed data.
        struct_hash, digest = crypto.birth_digest(account, c0, idx, seat.slot_hash)
        sig = _sign(seat, account, digest, struct_hash)
        birth_proofs.append(
            codec.BirthCurveProof(kind=seat.kind, key=seat.public_key, slot_hash=seat.slot_hash, sig=sig)
        )
    birth_seg = codec.BirthSegment(opening=opening0, curve_proofs=tuple(birth_proofs), pq_proofs=())
    birth_bytes = codec.encode_birth_segment(birth_seg)

    updates: list[dict[str, object]] = []
    cur_pq_epoch = pq_epoch0
    cur_key_ids = key_ids0
    cur_pq_root = pq_root0
    cur_salt = SALT_0
    cur_c = c0

    if with_updates:
        if n == 3:
            # Update 1: ADD D at index 3 using A (0) and C (2)
            b1 = _classical_block(
                account,
                seats,
                cur_c,
                voters=(0, 2),
                update_nonce=1,
                op=crypto.OP_ADD,
                index=3,
                pq_root=cur_pq_root,
                old_salt=cur_salt,
                new_salt=SALT_1,
                incoming=SIGNER_D,
            )
            seats.append(SIGNER_D)
            cur_salt = SALT_1
            cur_c = _commitment(seats, cur_pq_root, cur_salt)
            updates.append(
                {
                    "update_nonce": 1,
                    "op": "ADD",
                    "block_bytes": "0x" + codec.encode_update_block(b1).hex(),
                    "published_on": [{"chain_id": 11155111, "block_number": 102, "tx_hash": "0x" + "12" * 32}],
                }
            )
        else:
            # Update 1: REPLACE slot 0 (A -> E) using C (2) and D (3)
            b1 = _classical_block(
                account,
                seats,
                cur_c,
                voters=(2, 3),
                update_nonce=1,
                op=crypto.OP_REPLACE,
                index=0,
                pq_root=cur_pq_root,
                old_salt=cur_salt,
                new_salt=SALT_1,
                incoming=SIGNER_E,
            )
            seats[0] = SIGNER_E
            cur_salt = SALT_1
            cur_c = _commitment(seats, cur_pq_root, cur_salt)
            updates.append(
                {
                    "update_nonce": 1,
                    "op": "REPLACE",
                    "block_bytes": "0x" + codec.encode_update_block(b1).hex(),
                    "published_on": [{"chain_id": 11155111, "block_number": 102, "tx_hash": "0x" + "12" * 32}],
                }
            )

            # Update 2: INIT_RESERVE (m=0 -> m=2) using C (2) and D (3)
            keypairs = _slh_keypairs()
            new_ids = (crypto.key_id(keypairs[0][1]), b"\x00" * 32, crypto.key_id(keypairs[1][1]), b"\x00" * 32)
            new_pq_epoch = cur_pq_epoch + 1
            new_pq_root = crypto.pq_root(new_pq_epoch, new_ids)
            old_pq_root = cur_pq_root
            co2 = _opening(seats, (2, 3), old_pq_root, cur_salt, cur_c)
            # The subject of the `GlauxConfig` digest of an INIT_RESERVE is the new reserve root.
            d2 = crypto.config_digest(account, 2, crypto.OP_INIT_RESERVE, 0, new_pq_root, SALT_2)
            sig0, sig1 = _votes(
                account,
                seats,
                co2,
                d2,
                lambda voter, slot: crypto.reserve_config_vote_struct_hash(
                    2, old_pq_root, new_pq_epoch, new_ids, SALT_2, voter, slot
                ),
            )
            reserve_proofs = []
            for pos, (slh_sk, slh_pk) in zip((0, 2), keypairs, strict=True):
                # Each added reserve key signs its `GlauxPqReserveKey` digest: pure mode, empty context.
                reserve_digest = crypto.pq_reserve_key_digest(account, d2, old_pq_root, new_pq_root, pos, new_ids[pos])
                reserve_proofs.append(codec.PqSig(index=pos, pk=slh_pk, sig=oracle_slh.sign(slh_sk, reserve_digest)))
            b2 = codec.UpdateBlock(
                opening=co2,
                sig0=sig0,
                sig1=sig1,
                op=crypto.OP_INIT_RESERVE,
                index=0,
                pq_root=old_pq_root,
                old_salt=cur_salt,
                new_salt=SALT_2,
                new_key_ids=new_ids,
                old_pq_opening=codec.PqOpening(pq_epoch=cur_pq_epoch, key_ids=cur_key_ids, pq_root=old_pq_root),
                reserve_proofs=tuple(reserve_proofs),
            )
            cur_pq_epoch = new_pq_epoch
            cur_key_ids = new_ids
            cur_pq_root = new_pq_root
            cur_salt = SALT_2
            cur_c = _commitment(seats, cur_pq_root, cur_salt)
            updates.append(
                {
                    "update_nonce": 2,
                    "op": "INIT_RESERVE",
                    "block_bytes": "0x" + codec.encode_update_block(b2).hex(),
                    "published_on": [],
                }
            )

            # Update 3: REMOVE slot 3 using E (0) and C (2)
            b3 = _classical_block(
                account,
                seats,
                cur_c,
                voters=(0, 2),
                update_nonce=3,
                op=crypto.OP_REMOVE,
                index=3,
                pq_root=cur_pq_root,
                old_salt=cur_salt,
                new_salt=SALT_3,
            )
            seats = seats[:3]
            cur_salt = SALT_3
            cur_c = _commitment(seats, cur_pq_root, cur_salt)
            updates.append(
                {
                    "update_nonce": 3,
                    "op": "REMOVE",
                    "block_bytes": "0x" + codec.encode_update_block(b3).hex(),
                    "published_on": [],
                }
            )

    return {
        "schema": descriptor.DESCRIPTOR_SCHEMA,
        "protocol_version": "0.1.1",
        "account": "0x" + account.hex(),
        "deployment": {
            "deployer": "0x" + crypto.NICK.hex(),
            "implementation": "0x" + IMPL.hex(),
            "entry": "0x" + ENTRY.hex(),
            "p256_soft": "0x" + P256_SOFT.hex(),
            "slh_verifier": "0x" + SLH_VERIFIER.hex(),
            "checks": "0x" + CHECKS.hex(),
            "cold": "0x" + COLD.hex(),
            "init_hash": "0x" + init_h.hex(),
        },
        "birth": {
            "commitment": "0x" + c0.hex(),
            "segment_bytes": "0x" + birth_bytes.hex(),
            "anchor": {"chain_id": 11155111, "block_number": 100, "tx_hash": "0x" + "11" * 32},
        },
        "updates": updates,
        "snapshots": [
            {
                "chain_id": 11155111,
                "block_number": 103,
                "block_hash": "0x" + "aa" * 32,
                "update_nonce": len(updates),
                "pq_epoch": cur_pq_epoch,
                "commitment": "0x" + cur_c.hex(),
                "pq_root": "0x" + cur_pq_root.hex(),
                "mode_pq": False,
            },
            {
                "chain_id": 84532,
                "block_number": 200,
                "block_hash": "0x" + "bb" * 32,
                "update_nonce": 0,
                "pq_epoch": 0,
                "commitment": "0x" + c0.hex(),
                "pq_root": "0x" + pq_root0.hex(),
                "mode_pq": False,
            },
        ],
    }


def _build_fixture_descriptor(n: int = 4, *, with_updates: bool = True) -> dict[str, object]:
    """Return a private deep copy of the cached signed fixture, so that a caller can mutate it freely."""
    return copy.deepcopy(_build_fixture_descriptor_cached(n, with_updates))


@pytest.mark.parametrize("n", [3, 4])
def test_descriptor_roundtrip_and_state_derivation(n: int) -> None:
    """Valid 3-key and 4-key descriptors serialize, parse, and validate deterministically."""
    payload = _build_fixture_descriptor(n=n, with_updates=True)
    raw_json = json.dumps(payload)
    parsed = descriptor.load_descriptor_json(raw_json)
    derived = descriptor.validate_descriptor(parsed)
    assert derived.account == parsed.account
    assert derived.update_nonce == len(parsed.updates)
    if n == 4:
        assert derived.n == 3
        assert derived.pq_epoch == 1
        assert derived.salt == SALT_3
    else:
        assert derived.n == 4
        assert derived.pq_epoch == 0
        assert derived.salt == SALT_1
    assert descriptor.dump_descriptor_json(parsed) == descriptor.dump_descriptor_json(
        descriptor.load_descriptor_json(descriptor.dump_descriptor_json(parsed))
    )


def test_descriptor_rejects_secret_or_unknown_fields_and_duplicate_json_keys() -> None:
    """Private or signer-invocation metadata and duplicate JSON keys fail closed."""
    base = _build_fixture_descriptor(n=4, with_updates=False)
    for bad_key in ("private_key", "rpId", "credential_id", "derivation_path"):
        bad = dict(base)
        bad[bad_key] = "secret"
        with pytest.raises(descriptor.DescriptorError):
            descriptor.load_descriptor_json(json.dumps(bad))

    dup_json = '{"schema": "glaux.recovery-descriptor.v1", "schema": "glaux.recovery-descriptor.v1"}'
    with pytest.raises(descriptor.DescriptorError):
        descriptor.load_descriptor_json(dup_json)


def test_descriptor_rejects_bool_as_int_and_wrong_schema() -> None:
    """Booleans in integer fields and unknown schema strings fail closed."""
    bad_schema = _build_fixture_descriptor(n=4, with_updates=False)
    bad_schema["schema"] = "glaux.recovery-descriptor.v2"
    with pytest.raises(descriptor.DescriptorError):
        descriptor.load_descriptor_json(json.dumps(bad_schema))

    bad_bool = _build_fixture_descriptor(n=4, with_updates=False)
    bad_bool["birth"]["anchor"]["block_number"] = True  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        descriptor.load_descriptor_json(json.dumps(bad_bool))


def test_descriptor_rejects_mismatched_birth_and_create2_address() -> None:
    """CREATE2 address mismatch, wrong init_hash, or non-zero birth salt must fail."""
    bad_addr = _build_fixture_descriptor(n=4, with_updates=False)
    bad_addr["account"] = "0x" + "99" * 20
    with pytest.raises(descriptor.DescriptorError):
        descriptor.validate_descriptor(descriptor.load_descriptor_json(json.dumps(bad_addr)))

    bad_init = _build_fixture_descriptor(n=4, with_updates=False)
    bad_init["deployment"]["init_hash"] = "0x" + "77" * 32  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        descriptor.validate_descriptor(descriptor.load_descriptor_json(json.dumps(bad_init)))


def test_descriptor_rejects_equivocation_and_non_contiguous_updates() -> None:
    """Same-nonce conflicting blocks and non-contiguous update_nonce chains must fail."""
    base = _build_fixture_descriptor(n=4, with_updates=True)
    desc = descriptor.load_descriptor_json(json.dumps(base))
    u1 = desc.updates[0]
    u2 = desc.updates[1]

    # Idempotent identical entry is accepted
    descriptor.check_no_equivocation([u1], u1)

    # Conflicting entry at the same update_nonce raises EquivocationError
    conflict = descriptor.UpdateRecord(
        update_nonce=u1.update_nonce,
        op=u2.op,
        block_bytes=u2.block_bytes,
        published_on=u1.published_on,
    )
    with pytest.raises(descriptor.EquivocationError):
        descriptor.check_no_equivocation([u1], conflict)

    # Duplicate update_nonce inside descriptor fails validation
    bad_dup = _build_fixture_descriptor(n=4, with_updates=True)
    bad_dup["updates"][1]["update_nonce"] = 1  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        descriptor.validate_descriptor(descriptor.load_descriptor_json(json.dumps(bad_dup)))

    # Non-contiguous update_nonce (starts at 2)
    bad_gap = _build_fixture_descriptor(n=4, with_updates=True)
    bad_gap["updates"][0]["update_nonce"] = 2  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        descriptor.validate_descriptor(descriptor.load_descriptor_json(json.dumps(bad_gap)))


def test_descriptor_rejects_broken_chain_and_snapshot_mismatch() -> None:
    """Op label mismatch, broken commitment, or competing hashes for the same block fail."""
    bad_op = _build_fixture_descriptor(n=4, with_updates=True)
    bad_op["updates"][0]["op"] = "ADD"  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        descriptor.validate_descriptor(descriptor.load_descriptor_json(json.dumps(bad_op)))

    bad_snap = _build_fixture_descriptor(n=4, with_updates=True)
    bad_snap["snapshots"][0]["commitment"] = "0x" + "ff" * 32  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        descriptor.validate_descriptor(descriptor.load_descriptor_json(json.dumps(bad_snap)))

    dup_chain = _build_fixture_descriptor(n=4, with_updates=False)
    dup_chain["snapshots"][1]["chain_id"] = 11155111  # type: ignore[index]
    dup_chain["snapshots"][1]["block_number"] = dup_chain["snapshots"][0]["block_number"]  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        descriptor.validate_descriptor(descriptor.load_descriptor_json(json.dumps(dup_chain)))


def _validate(payload: dict[str, object]) -> descriptor.DerivedAccountState:
    return descriptor.validate_descriptor(descriptor.load_descriptor_json(json.dumps(payload)))


def test_descriptor_rejects_snapshot_ahead_of_history_and_checks_mode_pq_root() -> None:
    """A copy ahead of the held signed history fails; MODE_PQ snapshots still bind the PQ root."""
    ahead = _build_fixture_descriptor(n=4, with_updates=True)
    ahead["snapshots"][0]["update_nonce"] = 4  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        _validate(ahead)

    ahead_pq = _build_fixture_descriptor(n=4, with_updates=False)
    ahead_pq["snapshots"][1]["update_nonce"] = 1  # type: ignore[index]
    ahead_pq["snapshots"][1]["mode_pq"] = True  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        _validate(ahead_pq)

    wrong_root_pq = _build_fixture_descriptor(n=4, with_updates=True)
    wrong_root_pq["snapshots"][1]["mode_pq"] = True  # type: ignore[index]
    wrong_root_pq["snapshots"][1]["pq_root"] = "0x" + "ee" * 32  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        _validate(wrong_root_pq)

    # Control: under MODE_PQ the curve commitment is not maintained, so it is not compared.
    stale_commit_pq = _build_fixture_descriptor(n=4, with_updates=True)
    stale_commit_pq["snapshots"][1]["mode_pq"] = True  # type: ignore[index]
    stale_commit_pq["snapshots"][1]["commitment"] = "0x" + "ee" * 32  # type: ignore[index]
    assert _validate(stale_commit_pq).update_nonce == 3


def test_descriptor_rejects_non_canonical_deployment() -> None:
    """Only the fixed deployment factory and non-zero distinct components describe a glaux account."""
    base = _build_fixture_descriptor(n=4, with_updates=False)
    _validate(base)
    commitment = bytes.fromhex(base["birth"]["commitment"][2:])  # type: ignore[index]

    other_factory = bytes.fromhex("77" * 20)
    foreign = _build_fixture_descriptor(n=4, with_updates=False)
    foreign["deployment"]["deployer"] = "0x" + other_factory.hex()  # type: ignore[index]
    foreign["account"] = "0x" + crypto.create2_address(commitment, crypto.init_hash(IMPL), other_factory).hex()
    with pytest.raises(descriptor.DescriptorError):
        _validate(foreign)

    zero_impl = _build_fixture_descriptor(n=4, with_updates=False)
    zero_init_hash = crypto.init_hash(crypto.ZERO_ADDRESS)
    zero_impl["deployment"]["implementation"] = "0x" + crypto.ZERO_ADDRESS.hex()  # type: ignore[index]
    zero_impl["deployment"]["init_hash"] = "0x" + zero_init_hash.hex()  # type: ignore[index]
    zero_impl["account"] = "0x" + crypto.create2_address(commitment, zero_init_hash).hex()
    with pytest.raises(descriptor.DescriptorError):
        _validate(zero_impl)

    zero_soft = _build_fixture_descriptor(n=4, with_updates=False)
    zero_soft["deployment"]["p256_soft"] = "0x" + crypto.ZERO_ADDRESS.hex()  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        _validate(zero_soft)

    shared = _build_fixture_descriptor(n=4, with_updates=False)
    shared["deployment"]["entry"] = "0x" + CHECKS.hex()  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        _validate(shared)


def test_descriptor_rejects_update_published_twice_on_one_chain() -> None:
    """One update applies at most once per network copy, so published_on chain ids are distinct."""
    twice = _build_fixture_descriptor(n=4, with_updates=True)
    same_chain_again = {"chain_id": 11155111, "block_number": 150, "tx_hash": "0x" + "13" * 32}
    twice["updates"][0]["published_on"].append(same_chain_again)  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        _validate(twice)


def test_descriptor_loader_raises_only_descriptor_error_on_malformed_text() -> None:
    """Non-canonical hex with a trailing newline and JSON decoder limits fail as DescriptorError."""
    newline_hex = _build_fixture_descriptor(n=4, with_updates=False)
    newline_hex["account"] = newline_hex["account"][:-1] + "\n"  # type: ignore[index]
    with pytest.raises(descriptor.DescriptorError):
        descriptor.load_descriptor_json(json.dumps(newline_hex))

    with pytest.raises(descriptor.DescriptorError):
        descriptor.load_descriptor_json("[" * 100_000 + "]" * 100_000)
    with pytest.raises(descriptor.DescriptorError):
        descriptor.load_descriptor_json("1" * 5_000)


def _flip_bit(data: bytes) -> bytes:
    """Flip exactly one bit: the lowest bit of the last byte."""
    return data[:-1] + bytes([data[-1] ^ 0x01])


def _tamper_curve_sig(sig: codec.CurveSig) -> codec.CurveSig:
    return dataclasses.replace(sig, word0=_flip_bit(sig.word0))


def _tamper_birth_proof(payload: dict[str, object]) -> None:
    """Flip one bit in the birth proof signature of classical slot 0, leaving the opening untouched."""
    birth: Any = payload["birth"]
    segment, _ = codec.parse_birth_segment(bytes.fromhex(birth["segment_bytes"][2:]))
    proof = segment.curve_proofs[0]
    proofs = (dataclasses.replace(proof, sig=_tamper_curve_sig(proof.sig)), *segment.curve_proofs[1:])
    tampered = dataclasses.replace(segment, curve_proofs=proofs)
    birth["segment_bytes"] = "0x" + codec.encode_birth_segment(tampered).hex()


def _tamper_update(
    payload: dict[str, object], position: int, op: int, mutate: Callable[[codec.UpdateBlock], codec.UpdateBlock]
) -> None:
    """Re-encode the update block at `position` after `mutate`, which changes one signature and nothing else."""
    updates: Any = payload["updates"]
    block, _ = codec.parse_update_block(bytes.fromhex(updates[position]["block_bytes"][2:]))
    assert block.op == op
    updates[position]["block_bytes"] = "0x" + codec.encode_update_block(mutate(block)).hex()


def _tamper_vote(block: codec.UpdateBlock) -> codec.UpdateBlock:
    return dataclasses.replace(block, sig0=_tamper_curve_sig(block.sig0))


def _tamper_typed_vote(block: codec.UpdateBlock) -> codec.UpdateBlock:
    """Flip one bit of `sig1`, the vote of the second revealed voter, which must be a kind 4 EIP-712 seat."""
    assert block.opening.kind1 == crypto.KIND_SECP256K1_EIP712
    return dataclasses.replace(block, sig1=_tamper_curve_sig(block.sig1))


def _tamper_possession(block: codec.UpdateBlock) -> codec.UpdateBlock:
    assert block.possession_sig is not None
    return dataclasses.replace(block, possession_sig=_tamper_curve_sig(block.possession_sig))


def _tamper_reserve_proof(block: codec.UpdateBlock) -> codec.UpdateBlock:
    proof = block.reserve_proofs[0]
    proofs = (dataclasses.replace(proof, sig=_flip_bit(proof.sig)), *block.reserve_proofs[1:])
    return dataclasses.replace(block, reserve_proofs=proofs)


PQ_BIRTH_INDEX = 1


@functools.lru_cache(maxsize=None)
def _build_pq_birth_descriptor_cached() -> dict[str, object]:
    """Build once a signed descriptor born with one reserve key: SLH-DSA signing is slow in pure Python.

    The birth opens `pq_epoch` 1 with the fingerprint of that key at position `PQ_BIRTH_INDEX`. Its segment carries
    the `GlauxBirthPq` possession proof of the key after the `GlauxBirth` proofs of the four classical seats.
    """
    seats: tuple[signers.CurveSigner, ...] = (SIGNER_A, SIGNER_B, SIGNER_C, SIGNER_D)
    slot_hashes = tuple(seat.slot_hash for seat in seats)
    slh_sk, slh_pk = _slh_keypairs()[0]
    key_ids = tuple(crypto.key_id(slh_pk) if pos == PQ_BIRTH_INDEX else crypto.ZERO_WORD for pos in range(4))
    pq_epoch = 1
    pq_root = crypto.pq_root(pq_epoch, key_ids)
    x = crypto.x_hash(pq_root, SALT_0)
    commitment = crypto.config_commitment(len(seats), slot_hashes, x)
    account = crypto.create2_address(commitment, crypto.init_hash(IMPL), crypto.NICK)

    opening = codec.HashOpening(
        n=len(seats),
        slot_hashes=slot_hashes,
        pq_epoch=pq_epoch,
        key_ids=key_ids,
        salt=SALT_0,
        pq_root=pq_root,
        x=x,
        c=commitment,
    )
    curve_proofs = []
    for idx, seat in enumerate(seats):
        struct_hash, digest = crypto.birth_digest(account, commitment, idx, seat.slot_hash)
        sig = _sign(seat, account, digest, struct_hash)
        curve_proofs.append(
            codec.BirthCurveProof(kind=seat.kind, key=seat.public_key, slot_hash=seat.slot_hash, sig=sig)
        )
    # The reserve key signs its `GlauxBirthPq` digest: pure mode, empty context.
    pq_digest = crypto.birth_pq_digest(account, commitment, PQ_BIRTH_INDEX, key_ids[PQ_BIRTH_INDEX])
    pq_proof = codec.PqSig(index=PQ_BIRTH_INDEX, pk=slh_pk, sig=oracle_slh.sign(slh_sk, pq_digest))
    segment = codec.BirthSegment(opening=opening, curve_proofs=tuple(curve_proofs), pq_proofs=(pq_proof,))

    # The deployment, the anchor and the two network copies are those of the fixture without updates; the account,
    # the birth and the configuration each copy holds are replaced by the ones of this birth.
    payload = copy.deepcopy(_build_fixture_descriptor_cached(4, False))
    payload["account"] = "0x" + account.hex()
    birth: Any = payload["birth"]
    birth["commitment"] = "0x" + commitment.hex()
    birth["segment_bytes"] = "0x" + codec.encode_birth_segment(segment).hex()
    snapshots: Any = payload["snapshots"]
    for snapshot in snapshots:
        snapshot["pq_epoch"] = pq_epoch
        snapshot["commitment"] = "0x" + commitment.hex()
        snapshot["pq_root"] = "0x" + pq_root.hex()
    return payload


def _tamper_birth_pq_proof(payload: dict[str, object]) -> None:
    """Change one byte of the `GlauxBirthPq` proof signature by one bit, leaving its key and the opening untouched."""
    birth: Any = payload["birth"]
    segment, _ = codec.parse_birth_segment(bytes.fromhex(birth["segment_bytes"][2:]))
    proof = segment.pq_proofs[0]
    proofs = (dataclasses.replace(proof, sig=_flip_bit(proof.sig)), *segment.pq_proofs[1:])
    tampered = dataclasses.replace(segment, pq_proofs=proofs)
    birth["segment_bytes"] = "0x" + codec.encode_birth_segment(tampered).hex()


def test_descriptor_rejects_tampered_birth_update_possession_and_slh_signatures() -> None:
    """One flipped signature bit fails the default offline verification; `verify_signatures=False` skips only that."""
    cases: list[tuple[str, Callable[[dict[str, object]], None]]] = [
        ("birth proof of classical slot 0 is not a valid kind 1 signature", _tamper_birth_proof),
        (
            "update_nonce=1 vote of slot 2 is not a valid kind 3 signature",
            lambda payload: _tamper_update(payload, 0, crypto.OP_REPLACE, _tamper_vote),
        ),
        (
            # The second voter of the REPLACE is the kind 4 seat: it signs the readable `GlauxConfigVote`.
            "update_nonce=1 vote of slot 3 is not a valid kind 4 signature",
            lambda payload: _tamper_update(payload, 0, crypto.OP_REPLACE, _tamper_typed_vote),
        ),
        (
            "update_nonce=1 possession proof of the incoming key is not a valid kind 3 signature",
            lambda payload: _tamper_update(payload, 0, crypto.OP_REPLACE, _tamper_possession),
        ),
        (
            # The same seat votes on the INIT_RESERVE, where kind 4 signs the readable `GlauxReserveConfigVote`.
            "update_nonce=2 vote of slot 3 is not a valid kind 4 signature",
            lambda payload: _tamper_update(payload, 1, crypto.OP_INIT_RESERVE, _tamper_typed_vote),
        ),
        (
            "update_nonce=2 possession proof of PQ key 0 is not a valid SLH-DSA signature",
            lambda payload: _tamper_update(payload, 1, crypto.OP_INIT_RESERVE, _tamper_reserve_proof),
        ),
    ]
    untouched = _validate(_build_fixture_descriptor(n=4, with_updates=True))

    for message, tamper in cases:
        payload = _build_fixture_descriptor(n=4, with_updates=True)
        tamper(payload)
        parsed = descriptor.load_descriptor_json(json.dumps(payload))
        with pytest.raises(descriptor.DescriptorError, match=message):
            descriptor.validate_descriptor(parsed)
        # Signatures enter no commitment: structure alone derives the same state as the untouched history.
        assert descriptor.validate_descriptor(parsed, verify_signatures=False) == untouched, message

    # The flag switches off signature verification only: a structural break still fails without it.
    broken = _build_fixture_descriptor(n=4, with_updates=True)
    _tamper_birth_proof(broken)
    snapshots: Any = broken["snapshots"]
    snapshots[0]["commitment"] = "0x" + "ff" * 32
    with pytest.raises(descriptor.DescriptorError, match="disagrees with derived state"):
        descriptor.validate_descriptor(descriptor.load_descriptor_json(json.dumps(broken)), verify_signatures=False)

    # Birth PQ proof (`GlauxBirthPq`): a reserve key held from birth, at pq_epoch 1, proves possession with SLH-DSA
    # over `crypto.birth_pq_digest`. The untouched birth passes the default verification with its proof checked.
    pq_born = _validate(copy.deepcopy(_build_pq_birth_descriptor_cached()))
    assert pq_born.pq_epoch == 1
    assert [pos for pos, word in enumerate(pq_born.key_ids) if word != crypto.ZERO_WORD] == [PQ_BIRTH_INDEX]

    # One changed byte of that proof fails it, and only the signature verification notices.
    pq_tampered = copy.deepcopy(_build_pq_birth_descriptor_cached())
    _tamper_birth_pq_proof(pq_tampered)
    pq_parsed = descriptor.load_descriptor_json(json.dumps(pq_tampered))
    pq_message = f"birth proof of PQ key {PQ_BIRTH_INDEX} is not a valid SLH-DSA signature"
    with pytest.raises(descriptor.DescriptorError, match=pq_message):
        descriptor.validate_descriptor(pq_parsed)
    assert descriptor.validate_descriptor(pq_parsed, verify_signatures=False) == pq_born


def _sdk_upgrade_record() -> dict[str, object]:
    return {
        "epoch": 1,
        "target": "0x" + "12" * 20,
        "code_hash": "0x" + "34" * 32,
        "scheme": "0x" + "00" * 20,
        "scheme_epoch": 0,
        "scheme_code_hash": "0x" + "00" * 32,
        "publication_key": "0x" + "56" * 32,
    }


@pytest.mark.parametrize(
    "version,mode_pq,upgrade_state",
    [
        ("0.4.0", False, "absent"),
        ("0.5.0", False, "base"),
        ("0.5.0", True, "base"),
        ("0.5.0", True, "upgraded"),
    ],
)
def test_sdk_snapshot_wire_roundtrip(tmp_path: Path, version: str, mode_pq: bool, upgrade_state: str) -> None:
    payload = _build_fixture_descriptor(with_updates=mode_pq)
    payload["protocol_version"] = version
    base = payload["snapshots"][0]
    later = {**base, "block_number": base["block_number"] + 1, "mode_pq": mode_pq}
    if upgrade_state != "absent":
        base["upgrade"] = None
        later["upgrade"] = _sdk_upgrade_record() if upgrade_state == "upgraded" else None
    payload["snapshots"] = [later, base]
    parsed = descriptor.load_descriptor_json(json.dumps(payload))
    descriptor.validate_descriptor(parsed)
    exported = descriptor.dump_descriptor_json(parsed)
    assert json.loads(exported) == payload
    path = tmp_path / "descriptor.json"
    path.write_text(exported, encoding="utf-8")
    assert cli.main(["validate-descriptor", "--descriptor", str(path)]) == 0


@pytest.mark.parametrize(
    "key,invalid",
    [
        ("epoch", 0),
        ("epoch", 2**32),
        ("epoch", True),
        ("target", "0x11"),
        ("code_hash", "0x22"),
        ("code_hash", "0x" + "00" * 32),
        ("unknown", 1),
    ],
)
def test_invalid_snapshot_upgrade(key: str, invalid: object) -> None:
    payload = _build_fixture_descriptor(with_updates=False)
    payload["snapshots"][0]["upgrade"] = {**_sdk_upgrade_record(), key: invalid}
    with pytest.raises(descriptor.DescriptorError):
        _validate(payload)


def test_same_chain_snapshot_contradictions() -> None:
    payload = _build_fixture_descriptor(with_updates=False)
    base = {**payload["snapshots"][0], "upgrade": None}
    upgraded = {**base, "upgrade": _sdk_upgrade_record(), "block_number": base["block_number"] + 1}
    for conflict in (
        {"upgrade": None},
        {"upgrade": {**upgraded["upgrade"], "target": "0x" + "13" * 20}},
        {"upgrade": {**upgraded["upgrade"], "scheme": "0x" + "34" * 20, "scheme_code_hash": "0x" + "ef" * 32}},
        {"block_number": upgraded["block_number"], "block_hash": "0x" + "bb" * 32},
    ):
        later = {**upgraded, "block_number": upgraded["block_number"] + 1, **conflict}
        with pytest.raises(descriptor.DescriptorError):
            _validate({**payload, "snapshots": [later, base, upgraded]})
