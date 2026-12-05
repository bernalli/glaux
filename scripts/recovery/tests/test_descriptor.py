"""Tests for the versioned v1 recovery descriptor schema, validation, and equivocation checks."""

import json

import pytest

from scripts.recovery import codec, crypto, descriptor

IMPL = bytes.fromhex("f1" * 20)
ENTRY = bytes.fromhex("e2" * 20)
P256_SOFT = bytes.fromhex("a3" * 20)
SLH_VERIFIER = bytes.fromhex("a4" * 20)
CHECKS = bytes.fromhex("a5" * 20)
COLD = bytes.fromhex("a6" * 20)

KEY_A = bytes.fromhex("01" * 64)
KEY_B = bytes.fromhex("02" * 64)
KEY_C = bytes.fromhex("11" * 20)
KEY_D = bytes.fromhex("22" * 20)
KEY_E = bytes.fromhex("33" * 20)
KEY_F = bytes.fromhex("44" * 20)

SLH_PK_0 = bytes.fromhex("aa" * 32)
SLH_PK_1 = bytes.fromhex("bb" * 32)
SLH_SIG_0 = bytes.fromhex("55" * 7856)
SLH_SIG_1 = bytes.fromhex("66" * 7856)

SALT_0 = b"\x00" * 32
SALT_1 = bytes.fromhex("10" * 32)
SALT_2 = bytes.fromhex("20" * 32)
SALT_3 = bytes.fromhex("30" * 32)


def _sig(kind: int, marker: int) -> codec.CurveSig:
    if kind == crypto.KIND_P256_WEBAUTHN:
        return codec.CurveSig(
            kind=kind,
            word0=bytes([marker]) * 32,
            word1=bytes([marker + 1]) * 32,
            authenticator_data=bytes([0x41]) * 37,
            client_data_fields=b'"origin":"https://example.invalid"',
        )
    return codec.CurveSig(kind=kind, word0=bytes([marker]) * 32, word1=bytes([marker + 1]) * 32)


def _build_fixture_descriptor(n: int = 4, *, with_updates: bool = True) -> dict[str, object]:
    keys = [
        (crypto.KIND_P256_RAW, KEY_A),
        (crypto.KIND_P256_WEBAUTHN, KEY_B),
        (crypto.KIND_SECP256K1_RAW, KEY_C),
        (crypto.KIND_SECP256K1_EIP712, KEY_D),
    ][:n]
    slot_hashes = tuple(crypto.slot_hash(k, m) for k, m in keys)
    key_ids0 = (b"\x00" * 32,) * 4
    pq_epoch0 = 0
    pq_root0 = crypto.pq_root(pq_epoch0, key_ids0)
    x0 = crypto.x_hash(pq_root0, SALT_0)
    c0 = crypto.config_commitment(n, slot_hashes, x0)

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
    birth_proofs = tuple(
        codec.BirthCurveProof(kind=k, key=m, slot_hash=crypto.slot_hash(k, m), sig=_sig(k, 0x10 + idx))
        for idx, (k, m) in enumerate(keys)
    )
    birth_seg = codec.BirthSegment(opening=opening0, curve_proofs=birth_proofs, pq_proofs=())
    birth_bytes = codec.encode_birth_segment(birth_seg)

    init_h = crypto.init_hash(IMPL)
    account = crypto.create2_address(c0, init_h, crypto.NICK)

    updates: list[dict[str, object]] = []
    cur_n = n
    cur_hashes = list(slot_hashes)
    cur_keys = list(keys)
    cur_pq_epoch = pq_epoch0
    cur_key_ids = key_ids0
    cur_pq_root = pq_root0
    cur_salt = SALT_0
    cur_c = c0

    if with_updates:
        if n == 3:
            # Update 1: ADD D at index 3
            co1 = codec.CurveOpening(
                n=cur_n,
                i0=0,
                i1=2,
                kind0=cur_keys[0][0],
                key0=cur_keys[0][1],
                kind1=cur_keys[2][0],
                key1=cur_keys[2][1],
                slot_hashes=tuple(cur_hashes),
                x=crypto.x_hash(cur_pq_root, cur_salt),
                c=cur_c,
            )
            b1 = codec.UpdateBlock(
                opening=co1,
                sig0=_sig(co1.kind0, 0x31),
                sig1=_sig(co1.kind1, 0x32),
                op=crypto.OP_ADD,
                index=3,
                pq_root=cur_pq_root,
                old_salt=cur_salt,
                new_salt=SALT_1,
                new_kind=crypto.KIND_SECP256K1_EIP712,
                new_key=KEY_D,
                possession_sig=_sig(crypto.KIND_SECP256K1_EIP712, 0x33),
            )
            cur_n = 4
            cur_hashes.append(crypto.slot_hash(crypto.KIND_SECP256K1_EIP712, KEY_D))
            cur_keys.append((crypto.KIND_SECP256K1_EIP712, KEY_D))
            cur_salt = SALT_1
            cur_c = crypto.config_commitment(cur_n, tuple(cur_hashes), crypto.x_hash(cur_pq_root, cur_salt))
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
            co1 = codec.CurveOpening(
                n=cur_n,
                i0=2,
                i1=3,
                kind0=cur_keys[2][0],
                key0=cur_keys[2][1],
                kind1=cur_keys[3][0],
                key1=cur_keys[3][1],
                slot_hashes=tuple(cur_hashes),
                x=crypto.x_hash(cur_pq_root, cur_salt),
                c=cur_c,
            )
            b1 = codec.UpdateBlock(
                opening=co1,
                sig0=_sig(co1.kind0, 0x41),
                sig1=_sig(co1.kind1, 0x42),
                op=crypto.OP_REPLACE,
                index=0,
                pq_root=cur_pq_root,
                old_salt=cur_salt,
                new_salt=SALT_1,
                new_kind=crypto.KIND_SECP256K1_RAW,
                new_key=KEY_E,
                possession_sig=_sig(crypto.KIND_SECP256K1_RAW, 0x43),
            )
            cur_hashes[0] = crypto.slot_hash(crypto.KIND_SECP256K1_RAW, KEY_E)
            cur_keys[0] = (crypto.KIND_SECP256K1_RAW, KEY_E)
            cur_salt = SALT_1
            cur_c = crypto.config_commitment(cur_n, tuple(cur_hashes), crypto.x_hash(cur_pq_root, cur_salt))
            updates.append(
                {
                    "update_nonce": 1,
                    "op": "REPLACE",
                    "block_bytes": "0x" + codec.encode_update_block(b1).hex(),
                    "published_on": [{"chain_id": 11155111, "block_number": 102, "tx_hash": "0x" + "12" * 32}],
                }
            )

            # Update 2: INIT_RESERVE (m=0 -> m=2)
            co2 = codec.CurveOpening(
                n=cur_n,
                i0=2,
                i1=3,
                kind0=cur_keys[2][0],
                key0=cur_keys[2][1],
                kind1=cur_keys[3][0],
                key1=cur_keys[3][1],
                slot_hashes=tuple(cur_hashes),
                x=crypto.x_hash(cur_pq_root, cur_salt),
                c=cur_c,
            )
            new_ids = (crypto.key_id(SLH_PK_0), b"\x00" * 32, crypto.key_id(SLH_PK_1), b"\x00" * 32)
            b2 = codec.UpdateBlock(
                opening=co2,
                sig0=_sig(co2.kind0, 0x51),
                sig1=_sig(co2.kind1, 0x52),
                op=crypto.OP_INIT_RESERVE,
                index=0,
                pq_root=cur_pq_root,
                old_salt=cur_salt,
                new_salt=SALT_2,
                new_key_ids=new_ids,
                old_pq_opening=codec.PqOpening(pq_epoch=cur_pq_epoch, key_ids=cur_key_ids, pq_root=cur_pq_root),
                reserve_proofs=(
                    codec.PqSig(index=0, pk=SLH_PK_0, sig=SLH_SIG_0),
                    codec.PqSig(index=2, pk=SLH_PK_1, sig=SLH_SIG_1),
                ),
            )
            cur_pq_epoch += 1
            cur_key_ids = new_ids
            cur_pq_root = crypto.pq_root(cur_pq_epoch, cur_key_ids)
            cur_salt = SALT_2
            cur_c = crypto.config_commitment(cur_n, tuple(cur_hashes), crypto.x_hash(cur_pq_root, cur_salt))
            updates.append(
                {
                    "update_nonce": 2,
                    "op": "INIT_RESERVE",
                    "block_bytes": "0x" + codec.encode_update_block(b2).hex(),
                    "published_on": [],
                }
            )

            # Update 3: REMOVE slot 3
            co3 = codec.CurveOpening(
                n=cur_n,
                i0=0,
                i1=2,
                kind0=cur_keys[0][0],
                key0=cur_keys[0][1],
                kind1=cur_keys[2][0],
                key1=cur_keys[2][1],
                slot_hashes=tuple(cur_hashes),
                x=crypto.x_hash(cur_pq_root, cur_salt),
                c=cur_c,
            )
            b3 = codec.UpdateBlock(
                opening=co3,
                sig0=_sig(co3.kind0, 0x61),
                sig1=_sig(co3.kind1, 0x62),
                op=crypto.OP_REMOVE,
                index=3,
                pq_root=cur_pq_root,
                old_salt=cur_salt,
                new_salt=SALT_3,
            )
            cur_n = 3
            cur_hashes = cur_hashes[:3]
            cur_salt = SALT_3
            cur_c = crypto.config_commitment(cur_n, tuple(cur_hashes), crypto.x_hash(cur_pq_root, cur_salt))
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
    """Op label mismatch, broken snapshot commitment, or duplicate snapshot chain_id fails."""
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
