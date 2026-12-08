"""Parity and boundary tests for the independent recovery crypto and codec modules."""

import ast
import dataclasses
from pathlib import Path

import eth_abi
import pytest
from eth_utils import keccak

from scripts.oracle.glaux_oracle import commitment as oracle_commitment
from scripts.oracle.glaux_oracle import consts as oracle_consts
from scripts.oracle.glaux_oracle import digest as oracle_digest
from scripts.oracle.glaux_oracle import encoding as oracle_encoding
from scripts.oracle.glaux_oracle.errors import GlauxError as OracleError
from scripts.recovery import codec, crypto

RECOVERY_DIR = Path(__file__).resolve().parents[1]
ADDR_A = bytes.fromhex("11" * 20)
ADDR_B = bytes.fromhex("22" * 20)
ADDR_C = bytes.fromhex("33" * 20)
ADDR_D = bytes.fromhex("44" * 20)
P256_KEY_0 = bytes.fromhex("01" * 64)
P256_KEY_1 = bytes.fromhex("02" * 64)
SLH_PK_0 = bytes.fromhex("aa" * 32)
SLH_PK_1 = bytes.fromhex("bb" * 32)
SLH_SIG_0 = bytes.fromhex("55" * 7856)
SLH_SIG_1 = bytes.fromhex("66" * 7856)
WORD_0 = bytes.fromhex("10" * 32)
WORD_1 = bytes.fromhex("20" * 32)
SALT_0 = b"\x00" * 32
SALT_1 = bytes.fromhex("ab" * 32)
SALT_2 = bytes.fromhex("cd" * 32)
ACCOUNT = bytes.fromhex("de" * 20)
IMPL = bytes.fromhex("f1" * 20)


def _sig_fixed(kind: int, byte_val: int) -> codec.CurveSig:
    return codec.CurveSig(
        kind=kind,
        word0=bytes([byte_val]) * 32,
        word1=bytes([byte_val + 1]) * 32,
    )


def _sig_webauthn(byte_val: int) -> codec.CurveSig:
    return codec.CurveSig(
        kind=crypto.KIND_P256_WEBAUTHN,
        word0=bytes([byte_val]) * 32,
        word1=bytes([byte_val + 1]) * 32,
        authenticator_data=bytes([0x41]) * 37,
        client_data_fields=b'"origin":"https://example.invalid"',
    )


def _to_oracle_sig(sig: codec.CurveSig) -> oracle_encoding.CurveSig:
    return oracle_encoding.CurveSig(
        sig.kind,
        sig.word0,
        sig.word1,
        sig.authenticator_data,
        sig.client_data_fields,
    )


def _make_opening_and_state(
    n: int = 4,
    i0: int = 0,
    i1: int = 1,
    pq_epoch: int = 0,
    key_ids: tuple[bytes, ...] | None = None,
    salt: bytes = SALT_0,
) -> tuple[codec.CurveOpening, tuple[bytes, ...], bytes, bytes, bytes]:
    if key_ids is None:
        key_ids = (b"\x00" * 32,) * 4
    keys: list[tuple[int, bytes]] = [
        (crypto.KIND_P256_RAW, P256_KEY_0),
        (crypto.KIND_P256_WEBAUTHN, P256_KEY_1),
        (crypto.KIND_SECP256K1_RAW, ADDR_C),
        (crypto.KIND_SECP256K1_EIP712, ADDR_D),
    ][:n]
    slot_hashes = tuple(crypto.slot_hash(kind, key) for kind, key in keys)
    root = crypto.pq_root(pq_epoch, key_ids)
    x = crypto.x_hash(root, salt)
    c = crypto.config_commitment(n, slot_hashes, x)
    opening = codec.CurveOpening(
        n=n,
        i0=i0,
        i1=i1,
        kind0=keys[i0][0],
        key0=keys[i0][1],
        kind1=keys[i1][0],
        key1=keys[i1][1],
        slot_hashes=slot_hashes,
        x=x,
        c=c,
    )
    return opening, slot_hashes, root, x, c


def test_runtime_modules_do_not_import_oracle() -> None:
    """Client recovery modules must never import the reference oracle at runtime."""
    runtime_files = [path for path in sorted(RECOVERY_DIR.glob("*.py"))]
    assert len(runtime_files) >= 4
    for path in runtime_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "oracle" not in alias.name, f"forbidden import {alias.name} in {path.name}"
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                assert "oracle" not in module, f"forbidden from-import {module} in {path.name}"
                for alias in node.names:
                    assert "oracle" not in alias.name, f"forbidden imported name {alias.name} in {path.name}"


def test_constants_match_reference_oracle() -> None:
    """Selectors, typehashes, event topics, state bits, and NICK match the reference oracle."""
    assert crypto.NICK == oracle_consts.NICK
    assert crypto.SEL_SPEND == oracle_consts.SEL_SPEND
    assert crypto.SEL_UPDATE_SPEND == oracle_consts.SEL_UPDATE_SPEND
    assert crypto.SEL_CONFIG == oracle_consts.SEL_CONFIG
    assert crypto.SEL_PQ_CERT == oracle_consts.SEL_PQ_CERT
    assert crypto.SEL_MIGRA == oracle_consts.SEL_MIGRA
    assert crypto.SEL_PQ_SPEND == oracle_consts.SEL_PQ_SPEND
    assert crypto.SEL_PQ_MODULE == oracle_consts.SEL_PQ_MODULE
    assert crypto.SEL_PUBLISH == oracle_consts.SEL_PUBLISH
    assert crypto.SEL_INIT == oracle_consts.SEL_INIT
    assert crypto.SEL_EXEC4337 == oracle_consts.SEL_EXEC4337
    assert crypto.ABI_STATE == oracle_consts.ABI_STATE
    assert crypto.ABI_MODULE == oracle_consts.ABI_MODULE
    assert crypto.ABI_INIT_HASH == oracle_consts.ABI_INIT_HASH
    assert crypto.ABI_PQ_ROOT == oracle_consts.ABI_PQ_ROOT
    assert crypto.VOTE_TYPEHASH == oracle_consts.VOTE_TYPEHASH
    assert crypto.SPEND_TYPEHASH == oracle_consts.SPEND_TYPEHASH
    assert crypto.CALL_TYPEHASH == oracle_consts.CALL_TYPEHASH
    assert crypto.CONFIG_TYPEHASH == oracle_consts.CONFIG_TYPEHASH
    assert crypto.BIRTH_TYPEHASH == oracle_consts.BIRTH_TYPEHASH
    assert crypto.BIRTHPQ_TYPEHASH == oracle_consts.BIRTHPQ_TYPEHASH
    assert crypto.PQRESERVEKEY_TYPEHASH == oracle_consts.PQRESERVEKEY_TYPEHASH
    assert crypto.CONFIG_VOTE_TYPEHASH == oracle_consts.CONFIG_VOTE_TYPEHASH
    assert crypto.RESERVE_CONFIG_VOTE_TYPEHASH == oracle_consts.RESERVE_CONFIG_VOTE_TYPEHASH
    assert crypto.SPEND_VOTE_TYPEHASH == oracle_consts.SPEND_VOTE_TYPEHASH
    assert crypto.USEROP_VOTE_TYPEHASH == oracle_consts.USEROP_VOTE_TYPEHASH
    assert crypto.MESSAGE_VOTE_TYPEHASH == oracle_consts.MESSAGE_VOTE_TYPEHASH
    assert crypto.DOMAIN_TYPEHASH == oracle_consts.EIP712_DOMAIN_TYPEHASH
    assert crypto.TOPIC_KEY_CHANGED == oracle_consts.TOPIC_KEY_CHANGED
    assert crypto.TOPIC_PQ_CHANGED == oracle_consts.TOPIC_PQ_CHANGED
    assert crypto.TOPIC_MIGRATED == oracle_consts.TOPIC_MIGRATED
    assert crypto.TOPIC_MODULE_CHANGED == oracle_consts.TOPIC_MODULE_CHANGED
    assert crypto.TOPIC_CONFIGURED == oracle_consts.TOPIC_CONFIGURED
    assert crypto.TOPIC_DISCOVER == oracle_consts.TOPIC_DISCOVER
    assert crypto.MODE_PQ == oracle_consts.MODE_PQ
    assert crypto.LOCK == oracle_consts.LOCK
    assert crypto.ROTATED == oracle_consts.ROTATED
    assert crypto.UPGRADED == oracle_consts.UPGRADED
    assert crypto.ANCHORED == oracle_consts.ANCHORED


def test_commitment_clone_and_digest_parity() -> None:
    """Commitments, CREATE2 clone derivation, state decoding, and digests match the oracle."""
    opening, slot_hashes, root, x, c = _make_opening_and_state(
        n=4,
        pq_epoch=1,
        key_ids=(crypto.key_id(SLH_PK_0), b"\x00" * 32, crypto.key_id(SLH_PK_1), b"\x00" * 32),
        salt=SALT_1,
    )
    o_slot_hashes = tuple(
        oracle_commitment.slot_hash(k, m) for k, m in ((1, P256_KEY_0), (2, P256_KEY_1), (3, ADDR_C), (4, ADDR_D))
    )
    assert slot_hashes == o_slot_hashes
    o_root = oracle_commitment.pq_root(
        1, (oracle_commitment.key_id(SLH_PK_0), b"\x00" * 32, oracle_commitment.key_id(SLH_PK_1), b"\x00" * 32)
    )
    assert root == o_root
    assert x == oracle_commitment.x_value(o_root, SALT_1)
    assert c == oracle_commitment.commitment(4, o_slot_hashes, x)

    assert crypto.clone_runtime(IMPL) == oracle_consts.clone_runtime(IMPL)
    assert crypto.clone_init_code(IMPL) == oracle_consts.clone_init_code(IMPL)
    init_h = crypto.init_hash(IMPL)
    assert init_h == oracle_consts.init_hash(IMPL)
    acct = crypto.create2_address(c, init_h)
    assert acct == oracle_commitment.create2_address(c, init_h)

    st_anchored = crypto.ANCHORED | (7 << 40) | 12 | ((int.from_bytes(c, "big") >> 64) << 64)
    assert crypto.check_commitment(st_anchored | crypto.ROTATED, c, acct, init_h) is True
    # Without ROTATED the check fails closed, although `c` is the CREATE2 salt of `acct` and its high bits are stored.
    assert crypto.create2_address(c, init_h) == acct
    assert crypto.check_commitment(st_anchored, c, acct, init_h) is False
    assert crypto.check_commitment(0, c, acct, init_h) is False
    for word in (st_anchored, st_anchored | crypto.ROTATED, 0):
        assert crypto.check_commitment(word, c, acct, init_h) is oracle_commitment.check_commitment(
            word, c, acct, init_h
        )
    # One flipped bit in the stored 192-bit prefix fails; the low 64 bits of `c` are not stored and not compared.
    assert crypto.check_commitment((st_anchored | crypto.ROTATED) ^ (1 << 64), c, acct, init_h) is False
    low_bit_flipped = c[:-1] + bytes([c[-1] ^ 0x01])
    assert crypto.check_commitment(st_anchored | crypto.ROTATED, low_bit_flipped, acct, init_h) is True
    snap = crypto.decode_state_word(st_anchored | crypto.ROTATED | crypto.MODE_PQ)
    assert snap.spend_nonce == 12
    assert snap.update_nonce == 7
    assert snap.mode_pq is True
    assert snap.lock is False
    assert snap.rotated is True
    assert snap.upgraded is False
    assert snap.anchored is True

    calls = (
        crypto.CallSpec(to=ADDR_A, value=0, min_call_gas=25_000, data=b""),
        crypto.CallSpec(to=ADDR_B, value=10**18, min_call_gas=120_000, data=b"\xaa\xbb\xcc\xdd"),
    )
    o_calls = oracle_encoding.Calls(
        tuple(oracle_encoding.Call(item.to, item.value, item.min_call_gas, item.data) for item in calls)
    )
    assert crypto.calls_hash(calls) == oracle_digest.calls_hash(o_calls)
    assert crypto.spend_digest(acct, 8453, 12, 1_900_000_000, crypto.calls_hash(calls)) == oracle_digest.spend_digest(
        acct, 8453, 12, 1_900_000_000, oracle_digest.calls_hash(o_calls)
    )
    assert crypto.config_digest(acct, 3, crypto.OP_REPLACE, 0, WORD_0, SALT_2) == oracle_digest.config_digest(
        acct, 3, crypto.OP_REPLACE, 0, WORD_0, SALT_2
    )
    assert crypto.vote_digest(acct, WORD_0, 2, slot_hashes[2]) == oracle_digest.vote_digest(
        acct, WORD_0, 2, slot_hashes[2]
    )
    assert crypto.birth_digest(acct, c, 1, slot_hashes[1]) == oracle_digest.birth_digest(acct, c, 1, slot_hashes[1])
    assert crypto.eip712_typed_digest(acct, WORD_1) == oracle_digest.eip712_typed_digest(acct, WORD_1)


def _abi_hash(types: list[str], values: list[object]) -> bytes:
    return keccak(eth_abi.encode(types, values))


def test_kind4_typed_struct_hashes_follow_eip712_encoding() -> None:
    """Typehash strings, struct hashes, and the typed digest of kind 4 match an independent EIP-712 computation."""
    assert crypto.CONFIG_VOTE_TYPEHASH == keccak(
        text="GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,"
        "uint8 voterIndex,bytes32 voterSlotHash)"
    )
    assert crypto.RESERVE_CONFIG_VOTE_TYPEHASH == keccak(
        text="GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,"
        "bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
    )
    assert crypto.SPEND_VOTE_TYPEHASH == keccak(
        text="GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,"
        "uint8 voterIndex,bytes32 voterSlotHash)"
    )
    assert crypto.USEROP_VOTE_TYPEHASH == keccak(
        text="GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
    )
    assert crypto.MESSAGE_VOTE_TYPEHASH == keccak(
        text="GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
    )
    typehashes = {
        crypto.VOTE_TYPEHASH,
        crypto.SPEND_TYPEHASH,
        crypto.CONFIG_TYPEHASH,
        crypto.BIRTH_TYPEHASH,
        crypto.CONFIG_VOTE_TYPEHASH,
        crypto.RESERVE_CONFIG_VOTE_TYPEHASH,
        crypto.SPEND_VOTE_TYPEHASH,
        crypto.USEROP_VOTE_TYPEHASH,
        crypto.MESSAGE_VOTE_TYPEHASH,
    }
    assert len(typehashes) == 9

    # Domain: name "Glaux", version "1", verifyingContract = account, no chainId.
    domain = keccak(
        keccak(text="EIP712Domain(string name,string version,address verifyingContract)")
        + keccak(text="Glaux")
        + keccak(text="1")
        + b"\x00" * 12
        + ACCOUNT
    )
    assert crypto.domain_separator(ACCOUNT) == domain
    assert crypto.eip712_typed_digest(ACCOUNT, WORD_0) == keccak(b"\x19\x01" + domain + WORD_0)
    assert crypto.eip712_typed_digest(ADDR_A, WORD_0) != crypto.eip712_typed_digest(ACCOUNT, WORD_0)

    voter_slot = crypto.slot_hash(crypto.KIND_SECP256K1_EIP712, ADDR_D)
    calls_digest = crypto.calls_hash((crypto.CallSpec(to=ADDR_A, value=7, min_call_gas=25_000, data=b"\x01"),))

    # Birth seat and config candidate: the existing structs, signed as typed data instead of EIP-191.
    birth_struct = _abi_hash(
        ["bytes32", "bytes32", "uint8", "bytes32"],
        [crypto.BIRTH_TYPEHASH, WORD_0, 3, voter_slot],
    )
    assert crypto.birth_struct_hash(WORD_0, 3, voter_slot) == birth_struct
    assert crypto.birth_digest(ACCOUNT, WORD_0, 3, voter_slot) == (
        birth_struct,
        keccak(b"\x19\x00" + ACCOUNT + birth_struct),
    )
    config_struct = _abi_hash(
        ["bytes32", "uint16", "uint8", "uint8", "bytes32", "bytes32"],
        [crypto.CONFIG_TYPEHASH, 513, crypto.OP_ADD, 3, voter_slot, SALT_2],
    )
    assert crypto.config_struct_hash(513, crypto.OP_ADD, 3, voter_slot, SALT_2) == config_struct
    assert crypto.config_digest(ACCOUNT, 513, crypto.OP_ADD, 3, voter_slot, SALT_2) == keccak(
        b"\x19\x00" + ACCOUNT + config_struct
    )

    # Config voter (REPLACE / ADD / REMOVE).
    assert crypto.config_vote_struct_hash(513, crypto.OP_REPLACE, 1, WORD_0, SALT_2, 3, voter_slot) == _abi_hash(
        ["bytes32", "uint16", "uint8", "uint8", "bytes32", "bytes32", "uint8", "bytes32"],
        [crypto.CONFIG_VOTE_TYPEHASH, 513, crypto.OP_REPLACE, 1, WORD_0, SALT_2, 3, voter_slot],
    )

    # Reserve config voter (INIT_RESERVE): bytes32[4] enters the struct as keccak256 of its concatenated words.
    new_ids = (crypto.key_id(SLH_PK_0), b"\x00" * 32, crypto.key_id(SLH_PK_1), b"\x00" * 32)
    reserve_struct = crypto.reserve_config_vote_struct_hash(513, WORD_0, 2, new_ids, SALT_2, 3, voter_slot)
    assert reserve_struct == _abi_hash(
        ["bytes32", "uint16", "bytes32", "uint32", "bytes32", "bytes32", "uint8", "bytes32"],
        [crypto.RESERVE_CONFIG_VOTE_TYPEHASH, 513, WORD_0, 2, keccak(b"".join(new_ids)), SALT_2, 3, voter_slot],
    )
    assert reserve_struct != _abi_hash(
        ["bytes32", "uint16", "bytes32", "uint32", "bytes32[4]", "bytes32", "uint8", "bytes32"],
        [crypto.RESERVE_CONFIG_VOTE_TYPEHASH, 513, WORD_0, 2, list(new_ids), SALT_2, 3, voter_slot],
    )
    for other_ids, same in ((list(new_ids), True), ((new_ids[2], new_ids[1], new_ids[0], new_ids[3]), False)):
        other_struct = crypto.reserve_config_vote_struct_hash(513, WORD_0, 2, other_ids, SALT_2, 3, voter_slot)
        assert (other_struct == reserve_struct) is same

    # Spend, userOp and message voters.
    assert crypto.spend_vote_struct_hash(8453, 12, 1_900_000_000, calls_digest, 3, voter_slot) == _abi_hash(
        ["bytes32", "uint256", "uint64", "uint40", "bytes32", "uint8", "bytes32"],
        [crypto.SPEND_VOTE_TYPEHASH, 8453, 12, 1_900_000_000, calls_digest, 3, voter_slot],
    )
    assert crypto.userop_vote_struct_hash(WORD_1, 1_900_000_000, 3, voter_slot) == _abi_hash(
        ["bytes32", "bytes32", "uint40", "uint8", "bytes32"],
        [crypto.USEROP_VOTE_TYPEHASH, WORD_1, 1_900_000_000, 3, voter_slot],
    )
    assert crypto.message_vote_struct_hash(8453, WORD_1, 1_900_000_000, 3, voter_slot) == _abi_hash(
        ["bytes32", "uint256", "bytes32", "uint40", "uint8", "bytes32"],
        [crypto.MESSAGE_VOTE_TYPEHASH, 8453, WORD_1, 1_900_000_000, 3, voter_slot],
    )

    # Every vote struct binds the voter seat.
    assert crypto.config_vote_struct_hash(513, crypto.OP_REPLACE, 1, WORD_0, SALT_2, 2, voter_slot) != (
        crypto.config_vote_struct_hash(513, crypto.OP_REPLACE, 1, WORD_0, SALT_2, 3, voter_slot)
    )
    assert crypto.spend_vote_struct_hash(8453, 12, 1_900_000_000, calls_digest, 3, WORD_0) != (
        crypto.spend_vote_struct_hash(8453, 12, 1_900_000_000, calls_digest, 3, voter_slot)
    )

    # Field widths and shapes fail closed.
    with pytest.raises(ValueError):
        crypto.config_vote_struct_hash(1 << 16, crypto.OP_REPLACE, 1, WORD_0, SALT_2, 3, voter_slot)
    with pytest.raises(ValueError):
        crypto.config_vote_struct_hash(513, crypto.OP_REPLACE, 1, WORD_0, SALT_2, 256, voter_slot)
    with pytest.raises(ValueError):
        crypto.reserve_config_vote_struct_hash(513, WORD_0, 1 << 32, new_ids, SALT_2, 3, voter_slot)
    with pytest.raises(ValueError):
        crypto.reserve_config_vote_struct_hash(513, WORD_0, 2, new_ids[:3], SALT_2, 3, voter_slot)
    with pytest.raises(ValueError):
        crypto.reserve_config_vote_struct_hash(513, WORD_0, 2, (*new_ids[:3], b"\x00" * 31), SALT_2, 3, voter_slot)
    with pytest.raises(ValueError):
        crypto.spend_vote_struct_hash(8453, 1 << 64, 1_900_000_000, calls_digest, 3, voter_slot)
    with pytest.raises(ValueError):
        crypto.userop_vote_struct_hash(WORD_1, 1 << 40, 3, voter_slot)
    with pytest.raises(ValueError):
        crypto.message_vote_struct_hash(8453, WORD_1[:31], 1_900_000_000, 3, voter_slot)
    with pytest.raises(ValueError):
        crypto.eip712_typed_digest(ACCOUNT[:19], WORD_0)


@pytest.mark.parametrize("n,has_pq", [(3, False), (4, False), (4, True)])
def test_birth_and_entry_encoding_parity(n: int, has_pq: bool) -> None:
    """HashOpening, BirthSegment, and EntryPayload match the reference oracle byte-for-byte."""
    keys = [
        (crypto.KIND_P256_RAW, P256_KEY_0),
        (crypto.KIND_P256_WEBAUTHN, P256_KEY_1),
        (crypto.KIND_SECP256K1_RAW, ADDR_C),
        (crypto.KIND_SECP256K1_EIP712, ADDR_D),
    ][:n]
    slot_hashes = tuple(crypto.slot_hash(k, m) for k, m in keys)
    if has_pq:
        key_ids = (crypto.key_id(SLH_PK_0), b"\x00" * 32, crypto.key_id(SLH_PK_1), b"\x00" * 32)
        pq_epoch = 1
        pq_proofs = (
            codec.PqSig(index=0, pk=SLH_PK_0, sig=SLH_SIG_0),
            codec.PqSig(index=2, pk=SLH_PK_1, sig=SLH_SIG_1),
        )
    else:
        key_ids = (b"\x00" * 32,) * 4
        pq_epoch = 0
        pq_proofs = ()
    root = crypto.pq_root(pq_epoch, key_ids)
    x = crypto.x_hash(root, SALT_0)
    c = crypto.config_commitment(n, slot_hashes, x)
    opening = codec.HashOpening(
        n=n,
        slot_hashes=slot_hashes,
        pq_epoch=pq_epoch,
        key_ids=key_ids,
        salt=SALT_0,
        pq_root=root,
        x=x,
        c=c,
    )
    sigs = [
        _sig_fixed(crypto.KIND_P256_RAW, 0x10),
        _sig_webauthn(0x20),
        _sig_fixed(crypto.KIND_SECP256K1_RAW, 0x30),
        _sig_fixed(crypto.KIND_SECP256K1_EIP712, 0x40),
    ][:n]
    curve_proofs = tuple(
        codec.BirthCurveProof(kind=k, key=m, slot_hash=crypto.slot_hash(k, m), sig=s)
        for (k, m), s in zip(keys, sigs, strict=True)
    )
    segment = codec.BirthSegment(opening=opening, curve_proofs=curve_proofs, pq_proofs=pq_proofs)
    seg_bytes = codec.encode_birth_segment(segment)

    o_opening = oracle_encoding.HashOpening(n, slot_hashes, pq_epoch, key_ids, SALT_0, root, x, c)
    o_curve_proofs = tuple(
        oracle_encoding.BirthCurveProof(p.kind, p.key, p.slot_hash, _to_oracle_sig(p.sig)) for p in curve_proofs
    )
    o_pq_proofs = tuple(oracle_encoding.PqSig(p.index, p.pk, p.sig) for p in pq_proofs)
    o_seg = oracle_encoding.BirthSegment(o_opening, o_curve_proofs, sum(1 << p.index for p in pq_proofs), o_pq_proofs)
    assert seg_bytes == oracle_encoding.encode_birth_segment(o_seg)

    parsed_seg, end = codec.parse_birth_segment(seg_bytes, 0)
    assert end == len(seg_bytes)
    assert parsed_seg == segment

    account_cd = b"\x01\x02\x03\x04"
    entry_payload = codec.EntryPayload(c=c, birth=segment, account_calldata=account_cd)
    raw_entry = codec.encode_entry_payload(entry_payload)
    o_entry = oracle_encoding.EntryPrefix(c, len(seg_bytes), o_seg, 34 + len(seg_bytes))
    assert raw_entry == oracle_encoding.encode_entry_prefix(o_entry) + account_cd
    parsed_entry = codec.parse_entry_payload(raw_entry)
    assert parsed_entry == entry_payload


def test_update_block_spend_and_calldata_parity() -> None:
    """REPLACE, ADD, REMOVE, INIT_RESERVE, config, spend, and updateAndSpend match oracle."""
    opening, _, root, _, _ = _make_opening_and_state(n=3, i0=0, i1=2, pq_epoch=0, salt=SALT_1)
    sig0 = _sig_fixed(crypto.KIND_P256_RAW, 0x11)
    sig1 = _sig_fixed(crypto.KIND_SECP256K1_RAW, 0x22)
    pos_sig = _sig_fixed(crypto.KIND_SECP256K1_EIP712, 0x33)

    add_block = codec.UpdateBlock(
        opening=opening,
        sig0=sig0,
        sig1=sig1,
        op=crypto.OP_ADD,
        index=3,
        pq_root=root,
        old_salt=SALT_1,
        new_salt=SALT_2,
        new_kind=crypto.KIND_SECP256K1_EIP712,
        new_key=ADDR_D,
        possession_sig=pos_sig,
    )
    raw_add = codec.encode_update_block(add_block)
    o_add, o_end = oracle_encoding.parse_update_block(raw_add, 0)
    assert o_end == len(raw_add)
    assert oracle_encoding.encode_update_block(o_add) == raw_add
    assert codec.parse_update_block(raw_add, 0) == (add_block, len(raw_add))

    # REMOVE from n=4
    opening4, _, root4, _, _ = _make_opening_and_state(n=4, i0=2, i1=3, pq_epoch=0, salt=SALT_1)
    remove_block = codec.UpdateBlock(
        opening=opening4,
        sig0=_sig_fixed(crypto.KIND_SECP256K1_RAW, 0x44),
        sig1=_sig_fixed(crypto.KIND_SECP256K1_EIP712, 0x55),
        op=crypto.OP_REMOVE,
        index=3,
        pq_root=root4,
        old_salt=SALT_1,
        new_salt=SALT_2,
    )
    raw_remove = codec.encode_update_block(remove_block)
    o_rem, o_rem_end = oracle_encoding.parse_update_block(raw_remove, 0)
    assert o_rem_end == len(raw_remove)
    assert codec.parse_update_block(raw_remove, 0) == (remove_block, len(raw_remove))

    # INIT_RESERVE
    old_pq = codec.PqOpening(pq_epoch=0, key_ids=(b"\x00" * 32,) * 4, pq_root=b"\x00" * 32)
    new_ids = (crypto.key_id(SLH_PK_0), b"\x00" * 32, crypto.key_id(SLH_PK_1), b"\x00" * 32)
    reserve_block = codec.UpdateBlock(
        opening=opening4,
        sig0=_sig_fixed(crypto.KIND_SECP256K1_RAW, 0x61),
        sig1=_sig_fixed(crypto.KIND_SECP256K1_EIP712, 0x62),
        op=crypto.OP_INIT_RESERVE,
        index=0,
        pq_root=root4,
        old_salt=SALT_1,
        new_salt=SALT_2,
        new_key_ids=new_ids,
        old_pq_opening=old_pq,
        reserve_proofs=(
            codec.PqSig(index=0, pk=SLH_PK_0, sig=SLH_SIG_0),
            codec.PqSig(index=2, pk=SLH_PK_1, sig=SLH_SIG_1),
        ),
    )
    raw_res = codec.encode_update_block(reserve_block)
    o_res, o_res_end = oracle_encoding.parse_update_block(raw_res, 0)
    assert o_res_end == len(raw_res)
    assert oracle_encoding.encode_update_block(o_res) == raw_res
    assert codec.parse_update_block(raw_res, 0) == (reserve_block, len(raw_res))

    # config calldata
    cfg_cd = codec.encode_config_calldata(add_block)
    assert oracle_encoding.parse_operation(cfg_cd)
    assert codec.parse_config_calldata(cfg_cd) == add_block

    # spend calldata
    spend = codec.SpendPayload(
        valid_until=1_900_000_000,
        opening=opening4,
        sig0=_sig_fixed(crypto.KIND_SECP256K1_RAW, 0x71),
        sig1=_sig_fixed(crypto.KIND_SECP256K1_EIP712, 0x72),
        calls=(crypto.CallSpec(to=ADDR_A, value=12345, min_call_gas=30_000, data=b"\x01\x02"),),
    )
    spend_cd = codec.encode_spend_calldata(spend)
    assert oracle_encoding.parse_operation(spend_cd)
    assert codec.parse_spend_calldata(spend_cd) == spend

    # updateAndSpend calldata
    upd_spend = codec.UpdateAndSpendPayload(updates=(add_block, remove_block), spend=spend)
    upd_spend_cd = codec.encode_update_and_spend_calldata(upd_spend)
    assert oracle_encoding.parse_operation(upd_spend_cd)
    assert codec.parse_update_and_spend_calldata(upd_spend_cd) == upd_spend


def test_rebuild_update_block_opening() -> None:
    """Rebuilding transport openings swaps CurveOpening/pq_root/old_salt without altering signed fields."""
    opening_a, _, root_a, _, _ = _make_opening_and_state(n=4, i0=2, i1=3, pq_epoch=0, salt=SALT_0)
    block = codec.UpdateBlock(
        opening=opening_a,
        sig0=_sig_fixed(crypto.KIND_SECP256K1_RAW, 0x11),
        sig1=_sig_fixed(crypto.KIND_SECP256K1_EIP712, 0x22),
        op=crypto.OP_REPLACE,
        index=0,
        pq_root=root_a,
        old_salt=SALT_0,
        new_salt=SALT_1,
        new_kind=crypto.KIND_SECP256K1_RAW,
        new_key=ADDR_B,
        possession_sig=_sig_fixed(crypto.KIND_SECP256K1_RAW, 0x33),
    )
    new_ids = (crypto.key_id(SLH_PK_0), b"\x00" * 32, crypto.key_id(SLH_PK_1), b"\x00" * 32)
    opening_b, _, root_b, _, _ = _make_opening_and_state(n=4, i0=2, i1=3, pq_epoch=1, key_ids=new_ids, salt=SALT_2)
    rebuilt = codec.rebuild_update_block_opening(block, new_opening=opening_b, new_pq_root=root_b, new_old_salt=SALT_2)
    assert rebuilt.opening == opening_b
    assert rebuilt.pq_root == root_b
    assert rebuilt.old_salt == SALT_2
    assert rebuilt.sig0 == block.sig0
    assert rebuilt.sig1 == block.sig1
    assert rebuilt.op == block.op
    assert rebuilt.index == block.index
    assert rebuilt.new_salt == block.new_salt
    assert rebuilt.new_kind == block.new_kind
    assert rebuilt.new_key == block.new_key
    assert rebuilt.possession_sig == block.possession_sig

    # INIT_RESERVE cannot have its transport opening rebuilt to skip a certificate
    old_pq = codec.PqOpening(pq_epoch=0, key_ids=(b"\x00" * 32,) * 4, pq_root=b"\x00" * 32)
    reserve_block = codec.UpdateBlock(
        opening=opening_a,
        sig0=_sig_fixed(crypto.KIND_SECP256K1_RAW, 0x11),
        sig1=_sig_fixed(crypto.KIND_SECP256K1_EIP712, 0x22),
        op=crypto.OP_INIT_RESERVE,
        index=0,
        pq_root=root_a,
        old_salt=SALT_0,
        new_salt=SALT_1,
        new_key_ids=new_ids,
        old_pq_opening=old_pq,
        reserve_proofs=(
            codec.PqSig(index=0, pk=SLH_PK_0, sig=SLH_SIG_0),
            codec.PqSig(index=2, pk=SLH_PK_1, sig=SLH_SIG_1),
        ),
    )
    with pytest.raises(codec.CodecError):
        codec.rebuild_update_block_opening(
            reserve_block, new_opening=opening_b, new_pq_root=root_b, new_old_salt=SALT_2
        )


def test_negative_grammar_and_key_material_boundaries() -> None:
    """Malformed inputs, non-canonical values, and sibling-kind equality fail closed."""
    assert crypto.same_key_material(crypto.KIND_P256_RAW, P256_KEY_0, crypto.KIND_P256_WEBAUTHN, P256_KEY_0) is True
    assert crypto.same_key_material(crypto.KIND_SECP256K1_RAW, ADDR_A, crypto.KIND_SECP256K1_EIP712, ADDR_A) is True
    assert crypto.same_key_material(crypto.KIND_P256_RAW, P256_KEY_0, crypto.KIND_SECP256K1_RAW, ADDR_A) is False

    # Bad hdr bits
    for bad_hdr in (0b0010_00_00, 0b0000_01_01, 0b0000_11_00):  # reserved bit set, i0==i1, i1>=3 when n4=0
        with pytest.raises(codec.CodecError):
            codec.parse_curve_opening(bytes([bad_hdr]) + b"\x00" * 200, 0)

    # Non-canonical Calls (zero minCallGas, leading 0x00 in value, vlen > 32)
    bad_zero_gas = b"\x01" + ADDR_A + b"\x00" + (0).to_bytes(4, "big") + b"\x00\x00\x00"
    with pytest.raises(codec.CodecError):
        codec.parse_calls(bad_zero_gas, 0)
    bad_nonminimal_val = b"\x01" + ADDR_A + b"\x02\x00\x01" + (1000).to_bytes(4, "big") + b"\x00\x00\x00"
    with pytest.raises(codec.CodecError):
        codec.parse_calls(bad_nonminimal_val, 0)
    bad_vlen = b"\x01" + ADDR_A + b"\x21" + b"\x01" * 33 + (1000).to_bytes(4, "big") + b"\x00\x00\x00"
    with pytest.raises(codec.CodecError):
        codec.parse_calls(bad_vlen, 0)

    # Trailing bytes on config / spend calldata
    opening, _, root, _, _ = _make_opening_and_state(n=4, i0=0, i1=1, pq_epoch=0, salt=SALT_0)
    rem = codec.UpdateBlock(
        opening=opening,
        sig0=_sig_fixed(crypto.KIND_P256_RAW, 1),
        sig1=_sig_webauthn(2),
        op=crypto.OP_REMOVE,
        index=3,
        pq_root=root,
        old_salt=SALT_0,
        new_salt=SALT_1,
    )
    cfg_cd = codec.encode_config_calldata(rem)
    with pytest.raises(codec.CodecError):
        codec.parse_config_calldata(cfg_cd + b"\x00")
    with pytest.raises(codec.CodecError):
        codec.parse_config_calldata(cfg_cd[:-1])

    # WebAuthn bounds: adLen < 37 and cfLen > 1966
    with pytest.raises(codec.CodecError):
        codec.parse_curve_sig(bytes([36]) + b"\x41" * 36 + b"\x00\x00" + b"\x11" * 64, 0, crypto.KIND_P256_WEBAUTHN)
    with pytest.raises(codec.CodecError):
        codec.parse_curve_sig(
            bytes([37]) + b"\x41" * 37 + (1967).to_bytes(2, "big") + b"a" * 1967 + b"\x11" * 64,
            0,
            crypto.KIND_P256_WEBAUTHN,
        )

    # PQ vector epoch rule mismatch
    with pytest.raises(codec.CodecError):
        codec.parse_pq_opening((0).to_bytes(4, "big") + WORD_0 + b"\x00" * 96, 0)
    with pytest.raises(codec.CodecError):
        codec.parse_pq_opening((1).to_bytes(4, "big") + b"\x00" * 128, 0)

    # INIT_RESERVE with index != 0
    raw_head = (
        codec.encode_curve_opening(opening)
        + codec.encode_curve_sig(_sig_fixed(1, 1))
        + codec.encode_curve_sig(_sig_webauthn(2))
    )
    bad_init_res = raw_head + bytes([crypto.OP_INIT_RESERVE, 1]) + root + SALT_0 + SALT_1 + b"\x00" * 260
    with pytest.raises(codec.CodecError):
        codec.parse_update_block(bad_init_res, 0)
    with pytest.raises(OracleError):
        oracle_encoding.parse_update_block(bad_init_res, 0)


def test_encoders_reject_signature_kind_differing_from_slot_kind() -> None:
    """A CurveSig is encoded only for the slot kind the parser will read it with (no silent re-framing)."""
    opening, _, root, _, _ = _make_opening_and_state(n=4, i0=0, i1=1, pq_epoch=0, salt=SALT_0)
    assert (opening.kind0, opening.kind1) == (crypto.KIND_P256_RAW, crypto.KIND_P256_WEBAUTHN)
    block = codec.UpdateBlock(
        opening=opening,
        sig0=_sig_fixed(crypto.KIND_P256_RAW, 1),
        sig1=_sig_webauthn(2),
        op=crypto.OP_REMOVE,
        index=3,
        pq_root=root,
        old_salt=SALT_0,
        new_salt=SALT_1,
    )
    raw = codec.encode_update_block(block)
    assert codec.parse_update_block(raw, 0) == (block, len(raw))
    # Same 64-byte frame but another kind, and a WebAuthn slot given a 64-byte signature.
    for bad_block in (
        dataclasses.replace(block, sig0=_sig_fixed(crypto.KIND_SECP256K1_RAW, 1)),
        dataclasses.replace(block, sig1=_sig_fixed(crypto.KIND_P256_RAW, 2)),
    ):
        with pytest.raises(ValueError):
            codec.encode_update_block(bad_block)
        with pytest.raises(ValueError):
            codec.encode_config_calldata(bad_block)

    spend = codec.SpendPayload(
        valid_until=1_900_000_000,
        opening=opening,
        sig0=_sig_fixed(crypto.KIND_P256_RAW, 3),
        sig1=_sig_webauthn(4),
        calls=(),
    )
    assert codec.parse_spend_calldata(codec.encode_spend_calldata(spend)) == spend
    bad_spend = dataclasses.replace(spend, sig1=_sig_fixed(crypto.KIND_P256_RAW, 4))
    with pytest.raises(ValueError):
        codec.encode_spend_calldata(bad_spend)
    with pytest.raises(ValueError):
        codec.encode_update_and_spend_calldata(codec.UpdateAndSpendPayload(updates=(block,), spend=bad_spend))

    keys = [
        (crypto.KIND_P256_RAW, P256_KEY_0),
        (crypto.KIND_P256_WEBAUTHN, P256_KEY_1),
        (crypto.KIND_SECP256K1_RAW, ADDR_C),
    ]
    slot_hashes = tuple(crypto.slot_hash(kind, key) for kind, key in keys)
    zero_ids = (b"\x00" * 32,) * 4
    root0 = crypto.pq_root(0, zero_ids)
    x0 = crypto.x_hash(root0, SALT_0)
    hash_opening = codec.HashOpening(
        n=3,
        slot_hashes=slot_hashes,
        pq_epoch=0,
        key_ids=zero_ids,
        salt=SALT_0,
        pq_root=root0,
        x=x0,
        c=crypto.config_commitment(3, slot_hashes, x0),
    )
    sigs = (_sig_fixed(crypto.KIND_P256_RAW, 0x10), _sig_webauthn(0x20), _sig_fixed(crypto.KIND_SECP256K1_RAW, 0x30))
    proofs = [
        codec.BirthCurveProof(kind=kind, key=key, slot_hash=crypto.slot_hash(kind, key), sig=sig)
        for (kind, key), sig in zip(keys, sigs, strict=True)
    ]
    segment = codec.BirthSegment(opening=hash_opening, curve_proofs=tuple(proofs), pq_proofs=())
    seg_raw = codec.encode_birth_segment(segment)
    assert codec.parse_birth_segment(seg_raw, 0) == (segment, len(seg_raw))
    proofs[1] = dataclasses.replace(proofs[1], sig=_sig_fixed(crypto.KIND_P256_RAW, 0x20))
    with pytest.raises(ValueError):
        codec.encode_birth_segment(dataclasses.replace(segment, curve_proofs=tuple(proofs)))
