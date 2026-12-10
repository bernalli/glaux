"""Blind wrapper checks derived from the public machine contract."""

import base64
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_abi import encode
from eth_keys import keys
from eth_utils import keccak

from scripts.oracle.glaux_oracle import world
from scripts.oracle.tests import world_support as ws
from scripts.oracle.tests.world_support import pq_signer as pq_signer

MESSAGE = keccak(b"message under test")
MAGIC = bytes.fromhex("1626ba7e")
FAIL = bytes.fromhex("ffffffff")
K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _message_digest(account: bytes, until: int = 2000, chain_id: int = 1) -> bytes:
    return ws.digest(
        "GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)",
        account,
        ["uint256", "bytes32", "uint40"],
        [chain_id, MESSAGE, until],
    )


def _world(cfg: ws.Config, low: int = 0) -> world.WorldState:
    """Declare an account as its birth leaves it: ROTATED with the high bits of its own commitment.

    `low` adds flags to the low 64 bits, so that a forbidden flag is the only defect of the state.
    """
    return ws.make_world(cfg, state=ws.pq_state(cfg, rotated=True) | low)


def _unchanged(result: world.ActionResult, before: world.WorldState, sender: bytes) -> None:
    assert result.status == "success"
    assert result.writes == () or result.writes == []
    assert not result.events
    expected = deepcopy(before)
    expected.accounts[sender] = replace(expected.accounts[sender], nonce=before.accounts[sender].nonce + 1)
    assert result.world == expected


def _validate(
    cfg: ws.Config,
    op: dict[str, object],
    before: world.WorldState | None = None,
    expected: int = 1,
    *,
    timestamp: int = 1000,
) -> world.ActionResult:
    before = before if before is not None else _world(cfg)
    result = ws.run(before, ws.validate_call(op), to=cfg.address, sender=ws.EP, ctx=ws.context(timestamp=timestamp))
    _unchanged(result, before, ws.EP)
    assert result.returndata == encode(["uint256"], [expected])
    return result


def _message(
    cfg: ws.Config,
    signature: bytes,
    before: world.WorldState | None = None,
    expected: bytes = FAIL,
    *,
    timestamp: int = 1000,
    chain_id: int = 1,
) -> world.ActionResult:
    before = before if before is not None else _world(cfg)
    result = ws.run(
        before,
        ws.message_call(MESSAGE, signature),
        to=cfg.address,
        ctx=ws.context(timestamp=timestamp, chain_id=chain_id),
    )
    _unchanged(result, before, ws.ORIGIN)
    assert result.returndata == encode(["bytes4"], [expected])
    return result


def _resign(cfg: ws.Config, op: dict[str, object], until: int = 2000) -> dict[str, object]:
    op = dict(op)
    digest = ws.digest(
        "GlauxUserOp(bytes32 userOpHash,uint40 validUntil)",
        cfg.address,
        ["bytes32", "uint40"],
        [ws.userop_hash(op), until],
    )
    op["signature"] = ws.wrapper(cfg, digest, valid_until=until)
    return op


@pytest.mark.parametrize("kind", [1, 2, 3, 4])
def test_VALIDATE_2_positive_all_key_kinds(kind: int) -> None:
    """Every key kind validates, including at and beyond the local clock deadline."""
    cfg = ws.Config(keys=(ws.Key(kind, 1), ws.Key(kind, 2), ws.Key(3, 3)))
    _validate(cfg, ws.user_op(cfg), expected=2000 << 160)


def test_VALIDATE_1_wrong_sender_returns_one_before_malformed_payload() -> None:
    """Wrong callers receive failure before any compact parsing or prefund."""
    cfg = ws.Config()
    op = ws.user_op(cfg, call_data=b"")
    op["signature"] = b""
    before = _world(cfg)
    result = ws.run(before, ws.validate_call(op), to=cfg.address)
    assert result.status == "success" and result.returndata == ws.word(1)
    assert not result.writes and not result.events


@pytest.mark.parametrize(
    "defect",
    [
        "call_truncated",
        "call_trailing",
        "wrong_selector",
        "signature_truncated",
        "signature_trailing",
        "hdr",
        "kind",
        "zero_deadline",
        "config",
        "update_nonce",
        "opening",
        "signature0",
        "signature1",
    ],
)
def test_VALIDATE_2_R4_every_inner_failure_returns_one(defect: str) -> None:
    """Malformed compact inputs and invalid authority return exactly validationData one."""
    cfg = ws.Config()
    op = ws.user_op(cfg)
    data = bytes(op["callData"])
    signature = bytes(op["signature"])
    if defect == "call_truncated":
        op["callData"] = data[:-1]
    elif defect == "call_trailing":
        op["callData"] = data + b"\x00"
    elif defect == "wrong_selector":
        op["callData"] = ws.spend(cfg)
    elif defect == "signature_truncated":
        signature = signature[:-1]
    elif defect == "signature_trailing":
        signature += b"\x00"
    elif defect == "hdr":
        signature = signature[:5] + b"\xe4" + signature[6:]
    elif defect == "kind":
        signature = signature[:6] + b"\x05" + signature[7:]
    elif defect == "zero_deadline":
        op = _resign(cfg, op, until=0)
        signature = bytes(op["signature"])
    elif defect == "config":
        op["callData"] = data[:4] + ws.word(9) + data[36:]
    elif defect == "update_nonce":
        op["callData"] = data[:36] + b"\x00\x01" + data[38:]
    elif defect == "opening":
        other = ws.Config(salt=ws.word(99))
        op = ws.user_op(other, account=cfg.address)
        op["callData"] = ws.exec4337(other)
        signature = bytes(op["signature"])
    elif defect == "signature0":
        offset = 5 + len(cfg.curve_opening())
        signature = signature[:offset] + bytes(64) + signature[offset + 64 :]
    elif defect == "signature1":
        signature = signature[:-64] + bytes(64)
    if defect in {"call_truncated", "call_trailing", "wrong_selector", "config", "update_nonce"}:
        op = _resign(cfg, op)
    else:
        op["signature"] = signature
    _validate(cfg, op)


@pytest.mark.parametrize("flag", [ws.LOCK, ws.MODE_PQ, ws.UPGRADED, 1])
def test_VALIDATE_2_state_rejection_is_not_revert(flag: int) -> None:
    """Forbidden modes and nonzero unanchored state fail without account writes.

    LOCK, MODE_PQ without a module and UPGRADED answer one before any self-call; UPGRADED selects no module.
    """
    cfg = ws.Config()
    before = ws.make_world(cfg, state=1) if flag == 1 else _world(cfg, flag)
    result = _validate(cfg, ws.user_op(cfg), before=before)
    # Only the unanchored state reaches the two decodeValidation self-calls, which refuse it.
    assert [f.kind for f in result.frames] == (["CALL", "STATICCALL", "STATICCALL"] if flag == 1 else ["CALL"])


@pytest.mark.parametrize("timestamp", [1999, 2000, 2001])
def test_VALIDATE_3_deadline_is_packed_for_entrypoint(timestamp: int) -> None:
    """Validation packs the deadline even when the local timestamp is later."""
    cfg = ws.Config()
    _validate(cfg, ws.user_op(cfg), expected=2000 << 160, timestamp=timestamp)


@pytest.mark.parametrize("valid", [True, False])
@pytest.mark.parametrize("funded", [True, False])
def test_VALIDATE_4_missing_funds_payment_is_attempted_and_ignored(valid: bool, funded: bool) -> None:
    """Missing funds are paid after validation; insufficient balance cannot revert it."""
    cfg = ws.Config()
    before = _world(cfg)
    before.accounts[cfg.address] = replace(before.accounts[cfg.address], balance=20 if funded else 0)
    op = ws.user_op(cfg)
    if not valid:
        op["signature"] = op["signature"][:-64] + bytes(64)
    result = ws.run(before, ws.validate_call(op, missing=7), to=cfg.address, sender=ws.EP)
    assert result.status == "success"
    assert result.returndata == encode(["uint256"], [2000 << 160 if valid else 1])
    assert not result.writes
    assert result.world.accounts[cfg.address].storage == before.accounts[cfg.address].storage
    payment = [f for f in result.frames if f.sender == cfg.address and f.to == ws.EP]
    assert len(payment) == 1
    assert payment[0].value == 7 and payment[0].input == b""
    assert payment[0].status == ("success" if funded else "revert")
    expected = deepcopy(before)
    expected.accounts[ws.EP] = replace(expected.accounts[ws.EP], nonce=expected.accounts[ws.EP].nonce + 1)
    if funded:
        expected.accounts[cfg.address] = replace(expected.accounts[cfg.address], balance=13)
        expected.accounts[ws.EP] = replace(expected.accounts[ws.EP], balance=expected.accounts[ws.EP].balance + 7)
        deposit = expected.accounts[ws.EP].fixture["deposits"][cfg.address]
        expected.accounts[ws.EP].fixture["deposits"][cfg.address] = (deposit[0] + 7, *deposit[1:])
    assert result.world == expected
    assert all(log.unmodelled_words == () for log in result.events)


@pytest.mark.parametrize("kind", [1, 2, 3, 4])
@pytest.mark.parametrize("flags", [None, 0, ws.LOCK], ids=["zero", "anchored", "anchored_lock"])
def test_EIP1271_anchored_positive_and_S24_zero_state_rejected(kind: int, flags: int | None) -> None:
    """Message validation supports all key kinds and LOCK, but requires ANCHORED."""
    cfg = ws.Config(keys=(ws.Key(kind, 1), ws.Key(kind, 2), ws.Key(3, 3)))
    signature = ws.wrapper(cfg, _message_digest(cfg.address))
    before = ws.make_world(cfg, state=0) if flags is None else _world(cfg, flags)
    _message(cfg, signature, before=before, expected=FAIL if flags is None else MAGIC)


@pytest.mark.parametrize("flag", [ws.MODE_PQ, ws.UPGRADED, 1])
def test_EIP1271_R4_forbidden_state_returns_fail(flag: int) -> None:
    """An anchored account with a missing delegate returns the failure word through the relay."""
    cfg = ws.Config()
    before = ws.make_world(cfg, state=1) if flag == 1 else _world(cfg, flag)
    result = _message(cfg, ws.wrapper(cfg, _message_digest(cfg.address)), before=before)
    inner = [(f.kind, f.to, f.status, f.output) for f in result.frames[1:]]
    if flag == 1:
        assert inner == [("STATICCALL", cfg.address, "revert", ws.error("BadState"))]
    else:
        failure_word = encode(["bytes4"], [FAIL])
        assert inner == [
            ("STATICCALL", ws.CHECKS, "success", failure_word),
            ("STATICCALL", cfg.address, "success", failure_word),
        ]


@pytest.mark.parametrize(
    "until,timestamp,valid",
    [
        (0, 0, False),
        (1000, 999, True),
        (1000, 1000, True),
        (1000, 1001, False),
    ],
)
def test_EIP1271_deadline_boundaries(until: int, timestamp: int, valid: bool) -> None:
    """Zero deadline is rejected, while the exact final timestamp remains valid."""
    cfg = ws.Config()
    signature = ws.wrapper(cfg, _message_digest(cfg.address, until), valid_until=until)
    _message(cfg, signature, timestamp=timestamp, expected=MAGIC if valid else FAIL)


@pytest.mark.parametrize("defect", ["truncated", "trailing", "hdr", "kind", "opening", "r_zero", "s_zero", "high_s"])
def test_EIP1271_R4_bad_encoding_config_and_auth_return_fail(defect: str) -> None:
    """Internal parser and authority failures never escape the message wrapper."""
    cfg = ws.Config()
    signature = ws.wrapper(cfg, _message_digest(cfg.address))
    offset = 5 + len(cfg.curve_opening())
    if defect == "truncated":
        signature = signature[:-1]
    elif defect == "trailing":
        signature += b"\x00"
    elif defect == "hdr":
        signature = signature[:5] + b"\xe4" + signature[6:]
    elif defect == "kind":
        signature = signature[:6] + b"\x05" + signature[7:]
    elif defect == "opening":
        signature = ws.wrapper(ws.Config(salt=ws.word(7)), _message_digest(cfg.address), account=cfg.address)
    elif defect == "r_zero":
        signature = signature[:offset] + bytes(32) + signature[offset + 32 :]
    elif defect == "s_zero":
        signature = signature[: offset + 32] + bytes(32) + signature[offset + 64 :]
    elif defect == "high_s":
        signature = signature[: offset + 32] + ws.word(K1_ORDER // 2 + 1) + signature[offset + 64 :]
    _message(cfg, signature)


@pytest.mark.parametrize("kinds", [(1, 1), (1, 2), (2, 2), (3, 3), (3, 4), (4, 4)])
def test_V03_duplicate_physical_key_in_two_slots_fails_both_wrappers(kinds: tuple[int, int]) -> None:
    """Two typed slots never turn one physical signing key into a quorum."""
    cfg = ws.Config(keys=(ws.Key(kinds[0], 1), ws.Key(kinds[1], 1), ws.Key(3, 3)))
    _validate(cfg, ws.user_op(cfg))
    _message(cfg, ws.wrapper(cfg, _message_digest(cfg.address)))


@pytest.mark.parametrize("family", ["message", "userop"])
def test_wrappers_signature_domain_cannot_be_interchanged(family: str) -> None:
    """A correct signature in one family cannot authorize the other family."""
    cfg = ws.Config()
    op = ws.user_op(cfg)
    if family == "message":
        _message(cfg, bytes(op["signature"]))
    else:
        op["signature"] = ws.wrapper(cfg, _message_digest(cfg.address))
        _validate(cfg, op)


def test_EIP1271_chain_domain_rejects_same_signature_on_second_chain() -> None:
    """Identical account state on another chain does not accept a message replay."""
    cfg = ws.Config()
    signature = ws.wrapper(cfg, _message_digest(cfg.address))
    _message(cfg, signature, expected=MAGIC)
    _message(cfg, signature, chain_id=2)


@pytest.mark.parametrize("vote_index", [2, 3])
def test_message_binds_vote_to_absolute_slot(vote_index: int) -> None:
    """Changing only the slot index in one signed vote invalidates the wrapper."""
    cfg = ws.Config(keys=tuple(ws.Key(3, i) for i in range(1, 5)))
    operation = _message_digest(cfg.address)
    signature = ws.wrapper(cfg, operation, pair=(1, 3))
    _message(cfg, signature, expected=MAGIC)
    vote = ws.vote_digest(cfg.address, operation, vote_index, cfg.slot_hashes[3])
    changed = signature[:-64] + cfg.keys[3].sign(vote, cfg.address)
    assert (changed == signature) == (vote_index == 3)
    _message(cfg, changed, expected=MAGIC if vote_index == 3 else FAIL)


def _web_signature(cfg: ws.Config, d: bytes, *, flags: int = 5, ad_len: int = 37, fields_len: int = 10) -> bytes:
    vote = ws.vote_digest(cfg.address, d, 0, cfg.slot_hashes[0])
    ad = bytes(32) + bytes([flags]) + bytes(ad_len - 33)
    fields = b'"pad":"' + b"x" * (fields_len - 8) + b'"'
    assert len(fields) == fields_len
    cdj = b'{"type":"webauthn.get","challenge":"' + base64.urlsafe_b64encode(vote).rstrip(b"=") + b'",' + fields + b"}"
    message = sha256(ad + sha256(cdj).digest()).digest()
    key = ec.derive_private_key(cfg.keys[0].secret, ec.SECP256R1())
    algorithm = ec.ECDSA(utils.Prehashed(hashes.SHA256()))
    der = key.sign(message, algorithm)
    key.public_key().verify(der, message, algorithm)
    r, s = utils.decode_dss_signature(der)
    signature0 = bytes([ad_len]) + ad + fields_len.to_bytes(2, "big") + fields + ws.word(r) + ws.word(s)
    return (
        (2000).to_bytes(5, "big")
        + cfg.curve_opening()
        + signature0
        + cfg.keys[1].sign(ws.vote_digest(cfg.address, d, 1, cfg.slot_hashes[1]), cfg.address)
    )


@pytest.mark.parametrize("wrapper", ["message", "userop"])
@pytest.mark.parametrize("flags", [0, 1, 4, 5])
def test_webauthn_signed_flag_predicate_is_translated(wrapper: str, flags: int) -> None:
    """Fresh signatures over each flags value isolate the UP/UV predicate."""
    cfg = ws.Config(keys=(ws.Key(2, 1), ws.Key(3, 2), ws.Key(3, 3)))
    op = ws.user_op(cfg)
    d = (
        _message_digest(cfg.address)
        if wrapper == "message"
        else ws.digest(
            "GlauxUserOp(bytes32 userOpHash,uint40 validUntil)",
            cfg.address,
            ["bytes32", "uint40"],
            [ws.userop_hash(op), 2000],
        )
    )
    signature = _web_signature(cfg, d, flags=flags)
    if wrapper == "userop":
        op["signature"] = signature
        _validate(cfg, op, expected=2000 << 160 if flags == 5 else 1)
    else:
        _message(cfg, signature, expected=MAGIC if flags == 5 else FAIL)


@pytest.mark.parametrize("wrapper", ["message", "userop"])
@pytest.mark.parametrize(
    "ad_len,fields_len,valid",
    [
        (36, 10, False),
        (37, 10, True),
        (255, 10, True),
        (37, 1966, True),
        (37, 1967, False),
    ],
)
def test_webauthn_signed_length_boundaries(wrapper: str, ad_len: int, fields_len: int, valid: bool) -> None:
    """Independent signatures isolate accepted and rejected WebAuthn grammar boundaries."""
    cfg = ws.Config(keys=(ws.Key(2, 1), ws.Key(3, 2), ws.Key(3, 3)))
    op = ws.user_op(cfg)
    d = (
        _message_digest(cfg.address)
        if wrapper == "message"
        else ws.digest(
            "GlauxUserOp(bytes32 userOpHash,uint40 validUntil)",
            cfg.address,
            ["bytes32", "uint40"],
            [ws.userop_hash(op), 2000],
        )
    )
    signature = _web_signature(cfg, d, ad_len=ad_len, fields_len=fields_len)
    if wrapper == "userop":
        op["signature"] = signature
        _validate(cfg, op, expected=2000 << 160 if valid else 1)
    else:
        _message(cfg, signature, expected=MAGIC if valid else FAIL)


@pytest.mark.parametrize("kind", [1, 2, 3, 4])
@pytest.mark.parametrize("scalar", ["r_zero", "s_zero"])
@pytest.mark.parametrize("wrapper", ["message", "userop"])
def test_wrappers_invalid_scalars_translate_backend_failure(kind: int, scalar: str, wrapper: str) -> None:
    """All signature backends reject zero scalars as a wrapper outcome, never an exception."""
    cfg = ws.Config(keys=(ws.Key(kind, 1), ws.Key(3, 2), ws.Key(3, 3)))
    op = ws.user_op(cfg)
    signature = bytes(op["signature"]) if wrapper == "userop" else ws.wrapper(cfg, _message_digest(cfg.address))
    # The first signature ends immediately before the fixed 64-byte second signature.
    offset = len(signature) - 128 + (32 if scalar == "s_zero" else 0)
    signature = signature[:offset] + bytes(32) + signature[offset + 32 :]
    if wrapper == "userop":
        op["signature"] = signature
        _validate(cfg, op)
    else:
        _message(cfg, signature)


@pytest.mark.parametrize("valid", [True, False])
@pytest.mark.parametrize("missing", [0, 7])
def test_VALIDATE_value_credits_account_and_preserves_validation(valid: bool, missing: int) -> None:
    """Validation accepts value and may use the credited funds for the subsequent deposit."""
    cfg = ws.Config()
    before = _world(cfg)
    before.accounts[cfg.address] = replace(before.accounts[cfg.address], balance=0)
    before.accounts[ws.EP] = replace(before.accounts[ws.EP], balance=20)
    op = ws.user_op(cfg)
    if not valid:
        op["signature"] = op["signature"][:-64] + bytes(64)
    result = ws.run(before, ws.validate_call(op, missing=missing), to=cfg.address, sender=ws.EP, value=9)
    assert result.status == "success"
    assert result.returndata == ws.word(2000 << 160 if valid else 1)
    assert not result.writes
    expected = deepcopy(before)
    expected.accounts[ws.EP] = replace(
        expected.accounts[ws.EP], nonce=expected.accounts[ws.EP].nonce + 1, balance=20 - 9 + missing
    )
    expected.accounts[cfg.address] = replace(expected.accounts[cfg.address], balance=9 - missing)
    if missing:
        expected.accounts[ws.EP].fixture["deposits"][cfg.address] = (missing, False, 0, 0, 0)
    else:
        assert not result.events
    assert all(log.unmodelled_words == () for log in result.events)
    assert result.world == expected
    ws.assert_core(result, before, cfg.address)


def test_EIP1271_value_reverts_empty_and_zero_value_validates() -> None:
    """A valid view signature succeeds at zero value and rejects value with complete rollback."""
    cfg = ws.Config()
    before = _world(cfg)
    signature = ws.wrapper(cfg, _message_digest(cfg.address))
    _message(cfg, signature, before=before, expected=MAGIC)
    data = ws.message_call(MESSAGE, signature)
    result = ws.run(before, data, to=cfg.address, value=1)
    assert result.status == "revert" and result.returndata == b""
    assert not result.writes and not result.events
    ws.assert_rollback(result, before)


@pytest.mark.parametrize("kind", [1, 2])
@pytest.mark.parametrize("wrapper", ["message", "userop"])
def test_wrappers_p256_malleable_s_is_accepted(kind: int, wrapper: str) -> None:
    """Both forms of the same P-256 signature remain valid through the wrappers."""
    cfg = ws.Config(keys=(ws.Key(kind, 1), ws.Key(3, 2), ws.Key(3, 3)))
    op = ws.user_op(cfg)
    signature = bytes(op["signature"]) if wrapper == "userop" else ws.wrapper(cfg, _message_digest(cfg.address))
    offset = len(signature) - 96
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    changed_s = order - int.from_bytes(signature[offset : offset + 32])
    signature = signature[:offset] + ws.word(changed_s) + signature[offset + 32 :]
    if wrapper == "userop":
        op["signature"] = signature
        _validate(cfg, op, expected=2000 << 160)
    else:
        _message(cfg, signature, expected=MAGIC)


@pytest.mark.parametrize("kind", [1, 2])
@pytest.mark.parametrize("wrapper", ["message", "userop"])
def test_wrappers_invalid_point_with_matching_commitment_fails_auth(kind: int, wrapper: str) -> None:
    """A matching declared commitment cannot make a non-curve public point valid."""
    cfg = ws.Config(keys=(ws.Key(kind, 1), ws.Key(3, 2), ws.Key(3, 3)))
    opening = cfg.curve_opening()
    opening = opening[:2] + bytes(64) + opening[66:]
    bad_slot = keccak(bytes([kind]) + bytes(64))
    commitment = keccak(b"\x10\x03" + bad_slot + b"".join(cfg.slot_hashes[1:]) + cfg.x)
    state = (int.from_bytes(commitment) >> 64 << 64) | ws.ROTATED | ws.ANCHORED
    before = ws.make_world(cfg, state=state)
    op = ws.user_op(cfg)
    op["callData"] = bytes(op["callData"])[:4] + commitment + bytes(op["callData"])[36:]
    d = (
        _message_digest(cfg.address)
        if wrapper == "message"
        else ws.digest(
            "GlauxUserOp(bytes32 userOpHash,uint40 validUntil)",
            cfg.address,
            ["bytes32", "uint40"],
            [ws.userop_hash(op), 2000],
        )
    )
    signature = _invalid_material_signature(cfg, d, opening)
    if wrapper == "userop":
        op["signature"] = signature
        _validate(cfg, op, before=before)
    else:
        _message(cfg, signature, before=before)


@pytest.mark.parametrize("kind", [1, 2, 3, 4])
@pytest.mark.parametrize("mutation", ["chain", "account", "deadline", "message"])
def test_V04_message_wrong_digest_dimension(kind: int, mutation: str) -> None:
    """Each message-domain mutation receives fresh valid signatures for only the wrong digest."""
    cfg = ws.Config(keys=(ws.Key(kind, 1), ws.Key(kind, 2), ws.Key(3, 3)))
    account = ws.RECIPIENT if mutation == "account" else cfg.address
    chain = 2 if mutation == "chain" else 1
    until = 2001 if mutation == "deadline" else 2000
    message = keccak(b"another message") if mutation == "message" else MESSAGE
    d = ws.message_digest(account, chain, message, until)
    _message(cfg, ws.wrapper(cfg, d, account=account))


@pytest.mark.parametrize("kind", [1, 2, 3, 4])
@pytest.mark.parametrize("mutation", ["chain", "account", "nonce", "deadline", "calls"])
def test_V04_userop_wrong_digest_dimension(kind: int, mutation: str) -> None:
    """Authorization from another chain, account, nonce, deadline or call batch fails validation."""
    cfg = ws.Config(keys=(ws.Key(kind, 1), ws.Key(kind, 2), ws.Key(3, 3)))
    op = ws.user_op(cfg)
    other = dict(op)
    if mutation == "nonce":
        other["nonce"] = 1
    elif mutation == "account":
        other["sender"] = ws.RECIPIENT
    elif mutation == "calls":
        other["callData"] = ws.exec4337(cfg, calls=((ws.RECIPIENT, 0, b"other batch"),))
    op_hash = ws.userop_hash(other, chain_id=2 if mutation == "chain" else 1)
    d = ws.userop_digest(
        ws.RECIPIENT if mutation == "account" else cfg.address, op_hash, 2001 if mutation == "deadline" else 2000
    )
    op["signature"] = ws.wrapper(cfg, d, account=cfg.address)
    _validate(cfg, op)


@pytest.mark.parametrize("kind", [1, 2, 3, 4])
@pytest.mark.parametrize(
    "wrapper,other_family",
    [
        ("message", "spend"),
        ("message", "config"),
        ("message", "userop"),
        ("userop", "spend"),
        ("userop", "config"),
        ("userop", "message"),
    ],
)
def test_V05_wrappers_reject_other_authorization_families(kind: int, wrapper: str, other_family: str) -> None:
    """Correct curve signatures in another phase-one family do not authorize a wrapper."""
    cfg = ws.Config(keys=(ws.Key(kind, 1), ws.Key(kind, 2), ws.Key(3, 3)))
    op = ws.user_op(cfg)
    if other_family == "spend":
        d = ws.spend_digest(cfg.address, 1, 0, 2000, ())
    elif other_family == "config":
        d = ws.digest(
            ws.CONFIG_TYPE,
            cfg.address,
            ["uint16", "uint8", "uint8", "bytes32", "bytes32"],
            [1, 1, 2, ws.Key(3, 7).slot_hash, ws.word(22)],
        )
    elif other_family == "message":
        d = _message_digest(cfg.address)
    else:
        d = ws.userop_digest(cfg.address, ws.userop_hash(op))
    signature = ws.wrapper(cfg, d)
    if wrapper == "message":
        _message(cfg, signature)
    else:
        op["signature"] = signature
        _validate(cfg, op)


def _invalid_material_signature(cfg: ws.Config, d: bytes, opening: bytes) -> bytes:
    kind = cfg.keys[0].kind
    slot = keccak(opening[1 : 2 + len(cfg.keys[0].key)])
    vote0 = ws.vote_digest(cfg.address, d, 0, slot)
    vote1 = ws.vote_digest(cfg.address, d, 1, cfg.slot_hashes[1])
    assert opening[1] == kind
    return (
        (2000).to_bytes(5, "big")
        + opening
        + cfg.keys[0].sign(vote0, cfg.address)
        + cfg.keys[1].sign(vote1, cfg.address)
    )


def _material_setup(
    cfg: ws.Config, key0: bytes, wrapper: str
) -> tuple[
    world.WorldState,
    dict[str, object],
    bytes,
    bytes,
]:
    """Commit to deliberately invalid public material so rejection must occur at authentication."""
    opening = cfg.curve_opening()
    end = 2 + len(cfg.keys[0].key)
    opening = opening[:2] + key0 + opening[end:]
    slot = keccak(bytes([cfg.keys[0].kind]) + key0)
    commitment = keccak(b"\x10\x03" + slot + b"".join(cfg.slot_hashes[1:]) + cfg.x)
    state = (int.from_bytes(commitment) >> 64 << 64) | ws.ROTATED | ws.ANCHORED
    before = ws.make_world(cfg, state=state)
    op = ws.user_op(cfg)
    op["callData"] = bytes(op["callData"])[:4] + commitment + bytes(op["callData"])[36:]
    d = _message_digest(cfg.address) if wrapper == "message" else ws.userop_digest(cfg.address, ws.userop_hash(op))
    return before, op, d, opening


@pytest.mark.parametrize("kind", [1, 2])
@pytest.mark.parametrize("wrapper", ["message", "userop"])
@pytest.mark.parametrize(
    "coordinate",
    [
        "infinity",
        "off_curve",
        "x_zero",
        "x_p_minus_one",
        "x_p",
        "x_p_plus_one",
        "y_zero",
        "y_p_minus_one",
        "y_p",
        "y_p_plus_one",
    ],
)
def test_V18_p256_coordinate_families(kind: int, wrapper: str, coordinate: str) -> None:
    """Every specified coordinate family reaches authentication with a matching commitment."""
    cfg = ws.Config(keys=(ws.Key(kind, 1), ws.Key(3, 2), ws.Key(3, 3)))
    field = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    x = int.from_bytes(cfg.keys[0].key[:32])
    y = int.from_bytes(cfg.keys[0].key[32:])
    if coordinate == "infinity":
        x, y = 0, 0
    elif coordinate == "off_curve":
        x, y = 1, 1
    else:
        axis, boundary = coordinate.split("_", 1)
        value = {"zero": 0, "p_minus_one": field - 1, "p": field, "p_plus_one": field + 1}[boundary]
        if axis == "x":
            x = value
        else:
            y = value
    with pytest.raises(ValueError):
        ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    before, op, d, opening = _material_setup(cfg, ws.word(x) + ws.word(y), wrapper)
    signature = _invalid_material_signature(cfg, d, opening)
    if wrapper == "message":
        _message(cfg, signature, before=before)
    else:
        op["signature"] = signature
        _validate(cfg, op, before=before)


def _first_signature_message(signature: bytes, cfg: ws.Config, d: bytes) -> bytes:
    """Reconstruct the first backend message independently for scalar boundary checks."""
    vote = ws.vote_digest(cfg.address, d, 0, cfg.slot_hashes[0])
    if cfg.keys[0].kind != 2:
        return ws.readable_digest(cfg.address, vote) if cfg.keys[0].kind == 4 else vote
    position = 5 + len(cfg.curve_opening())
    ad_len = signature[position]
    ad = signature[position + 1 : position + 1 + ad_len]
    position += 1 + ad_len
    fields_len = int.from_bytes(signature[position : position + 2])
    fields = signature[position + 2 : position + 2 + fields_len]
    cdj = b'{"type":"webauthn.get","challenge":"' + base64.urlsafe_b64encode(vote).rstrip(b"=") + b'",' + fields + b"}"
    return sha256(ad + sha256(cdj).digest()).digest()


@pytest.mark.parametrize("kind", [1, 2])
@pytest.mark.parametrize("wrapper", ["message", "userop"])
@pytest.mark.parametrize("scalar", ["r", "s"])
@pytest.mark.parametrize("boundary", ["zero", "one", "n_minus_one", "n", "n_plus_one"])
def test_V18_p256_scalar_families(kind: int, wrapper: str, scalar: str, boundary: str) -> None:
    """Mutated P-256 boundary scalars are independently rejected before checking wrapper translation."""
    cfg = ws.Config(keys=(ws.Key(kind, 1), ws.Key(3, 2), ws.Key(3, 3)))
    op = ws.user_op(cfg)
    d = _message_digest(cfg.address) if wrapper == "message" else ws.userop_digest(cfg.address, ws.userop_hash(op))
    signature = ws.wrapper(cfg, d)
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    value = {"zero": 0, "one": 1, "n_minus_one": order - 1, "n": order, "n_plus_one": order + 1}[boundary]
    offset = len(signature) - 128 + (32 if scalar == "s" else 0)
    signature = signature[:offset] + ws.word(value) + signature[offset + 32 :]
    r, s = int.from_bytes(signature[-128:-96]), int.from_bytes(signature[-96:-64])
    public = ec.derive_private_key(cfg.keys[0].secret, ec.SECP256R1()).public_key()
    with pytest.raises(InvalidSignature):
        public.verify(
            utils.encode_dss_signature(r, s),
            _first_signature_message(signature, cfg, d),
            ec.ECDSA(utils.Prehashed(hashes.SHA256())),
        )
    if wrapper == "message":
        _message(cfg, signature)
    else:
        op["signature"] = signature
        _validate(cfg, op)


@pytest.mark.parametrize("kind", [3, 4])
@pytest.mark.parametrize("wrapper", ["message", "userop"])
@pytest.mark.parametrize(
    "scalar,boundary",
    [
        ("r", "zero"),
        ("r", "n_minus_one"),
        ("r", "n"),
        ("s", "zero"),
        ("s", "one"),
        ("s", "half"),
        ("s", "half_plus_one"),
    ],
)
def test_V18_k1_scalar_families(kind: int, wrapper: str, scalar: str, boundary: str) -> None:
    """Malformed or wrong k1 boundary signatures are rejected after splitting the parity bit."""
    cfg = ws.Config(keys=(ws.Key(kind, 1), ws.Key(3, 2), ws.Key(3, 3)))
    op = ws.user_op(cfg)
    d = _message_digest(cfg.address) if wrapper == "message" else ws.userop_digest(cfg.address, ws.userop_hash(op))
    signature = ws.wrapper(cfg, d)
    offset = len(signature) - 128
    value = {
        "zero": 0,
        "one": 1,
        "n_minus_one": K1_ORDER - 1,
        "n": K1_ORDER,
        "half": K1_ORDER // 2,
        "half_plus_one": K1_ORDER // 2 + 1,
    }[boundary]
    r = value if scalar == "r" else int.from_bytes(signature[offset : offset + 32])
    vs = int.from_bytes(signature[offset + 32 : offset + 64])
    s = value if scalar == "s" else vs & ((1 << 255) - 1)
    parity = vs >> 255
    signature = signature[:offset] + ws.word(r) + ws.word(s | (parity << 255)) + signature[offset + 64 :]
    if 0 < r < K1_ORDER and 0 < s <= K1_ORDER // 2:
        independent = keys.Signature(vrs=(parity, r, s))
        public = keys.PrivateKey(ws.word(cfg.keys[0].secret)).public_key
        assert not independent.verify_msg_hash(_first_signature_message(signature, cfg, d), public)
    if wrapper == "message":
        _message(cfg, signature)
    else:
        op["signature"] = signature
        _validate(cfg, op)


@pytest.mark.parametrize("kind", [3, 4])
@pytest.mark.parametrize("wrapper", ["message", "userop"])
def test_V18_zero_k1_address_fails_auth(kind: int, wrapper: str) -> None:
    """A zero public address committed at birth cannot satisfy a curve quorum."""
    cfg = ws.Config(keys=(ws.Key(kind, 1), ws.Key(3, 2), ws.Key(3, 3)))
    before, op, d, opening = _material_setup(cfg, bytes(20), wrapper)
    signature = _invalid_material_signature(cfg, d, opening)
    if wrapper == "message":
        _message(cfg, signature, before=before)
    else:
        op["signature"] = signature
        _validate(cfg, op, before=before)


@pytest.mark.parametrize("wrapper", ["message", "userop"])
def test_V18_pq_signature_bytes_are_not_a_curve_authorization(wrapper: str) -> None:
    """A grammatical fixed-size signature pair cannot silently enable another signature scheme."""
    cfg = ws.Config()
    op = ws.user_op(cfg)
    pair = b"\x00" + ws.word(31) + bytes(7856) + b"\x01" + ws.word(32) + bytes(7856)
    signature = (2000).to_bytes(5, "big") + cfg.curve_opening() + pair
    if wrapper == "message":
        _message(cfg, signature)
    else:
        op["signature"] = signature
        _validate(cfg, op)


def test_S11_actual_migration_disables_all_curve_paths(pq_signer: ws.PqSigner) -> None:
    """A real signed migration retires every curve entry and cannot itself be replayed."""
    cfg = ws.pq_config(pq_signer)
    state = ws.pq_state(cfg, rotated=True, nonce=7, update_nonce=9)
    before = ws.make_world(cfg, state=state)
    migration_data = ws.pq_migra(cfg, pq_signer)
    migration = ws.run(before, migration_data, to=cfg.address)
    assert migration.returndata == b""
    ws.assert_pq(
        migration,
        before,
        cfg.address,
        state | ws.MODE_PQ,
        cfg.pq_root,
        (ws.STATE_SLOT, ws.MODULE_SLOT, ws.MODULE_HASH_SLOT),
    )
    expected = deepcopy(before)
    expected.accounts[ws.ORIGIN] = replace(expected.accounts[ws.ORIGIN], nonce=before.accounts[ws.ORIGIN].nonce + 1)
    expected.accounts[cfg.address].storage[ws.STATE_SLOT] = state | ws.MODE_PQ
    assert migration.world == expected
    assert len(migration.events) == 1
    event = migration.events[0]
    assert event.address == cfg.address
    assert event.topics == (keccak(text="Migrated(address,bytes32)"),)
    assert event.data == encode(["address", "bytes32"], [ws.ZERO_ADDRESS, ws.ZERO])
    assert event.unmodelled_words == ()
    block, following = ws.update(cfg, update_nonce=10)
    calls = ((ws.RECIPIENT, 1, b""),)
    # The native execution lanes close after MIGRA.
    paths = (
        (ws.spend(cfg, nonce=7, calls=calls), ws.ORIGIN, 1, 0, (ws.STATE_SLOT,), "BadState"),
        (ws.sel("config") + block, ws.ORIGIN, 0, 1, (ws.STATE_SLOT,), "BadState"),
        (
            ws.update_spend((block,), ws.spend(following, account=cfg.address, nonce=7, calls=calls)),
            ws.ORIGIN,
            1,
            1,
            (ws.STATE_SLOT,),
            "BadState",
        ),
        (ws.exec4337(cfg, calls=calls, update_nonce=9), ws.EP, 0, 0, (), "BadState"),
    )
    for data, sender, nonce_delta, update_delta, slots, refusal in paths:
        control = ws.run(before, data, to=cfg.address, sender=sender)
        assert control.status == "success" and control.returndata == b""
        ws.assert_core(
            control, before, cfg.address, nonce_delta=nonce_delta, update_delta=update_delta, allowed_slots=slots
        )
        assert all(log.unmodelled_words == () for log in control.events)
        rejected = ws.run(migration.world, data, to=cfg.address, sender=sender)
        ws.assert_revert(rejected, migration.world, refusal, sender=sender)
        assert not any(frame.sender == cfg.address for frame in rejected.frames)
    foreign = ws.run(migration.world, ws.exec4337(cfg, calls=calls, update_nonce=9), to=cfg.address)
    ws.assert_revert(foreign, migration.world, "BadState")
    op = ws.user_op(cfg, call_data=ws.exec4337(cfg, update_nonce=9))
    _validate(cfg, op, before=before, expected=2000 << 160)
    _validate(cfg, op, before=migration.world)
    message_signature = ws.wrapper(cfg, _message_digest(cfg.address))
    _message(cfg, message_signature, before=before, expected=MAGIC)
    _message(cfg, message_signature, before=migration.world)
    replay = ws.run(migration.world, migration_data, to=cfg.address)
    ws.assert_revert(replay, migration.world, "BadState")


_PQ_READY = ws.ANCHORED | ws.MODE_PQ


def _with_module(before: world.WorldState, account: bytes, state: int, **fixture: object) -> world.WorldState:
    """Declare the module fixture as the admissible module of `account`, whose state word becomes `state`."""
    after = deepcopy(before)
    storage = after.accounts[account].storage
    storage[ws.STATE_SLOT] = state
    storage[ws.ROOT_SLOT] = 1
    storage[ws.MODULE_SLOT] = int.from_bytes(ws.MODULE, "big") | (1 << 160)
    storage[ws.MODULE_HASH_SLOT] = int.from_bytes(after.accounts[ws.MODULE].code_hash, "big")
    after.accounts[ws.MODULE].fixture.update(fixture)
    return after


def _delegated(result: world.ActionResult) -> list[tuple[bytes, bytes, bytes]]:
    return [(f.code_address, f.input, f.output) for f in result.frames if f.kind == "DELEGATECALL"]


@pytest.mark.parametrize(
    "state,sender,forwarded",
    [
        (_PQ_READY, ws.EP, True),
        (_PQ_READY, ws.ORIGIN, False),
        (_PQ_READY | ws.LOCK, ws.EP, False),
        (ws.MODE_PQ, ws.EP, False),
        (_PQ_READY | ws.UPGRADED, ws.EP, True),
        (ws.ANCHORED | ws.UPGRADED, ws.EP, True),
    ],
)
def test_VALIDATE_mode_pq_forwards_only_for_entrypoint_anchored_and_unlocked(
    state: int, sender: bytes, forwarded: bool
) -> None:
    """After MIGRA the admissible module answers validateUserOp; every other closed case returns one, unpaid.

    An upgraded account delegates to the replacement core under the same caller and lock gates.
    """
    cfg = ws.Config()
    before = _with_module(_world(cfg), cfg.address, state)
    data = ws.validate_call(ws.user_op(cfg), missing=7)
    result = ws.run(before, data, to=cfg.address, sender=sender)
    _unchanged(result, before, sender)
    assert result.returndata == (data if forwarded else encode(["uint256"], [1]))
    assert _delegated(result) == ([(ws.MODULE, data, data)] if forwarded else [])
    # Neither a decodeValidation self-call nor a prefund payment: the core issues no frame of its own.
    assert len(result.frames) == (2 if forwarded else 1)


def test_VALIDATE_mode_pq_inadmissible_module_returns_one_without_prefund() -> None:
    """A module whose code hash no longer matches is never run: the answer is one and nothing is paid."""
    cfg = ws.Config()
    before = _with_module(_world(cfg), cfg.address, _PQ_READY)
    before.accounts[cfg.address].storage[ws.MODULE_HASH_SLOT] ^= 1
    result = ws.run(before, ws.validate_call(ws.user_op(cfg), missing=7), to=cfg.address, sender=ws.EP)
    _unchanged(result, before, ws.EP)
    assert result.returndata == encode(["uint256"], [1])
    assert len(result.frames) == 1


@pytest.mark.parametrize(
    "state,forwarded",
    [(_PQ_READY, True), (_PQ_READY | ws.LOCK, True), (ws.MODE_PQ, False), (_PQ_READY | ws.UPGRADED, True)],
)
def test_EIP1271_mode_pq_forwards_when_anchored_with_lock_included(state: int, forwarded: bool) -> None:
    """After MIGRA isValidSignature reaches the admissible module, also under LOCK, never with value.

    Upgraded accounts use the same static relay with the replacement core.
    """
    cfg = ws.Config()
    before = _with_module(_world(cfg), cfg.address, state)
    data = ws.message_call(MESSAGE, ws.wrapper(cfg, _message_digest(cfg.address)))
    result = ws.run(before, data, to=cfg.address)
    _unchanged(result, before, ws.ORIGIN)
    assert result.returndata == (data if forwarded else encode(["bytes4"], [FAIL]))
    assert _delegated(result) == ([(ws.MODULE, data, data)] if forwarded else [])
    assert len(result.frames) == (4 if forwarded else 1)
    valued = ws.run(before, data, to=cfg.address, value=1)
    assert valued.status == "revert" and valued.returndata == b""
    ws.assert_rollback(valued, before)
    assert not _delegated(valued)


def test_EIP1271_mode_pq_module_revert_bubbles_and_inadmissible_module_fails_closed() -> None:
    """The raw module revert crosses the account; without an admissible module the answer is 0xffffffff."""
    cfg = ws.Config()
    data = ws.message_call(MESSAGE, b"")
    reverting = _with_module(_world(cfg), cfg.address, _PQ_READY, behavior="revert", revert_data=b"refused")
    result = ws.run(reverting, data, to=cfg.address)
    assert result.status == "revert" and result.returndata == b"refused"
    ws.assert_rollback(result, reverting)
    stale = deepcopy(reverting)
    stale.accounts[cfg.address].storage[ws.MODULE_HASH_SLOT] ^= 1
    closed = ws.run(stale, data, to=cfg.address)
    _unchanged(closed, stale, ws.ORIGIN)
    assert closed.returndata == encode(["bytes4"], [FAIL])
    assert len(closed.frames) == 3


@pytest.mark.parametrize(
    "state,sender,admissible,refusal",
    [
        (_PQ_READY, ws.EP, True, "BadState"),
        (_PQ_READY, ws.EP, False, "BadState"),
        (_PQ_READY | ws.UPGRADED, ws.EP, True, None),
        (_PQ_READY | ws.UPGRADED, ws.EP, False, "NoModule"),
        (_PQ_READY, ws.ORIGIN, True, "BadState"),
        (_PQ_READY | ws.LOCK, ws.EP, True, "BadState"),
        (_PQ_READY | ws.LOCK, ws.EP, False, "BadState"),
        (ws.MODE_PQ, ws.EP, True, "BadState"),
        (ws.MODE_PQ, ws.EP, False, "BadState"),
    ],
)
def test_EXEC4337_mode_pq_guards_precede_module_selection(
    state: int, sender: bytes, admissible: bool, refusal: str | None
) -> None:
    """Sender, ANCHORED and LOCK answer BadState before the module is examined; the core never runs the batch."""
    cfg = ws.Config()
    before = _with_module(_world(cfg), cfg.address, state)
    if not admissible:
        before.accounts[cfg.address].storage[ws.MODULE_HASH_SLOT] ^= 1
    data = ws.exec4337(cfg, calls=((ws.RECIPIENT, 1, b""),))
    result = ws.run(before, data, to=cfg.address, sender=sender)
    if refusal is None:
        _unchanged(result, before, sender)
        assert result.returndata == data
        assert _delegated(result) == [(ws.MODULE, data, data)]
    else:
        ws.assert_revert(result, before, refusal, sender=sender)
        assert not _delegated(result)
    assert not any(frame.to == ws.RECIPIENT for frame in result.frames)


def test_EXEC4337_mode_pq_module_cannot_clear_mode_pq() -> None:
    """A forwarded execution that returns with MODE_PQ cleared is BadState, and the write is rolled back."""
    cfg = ws.Config()
    before = _with_module(
        _world(cfg), cfg.address, _PQ_READY | ws.UPGRADED,
        behavior="write", slot=ws.STATE_SLOT, value=ws.ANCHORED | ws.UPGRADED
    )
    result = ws.run(before, ws.exec4337(cfg), to=cfg.address, sender=ws.EP)
    ws.assert_revert(result, before, "BadState", sender=ws.EP)
    assert [code for code, _, _ in _delegated(result)] == [ws.MODULE]
