"""Initialization, Entry and validation transitions derived from the ordered rows."""

from dataclasses import replace
from itertools import product
from typing import Any

import pytest
from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.tests import birth_support as b
from scripts.oracle.tests import support as s
from scripts.oracle.tests import world_support as w


def configured(result: Any, cfg: w.Config) -> None:
    """Require both authority slots, the complete Configured log and one Discover log per slot, in order."""
    assert result.status == "success"
    storage = result.world.accounts[cfg.address].storage
    assert storage[w.STATE_SLOT] == b.anchored_state(cfg)
    assert storage[w.ROOT_SLOT] == int.from_bytes(cfg.pq_root, "big")
    committed = [x for x in result.writes if not x.reverted and x.address == cfg.address]
    assert [(x.slot, x.value) for x in committed] == [
        (w.ROOT_SLOT, int.from_bytes(cfg.pq_root, "big")),
        (w.STATE_SLOT, b.anchored_state(cfg)),
    ]
    logs = [x for x in result.events if x.address == cfg.address]
    assert len(logs) == 1 + len(cfg.keys)
    assert logs[0].topics == (keccak(text="Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)"),)
    assert logs[0].data == encode(
        ["uint8", "bytes32[4]", "uint32", "bytes32[4]", "bytes32"],
        [len(cfg.keys), cfg.slot_hashes + (s.ZERO,) * (4 - len(cfg.keys)), cfg.pq_epoch, cfg.key_ids, cfg.salt],
    )
    discover = keccak(text="Discover(bytes32)")
    assert [(x.topics, x.data) for x in logs[1:]] == [((discover, h), b"") for h in cfg.slot_hashes]


@pytest.mark.parametrize("n,pattern,rotation", product((3, 4), range(16), range(4)))
def test_INIT_8_F25_IR1_T01_complete_birth(n: int, pattern: int, rotation: int) -> None:
    """Every kind occurs in every slot; every reserve-position subset can be born."""
    cfg = b.config(n, pattern, tuple((i + rotation) % 4 + 1 for i in range(n)))
    before = w.make_world(cfg, anchored=False)
    result = w.run(before, w.sel("initialize") + b.birth(cfg), value=19)
    configured(result, cfg)
    assert result.world.accounts[cfg.address].balance == before.accounts[cfg.address].balance + 19


@pytest.mark.parametrize(
    "defect,code",
    [
        ("state", "BadState"),
        ("short", "BadEncoding"),
        ("extra", "BadEncoding"),
        ("epoch-grammar", "BadEncoding"),
        ("epoch-semantic", "BadConfig"),
        ("salt", "BadConfig"),
        ("pq-duplicate", "BadConfig"),
        ("foreign-address", "BadConfig"),
        ("slot", "BadConfig"),
        ("zero-address", "BadConfig"),
        ("duplicate", "Duplicate"),
        ("signature", "BadAuth"),
        ("pq-key", "BadAuth"),
        ("pq-signature", "BadAuth"),
        ("pq-index", "BadEncoding"),
    ],
)
def test_INIT_F25_first_bad_step_is_exact_and_atomic(defect: str, code: str) -> None:
    """One defect per row step leaves code, all storage, balances and logs unchanged."""
    cfg = b.config(pattern=3)
    if defect == "epoch-semantic":
        cfg = replace(cfg, pq_epoch=2)
    elif defect == "salt":
        cfg = replace(cfg, salt=s.uint(1))
    elif defect == "pq-duplicate":
        cfg = replace(cfg, key_ids=(cfg.key_ids[0], cfg.key_ids[0], s.ZERO, s.ZERO))
    elif defect == "duplicate":
        cfg = replace(cfg, keys=(w.Key(3, 1), w.Key(4, 1), w.Key(1, 3)))
    raw = b.birth(cfg)
    account = cfg.address
    state = 1 if defect == "state" else 0
    if defect == "short":
        raw = raw[:-1]
    elif defect == "extra":
        raw += b"\0"
    elif defect == "epoch-grammar":
        raw = raw[:97] + bytes(4) + raw[101:]
    elif defect == "foreign-address":
        account = b.config(pattern=1).address
    elif defect in ("slot", "zero-address"):
        raw = raw[:262] + (bytes(20) if defect == "zero-address" else bytes([9]) * 20) + raw[282:]
    elif defect == "signature":
        raw = raw[:282] + bytes(64) + raw[346:]
    elif defect == "pq-key":
        raw = s.flip(raw, 516 + 1)
    elif defect == "pq-signature":
        raw = s.flip(raw, 516 + 33)
    elif defect == "pq-index":
        raw = raw[:516] + b"\x01" + raw[517:]
    before = w.make_world(cfg, account=account, state=state, anchored=False)
    result = w.run(before, w.sel("initialize") + raw, to=account, value=29)
    w.assert_revert(result, before, code)


@pytest.mark.parametrize("kind0,kind1", [(1, 1), (1, 2), (2, 1), (2, 2), (3, 3), (3, 4), (4, 3), (4, 4)])
def test_INIT_5_T2_same_material_across_kinds_is_duplicate(kind0: int, kind1: int) -> None:
    """Typed slot hashes cannot turn one physical key into two birth identities."""
    cfg = replace(b.config(), keys=(w.Key(kind0, 1), w.Key(kind1, 1), w.Key(3, 3)))
    before = w.make_world(cfg, anchored=False)
    w.assert_revert(w.run(before, w.sel("initialize") + b.birth(cfg)), before, "Duplicate")


@pytest.mark.parametrize("byte", range(32))
def test_INIT_3_T1_each_nonzero_salt_byte_bad_config(byte: int) -> None:
    """All salt bytes participate in the canonical zero-salt requirement."""
    cfg = replace(b.config(), salt=s.flip(s.ZERO, byte))
    before = w.make_world(cfg, anchored=False)
    w.assert_revert(w.run(before, w.sel("initialize") + b.birth(cfg)), before, "BadConfig")


@pytest.mark.parametrize("slot", range(4))
@pytest.mark.parametrize("kind", range(1, 5))
def test_INIT_6_T3_every_ordinary_slot_must_sign(slot: int, kind: int) -> None:
    """A valid quorum cannot compensate for a missing signature at any registered slot."""
    cfg = b.config(4, kinds=(kind,) * 4)
    parts = []
    for i, key in enumerate(cfg.keys):
        d = w.digest(b.BIRTH, cfg.address, ["bytes32", "uint8", "bytes32"], [cfg.c, i, key.slot_hash])
        sig = key.sign(d, cfg.address)
        parts.append(bytes([kind]) + key.key + (sig[:-64] + bytes(64) if i == slot else sig))
    before = w.make_world(cfg, anchored=False)
    w.assert_revert(w.run(before, w.sel("initialize") + cfg.hash_opening() + b"".join(parts)), before, "BadAuth")


@pytest.mark.parametrize(
    "first,second,code",
    [
        ("state", "grammar", "BadState"),
        ("grammar", "salt", "BadEncoding"),
        ("salt", "auth", "BadConfig"),
        ("duplicate", "auth", "Duplicate"),
        ("slot-last", "duplicate", "BadConfig"),
        ("pq-grammar", "auth", "BadEncoding"),
    ],
)
def test_INIT_F25_multiple_defects_preserve_check_order(first: str, second: str, code: str) -> None:
    """All openings precede duplicate detection, and all grammar precedes authentication."""
    cfg = b.config(pattern=3)
    if "duplicate" in (first, second):
        cfg = replace(cfg, keys=(w.Key(3, 1), w.Key(4, 1), w.Key(3, 3)))
    if "salt" in (first, second):
        cfg = replace(cfg, salt=s.uint(1))
    raw = b.birth(cfg)
    if "auth" in (first, second):
        raw = raw[:282] + bytes(64) + raw[346:]
    if first == "slot-last":
        raw = s.flip(raw, 261 + 2 * 85 + 1)
    if first == "pq-grammar":
        raw = raw[:516] + b"\xff" + raw[517:]
    if "grammar" in (first, second):
        raw = raw[:-1]
    before = w.make_world(cfg, anchored=False, state=1 if first == "state" else 0)
    w.assert_revert(w.run(before, w.sel("initialize") + raw), before, code)


@pytest.mark.parametrize("repeat", ["same", "invalid", "forwarded"])
def test_INIT_1_T6_repeated_initialization_zero_writes(repeat: str) -> None:
    """An anchored account rejects before reading any repeated birth dossier."""
    cfg = b.config()
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    data = w.sel("initialize") + (b"bad" if repeat == "invalid" else b.birth(cfg))
    if repeat == "forwarded":
        data = w.spend(cfg, calls=((cfg.address, 0, data),))
    result = w.run(before, data)
    w.assert_revert(result, before, "BadState")
    if repeat != "forwarded":
        assert not result.writes


def absent(cfg: w.Config) -> Any:
    """Declare a truly absent account while retaining its explicitly modelled address."""
    before = w.make_world(cfg, anchored=False)
    before.accounts[cfg.address] = replace(
        before.accounts[cfg.address],
        kind="none",
        balance=0,
        nonce=0,
        code_size=0,
        code_hash=s.ZERO,
        storage={},
        fixture={},
    )
    return before


@pytest.mark.parametrize("state,has_data,value", product(("absent", "clone", "anchored"), (False, True), (0, 17)))
def test_ENTRY_F24_birth_and_exactly_one_forwarding_call(state: str, has_data: bool, value: int) -> None:
    """Creation and initialization are distinct from the one value-bearing forwarding call."""
    cfg = b.config()
    # An anchored account opens its commitment only with ROTATED and the high bits written by its birth.
    st = b.anchored_state(cfg) if state == "anchored" else 0
    before = absent(cfg) if state == "absent" else w.make_world(cfg, state=st, anchored=state == "anchored")
    data = w.spend(cfg) if has_data else b""
    result = w.run(before, b.entry(cfg, data), to=w.ENTRY, value=value)
    assert result.status == "success"
    assert result.returndata == (b"" if has_data else encode(["address"], [cfg.address]))
    frames = [f for f in result.frames if f.kind == "CALL" and f.sender == w.ENTRY and f.to == cfg.address]
    forwarded = [f for f in frames if f.input == data]
    assert len(forwarded) == int(has_data or bool(value))
    if forwarded:
        assert forwarded[0].value == value
    assert len([f for f in frames if f.input[:4] == w.sel("initialize")]) == int(state != "anchored")
    assert result.world.accounts[cfg.address].balance == before.accounts[cfg.address].balance + value
    if state != "anchored":
        assert result.world.accounts[cfg.address].storage[w.STATE_SLOT] == b.anchored_state(cfg) + int(has_data)


@pytest.mark.parametrize("state", ["absent", "clone", "anchored"])
def test_ENTRY_F24_zero_birth_and_commitment_before_signatures(state: str) -> None:
    """Zero birth is allowed only on an anchored account; routing binding precedes signatures."""
    cfg = b.config()
    before = absent(cfg) if state == "absent" else w.make_world(cfg, anchored=state == "anchored")
    result = w.run(before, b.entry(cfg, include_birth=False), to=w.ENTRY)
    if state == "anchored":
        assert result.status == "success" and not result.writes and not result.events
    else:
        w.assert_revert(result, before, "BadEncoding")
    foreign = replace(cfg, salt=s.uint(5))
    raw = b.birth(foreign)
    raw = raw[:282] + bytes(64) + raw[346:]
    result = w.run(before, cfg.c + s.uint(len(raw), 2) + raw, to=w.ENTRY)
    w.assert_revert(result, before, "BadConfig")
    assert not result.writes


@pytest.mark.parametrize("reverts", [False, True])
@pytest.mark.parametrize("size", [0, 1, 31, 32, 33, 4097])
def test_ENTRY_F22_F23_forwarded_bytes_unchanged(reverts: bool, size: int) -> None:
    """The module's exact return or revert bytes cross Entry without padding or replacement."""
    cfg = b.config()
    before = w.make_world(cfg, state=w.ANCHORED | w.MODE_PQ)
    before.accounts[cfg.address].storage[w.ROOT_SLOT] = 1
    before.accounts[cfg.address].storage[w.MODULE_SLOT] = int.from_bytes(w.MODULE) | (1 << 160)
    before.accounts[cfg.address].storage[w.MODULE_HASH_SLOT] = int.from_bytes(before.accounts[w.MODULE].code_hash)
    payload = b"\x99" * size
    if reverts:
        before.accounts[w.MODULE].fixture.update(behavior="revert", revert_data=payload)
    # Empty calldata is receive, so use an empty native spend for the empty-success case.
    data = b"\x99" if reverts else payload
    if not reverts and not size:
        before = w.make_world(cfg, state=b.anchored_state(cfg))
        data = w.spend(cfg)
    result = w.run(before, b.entry(cfg, data, include_birth=False), to=w.ENTRY, value=0)
    assert result.returndata == payload
    assert result.status == ("revert" if reverts else "success")
    if reverts:
        w.assert_rollback(result, before)
    frames = [f for f in result.frames if f.kind == "CALL" and f.sender == w.ENTRY and f.to == cfg.address]
    assert len(frames) == 1 and frames[0].value == 0 and frames[0].input == data


@pytest.mark.parametrize("mode", [3, 4, 255])
def test_DECODE_1_bad_mode_exact_error(mode: int) -> None:
    """Mode discrimination precedes state and payload parsing."""
    before = w.make_world(b.config(), anchored=False)
    w.assert_revert(w.run(before, b.decode(mode)), before, "BadEncoding")


@pytest.mark.parametrize("anchored", [False, True])
def test_DECODE_2_split_is_stateless_and_does_not_parse_suffix(anchored: bool) -> None:
    """Mode zero returns three static words and ignores a garbage suffix."""
    cfg = b.config()
    before = w.make_world(cfg, anchored=anchored)
    prefix = w.user_op(cfg)["signature"]
    result = w.run(before, b.decode(0, signature=prefix + b"garbage"))
    assert result.status == "success" and result.returndata == encode(["uint256"] * 3, [len(prefix), 7, 0])
    assert not result.writes and not result.events


@pytest.mark.parametrize("mode", [0, 1, 2])
def test_DECODE_value_reverts_empty(mode: int) -> None:
    """The new view is the twenty-fourth entry in the closed callvalue matrix."""
    before = w.make_world(b.config())
    result = w.run(before, b.decode(mode), value=1)
    assert result.status == "revert" and result.returndata == b""
    w.assert_rollback(result, before)


@pytest.mark.parametrize("selector", [w.sel("spend"), bytes(4), w.sel("config")], ids=["spend", "zero", "config"])
def test_DECODE_4c_foreign_call_selector_bad_encoding(selector: bytes) -> None:
    """An otherwise correctly shaped execution body cannot use another selector."""
    cfg = b.config()
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    op = w.user_op(cfg)
    result = w.run(before, b.decode(1, selector + op["callData"][4:], op["signature"], w.userop_hash(op)))
    w.assert_revert(result, before, "BadEncoding")


@pytest.mark.parametrize("anchored,damage", product((False, True), ("truncated", "extended", "foreign", "bad-auth")))
@pytest.mark.parametrize("funded", [False, True])
def test_VALIDATE_T5_birth_suffix_prefund_boundary(anchored: bool, damage: str, funded: bool) -> None:
    """Valid prefix separates initialization failure from anchored prefunding outside the catch."""
    cfg = b.config()
    before = w.make_world(cfg, state=b.anchored_state(cfg) if anchored else 0, anchored=anchored)
    if not funded:
        before.accounts[cfg.address] = replace(before.accounts[cfg.address], balance=0)
    suffix = b.birth(cfg)
    if damage == "truncated":
        suffix = suffix[:-1]
    elif damage == "extended":
        suffix += b"\0"
    elif damage == "foreign":
        suffix = b.birth(b.config(4))
    else:
        suffix = suffix[:282] + bytes(64) + suffix[346:]
    op = w.user_op(cfg, init_code=b"")
    op["signature"] += suffix
    result = w.run(before, w.validate_call(op, missing=13), sender=w.EP)
    # Anchored accounts parse and bind birth bytes but never reverify their signatures.
    expected = w.DEADLINE << 160 if anchored and damage == "bad-auth" else 1
    assert result.status == "success" and result.returndata == w.word(expected)
    assert result.world.accounts[cfg.address].storage == before.accounts[cfg.address].storage
    assert not [event for event in result.events if event.address == cfg.address]
    assert not [x for x in result.writes if x.address == cfg.address and not x.reverted]
    prefund = [f for f in result.frames if f.kind == "CALL" and f.sender == cfg.address and f.to == w.EP]
    assert len(prefund) == int(anchored)
    if prefund:
        assert prefund[0].value == 13 and prefund[0].input == b""
        assert prefund[0].status == ("success" if funded else "revert")


@pytest.mark.parametrize("bad", ["sender", "lock", "mode", "upgraded", "prefix"])
@pytest.mark.parametrize("anchored", [False, True])
def test_VALIDATE_1_3_early_failures_never_prefund(bad: str, anchored: bool) -> None:
    """Guard and prefix failures return one before the prefund stage on either state."""
    cfg = b.config()
    state = (w.ANCHORED if anchored else 0) | {"lock": w.LOCK, "mode": w.MODE_PQ, "upgraded": w.UPGRADED}.get(bad, 0)
    before = w.make_world(cfg, state=state, anchored=anchored)
    op = w.user_op(cfg)
    if bad == "prefix":
        op["signature"] = op["signature"][:17]
    result = w.run(before, w.validate_call(op, missing=13), sender=w.ORIGIN if bad == "sender" else w.EP)
    assert result.status == "success" and result.returndata == w.word(1)
    assert not result.writes and not result.events
    assert not [f for f in result.frames if f.kind == "CALL" and f.sender == cfg.address and f.to == w.EP]


@pytest.mark.parametrize("valid_auth", [False, True])
def test_VALIDATE_5_8_precreated_clone_birth_survives_auth_failure(valid_auth: bool) -> None:
    """A successful self-initialization remains even when subsequent user-operation auth returns one."""
    cfg = b.config()
    before = w.make_world(cfg, anchored=False)
    op = w.user_op(cfg, init_code=b"")
    if not valid_auth:
        op["signature"] = op["signature"][:-64] + bytes(64)
    op["signature"] += b.birth(cfg)
    result = w.run(before, w.validate_call(op, missing=13), sender=w.EP)
    assert result.returndata == w.word(w.DEADLINE << 160 if valid_auth else 1)
    configured(result, cfg)
    assert result.world.accounts[cfg.address].balance == before.accounts[cfg.address].balance - 13
    self_frames = [f for f in result.frames if f.sender == cfg.address and f.to == cfg.address]
    assert [(f.kind, f.input[:4], f.depth) for f in self_frames] == [
        ("STATICCALL", keccak(text=b.DECODE_ABI)[:4], 1),
        ("CALL", w.sel("initialize"), 1),
        ("STATICCALL", keccak(text=b.DECODE_ABI)[:4], 1),
    ]
    prefund = [f for f in result.frames if f.kind == "CALL" and f.sender == cfg.address and f.to == w.EP]
    assert len(prefund) == 1 and prefund[0].value == 13


def test_EIP1271_and_EXEC4337_T5_zero_state_closed() -> None:
    """No ordinary wrapper can authorize a precreated unanchored clone."""
    cfg = b.config()
    before = w.make_world(cfg, anchored=False)
    message = s.uint(7)
    signature = w.wrapper(cfg, w.message_digest(cfg.address, 1, message))
    result = w.run(before, w.message_call(message, signature))
    assert result.status == "success" and result.returndata == bytes.fromhex("ffffffff") + bytes(28)
    assert not result.writes and not result.events
    frames = [f for f in result.frames if f.sender == cfg.address and f.to == cfg.address]
    assert len(frames) == 1 and frames[0].kind == "STATICCALL" and frames[0].depth == 1
    result = w.run(before, w.exec4337(cfg), sender=w.EP)
    w.assert_revert(result, before, "BadState", sender=w.EP)


@pytest.mark.parametrize(
    "mode,defect,code",
    [
        (1, "lock", "BadState"),
        (1, "short-call", "BadEncoding"),
        (1, "extra-call", "BadEncoding"),
        (1, "suffix-truncated", "BadEncoding"),
        (1, "suffix-foreign", "BadConfig"),
        (1, "zero-time", "Expired"),
        (1, "expected-config", "BadConfig"),
        (1, "counter", "BadConfig"),
        (1, "commitment", "BadConfig"),
        (1, "unrotated", "BadConfig"),
        (1, "auth", "BadAuth"),
        (1, "duplicate", "BadAuth"),
        (2, "call-data", "BadEncoding"),
        (2, "suffix", "BadEncoding"),
        (2, "zero-time", "Expired"),
        (2, "expired", "Expired"),
        (2, "commitment", "BadConfig"),
        (2, "unrotated", "BadConfig"),
        (2, "auth", "BadAuth"),
        (2, "duplicate", "BadAuth"),
    ],
)
def test_DECODE_4_5_exact_semantic_error_and_no_effects(mode: int, defect: str, code: str) -> None:
    """Each decoder semantic stage exposes its exact custom error without writes or transfers."""
    cfg = b.config()
    if defect == "duplicate":
        cfg = replace(cfg, keys=(w.Key(3, 1), w.Key(4, 1), w.Key(3, 3)))
    until = 0 if defect == "zero-time" else 999 if defect == "expired" else w.DEADLINE
    message = s.uint(42)
    signature = w.wrapper(
        cfg,
        w.userop_digest(cfg.address, message, until) if mode == 1 else w.message_digest(cfg.address, 1, message, until),
        valid_until=until,
    )
    calldata = w.exec4337(cfg) if mode == 1 else b""
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    if defect == "lock":
        before.accounts[cfg.address].storage[w.STATE_SLOT] |= w.LOCK
    elif defect == "short-call":
        calldata = calldata[:-1]
    elif defect == "extra-call":
        calldata += b"\0"
    elif defect == "expected-config":
        calldata = calldata[:4] + s.uint(77) + calldata[36:]
    elif defect == "counter":
        calldata = w.exec4337(cfg, update_nonce=1)
    elif defect == "commitment":
        before.accounts[cfg.address].storage[w.STATE_SLOT] = b.anchored_state(replace(cfg, salt=s.uint(8)))
    elif defect == "unrotated":
        # The high bits still match and the account is the CREATE2 address: without ROTATED nothing opens.
        before.accounts[cfg.address].storage[w.STATE_SLOT] &= ~w.ROTATED
    elif defect == "auth":
        signature = signature[:-64] + bytes(64)
    elif defect == "call-data":
        calldata = b"\0"
    elif defect == "suffix":
        signature += b.birth(cfg)
    elif defect == "suffix-truncated":
        signature += b.birth(cfg)[:-1]
    elif defect == "suffix-foreign":
        signature += b.birth(b.config(4))
    result = w.run(before, b.decode(mode, calldata, signature, message))
    w.assert_revert(result, before, code)
    assert not result.writes


@pytest.mark.parametrize("mode", [1, 2])
@pytest.mark.parametrize("flag", [0, w.MODE_PQ, w.UPGRADED])
def test_DECODE_3_state_precedes_malformed_payload(mode: int, flag: int) -> None:
    """The state guard has priority over both malformed input slices."""
    cfg = b.config()
    before = w.make_world(cfg, state=(w.ANCHORED | flag) if flag else 0)
    w.assert_revert(w.run(before, b.decode(mode, b"bad", b"bad")), before, "BadState")


@pytest.mark.parametrize("mode,timestamp", [(1, 1000), (1, 3000), (2, 1000)])
def test_DECODE_positive_static_result_and_timestamp_separation(mode: int, timestamp: int) -> None:
    """Mode one delegates expiry to EntryPoint, while mode two checks the current timestamp."""
    cfg = b.config()
    message = s.uint(42)
    d = w.userop_digest(cfg.address, message) if mode == 1 else w.message_digest(cfg.address, 1, message)
    sig = w.wrapper(cfg, d)
    before = w.make_world(cfg, state=b.anchored_state(cfg, w.LOCK if mode == 2 else 0))
    result = w.run(
        before, b.decode(mode, w.exec4337(cfg) if mode == 1 else b"", sig, message), ctx=w.context(timestamp=timestamp)
    )
    assert result.status == "success"
    assert result.returndata == encode(["uint256"] * 3, [w.DEADLINE << 160 if mode == 1 else 1, 0, 0])
    assert not result.writes and not result.events
