"""Blind initialization, public creation and native Entry tests."""

from copy import deepcopy
from dataclasses import replace

import pytest
from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.glaux_oracle.errors import OracleModelError
from scripts.oracle.glaux_oracle.world import ActionResult, WorldState
from scripts.oracle.tests import birth_support as b
from scripts.oracle.tests import world_support as w


def _unborn(cfg: w.Config) -> WorldState:
    world = w.make_world(cfg, anchored=False)
    world.accounts[cfg.address] = replace(
        world.accounts[cfg.address],
        kind="none",
        balance=0,
        nonce=0,
        code_size=0,
        code_hash=w.word(0),
        storage={},
        fixture={},
    )
    return world


def _rollback(result: ActionResult, before: WorldState, data: bytes) -> None:
    assert result.status == "revert" and result.returndata == data
    expected = deepcopy(before)
    expected.accounts[w.ORIGIN] = replace(expected.accounts[w.ORIGIN], nonce=expected.accounts[w.ORIGIN].nonce + 1)
    assert result.world == expected
    assert not result.events
    assert all(write.reverted for write in result.writes)


def _configured(result: ActionResult, cfg: w.Config) -> None:
    logs = [event for event in result.events if event.address == cfg.address]
    assert len(logs) == 1 + len(cfg.keys)
    assert all(log.unmodelled_words == () for log in logs)
    assert logs[0].topics == (keccak(text="Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)"),)
    padded = cfg.slot_hashes + (w.word(0),) * (4 - len(cfg.keys))
    assert logs[0].data == encode(
        ["uint8", "bytes32[4]", "uint32", "bytes32[4]", "bytes32"],
        [len(cfg.keys), padded, cfg.pq_epoch, cfg.key_ids, cfg.salt],
    )
    # One Discover log per active slot follows Configured, in ascending slot order.
    discover = keccak(text="Discover(bytes32)")
    assert [(log.topics, log.data) for log in logs[1:]] == [((discover, h), b"") for h in cfg.slot_hashes]


@pytest.mark.parametrize("count", [3, 4])
def test_INIT_8_positive_exact_writes_and_event(count: int) -> None:
    """Initialization anchors the full root and records the birth commitment high bits."""
    cfg = b.config(count)
    before = w.make_world(cfg, anchored=False)
    result = w.run(before, w.sel("initialize") + b.birth(cfg), to=cfg.address)
    w.assert_core(result, before, cfg.address, allowed_slots=(w.STATE_SLOT, w.ROOT_SLOT), root=cfg.pq_root)
    assert result.world.accounts[cfg.address].storage[w.STATE_SLOT] == b.anchored_state(cfg)
    assert [(item.slot, item.value) for item in result.writes] == [
        (w.ROOT_SLOT, int.from_bytes(cfg.pq_root)),
        (w.STATE_SLOT, b.anchored_state(cfg)),
    ]
    _configured(result, cfg)


@pytest.mark.parametrize("state", [1, w.LOCK, w.ROTATED, w.MODE_PQ, w.UPGRADED, w.ANCHORED])
def test_INIT_1_badState_precedes_2_badEncoding(state: int) -> None:
    """Every nonzero state blocks initialization before decoding; UPGRADED selects no module."""
    cfg = b.config()
    before = w.make_world(cfg, state=state)
    result = w.run(before, w.sel("initialize"), to=cfg.address)
    w.assert_revert(result, before, "BadState")


@pytest.mark.parametrize("cut", range(516))
def test_INIT_2_badEncoding_every_birth_truncation(cut: int) -> None:
    """Every strict prefix fails at its first missing field."""
    cfg = b.config()
    before = w.make_world(cfg, anchored=False)
    result = w.run(before, w.sel("initialize") + b.birth(cfg)[:cut], to=cfg.address)
    w.assert_revert(result, before, "BadEncoding")


@pytest.mark.parametrize("mutation", ["count", "empty_epoch", "nonempty_epoch"])
def test_INIT_2_badEncoding_birth_grammar(mutation: str) -> None:
    """Count and epoch equivalence remain grammatical requirements at birth."""
    cfg = b.config()
    opening = bytearray(b.birth(cfg))
    if mutation == "count":
        opening[0] = 2
    elif mutation == "empty_epoch":
        opening[100] = 1
    else:
        opening[132] = 1
        opening += b.proof(0)
    before = w.make_world(cfg, anchored=False)
    result = w.run(before, w.sel("initialize") + bytes(opening), to=cfg.address)
    w.assert_revert(result, before, "BadEncoding")


def test_INIT_2_badEncoding_precedes_4_badConfig() -> None:
    """Exact consumption precedes the birth address relation."""
    cfg = b.config()
    wrong = replace(cfg, salt=w.word(99))
    before = w.make_world(cfg, anchored=False)
    result = w.run(before, w.sel("initialize") + b.birth(wrong) + b"\x00", to=cfg.address)
    w.assert_revert(result, before, "BadEncoding")


def test_INIT_1_badState_with_otherwise_valid_birth() -> None:
    """A complete matching birth opening cannot initialize an anchored account twice."""
    cfg = b.config()
    before = w.make_world(cfg)
    result = w.run(before, w.sel("initialize") + b.birth(cfg), to=cfg.address)
    w.assert_revert(result, before, "BadState")


def test_INIT_2_badEncoding_matching_birth_with_trailing_byte() -> None:
    """A matching birth relation does not excuse a single unconsumed byte."""
    cfg = b.config()
    before = w.make_world(cfg, anchored=False)
    result = w.run(before, w.sel("initialize") + b.birth(cfg) + b"\x00", to=cfg.address)
    w.assert_revert(result, before, "BadEncoding")


def test_INIT_4_badConfig_full_birth_relation() -> None:
    """Another grammatical opening cannot initialize the declared account."""
    cfg = b.config()
    before = w.make_world(cfg, anchored=False)
    result = w.run(
        before, w.sel("initialize") + b.birth(replace(cfg, keys=(w.Key(3, 7), *cfg.keys[1:]))), to=cfg.address
    )
    w.assert_revert(result, before, "BadConfig")


def test_S23_single_birth_reserve_remains_curve_spendable() -> None:
    """A single valid fingerprint preserves curve authority and allows conservative adoption."""
    cfg = b.config(pattern=1)
    before = w.make_world(cfg, anchored=False)
    initialized = w.run(before, w.sel("initialize") + b.birth(cfg), to=cfg.address)
    w.assert_core(initialized, before, cfg.address, allowed_slots=(w.STATE_SLOT, w.ROOT_SLOT), root=cfg.pq_root)
    _configured(initialized, cfg)
    result = w.run(initialized.world, w.spend(cfg), to=cfg.address)
    w.assert_core(result, initialized.world, cfg.address, nonce_delta=1, allowed_slots=(w.STATE_SLOT,))
    block, following = b.reserve_update(cfg, b.ids(3))
    adopted = w.run(result.world, w.sel("config") + block, to=cfg.address)
    w.assert_core(
        adopted,
        result.world,
        cfg.address,
        update_delta=1,
        allowed_slots=(w.STATE_SLOT, w.ROOT_SLOT),
        root=following.pq_root,
    )


@pytest.mark.parametrize("cut", range(34))
def test_ENTRY_1_badEncoding_header_truncated(cut: int) -> None:
    """The Entry header is bounded before any creation."""
    cfg = b.config()
    before = _unborn(cfg)
    w.assert_revert(w.run(before, w.entry_data(cfg)[:cut], to=w.ENTRY), before, "BadEncoding")


@pytest.mark.parametrize("length", [1, 260, 262, 292, 294, 65535])
def test_ENTRY_1_badEncoding_invalid_birth_length(length: int) -> None:
    """A declared segment length cannot make an invalid inner segment grammatical."""
    cfg = b.config()
    before = _unborn(cfg)
    data = cfg.c + length.to_bytes(2) + b"\x00" * length
    w.assert_revert(w.run(before, data, to=w.ENTRY), before, "BadEncoding")


@pytest.mark.parametrize("cut", range(261))
def test_ENTRY_1_badEncoding_truncated_birth_body(cut: int) -> None:
    """A declared birth length cannot read beyond calldata."""
    cfg = b.config()
    before = _unborn(cfg)
    data = cfg.c + (261).to_bytes(2) + cfg.hash_opening()[:cut]
    w.assert_revert(w.run(before, data, to=w.ENTRY), before, "BadEncoding")


def test_ENTRY_3_badEncoding_unanchored_requires_birth() -> None:
    """An existing clone still needs its full public opening."""
    cfg = b.config()
    before = w.make_world(cfg, anchored=False)
    result = w.run(before, w.entry_data(cfg, include_birth=False), to=w.ENTRY)
    w.assert_revert(result, before, "BadEncoding")


@pytest.mark.parametrize("anchored", [False, True])
def test_ENTRY_3_4_badEncoding_malformed_opening(anchored: bool) -> None:
    """Birth grammar is checked on both branches."""
    cfg = b.config()
    before = w.make_world(cfg, anchored=anchored)
    opening = bytes([2]) + cfg.hash_opening()[1:]
    result = w.run(before, cfg.c + len(opening).to_bytes(2) + opening, to=w.ENTRY)
    w.assert_revert(result, before, "BadEncoding")


@pytest.mark.parametrize("anchored", [False, True])
def test_ENTRY_3_4_badConfig_opening_c_mismatch(anchored: bool) -> None:
    """A grammatical birth opening must match the routing commitment."""
    cfg = b.config()
    before = w.make_world(cfg, anchored=anchored)
    opening = b.birth(replace(cfg, salt=w.word(88)))
    result = w.run(before, cfg.c + len(opening).to_bytes(2) + opening, to=w.ENTRY)
    w.assert_revert(result, before, "BadConfig")


def test_ENTRY_3_badState_initialize_revert_bubbles() -> None:
    """Nonzero unanchored state reaches initialize's rejection."""
    cfg = b.config()
    before = w.make_world(cfg, state=1)
    w.assert_revert(w.run(before, w.entry_data(cfg), to=w.ENTRY), before, "BadState")


def test_ENTRY_3_badConfig_precedes_initialize_badState() -> None:
    """Entry checks the commitment before invoking initialize."""
    cfg = b.config()
    before = w.make_world(cfg, state=1)
    opening = b.birth(replace(cfg, salt=w.word(88)))
    result = w.run(before, cfg.c + len(opening).to_bytes(2) + opening, to=w.ENTRY)
    w.assert_revert(result, before, "BadConfig")


@pytest.mark.parametrize("anchored", [False, True])
def test_ENTRY_3_4_badConfig_precedes_6_account_badState(anchored: bool) -> None:
    """Birth verification wins over later operation failure."""
    cfg = b.config()
    before = w.make_world(cfg, state=(w.ANCHORED | w.LOCK) if anchored else 0)
    opening = b.birth(replace(cfg, salt=w.word(88)))
    repeated_init = w.sel("initialize") + b.birth(cfg)
    data = cfg.c + len(opening).to_bytes(2) + opening + repeated_init
    w.assert_revert(w.run(before, data, to=w.ENTRY), before, "BadConfig")


@pytest.mark.parametrize("value", [0, 17])
@pytest.mark.parametrize("include_birth", [False, True])
def test_ENTRY_5_anchored_returns_address(value: int, include_birth: bool) -> None:
    """Anchored Entry skips initialization and returns the ABI address."""
    cfg = b.config()
    before = w.make_world(cfg)
    result = w.run(before, w.entry_data(cfg, include_birth=include_birth), to=w.ENTRY, value=value)
    w.assert_core(result, before, cfg.address)
    assert result.returndata == encode(["address"], [cfg.address])
    assert result.world.accounts[cfg.address].balance == before.accounts[cfg.address].balance + value
    assert not result.events
    calls = [f for f in result.frames if f.to == cfg.address]
    assert [(f.kind, f.value, f.input) for f in calls] == [
        ("STATICCALL", 0, w.abi_call("state()", [], [])),
    ] + ([("CALL", value, b"")] if value else [])


@pytest.mark.parametrize("value", [0, 17])
def test_ENTRY_6_native_birth_and_spend_atomic(value: int) -> None:
    """Entry initializes, then passes the value and spend data in one account call."""
    cfg = b.config()
    before = _unborn(cfg)
    data = w.spend(cfg, calls=((w.RECIPIENT, value, b""),))
    result = w.run(before, w.entry_data(cfg, account_data=data), to=w.ENTRY, value=value)
    w.assert_core(
        result, before, cfg.address, nonce_delta=1, allowed_slots=(w.STATE_SLOT, w.ROOT_SLOT), root=cfg.pq_root
    )
    acct = result.world.accounts[cfg.address]
    assert acct.kind == "glaux_account" and acct.code_size == 52
    assert acct.code_hash == keccak(w.clone_runtime())
    assert acct.storage[w.STATE_SLOT] == b.anchored_state(cfg) + 1
    assert acct.balance == 0
    assert result.world.accounts[w.RECIPIENT].balance == value
    assert result.world.accounts[w.ORIGIN].balance == before.accounts[w.ORIGIN].balance - value
    assert result.world.accounts[w.ENTRY].balance == before.accounts[w.ENTRY].balance
    assert all(event.unmodelled_words == () for event in result.events)
    assert result.returndata == b""
    creation = [f for f in result.frames if f.kind == "CREATE2"]
    assert len(creation) == 1 and creation[0].to == cfg.address
    assert creation[0].sender == w.NICK
    calls = [f for f in result.frames if f.kind == "CALL" and f.to == cfg.address]
    assert [f.input for f in calls] == [w.sel("initialize") + b.birth(cfg), data]
    assert [f.value for f in calls] == [0, value]


def test_ENTRY_6_callee_revert_undoes_creation_anchor_and_funding() -> None:
    """Final failure restores the undeployed account and transferred value."""
    cfg = b.config()
    before = _unborn(cfg)
    data = w.spend(cfg, calls=((w.REVERTER, 0, b""),))
    result = w.run(before, w.entry_data(cfg, account_data=data), to=w.ENTRY, value=19)
    _rollback(result, before, b"fixture revert")
    assert any(frame.kind == "CREATE2" for frame in result.frames)
    assert result.writes and all(item.reverted for item in result.writes)


def test_ENTRY_6_returns_account_output_unchanged() -> None:
    """Account calldata makes Entry return that call's output."""
    cfg = b.config()
    before = w.make_world(cfg)
    result = w.run(before, w.entry_data(cfg, account_data=w.abi_call("pqRoot()", [], [])), to=w.ENTRY)
    w.assert_core(result, before, cfg.address)
    assert result.returndata == cfg.pq_root


@pytest.mark.parametrize("value", [0, 17])
def test_ENTRY_6_payable_hook_output_and_value_preserved(value: int) -> None:
    """Entry passes hook data and value together and preserves nonempty returndata."""
    cfg = b.config()
    before = w.make_world(cfg)
    data = w.abi_call(
        "onERC721Received(address,address,uint256,bytes)",
        ["address", "address", "uint256", "bytes"],
        [w.ORIGIN, w.ORIGIN, 1, b"entry hook"],
    )
    result = w.run(before, w.entry_data(cfg, account_data=data), to=w.ENTRY, value=value)
    w.assert_core(result, before, cfg.address)
    assert result.returndata == bytes.fromhex("150b7a02") + bytes(28)
    assert result.world.accounts[cfg.address].balance == before.accounts[cfg.address].balance + value
    assert result.world.accounts[w.ORIGIN].balance == before.accounts[w.ORIGIN].balance - value
    assert result.world.accounts[w.ENTRY].balance == before.accounts[w.ENTRY].balance
    calls = [frame for frame in result.frames if frame.to == cfg.address and frame.kind == "CALL"]
    assert len(calls) == 1
    assert (calls[0].sender, calls[0].value, calls[0].input, calls[0].output) == (
        w.ENTRY,
        value,
        data,
        bytes.fromhex("150b7a02") + bytes(28),
    )
    assert not result.writes and not result.events


def test_NICK_create_and_duplicate_rejection() -> None:
    """The factory returns twenty bytes and rejects an occupied target."""
    cfg = b.config()
    before = _unborn(cfg)
    data = cfg.c + w.clone_init_code()
    first = w.run(before, data, to=w.NICK)
    assert first.status == "success" and first.returndata == cfg.address
    assert first.world.accounts[cfg.address].kind == "glaux_account"
    assert first.world.accounts[cfg.address].storage.get(w.STATE_SLOT, 0) == 0
    assert not first.writes and not first.events
    _rollback(w.run(first.world, data, to=w.NICK), first.world, b"")


def test_NICK_other_init_code_outside_model() -> None:
    """The factory domain is exactly the declared clone init code."""
    cfg = b.config()
    with pytest.raises(OracleModelError):
        w.run(_unborn(cfg), cfg.c + w.clone_init_code() + b"\x00", to=w.NICK)


def test_S24_third_party_creation_then_native_entry() -> None:
    """Precreation cannot prevent native birth and spend."""
    cfg = b.config()
    created = w.run(_unborn(cfg), cfg.c + w.clone_init_code(), to=w.NICK)
    assert created.status == "success"
    result = w.run(created.world, w.entry_data(cfg, account_data=w.spend(cfg)), to=w.ENTRY)
    w.assert_core(
        result, created.world, cfg.address, nonce_delta=1, allowed_slots=(w.STATE_SLOT, w.ROOT_SLOT), root=cfg.pq_root
    )
    assert not any(frame.kind == "CREATE2" for frame in result.frames)


def test_S24_4337_execution_cannot_initialize_a_precreated_clone() -> None:
    """The execution guard rejects state zero before any initialize or spend call."""
    cfg = b.config()
    created = w.run(_unborn(cfg), cfg.c + w.clone_init_code(), to=w.NICK)
    assert created.status == "success"
    calls = ((cfg.address, 0, w.sel("initialize") + b.birth(cfg)), (cfg.address, 0, w.spend(cfg)))
    result = w.run(created.world, w.exec4337(cfg, calls=calls), to=cfg.address, sender=w.EP)
    w.assert_revert(result, created.world, "BadState", sender=w.EP)


def test_S24_4337_config_without_init_badState() -> None:
    """The permissive execution wrapper cannot bypass config's anchor guard."""
    cfg = b.config()
    created = w.run(_unborn(cfg), cfg.c + w.clone_init_code(), to=w.NICK)
    assert created.status == "success"
    block, _ = w.update(cfg)
    calls = ((cfg.address, 0, w.sel("config") + block),)
    result = w.run(created.world, w.exec4337(cfg, calls=calls), to=cfg.address, sender=w.EP)
    w.assert_revert(result, created.world, "BadState", sender=w.EP)


def test_S24_1271_rejects_uninitialized_precreated_clone() -> None:
    """A complete ordinary signature cannot authorize a zero-state clone."""
    cfg = b.config()
    created = w.run(_unborn(cfg), cfg.c + w.clone_init_code(), to=w.NICK)
    assert created.status == "success"
    message = keccak(b"precreation message")
    d = w.message_digest(cfg.address, 1, message)
    result = w.run(created.world, w.message_call(message, w.wrapper(cfg, d)), to=cfg.address)
    w.assert_core(result, created.world, cfg.address)
    assert result.returndata == bytes.fromhex("ffffffff") + bytes(28)
    assert result.world.accounts[cfg.address].storage[w.STATE_SLOT] == 0
    assert not result.writes and not result.events


@pytest.mark.parametrize(
    "name", ["spend", "config", "initialize", "publishConfig", "updateAndSpend", "execute4337WithCallGas"]
)
@pytest.mark.parametrize("value", [0, 1])
def test_compact_value_preserves_badState_guard(name: str, value: int) -> None:
    """A value-bearing compact call reaches the same state guard and rolls back value."""
    cfg = b.config()
    before = w.make_world(cfg, state=w.LOCK)
    result = w.run(before, w.sel(name), to=cfg.address, value=value)
    w.assert_revert(result, before, "BadState")
    assert not result.writes


def _occupied_no_code(cfg: w.Config) -> WorldState:
    world = _unborn(cfg)
    world.accounts[cfg.address] = replace(world.accounts[cfg.address], kind="eoa", nonce=1, code_hash=keccak(b""))
    return world


def test_ENTRY_3_factory_revert_bubbles_unchanged() -> None:
    """A reverting factory call is bubbled; the code-presence guard follows only a successful call."""
    cfg = b.config()
    before = _occupied_no_code(cfg)
    result = w.run(before, w.entry_data(cfg), to=w.ENTRY)
    _rollback(result, before, b"")
    factory = [frame for frame in result.frames if frame.to == w.NICK]
    assert len(factory) == 1 and factory[0].status == "revert" and factory[0].output == b""
    assert not any(frame.kind == "CALL" and frame.to == cfg.address for frame in result.frames)


def test_ENTRY_1_badEncoding_precedes_2_creation_badState() -> None:
    """The complete birth bounds check precedes the colliding creation attempt."""
    cfg = b.config()
    before = _occupied_no_code(cfg)
    result = w.run(before, w.entry_data(cfg)[:-1], to=w.ENTRY)
    w.assert_revert(result, before, "BadEncoding")
    assert not any(frame.to == w.NICK for frame in result.frames)


def test_ENTRY_3_missing_birth_precedes_creation_attempt() -> None:
    """Missing birth is rejected before invoking the factory for an absent account."""
    cfg = b.config()
    before = _occupied_no_code(cfg)
    result = w.run(before, w.entry_data(cfg, include_birth=False), to=w.ENTRY)
    w.assert_revert(result, before, "BadEncoding")
    assert not any(frame.to == w.NICK for frame in result.frames)


def test_NICK_nonce_collision_empty_revert() -> None:
    """Even without code, an existing EVM nonce prevents creation at the target."""
    cfg = b.config()
    before = _occupied_no_code(cfg)
    _rollback(w.run(before, cfg.c + w.clone_init_code(), to=w.NICK), before, b"")


@pytest.mark.parametrize(
    "returned", [b"", b"\x99", b"\x99" * 31, b"\x99" * 32, b"\x99" * 33, b"\x99" * 65, b"\x99" * 4097]
)
def test_F22_ENTRY_6_arbitrary_success_returndata(returned: bytes) -> None:
    """Entry preserves empty, aligned and unaligned account output byte for byte."""
    cfg = b.config()
    # The empty-success case is a native spend: its opening holds only on a state with ROTATED and the commitment.
    before = w.make_world(cfg, state=(w.ANCHORED | w.MODE_PQ) if returned else b.anchored_state(cfg))
    if returned:
        before.accounts[cfg.address].storage[w.ROOT_SLOT] = 1
        before.accounts[cfg.address].storage[w.MODULE_SLOT] = int.from_bytes(w.MODULE) | (1 << 160)
        before.accounts[cfg.address].storage[w.MODULE_HASH_SLOT] = int.from_bytes(before.accounts[w.MODULE].code_hash)
        data = returned
    else:
        data = w.spend(cfg)
    result = w.run(before, w.entry_data(cfg, account_data=data), to=w.ENTRY)
    w.assert_core(
        result, before, cfg.address, nonce_delta=int(not returned), allowed_slots=() if returned else (w.STATE_SLOT,)
    )
    assert result.returndata == returned
    calls = [frame for frame in result.frames if frame.kind == "CALL" and frame.to == cfg.address]
    assert len(calls) == 1
    assert (calls[0].sender, calls[0].input, calls[0].status, calls[0].output) == (w.ENTRY, data, "success", returned)
    if returned:
        assert not result.events and not result.writes
        delegated = [frame for frame in result.frames if frame.kind == "DELEGATECALL"]
        assert len(delegated) == 1 and delegated[0].code_address == w.MODULE
        assert delegated[0].output == returned


@pytest.mark.parametrize(
    "revert_data", [b"", b"\x99", b"\x99" * 31, b"\x99" * 32, b"\x99" * 33, b"\x99" * 65, b"\x99" * 4097]
)
def test_F23_ENTRY_6_arbitrary_module_revert(revert_data: bytes) -> None:
    """Entry preserves arbitrary module reverts without padding or truncation."""
    cfg = b.config()
    before = w.make_world(cfg, state=w.ANCHORED | w.MODE_PQ)
    before.accounts[cfg.address].storage[w.ROOT_SLOT] = 1
    before.accounts[cfg.address].storage[w.MODULE_SLOT] = int.from_bytes(w.MODULE) | (1 << 160)
    before.accounts[cfg.address].storage[w.MODULE_HASH_SLOT] = int.from_bytes(before.accounts[w.MODULE].code_hash)
    before.accounts[w.MODULE].fixture.update(behavior="revert", revert_data=revert_data)
    data = b"\x99\x88\x77\x66"
    result = w.run(before, w.entry_data(cfg, account_data=data), to=w.ENTRY)
    _rollback(result, before, revert_data)
    calls = [frame for frame in result.frames if frame.kind == "CALL" and frame.to == cfg.address]
    assert len(calls) == 1 and calls[0].status == "revert" and calls[0].output == revert_data
    delegated = [frame for frame in result.frames if frame.kind == "DELEGATECALL"]
    assert len(delegated) == 1 and delegated[0].code_address == w.MODULE
    assert delegated[0].status == "revert" and delegated[0].output == revert_data
