"""Blind world isolation, delivery and transactional state tests from the specification."""

from copy import deepcopy
from dataclasses import fields, is_dataclass, replace
from typing import Any

import pytest
from eth_abi import decode, encode
from eth_utils import keccak

from scripts.oracle.glaux_oracle import world
from scripts.oracle.glaux_oracle.errors import OracleModelError
from scripts.oracle.tests import birth_support as b
from scripts.oracle.tests.world_support import (
    ANCHORED,
    EP,
    INIT_POLICY_SLOT,
    LOCK,
    MAX_NONCE,
    MAX_UPDATE,
    MODE_PQ,
    MODULE_HASH_SLOT,
    MODULE_SLOT,
    ORIGIN,
    RECIPIENT,
    REVERTER,
    ROOT_SLOT,
    ROTATED,
    STATE_SLOT,
    TOKEN,
    ZERO,
    ZERO_ADDRESS,
    Config,
    Key,
    PqSigner,
    abi_call,
    assert_core,
    assert_curve_commitment,
    assert_pq,
    assert_revert,
    context,
    make_world,
    pq_cert_block,
    pq_certs,
    pq_config,
    pq_migra,
    pq_module,
    pq_opening,
    pq_spend,
    pq_spend_digest,
    pq_state,
    run,
    sel,
    spend,
    update,
    update_spend,
    vote_digest,
    word,
    world_json,
)
from scripts.oracle.tests.world_support import (
    pq_signer as pq_signer,
)


def _mutable_ids(value: Any) -> set[int]:
    """Collect mutable containers, including those beneath frozen dataclasses."""
    found: set[int] = set()
    if isinstance(value, dict):
        found.add(id(value))
        for child in value.values():
            found.update(_mutable_ids(child))
    elif isinstance(value, (tuple, list)):
        if isinstance(value, list):
            found.add(id(value))
        for child in value:
            found.update(_mutable_ids(child))
    elif is_dataclass(value) and not isinstance(value, type):
        for field in fields(value):
            found.update(_mutable_ids(getattr(value, field.name)))
    return found


def _state(cfg: Config, native: int = 0, updates: int = 0) -> int:
    """Build declared rotated storage without asking the oracle to pack it."""
    return (int.from_bytes(cfg.c) & ~((1 << 64) - 1)) | ROTATED | ANCHORED | (updates << 40) | native


def _config_digest(account: bytes, nonce: int, index: int, key: Key, salt: bytes) -> bytes:
    """Compute the REPLACE authorisation independently of the production digest code."""
    tag = keccak(text="GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)")
    subject = keccak(bytes([key.kind]) + key.key)
    struct = keccak(
        encode(["bytes32", "uint16", "uint8", "uint8", "bytes32", "bytes32"], [tag, nonce, 1, index, subject, salt])
    )
    return keccak(b"\x19\x00" + account + struct)


def _assert_config(result: Any, pre: Any, account: bytes, cfg: Config, count: int = 1) -> None:
    """Check the complete expected account word and the permitted storage diff."""
    assert result.status == "success"
    assert result.returndata == b""
    assert_core(result, pre, account, update_delta=count, allowed_slots=(STATE_SLOT,))
    old = pre.accounts[account].storage[STATE_SLOT]
    assert result.world.accounts[account].storage[STATE_SLOT] == _state(
        cfg, old & MAX_NONCE, ((old >> 40) & MAX_UPDATE) + count
    )
    assert result.world.accounts[account].storage[ROOT_SLOT] == pre.accounts[account].storage[ROOT_SLOT]
    expected = deepcopy(pre)
    expected.accounts[ORIGIN] = replace(expected.accounts[ORIGIN], nonce=expected.accounts[ORIGIN].nonce + 1)
    expected.accounts[account].storage[STATE_SLOT] = _state(cfg, old & MAX_NONCE, ((old >> 40) & MAX_UPDATE) + count)
    assert result.world == expected
    assert [(write.address, write.slot, write.value, write.reverted) for write in result.writes] == [
        (account, STATE_SLOT, expected.accounts[account].storage[STATE_SLOT], False)
    ]


@pytest.mark.parametrize("reject", [False, True])
def test_world_pre_post_have_no_mutable_aliases(reject: bool) -> None:
    """Both transaction outcomes return a deep copy and preserve the supplied pre-state."""
    cfg = Config()
    pre = make_world(cfg)
    snapshot = deepcopy(pre)
    data = spend(cfg, valid_until=999 if reject else 2000)
    result = run(pre, data, to=cfg.address)
    if reject:
        assert_revert(result, pre, "Expired")
    else:
        assert result.status == "success"
        assert_core(result, pre, cfg.address, nonce_delta=1, allowed_slots=(STATE_SLOT,))
    assert pre == snapshot
    assert not (_mutable_ids(pre) & _mutable_ids(result.world))
    result.world.accounts[TOKEN].fixture["allowances"][cfg.address][RECIPIENT] = 91
    result.world.accounts[cfg.address].storage[STATE_SLOT] = 123
    assert pre == snapshot


def test_two_json_loads_have_independent_nested_maps_and_input() -> None:
    """Deserialising one source twice cannot retain any shared mutable container."""
    source = world_json(make_world())
    snapshot = deepcopy(source)
    left = world.load_world(source)
    right = world.load_world(source)
    assert left == right
    assert not (_mutable_ids(left) & _mutable_ids(right))
    assert not (_mutable_ids(source) & _mutable_ids(left))
    cfg = Config()
    left.accounts[TOKEN].fixture["allowances"][cfg.address][RECIPIENT] = 13
    assert right.accounts[TOKEN].fixture["allowances"][cfg.address][RECIPIENT] == 0
    assert source == snapshot


@pytest.mark.parametrize("change_count", [0, 2])
@pytest.mark.parametrize("revert_second", [False, True])
def test_aggregate_two_calls_roll_back_every_update_and_external_effect(change_count: int, revert_second: bool) -> None:
    """A later failed frame undoes earlier ETH, token, allowance and staged update effects."""
    cfg = Config()
    pre = make_world(cfg)
    changed = cfg
    blocks = []
    for index in range(change_count):
        block, changed = update(
            changed, account=cfg.address, update_nonce=index + 1, new_key=Key(3, 20 + index), new_salt=word(40 + index)
        )
        blocks.append(block)
    first = (TOKEN, 0, abi_call("approve(address,uint256)", ["address", "uint256"], [RECIPIENT, 31]))
    second = (REVERTER, 0, b"force") if revert_second else (RECIPIENT, 7, b"")
    final_spend = spend(changed, account=cfg.address, calls=(first, second))
    data = update_spend(tuple(blocks), final_spend) if blocks else final_spend
    snapshot = deepcopy(pre)
    result = run(pre, data, to=cfg.address)
    assert pre == snapshot
    assert [frame.to for frame in result.frames] == [cfg.address, TOKEN, second[0]]
    assert result.frames[1].status == "success"
    if revert_second:
        assert result.status == "revert"
        assert result.returndata == pre.accounts[REVERTER].fixture["revert_data"]
        expected = deepcopy(pre)
        expected.accounts[ORIGIN] = replace(expected.accounts[ORIGIN], nonce=expected.accounts[ORIGIN].nonce + 1)
        assert result.world == expected
        assert not result.events
        assert result.writes
        assert all(write.reverted for write in result.writes)
    else:
        assert result.status == "success"
        assert_core(result, pre, cfg.address, nonce_delta=1, update_delta=change_count, allowed_slots=(STATE_SLOT,))
        assert result.world.accounts[TOKEN].fixture["allowances"][cfg.address][RECIPIENT] == 31
        assert result.world.accounts[RECIPIENT].balance == pre.accounts[RECIPIENT].balance + 7
        assert result.world.accounts[cfg.address].balance == pre.accounts[cfg.address].balance - 7
        expected_state = _state(changed, 1, change_count)
        assert result.world.accounts[cfg.address].storage[STATE_SLOT] == expected_state
        assert all(not write.reverted and write.slot == STATE_SLOT for write in result.writes)
        assert result.writes[-2].value == expected_state | LOCK
        assert result.writes[-1].value == expected_state
        # Each replacement logs KeyChanged then Discover; the approval and the spend add one log each.
        assert len(result.events) == 2 * change_count + 2
        expected = deepcopy(pre)
        expected.accounts[ORIGIN] = replace(expected.accounts[ORIGIN], nonce=expected.accounts[ORIGIN].nonce + 1)
        expected.accounts[cfg.address] = replace(
            expected.accounts[cfg.address], balance=expected.accounts[cfg.address].balance - 7
        )
        expected.accounts[cfg.address].storage[STATE_SLOT] = expected_state
        expected.accounts[RECIPIENT] = replace(
            expected.accounts[RECIPIENT], balance=expected.accounts[RECIPIENT].balance + 7
        )
        expected.accounts[TOKEN].fixture["allowances"][cfg.address][RECIPIENT] = 31
        assert result.world == expected


def test_S01_original_same_commitment_update_cannot_be_delivered_twice() -> None:
    """A no-op replacement reaches the nonce authorisation check on its second delivery."""
    cfg = Config()
    block, identical = update(cfg, new_key=cfg.keys[2], new_salt=cfg.salt)
    original_bytes = sel("config") + block
    pre = make_world(cfg)
    first = run(pre, original_bytes, to=cfg.address)
    _assert_config(first, pre, cfg.address, identical)
    second = run(first.world, original_bytes, to=cfg.address)
    assert_revert(second, first.world, "BadAuth")


def test_S02_original_authorisation_cannot_skip_update_nonce() -> None:
    """An opening for the current state does not legitimise authorisation for nonce two."""
    cfg = Config()
    block, _ = update(cfg, update_nonce=2)
    pre = make_world(cfg)
    assert_revert(run(pre, sel("config") + block, to=cfg.address), pre, "BadAuth")


def test_original_update_deliveries_reordered_skipped_and_duplicate() -> None:
    """Deliver the exact archived bytes in hostile order, then apply the correct chain."""
    cfg = Config()
    block1, cfg1 = update(cfg)
    block2, cfg2 = update(cfg1, account=cfg.address, update_nonce=2, new_key=Key(3, 5), new_salt=word(23))
    original = (sel("config") + block1, sel("config") + block2)
    pre = make_world(cfg)
    early = run(pre, original[1], to=cfg.address)
    assert_revert(early, pre, "BadConfig")
    first = run(early.world, original[0], to=cfg.address)
    _assert_config(first, early.world, cfg.address, cfg1)
    duplicate = run(first.world, original[0], to=cfg.address)
    assert_revert(duplicate, first.world, "BadConfig")
    second = run(duplicate.world, original[1], to=cfg.address)
    _assert_config(second, duplicate.world, cfg.address, cfg2)
    late = run(second.world, original[0], to=cfg.address)
    assert_revert(late, second.world, "BadConfig")


def test_S03_two_worlds_accept_different_updates_at_same_counter() -> None:
    """The documented cross-chain fork is accepted independently at the same address."""
    cfg = Config()
    a, b = make_world(cfg), make_world(cfg)
    original_b = deepcopy(b)
    block_a, cfg_a = update(cfg, new_key=Key(3, 7))
    block_b, cfg_b = update(cfg, new_key=Key(3, 8))
    result_a = run(a, sel("config") + block_a, to=cfg.address, ctx=context(chain_id=1))
    assert b == original_b
    result_b = run(b, sel("config") + block_b, to=cfg.address, ctx=context(chain_id=2))
    _assert_config(result_a, a, cfg.address, cfg_a)
    _assert_config(result_b, b, cfg.address, cfg_b)
    assert cfg_a.c != cfg_b.c
    assert not (_mutable_ids(result_a.world) & _mutable_ids(result_b.world))


def test_S04_replaced_signer_cannot_authorise_current_opening() -> None:
    """An old key's signature fails even with current transport and the correct update nonce."""
    cfg = Config()
    first_block, cfg1 = update(cfg, index=0, new_key=Key(3, 7))
    pre = make_world(cfg)
    first = run(pre, sel("config") + first_block, to=cfg.address)
    _assert_config(first, pre, cfg.address, cfg1)
    candidate = Key(3, 8)
    block, _ = update(cfg1, account=cfg.address, update_nonce=2, new_key=candidate, new_salt=word(25))
    pos = len(cfg1.curve_opening())
    d = _config_digest(cfg.address, 2, 2, candidate, word(25))
    old_sig = cfg.keys[0].sign(vote_digest(cfg.address, d, 0, cfg1.slot_hashes[0]), cfg.address)
    forged = block[:pos] + old_sig + block[pos + 64 :]
    assert_revert(run(first.world, sel("config") + forged, to=cfg.address), first.world, "BadAuth")


@pytest.mark.parametrize("variant", ["missing", "candidate", "same_slot"])
def test_S05_add_requires_two_current_distinct_signatures(variant: str) -> None:
    """Possession or a repeated signer cannot replace the existing quorum."""
    cfg = Config()
    candidate = Key(3, 8)
    block, _ = update(cfg, op=2, index=3, new_key=candidate)
    pos = len(cfg.curve_opening())
    replacement = bytes(64) if variant == "missing" else block[pos : pos + 64]
    if variant == "candidate":
        replacement = block[-64:]
    block = block[: pos + 64] + replacement + block[pos + 128 :]
    pre = make_world(cfg)
    assert_revert(run(pre, sel("config") + block, to=cfg.address), pre, "BadAuth")


@pytest.mark.parametrize("size,op", [(3, 3), (4, 2)])
def test_S06_configuration_size_cannot_leave_three_or_four(size: int, op: int) -> None:
    """Invalid ADD/REMOVE fails at the index rule before candidate parsing or signature checks."""
    cfg = Config(keys=tuple(Key(3, index + 1) for index in range(size)))
    block, _ = update(cfg, index=2, new_key=Key(3, 10))
    pos = len(cfg.curve_opening()) + 128
    malformed = block[:pos] + bytes([op, 3]) + block[pos + 2 :]
    pre = make_world(cfg)
    assert_revert(run(pre, sel("config") + malformed, to=cfg.address), pre, "BadEncoding")


def test_S07_add_opening_from_another_predecessor_is_bad_config() -> None:
    """An otherwise signed ADD cannot transport a different predecessor commitment."""
    cfg = Config()
    other = replace(cfg, salt=word(90))
    block, _ = update(other, op=2, index=3, new_key=Key(3, 8), account=cfg.address)
    pre = make_world(cfg)
    assert_revert(run(pre, sel("config") + block, to=cfg.address), pre, "BadConfig")


def test_S08_update_from_forked_world_rejects_original_authorisation() -> None:
    """Different current commitments reject a later delivery before signature validation."""
    cfg = Config()
    a_block, cfg_a = update(cfg, new_key=Key(3, 7))
    b_block, cfg_b = update(cfg, new_key=Key(3, 8))
    pre = make_world(cfg)
    a = run(pre, sel("config") + a_block, to=cfg.address, ctx=context(chain_id=1))
    b = run(pre, sel("config") + b_block, to=cfg.address, ctx=context(chain_id=2))
    _assert_config(a, pre, cfg.address, cfg_a)
    _assert_config(b, pre, cfg.address, cfg_b)
    next_block, _ = update(cfg_a, account=cfg.address, update_nonce=2, new_key=Key(3, 9))
    assert_revert(run(b.world, sel("config") + next_block, to=cfg.address), b.world, "BadConfig")


def test_S17_init_reserve_writes_full_root_and_preserves_keys() -> None:
    """Initial reserve installation changes only the root and packed configuration word."""
    cfg = Config()
    ids = b.ids(3)
    block, changed = update(cfg, op=4, index=0, new_key_ids=ids)
    pre = make_world(cfg)
    result = run(pre, sel("config") + block, to=cfg.address)
    assert result.status == "success"
    assert changed.keys == cfg.keys
    assert changed.pq_epoch == 1
    root = keccak(b"\x12" + (1).to_bytes(4) + b"".join(ids))
    assert changed.pq_root == root
    assert_core(result, pre, cfg.address, update_delta=1, allowed_slots=(STATE_SLOT, ROOT_SLOT), root=root)
    assert result.world.accounts[cfg.address].storage[ROOT_SLOT] == int.from_bytes(root)
    assert result.world.accounts[cfg.address].storage[STATE_SLOT] == _state(changed, updates=1)
    assert {write.slot for write in result.writes} == {STATE_SLOT, ROOT_SLOT}
    assert [event.topics for event in result.events] == [
        (keccak(text="PqChanged(uint32,bytes32[4])"),),
        (keccak(text="KeyChanged(uint16,uint8,uint8,bytes32,bytes32)"),),
    ]
    assert result.events[1].data == encode(
        ["uint16", "uint8", "uint8", "bytes32", "bytes32"], [1, 4, 0, root, changed.salt]
    )
    assert result.events[0].data == encode(["uint32", "bytes32[4]"], [1, ids])
    expected = deepcopy(pre)
    expected.accounts[ORIGIN] = replace(expected.accounts[ORIGIN], nonce=expected.accounts[ORIGIN].nonce + 1)
    expected.accounts[cfg.address].storage[STATE_SLOT] = _state(changed, updates=1)
    expected.accounts[cfg.address].storage[ROOT_SLOT] = int.from_bytes(root)
    assert result.world == expected


@pytest.mark.parametrize("counter", ["native", "update"])
def test_S21_last_counter_increment_succeeds_then_overflow_has_no_carry(counter: str) -> None:
    """Declared boundary states exercise both limits without billions of transactions."""
    cfg = Config()
    native, updates = (MAX_NONCE - 1, 17) if counter == "native" else (19, MAX_UPDATE - 1)
    pre = make_world(cfg, state=_state(cfg, native, updates))
    if counter == "native":
        data = spend(cfg, nonce=native)
        first = run(pre, data, to=cfg.address)
        assert first.status == "success"
        assert_core(first, pre, cfg.address, nonce_delta=1, allowed_slots=(STATE_SLOT,))
        assert first.world.accounts[cfg.address].storage[STATE_SLOT] == _state(cfg, MAX_NONCE, updates)
        expected = deepcopy(pre)
        expected.accounts[ORIGIN] = replace(expected.accounts[ORIGIN], nonce=expected.accounts[ORIGIN].nonce + 1)
        expected.accounts[cfg.address].storage[STATE_SLOT] = _state(cfg, MAX_NONCE, updates)
        assert first.world == expected
        next_data = spend(cfg, nonce=MAX_NONCE)
    else:
        block, changed = update(cfg, update_nonce=MAX_UPDATE)
        first = run(pre, sel("config") + block, to=cfg.address)
        _assert_config(first, pre, cfg.address, changed)
        assert first.world.accounts[cfg.address].storage[STATE_SLOT] == _state(changed, native, MAX_UPDATE)
        # At the limit Overflow precedes digest verification; no uint16 value MAX+1 exists.
        block, _ = update(changed, account=cfg.address, update_nonce=MAX_UPDATE, new_key=Key(3, 5))
        next_data = sel("config") + block
    exhausted = run(first.world, next_data, to=cfg.address)
    assert_revert(exhausted, first.world, "Overflow")
    assert not exhausted.events
    assert not exhausted.writes
    for slot in (ROOT_SLOT, MODULE_SLOT, MODULE_HASH_SLOT):
        assert exhausted.world.accounts[cfg.address].storage[slot] == pre.accounts[cfg.address].storage[slot]


@pytest.mark.parametrize("field", ["basefee", "gasprice"])
def test_nonzero_fee_context_is_model_error_not_contract_revert(field: str) -> None:
    """Unmodelled fee accounting cannot be silently treated as zero."""
    cfg = Config()
    pre = make_world(cfg)
    snapshot = deepcopy(pre)
    with pytest.raises(OracleModelError):
        ctx = replace(context(), **{field: 1})
        run(pre, spend(cfg), to=cfg.address, ctx=ctx)
    assert pre == snapshot


@pytest.mark.parametrize("missing", ["address", "balance", "allowance", "nonce_key"])
def test_undeclared_domain_access_is_model_error(missing: str) -> None:
    """Absent addresses and nested keys are domain defects, never implicit zeroes."""
    cfg = Config()
    pre = make_world(cfg)
    if missing == "address":
        del pre.accounts[RECIPIENT]
        data = spend(cfg, calls=((RECIPIENT, 1, b""),))
    elif missing == "balance":
        del pre.accounts[TOKEN].fixture["balances"][RECIPIENT]
        data = spend(
            cfg, calls=((TOKEN, 0, abi_call("transfer(address,uint256)", ["address", "uint256"], [RECIPIENT, 1])),)
        )
    elif missing == "allowance":
        del pre.accounts[TOKEN].fixture["allowances"][cfg.address][RECIPIENT]
        data = spend(
            cfg, calls=((TOKEN, 0, abi_call("approve(address,uint256)", ["address", "uint256"], [RECIPIENT, 1])),)
        )
    else:
        del pre.accounts[EP].fixture["nonces"][cfg.address][0]
        data = abi_call("getNonce(address,uint192)", ["address", "uint192"], [cfg.address, 0])
    snapshot = deepcopy(pre)
    with pytest.raises(OracleModelError, match="^UNDECLARED:"):
        run(pre, data, to=EP if missing == "nonce_key" else cfg.address)
    assert pre == snapshot


def _pq_exact(result: Any, pre: Any, account: bytes, state: int, root: bytes, slots: tuple[int, ...]) -> None:
    """Assert the complete independent post-state for a PQ action without external calls."""
    assert_pq(result, pre, account, state, root, slots)
    assert result.returndata == b""
    expected = deepcopy(pre)
    expected.accounts[ORIGIN] = replace(expected.accounts[ORIGIN], nonce=expected.accounts[ORIGIN].nonce + 1)
    expected.accounts[account].storage[STATE_SLOT] = state
    expected.accounts[account].storage[ROOT_SLOT] = int.from_bytes(root)
    assert result.world == expected
    assert all(not write.reverted for write in result.writes)


def _cert_result(result: Any, pre: Any, account: bytes, following: Config, mode: bool) -> None:
    """Check full-root installation, counter separation, commitment and exact certificate log."""
    old = pre.accounts[account].storage[STATE_SLOT]
    state = old if mode else (old & ((1 << 64) - 1)) | ROTATED | (int.from_bytes(following.c) & ~((1 << 64) - 1))
    slots = (ROOT_SLOT,) if mode else (STATE_SLOT, ROOT_SLOT)
    _pq_exact(result, pre, account, state, following.pq_root, slots)
    assert_curve_commitment(result, following, account)
    assert [(log.address, log.topics, log.data) for log in result.events] == [
        (
            account,
            (keccak(text="PqChanged(uint32,bytes32[4])"),),
            encode(["uint32", "bytes32[4]"], [following.pq_epoch, following.key_ids]),
        )
    ]


def _cert_chain(cfg: Config, signer: PqSigner, account: bytes, count: int) -> tuple[tuple[bytes, ...], Config]:
    """Build a reusable migration prefix that renews the same vector at successive epochs."""
    blocks = []
    current = cfg
    for _ in range(count):
        block, current = pq_cert_block(current, current.key_ids, signer, account=account, mode_pq=True)
        blocks.append(block)
    return tuple(blocks), current


@pytest.mark.parametrize("mode", [False, True])
@pytest.mark.parametrize("target_epoch", [1, 2, 4])
def test_S10_certificate_old_equal_or_skipped_epoch_authorisation_rejected(
    pq_signer: PqSigner, mode: bool, target_epoch: int
) -> None:
    """Current transport with signatures for any epoch other than current+1 is BadAuth."""
    cfg = pq_config(pq_signer, epoch=2)
    pre = make_world(cfg, state=pq_state(cfg, mode_pq=mode))
    target_root = keccak(b"\x12" + target_epoch.to_bytes(4) + b"".join(cfg.key_ids))
    struct = keccak(
        encode(
            ["bytes32", "bytes32", "bytes32"],
            [keccak(text="GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)"), cfg.pq_root, target_root],
        )
    )
    digest = keccak(b"\x19\x00" + cfg.address + struct)
    opening = pq_opening(cfg) if mode else cfg.hash_opening()
    block = opening + b"".join(cfg.key_ids) + pq_signer.pair(digest)
    rejected = run(pre, pq_certs((block,)), to=cfg.address)
    assert_revert(rejected, pre, "BadAuth")
    valid, following = pq_cert_block(cfg, cfg.key_ids, pq_signer, mode_pq=mode)
    accepted = run(pre, pq_certs((valid,)), to=cfg.address)
    _cert_result(accepted, pre, cfg.address, following, mode)


@pytest.mark.parametrize("mode", [False, True])
def test_S10_certificate_replay_after_vector_round_trip_keeps_epoch_binding(pq_signer: PqSigner, mode: bool) -> None:
    """Returning to the same fingerprints never restores an older root or its authorisation."""
    cfg = pq_config(pq_signer)
    alternate = (cfg.key_ids[0], cfg.key_ids[1], cfg.key_ids[3], cfg.key_ids[2])
    original, cfg1 = pq_cert_block(cfg, alternate, pq_signer, mode_pq=mode)
    back, cfg2 = pq_cert_block(cfg1, cfg.key_ids, pq_signer, account=cfg.address, mode_pq=mode)
    pre = make_world(cfg, state=pq_state(cfg, mode_pq=mode))
    skipped = run(pre, pq_certs((back,)), to=cfg.address)
    assert_revert(skipped, pre, "BadConfig")
    first = run(pre, pq_certs((original,)), to=cfg.address)
    _cert_result(first, pre, cfg.address, cfg1, mode)
    replay = run(first.world, pq_certs((original,)), to=cfg.address)
    assert_revert(replay, first.world, "BadConfig")
    second = run(first.world, pq_certs((back,)), to=cfg.address)
    _cert_result(second, first.world, cfg.address, cfg2, mode)
    assert cfg2.key_ids == cfg.key_ids and cfg2.pq_root != cfg.pq_root
    replay = run(second.world, pq_certs((original,)), to=cfg.address)
    assert_revert(replay, second.world, "BadConfig")
    old_opening = pq_opening(cfg) if mode else cfg.hash_opening()
    current_opening = pq_opening(cfg2) if mode else cfg2.hash_opening()
    reconstructed = current_opening + original[len(old_opening) :]
    assert reconstructed[-15778:] == original[-15778:]
    wrong_auth = run(second.world, pq_certs((reconstructed,)), to=cfg.address)
    assert_revert(wrong_auth, second.world, "BadAuth")


@pytest.mark.parametrize("mode", [False, True])
def test_S21_pq_epoch_last_increment_then_overflow_is_atomic(pq_signer: PqSigner, mode: bool) -> None:
    """The last uint32 epoch transition succeeds; no subsequent root or counter wraps."""
    cfg = pq_config(pq_signer, epoch=(1 << 32) - 2)
    state = pq_state(cfg, mode_pq=mode, rotated=True, nonce=19, update_nonce=17)
    pre = make_world(cfg, state=state)
    block, last = pq_cert_block(cfg, cfg.key_ids, pq_signer, mode_pq=mode)
    first = run(pre, pq_certs((block,)), to=cfg.address)
    _cert_result(first, pre, cfg.address, last, mode)
    # No uint32 successor exists. Overflow precedes the preserved, grammatical pair.
    opening = pq_opening(last) if mode else last.hash_opening()
    exhausted = opening + b"".join(last.key_ids) + block[-15778:]
    result = run(first.world, pq_certs((exhausted,)), to=cfg.address)
    assert_revert(result, first.world, "Overflow")
    assert not result.writes


@pytest.mark.parametrize("reinsert", [False, True])
def test_S25_pq_spend_old_root_and_original_signatures_never_revive(pq_signer: PqSigner, reinsert: bool) -> None:
    """Snapshots isolate root binding while nonce, calls, deadline and signer identities stay fixed."""
    cfg = pq_config(pq_signer)
    state = pq_state(cfg, mode_pq=True, nonce=7)
    snapshot = make_world(cfg, state=state)
    signed = pq_spend(cfg, pq_signer, nonce=7)
    control = run(snapshot, signed, to=cfg.address)
    _pq_exact(control, snapshot, cfg.address, state + 1, cfg.pq_root, (STATE_SLOT,))
    assert control.events[0].topics == (pq_spend_digest(cfg, cfg.address, nonce=7),)
    current = cfg
    branch = snapshot
    vectors = [(cfg.key_ids[0], cfg.key_ids[1], cfg.key_ids[3], cfg.key_ids[2])]
    if reinsert:
        vectors = [(ZERO, cfg.key_ids[1], cfg.key_ids[2], cfg.key_ids[3]), cfg.key_ids]
    for index, ids in enumerate(vectors):
        pair = (1, 2) if reinsert and index == 1 else (0, 1)
        block, following = pq_cert_block(current, ids, pq_signer, account=cfg.address, mode_pq=True, pair=pair)
        result = run(branch, pq_certs((block,)), to=cfg.address)
        _cert_result(result, branch, cfg.address, following, True)
        current, branch = following, result.world
    assert branch.accounts[cfg.address].storage[STATE_SLOT] == state
    stale = run(branch, signed, to=cfg.address)
    assert_revert(stale, branch, "BadConfig")
    transported = signed[:9] + pq_opening(current) + signed[141:]
    assert transported[141:] == signed[141:]
    rejected = run(branch, transported, to=cfg.address)
    assert_revert(rejected, branch, "BadAuth")
    fresh = pq_spend(current, pq_signer, account=cfg.address, nonce=7)
    accepted = run(branch, fresh, to=cfg.address)
    _pq_exact(accepted, branch, cfg.address, state + 1, current.pq_root, (STATE_SLOT,))
    assert accepted.events[0].topics == (pq_spend_digest(current, cfg.address, nonce=7),)


@pytest.mark.parametrize("op", [1, 2, 3])
@pytest.mark.parametrize("count", [0, 1, 2, 3, 4])
def test_S26_migration_signed_before_curve_update_needs_no_reconstruction(
    pq_signer: PqSigner, op: int, count: int
) -> None:
    """The exact saved migration bytes survive each curve operation from the stored commitment prefix."""
    cfg = pq_config(pq_signer)
    if op == 3:
        cfg = replace(cfg, keys=cfg.keys + (Key(3, 4),))
    pre = make_world(cfg, state=pq_state(cfg, rotated=True))
    blocks, final = _cert_chain(cfg, pq_signer, cfg.address, count)
    saved = pq_migra(final, pq_signer, account=cfg.address, certificates=blocks)
    change, changed = update(cfg, op=op, index=2 if op == 1 else 3, new_key=Key(3, 5))
    curve = run(pre, sel("config") + change, to=cfg.address)
    _assert_config(curve, pre, cfg.address, changed)
    migrated = run(curve.world, saved, to=cfg.address)
    slots = (STATE_SLOT, MODULE_SLOT, MODULE_HASH_SLOT, INIT_POLICY_SLOT) + ((ROOT_SLOT,) if count else ())
    _pq_exact(
        migrated,
        curve.world,
        cfg.address,
        curve.world.accounts[cfg.address].storage[STATE_SLOT] | MODE_PQ,
        final.pq_root,
        slots,
    )
    expected_logs = [
        (
            cfg.address,
            (keccak(text="PqChanged(uint32,bytes32[4])"),),
            encode(["uint32", "bytes32[4]"], [cfg.pq_epoch + i, cfg.key_ids]),
        )
        for i in range(1, count + 1)
    ]
    expected_logs.append(
        (
            cfg.address, (keccak(text="Migrated(address,bytes32,bytes32)"),),
            encode(["address", "bytes32", "bytes32"], [ZERO_ADDRESS, ZERO, ZERO]),
        )
    )
    assert [(log.address, log.topics, log.data) for log in migrated.events] == expected_logs


@pytest.mark.parametrize("op", [1, 2, 3])
@pytest.mark.parametrize("last_update", [False, True])
def test_S26_standalone_certificate_rebuild_preserves_original_pair_after_curve_change(
    pq_signer: PqSigner, op: int, last_update: bool
) -> None:
    """Only the HashOpening is rebuilt, including when further curve changes are exhausted."""
    cfg = pq_config(pq_signer)
    if op == 3:
        cfg = replace(cfg, keys=cfg.keys + (Key(3, 4),))
    initial_update = MAX_UPDATE - 1 if last_update else 0
    pre = make_world(cfg, state=pq_state(cfg, rotated=True, update_nonce=initial_update))
    saved, _ = pq_cert_block(cfg, cfg.key_ids, pq_signer)
    change, changed = update(cfg, op=op, index=2 if op == 1 else 3, new_key=Key(3, 5), update_nonce=initial_update + 1)
    curve = run(pre, sel("config") + change, to=cfg.address)
    _assert_config(curve, pre, cfg.address, changed)
    if last_update:
        next_change, _ = update(changed, account=cfg.address, update_nonce=MAX_UPDATE, new_key=Key(3, 6))
        failed = run(curve.world, sel("config") + next_change, to=cfg.address)
        assert_revert(failed, curve.world, "Overflow")
    stale = run(curve.world, pq_certs((saved,)), to=cfg.address)
    assert_revert(stale, curve.world, "BadConfig")
    transport = changed.hash_opening() + saved[len(cfg.hash_opening()) :]
    assert transport[-15778:] == saved[-15778:]
    accepted = run(curve.world, pq_certs((transport,)), to=cfg.address)
    following = replace(changed, pq_epoch=changed.pq_epoch + 1)
    _cert_result(accepted, curve.world, cfg.address, following, False)


@pytest.mark.parametrize("count", [0, 1, 4])
@pytest.mark.parametrize("rotated", [False, True])
def test_S26_reconstruct_current_reserve_from_events_and_view_after_migration(
    pq_signer: PqSigner, count: int, rotated: bool
) -> None:
    """Historic Configured/PqChanged plus the same-state root view identify the current reserve."""
    cfg = replace(pq_config(pq_signer), salt=ZERO)
    unborn = make_world(cfg, anchored=False)
    birth = run(unborn, sel("initialize") + b.birth(cfg), to=cfg.address)
    _pq_exact(birth, unborn, cfg.address, b.anchored_state(cfg), cfg.pq_root, (STATE_SLOT, ROOT_SLOT))
    assert len(birth.events) == 1 + len(cfg.keys)
    initial = birth.events[0]
    assert initial.topics == (keccak(text="Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)"),)
    discover = keccak(text="Discover(bytes32)")
    assert [(log.topics, log.data) for log in birth.events[1:]] == [((discover, h), b"") for h in cfg.slot_hashes]
    n, hashes, epoch, ids, salt = decode(["uint8", "bytes32[4]", "uint32", "bytes32[4]", "bytes32"], initial.data)
    assert (n, hashes, epoch, ids, salt) == (3, cfg.slot_hashes + (ZERO,), 1, cfg.key_ids, cfg.salt)
    pre = birth.world
    if rotated:
        change, changed = update(cfg, new_key=Key(3, 5))
        rotated_result = run(pre, sel("config") + change, to=cfg.address)
        _assert_config(rotated_result, pre, cfg.address, changed)
        pre = rotated_result.world
    else:
        changed = cfg
    blocks, final = _cert_chain(changed, pq_signer, cfg.address, count)
    migrated = run(pre, pq_migra(final, pq_signer, account=cfg.address, certificates=blocks), to=cfg.address)
    frozen_state = pre.accounts[cfg.address].storage[STATE_SLOT] | MODE_PQ
    slots = (STATE_SLOT, MODULE_SLOT, MODULE_HASH_SLOT, INIT_POLICY_SLOT) + ((ROOT_SLOT,) if count else ())
    _pq_exact(migrated, pre, cfg.address, frozen_state, final.pq_root, slots)
    history = [initial, *migrated.events]

    def check_history(current_world: Any, current: Config) -> None:
        event_epoch, event_ids = epoch, ids
        for log in history[1:]:
            if log.topics == (keccak(text="PqChanged(uint32,bytes32[4])"),):
                event_epoch, event_ids = decode(["uint32", "bytes32[4]"], log.data)
        reconstructed = keccak(b"\x12" + event_epoch.to_bytes(4) + b"".join(event_ids))
        viewed = run(current_world, abi_call("pqRoot()", [], []), to=cfg.address)
        assert viewed.status == "success" and viewed.returndata == reconstructed
        assert reconstructed == current.pq_root
        assert (event_epoch, event_ids) == (current.pq_epoch, current.key_ids)
        assert not viewed.writes and not viewed.events
        expected = deepcopy(current_world)
        expected.accounts[ORIGIN] = replace(expected.accounts[ORIGIN], nonce=expected.accounts[ORIGIN].nonce + 1)
        assert viewed.world == expected

    check_history(migrated.world, final)
    if count:
        for opening in (changed.hash_opening(), final.hash_opening()):
            failed = run(migrated.world, sel("publishConfig") + opening, to=cfg.address)
            assert_revert(failed, migrated.world, "BadConfig")
            assert not failed.writes
    next_block, following = pq_cert_block(final, final.key_ids, pq_signer, account=cfg.address, mode_pq=True)
    renewed = run(migrated.world, pq_certs((next_block,)), to=cfg.address)
    _cert_result(renewed, migrated.world, cfg.address, following, True)
    history.extend(renewed.events)
    check_history(renewed.world, following)
    assert final.pq_root != following.pq_root
    for opening in (final.hash_opening(), following.hash_opening()):
        failed = run(renewed.world, sel("publishConfig") + opening, to=cfg.address)
        assert_revert(failed, renewed.world, "BadConfig")
        assert not failed.writes


def test_S22_forced_commitment_collision_never_replaces_full_root_authority(pq_signer: PqSigner) -> None:
    """A declared state whose 192 high bits open a hostile configuration models the collision.

    No oracle function is replaced: the harness state accepts the hostile curve opening,
    while the anchor keeps the honest full root, which is what a 192-bit collision yields.
    """
    cfg = pq_config(pq_signer)
    hostile = replace(cfg, pq_epoch=cfg.pq_epoch + 1)
    rootless = replace(cfg, pq_epoch=0, key_ids=(ZERO,) * 4)
    collided = make_world(cfg, state=pq_state(hostile, rotated=True))
    collided_rootless = make_world(cfg, state=pq_state(rootless, rotated=True))
    assert collided.accounts[cfg.address].storage[ROOT_SLOT] == int.from_bytes(cfg.pq_root)
    control = run(collided, spend(hostile, account=cfg.address), to=cfg.address)
    _pq_exact(
        control,
        collided,
        cfg.address,
        collided.accounts[cfg.address].storage[STATE_SLOT] + 1,
        cfg.pq_root,
        (STATE_SLOT,),
    )
    config, _ = update(hostile, account=cfg.address)
    reserve, _ = update(rootless, op=4, index=0, new_key_ids=cfg.key_ids, account=cfg.address)
    certificate, _ = pq_cert_block(hostile, hostile.key_ids, pq_signer, account=cfg.address)
    for source, data in (
        (collided, sel("config") + config),
        (collided_rootless, sel("config") + reserve),
        (collided, pq_certs((certificate,))),
        (collided, sel("publishConfig") + hostile.hash_opening()),
        (collided, pq_migra(hostile, pq_signer, account=cfg.address)),
    ):
        assert_revert(run(source, data, to=cfg.address), source, "BadConfig")
    mode_world = make_world(cfg, state=pq_state(hostile, mode_pq=True, rotated=True))
    pq_certificate, _ = pq_cert_block(hostile, hostile.key_ids, pq_signer, account=cfg.address, mode_pq=True)
    for data in (
        pq_certs((pq_certificate,)),
        pq_spend(hostile, pq_signer, account=cfg.address),
        pq_module(hostile, pq_signer, account=cfg.address),
    ):
        assert_revert(run(mode_world, data, to=cfg.address), mode_world, "BadConfig")
    honest = run(mode_world, pq_spend(cfg, pq_signer, account=cfg.address), to=cfg.address)
    _pq_exact(
        honest,
        mode_world,
        cfg.address,
        mode_world.accounts[cfg.address].storage[STATE_SLOT] + 1,
        cfg.pq_root,
        (STATE_SLOT,),
    )
    unanchored = make_world(cfg, anchored=False)
    failed_birth = run(unanchored, sel("initialize") + b.birth(hostile), to=cfg.address)
    assert_revert(failed_birth, unanchored, "BadConfig")
    repeat = run(collided, sel("initialize") + cfg.hash_opening(), to=cfg.address)
    assert_revert(repeat, collided, "BadState")


def test_S19_certificate_then_rebuilt_update_block_keeps_original_signatures(pq_signer: PqSigner) -> None:
    """After a standalone certificate only the opening and the root field of a saved update change."""
    cfg = pq_config(pq_signer)
    pre = make_world(cfg, state=pq_state(cfg, rotated=True))
    saved, changed = update(cfg, new_key=Key(3, 5))
    certificate, renewed = pq_cert_block(cfg, cfg.key_ids, pq_signer)
    applied = run(pre, pq_certs((certificate,)), to=cfg.address)
    _cert_result(applied, pre, cfg.address, renewed, False)
    stale = run(applied.world, sel("config") + saved, to=cfg.address)
    assert_revert(stale, applied.world, "BadConfig")
    start = len(cfg.curve_opening())
    signatures, op_index = saved[start : start + 128], saved[start + 128 : start + 130]
    rebuilt = renewed.curve_opening() + signatures + op_index + renewed.pq_root + saved[start + 162 :]
    assert rebuilt[start : start + 130] == saved[start : start + 130]
    assert rebuilt[start + 162 :] == saved[start + 162 :]
    accepted = run(applied.world, sel("config") + rebuilt, to=cfg.address)
    _assert_config(accepted, applied.world, cfg.address, replace(changed, pq_epoch=renewed.pq_epoch))


@pytest.mark.parametrize("mode", [False, True])
def test_S23_duplicate_birth_fingerprints_keep_threshold_on_distinct_positions(pq_signer: PqSigner, mode: bool) -> None:
    """With [k,k,l,0] the duplicate positions have no authority and the distinct ones do."""
    base = pq_config(pq_signer)
    cfg = replace(base, key_ids=(base.key_ids[0], base.key_ids[0], base.key_ids[1], ZERO))
    pre = make_world(cfg, state=pq_state(cfg, mode_pq=mode))
    duplicate, _ = pq_cert_block(cfg, base.key_ids, pq_signer, mode_pq=mode, pair=(0, 1))
    assert_revert(run(pre, pq_certs((duplicate,)), to=cfg.address), pre, "BadAuth")
    distinct, following = pq_cert_block(cfg, base.key_ids, pq_signer, mode_pq=mode, pair=(0, 2))
    _cert_result(run(pre, pq_certs((distinct,)), to=cfg.address), pre, cfg.address, following, mode)
    if mode:
        return
    assert_revert(run(pre, pq_migra(cfg, pq_signer, pair=(0, 1)), to=cfg.address), pre, "BadAuth")
    migrated = run(pre, pq_migra(cfg, pq_signer, pair=(0, 2)), to=cfg.address)
    _pq_exact(
        migrated,
        pre,
        cfg.address,
        pre.accounts[cfg.address].storage[STATE_SLOT] | MODE_PQ,
        cfg.pq_root,
        (STATE_SLOT, MODULE_SLOT, MODULE_HASH_SLOT, INIT_POLICY_SLOT),
    )
    reserve, _ = update(cfg, op=4, index=0, new_key_ids=base.key_ids)
    assert_revert(run(pre, sel("config") + reserve, to=cfg.address), pre, "BadConfig")


@pytest.mark.parametrize("shape", ["single", "repeated"])
def test_S23_weak_birth_reserve_has_no_pq_authority(pq_signer: PqSigner, shape: str) -> None:
    """Valid signatures cannot grant authority to a weak birth reserve."""
    from scripts.oracle.glaux_oracle import encoding, slh

    base = pq_config(pq_signer)
    k = base.key_ids[0]
    cfg = replace(
        base,
        key_ids=(k, ZERO, ZERO, ZERO) if shape == "single" else (k, k, ZERO, ZERO),
    )
    keys = (0, 1) if shape == "single" else (0, 0)

    def checked_pair(d: bytes, signing_keys: tuple[int, int]):
        raw = pq_signer.pair(d, (0, 1), signing_keys)
        pair, end = encoding.parse_pq_pair(raw, 0)
        assert end == len(raw)
        assert (pair.a.index, pair.b.index) == (0, 1)
        assert slh.verify(pair.a.pk, d, pair.a.sig) is True
        assert slh.verify(pair.b.pk, d, pair.b.sig) is True
        return raw, pair

    def certificate_material(current: Config, signing_keys: tuple[int, int]):
        following = replace(
            current,
            pq_epoch=current.pq_epoch + 1,
            key_ids=base.key_ids,
        )
        struct = keccak(
            encode(
                ["bytes32", "bytes32", "bytes32"],
                [
                    keccak(text="GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)"),
                    current.pq_root,
                    following.pq_root,
                ],
            )
        )
        d = keccak(b"\x19\x00" + current.address + struct)
        raw, pair = checked_pair(d, signing_keys)
        return following, d, raw, pair

    # Positive machine control with a birth reserve that has two distinct keys.
    strong_next, strong_digest, strong_raw, strong_pair = certificate_material(base, (0, 1))
    assert base.key_ids[0] != ZERO
    assert base.key_ids[1] != ZERO
    assert base.key_ids[0] != base.key_ids[1]
    assert slh.pq_pair_verify(strong_digest, base.key_ids, strong_pair) is True

    _, weak_digest, weak_raw, weak_pair = certificate_material(cfg, keys)
    assert keccak(weak_pair.a.pk) == cfg.key_ids[0]
    if shape == "single":
        assert cfg.key_ids[1] == ZERO
    else:
        assert keccak(weak_pair.b.pk) == cfg.key_ids[1]
        assert cfg.key_ids[0] == cfg.key_ids[1]
    assert slh.pq_pair_verify(weak_digest, cfg.key_ids, weak_pair) is False

    for mode in (False, True):
        strong_world = make_world(base, state=pq_state(base, mode_pq=mode))
        strong_opening = pq_opening(base) if mode else base.hash_opening()
        strong_block = strong_opening + b"".join(base.key_ids) + strong_raw
        _cert_result(
            run(strong_world, pq_certs((strong_block,)), to=base.address),
            strong_world,
            base.address,
            strong_next,
            mode,
        )

        weak_world = make_world(cfg, state=pq_state(cfg, mode_pq=mode))
        weak_opening = pq_opening(cfg) if mode else cfg.hash_opening()
        weak_block = weak_opening + b"".join(base.key_ids) + weak_raw
        assert_revert(
            run(weak_world, pq_certs((weak_block,)), to=cfg.address),
            weak_world,
            "BadAuth",
        )

    pre = make_world(cfg, state=pq_state(cfg))
    struct = keccak(
        encode(
            ["bytes32", "bytes32", "address", "bytes32", "bytes32"],
            [
                keccak(text="GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"),
                cfg.pq_root,
                ZERO_ADDRESS,
                ZERO,
                ZERO,
            ],
        )
    )
    d = keccak(b"\x19\x00" + cfg.address + struct)
    raw, pair = checked_pair(d, keys)
    assert slh.pq_pair_verify(d, cfg.key_ids, pair) is False
    data = sel("migra") + b"\x00" + pq_opening(cfg) + ZERO_ADDRESS + ZERO + ZERO + raw
    assert_revert(run(pre, data, to=cfg.address), pre, "BadAuth")


def test_world_round_trips_scheme_record_and_runtime_bytes() -> None:
    from scripts.oracle.glaux_oracle import consts
    from scripts.oracle.tests import world_support as w

    cfg = Config()
    pre = make_world(cfg, state=ANCHORED | w.MODE_PQ | w.UPGRADED)
    runtime = b"\xef\x01\x00" + w.MODULE
    pre.accounts[w.MODULE] = replace(
        pre.accounts[w.MODULE], code_size=len(runtime), code_hash=keccak(runtime), runtime_code=runtime
    )
    storage = pre.accounts[cfg.address].storage
    storage[consts.PQ_SCHEME_SLOT] = (7 << 160) | int.from_bytes(w.MODULE, "big")
    storage[consts.PQ_SCHEME_HASH_SLOT] = int.from_bytes(keccak(runtime), "big")
    reloaded = world.load_world(world_json(pre))
    assert reloaded == pre
    assert reloaded.accounts[w.MODULE].runtime() == runtime
    assert_revert(run(reloaded, sel("upgrade") + b"\x01x"), reloaded, "NoModule")


def test_code_entry_requires_runtime_bytes_for_non_trivial_contract_size() -> None:
    from scripts.oracle.glaux_oracle import consts
    from scripts.oracle.tests import world_support as w

    cfg = Config()
    pre = make_world(cfg, state=ANCHORED | w.MODE_PQ | w.UPGRADED)
    pre.accounts[w.MODULE] = replace(pre.accounts[w.MODULE], code_size=23, runtime_code=None)
    pre.accounts[cfg.address].storage[consts.PQ_SCHEME_SLOT] = (1 << 160) | int.from_bytes(w.MODULE, "big")
    pre.accounts[cfg.address].storage[consts.PQ_SCHEME_HASH_SLOT] = int.from_bytes(
        pre.accounts[w.MODULE].code_hash, "big"
    )
    with pytest.raises(OracleModelError, match="missing runtimeCode"):
        run(pre, sel("upgrade") + b"\x01x")
