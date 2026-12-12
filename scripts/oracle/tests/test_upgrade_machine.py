"""v0.5.0 activation, scheme transport, and immutable dispatch."""

import pytest
from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.glaux_oracle import consts, world
from scripts.oracle.glaux_oracle.machine import Profile
from scripts.oracle.tests import world_support as w
from scripts.oracle.tests.world_support import pq_signer as pq_signer

UPGRADE = bytes.fromhex("0a802238")
ACTIVATE = UPGRADE + b"\x00"
SCHEME = UPGRADE + b"\x01"
READY = w.ANCHORED | w.MODE_PQ | w.UPGRADED
CORE = (2000).to_bytes(20, "big")
NEXT_CORE = (2001).to_bytes(20, "big")
TYPE = (
    "GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,uint40 validUntil,"
    "bytes32 pqRoot,bytes32 curveConfig)"
)
TYPES = ["address", "bytes32", "uint32", "uint40", "bytes32", "bytes32"]
LAYOUT = keccak(text="glaux.coreUpgrade.layout.v1")


def core_fixture(code: bytes = b"\x60\x01", layout: bytes = LAYOUT, reverts: bool = False) -> world.AccountEntry:
    fixture = {
        "behavior": "echo", "slot": 0, "value": 0, "revert_data": b"",
        "layout": layout, "layout_revert": reverts,
    }
    return world.AccountEntry("core_module", 0, 1, len(code), keccak(code), {}, fixture, code)


def install(pre, account, target, epoch=1, *, scheme=False):
    st = pre.accounts[account].storage
    slot, hash_slot = (w.SCHEME_SLOT, w.SCHEME_HASH_SLOT) if scheme else (w.MODULE_SLOT, w.MODULE_HASH_SLOT)
    st[slot] = int.from_bytes(target, "big") | (epoch << 160)
    st[hash_slot] = int.from_bytes(pre.accounts[target].code_hash, "big")


def prefix(n=1, expiry=w.DEADLINE):
    return ACTIVATE + n.to_bytes(4, "big") + expiry.to_bytes(5, "big")


def wire(cfg, pre, signer=None, *, n=1, expiry=w.DEADLINE, target=CORE, code_hash=None):
    if code_hash is None:
        code_hash = pre.accounts[target].code_hash
    d = w.digest(TYPE, cfg.address, TYPES, [target, code_hash, n, expiry, cfg.pq_root, w.ZERO])
    pair = bytes(7889) + b"\x01" + bytes(7888) if signer is None else signer.pair(d)
    return prefix(n, expiry) + target + code_hash + w.pq_opening(cfg) + pair


@pytest.fixture
def ready_for_upgrade(pq_signer):
    cfg = w.pq_config(pq_signer, epoch=9)
    pre = w.make_world(cfg, state=w.pq_state(cfg, nonce=5, update_nonce=9))
    pre.accounts[CORE] = core_fixture()
    pre.accounts[NEXT_CORE] = core_fixture(b"\x60\x02")
    return cfg, pre


@pytest.mark.parametrize(
    "tail,st,epoch,error",
    [
        (b"", 0, 0, "BadEncoding"),
        (b"\x02", w.LOCK, 0, "BadEncoding"),
        (b"\x00", 0, 0, "BadState"),
        (b"\x00", w.ANCHORED | w.LOCK, 0, "BadState"),
        (b"\x00", READY, 2**32 - 1, "BadEncoding"),
        (prefix(expiry=0)[4:], READY, 2**32 - 1, "Overflow"),
        (prefix(expiry=0)[4:], READY, 1, "BadState"),
        (prefix(expiry=0)[4:], w.ANCHORED, 7, "BadEncoding"),
        (prefix(expiry=999)[4:], w.ANCHORED, 7, "Expired"),
        (prefix(expiry=1000)[4:], w.ANCHORED, 7, "BadEncoding"),
    ],
)
@pytest.mark.parametrize("value", [0, 3])
def test_activation_precedence(tail, st, epoch, error, value):
    pre = w.make_world(state=st)
    storage = pre.accounts[w.Config().address].storage
    storage[w.MODULE_SLOT] = epoch << 160
    if tail[:1] != b"\x00":
        del storage[w.STATE_SLOT]
    result = w.run(pre, UPGRADE + tail, value=value)
    w.assert_revert(result, pre, error)
    assert not result.writes
    assert len(result.frames) == (2 if tail[:1] == b"\x00" else 1)


@pytest.mark.parametrize("mode", ["curve", "pq", "removed"])
def test_activation_copies_previous_scheme_only_in_pq_mode(pq_signer, ready_for_upgrade, mode):
    cfg, pre = ready_for_upgrade
    account = cfg.address
    st = pre.accounts[account].storage
    if mode != "curve":
        st[w.STATE_SLOT] |= w.MODE_PQ
        if mode == "removed":
            st[w.MODULE_SLOT] = 4 << 160
        else:
            install(pre, account, w.MODULE, epoch=7)
    st[w.PUBLISHED_SLOT] = 1 << 48
    data = wire(cfg, pre, pq_signer, n=5)
    result = w.run(pre, data, value=13, ctx=w.context(chain_id=84532, timestamp=w.DEADLINE))
    assert (result.status, result.returndata) == ("success", b"")
    post = result.world.accounts[account]
    assert post.balance == pre.accounts[account].balance + 13
    assert post.storage == {
        **st,
        w.MODULE_SLOT: int.from_bytes(CORE, "big") | (5 << 160),
        w.MODULE_HASH_SLOT: int.from_bytes(pre.accounts[CORE].code_hash, "big"),
        w.SCHEME_SLOT: st[w.MODULE_SLOT] if mode != "curve" else 0,
        w.SCHEME_HASH_SLOT: st[w.MODULE_HASH_SLOT] if mode != "curve" else 0,
        w.STATE_SLOT: st[w.STATE_SLOT] | w.UPGRADED,
    }
    assert result.events == (world.Log(
        account, (keccak(text="Upgraded(uint32,address,bytes32)"),),
        encode(["uint32", "address", "bytes32"], [5, CORE, pre.accounts[CORE].code_hash]),
    ),)
    assert [(f.kind, f.sender, f.code_address) for f in result.frames] == [
        ("CALL", w.ORIGIN, account),
        ("DELEGATECALL", w.ORIGIN, w.COLD),
        ("STATICCALL", account, account),
        ("STATICCALL", account, w.CHECKS),
        ("STATICCALL", w.CHECKS, w.SLH_VERIFIER),
        ("STATICCALL", w.CHECKS, w.SLH_VERIFIER),
        ("STATICCALL", account, CORE),
    ]
    bridge = result.frames[3]
    assert bridge.input == w.abi_call(
        "checkUpgrade(uint256,bytes32,bytes32,bytes)",
        ["uint256", "bytes32", "bytes32", "bytes"],
        [st[w.STATE_SLOT], cfg.pq_root, keccak(w.clone_init_code()), data[5:]],
    )
    assert len(bridge.input) == 16_164 and len(bridge.output) == 64
    assert result.frames[1].output == w.word(1) + bytes(96)
    assert [write.slot for write in result.writes] == [
        *([w.SCHEME_SLOT, w.SCHEME_HASH_SLOT] if mode != "curve" else [w.INIT_POLICY_SLOT]),
        w.MODULE_SLOT, w.MODULE_HASH_SLOT, w.STATE_SLOT,
    ]
    w.assert_revert(w.run(result.world, data), result.world, "BadState")


@pytest.mark.parametrize("mode", ["curve", "pq"])
def test_first_activation_clears_init_policy_only_outside_pq_mode(pq_signer, ready_for_upgrade, mode):
    cfg, pre = ready_for_upgrade
    account = cfg.address
    st = pre.accounts[account].storage
    if mode == "pq":
        st[w.STATE_SLOT] |= w.MODE_PQ
        install(pre, account, w.MODULE, epoch=7)
    st[w.INIT_POLICY_SLOT] = 321
    first = w.run(pre, wire(cfg, pre, pq_signer, n=5))
    assert first.status == "success"
    after = first.world.accounts[account].storage
    assert after[w.INIT_POLICY_SLOT] == (321 if mode == "pq" else 0)
    assert after[w.STATE_SLOT] & w.UPGRADED

    # A later activation replaces the core of an upgraded account and never touches the policy again.
    second = w.run(first.world, wire(cfg, first.world, pq_signer, n=6, target=NEXT_CORE))
    assert second.status == "success"
    assert second.world.accounts[account].storage[w.INIT_POLICY_SLOT] == after[w.INIT_POLICY_SLOT]
    assert w.INIT_POLICY_SLOT not in [write.slot for write in second.writes]


def test_replacement_preserves_scheme_with_unavailable_old_core(pq_signer, ready_for_upgrade):
    cfg, pre = ready_for_upgrade
    account = cfg.address
    st = pre.accounts[account].storage
    st[w.STATE_SLOT] |= w.MODE_PQ | w.UPGRADED
    install(pre, account, CORE, epoch=5)
    install(pre, account, w.MODULE, epoch=7, scheme=True)
    st[w.MODULE_HASH_SLOT] ^= 1
    data = wire(cfg, pre, pq_signer, n=2**32 - 1, target=NEXT_CORE)
    result = w.run(pre, data)
    assert result.status == "success"
    after = result.world.accounts[account].storage
    assert (after[w.SCHEME_SLOT], after[w.SCHEME_HASH_SLOT]) == (st[w.SCHEME_SLOT], st[w.SCHEME_HASH_SLOT])
    assert after[w.MODULE_SLOT] == int.from_bytes(NEXT_CORE, "big") | ((2**32 - 1) << 160)
    w.assert_revert(w.run(result.world, data), result.world, "Overflow")


@pytest.mark.parametrize("quorum", ["empty", "one", "duplicate", "wrong-root", "bad-index", "bad-binding"])
def test_checks_authentication_precedes_target_checks(pq_signer, quorum):
    keys = pq_signer.key_ids
    ids = {
        "empty": (w.ZERO,) * 4,
        "one": (keys[0], w.ZERO, w.ZERO, w.ZERO),
        "duplicate": (keys[0], keys[0], keys[1], w.ZERO),
    }.get(quorum, keys)
    cfg = w.Config(key_ids=ids, pq_epoch=int(quorum != "empty"))
    pre = w.make_world(cfg)
    data = wire(cfg, pre, target=w.ZERO_ADDRESS)
    error = "BadConfig"
    if quorum == "wrong-root":
        pre.accounts[cfg.address].storage[w.ROOT_SLOT] ^= 1
    elif quorum == "bad-index":
        pre.accounts[cfg.address].storage[w.ROOT_SLOT] ^= 1
        data = data[:198] + b"\x04" + data[199:]
        error = "BadEncoding"
    elif quorum == "bad-binding":
        error = "BadAuth"
    result = w.run(pre, data)
    w.assert_revert(result, pre, error)
    assert [f.code_address for f in result.frames] == [cfg.address, w.COLD, cfg.address, w.CHECKS]


@pytest.mark.parametrize("fault", ["absent", "hash", "7702", "other-clone", "wrong-layout", "long-layout", "revert"])
def test_core_target_admissibility(pq_signer, ready_for_upgrade, fault):
    cfg, pre = ready_for_upgrade
    signed_hash = pre.accounts[CORE].code_hash
    if fault == "absent":
        pre.accounts[CORE] = world.AccountEntry("none", 0, 0, 0, w.ZERO, {}, {})
    elif fault == "hash":
        pre.accounts[CORE] = core_fixture(b"\x60\x00")
    elif fault == "7702":
        pre.accounts[CORE] = core_fixture(b"\xef\x01\x00" + w.MODULE)
        signed_hash = pre.accounts[CORE].code_hash
    elif fault == "other-clone":
        pre.accounts[CORE] = core_fixture(w.clone_runtime(w.MODULE))
        signed_hash = pre.accounts[CORE].code_hash
    elif fault == "wrong-layout":
        pre.accounts[CORE] = core_fixture(layout=w.ZERO)
    elif fault == "long-layout":
        pre.accounts[CORE] = core_fixture(layout=LAYOUT + w.ZERO)
    else:
        pre.accounts[CORE] = core_fixture(reverts=True)
    raw = wire(cfg, pre, pq_signer, code_hash=signed_hash)
    result = w.run(pre, raw, value=5)
    w.assert_revert(result, pre, "NoModule")
    assert result.frames[3].status == "success"
    assert (result.frames[-1].code_address == CORE) == (fault in {"wrong-layout", "long-layout", "revert"})
    assert not result.writes


@pytest.mark.parametrize("target", [w.ZERO_ADDRESS, w.IMPL, w.COLD, w.CHECKS, None])
def test_reserved_core_addresses(pq_signer, ready_for_upgrade, target):
    cfg, pre = ready_for_upgrade
    raw = wire(cfg, pre, pq_signer, target=cfg.address if target is None else target)
    result = w.run(pre, raw)
    w.assert_revert(result, pre, "NoModule")
    assert len(result.frames) == 6


@pytest.mark.parametrize("selector", [b"", *sorted(consts.KNOWN_SELECTORS)], ids=lambda data: data.hex() or "empty")
def test_scheme_classification_before_value_and_storage(selector):
    pre = w.make_world()
    pre.accounts[w.Config().address].storage.clear()
    result = w.run(pre, SCHEME + selector, value=7)
    w.assert_revert(result, pre, "BadEncoding")
    assert [f.code_address for f in result.frames] == [w.Config().address, w.COLD, w.CHECKS]


@pytest.mark.parametrize("payload", [b"\x99", b"\x99\x88", b"\x99\x88\x77", b"\x99\x88\x77\x66\x55"])
def test_value_bearing_scheme_classifies_then_credits_without_storage(payload):
    pre = w.make_world()
    account = w.Config().address
    pre.accounts[account].storage.clear()
    result = w.run(pre, SCHEME + payload, value=7)
    assert result.status == "success" and result.returndata == b""
    assert result.world.accounts[account].balance == pre.accounts[account].balance + 7
    assert not result.writes and len(result.frames) == 3
    assert result.frames[2].input == w.abi_call(
        "classify(uint256,bytes32,bytes32,bytes)", ["uint256", "bytes32", "bytes32", "bytes"],
        [len(payload), payload[:4].ljust(32, b"\x00"), w.ZERO, b""],
    )


@pytest.mark.parametrize("flags", [0, w.ANCHORED, READY ^ w.MODE_PQ, READY ^ w.UPGRADED, READY | w.LOCK])
def test_zero_value_scheme_guards_before_routing_record(flags):
    pre = w.make_world(state=flags)
    storage = pre.accounts[w.Config().address].storage
    del storage[w.SCHEME_SLOT], storage[w.SCHEME_HASH_SLOT]
    w.assert_revert(w.run(pre, SCHEME + b"x"), pre, "NoModule")


def test_scheme_uses_preserved_record_and_strips_header():
    cfg = w.Config()
    pre = w.make_world(cfg, state=READY)
    pre.accounts[CORE] = core_fixture()
    pre.accounts[cfg.address].storage[w.ROOT_SLOT] = 1
    install(pre, cfg.address, CORE)
    install(pre, cfg.address, w.MODULE, scheme=True)
    payload = b"\x99\x88\x77\x66\x55"
    result = w.run(pre, SCHEME + payload)
    assert result.status == "success" and result.returndata == payload
    assert [(f.kind, f.code_address, f.input) for f in result.frames[-1:]] == [("DELEGATECALL", w.MODULE, payload)]
    assert len(result.frames[2].input) == 164 and result.frames[2].output == w.word(1)
    raw = w.run(pre, payload, value=1)
    assert raw.frames[-1].code_address == CORE and raw.frames[-1].value == 1
    pre.accounts[cfg.address].storage[w.SCHEME_HASH_SLOT] ^= 1
    w.assert_revert(w.run(pre, SCHEME + payload), pre, "NoModule")


@pytest.mark.parametrize("selector", [s for s in consts.COMPACT_SELECTORS if s != UPGRADE], ids=lambda s: s.hex())
def test_known_operational_selector_routes_to_core_before_body(selector):
    cfg = w.Config()
    pre = w.make_world(cfg, state=w.ANCHORED | w.UPGRADED)
    pre.accounts[CORE] = core_fixture()
    pre.accounts[cfg.address].storage[w.ROOT_SLOT] = 1
    install(pre, cfg.address, CORE)
    sender = w.EP if selector == consts.SEL_EXEC4337 else w.ORIGIN
    result = w.run(pre, selector, sender=sender)
    assert (result.status, result.returndata, result.frames[-1].code_address) == ("success", selector, CORE)
    if sender == w.EP:
        w.assert_revert(w.run(pre, selector), pre, "BadState")
    pre.accounts[cfg.address].storage[w.STATE_SLOT] |= w.LOCK
    w.assert_revert(w.run(pre, selector, sender=sender), pre, "BadState", sender)


@pytest.mark.parametrize("flags,expected", [(w.ANCHORED, 0), (READY, 1), (w.ANCHORED | w.UPGRADED, 0)])
def test_reserve_getter_and_interface(flags, expected):
    from scripts.oracle.glaux_oracle.errors import OracleModelError

    pre = w.make_world(state=flags)
    mode = bytes.fromhex("e5a63915")
    assert w.run(pre, mode).returndata == w.word(expected)
    with pytest.raises(OracleModelError, match="non-canonical ABI input"):
        w.run(pre, mode + b"x")
    assert w.run(pre, mode, value=1).returndata == b""
    query = w.abi_call("supportsInterface(bytes4)", ["bytes4"], [bytes.fromhex("c73bddda")])
    assert w.run(pre, query).returndata == w.word(1)
    assert w.run(pre, query, profile=Profile.V04).returndata == w.word(0)


def test_v04_treats_both_new_selectors_as_unknown():
    cfg = w.Config()
    pre = w.make_world(cfg, state=w.ANCHORED | w.MODE_PQ)
    pre.accounts[cfg.address].storage[w.ROOT_SLOT] = 1
    install(pre, cfg.address, w.MODULE)
    for data in (UPGRADE, ACTIVATE, SCHEME + b"x", bytes.fromhex("e5a63915")):
        result = w.run(pre, data, value=5, profile=Profile.V04)
        assert (result.status, result.returndata, len(result.frames)) == ("success", data, 2)

@pytest.mark.parametrize("upgrade_first", [False, True])
def test_exec4337_batch_checks_upgraded_before_the_next_call(pq_signer, ready_for_upgrade, upgrade_first):
    cfg, pre = ready_for_upgrade
    account = cfg.address
    raw = wire(cfg, pre, pq_signer, n=5)
    upgrade = (account, 0, raw)
    payment = (w.RECIPIENT, 5, b"")
    calls = (upgrade, payment) if upgrade_first else (payment, upgrade)
    data = w.exec4337(cfg, calls=calls, update_nonce=9)
    result = w.run(pre, data, sender=w.EP)
    assert any(f.kind == "CALL" and f.input == raw and f.status == "success" for f in result.frames)
    if upgrade_first:
        w.assert_revert(result, pre, "BadState", w.EP)
        assert not any(f.to == w.RECIPIENT for f in result.frames)
        assert result.writes and all(write.reverted for write in result.writes)
    else:
        assert result.status == "success"
        assert result.world.accounts[account].storage[w.STATE_SLOT] & w.UPGRADED
        assert result.world.accounts[w.RECIPIENT].balance == pre.accounts[w.RECIPIENT].balance + 5


@pytest.mark.parametrize("stage", ["checks-short", "checks-high-bits", "checks-bad-hash", "cold-short", "cold-verdict"])
def test_activation_reply_is_bound_before_committing(pq_signer, ready_for_upgrade, monkeypatch, stage):
    from scripts.oracle.glaux_oracle import external, machine

    cfg, pre = ready_for_upgrade
    raw = wire(cfg, pre, pq_signer, n=5)
    normal_checks, normal_cold = machine.checks_call, external.delegate_call

    def checks(ex, ctx):
        output = normal_checks(ex, ctx)
        if stage == "checks-short":
            return output[:32]
        if stage == "checks-high-bits":
            return b"\x01" + output[1:]
        if stage == "checks-bad-hash":
            return output[:32] + w.ZERO
        return output

    def cold(ex, ctx):
        output = normal_cold(ex, ctx)
        if stage == "cold-short":
            return output[:-1]
        if stage == "cold-verdict":
            return w.word(2) + output[32:]
        return output

    if not world._HANDLERS:
        monkeypatch.setattr(world, "_HANDLERS", world._handlers())
    monkeypatch.setitem(world._HANDLERS, "glaux_checks", checks)
    monkeypatch.setattr(external, "delegate_call", cold)
    result = w.run(pre, raw, value=2)
    w.assert_revert(result, pre, "BadState")
    if stage.startswith("checks"):
        assert not result.writes
    else:
        assert result.writes and all(write.reverted for write in result.writes)


def test_generated_upgrade_vectors_replay_under_their_profile():
    import json

    from scripts.oracle import gen_machine as gen
    from scripts.oracle.glaux_oracle import vectors

    with gen.generating(Profile.SPEC):
        groups = gen.row_upgrade()
    items = [item for group in groups for item in group.items]
    document = {"format": "glaux.vectors/1", "op": "machine.tx", "seed": "0x28", "vectors": items}
    assert vectors.load_document(json.dumps(document)) == document
    matrix = gen.callvalue_matrix(items, profile=Profile.SPEC)
    assert len(matrix) == 26 and all(matrix["SEL_UPGRADE"].values())
    assert len(gen.MATRIX_ENTRIES_V04) == 24
    assert gen._entry_of(UPGRADE, profile=Profile.V04) == gen.A_UNKNOWN


def test_subsequent_upgrade_cannot_change_core_inside_a_module_frame(pq_signer, ready_for_upgrade, monkeypatch):
    from scripts.oracle.glaux_oracle import external

    cfg, pre = ready_for_upgrade
    pre.accounts[cfg.address].storage[w.STATE_SLOT] |= w.UPGRADED
    install(pre, cfg.address, CORE, epoch=5)
    raw = wire(cfg, pre, pq_signer, n=2**32 - 1, target=NEXT_CORE)
    normal_delegate = external.delegate_call

    def delegate(ex, ctx):
        if ctx.code_address != CORE:
            return normal_delegate(ex, ctx)
        result = ex.call("CALL", ctx.address, ctx.address, 0, raw)
        assert result.success
        return b"would succeed"

    monkeypatch.setattr(external, "delegate_call", delegate)
    result = w.run(pre, b"outer")
    w.assert_revert(result, pre, "BadState")
    assert result.frames[1].output == b"would succeed"
    assert result.writes and all(write.reverted for write in result.writes)


@pytest.mark.parametrize("name", [
    "checkCertificates", "checkMigra", "checkPqSpend", "checkPqModule",
    "checkChange", "checkReserve", "checkReserveProofs", "checkBirthProofs",
])
def test_direct_unmodelled_checks_call_is_model_error(ready_for_upgrade, name):
    from scripts.oracle.glaux_oracle.errors import OracleModelError

    _, pre = ready_for_upgrade
    sel = keccak(text=f"{name}(uint256,bytes32,bytes32,bytes)")[:4]
    with pytest.raises(OracleModelError, match="outside the model"):
        w.run(pre, sel + bytes(160), to=w.CHECKS)


def test_noncanonical_relay_signature_is_model_error(ready_for_upgrade):
    from scripts.oracle.glaux_oracle.errors import OracleModelError

    _, pre = ready_for_upgrade
    data = w.abi_call("relaySignature(bytes,address)", ["bytes", "address"], [consts.ABI_IS_VALID_SIGNATURE, w.ORIGIN])
    with pytest.raises(OracleModelError, match="non-canonical ABI input"):
        w.run(pre, data + b"x", to=w.CHECKS)


def test_direct_layout_probe_matches_module_fixture_and_value_guard(ready_for_upgrade):
    _, pre = ready_for_upgrade
    sel_layout = keccak(text="glauxCoreUpgradeLayout()")[:4]
    res = w.run(pre, sel_layout, to=w.MODULE)
    assert res.status == "success" and res.returndata == sel_layout
    val_res = w.run(pre, sel_layout, to=CORE, value=1)
    assert (val_res.status, val_res.returndata) == ("revert", b"")
    w.assert_rollback(val_res, pre)


def test_direct_layout_probe_write_and_revert():
    pre = w.make_world()
    fixture = pre.accounts[w.MODULE].fixture
    fixture["behavior"] = "revert"
    result = w.run(pre, consts.SEL_LAYOUT, to=w.MODULE)
    assert (result.status, result.returndata) == ("revert", fixture["revert_data"])

    fixture["behavior"] = "write"
    ex = world.Execution(pre, w.context(), w.ORIGIN, profile=Profile.SPEC)
    static = ex.call("STATICCALL", w.ORIGIN, w.MODULE, 0, consts.SEL_LAYOUT)
    assert (static.success, static.output) == (False, b"")
    assert ex.state.accounts[w.MODULE].storage == {}
    valued = w.run(pre, consts.SEL_LAYOUT, to=w.MODULE, value=1)
    assert (valued.status, valued.returndata) == ("revert", b"")
    w.assert_rollback(valued, pre)

    result = w.run(pre, consts.SEL_LAYOUT, to=w.MODULE)
    assert (result.status, result.returndata) == ("success", b"")
    assert result.world.accounts[w.MODULE].storage == {fixture["slot"]: fixture["value"]}
    assert world.read_world(world.world_to_json(result.world)) == result.world
