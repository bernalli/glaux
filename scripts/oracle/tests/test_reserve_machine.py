"""Progressive reserve adoption and certificate proof ordering, including atomic batches."""

from dataclasses import replace
from itertools import product
from typing import Any

import pytest
from eth_utils import keccak

from scripts.oracle.tests import birth_support as b
from scripts.oracle.tests import support as s
from scripts.oracle.tests import world_support as w

ADDITIONS = [
    (old, new) for old, new in product(range(16), repeat=2) if old.bit_count() < 2 and new != old and old & new == old
]


def reserve_events(result: Any, count: int = 1, spent: bool = False) -> None:
    """Each update emits the reserve event before the ordinary key event."""
    topics = [log.topics for log in result.events]
    pq = (keccak(text="PqChanged(uint32,bytes32[4])"),)
    key = (keccak(text="KeyChanged(uint16,uint8,uint8,bytes32,bytes32)"),)
    assert topics[: 2 * count] == [pq, key] * count
    assert len(topics) == 2 * count + int(spent)
    if spent:
        assert len(topics[-1]) == 1


@pytest.mark.parametrize("old,new", ADDITIONS)
def test_CONFIG_IR1_T03_T04_all_conservative_additions(old: int, new: int) -> None:
    """Zero or one old fingerprint admits every strictly growing positional superset."""
    cfg = b.config(pattern=old)
    before = w.make_world(cfg, state=b.anchored_state(cfg, 7))
    block, following = b.reserve_update(cfg, b.ids(new))
    result = w.run(before, w.sel("config") + block)
    w.assert_core(
        result, before, cfg.address, update_delta=1, allowed_slots=(w.STATE_SLOT, w.ROOT_SLOT), root=following.pq_root
    )
    assert result.world.accounts[cfg.address].storage[w.STATE_SLOT] == b.anchored_state(following, 7 + (1 << 40))
    assert following.pq_epoch == cfg.pq_epoch + 1
    assert following.keys == cfg.keys
    reserve_events(result)


@pytest.mark.parametrize("old,new", [(0, 0), (1, 1), (2, 2)] + [(x, 15) for x in range(16) if x.bit_count() >= 2])
def test_CONFIG_8d_8f_IR1_T06_noop_or_quorum_reserve_bad_config(old: int, new: int) -> None:
    """Neither an unchanged reserve nor any update at quorum has a curve-authorized exception."""
    cfg = b.config(pattern=old)
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    block, _ = b.reserve_update(cfg, b.ids(new))
    w.assert_revert(w.run(before, w.sel("config") + block), before, "BadConfig")


@pytest.mark.parametrize("mutation", ["move", "replace", "remove", "copy", "new-duplicate", "old-duplicate"])
def test_CONFIG_8d_8f_IR1_T05_identity_preservation(mutation: str) -> None:
    """A single old key must remain in place and every nonzero new value must be unique."""
    cfg = b.config(pattern=1)
    new = b.ids(3)
    if mutation == "move":
        new = (s.ZERO, cfg.key_ids[0], s.ZERO, s.ZERO)
    elif mutation == "replace":
        new = b.ids(3, 4)
    elif mutation == "remove":
        new = b.ids(2, 4)
    elif mutation == "copy":
        new = (cfg.key_ids[0], cfg.key_ids[0], s.ZERO, s.ZERO)
    elif mutation == "new-duplicate":
        new = (cfg.key_ids[0], b.ids(15)[1], b.ids(15)[1], s.ZERO)
    else:
        cfg = replace(cfg, key_ids=(cfg.key_ids[0], cfg.key_ids[0], s.ZERO, s.ZERO))
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    block, _ = b.reserve_update(cfg, new)
    w.assert_revert(w.run(before, w.sel("config") + block), before, "BadConfig")


@pytest.mark.parametrize(
    "defect,code",
    [
        ("old-opening", "BadConfig"),
        ("anchor", "BadConfig"),
        ("old-salt", "BadConfig"),
        ("epoch-zero", "BadEncoding"),
        ("epoch-nonzero", "BadEncoding"),
        ("update-overflow", "Overflow"),
        ("epoch-overflow", "Overflow"),
    ],
)
def test_CONFIG_8a_8g_IR1_T09_opening_and_overflow(defect: str, code: str) -> None:
    """Synthetic max-counter fixtures exercise guards before any increment or proof reads."""
    cfg = b.config(pattern=0 if defect == "epoch-nonzero" else 1)
    if defect == "epoch-overflow":
        cfg = replace(cfg, pq_epoch=(1 << 32) - 1)
        # No attempt to calculate the invalid successor epoch in the fixture.
        head = cfg.curve_opening() + bytes(128) + b"\4\0" + cfg.pq_root + cfg.salt + s.uint(22)
        block = head + w.pq_opening(cfg) + b"".join(b.ids(3))
    else:
        block, _ = b.reserve_update(cfg, b.ids(3))
    old_at = len(cfg.curve_opening()) + 128 + 98
    if defect == "old-opening":
        block = block[:old_at] + w.pq_opening(b.config(pattern=2)) + block[old_at + 132 :]
    elif defect == "old-salt":
        block = s.flip(block, old_at - 64)
    elif defect == "epoch-zero":
        block = block[:old_at] + bytes(4) + block[old_at + 4 :]
    elif defect == "epoch-nonzero":
        block = block[:old_at] + s.uint(1, 4) + block[old_at + 4 :]
    low = w.MAX_UPDATE << 40 if defect == "update-overflow" else 0
    before = w.make_world(cfg, state=b.anchored_state(cfg, low))
    if defect == "anchor":
        before.accounts[cfg.address].storage[w.ROOT_SLOT] ^= 1
    w.assert_revert(w.run(before, w.sel("config") + block), before, code)


@pytest.mark.parametrize("field", ["pk", "account", "oldRoot", "newRoot", "configDigest", "index", "keyId"])
def test_CONFIG_12b_IR1_T08_proof_transcript_binding(field: str) -> None:
    """A structurally valid proof cannot be reused for another authorization dimension."""
    cfg = b.config()
    changed = {field: w.RECIPIENT if field == "account" else 3 if field == "index" else s.uint(987)}
    block, _ = b.reserve_update(cfg, b.ids(3), proof_changes=changed)
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    w.assert_revert(w.run(before, w.sel("config") + block), before, "BadAuth")


@pytest.mark.parametrize("defect", ["missing", "extra", "duplicate", "swapped", "wrong-index"])
def test_CONFIG_10b_IR1_T08_proof_grammar_before_curve_auth(defect: str) -> None:
    """Wrong proof index is grammar even when the curve signature is also invalid."""
    cfg = b.config()
    block, _ = b.reserve_update(cfg, b.ids(3))
    start = len(block) - 2 * b.PROOF_LEN
    if defect == "missing":
        block = block[:-1]
    elif defect == "extra":
        block += b.proof(2)
    elif defect == "duplicate":
        block = block[: -b.PROOF_LEN] + block[start : start + b.PROOF_LEN]
    elif defect == "swapped":
        block = block[:start] + block[start + b.PROOF_LEN :] + block[start : start + b.PROOF_LEN]
    else:
        block = block[:start] + b"\xff" + block[start + 1 :]
        at = len(cfg.curve_opening())
        block = block[:at] + bytes(64) + block[at + 64 :]
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    w.assert_revert(w.run(before, w.sel("config") + block), before, "BadEncoding")


@pytest.mark.parametrize("which", [0, 1, 2])
def test_CONFIG_11_IR1_T07_two_current_distinct_curve_signatures(which: int) -> None:
    """A valid new-key proof cannot replace either current curve signature."""
    cfg = b.config()
    if which == 2:
        cfg = replace(cfg, keys=(w.Key(3, 1), w.Key(4, 1), w.Key(3, 3)))
    block, _ = b.reserve_update(cfg, b.ids(3))
    if which < 2:
        at = len(cfg.curve_opening()) + which * 64
        block = block[:at] + bytes(64) + block[at + 64 :]
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    w.assert_revert(w.run(before, w.sel("config") + block), before, "BadAuth")


@pytest.mark.parametrize(
    "case,code",
    [
        ("valid", None),
        ("quorum", "BadConfig"),
        ("move", "BadConfig"),
        ("reverse", "BadConfig"),
        ("old-opening", "BadConfig"),
        ("nonce", "BadAuth"),
        ("spend-auth", "BadAuth"),
        ("call", "fixture"),
    ],
)
def test_UPDSPEND_IR1_T11_staged_root_and_total_rollback(case: str, code: str | None) -> None:
    """Hostile batches cannot commit the first reserve, its events or its authority."""
    cfg = b.config()
    one = 3 if case == "quorum" else 1
    first, middle = b.reserve_update(cfg, b.ids(one))
    new = b.ids(7 if case == "quorum" else 3)
    if case == "move":
        new = (s.ZERO, middle.key_ids[0], b.ids(4)[2], s.ZERO)
    source = cfg if case == "old-opening" else middle
    second, final = b.reserve_update(
        source, new, account=cfg.address, update_nonce=1 if case == "nonce" else 2, new_salt=s.uint(33)
    )
    blocks = (second, first) if case == "reverse" else (first, second)
    spend = w.spend(final, account=cfg.address, calls=((w.REVERTER, 0, b""),) if case == "call" else ())
    if case == "spend-auth":
        spend = spend[:-65] + bytes(64) + spend[-1:]
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    result = w.run(before, w.update_spend(blocks, spend))
    if code == "fixture":
        assert result.status == "revert" and result.returndata == b"fixture revert"
        w.assert_rollback(result, before)
    elif code:
        w.assert_revert(result, before, code)
    else:
        w.assert_core(
            result,
            before,
            cfg.address,
            nonce_delta=1,
            update_delta=2,
            allowed_slots=(w.STATE_SLOT, w.ROOT_SLOT),
            root=final.pq_root,
        )
        assert result.world.accounts[cfg.address].storage[w.STATE_SLOT] == b.anchored_state(final, 1 + (2 << 40))
        reserve_events(result, 2, True)


def test_IR1_T02_replace_then_single_reserve_remains_curve_spendable() -> None:
    """A curve replacement can precede a zero-to-one adoption without creating PQ authority."""
    cfg = b.config()
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    replacement, middle = w.update(cfg)
    result = w.run(before, w.sel("config") + replacement)
    assert result.status == "success"
    block, following = b.reserve_update(middle, b.ids(1), account=cfg.address, update_nonce=2)
    adopted = w.run(result.world, w.sel("config") + block, to=cfg.address)
    assert adopted.status == "success"
    spent = w.run(adopted.world, w.spend(following, account=cfg.address), to=cfg.address)
    w.assert_core(spent, adopted.world, cfg.address, nonce_delta=1, allowed_slots=(w.STATE_SLOT,))
    denied = w.run(
        adopted.world,
        s.selector("MIGRA") + b"\0" + w.pq_opening(following) + bytes(52) + s.pq_pair_bytes(),
        to=cfg.address,
    )
    w.assert_revert(denied, adopted.world, "BadAuth")


def test_IR1_T12_identical_adoption_bytes_replay_across_two_chains() -> None:
    """Delivering the same signed history reaches identical authority on a lagging chain."""
    cfg = b.config()
    first, middle = b.reserve_update(cfg, b.ids(1))
    second, final = b.reserve_update(middle, b.ids(15), account=cfg.address, update_nonce=2)
    states = []
    for chain in (1, 8453):
        current = w.make_world(cfg, state=b.anchored_state(cfg))
        for block in (first, second):
            result = w.run(current, w.sel("config") + block, to=cfg.address, ctx=w.context(chain_id=chain))
            assert result.status == "success"
            current = result.world
        states.append(current.accounts[cfg.address].storage)
    assert states[0] == states[1]
    assert states[0][w.ROOT_SLOT] == int.from_bytes(final.pq_root)


def test_IR1_T14_direct_and_staged_same_vector_different_roots() -> None:
    """An epoch increment per block prevents merging proof histories with the same final vector."""
    cfg = b.config()
    direct, direct_cfg = b.reserve_update(cfg, b.ids(3))
    first, middle = b.reserve_update(cfg, b.ids(1))
    second, staged_cfg = b.reserve_update(middle, b.ids(3), account=cfg.address, update_nonce=2)
    assert direct_cfg.key_ids == staged_cfg.key_ids and direct_cfg.pq_root != staged_cfg.pq_root
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    one = w.run(before, w.sel("config") + direct)
    two = w.run(before, w.sel("config") + first)
    assert one.status == two.status == "success"
    stale = w.run(two.world, w.sel("config") + direct, to=cfg.address)
    w.assert_revert(stale, two.world, "BadConfig")
    two = w.run(two.world, w.sel("config") + second, to=cfg.address)
    assert two.status == "success"
    assert one.world.accounts[cfg.address].storage[w.ROOT_SLOT] != two.world.accounts[cfg.address].storage[w.ROOT_SLOT]


@pytest.fixture(scope="module")
def signer() -> w.PqSigner:
    """Real existing authority signatures retain independent randomizer checks."""
    return w.PqSigner()


@pytest.mark.parametrize("mode,pattern", list(product(("curve", "pq", "migra"), range(16))))
def test_PQCERT_3g_T3_all_new_position_subsets(mode: str, pattern: int, signer: w.PqSigner) -> None:
    """Every new position needs a proof, while preserved or moved values need none."""
    cfg = w.pq_config(signer)
    new = tuple(keccak(signer.public(4 + i)) if pattern & (1 << i) else cfg.key_ids[(i + 1) % 4] for i in range(4))
    account = cfg.address
    pq = mode != "curve"
    following = replace(cfg, key_ids=new, pq_epoch=2)
    d = w.digest(w.PQ_CERT_TYPE, account, ["bytes32", "bytes32"], [cfg.pq_root, following.pq_root])
    block = (w.pq_opening(cfg) if pq else cfg.hash_opening()) + b"".join(new) + signer.pair(d)
    for i in b.bits(pattern):
        dk = w.digest(
            b.CERTKEY, account, ["bytes32", "bytes32", "uint8", "bytes32"], [cfg.pq_root, following.pq_root, i, new[i]]
        )
        block += b.proof(i, signer.public(4 + i), dk)
    before = w.make_world(cfg, state=w.pq_state(cfg, mode_pq=mode == "pq", rotated=True))
    if mode == "migra":
        # Migration itself uses the two retained old keys only when available;
        # build the final real pair explicitly for the actual final positions.
        md = w.digest(w.MIGRA_TYPE, account, ["bytes32", "address", "bytes32"], [following.pq_root, bytes(20), s.ZERO])
        keys = tuple(4 + i if pattern & (1 << i) else (i + 1) % 4 for i in (0, 1))
        tail = w.pq_opening(following) + bytes(52) + signer.pair(md, (0, 1), keys)
        data = w.sel("migra") + b"\1" + block + tail
    else:
        data = w.pq_certs((block,))
    result = w.run(before, data)
    assert result.status == "success"
    assert result.world.accounts[account].storage[w.ROOT_SLOT] == int.from_bytes(following.pq_root)
    assert bool(result.world.accounts[account].storage[w.STATE_SLOT] & w.MODE_PQ) == (mode != "curve")


@pytest.mark.parametrize("mode", ["curve", "pq", "migra"])
@pytest.mark.parametrize(
    "defect,code",
    [
        ("missing", "BadEncoding"),
        ("extra", "BadEncoding"),
        ("order", "BadEncoding"),
        ("index", "BadEncoding"),
        ("pk", "BadAuth"),
        ("account", "BadAuth"),
        ("oldRoot", "BadAuth"),
        ("newRoot", "BadAuth"),
    ],
)
def test_PQCERT_MIGRA_3g_T10_bad_proofs_preserve_root(mode: str, defect: str, code: str, signer: w.PqSigner) -> None:
    """A new-key proof fails before any reserve becomes committed."""
    cfg = w.pq_config(signer)
    new = (keccak(signer.public(4)), keccak(signer.public(5)), cfg.key_ids[2], cfg.key_ids[3])
    change = (
        {defect: w.RECIPIENT if defect == "account" else s.uint(999)}
        if defect in ("pk", "account", "oldRoot", "newRoot")
        else None
    )
    block, following = b.certificate(cfg, new, signer, mode_pq=mode != "curve", proof_changes=change)
    start = len(block) - 2 * b.PROOF_LEN
    if defect == "missing":
        # A truncated final proof is isolated at the end of standalone calldata;
        # in MIGRA the malformed index below prevents borrowing a valid tail.
        block = block[:-1]
    elif defect == "extra":
        block += b.proof(3)
    elif defect == "order":
        block = block[:start] + block[start + b.PROOF_LEN :] + block[start : start + b.PROOF_LEN]
    elif defect == "index":
        block = block[:start] + b"\x03" + block[start + 1 :]
    before = w.make_world(cfg, state=w.pq_state(cfg, mode_pq=mode == "pq", rotated=True))
    if mode == "migra":
        if defect == "missing":
            # Truncate the operation itself, so no migration tail can be consumed
            # as part of the missing proof's opaque signature bytes.
            data = w.sel("migra") + b"\1" + block
        elif defect == "extra":
            data = w.pq_migra(following, signer, account=cfg.address, certificates=(block[: -b.PROOF_LEN],)) + b.proof(
                3
            )
        else:
            data = w.pq_migra(following, signer, account=cfg.address, certificates=(block,))
    else:
        data = w.pq_certs((block,))
    result = w.run(before, data)
    w.assert_revert(result, before, code)


@pytest.mark.parametrize("count", [0, 1])
def test_IR1_T10_prequorum_authority_cannot_migrate_or_certify(count: int, signer: w.PqSigner) -> None:
    """Even genuine signatures cannot supply two registered distinct PQ positions before quorum."""
    ids = (signer.key_ids[0], s.ZERO, s.ZERO, s.ZERO) if count else (s.ZERO,) * 4
    cfg = w.Config(key_ids=ids, pq_epoch=count)
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    pair = signer.pair(
        w.digest(
            w.PQ_CERT_TYPE,
            cfg.address,
            ["bytes32", "bytes32"],
            [cfg.pq_root, w.Config(key_ids=signer.key_ids, pq_epoch=count + 1).pq_root],
        )
    )
    cert = cfg.hash_opening() + b"".join(signer.key_ids) + pair
    result = w.run(before, w.pq_certs((cert,)))
    w.assert_revert(result, before, "BadConfig" if not count else "BadAuth")
    migration = w.sel("migra") + b"\0" + w.pq_opening(cfg) + bytes(52) + s.pq_pair_bytes()
    w.assert_revert(w.run(before, migration), before, "BadConfig" if not count else "BadAuth")
    for selector in ("pqSpend", "pqSetModule"):
        w.assert_revert(w.run(before, w.sel(selector)), before, "BadState")


def test_IR1_T15_certificate_return_to_old_vector_changes_epoch(signer: w.PqSigner) -> None:
    """Returning values to old positions never restores the old epoch-bound root."""
    cfg = w.pq_config(signer)
    new = (cfg.key_ids[1], cfg.key_ids[0], cfg.key_ids[2], cfg.key_ids[3])
    first, middle = b.certificate(cfg, new, signer)
    second, final = b.certificate(middle, cfg.key_ids, signer, account=cfg.address)
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    result = w.run(before, w.pq_certs((first, second)))
    assert result.status == "success"
    assert final.pq_epoch == cfg.pq_epoch + 2 and final.pq_root != cfg.pq_root
    assert result.world.accounts[cfg.address].storage[w.ROOT_SLOT] == int.from_bytes(final.pq_root)
    invalid, _ = w.pq_cert_block(cfg, (cfg.key_ids[0], s.ZERO, s.ZERO, s.ZERO), signer)
    w.assert_revert(w.run(before, w.pq_certs((invalid,))), before, "BadConfig")


@pytest.mark.parametrize("dimension", ["update-nonce", "new-salt", "new-vector"])
def test_IR1_T08_saved_proof_cannot_follow_resigned_config(dimension: str) -> None:
    """Reauthorizing the curves does not make a saved proof valid for another config digest."""
    cfg = b.config()
    old, _ = b.reserve_update(cfg, b.ids(3))
    new_ids = b.ids(3, 4) if dimension == "new-vector" else b.ids(3)
    nonce = 2 if dimension == "update-nonce" else 1
    current, _ = b.reserve_update(
        cfg, new_ids, update_nonce=nonce, new_salt=s.uint(33) if dimension == "new-salt" else s.uint(22)
    )
    raw = current[: -2 * b.PROOF_LEN] + old[-2 * b.PROOF_LEN :]
    before = w.make_world(cfg, state=b.anchored_state(cfg, (nonce - 1) << 40))
    w.assert_revert(w.run(before, w.sel("config") + raw), before, "BadAuth")


@pytest.mark.parametrize("operation,index", [(1, 2), (2, 3), (3, 3)])
def test_IR1_T13_certificate_transport_rebuilt_after_curve_update(
    operation: int, index: int, signer: w.PqSigner
) -> None:
    """A current HashOpening can carry the saved PQ authorization after an ordinary key update."""
    cfg = w.pq_config(signer)
    if operation == 3:
        cfg = replace(cfg, keys=(*cfg.keys, w.Key(3, 4)))
    new_ids = (keccak(signer.public(4)), keccak(signer.public(5)), cfg.key_ids[2], cfg.key_ids[3])
    saved, _ = b.certificate(cfg, new_ids, signer)
    block, changed = w.update(cfg, operation, index, new_key=w.Key(3, 9))
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    rotated = w.run(before, w.sel("config") + block)
    assert rotated.status == "success"
    rebuilt = changed.hash_opening() + saved[len(cfg.hash_opening()) :]
    renewed = w.run(rotated.world, w.pq_certs((rebuilt,)), to=cfg.address)
    assert renewed.status == "success"
    final = replace(changed, key_ids=new_ids, pq_epoch=cfg.pq_epoch + 1)
    assert renewed.world.accounts[cfg.address].storage[w.ROOT_SLOT] == int.from_bytes(final.pq_root)
    reserve, _ = b.reserve_update(final, new_ids, account=cfg.address, update_nonce=2)
    w.assert_revert(w.run(renewed.world, w.sel("config") + reserve, to=cfg.address), renewed.world, "BadConfig")


@pytest.mark.parametrize("scenario", ["lost-after-quorum", "lost-before-quorum", "available"])
def test_IR1_T16_single_key_replacement_routes(scenario: str, signer: w.PqSigner) -> None:
    """The lost-single-key case needs two new keys before quorum; curves grant no emergency exception."""
    ids = signer.key_ids
    cfg = replace(b.config(), key_ids=(ids[0], s.ZERO, s.ZERO, s.ZERO), pq_epoch=1)
    new = (ids[0], ids[1], ids[2] if scenario == "lost-before-quorum" else s.ZERO, s.ZERO)
    block, adopted = b.reserve_update(cfg, new)
    before = w.make_world(cfg, state=b.anchored_state(cfg))
    result = w.run(before, w.sel("config") + block)
    assert result.status == "success"
    if scenario == "lost-after-quorum":
        # Only the newly adopted key is available: using it for both positions
        # cannot satisfy the two-distinct-current-key predicate.
        message = w.digest(
            w.MIGRA_TYPE, cfg.address, ["bytes32", "address", "bytes32"], [adopted.pq_root, bytes(20), s.ZERO]
        )
        raw = w.sel("migra") + b"\0" + w.pq_opening(adopted) + bytes(52) + signer.pair(message, (0, 1), (1, 1))
        w.assert_revert(w.run(result.world, raw, to=cfg.address), result.world, "BadAuth")
        blocked, _ = b.reserve_update(adopted, ids, account=cfg.address, update_nonce=2)
        w.assert_revert(w.run(result.world, w.sel("config") + blocked, to=cfg.address), result.world, "BadConfig")
        spent = w.run(result.world, w.spend(adopted, account=cfg.address), to=cfg.address)
        w.assert_core(spent, result.world, cfg.address, nonce_delta=1, allowed_slots=(w.STATE_SLOT,))
        return
    pair = (1, 2) if scenario == "lost-before-quorum" else (0, 1)
    replacement = (s.ZERO, ids[1], ids[2], s.ZERO)
    certificate, renewed = b.certificate(adopted, replacement, signer, account=cfg.address, pair=pair)
    certified = w.run(result.world, w.pq_certs((certificate,)), to=cfg.address)
    assert certified.status == "success"
    assert certified.world.accounts[cfg.address].storage[w.ROOT_SLOT] == int.from_bytes(renewed.pq_root)
    weak, _ = w.pq_cert_block(adopted, (s.ZERO, ids[1], s.ZERO, s.ZERO), signer, account=cfg.address, pair=pair)
    w.assert_revert(w.run(result.world, w.pq_certs((weak,)), to=cfg.address), result.world, "BadConfig")
    migration = w.pq_migra(renewed, signer, account=cfg.address, pair=(1, 2))
    migrated = w.run(certified.world, migration, to=cfg.address)
    assert migrated.status == "success"
    denied, _ = b.reserve_update(renewed, ids, account=cfg.address, update_nonce=2)
    w.assert_revert(w.run(migrated.world, w.sel("config") + denied, to=cfg.address), migrated.world, "BadState")
    spent = w.run(migrated.world, w.pq_spend(renewed, signer, account=cfg.address, pair=(1, 2)), to=cfg.address)
    assert spent.status == "success"
    module = w.run(spent.world, w.pq_module(renewed, signer, account=cfg.address, pair=(1, 2)), to=cfg.address)
    assert module.status == "success"
