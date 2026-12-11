"""Exact causes and precedence of the phase-one compact machine checks.

Each negative identifies the numbered guard, builds valid earlier fields, and
compares the complete revert bytes. Parsing and authorization are intentionally
interleaved: a whole-operation parser at entry must not determine the outcome.
"""

from __future__ import annotations

from dataclasses import replace
from itertools import combinations
from random import Random
from typing import Any

import pytest
from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.glaux_oracle import machine
from scripts.oracle.glaux_oracle.errors import GlauxError, OracleModelError
from scripts.oracle.tests import birth_support as b
from scripts.oracle.tests import world_support as w
from scripts.oracle.tests.world_support import pq_signer as pq_signer


def _state(pre: Any, account: bytes, value: int) -> None:
    pre.accounts[account].storage[w.STATE_SLOT] = value


def _world(cfg: w.Config | None = None, low: int = 0, anchored: bool = True) -> Any:
    """Declare an account as its birth leaves it: ROTATED with the high bits of its own commitment.

    `low` adds flags and counters to the low 64 bits; an unanchored account keeps the zero state.
    """
    cfg = w.Config() if cfg is None else cfg
    if not anchored:
        return w.make_world(cfg, anchored=False)
    return w.make_world(cfg, state=b.anchored_state(cfg, low))


def _exhaust_updates(pre: Any, account: bytes) -> None:
    """Saturate the update counter and keep the commitment, so that only CONFIG 10 can refuse the state."""
    pre.accounts[account].storage[w.STATE_SLOT] |= w.MAX_UPDATE << 40


def _bad(pre: Any, data: bytes, expected: str, sender: bytes = w.ORIGIN) -> Any:
    result = w.run(pre, data, sender=sender)
    w.assert_revert(result, pre, expected, sender)
    return result


def _spend_case(label: str) -> tuple[Any, bytes, str]:
    cfg = w.Config()
    if label == "8_distinct":
        cfg = replace(cfg, keys=(w.Key(3, 1), w.Key(4, 1), w.Key(3, 3)))
    pre = _world(cfg)
    calls = ((w.REVERTER, 0, b"fail"),) if label == "10_external" else ()
    nonce = w.MAX_NONCE if label == "7_overflow" else 0
    until = 999 if label == "3_expired" else 0 if label == "3_zero" else w.DEADLINE
    data = w.spend(cfg, nonce=nonce, valid_until=until, calls=calls)
    sig_start = 9 + len(cfg.curve_opening())
    if label == "1_anchor":
        _state(pre, cfg.address, 0)
    elif label == "2_lock":
        _state(pre, cfg.address, b.anchored_state(cfg, w.LOCK))
    elif label == "3_short":
        data = data[:8]
    elif label == "4_grammar":
        data = data[:9] + b"\x84" + data[10:]
    elif label == "4_commitment":
        data = data[: sig_start - 1] + bytes([data[sig_start - 1] ^ 1]) + data[sig_start:]
    elif label == "5_signature":
        data = data[: sig_start + 127]
    elif label == "6_calls":
        data = data[:-1] + b"\x01"
    elif label == "6_end":
        data += b"\x00"
    elif label == "7_overflow":
        _state(pre, cfg.address, b.anchored_state(cfg, w.MAX_NONCE))
    elif label == "9_auth":
        data = data[:sig_start] + bytes(64) + data[sig_start + 64 :]
    expected = {
        "1_anchor": "BadState",
        "2_lock": "BadState",
        "3_short": "BadEncoding",
        "3_expired": "Expired",
        "3_zero": "Expired",
        "4_grammar": "BadEncoding",
        "4_commitment": "BadConfig",
        "5_signature": "BadEncoding",
        "6_calls": "BadEncoding",
        "6_end": "BadEncoding",
        "7_overflow": "Overflow",
        "8_distinct": "BadAuth",
        "9_auth": "BadAuth",
    }
    return pre, data, expected.get(label, "")


@pytest.mark.parametrize("n", [3, 4])
@pytest.mark.parametrize("kind", [1, 2, 3, 4])
def test_SPEND_10_success_allKindsAndQuorums(n: int, kind: int) -> None:
    """Every distinct quorum consumes exactly one native nonce and two lock writes."""
    cfg = w.Config(keys=tuple(w.Key(kind, i + 1) for i in range(n)))
    for pair in combinations(range(n), 2):
        pre = _world(cfg)
        calls = ((w.RECIPIENT, 7, b""),)
        result = w.run(pre, w.spend(cfg, calls=calls, pair=pair))
        assert result.status == "success" and result.returndata == b""
        w.assert_core(result, pre, cfg.address, nonce_delta=1, allowed_slots=(w.STATE_SLOT,))
        writes = [(x.slot, x.value, x.reverted) for x in result.writes]
        st = b.anchored_state(cfg, 1)
        assert writes == [(w.STATE_SLOT, st | w.LOCK, False), (w.STATE_SLOT, st, False)]
        assert result.world.accounts[w.RECIPIENT].balance == 7
        assert result.world.accounts[cfg.address].balance == pre.accounts[cfg.address].balance - 7
        d = w.spend_digest(cfg.address, 1, 0, w.DEADLINE, calls)
        assert [(e.address, e.topics, e.data) for e in result.events] == [(cfg.address, (d,), b"")]
        assert [(f.kind, f.sender, f.to, f.value) for f in result.frames] == [
            ("CALL", w.ORIGIN, cfg.address, 0),
            ("CALL", cfg.address, w.RECIPIENT, 7),
        ]


@pytest.mark.parametrize(
    "case",
    [
        "1_anchor",
        "2_lock",
        "3_short",
        "3_expired",
        "3_zero",
        "4_grammar",
        "4_commitment",
        "5_signature",
        "6_calls",
        "6_end",
        "7_overflow",
        "8_distinct",
        "9_auth",
    ],
)
def test_SPEND_1_2_3_4_5_6_7_8_9_guard_exactCause(case: str) -> None:
    """Each labelled guard fails with every earlier guard satisfied."""
    pre, data, expected = _spend_case(case)
    _bad(pre, data, expected)


@pytest.mark.parametrize("flag", [w.LOCK, w.MODE_PQ, w.UPGRADED])
def test_SPEND_2_badState_eachProhibitedFlag(flag: int) -> None:
    """No forbidden state flag is accidentally omitted from the spend guard."""
    cfg = w.Config()
    _bad(_world(cfg, flag), w.spend(cfg), "NoModule" if flag == w.UPGRADED else "BadState")


@pytest.mark.parametrize(
    "first,second",
    [
        ("2_lock", "3_expired"),
        ("3_expired", "4_grammar"),
        ("4_commitment", "5_signature"),
        ("6_end", "7_overflow"),
        ("7_overflow", "9_auth"),
    ],
)
def test_SPEND_adjacent_differentErrors_firstWins(first: str, second: str) -> None:
    """Two simultaneous defects must report the earlier Appendix guard."""
    pre, data, expected = _spend_case(first)
    cfg = w.Config()
    start = 9 + len(cfg.curve_opening())
    if second == "3_expired":
        data = data[:4] + (999).to_bytes(5, "big") + data[9:]
    elif second == "4_grammar":
        data = data[:9] + b"\x84" + data[10:]
    elif second == "5_signature":
        data = data[: start + 127]
    elif second == "7_overflow":
        _state(pre, cfg.address, b.anchored_state(cfg, w.MAX_NONCE))
    else:
        data = data[:start] + bytes(64) + data[start + 64 :]
    _bad(pre, data, expected)


def test_SPEND_10_externalRevert_unboundedReturndata() -> None:
    """The native account must not apply the EntryPoint returndata cap."""
    cfg = w.Config()
    pre = _world(cfg)
    reason = bytes(range(256)) * 12
    pre.accounts[w.REVERTER].fixture["revert_data"] = reason
    result = w.run(pre, w.spend(cfg, calls=((w.REVERTER, 0, b"x"),)))
    assert result.status == "revert" and result.returndata == reason
    w.assert_rollback(result, pre)


def _config_case(label: str, op: int = 1) -> tuple[Any, bytes, str]:
    cfg = w.Config(keys=tuple(w.Key(3, i) for i in range(1, 5))) if op == 3 else w.Config()
    index = 3 if op in (2, 3) else 0 if op == 4 else 2
    candidate = w.Key(3, 9)
    ids = b.ids(3)
    if label == "8_existing":
        cfg = replace(cfg, key_ids=ids, pq_epoch=1)
    if label == "11_distinct":
        cfg = replace(cfg, keys=(w.Key(3, 1), w.Key(4, 1), *cfg.keys[2:]))
    if label == "9_duplicate":
        candidate = cfg.keys[0]
    if label == "8_single":
        ids = b.ids(1)
    if label == "8_duplicate":
        ids = (b.ids(1)[0], b.ids(1)[0], w.ZERO, w.ZERO)
    pre = _world(cfg)
    block, _ = w.update(
        cfg,
        op=op,
        index=index,
        new_key=candidate,
        new_key_ids=ids,
        update_nonce=w.MAX_UPDATE if label == "10_overflow" else 1,
    )
    data = w.sel("config") + block
    sig_start = 4 + len(cfg.curve_opening())
    tail = sig_start + 128
    if label == "1_lock":
        _state(pre, cfg.address, b.anchored_state(cfg, w.LOCK))
    elif label == "2_anchor":
        _state(pre, cfg.address, 0)
    elif label == "3_grammar":
        data = data[:4] + b"\x84" + data[5:]
    elif label == "3_commitment":
        data = data[: sig_start - 1] + bytes([data[sig_start - 1] ^ 1]) + data[sig_start:]
    elif label == "3_signature":
        data = data[: sig_start + 127]
    elif label == "4_op":
        data = data[:tail] + b"\x00" + data[tail + 1 :]
    elif label == "4_fields":
        data = data[: tail + 97]
    elif label == "5_x":
        data = data[: tail + 34] + w.word(77) + data[tail + 66 :]
    elif label == "6_anchor":
        pre.accounts[cfg.address].storage[w.ROOT_SLOT] = 17
    elif label == "7_index":
        wrong = 0 if op in (2, 3) else 1 if op == 4 else len(cfg.keys)
        data = data[: tail + 1] + bytes([wrong]) + data[tail + 2 :]
    elif label == "8_short":
        data = data[:-1]
    elif label == "9_kind":
        data = data[: tail + 98] + b"\x00" + data[tail + 99 :]
    elif label == "9_short":
        data = data[:-1]
    elif label == "9_zero":
        data = data[: tail + 99] + bytes(20) + data[tail + 119 :]
    elif label == "10_overflow":
        _state(pre, cfg.address, b.anchored_state(cfg, w.MAX_UPDATE << 40))
    elif label == "11_auth":
        data = data[:sig_start] + bytes(64) + data[sig_start + 64 :]
    elif label == "12_possession":
        data = data[:-64] + bytes(64)
    elif label == "13_end":
        data += b"\x00"
    names = {
        "1_lock": "BadState",
        "2_anchor": "BadState",
        "3_grammar": "BadEncoding",
        "3_commitment": "BadConfig",
        "3_signature": "BadEncoding",
        "4_op": "BadEncoding",
        "4_fields": "BadEncoding",
        "5_x": "BadConfig",
        "6_anchor": "BadConfig",
        "7_index": "BadEncoding",
        "8_existing": "BadConfig",
        "8_single": "BadConfig",
        "8_duplicate": "BadConfig",
        "8_short": "BadEncoding",
        "9_kind": "BadEncoding",
        "9_short": "BadEncoding",
        "9_zero": "BadConfig",
        "9_duplicate": "Duplicate",
        "10_overflow": "Overflow",
        "11_distinct": "BadAuth",
        "11_auth": "BadAuth",
        "12_possession": "BadAuth",
        "13_end": "BadEncoding",
    }
    return pre, data, names.get(label, "")


@pytest.mark.parametrize("op", [1, 2, 3, 4], ids=["REPLACE", "ADD", "REMOVE", "INIT_RESERVE"])
@pytest.mark.parametrize(
    "case",
    [
        "1_lock",
        "2_anchor",
        "3_grammar",
        "3_commitment",
        "3_signature",
        "4_op",
        "4_fields",
        "5_x",
        "6_anchor",
        "7_index",
        "10_overflow",
        "11_distinct",
        "11_auth",
        "13_end",
    ],
)
def test_CONFIG_1_2_3_4_5_6_7_10_11_13_guard_exactCause(case: str, op: int) -> None:
    """Every common update guard is exercised for each phase-one operation."""
    pre, data, expected = _config_case(case, op)
    _bad(pre, data, expected)


@pytest.mark.parametrize("case", ["8_existing", "8_duplicate", "8_short"])
def test_CONFIG_8_initReserve_exactCause(case: str) -> None:
    """Reserve installation rejects quorum predecessors, duplicates and incomplete proofs."""
    pre, data, expected = _config_case(case, 4)
    _bad(pre, data, expected)


@pytest.mark.parametrize("op", [1, 2])
@pytest.mark.parametrize("case", ["9_kind", "9_short", "9_zero", "9_duplicate", "12_possession"])
def test_CONFIG_9_12_candidate_exactCause(case: str, op: int) -> None:
    """Candidate grammar, identity, uniqueness and possession are separate guards."""
    pre, data, expected = _config_case(case, op)
    _bad(pre, data, expected)


@pytest.mark.parametrize("flag", [w.LOCK, w.MODE_PQ, w.UPGRADED])
@pytest.mark.parametrize("op", [1, 2, 3, 4])
def test_CONFIG_1_badState_allOperations(flag: int, op: int) -> None:
    """All four curve update branches enforce all prohibited state bits."""
    pre, data, _ = _config_case("1_lock", op)
    account = next(a for a, e in pre.accounts.items() if e.kind == "glaux_account")
    _state(pre, account, (pre.accounts[account].storage[w.STATE_SLOT] & ~w.LOCK) | flag)
    _bad(pre, data, "NoModule" if flag == w.UPGRADED else "BadState")


@pytest.mark.parametrize(
    "first,second,op",
    [
        ("2_anchor", "3_grammar", 1),
        ("3_grammar", "3_commitment", 1),
        ("3_commitment", "3_signature", 1),
        ("4_op", "5_x", 1),
        ("6_anchor", "7_index", 1),
        ("7_index", "9_duplicate", 1),
        ("7_index", "8_existing", 4),
        ("8_existing", "8_short", 4),
        ("8_duplicate", "10_overflow", 4),
        ("9_kind", "9_zero", 1),
        ("9_zero", "10_overflow", 1),
        ("9_duplicate", "10_overflow", 1),
        ("10_overflow", "11_auth", 1),
        ("12_possession", "13_end", 1),
    ],
)
def test_CONFIG_adjacent_differentErrors_firstWins(first: str, second: str, op: int) -> None:
    """Later malformed data must not displace the earliest failing state/auth guard."""
    # Start from the later defect, then inject the earlier one without removing it.
    pre, data, _ = _config_case(second, op)
    account = next(a for a, e in pre.accounts.items() if e.kind == "glaux_account")
    opening_len = 107
    sig_start = 4 + opening_len
    tail = sig_start + 128
    if first == "2_anchor":
        _state(pre, account, 0)
    elif first == "3_grammar":
        data = data[:4] + b"\x84" + data[5:]
    elif first == "3_commitment":
        data = data[: sig_start - 1] + bytes([data[sig_start - 1] ^ 1]) + data[sig_start:]
    elif first == "4_op":
        data = data[:tail] + b"\x00" + data[tail + 1 :]
    elif first == "6_anchor":
        pre.accounts[account].storage[w.ROOT_SLOT] = 17
    elif first == "7_index":
        data = data[: tail + 1] + b"\x03" + data[tail + 2 :]
    elif first == "8_existing":
        pre, data, _ = _config_case("8_existing", 4)
        data = data[:-1]
    elif first == "8_short":
        data = data[:-1]
    elif first == "8_duplicate":
        pre, data, _ = _config_case("8_duplicate", 4)
        _exhaust_updates(pre, account)
    elif first == "9_kind":
        data = data[: tail + 98] + b"\x00" + data[tail + 99 :]
    elif first in ("9_zero", "9_duplicate"):
        pre, data, _ = _config_case(first, 1)
        _exhaust_updates(pre, account)
    elif first == "10_overflow":
        _exhaust_updates(pre, account)
    elif first == "12_possession":
        data = data[:-65] + bytes(64) + data[-1:]
    _, _, expected = _config_case(first, op)
    if first == "8_existing":
        # V == W leaves A empty, so the cut lands in newKeyIds: CONFIG 8b precedes 8d.
        expected = "BadEncoding"
    _bad(pre, data, expected)


def test_CONFIG_8d_precedes_10b_truncated_reserve_proof() -> None:
    """Reject an existing quorum before parsing a truncated new-position proof."""
    cfg = w.Config(key_ids=b.ids(3), pq_epoch=1)
    pre = _world(cfg)
    block, _ = w.update(cfg, op=4, index=0, new_key_ids=b.ids(7))
    _bad(pre, w.sel("config") + block[:-1], "BadConfig")


@pytest.mark.parametrize("op,index", [(1, 2), (2, 3), (3, 3), (4, 0)])
def test_CONFIG_14_success_exactWritesAndEvents(op: int, index: int) -> None:
    """Successful updates preserve the native nonce and write only authorized slots."""
    cfg = w.Config(keys=tuple(w.Key(3, i) for i in range(1, 5))) if op == 3 else w.Config()
    if op == 3:
        cfg = replace(cfg, key_ids=(w.ZERO, w.ZERO, w.word(3), w.word(4)), pq_epoch=7)
    pre = _world(cfg)
    block, following = w.update(cfg, op=op, index=index, new_key=w.Key(3, 9), new_key_ids=b.ids(3))
    result = w.run(pre, w.sel("config") + block)
    assert result.status == "success" and result.returndata == b""
    slots = (w.STATE_SLOT, w.ROOT_SLOT) if op == 4 else (w.STATE_SLOT,)
    w.assert_core(result, pre, cfg.address, update_delta=1, allowed_slots=slots, root=following.pq_root)
    expected_st = w.ANCHORED | w.ROTATED | (1 << 40) | (int.from_bytes(following.c, "big") & ~((1 << 64) - 1))
    assert result.world.accounts[cfg.address].storage[w.STATE_SLOT] == expected_st
    subject = w.Key(3, 9).slot_hash if op in (1, 2) else following.pq_root if op == 4 else w.ZERO
    expected_events = [
        (
            cfg.address,
            (keccak(text="KeyChanged(uint16,uint8,uint8,bytes32,bytes32)"),),
            encode(["uint16", "uint8", "uint8", "bytes32", "bytes32"], [1, op, index, subject, following.salt]),
        )
    ]
    if op in (1, 2):
        # REPLACE and ADD announce the new slot hash right after KeyChanged; REMOVE and INIT_RESERVE do not.
        expected_events.append((cfg.address, (keccak(text="Discover(bytes32)"), subject), b""))
    if op == 4:
        expected_events.insert(
            0,
            (
                cfg.address,
                (keccak(text="PqChanged(uint32,bytes32[4])"),),
                encode(["uint32", "bytes32[4]"], [1, following.key_ids]),
            ),
        )
    assert [(e.address, e.topics, e.data) for e in result.events] == expected_events
    assert {x.slot for x in result.writes if not x.reverted} == set(slots)


@pytest.mark.parametrize("deployed", [False, True])
@pytest.mark.parametrize("birth_length", [260, 262])
def test_ENTRY_1_badEncoding_birthLength_noCalls(deployed: bool, birth_length: int) -> None:
    """Reject the length before creation or state lookup, even if later parsing would reject too."""
    cfg = w.Config()
    pre = _world(cfg)
    if not deployed:
        pre.accounts[cfg.address] = replace(
            pre.accounts[cfg.address],
            kind="none",
            balance=0,
            nonce=0,
            code_size=0,
            code_hash=w.ZERO,
            storage={},
            fixture={},
        )
    birth = cfg.hash_opening()[:birth_length].ljust(birth_length, b"\x00")
    data = cfg.c + birth_length.to_bytes(2, "big") + birth
    result = w.run(pre, data, to=w.ENTRY)
    w.assert_revert(result, pre, "BadEncoding")
    assert not result.writes
    assert [
        (
            f.depth,
            f.kind,
            f.sender,
            f.to,
            f.code_address,
            f.value,
            f.input,
            f.status,
            f.output,
            f.unmodelled_input_words,
        )
        for f in result.frames
    ] == [
        (0, "CALL", w.ORIGIN, w.ENTRY, w.ENTRY, 0, data, "revert", w.error("BadEncoding"), ()),
    ]


def test_UPDSPEND_2_badEncoding_zeroBlocks_validSpendFollows() -> None:
    """Only the zero-block guard rejects this complete spend on the unchanged configuration."""
    cfg = w.Config()
    pre = _world(cfg)
    final = w.spend(cfg, calls=((w.RECIPIENT, 7, b""),))
    control = w.run(pre, final)
    w.assert_core(control, pre, cfg.address, nonce_delta=1, allowed_slots=(w.STATE_SLOT,))
    assert control.world.accounts[w.RECIPIENT].balance == pre.accounts[w.RECIPIENT].balance + 7
    data = w.update_spend((), final)
    assert data == w.sel("updateAndSpend") + b"\x00" + final[4:]
    result = _bad(pre, data, "BadEncoding")
    assert not result.writes


@pytest.mark.parametrize("step", [1, 2, 3, 4, 5])
def test_UPDSPEND_1_2_3_4_5_failure_atomic(step: int) -> None:
    """A staged update does not survive a later block, spend, or external failure."""
    cfg = w.Config()
    pre = _world(cfg)
    block, following = w.update(cfg)
    calls = ((w.REVERTER, 0, b"x"),) if step == 5 else ()
    final = w.spend(following, account=cfg.address, calls=calls, valid_until=999 if step == 4 else w.DEADLINE)
    data = w.update_spend([block], final)
    if step == 1:
        _state(pre, cfg.address, b.anchored_state(cfg, w.LOCK))
    elif step == 2:
        data = data[:4] + b"\x00" + data[5:]
    elif step == 3:
        # Alter X of the staged predecessor, so commitment fails before signatures.
        pos = 5 + len(cfg.curve_opening()) - 1
        data = data[:pos] + bytes([data[pos] ^ 1]) + data[pos + 1 :]
    if step == 5:
        result = w.run(pre, data)
        assert result.status == "revert" and result.returndata == b"fixture revert"
        w.assert_rollback(result, pre)
    else:
        _bad(pre, data, {1: "BadState", 2: "BadEncoding", 3: "BadConfig", 4: "Expired"}[step])


@pytest.mark.parametrize("k", [1, 2, 3])
def test_UPDSPEND_5_success_stagedPredecessors(k: int) -> None:
    """Each block uses its predecessor's updated root, commitment, and update counter."""
    initial = w.Config()
    cfg = initial
    blocks = []
    for i in range(k):
        block, cfg = w.update(
            cfg,
            op=4 if i == 0 else 1,
            index=0 if i == 0 else 2,
            new_key=w.Key(3, i + 5),
            new_salt=w.word(30 + i),
            update_nonce=i + 1,
            account=initial.address,
            new_key_ids=b.ids(3),
        )
        blocks.append(block)
    pre = _world(initial)
    result = w.run(pre, w.update_spend(blocks, w.spend(cfg, account=initial.address)))
    assert result.status == "success"
    w.assert_core(
        result,
        pre,
        initial.address,
        nonce_delta=1,
        update_delta=k,
        allowed_slots=(w.STATE_SLOT, w.ROOT_SLOT),
        root=cfg.pq_root,
    )
    key_changed = keccak(text="KeyChanged(uint16,uint8,uint8,bytes32,bytes32)")
    discover = keccak(text="Discover(bytes32)")
    # The reserve block logs PqChanged then KeyChanged; each later replacement logs KeyChanged then Discover.
    replacements = [[(key_changed,), (discover, w.Key(3, i + 5).slot_hash)] for i in range(1, k)]
    assert [e.topics for e in result.events] == [
        (keccak(text="PqChanged(uint32,bytes32[4])"),),
        (key_changed,),
        *(topics for pair in replacements for topics in pair),
        (w.spend_digest(initial.address, 1, 0, w.DEADLINE, ()),),
    ]


@pytest.mark.parametrize("pair", [(1, 2), (2, 3), (3, 4)])
def test_UPDSPEND_adjacent_firstWins(pair: tuple[int, int]) -> None:
    """Earlier aggregate checks win over malformed blocks or expired final spends."""
    cfg = w.Config()
    pre = _world(cfg)
    block, following = w.update(cfg)
    final = w.spend(following, account=cfg.address, valid_until=999)
    if pair == (1, 2):
        _state(pre, cfg.address, b.anchored_state(cfg, w.LOCK))
        data, expected = w.sel("updateAndSpend") + b"\x00", "BadState"
    elif pair == (2, 3):
        data, expected = w.sel("updateAndSpend") + b"\x00\xff", "BadEncoding"
    else:
        block = bytes([block[0] | 0x80]) + block[1:]
        data, expected = w.update_spend([block], final), "BadEncoding"
    _bad(pre, data, expected)


@pytest.mark.parametrize("step", [1, 2, 3])
def test_PUBLISH_1_2_3_failure(step: int) -> None:
    """Publishing never bypasses anchoring, full grammar, or the current commitment."""
    cfg = w.Config()
    pre = _world(cfg, anchored=step != 1)
    body = cfg.hash_opening()
    if step == 2:
        body += b"\x00"
    elif step == 3:
        body = body[:-1] + bytes([body[-1] ^ 1])
    _bad(pre, w.sel("publishConfig") + body, {1: "BadState", 2: "BadEncoding", 3: "BadConfig"}[step])


def test_PUBLISH_3_badConfig_fullAnchorMismatch() -> None:
    """A matching curve commitment cannot substitute a different full reserve root."""
    cfg = w.Config()
    pre = _world(cfg)
    pre.accounts[cfg.address].storage[w.ROOT_SLOT] = 1
    _bad(pre, w.sel("publishConfig") + cfg.hash_opening(), "BadConfig")


@pytest.mark.parametrize("flags", [0, w.MODE_PQ])
def test_PUBLISH_5_success_exactEvent_onlyPublishedSlot(flags: int) -> None:
    """Native publication with an unlocked account exposes eleven exact words."""
    cfg = w.Config()
    pre = _world(cfg, flags)
    result = w.run(pre, w.sel("publishConfig") + cfg.hash_opening())
    assert result.status == "success" and result.returndata == b""
    assert tuple((x.address, x.slot, x.value, x.reverted) for x in result.writes) == (
        (cfg.address, w.PUBLISHED_SLOT, 0x1000000000000, False),
    )
    assert pre.accounts[cfg.address].storage[w.PUBLISHED_SLOT] == 0
    assert result.world.accounts[cfg.address].storage[w.PUBLISHED_SLOT] == 0x1000000000000
    w.assert_core(result, pre, cfg.address, allowed_slots=(w.PUBLISHED_SLOT,))
    event_data = encode(
        ["uint8", "bytes32[4]", "uint32", "bytes32[4]", "bytes32"],
        [3, (*cfg.slot_hashes, w.ZERO), 0, cfg.key_ids, cfg.salt],
    )
    assert [(e.address, e.topics, e.data) for e in result.events] == [
        (cfg.address, (keccak(text="Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)"),), event_data)
    ]


def test_PUBLISH_4_duplicate() -> None:
    cfg = w.Config()
    pre = _world(cfg)
    pre.accounts[cfg.address].storage[w.PUBLISHED_SLOT] = 0x1000000000000
    assert not _bad(pre, w.sel("publishConfig") + cfg.hash_opening(), "Duplicate").writes


@pytest.mark.parametrize("tail", [b"", b"bad opening"])
def test_publish_lock_guard_precedes_body_parsing(tail: bytes) -> None:
    cfg = w.Config()
    pre = _world(cfg, w.LOCK)
    pre.accounts[cfg.address].storage.pop(w.PUBLISHED_SLOT)
    _bad(pre, w.sel("publishConfig") + tail, "BadState")


def test_publish_callback_under_native_spend_lock_rolls_back() -> None:
    cfg = w.Config()
    pre = _world(cfg)
    publish = w.sel("publishConfig") + cfg.hash_opening()
    calls = ((cfg.address, 0, publish), (w.REVERTER, 0, b"fail"))
    failed = w.run(pre, w.spend(cfg, calls=calls))
    w.assert_revert(failed, pre, "BadState")
    assert [x.slot for x in failed.writes] == [w.STATE_SLOT]
    assert all(f.to != w.REVERTER for f in failed.frames)
    retry = w.run(failed.world, publish)
    assert retry.status == "success"
    assert not _bad(retry.world, publish, "Duplicate").writes


def test_PUBLISH_requires_declared_published_slot() -> None:
    cfg = w.Config()
    pre = _world(cfg)
    pre.accounts[cfg.address].storage.pop(w.PUBLISHED_SLOT, None)
    with pytest.raises(OracleModelError, match=f"UNDECLARED: slot {w.PUBLISHED_SLOT:#x}"):
        w.run(pre, w.sel("publishConfig") + cfg.hash_opening())


@pytest.mark.parametrize("n", [3, 4])
def test_PUBLISH_marker_compares_the_whole_word(n: int) -> None:
    rng = Random(n)
    for m in range(5):
        key_ids = tuple(w.word(i + 1) if i < m else w.ZERO for i in range(4))
        for u in (0, 1, 65534, 65535, rng.getrandbits(16)):
            for e in (1, 0xFFFFFFFE, 0xFFFFFFFF, rng.randint(1, 0xFFFFFFFF)) if m else (0,):
                cfg = w.Config(tuple(w.Key(3, i + 1) for i in range(n)), rng.randbytes(32), key_ids, e)
                account = cfg.address
                st = w.pq_state(cfg, rotated=True, nonce=123, update_nonce=u)
                pre = w.make_world(cfg, state=st)
                data = w.sel("publishConfig") + cfg.hash_opening()
                key = (1 << 48) | (u << 32) | e
                values = [0, key, key ^ (1 << 48), key | (1 << 49), key | (1 << 255), 2**256 - 1, rng.getrandbits(256)]
                values.extend(key + (delta << 32) for delta in (-1, 1) if 0 <= u + delta < 2**16)
                values.extend(key + delta for delta in (-1, 1) if 0 <= e + delta < 2**32)
                for value in values:
                    pre.accounts[account].storage[w.PUBLISHED_SLOT] = value
                    result = w.run(pre, data, to=account)
                    if value == key:
                        w.assert_revert(result, pre, "Duplicate")
                        assert not result.writes
                    else:
                        w.assert_core(result, pre, account, allowed_slots=(w.PUBLISHED_SLOT,))
                        assert result.world.accounts[account].storage[w.PUBLISHED_SLOT] == key
                        assert len(result.events) == 1


def _invalid_publish_openings(cfg: w.Config) -> list[tuple[bytes, str]]:
    """Mutate independent wire fields while preserving the input for both publication states."""
    body = cfg.hash_opening()
    n = len(cfg.keys)
    epoch_at = 1 + 32 * n
    malformed = [body[:i] for i in range(len(body))]
    rng = Random(int.from_bytes(cfg.salt))
    malformed.extend(body + rng.randbytes(size) for size in (1, 31, 32, 33, 57))
    malformed.append(body + bytes(32))
    malformed.extend(bytes([i]) + body[1:] for i in range(256) if i != n)
    bad_epoch = 0 if cfg.pq_epoch else 1
    malformed.append(body[:epoch_at] + bad_epoch.to_bytes(4, "big") + body[epoch_at + 4 :])

    wrong = [replace(cfg, salt=w.word(999)).hash_opening(), w.Config(salt=w.word(77)).hash_opening()]
    for offset, words in ((1, cfg.slot_hashes), (epoch_at + 4, cfg.key_ids)):
        for first, second in combinations(range(len(words)), 2):
            if words[first] == words[second]:
                continue
            swapped = list(words)
            swapped[first], swapped[second] = swapped[second], swapped[first]
            variants = [swapped]
            for source, dest in ((first, second), (second, first)):
                duplicate = list(words)
                duplicate[dest] = words[source]
                if offset == 1 or any(word != w.ZERO for word in duplicate):
                    variants.append(duplicate)
            wrong.extend(body[:offset] + b"".join(v) + body[offset + 32 * len(words) :] for v in variants)
    return [(data, "BadEncoding") for data in malformed] + [(data, "BadConfig") for data in wrong]


@pytest.mark.parametrize("n", [3, 4])
@pytest.mark.parametrize("mask", range(16))
def test_PUBLISH_grammar_and_commitment_before_duplicate(n: int, mask: int) -> None:
    keys = tuple(w.Key(3, i + 1) for i in range(n))
    ids = tuple(w.word(i + 1) if mask & (1 << i) else w.ZERO for i in range(4))
    selector = w.sel("publishConfig")
    ctx = w.context()
    for epoch in (1, 0xFFFFFFFE, 0xFFFFFFFF) if mask else (0,):
        cfg = w.Config(keys=keys, key_ids=ids, pq_epoch=epoch)
        account = cfg.address
        before = _world(cfg)
        first = w.run(before, selector + cfg.hash_opening())
        assert first.status == "success"
        invalid = _invalid_publish_openings(cfg)
        for pre in (before, first.world):
            for body, expected in invalid:
                with pytest.raises(GlauxError) as caught:
                    machine.check_publish(pre, ctx, account, selector + body, 0, w.ORIGIN)
                assert caught.value.code.solidity_name == expected
            # Isolate the full-root check from the commitment check.
            pre.accounts[account].storage[w.ROOT_SLOT] ^= 1
            _bad(pre, selector + cfg.hash_opening(), "BadConfig")
            _state(pre, account, 0)
            _bad(pre, selector + cfg.hash_opening() + b"\x00", "BadState")


@pytest.mark.parametrize("earlier", [1, 2])
def test_PUBLISH_adjacent_firstWins(earlier: int) -> None:
    """Publication checks state before grammar and grammar before commitment."""
    cfg = w.Config()
    pre = _world(cfg, anchored=earlier != 1)
    data = w.sel("publishConfig") + cfg.hash_opening()[:-1] + b"\xff\x00"
    _bad(pre, data, "BadState" if earlier == 1 else "BadEncoding")


@pytest.mark.parametrize("step", [1, 2, 3, 4, 5])
def test_EXEC4337_1_2_3_4_5_failure(step: int) -> None:
    """Execution checks sender, state, complete input, counter, then commitment."""
    cfg = w.Config()
    pre = _world(cfg)
    data = w.exec4337(cfg)
    sender = w.ORIGIN if step == 1 else w.EP
    if step == 2:
        _state(pre, cfg.address, b.anchored_state(cfg, w.LOCK))
    elif step == 3:
        data += b"\x00"
    elif step == 4:
        data = w.exec4337(cfg, update_nonce=1)
    elif step == 5:
        data = data[:4] + w.word(7) + data[36:]
    _bad(pre, data, {1: "BadState", 2: "BadState", 3: "BadEncoding", 4: "BadConfig", 5: "BadConfig"}[step], sender)


@pytest.mark.parametrize("earlier", [2, 3])
def test_EXEC4337_adjacent_differentErrors_firstWins(earlier: int) -> None:
    """Invalid state precedes malformed calldata, which precedes stale counters."""
    cfg = w.Config()
    pre = _world(cfg, w.LOCK if earlier == 2 else 0)
    data = w.exec4337(cfg, update_nonce=1) + b"\x00"
    _bad(pre, data, "BadState" if earlier == 2 else "BadEncoding", w.EP)


def test_EXEC4337_6_success_nestedSpend_keepsNewNonce() -> None:
    """Execution must not overwrite the state written by an authorized nested spend."""
    cfg = w.Config()
    pre = _world(cfg)
    data = w.exec4337(cfg, calls=((cfg.address, 0, w.spend(cfg)),))
    result = w.run(pre, data, sender=w.EP)
    assert result.status == "success"
    w.assert_core(result, pre, cfg.address, nonce_delta=1, allowed_slots=(w.STATE_SLOT,))
    st = b.anchored_state(cfg, 1)
    assert [(x.value, x.reverted) for x in result.writes] == [(st | w.LOCK, False), (st, False)]


@pytest.mark.parametrize(
    "name,expected",
    [
        ("spend", "BadState"),
        ("config", "BadState"),
        ("updateAndSpend", "BadState"),
        ("publishConfig", "BadState"),
        ("initialize", "BadEncoding"),
        ("execute4337WithCallGas", "BadState"),
    ],
)
@pytest.mark.parametrize("value", [0, 17])
def test_knownCompact_valuePreservesGuardCause(name: str, expected: str, value: int) -> None:
    """Value cannot displace the ordinary state or grammar rejection with an empty revert."""
    pre = w.make_world(anchored=False)
    result = w.run(pre, w.sel(name), value=value)
    w.assert_revert(result, pre, expected)


@pytest.mark.parametrize(
    "name", ["spend", "config", "updateAndSpend", "publishConfig", "initialize", "execute4337WithCallGas"]
)
@pytest.mark.parametrize("value", [0, 17])
def test_knownCompact_valueCredited_sameSuccessfulOperation(name: str, value: int) -> None:
    """Every phase-one compact operation succeeds with value and retains its exact state effects."""
    cfg = b.config() if name == "initialize" else w.Config()
    pre = _world(cfg, anchored=name != "initialize")
    sender = w.EP if name == "execute4337WithCallGas" else w.ORIGIN
    if sender == w.EP:
        pre.accounts[sender] = replace(pre.accounts[sender], balance=100)
    nonce_delta = update_delta = 0
    slots: tuple[int, ...] = ()
    # The birth state, which INIT writes and every other operation here starts from.
    expected_state = b.anchored_state(cfg)
    if name == "spend":
        data = w.spend(cfg)
        nonce_delta, slots = 1, (w.STATE_SLOT,)
        expected_state |= 1
    elif name in ("config", "updateAndSpend"):
        block, following = w.update(cfg)
        update_delta, slots = 1, (w.STATE_SLOT,)
        expected_state = b.anchored_state(following, 1 << 40)
        if name == "config":
            data = w.sel(name) + block
        else:
            data = w.update_spend([block], w.spend(following, account=cfg.address))
            nonce_delta = 1
            expected_state |= 1
    elif name == "execute4337WithCallGas":
        data = w.exec4337(cfg)
    elif name == "initialize":
        slots = (w.STATE_SLOT, w.ROOT_SLOT)
        data = w.sel(name) + b.birth(cfg)
    else:
        slots = (w.PUBLISHED_SLOT,)
        data = w.sel(name) + cfg.hash_opening()
    result = w.run(pre, data, sender=sender, value=value)
    w.assert_core(
        result,
        pre,
        cfg.address,
        nonce_delta=nonce_delta,
        update_delta=update_delta,
        allowed_slots=slots,
        root=cfg.pq_root,
    )
    assert result.returndata == b""
    assert result.world.accounts[cfg.address].storage[w.STATE_SLOT] == expected_state
    assert result.world.accounts[cfg.address].balance == pre.accounts[cfg.address].balance + value
    assert result.world.accounts[sender].balance == pre.accounts[sender].balance - value
    assert [(f.kind, f.sender, f.to, f.value, f.input) for f in result.frames] == [
        ("CALL", sender, cfg.address, value, data)
    ]


@pytest.mark.parametrize(
    "entry", ["isValidSignature", "supportsInterface", "tokensReceived", "state", "module", "initHash", "pqRoot"]
)
def test_viewAndPure_withValue_emptyRevert(entry: str) -> None:
    """Every member of the closed view/pure list rejects value without state or log effects."""
    if entry == "isValidSignature":
        data = w.message_call(w.ZERO, b"")
    elif entry == "supportsInterface":
        data = w.abi_call("supportsInterface(bytes4)", ["bytes4"], [bytes.fromhex("01ffc9a7")])
    elif entry == "tokensReceived":
        data = w.abi_call(
            "tokensReceived(address,address,address,uint256,bytes,bytes)",
            ["address", "address", "address", "uint256", "bytes", "bytes"],
            [w.ORIGIN, w.ORIGIN, w.Config().address, 1, b"", b""],
        )
    else:
        data = w.abi_call(entry + "()", [], [])
    pre = _world()
    result = w.run(pre, data, value=1)
    assert result.status == "revert" and result.returndata == b""
    assert not result.writes and not result.events
    w.assert_rollback(result, pre)


@pytest.mark.parametrize("kind", [1, 2, 3, 4])
@pytest.mark.parametrize("op,index", [(1, 2), (2, 3)])
@pytest.mark.parametrize("via_execution", [False, True])
def test_V15_CONFIG_12_possession_forAnotherDigest_isBadAuth(
    kind: int,
    op: int,
    index: int,
    via_execution: bool,
) -> None:
    """A valid candidate signature on another update digest cannot prove possession for this update."""
    cfg = w.Config()
    candidate = w.Key(kind, 9)
    block, _ = w.update(cfg, op=op, index=index, new_key=candidate)
    other_digest = w.digest(
        w.CONFIG_TYPE,
        cfg.address,
        ["uint16", "uint8", "uint8", "bytes32", "bytes32"],
        [2, op, index, candidate.slot_hash, w.word(22)],
    )
    other_signature = candidate.sign(other_digest, cfg.address)
    malformed = block[: -len(other_signature)] + other_signature
    pre = _world(cfg)
    data = w.sel("config") + malformed
    if via_execution:
        data = w.exec4337(cfg, calls=((cfg.address, 0, data),))
    _bad(pre, data, "BadAuth", w.EP if via_execution else w.ORIGIN)


@pytest.mark.parametrize("kind,candidate_kind", [(1, 1), (2, 2), (3, 3), (4, 4), (1, 2), (2, 1), (3, 4), (4, 3)])
@pytest.mark.parametrize("via_execution", [False, True])
def test_V15_CONFIG_candidate_matchesOnlyReplacedSlot_allowed(
    kind: int, candidate_kind: int, via_execution: bool
) -> None:
    """Keeping the replaced slot's material is allowed under either kind."""
    cfg = w.Config(keys=tuple(w.Key(kind, i) for i in (1, 2, 3)))
    pre = _world(cfg)
    block, following = w.update(cfg, new_key=replace(cfg.keys[2], kind=candidate_kind))
    data = w.sel("config") + block
    if via_execution:
        data = w.exec4337(cfg, calls=((cfg.address, 0, data),))
    result = w.run(pre, data, sender=w.EP if via_execution else w.ORIGIN)
    w.assert_core(result, pre, cfg.address, update_delta=1, allowed_slots=(w.STATE_SLOT,))
    assert result.returndata == b""
    expected = w.ANCHORED | w.ROTATED | (1 << 40) | (int.from_bytes(following.c, "big") & ~((1 << 64) - 1))
    assert result.world.accounts[cfg.address].storage[w.STATE_SLOT] == expected


@pytest.mark.parametrize("kind,candidate_kind", [(1, 1), (2, 2), (3, 3), (4, 4), (1, 2), (2, 1), (3, 4), (4, 3)])
@pytest.mark.parametrize("op,index", [(1, 2), (2, 3)])
@pytest.mark.parametrize("via_execution", [False, True])
def test_V15_CONFIG_9_candidate_matchesOtherSlot_duplicate(
    kind: int,
    candidate_kind: int,
    op: int,
    index: int,
    via_execution: bool,
) -> None:
    """Candidate equality with another slot is rejected before the valid possession proof."""
    cfg = w.Config(keys=tuple(w.Key(kind, i) for i in (1, 2, 3)))
    pre = _world(cfg)
    block, _ = w.update(cfg, op=op, index=index, new_key=replace(cfg.keys[0], kind=candidate_kind))
    data = w.sel("config") + block
    if via_execution:
        data = w.exec4337(cfg, calls=((cfg.address, 0, data),))
    _bad(pre, data, "Duplicate", w.EP if via_execution else w.ORIGIN)


@pytest.mark.parametrize("kind", [1, 2, 3, 4])
def test_V05_SPEND_9_messageFamily_isBadAuth(kind: int) -> None:
    """Valid message signatures cannot authorize a native spend with otherwise valid transport."""
    cfg = w.Config(keys=tuple(w.Key(kind, i) for i in (1, 2, 3)))
    d = w.message_digest(cfg.address, 1, w.word(71))
    data = w.sel("spend") + w.wrapper(cfg, d) + w.calls_bytes(())
    _bad(_world(cfg), data, "BadAuth")


@pytest.mark.parametrize("kind", [1, 2, 3, 4])
def test_V05_CONFIG_11_spendFamily_isBadAuth(kind: int) -> None:
    """Spend signatures cannot replace the current quorum's configuration authorization."""
    cfg = w.Config(keys=tuple(w.Key(kind, i) for i in (1, 2, 3)))
    block, _ = w.update(cfg, new_key=w.Key(kind, 9))
    wrong = w.spend_digest(cfg.address, 1, 0, w.DEADLINE, ())
    signatures = b"".join(
        k.sign(w.vote_digest(cfg.address, wrong, i, k.slot_hash), cfg.address) for i, k in enumerate(cfg.keys[:2])
    )
    position = len(cfg.curve_opening())
    # Fixed test client fields keep each signature's encoded length unchanged.
    block = block[:position] + signatures + block[position + len(signatures) :]
    _bad(_world(cfg), w.sel("config") + block, "BadAuth")


@pytest.mark.parametrize("state", [0, w.ANCHORED, w.ANCHORED | w.LOCK])
@pytest.mark.parametrize("hook", ["721", "1155", "batch", "777"])
def test_HOOKS_S13_stateIndependent_exactReturn_noWrites(state: int, hook: str) -> None:
    """Every receiver hook has identical output before anchor and during LOCK."""
    cfg = w.Config()
    pre = w.make_world(cfg, state=state)
    if hook == "721":
        signature = "onERC721Received(address,address,uint256,bytes)"
        types, values = ["address", "address", "uint256", "bytes"], [w.ORIGIN, w.RECIPIENT, 1, b"a"]
        expected = bytes.fromhex("150b7a02") + bytes(28)
    elif hook == "1155":
        signature = "onERC1155Received(address,address,uint256,uint256,bytes)"
        types = ["address", "address", "uint256", "uint256", "bytes"]
        values = [w.ORIGIN, w.RECIPIENT, 1, 2, b"b"]
        expected = bytes.fromhex("f23a6e61") + bytes(28)
    elif hook == "batch":
        signature = "onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)"
        types = ["address", "address", "uint256[]", "uint256[]", "bytes"]
        values = [w.ORIGIN, w.RECIPIENT, [1, 2], [3, 4], b"c"]
        expected = bytes.fromhex("bc197c81") + bytes(28)
    else:
        signature = "tokensReceived(address,address,address,uint256,bytes,bytes)"
        types = ["address", "address", "address", "uint256", "bytes", "bytes"]
        values = [w.ORIGIN, w.RECIPIENT, cfg.address, 5, b"d", b"e"]
        expected = b""
    result = w.run(pre, w.abi_call(signature, types, values))
    w.assert_core(result, pre, cfg.address)
    assert result.returndata == expected
    assert not result.writes and not result.events
    assert result.world.accounts[cfg.address] == pre.accounts[cfg.address]
    assert len(result.frames) == 1


@pytest.mark.parametrize(
    "identifier,supported",
    [
        ("01ffc9a7", True),
        ("150b7a02", True),
        ("4e2312e0", True),
        ("0023de29", False),
        ("ffffffff", False),
        ("00000000", False),
    ],
)
def test_HOOKS_supportsInterface_exactClosedSet(identifier: str, supported: bool) -> None:
    """Only the three advertised interfaces are recognized, including under LOCK."""
    cfg = w.Config()
    pre = w.make_world(cfg, state=w.ANCHORED | w.LOCK)
    data = w.abi_call("supportsInterface(bytes4)", ["bytes4"], [bytes.fromhex(identifier)])
    result = w.run(pre, data)
    w.assert_core(result, pre, cfg.address)
    assert result.returndata == encode(["bool"], [supported])
    assert not result.writes and not result.events


@pytest.mark.parametrize("state", [0, w.ANCHORED, w.ANCHORED | w.LOCK | w.MODE_PQ])
@pytest.mark.parametrize("value", [0, 19])
def test_emptyReceive_noDelegate_noWrites(state: int, value: int) -> None:
    """The clone receives independently of its authority state without delegation."""
    cfg = w.Config()
    pre = w.make_world(cfg, state=state)
    result = w.run(pre, b"", value=value)
    w.assert_core(result, pre, cfg.address)
    assert result.returndata == b""
    assert not result.events and not result.writes
    assert [(f.kind, f.to, f.value) for f in result.frames] == [("CALL", cfg.address, value)]
    assert result.world.accounts[cfg.address].balance == pre.accounts[cfg.address].balance + value
    assert result.world.accounts[w.ORIGIN].balance == pre.accounts[w.ORIGIN].balance - value


@pytest.mark.parametrize("view", ["state", "module", "initHash", "pqRoot"])
def test_accountViews_exactStoredValues_noWrites(view: str) -> None:
    """Views expose the entire reserve and packed module fields without hidden mutation."""
    cfg = w.Config(key_ids=(w.word(1), w.word(2), w.ZERO, w.ZERO), pq_epoch=9)
    pre = _world(cfg)
    storage = pre.accounts[cfg.address].storage
    storage[w.MODULE_SLOT] = int.from_bytes(w.MODULE, "big") | (17 << 160)
    storage[w.MODULE_HASH_SLOT] = int.from_bytes(pre.accounts[w.MODULE].code_hash, "big")
    expected = {
        "state": w.word(b.anchored_state(cfg)),
        "initHash": keccak(w.clone_init_code()),
        "pqRoot": cfg.pq_root,
        "module": encode(["address", "uint32", "bytes32"], [w.MODULE, 17, pre.accounts[w.MODULE].code_hash]),
    }
    result = w.run(pre, w.abi_call(view + "()", [], []))
    w.assert_core(result, pre, cfg.address)
    assert result.returndata == expected[view]
    assert not result.writes and not result.events


@pytest.mark.parametrize(
    "data",
    [
        w.abi_call("supportsInterface(bytes4)", ["bytes4"], [bytes.fromhex("01ffc9a7")])[:-1],
        w.abi_call("isValidSignature(bytes32,bytes)", ["bytes32", "bytes"], [w.ZERO, b"x"])[:-1],
    ],
)
def test_malformed_outerABI_isModelError(data: bytes) -> None:
    """Malformed outer ABI is outside the model, distinct from a wrapper signature failure."""
    with pytest.raises(OracleModelError):
        w.run(_world(), data)


def _pq_log(signature: str, types: list[str], values: list[Any]) -> tuple[tuple[bytes, ...], bytes]:
    return (keccak(text=signature),), encode(types, values)


def _cert_case(signer: w.PqSigner, mode: bool, defect: str) -> tuple[Any, bytes, str]:
    cfg = w.pq_config(signer)
    ids = (cfg.key_ids[0], cfg.key_ids[1], w.ZERO, w.ZERO)
    block, _ = w.pq_cert_block(cfg, ids, signer, mode_pq=mode)
    opening_size = 132 if mode else len(cfg.hash_opening())
    pair_start = opening_size + 128
    # A curve-mode certificate opens the commitment, which only a ROTATED state carries.
    rotated = w.pq_state(cfg, mode_pq=mode, rotated=True)
    pre = w.make_world(cfg, state=rotated)
    data = w.pq_certs([block])
    expected = "BadEncoding"
    if defect in ("1_anchor", "1_lock", "1_upgraded"):
        pre.accounts[cfg.address].storage[w.STATE_SLOT] = {
            "1_anchor": w.MODE_PQ if mode else 0,
            "1_lock": rotated | w.LOCK,
            "1_upgraded": rotated | w.UPGRADED,
        }[defect]
        expected = "NoModule" if defect == "1_upgraded" else "BadState"
    elif defect == "2_missing":
        data = data[:4]
    elif defect in ("2_zero", "2_five"):
        data = data[:4] + bytes([0 if defect == "2_zero" else 5]) + data[5:]
    elif defect == "3a_grammar":
        offset = 5 if mode else 5 + 1 + 32 * len(cfg.keys)
        data = data[:offset] + bytes(4) + data[offset + 4 :]
    elif defect == "3a_commitment":
        assert not mode
        offset = 5 + opening_size - 1
        data = data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1 :]
        expected = "BadConfig"
    elif defect == "3a_unrotated":
        assert not mode
        # The exact opening of the configuration: without ROTATED the state opens no commitment.
        pre.accounts[cfg.address].storage[w.STATE_SLOT] = rotated & ~w.ROTATED
        expected = "BadConfig"
    elif defect == "3b_root":
        pre.accounts[cfg.address].storage[w.ROOT_SLOT] ^= 1
        expected = "BadConfig"
    elif defect == "3b_zero":
        empty = w.Config()
        pre = w.make_world(empty, state=w.pq_state(empty, mode_pq=mode, rotated=True))
        opening = w.pq_opening(empty) if mode else empty.hash_opening()
        data = w.pq_certs([opening + b"".join(ids) + block[pair_start:]])
        expected = "BadConfig"
    elif defect == "3c_short":
        data = data[: 5 + opening_size + 127]
    elif defect in ("3c_single", "3c_duplicate"):
        bad_ids = (ids[0], w.ZERO, w.ZERO, w.ZERO) if defect == "3c_single" else (ids[0], ids[0], w.ZERO, w.ZERO)
        data = data[: 5 + opening_size] + b"".join(bad_ids) + data[5 + pair_start :]
        expected = "BadConfig"
    elif defect == "3d_overflow":
        exhausted = replace(cfg, pq_epoch=w.MAX_PQ_EPOCH)
        pre = w.make_world(exhausted, state=w.pq_state(exhausted, mode_pq=mode, rotated=True))
        opening = w.pq_opening(exhausted) if mode else exhausted.hash_opening()
        # The next uint32 epoch is unrepresentable; the guard precedes the digest/signatures.
        data = w.pq_certs([opening + b"".join(ids) + block[pair_start:]])
        expected = "Overflow"
    elif defect == "3e_index":
        at = 5 + pair_start
        data = data[:at] + b"\x04" + data[at + 1 :]
    elif defect == "3e_short":
        data = data[:-1]
    elif defect == "3e_auth":
        data = data[:-1] + bytes([data[-1] ^ 1])
        expected = "BadAuth"
    elif defect == "4_trailing":
        data += b"\x00"
    else:
        raise ValueError(defect)
    return pre, data, expected


@pytest.mark.parametrize("mode", [False, True])
def test_PQCERT_2_badEncoding_zeroCertificates_noTail(mode: bool) -> None:
    """An empty certificate list cannot hide behind an end-offset or certificate failure."""
    cfg = w.Config(key_ids=(w.word(1), w.word(2), w.ZERO, w.ZERO), pq_epoch=1)
    pre = w.make_world(cfg, state=w.pq_state(cfg, mode_pq=mode, rotated=True))
    data = w.pq_certs(())
    assert data == w.sel("pqCert") + b"\x00"
    result = _bad(pre, data, "BadEncoding")
    assert not result.writes and not result.events


@pytest.mark.parametrize("mode,rotated", [(False, True), (True, False), (True, True)])
@pytest.mark.parametrize("value", [0, 17])
def test_PQCERT_5_success_exactModeDependentWrites(
    pq_signer: w.PqSigner,
    mode: bool,
    rotated: bool,
    value: int,
) -> None:
    """Only curve-mode certificates maintain commitmentHigh; both preserve every counter.

    A curve-mode certificate opens the commitment of a ROTATED state; MODE_PQ never reads the curve word.
    """
    cfg = w.pq_config(pq_signer)
    initial = w.pq_state(cfg, mode_pq=mode, rotated=rotated, nonce=7, update_nonce=9)
    pre = w.make_world(cfg, state=initial)
    block, following = w.pq_cert_block(cfg, cfg.key_ids, pq_signer, mode_pq=mode)
    result = w.run(pre, w.pq_certs([block]), value=value)
    expected = initial if mode else w.pq_state(following, rotated=True, nonce=7, update_nonce=9)
    slots = (w.ROOT_SLOT,) if mode else (w.STATE_SLOT, w.ROOT_SLOT)
    w.assert_pq(result, pre, cfg.address, expected, following.pq_root, slots)
    w.assert_curve_commitment(result, following, cfg.address)
    assert result.returndata == b""
    assert [(e.topics, e.data) for e in result.events] == [
        _pq_log("PqChanged(uint32,bytes32[4])", ["uint32", "bytes32[4]"], [2, cfg.key_ids])
    ]
    assert result.world.accounts[cfg.address].balance == pre.accounts[cfg.address].balance + value
    assert result.world.accounts[w.ORIGIN].balance == pre.accounts[w.ORIGIN].balance - value
    assert result.world.accounts[w.TOKEN].fixture == pre.accounts[w.TOKEN].fixture


@pytest.mark.parametrize("mode", [False, True])
@pytest.mark.parametrize(
    "case",
    [
        "1_anchor",
        "1_lock",
        "1_upgraded",
        "2_missing",
        "2_zero",
        "2_five",
        "3a_grammar",
        "3b_root",
        "3b_zero",
        "3c_short",
        "3c_single",
        "3c_duplicate",
        "3d_overflow",
        "3e_index",
        "3e_short",
        "3e_auth",
        "4_trailing",
    ],
)
def test_PQCERT_1_2_3a_3b_3c_3d_3e_4_exactCause(pq_signer: w.PqSigner, mode: bool, case: str) -> None:
    """Every certificate guard fails at its stated position with earlier guards satisfied."""
    pre, data, expected = _cert_case(pq_signer, mode, case)
    _bad(pre, data, expected)


@pytest.mark.parametrize("case", ["3a_commitment", "3a_unrotated"])
def test_PQCERT_3a_badConfig_curveCommitmentMismatch(pq_signer: w.PqSigner, case: str) -> None:
    """A curve-mode certificate still requires the current curve transport commitment, in a ROTATED state."""
    pre, data, expected = _cert_case(pq_signer, False, case)
    _bad(pre, data, expected)


@pytest.mark.parametrize("mode", [False, True])
@pytest.mark.parametrize("count", [2, 4])
def test_PQCERT_3_5_multipleCertificates_stageRootThenCommitOnce(
    pq_signer: w.PqSigner,
    mode: bool,
    count: int,
) -> None:
    """Later certificates see their predecessor root; storage is committed only after the final block."""
    cfg = w.pq_config(pq_signer)
    current, blocks = cfg, []
    for _ in range(count):
        block, current = w.pq_cert_block(current, cfg.key_ids, pq_signer, account=cfg.address, mode_pq=mode)
        blocks.append(block)
    initial = w.pq_state(cfg, mode_pq=mode, rotated=True, nonce=7, update_nonce=9)
    pre = w.make_world(cfg, state=initial)
    result = w.run(pre, w.pq_certs(blocks))
    expected = initial if mode else w.pq_state(current, rotated=True, nonce=7, update_nonce=9)
    slots = (w.ROOT_SLOT,) if mode else (w.STATE_SLOT, w.ROOT_SLOT)
    w.assert_pq(result, pre, cfg.address, expected, current.pq_root, slots)
    w.assert_curve_commitment(result, current, cfg.address)
    assert len(result.writes) == len(slots)
    assert [(e.topics, e.data) for e in result.events] == [
        _pq_log("PqChanged(uint32,bytes32[4])", ["uint32", "bytes32[4]"], [epoch, cfg.key_ids])
        for epoch in range(2, count + 2)
    ]
    rejected = w.run(pre, w.pq_certs(blocks[:-1] + [blocks[-1][:-1] + bytes([blocks[-1][-1] ^ 1])]))
    w.assert_revert(rejected, pre, "BadAuth")


@pytest.mark.parametrize("mode", [False, True])
@pytest.mark.parametrize(
    "earlier,later",
    [
        ("1_lock", "2_zero"),
        ("2_zero", "3b_root"),
        ("3a_grammar", "3b_root"),
        ("3b_root", "3c_short"),
        ("3c_single", "3d_overflow"),
        ("3d_overflow", "3e_index"),
        ("3e_auth", "4_trailing"),
    ],
)
def test_PQCERT_adjacent_errorPrecedence(pq_signer: w.PqSigner, mode: bool, earlier: str, later: str) -> None:
    """The earlier failure wins even when the following stage independently fails."""
    pre, data, expected = _cert_case(pq_signer, mode, earlier)
    account = next(a for a, e in pre.accounts.items() if e.kind == "glaux_account")
    opening_size = 132 if mode else 261
    if later == "2_zero":
        data = data[:4] + b"\x00" + data[5:]
    elif later == "3b_root":
        pre.accounts[account].storage[w.ROOT_SLOT] ^= 1
    elif later == "3c_short":
        data = data[: 5 + opening_size + 127]
    elif later == "3d_overflow":
        pre, data, _ = _cert_case(pq_signer, mode, "3d_overflow")
        ids = w.pq_config(pq_signer).key_ids
        start = 5 + opening_size
        data = data[:start] + ids[0] + bytes(96) + data[start + 128 :]
    elif later == "3e_index":
        start = 5 + opening_size + 128
        data = data[:start] + b"\x04" + data[start + 1 :]
    else:
        data += b"\x00"
    _bad(pre, data, expected)


def _migration_chain(signer: w.PqSigner, count: int) -> tuple[w.Config, w.Config, list[bytes]]:
    initial = w.pq_config(signer)
    current = initial
    blocks = []
    for _ in range(count):
        block, current = w.pq_cert_block(current, current.key_ids, signer, account=initial.address, mode_pq=True)
        blocks.append(block)
    return initial, current, blocks


@pytest.mark.parametrize("count", range(5))
@pytest.mark.parametrize("rotated", [False, True])
@pytest.mark.parametrize("install", [False, True])
def test_MIGRA_8_success_zeroToFourCertificates(
    pq_signer: w.PqSigner,
    count: int,
    rotated: bool,
    install: bool,
) -> None:
    """Migration stages every certificate, preserves the curve word and installs the exact module pair."""
    cfg, current, blocks = _migration_chain(pq_signer, count)
    state = w.pq_state(cfg, rotated=rotated, nonce=7, update_nonce=9)
    pre = w.make_world(cfg, state=state)
    module = w.MODULE if install else w.ZERO_ADDRESS
    module_hash = pre.accounts[w.MODULE].code_hash if install else w.ZERO
    data = w.pq_migra(
        current, pq_signer, account=cfg.address, certificates=blocks, module=module, module_hash=module_hash
    )
    result = w.run(pre, data, value=17)
    slots = (w.STATE_SLOT, w.MODULE_SLOT, w.MODULE_HASH_SLOT, w.INIT_POLICY_SLOT) + ((w.ROOT_SLOT,) if count else ())
    w.assert_pq(result, pre, cfg.address, state | w.MODE_PQ, current.pq_root, slots)
    stored = result.world.accounts[cfg.address].storage
    assert stored[w.MODULE_SLOT] == (int.from_bytes(module, "big") | (1 << 160) if install else 0)
    assert stored[w.MODULE_HASH_SLOT] == int.from_bytes(module_hash, "big")
    expected_logs = [
        _pq_log("PqChanged(uint32,bytes32[4])", ["uint32", "bytes32[4]"], [epoch, cfg.key_ids])
        for epoch in range(2, count + 2)
    ]
    expected_logs.append(
        _pq_log("Migrated(address,bytes32,bytes32)", ["address", "bytes32", "bytes32"], [module, module_hash, w.ZERO])
    )
    assert [(e.topics, e.data) for e in result.events] == expected_logs
    assert result.returndata == b""
    assert result.world.accounts[cfg.address].balance == pre.accounts[cfg.address].balance + 17
    assert result.world.accounts[w.ORIGIN].balance == pre.accounts[w.ORIGIN].balance - 17
    assert result.world.accounts[w.TOKEN].fixture == pre.accounts[w.TOKEN].fixture


def test_migration_bumps_existing_module_epoch_or_reverts_on_overflow(pq_signer: w.PqSigner) -> None:
    cfg = w.pq_config(pq_signer)
    pre = _world(cfg)
    migration = w.pq_migra(cfg, pq_signer)
    maximum = (1 << 32) - 1
    pre.accounts[cfg.address].storage[w.MODULE_SLOT] = (maximum - 1) << 160
    result = w.run(pre, migration)
    assert result.status == "success"
    assert result.world.accounts[cfg.address].storage[w.MODULE_SLOT] == maximum << 160
    pre.accounts[cfg.address].storage[w.MODULE_SLOT] = maximum << 160
    _bad(pre, migration, "Overflow")


def _migra_case(signer: w.PqSigner, defect: str) -> tuple[Any, bytes, str]:
    cfg = w.pq_config(signer)
    pre = _world(cfg)
    data = w.pq_migra(cfg, signer)
    expected = "BadEncoding"
    if defect in ("1_anchor", "1_lock", "1_mode", "1_upgraded"):
        pre.accounts[cfg.address].storage[w.STATE_SLOT] = {
            "1_anchor": 0,
            "1_lock": b.anchored_state(cfg, w.LOCK),
            "1_mode": b.anchored_state(cfg, w.MODE_PQ),
            "1_upgraded": b.anchored_state(cfg, w.UPGRADED),
        }[defect]
        expected = "NoModule" if defect == "1_upgraded" else "BadState"
    elif defect == "2_missing":
        data = data[:4]
    elif defect == "2_five":
        data = data[:4] + b"\x05" + data[5:]
    elif defect.startswith("3_"):
        mapping = {
            "3_grammar": "3a_grammar",
            "3_root": "3b_root",
            "3_vector": "3c_single",
            "3_overflow": "3d_overflow",
            "3_pair": "3e_index",
            "3_auth": "3e_auth",
        }
        pre, certificate, expected = _cert_case(signer, True, mapping[defect])
        account = next(a for a, e in pre.accounts.items() if e.kind == "glaux_account")
        pre.accounts[account].storage[w.STATE_SLOT] &= ~w.MODE_PQ
        data = w.sel("migra") + certificate[4:] + data[5:]
    elif defect == "4_grammar":
        data = data[:5] + bytes(4) + data[9:]
    elif defect == "4_root":
        pre.accounts[cfg.address].storage[w.ROOT_SLOT] ^= 1
        expected = "BadConfig"
    elif defect == "4_zero":
        empty = w.Config()
        pre = _world(empty)
        data = data[:5] + w.pq_opening(empty) + data[137:]
        expected = "BadConfig"
    elif defect == "5_module":
        data = data[: 137 + 19]
    elif defect == "5_hash":
        data = data[: 137 + 20 + 31]
    elif defect == "5_pair":
        data = data[:221] + b"\x04" + data[222:]
    elif defect == "5_short":
        data = data[:-1]
    elif defect == "5_trailing":
        data += b"\x00"
    elif defect in ("6_zero_module", "6_zero_hash", "6_empty_hash"):
        module, h = {
            "6_zero_module": (w.ZERO_ADDRESS, w.word(1)),
            "6_zero_hash": (w.MODULE, w.ZERO),
            "6_empty_hash": (w.MODULE, keccak(b"")),
        }[defect]
        data = w.pq_migra(cfg, signer, module=module, module_hash=h)
        expected = "BadConfig"
    elif defect == "7_auth":
        data = data[:-1] + bytes([data[-1] ^ 1])
        expected = "BadAuth"
    else:
        raise ValueError(defect)
    return pre, data, expected


@pytest.mark.parametrize(
    "case",
    [
        "1_anchor",
        "1_lock",
        "1_mode",
        "1_upgraded",
        "2_missing",
        "2_five",
        "3_grammar",
        "3_root",
        "3_vector",
        "3_overflow",
        "3_pair",
        "3_auth",
        "4_grammar",
        "4_root",
        "4_zero",
        "5_module",
        "5_hash",
        "5_pair",
        "5_short",
        "5_trailing",
        "6_zero_module",
        "6_zero_hash",
        "6_empty_hash",
        "7_auth",
    ],
)
def test_MIGRA_1_2_3_4_5_6_7_exactCause(pq_signer: w.PqSigner, case: str) -> None:
    """Migration rejects each guard with full rollback including any staged certificate."""
    pre, data, expected = _migra_case(pq_signer, case)
    _bad(pre, data, expected)


@pytest.mark.parametrize(
    "earlier,later",
    [
        ("1_lock", "2_five"),
        ("2_five", "4_root"),
        ("4_root", "5_pair"),
        ("5_trailing", "6_zero_module"),
        ("6_zero_module", "7_auth"),
    ],
)
def test_MIGRA_adjacent_errorPrecedence(pq_signer: w.PqSigner, earlier: str, later: str) -> None:
    """Migration's first failing check cannot be displaced by a later error family."""
    pre, data, expected = _migra_case(pq_signer, earlier)
    cfg = w.pq_config(pq_signer)
    if later == "2_five":
        data = data[:4] + b"\x05" + data[5:]
    elif later == "4_root":
        pre.accounts[cfg.address].storage[w.ROOT_SLOT] ^= 1
    elif later == "5_pair":
        data = data[:221] + b"\x04" + data[222:]
    elif later == "6_zero_module":
        data = data[:157] + w.word(1) + data[189:]
    else:
        data = data[:-1] + bytes([data[-1] ^ 1])
    _bad(pre, data, expected)


def test_V13_MIGRA_7_wrongRootDigest_isBadAuth(pq_signer: w.PqSigner) -> None:
    """A real signature over a different root fails after the current opening passed its anchor check."""
    cfg = w.pq_config(pq_signer)
    pre = _world(cfg)
    wrong = w.digest(w.MIGRA_TYPE, cfg.address, ["bytes32", "address", "bytes32", "bytes32"],
                     [w.word(77), w.ZERO_ADDRESS, w.ZERO, w.ZERO])
    data = w.pq_migra(cfg, pq_signer)
    data = data[:-15778] + pq_signer.pair(wrong)
    _bad(pre, data, "BadAuth")


@pytest.mark.parametrize("count", [1, 4])
def test_MIGRA_7_badAuth_rollsBackAllStagedCertificates(pq_signer: w.PqSigner, count: int) -> None:
    """An invalid final migration signature undoes every valid certificate in its prefix."""
    cfg, current, blocks = _migration_chain(pq_signer, count)
    pre = _world(cfg)
    data = w.pq_migra(current, pq_signer, account=cfg.address, certificates=blocks)
    data = data[:-1] + bytes([data[-1] ^ 1])
    _bad(pre, data, "BadAuth")


@pytest.mark.parametrize("value", [0, 17])
def test_PQSPEND_7_success_exactStateLogsAndCalls(pq_signer: w.PqSigner, value: int) -> None:
    """PQ spend consumes the shared native nonce and writes LOCK only around its calls."""
    cfg = w.pq_config(pq_signer)
    state = w.pq_state(cfg, mode_pq=True, rotated=True, nonce=7, update_nonce=9)
    pre = w.make_world(cfg, state=state)
    calls = ((w.RECIPIENT, 3, b""),)
    data = w.pq_spend(cfg, pq_signer, nonce=7, calls=calls)
    result = w.run(pre, data, value=value)
    w.assert_pq(result, pre, cfg.address, state + 1, cfg.pq_root, (w.STATE_SLOT,))
    assert result.returndata == b""
    assert [(x.slot, x.value, x.reverted) for x in result.writes] == [
        (w.STATE_SLOT, (state + 1) | w.LOCK, False),
        (w.STATE_SLOT, state + 1, False),
    ]
    d = w.pq_spend_digest(cfg, cfg.address, nonce=7, calls=calls)
    assert [(e.address, e.topics, e.data) for e in result.events] == [(cfg.address, (d,), b"")]
    assert result.world.accounts[cfg.address].balance == pre.accounts[cfg.address].balance + value - 3
    assert result.world.accounts[w.ORIGIN].balance == pre.accounts[w.ORIGIN].balance - value
    assert result.world.accounts[w.RECIPIENT].balance == 3
    assert [(f.sender, f.to, f.value, f.input) for f in result.frames] == [
        (w.ORIGIN, cfg.address, value, data),
        (cfg.address, w.RECIPIENT, 3, b""),
    ]


def _pqspend_case(signer: w.PqSigner, defect: str) -> tuple[Any, bytes, str]:
    cfg = w.pq_config(signer)
    nonce = w.MAX_NONCE if defect == "5_overflow" else 0
    until = 0 if defect == "3_zero" else 999 if defect == "3_expired" else w.DEADLINE
    pre = w.make_world(cfg, state=w.pq_state(cfg, mode_pq=True, nonce=nonce))
    data = w.pq_spend(cfg, signer, nonce=nonce, valid_until=until)
    expected = "BadEncoding"
    if defect in ("1_anchor", "1_mode", "1_lock", "1_upgraded"):
        pre.accounts[cfg.address].storage[w.STATE_SLOT] = {
            "1_anchor": w.MODE_PQ,
            "1_mode": w.ANCHORED,
            "1_lock": w.ANCHORED | w.MODE_PQ | w.LOCK,
            "1_upgraded": w.ANCHORED | w.MODE_PQ | w.UPGRADED,
        }[defect]
        expected = "NoModule" if defect == "1_upgraded" else "BadState"
    elif defect == "2_until":
        data = data[:8]
    elif defect == "2_epoch":
        data = data[:9] + bytes(4) + data[13:]
    elif defect == "2_pair":
        data = data[:141] + b"\x04" + data[142:]
    elif defect == "2_calls":
        data = data[:-1] + b"\x01"
    elif defect == "2_trailing":
        data += b"\x00"
    elif defect in ("3_zero", "3_expired"):
        expected = "Expired"
    elif defect == "4_root":
        pre.accounts[cfg.address].storage[w.ROOT_SLOT] ^= 1
        expected = "BadConfig"
    elif defect == "4_zero":
        empty = w.Config()
        pre = w.make_world(empty, state=w.pq_state(empty, mode_pq=True))
        data = data[:9] + w.pq_opening(empty) + data[141:]
        expected = "BadConfig"
    elif defect == "5_overflow":
        expected = "Overflow"
    elif defect == "6_auth":
        data = data[:-2] + bytes([data[-2] ^ 1]) + data[-1:]
        expected = "BadAuth"
    else:
        raise ValueError(defect)
    return pre, data, expected


@pytest.mark.parametrize(
    "case",
    [
        "1_anchor",
        "1_mode",
        "1_lock",
        "1_upgraded",
        "2_until",
        "2_epoch",
        "2_pair",
        "2_calls",
        "2_trailing",
        "3_zero",
        "3_expired",
        "4_root",
        "4_zero",
        "5_overflow",
        "6_auth",
    ],
)
def test_PQSPEND_1_2_3_4_5_6_exactCause(pq_signer: w.PqSigner, case: str) -> None:
    """A full-root PQ spend follows grammar, time, anchor, nonce, then authorization checks."""
    pre, data, expected = _pqspend_case(pq_signer, case)
    _bad(pre, data, expected)


@pytest.mark.parametrize(
    "earlier,later",
    [
        ("1_lock", "2_epoch"),
        ("2_trailing", "3_expired"),
        ("3_expired", "4_root"),
        ("4_root", "5_overflow"),
        ("5_overflow", "6_auth"),
    ],
)
def test_PQSPEND_adjacent_errorPrecedence(pq_signer: w.PqSigner, earlier: str, later: str) -> None:
    """Every adjacent pair of different spend errors reports the earlier one."""
    pre, data, expected = _pqspend_case(pq_signer, earlier)
    cfg = w.pq_config(pq_signer)
    if later == "2_epoch":
        data = data[:9] + bytes(4) + data[13:]
    elif later == "3_expired":
        data = data[:4] + (999).to_bytes(5, "big") + data[9:]
    elif later == "4_root":
        pre.accounts[cfg.address].storage[w.ROOT_SLOT] ^= 1
    elif later == "5_overflow":
        pre.accounts[cfg.address].storage[w.STATE_SLOT] |= w.MAX_NONCE
    else:
        data = data[:-2] + bytes([data[-2] ^ 1]) + data[-1:]
    _bad(pre, data, expected)


@pytest.mark.parametrize("cut", range(132))
@pytest.mark.parametrize("operation", ["migra", "pqSpend", "pqCert"])
def test_PqOpening_everyByteTruncation_isBadEncoding(operation: str, cut: int) -> None:
    """Every strict prefix of the 132-byte opening is rejected before reading any signature."""
    cfg = w.Config(key_ids=(w.word(1), w.word(2), w.ZERO, w.ZERO), pq_epoch=1)
    pre = w.make_world(cfg, state=w.pq_state(cfg, mode_pq=operation != "migra"))
    prefix = w.sel(operation) + (
        w.DEADLINE.to_bytes(5, "big") if operation == "pqSpend" else b"\x00" if operation == "migra" else b"\x01"
    )
    _bad(pre, prefix + w.pq_opening(cfg)[:cut], "BadEncoding")


@pytest.mark.parametrize("operation", ["migra", "pqSpend", "pqCert"])
@pytest.mark.parametrize("epoch,ids", [(0, (1, 2, 0, 0)), (1, (0, 0, 0, 0)), (w.MAX_PQ_EPOCH, (0, 0, 0, 0))])
def test_PqOpening_epochVectorGrammar_precedesSignature(operation: str, epoch: int, ids: tuple[int, ...]) -> None:
    """Both directions of the zero-vector epoch equivalence are checked at machine entry."""
    cfg = w.Config(key_ids=(w.word(1), w.word(2), w.ZERO, w.ZERO), pq_epoch=1)
    pre = w.make_world(cfg, state=w.pq_state(cfg, mode_pq=operation != "migra"))
    opening = epoch.to_bytes(4, "big") + b"".join(w.word(i) for i in ids)
    prefix = w.sel(operation) + (
        w.DEADLINE.to_bytes(5, "big") if operation == "pqSpend" else b"\x00" if operation == "migra" else b"\x01"
    )
    _bad(pre, prefix + opening, "BadEncoding")


def test_PQSPEND_7_externalFailure_rollsBackBothCalls(pq_signer: w.PqSigner) -> None:
    """The account frame rolls back an earlier economic call when a later callee reverts."""
    cfg = w.pq_config(pq_signer)
    pre = w.make_world(cfg, state=w.pq_state(cfg, mode_pq=True))
    calls = (
        (w.TOKEN, 0, w.abi_call("approve(address,uint256)", ["address", "uint256"], [w.RECIPIENT, 31])),
        (w.REVERTER, 0, b"fail"),
    )
    result = w.run(pre, w.pq_spend(cfg, pq_signer, calls=calls), value=17)
    assert result.status == "revert" and result.returndata == b"fixture revert"
    assert result.writes and all(write.reverted for write in result.writes)
    w.assert_rollback(result, pre)


def test_V19_PQSPEND_6_digestWithoutRoot_isBadAuth(pq_signer: w.PqSigner) -> None:
    """A real signature on the former root-free spend domain cannot authorize the root-bound operation."""
    cfg = w.pq_config(pq_signer)
    pre = w.make_world(cfg, state=w.pq_state(cfg, mode_pq=True))
    wrong = w.digest(
        "GlauxPqSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)",
        cfg.address,
        ["uint256", "uint64", "uint40", "bytes32"],
        [1, 0, w.DEADLINE, w.calls_hash(())],
    )
    data = (
        w.sel("pqSpend") + w.DEADLINE.to_bytes(5, "big") + w.pq_opening(cfg) + pq_signer.pair(wrong) + w.calls_bytes(())
    )
    _bad(pre, data, "BadAuth")


def test_PQSPEND_2_PqOpening_maxEpoch_isGrammatical(pq_signer: w.PqSigner) -> None:
    """Spending at the largest reserve epoch succeeds because it increments only the native nonce."""
    cfg = w.pq_config(pq_signer, epoch=w.MAX_PQ_EPOCH)
    st = w.pq_state(cfg, mode_pq=True)
    pre = w.make_world(cfg, state=st)
    result = w.run(pre, w.pq_spend(cfg, pq_signer))
    w.assert_pq(result, pre, cfg.address, st + 1, cfg.pq_root, (w.STATE_SLOT,))
    assert result.events[0].topics == (w.pq_spend_digest(cfg, cfg.address),)


@pytest.mark.parametrize("operation", ["certificate", "migration", "spend"])
@pytest.mark.parametrize("defect", ["reversed", "same_index", "wrong_public", "signature0", "signature1"])
def test_PQ_authority_conditions_at_machine_auth(
    pq_signer: w.PqSigner,
    operation: str,
    defect: str,
) -> None:
    """Well-formed pairs with wrong authority are rejected after every state and root check."""
    cfg = w.pq_config(pq_signer)
    if operation == "certificate":
        block, _ = w.pq_cert_block(cfg, cfg.key_ids, pq_signer, mode_pq=True)
        data, offset = w.pq_certs([block]), 5 + 132 + 128
    elif operation == "migration":
        data, offset = w.pq_migra(cfg, pq_signer), 5 + 132 + 84
    else:
        data, offset = w.pq_spend(cfg, pq_signer), 4 + 5 + 132
    pre = w.make_world(cfg, state=w.pq_state(cfg, mode_pq=operation != "migration"))
    pair = data[offset : offset + 15778]
    first, second = pair[:7889], pair[7889:]
    if defect == "reversed":
        pair = second + first
    elif defect == "same_index":
        pair = first + first
    elif defect == "wrong_public":
        pair = first[:1] + pq_signer.public(2) + first[33:] + second
    else:
        at = 33 if defect == "signature0" else 7889 + 33
        pair = pair[:at] + bytes([pair[at] ^ 1]) + pair[at + 1 :]
    _bad(pre, data[:offset] + pair + data[offset + 15778 :], "BadAuth")


_PQ_FAMILIES = ("certificate", "migration", "spend", "module")


def _pq_family_case(signer: w.PqSigner, family: str) -> tuple[w.Config, bytes, bytes, int]:
    """Return the configuration, the family digest, valid calldata and the pair offset."""
    cfg = w.pq_config(signer)
    if family == "certificate":
        following = replace(cfg, pq_epoch=cfg.pq_epoch + 1)
        d = w.digest(w.PQ_CERT_TYPE, cfg.address, ["bytes32", "bytes32"], [cfg.pq_root, following.pq_root])
        block, _ = w.pq_cert_block(cfg, cfg.key_ids, signer, mode_pq=True)
        return cfg, d, w.pq_certs([block]), 5 + 132 + 128
    if family == "migration":
        d = w.digest(
            w.MIGRA_TYPE, cfg.address, ["bytes32", "address", "bytes32", "bytes32"],
            [cfg.pq_root, w.ZERO_ADDRESS, w.ZERO, w.ZERO],
        )
        return cfg, d, w.pq_migra(cfg, signer), 5 + 132 + 84
    if family == "spend":
        return cfg, w.pq_spend_digest(cfg, cfg.address), w.pq_spend(cfg, signer), 4 + 5 + 132
    d = w.digest(
        w.PQ_MODULE_TYPE,
        cfg.address,
        ["bytes32", "uint32", "address", "bytes32", "bytes32"],
        [cfg.pq_root, 1, w.MODULE, keccak(b"module"), w.ZERO],
    )
    return cfg, d, w.pq_module(cfg, signer), 4 + 132 + 84


@pytest.mark.parametrize("source,target", [(s, t) for s in _PQ_FAMILIES for t in _PQ_FAMILIES if s != t])
def test_V19_PQ_familySwap_onCurrentRoot_isBadAuth(pq_signer: w.PqSigner, source: str, target: str) -> None:
    """A genuine pair of one PQ family on the correct root never authorises another family."""
    cfg, _, data, offset = _pq_family_case(pq_signer, target)
    _, other, _, _ = _pq_family_case(pq_signer, source)
    pre = w.make_world(cfg, state=w.pq_state(cfg, mode_pq=target != "migration"))
    assert w.run(pre, data).status == "success"
    swapped = data[:offset] + pq_signer.pair(other) + data[offset + 15778 :]
    _bad(pre, swapped, "BadAuth")


@pytest.mark.parametrize("permutation", ["salts_swapped", "root_after_salts"])
def test_F16_CONFIG_5_permutedUpdateFields_isBadConfig(permutation: str) -> None:
    """Swapped salts, or the root moved after the salts, never open the current commitment."""
    cfg = w.Config(key_ids=(w.word(1), w.word(2), w.ZERO, w.ZERO), pq_epoch=1)
    pre = _world(cfg)
    block, _ = w.update(cfg)
    start = len(cfg.curve_opening()) + 128 + 2
    root, old, new = (block[start + 32 * i : start + 32 * (i + 1)] for i in range(3))
    assert w.run(pre, w.sel("config") + block).status == "success"
    moved = root + new + old if permutation == "salts_swapped" else old + new + root
    _bad(pre, w.sel("config") + block[:start] + moved + block[start + 96 :], "BadConfig")


@pytest.mark.parametrize("operation", ["spend", "pqSpend"])
def test_F13_everyOpeningByte_bitFlip_rejectsWithoutEffects(pq_signer: w.PqSigner, operation: str) -> None:
    """Every single-bit change of the opening of a valid spend fails and rolls back."""
    cfg = w.pq_config(pq_signer)
    if operation == "spend":
        block, changed = w.update(cfg)
        pre = w.run(_world(cfg), w.sel("config") + block).world
        data, size = w.spend(changed, account=cfg.address), len(changed.curve_opening())
    else:
        pre = w.make_world(cfg, state=w.pq_state(cfg, mode_pq=True))
        data, size = w.pq_spend(cfg, pq_signer), 132
    assert w.run(pre, data).status == "success"
    allowed = {w.error(name) for name in ("BadEncoding", "BadConfig", "BadAuth")}
    for position in range(9, 9 + size):
        for bit in range(8):
            mutated = data[:position] + bytes([data[position] ^ (1 << bit)]) + data[position + 1 :]
            result = w.run(pre, mutated)
            assert result.status == "revert" and result.returndata in allowed, (position, bit)
            w.assert_rollback(result, pre)


@pytest.mark.parametrize("mode", [False, True])
def test_PQCERT_3b_repeatedCertificate_inOneBatch_isBadConfig(pq_signer: w.PqSigner, mode: bool) -> None:
    """The second opening is compared with the staged root, never with the stored root."""
    cfg = w.pq_config(pq_signer)
    block, _ = w.pq_cert_block(cfg, cfg.key_ids, pq_signer, mode_pq=mode)
    pre = w.make_world(cfg, state=w.pq_state(cfg, mode_pq=mode, rotated=True))
    assert w.run(pre, w.pq_certs([block])).status == "success"
    _bad(pre, w.pq_certs([block, block]), "BadConfig")


@pytest.mark.parametrize("count", [1, 4])
def test_MIGRA_4_finalOpening_onUnstagedRoot_isBadConfig(pq_signer: w.PqSigner, count: int) -> None:
    """After k certificates the final MIGRA opening must expose the staged root."""
    cfg, _, blocks = _migration_chain(pq_signer, count)
    _bad(_world(cfg), w.pq_migra(cfg, pq_signer, certificates=blocks), "BadConfig")


@pytest.mark.parametrize("inner", ["config", "spend"])
def test_valueRule_selfCallWithValue_keepsCompactSemantics(inner: str) -> None:
    """A signed self-call carrying value runs the compact operation unchanged (spec 7.2 and 5.10)."""
    cfg = w.Config()
    pre = _world(cfg)
    if inner == "config":
        block, following = w.update(cfg)
        payload = w.sel("config") + block
        high = int.from_bytes(following.c, "big") & ~((1 << 64) - 1)
        expected, nonce_delta, update_delta = w.ANCHORED | w.ROTATED | (1 << 40) | high, 0, 1
    else:
        payload = w.spend(cfg)
        expected, nonce_delta, update_delta = b.anchored_state(cfg, 1), 1, 0
    result = w.run(pre, w.exec4337(cfg, calls=((cfg.address, 5, payload),)), sender=w.EP)
    w.assert_core(
        result, pre, cfg.address, nonce_delta=nonce_delta, update_delta=update_delta, allowed_slots=(w.STATE_SLOT,)
    )
    assert result.returndata == b""
    assert result.world.accounts[cfg.address].storage[w.STATE_SLOT] == expected
    assert result.world.accounts[cfg.address].balance == pre.accounts[cfg.address].balance
    inner_frames = [f for f in result.frames if f.sender == cfg.address and f.to == cfg.address]
    assert [(f.value, f.input, f.status) for f in inner_frames] == [(5, payload, "success")]


def test_SPEND_3_expired_zeroValidUntil_beforeOpening_atTimestampZero() -> None:
    """Zero deadline is expired before a missing opening, even at timestamp zero."""
    before = _world()
    data = w.sel("spend") + bytes(5)
    result = w.run(before, data, ctx=w.context(timestamp=0))
    w.assert_revert(result, before, "Expired")
    assert not result.writes
    assert len(result.frames) == 1
