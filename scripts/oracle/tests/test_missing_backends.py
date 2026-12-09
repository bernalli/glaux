# SPDX-License-Identifier: MIT
"""Verifier components without code, as `GlauxChecks._requireSlhProof` and `GlauxVerify.p256` meet them.

An empty account answers a STATICCALL with success and no data. The SLH verifier then gives no word: BadState, after
the key-id and position checks. The P-256 software backend then gives no word either, so its verdict is false: a
P-256 rejection stays BadAuth, while a P-256 acceptance rests on the undeclared precompile and is outside the model.
Placeholder SLH material and a patched `slh.verify` keep these tests free of real SLH-DSA signing.
"""

from dataclasses import replace
from unittest.mock import patch

import pytest
from eth_utils import keccak

from scripts.oracle.glaux_oracle import errors, machine, slh
from scripts.oracle.glaux_oracle.world import Revert
from scripts.oracle.tests import world_support as w

SIG = bytes(7856)
PKS = (bytes([1]) * 32, bytes([2]) * 32)
PQ = w.Config(key_ids=(keccak(PKS[0]), keccak(PKS[1]), w.ZERO, w.ZERO), pq_epoch=1)
#: Two P-256 seats and one secp256k1 seat; `w.spend` reveals seats 0 and 1.
P256 = w.Config(keys=(w.Key(1, 1), w.Key(1, 2), w.Key(3, 3)))


def without_code(pre, component):
    """`pre` with the component at `component` left without runtime code."""
    pre.accounts[component] = replace(pre.accounts[component], code_size=0)
    return pre


def pq_world(slh_code: bool = True):
    """An anchored `MODE_PQ` account whose reserve holds the placeholder keys at positions 0 and 1."""
    pre = w.make_world(PQ, state=w.pq_state(PQ, mode_pq=True))
    return pre if slh_code else without_code(pre, w.SLH_VERIFIER)


def pq_spend_data(pks=PKS, calls=()) -> bytes:
    """`SEL_PQ_SPEND` with a well-formed PqPair of placeholder signatures."""
    pair = b"".join(bytes([i]) + pk + SIG for i, pk in enumerate(pks))
    return w.sel("pqSpend") + w.DEADLINE.to_bytes(5, "big") + w.pq_opening(PQ) + pair + w.calls_bytes(calls)


def test_pq_pair_without_verifier_code_is_bad_state_after_the_key_ids() -> None:
    pre = pq_world(slh_code=False)
    with patch.object(slh, "verify", side_effect=AssertionError("an empty verifier runs no code")):
        w.assert_revert(w.run(pre, pq_spend_data()), pre, "BadState")
        # The key ids are compared before the verifier is called: BadAuth, with or without verifier code.
        for pks in ((PKS[0], bytes([3]) * 32), (bytes([3]) * 32, PKS[1])):
            w.assert_revert(w.run(pre, pq_spend_data(pks)), pre, "BadAuth")


@pytest.mark.parametrize(
    "answer,outcome",
    [
        ({"return_value": True}, None),
        ({"return_value": False}, "BadAuth"),
        ({"return_value": b""}, "BadState"),
        ({"return_value": None}, "BadState"),
        ({"side_effect": Revert(b"")}, "BadState"),
    ],
)
def test_pq_pair_verifier_answers(answer: dict, outcome: str | None) -> None:
    """`ok && verdict <= 1` or BadState; then 0 is BadAuth and 1 accepts."""
    pre = pq_world()
    with patch.object(slh, "verify", **answer):
        result = w.run(pre, pq_spend_data())
    if outcome is None:
        assert result.status == "success"
    else:
        w.assert_revert(result, pre, outcome)


def test_leg_a_is_verified_before_leg_b() -> None:
    """A rejected leg a ends the pair: leg b never reaches the verifier."""
    seen = []

    def verdict(pk: bytes, message: bytes, sig: bytes) -> bool:
        seen.append(pk)
        return False

    pre = pq_world()
    with patch.object(slh, "verify", side_effect=verdict):
        w.assert_revert(w.run(pre, pq_spend_data()), pre, "BadAuth")
    assert seen == [PKS[0]]


def test_single_possession_proof_shares_the_verifier_rule() -> None:
    """Birth, reserve and certificate-key proofs use the same call as the legs of a pair."""
    with pytest.raises(errors.GlauxError) as caught:
        machine._check_slh_proof(pq_world(slh_code=False), PKS[0], w.ZERO, SIG, "proof")
    assert caught.value.code is errors.ErrorCode.BAD_STATE
    with patch.object(slh, "verify", return_value=False), pytest.raises(errors.GlauxError) as caught:
        machine._check_slh_proof(pq_world(), PKS[0], w.ZERO, SIG, "proof")
    assert caught.value.code is errors.ErrorCode.BAD_AUTH


def test_curve_rows_never_reach_the_slh_verifier() -> None:
    cfg = w.Config()
    pre = without_code(w.make_world(cfg), w.SLH_VERIFIER)
    with patch.object(slh, "verify", side_effect=AssertionError("a curve spend has no SLH proof")):
        assert w.run(pre, w.spend(cfg)).status == "success"


def test_p256_acceptance_with_soft_code_is_unchanged() -> None:
    assert w.run(w.make_world(P256), w.spend(P256)).status == "success"


def test_p256_acceptance_without_soft_code_is_outside_the_model() -> None:
    pre = without_code(w.make_world(P256), w.P256_SOFT)
    with pytest.raises(errors.OracleModelError, match="0x100"):
        w.run(pre, w.spend(P256))


def test_p256_rejection_without_soft_code_is_bad_auth() -> None:
    """Votes over another nonce fail on every backend: the empty fallback cannot turn them into an acceptance."""
    for soft in (True, False):
        pre = w.make_world(P256)
        if not soft:
            without_code(pre, w.P256_SOFT)
        w.assert_revert(w.run(pre, w.spend(P256, nonce=1)), pre, "BadAuth")


def test_secp256k1_seats_never_reach_p256_soft() -> None:
    cfg = w.Config()
    pre = without_code(w.make_world(cfg), w.P256_SOFT)
    assert w.run(pre, w.spend(cfg)).status == "success"
