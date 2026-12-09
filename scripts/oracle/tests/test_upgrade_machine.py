"""State-machine checks: the reserved upgrade selector and the reserved UPGRADED flag fail closed on every port.

`GlauxAccount` has no upgrade entry. `0x0a802238` (`glaux.upgrade`) is an unknown selector: credited when it carries
value, otherwise delegated to the admissible module of an anchored `MODE_PQ` account with LOCK and UPGRADED clear,
otherwise NoModule. No row sets UPGRADED, and a state that carries it closes every port.

The transition tests pin `Profile.SPEC` (the default of `world_support.run`). Under `Profile.V04` the state guard
precedes any credit; the generator rows are checked under both profiles.
"""

import unittest

from scripts.oracle import gen_machine as gen
from scripts.oracle.glaux_oracle import commitment, consts, vectors
from scripts.oracle.glaux_oracle.machine import Profile
from scripts.oracle.tests import world_support as w

HEAD = bytes.fromhex("0a802238")
UPGRADE = HEAD + b"\x00"
TRANSPORT = HEAD + b"\x01"
READY = w.ANCHORED | w.MODE_PQ
TYPE = "GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,bytes32 pqRoot,bytes32 curveConfig)"
VOTE = "GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)"
#: Calldata that starts with the reserved selector, from the bare head to complete former bodies.
RESERVED = (HEAD[:3], HEAD, HEAD + b"\xff", UPGRADE, UPGRADE + bytes(4), TRANSPORT + b"\x99", TRANSPORT + HEAD)


def settled(cfg, low=w.ANCHORED):
    """The state word that opens `cfg`: the low 64 bits of `low`, ROTATED and the high 192 bits of its commitment."""
    return commitment.with_commitment(low, cfg.c)


def wire(cfg, pre, n, target=w.MODULE):
    """A former tag-0 body with two valid curve votes: well formed and signed, and still meaningless on chain."""
    account = cfg.address
    code_hash = pre.accounts[target].code_hash
    d = w.digest(
        TYPE,
        account,
        ["address", "bytes32", "uint32", "bytes32", "bytes32"],
        [target, code_hash, n, cfg.pq_root, cfg.c],
    )
    votes = cfg.curve_opening((0, 2))
    for i in (0, 2):
        vote = w.digest(VOTE, account, ["bytes32", "uint8", "bytes32"], [d, i, cfg.slot_hashes[i]])
        votes += cfg.keys[i].sign(vote, account)
    opening = cfg.pq_epoch.to_bytes(4, "big") + b"".join(cfg.key_ids)
    return UPGRADE + n.to_bytes(4, "big") + target + code_hash + opening + votes


class UpgradeMachineTest(unittest.TestCase):
    def reject(self, pre, data, error, **kwargs):
        result = w.run(pre, data, **kwargs)
        w.assert_revert(result, pre, error, kwargs.get("sender", w.ORIGIN))
        return result

    def put_module(self, pre, account, epoch=1, target=w.MODULE):
        storage = pre.accounts[account].storage
        storage[w.MODULE_SLOT] = int.from_bytes(target, "big") | (epoch << 160)
        storage[w.MODULE_HASH_SLOT] = int.from_bytes(pre.accounts[target].code_hash, "big")

    def assert_credited(self, pre, data, account, value=6):
        """`fallback` returns on `msg.value != 0` before it reads the state: no write, no delegation."""
        result = w.run(pre, data, value=value)
        self.assertEqual((result.status, result.returndata, len(result.frames)), ("success", b"", 1))
        self.assertFalse([x for x in result.writes if x.address == account])
        self.assertEqual(result.world.accounts[account].balance, pre.accounts[account].balance + value)

    def test_signed_former_body_is_refused_without_a_write(self):
        cfg = w.Config()
        # A curve account never selects a module, installed or not; the MODE_PQ account here has none.
        for low, installed in ((w.ANCHORED, False), (w.ANCHORED, True), (READY, False)):
            with self.subTest(low=hex(low), installed=installed):
                pre = w.make_world(cfg, state=settled(cfg, low))
                if installed:
                    self.put_module(pre, cfg.address)
                raw = wire(cfg, pre, 3)
                self.assertEqual(len(self.reject(pre, raw, "NoModule").frames), 1)
                self.assert_credited(pre, raw, cfg.address)

    def test_reserved_selector_fails_closed_in_every_state_that_selects_no_module(self):
        cfg = w.Config()
        states = (
            0,
            w.MODE_PQ,
            w.ANCHORED,
            settled(cfg),
            w.ANCHORED | w.LOCK,
            w.ANCHORED | w.UPGRADED,
            READY | w.LOCK,
            READY | w.UPGRADED,
            READY | w.LOCK | w.UPGRADED,
        )
        for st in states:
            for installed in (False, True):
                with self.subTest(st=hex(st), installed=installed):
                    pre = w.make_world(cfg, state=st)
                    if installed:
                        self.put_module(pre, cfg.address)
                    for data in RESERVED:
                        self.assertEqual(len(self.reject(pre, data, "NoModule").frames), 1)
                        self.assert_credited(pre, data, cfg.address)

    def test_reserved_selector_reaches_the_admissible_module_like_any_unknown_selector(self):
        cfg = w.Config()
        pre = w.make_world(cfg, state=settled(cfg, READY))
        self.put_module(pre, cfg.address)
        for data in (*RESERVED, b"\x99\x88\x77\x66\x55"):
            with self.subTest(data=data.hex()):
                result = w.run(pre, data)
                # The module runs on the original calldata, selector and tag included; nothing is stripped.
                self.assertEqual((result.status, result.returndata), ("success", data))
                inner = [(f.kind, f.code_address, f.input) for f in result.frames[1:]]
                self.assertEqual(inner, [("DELEGATECALL", w.MODULE, data)])
                self.assertFalse([x for x in result.writes if x.address == cfg.address])
                self.assert_credited(pre, data, cfg.address)
        pre.accounts[cfg.address].storage[w.MODULE_HASH_SLOT] ^= 1
        for data in RESERVED:
            self.assertEqual(len(self.reject(pre, data, "NoModule").frames), 1)

    def test_upgraded_closes_every_port_without_delegation(self):
        cfg = w.Config()
        account = cfg.address
        validate = w.validate_call(w.user_op(cfg), missing=9)
        erc1271 = w.abi_call("isValidSignature(bytes32,bytes)", ["bytes32", "bytes"], [w.ZERO, b""])
        publish = consts.SEL_PUBLISH + cfg.hash_opening()
        guarded = [head for head in consts.COMPACT_SELECTORS if head != consts.SEL_PUBLISH]
        refused = ("STATICCALL", account, "revert", w.error("BadState"))
        # Outside MODE_PQ isValidSignature still asks decodeValidation in a self-STATICCALL, which refuses the
        # state: two frames. In MODE_PQ the core issues no self-call: one frame. Neither reaches the module.
        cases = (
            (w.UPGRADED | w.LOCK, 2),
            (settled(cfg, w.ANCHORED | w.UPGRADED), 2),
            (settled(cfg, READY | w.UPGRADED), 1),
            (settled(cfg, READY | w.UPGRADED | w.LOCK), 1),
        )
        for st, erc1271_frames in cases:
            for installed in (False, True):
                with self.subTest(st=hex(st), installed=installed):
                    pre = w.make_world(cfg, state=st)
                    if installed:
                        self.put_module(pre, account)
                    balance = pre.accounts[account].balance
                    for sender in (w.ORIGIN, w.EP):
                        result = w.run(pre, validate, sender=sender)
                        outcome = (result.status, result.returndata, len(result.frames))
                        self.assertEqual(outcome, ("success", w.word(1), 1))
                        self.assertEqual(result.world.accounts[account].balance, balance)
                        result = w.run(pre, consts.SEL_EXEC4337, sender=sender)
                        w.assert_revert(result, pre, "BadState", sender=sender)
                        self.assertEqual(len(result.frames), 1)
                    result = w.run(pre, erc1271)
                    self.assertEqual((result.status, result.returndata), ("success", b"\xff" * 4 + bytes(28)))
                    inner = [(f.kind, f.code_address, f.status, f.output) for f in result.frames[1:]]
                    self.assertEqual(inner, [refused] * (erc1271_frames - 1))
                    for head in guarded:
                        self.assertEqual(len(self.reject(pre, head, "BadState").frames), 1)
                    # PUBLISH has no UPGRADED guard: it meets ANCHORED alone and then opens its commitment.
                    if st & w.ANCHORED:
                        result = w.run(pre, publish)
                        self.assertEqual((result.status, len(result.frames)), ("success", 1))
                        self.assertEqual([x.slot for x in result.writes], [w.PUBLISHED_SLOT])
                    else:
                        self.reject(pre, publish, "BadState")
                    for data in (b"\x99", *RESERVED):
                        self.assertEqual(len(self.reject(pre, data, "NoModule").frames), 1)
                        self.assert_credited(pre, data, account)
                    self.assertEqual(w.run(pre, consts.ABI_STATE).returndata, w.word(st))
                    result = w.run(pre, erc1271, value=1)
                    self.assertEqual((result.status, result.returndata, len(result.frames)), ("revert", b"", 1))

    def generated(self, profile):
        with gen.generating(profile):
            groups = gen.row_upgrade()
        for group in groups:
            vectors.check_machine_mutations(group.items)
        names = ("curve-unknown", "pq-forward", "known-closed", "unknown-closed")
        self.assertEqual([group.base_id for group in groups], [f"machine-tx/a-upgrade/{name}" for name in names])
        return groups

    @staticmethod
    def outcomes(group):
        expected = [item["expected"] for item in group.items]
        return [(x["status"], x["error"], len(x["frames"])) for x in expected]

    def test_generator_rows_and_callvalue_matrix(self):
        """`Profile.SPEC`: the unknown selector credits value before it reads the state."""
        groups = self.generated(Profile.SPEC)
        closed, credited = ("revert", "NoModule", 1), ("success", None, 1)
        curve, forward, known, unknown = groups
        self.assertEqual(self.outcomes(curve), [closed, credited, closed, closed, closed])
        delegated = ("success", None, 2)
        self.assertEqual(self.outcomes(forward), [delegated, credited, delegated, closed, closed, closed])
        self.assertEqual(self.outcomes(known), [("revert", "BadState", 1)] * 2)
        self.assertEqual(self.outcomes(unknown), [closed, credited, closed, closed])

        matrix = gen.callvalue_matrix([item for group in groups for item in group.items])
        self.assertNotIn("SEL_UPGRADE", matrix)
        self.assertEqual(matrix["SEL_INIT"], {"zero": [], "positive": []})
        value = gen.MUTATION_MARK + ".".join(gen.VALUE_PATH)
        transport = gen.MUTATION_MARK + ".".join(gen.CALLDATA_PATH) + "/transport"
        self.assertEqual(
            matrix[gen.A_UNKNOWN],
            {
                "zero": [forward.base_id, forward.base_id + transport],
                "positive": [
                    curve.base_id + value + "/credited",
                    forward.base_id + value + "/credited",
                    unknown.base_id + value + "/value",
                ],
            },
        )

    def test_generator_rows_and_callvalue_matrix_v04(self):
        """`Profile.V04`: the state guard precedes any credit; value reaches only the admissible module."""
        groups = self.generated(Profile.V04)
        closed, delegated = ("revert", "NoModule", 1), ("success", None, 2)
        curve, forward, known, unknown = groups
        self.assertEqual(self.outcomes(curve), [closed] * 5)
        self.assertEqual(self.outcomes(forward), [delegated, delegated, delegated, closed, closed, closed])
        self.assertEqual(self.outcomes(known), [("revert", "BadState", 1)] * 2)
        self.assertEqual(self.outcomes(unknown), [closed] * 4)
        # The module frame carries the value: it is credited to the account, never to the module.
        valued = forward.items[1]
        frames = valued["expected"]["frames"]
        self.assertEqual([(f["kind"], f["value"]) for f in frames], [("CALL", "0x7"), ("DELEGATECALL", "0x7")])

        matrix = gen.callvalue_matrix([item for group in groups for item in group.items])
        self.assertNotIn("SEL_UPGRADE", matrix)
        self.assertEqual(matrix["SEL_INIT"], {"zero": [], "positive": []})
        value = gen.MUTATION_MARK + ".".join(gen.VALUE_PATH)
        transport = gen.MUTATION_MARK + ".".join(gen.CALLDATA_PATH) + "/transport"
        self.assertEqual(
            matrix[gen.A_UNKNOWN],
            {"zero": [forward.base_id, forward.base_id + transport], "positive": [forward.base_id + value + "/value"]},
        )
