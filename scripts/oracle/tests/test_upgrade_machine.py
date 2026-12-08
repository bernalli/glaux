"""State-machine checks for upgrade dispatch over independently signed account calldata."""

import unittest
from dataclasses import replace
from unittest.mock import patch

from eth_utils import keccak

from scripts.oracle import gen_machine as gen
from scripts.oracle.glaux_oracle import commitment, consts, external, machine, slh, vectors
from scripts.oracle.tests import world_support as w

HEAD = bytes.fromhex("0a802238")
UPGRADE = HEAD + b"\x00"
TRANSPORT = HEAD + b"\x01"
Q, H = (int.from_bytes(keccak(text="glaux.account." + name), "big") - 1 for name in ("pqScheme", "pqSchemeHash"))
MAX = (1 << 32) - 1
READY = w.ANCHORED | w.MODE_PQ | w.UPGRADED
TYPE = "GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,bytes32 pqRoot,bytes32 curveConfig)"
VOTE = "GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)"


def settled(cfg, low=w.ANCHORED):
    """The state word that opens `cfg`: the low 64 bits of `low`, ROTATED and the high 192 bits of its commitment.

    A curve or hash opening holds on such a word alone; a state without ROTATED opens nothing (BadConfig).
    """
    return commitment.with_commitment(low, cfg.c)


class UpgradeMachineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.keys = [slh.keypair(bytes([i]) * 48) for i in (1, 2)]
        first, second = (keccak(pk) for _, pk in cls.keys)
        cls.single = w.Config(key_ids=(w.ZERO, first, w.ZERO, w.ZERO), pq_epoch=1)
        cls.quorum = w.Config(key_ids=(w.ZERO, first, w.ZERO, second), pq_epoch=2)
        cls.pq_pre = w.make_world(cls.quorum)
        cls.pq_data = cls.wire(cls.quorum, cls.pq_pre, 1, pq=True)

    @classmethod
    def wire(cls, cfg, pre, n, *, pq=False, bare_votes=False, family=TYPE, target=w.MODULE, sign_account=None):
        account = cfg.address if sign_account is None else sign_account
        code_hash = pre.accounts[target].code_hash
        d = w.digest(
            family,
            account,
            ["address", "bytes32", "uint32", "bytes32", "bytes32"],
            [target, code_hash, n, cfg.pq_root, w.ZERO if pq else cfg.c],
        )
        opening = cfg.pq_epoch.to_bytes(4, "big") + b"".join(cfg.key_ids)
        if pq:
            votes = b"".join(bytes([i]) + pk + slh.sign(sk, d) for i, (sk, pk) in zip((1, 3), cls.keys, strict=True))
        else:
            votes = cfg.curve_opening((0, 2))
            for i in (0, 2):
                v = w.digest(VOTE, account, ["bytes32", "uint8", "bytes32"], [d, i, cfg.slot_hashes[i]])
                votes += cfg.keys[i].sign(d if bare_votes else v, account)
        return UPGRADE + n.to_bytes(4, "big") + target + code_hash + opening + votes

    def reject(self, pre, data, error, **kwargs):
        result = w.run(pre, data, **kwargs)
        w.assert_revert(result, pre, error)
        return result

    def put_module(self, pre, account, word_slot, hash_slot, epoch=1, target=w.MODULE):
        storage = pre.accounts[account].storage
        storage[word_slot] = int.from_bytes(target, "big") | (epoch << 160)
        storage[hash_slot] = int.from_bytes(pre.accounts[target].code_hash, "big")

    def test_curve_threshold_and_preservation(self):
        for cfg in (w.Config(), self.single):
            with self.subTest(m=sum(x != w.ZERO for x in cfg.key_ids)):
                pre = w.make_world(cfg, state=settled(cfg))
                storage = pre.accounts[cfg.address].storage
                storage[w.PUBLISHED_SLOT] = 123
                storage[w.STATE_SLOT] |= 7 | (12 << 40)
                result = w.run(pre, self.wire(cfg, pre, 3), value=5)
                self.assertEqual((result.status, result.returndata), ("success", b""))
                self.assertEqual([x.slot for x in result.writes], [w.MODULE_SLOT, w.MODULE_HASH_SLOT, w.STATE_SLOT])
                post = result.world.accounts[cfg.address]
                self.assertEqual(post.balance, pre.accounts[cfg.address].balance + 5)
                self.assertEqual(post.storage[w.PUBLISHED_SLOT], 123)
                self.assertEqual(post.storage[w.ROOT_SLOT], storage[w.ROOT_SLOT])
                self.assertEqual(post.storage[w.STATE_SLOT], storage[w.STATE_SLOT] | w.UPGRADED)
                self.assertEqual(post.storage[w.MODULE_SLOT] >> 160, 3)
                self.assertFalse(result.events)
                self.assertEqual(len(result.frames), 1)

    def test_tag_and_state_precedence_with_value(self):
        for st in (0, w.ANCHORED | w.LOCK):
            pre = w.make_world(state=st)
            for value in (0, 7):
                for data in (HEAD, HEAD + b"\xff", TRANSPORT, TRANSPORT + HEAD):
                    self.reject(pre, data, "BadEncoding", value=value)
                self.reject(pre, UPGRADE, "BadState", value=value)

    def test_epoch_and_exact_end_precedence(self):
        cfg = w.Config()
        pre = w.make_world(cfg, state=settled(cfg, w.ANCHORED | w.UPGRADED))
        self.put_module(pre, cfg.address, w.MODULE_SLOT, w.MODULE_HASH_SLOT, MAX)
        for size in range(4):
            self.reject(pre, UPGRADE + bytes(size), "BadEncoding")
        self.reject(pre, UPGRADE + bytes(4), "Overflow")
        self.put_module(pre, cfg.address, w.MODULE_SLOT, w.MODULE_HASH_SLOT, 2)
        self.reject(pre, UPGRADE + (2).to_bytes(4, "big"), "BadState")
        raw = self.wire(cfg, pre, MAX)
        self.reject(pre, raw + b"\x00", "BadEncoding")
        result = w.run(pre, raw)
        self.assertEqual(result.status, "success")
        self.reject(result.world, raw, "Overflow")

    def test_curve_domains_and_distinctness(self):
        cfg = w.Config()
        pre = w.make_world(cfg, state=settled(cfg))
        raw = self.wire(cfg, pre, 8)
        self.reject(pre, self.wire(cfg, pre, 8, bare_votes=True), "BadAuth")
        self.reject(pre, self.wire(cfg, pre, 8, sign_account=w.RECIPIENT), "BadAuth")
        self.reject(pre, self.wire(cfg, pre, 8, family=TYPE.replace("GlauxUpgrade", "GlauxPqModule")), "BadAuth")
        self.reject(pre, raw[:5] + (9).to_bytes(4, "big") + raw[9:], "BadAuth")
        self.reject(pre, raw[:9] + w.RECIPIENT + raw[29:], "BadAuth")
        self.reject(pre, raw[:29] + bytes(32) + raw[61:], "BadAuth")
        twin = replace(cfg, keys=(cfg.keys[0], cfg.keys[1], replace(cfg.keys[0], kind=4)))
        before = w.make_world(twin, state=settled(twin))
        self.reject(before, self.wire(twin, before, 8), "BadAuth")

    def test_curve_authority_opens_only_a_rotated_commitment(self):
        cfg = w.Config()
        opened = settled(cfg)
        foreign = settled(replace(cfg, salt=w.word(12)))
        raw = self.wire(cfg, w.make_world(cfg), 4)
        closed = (
            w.ANCHORED,
            w.ANCHORED | w.ROTATED,
            opened ^ w.ROTATED,
            opened ^ (1 << 64),
            opened ^ (1 << 255),
            foreign,
        )
        for st in closed:
            with self.subTest(st=hex(st)):
                self.reject(w.make_world(cfg, state=st), raw, "BadConfig")
        result = w.run(w.make_world(cfg, state=opened), raw)
        self.assertEqual(result.status, "success")
        self.assertEqual(result.world.accounts[cfg.address].storage[w.STATE_SLOT], opened | w.UPGRADED)

    def test_pq_authority_and_mode(self):
        cfg, raw = self.quorum, self.pq_data
        for st in (w.ANCHORED, w.ANCHORED | w.MODE_PQ | w.ROTATED | (1 << 255)):
            pre = w.make_world(cfg, state=st)
            with patch.object(machine, "verify", side_effect=AssertionError("curve check")):
                self.assertEqual(w.run(pre, raw).status, "success")
            self.reject(pre, self.wire(cfg, pre, 1), "BadEncoding")
        # The commitment opens: MODE_PQ alone refuses the curve authority.
        for cfg in (w.Config(), self.single):
            pre = w.make_world(cfg, state=settled(cfg, w.ANCHORED | w.MODE_PQ))
            self.reject(pre, self.wire(cfg, pre, 1), "BadConfig")
        pre = w.make_world(self.single, state=settled(self.single))
        self.reject(pre, self.wire(self.single, pre, 1)[:193] + raw[193:], "BadEncoding")

    def test_full_root_and_pq_infrastructure_precedence(self):
        cfg, raw = self.quorum, self.pq_data
        pre = w.make_world(cfg)
        storage = pre.accounts[cfg.address].storage
        storage[w.ROOT_SLOT] ^= 1
        self.reject(pre, raw, "BadConfig")
        self.reject(pre, raw + b"\x01", "BadEncoding")
        storage[w.ROOT_SLOT] ^= 1
        self.reject(pre, raw[:-1] + bytes([raw[-1] ^ 1]), "BadAuth")
        backend = pre.accounts[w.SLH_VERIFIER]
        pre.accounts[w.SLH_VERIFIER] = replace(backend, code_size=0)
        self.reject(pre, raw, "BadState")
        self.reject(pre, raw[:193] + b"\x03" + raw[194:], "BadAuth")
        self.reject(pre, raw[:193] + b"\x04" + raw[194:], "BadEncoding")
        pre.accounts[w.SLH_VERIFIER] = backend
        with patch.object(slh, "verify", return_value=b""):
            self.reject(pre, raw, "BadState")

    def test_local_code_and_cross_chain(self):
        cfg = w.Config()
        pre = w.make_world(cfg, state=settled(cfg))
        raw = self.wire(cfg, pre, 7)
        self.assertEqual(w.run(pre, raw, ctx=w.context(chain_id=1)).status, "success")
        self.assertEqual(w.run(pre, raw, ctx=w.context(chain_id=8453)).status, "success")
        self.reject(pre, self.wire(cfg, pre, 7, target=w.RECIPIENT), "NoModule")
        self.reject(pre, self.wire(cfg, pre, 7, target=w.ZERO_ADDRESS), "NoModule")
        pre.accounts[w.MODULE] = replace(pre.accounts[w.MODULE], code_hash=keccak(b"different runtime"))
        self.reject(pre, raw, "NoModule", value=9)

    def test_copy_and_replace_module(self):
        cfg, raw = self.quorum, self.pq_data
        for old_target in (w.ZERO_ADDRESS, w.MODULE):
            pre = w.make_world(cfg, state=w.ANCHORED | w.MODE_PQ)
            self.put_module(pre, cfg.address, w.MODULE_SLOT, w.MODULE_HASH_SLOT, MAX, old_target)
            old_storage = pre.accounts[cfg.address].storage
            result = w.run(pre, raw)
            self.assertEqual(result.status, "success")
            self.assertEqual([x.slot for x in result.writes], [Q, H, w.MODULE_SLOT, w.MODULE_HASH_SLOT, w.STATE_SLOT])
            stored = result.world.accounts[cfg.address].storage
            self.assertEqual((stored[Q], stored[H]), (old_storage[w.MODULE_SLOT], old_storage[w.MODULE_HASH_SLOT]))
            self.reject(result.world, raw, "BadState")
        result = w.run(result.world, self.wire(cfg, result.world, 5, pq=True))
        self.assertEqual(result.status, "success")
        self.assertEqual([x.slot for x in result.writes], [w.MODULE_SLOT, w.MODULE_HASH_SLOT, w.STATE_SLOT])
        self.assertEqual(result.world.accounts[cfg.address].storage[Q], stored[Q])

    def test_transport_classification_and_state_before_slots(self):
        pre = w.make_world(state=READY)
        pre.accounts[w.Config().address].storage.clear()
        for head in consts.KNOWN_SELECTORS:
            self.reject(pre, TRANSPORT + head + b"\xff", "BadEncoding", value=6)
        for payload in (HEAD[:3], bytes.fromhex("ad7b2e10")):
            result = w.run(pre, TRANSPORT + payload, value=6)
            self.assertEqual((result.status, result.returndata, len(result.frames)), ("success", b"", 1))
        for st in (0, READY ^ w.ANCHORED, READY ^ w.MODE_PQ, READY ^ w.UPGRADED, READY | w.LOCK):
            pre = w.make_world(state=st)
            self.reject(pre, TRANSPORT + b"\x99", "NoModule")

    def test_transport_reads_only_b_and_upgraded_unknown_reads_no_module(self):
        account = w.Config().address
        pre = w.make_world(state=READY)
        self.put_module(pre, account, Q, H)
        storage = pre.accounts[account].storage
        del storage[w.MODULE_SLOT], storage[w.MODULE_HASH_SLOT]
        result = w.run(pre, TRANSPORT + HEAD[:3])
        self.assertEqual((result.status, result.returndata), ("success", HEAD[:3]))
        self.assertEqual([f.code_address for f in result.frames[1:]], [w.MODULE])
        # UPGRADED answers the unknown selector before module A is read: its slots are not even declared here.
        self.assertEqual(len(self.reject(pre, HEAD[:3], "NoModule").frames), 1)
        storage[H] ^= 1
        self.reject(pre, TRANSPORT + HEAD[:3], "NoModule")
        # An admissible module A changes nothing while UPGRADED is set; msg.value is still accepted first.
        self.put_module(pre, account, w.MODULE_SLOT, w.MODULE_HASH_SLOT)
        storage[Q] = 0
        self.assertEqual(len(self.reject(pre, HEAD[:3], "NoModule").frames), 1)
        result = w.run(pre, HEAD[:3], value=6)
        self.assertEqual((result.status, result.returndata, len(result.frames)), ("success", b"", 1))
        # Without UPGRADED the same word selects module A, and only A: B is empty.
        storage[w.STATE_SLOT] ^= w.UPGRADED
        result = w.run(pre, HEAD[:3])
        self.assertEqual((result.status, result.returndata), ("success", HEAD[:3]))
        self.assertEqual([f.code_address for f in result.frames[1:]], [w.MODULE])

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
            (settled(cfg, READY), 1),
            (settled(cfg, READY | w.LOCK), 1),
        )
        for st, erc1271_frames in cases:
            for installed in (False, True):
                with self.subTest(st=hex(st), installed=installed):
                    pre = w.make_world(cfg, state=st)
                    if installed:
                        self.put_module(pre, account, w.MODULE_SLOT, w.MODULE_HASH_SLOT)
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
                    self.assertEqual(len(self.reject(pre, b"\x99", "NoModule").frames), 1)
                    result = w.run(pre, b"\x99", value=6)
                    self.assertEqual((result.status, result.returndata, len(result.frames)), ("success", b"", 1))
                    self.assertEqual(result.world.accounts[account].balance, balance + 6)
                    self.assertEqual(w.run(pre, consts.ABI_STATE).returndata, w.word(st))
                    result = w.run(pre, erc1271, value=1)
                    self.assertEqual((result.status, result.returndata, len(result.frames)), ("revert", b"", 1))

    def test_guard_rolls_back_first_upgrade_inside_delegate(self):
        cfg, raw = self.quorum, self.pq_data
        pre = w.make_world(cfg, state=w.ANCHORED | w.MODE_PQ)
        self.put_module(pre, cfg.address, w.MODULE_SLOT, w.MODULE_HASH_SLOT)

        def benign_callback(ex, ctx):
            result = ex.call("CALL", ctx.address, ctx.address, 0, raw)
            self.assertTrue(result.success)
            return b"child success"

        with patch.object(external, "delegate_call", benign_callback):
            result = self.reject(pre, b"\x99", "BadState")
        self.assertEqual(len(result.writes), 5)
        self.assertTrue(all(x.reverted for x in result.writes))

    def test_generator_rows_and_callvalue_matrix(self):
        groups = gen.row_upgrade()
        for group in groups:
            vectors.check_machine_mutations(group.items)
        names = ("curve", "pq-first", "replay", "pq-replace", "transport", "known-closed", "unknown-closed")
        self.assertEqual([group.base_id for group in groups], [f"machine-tx/a-upgrade/{name}" for name in names])

        def outcomes(group):
            expected = [item["expected"] for item in group.items]
            return [(x["status"], x["error"], len(x["frames"])) for x in expected]

        # The upgraded account selects its admissible module on no port: one frame, with or without module A.
        known, unknown = groups[-2:]
        closed = ("revert", "NoModule", 1)
        self.assertEqual(outcomes(known), [("revert", "BadState", 1)] * 2)
        self.assertEqual(outcomes(unknown), [closed, ("success", None, 1), closed])
        matrix = gen.callvalue_matrix([item for group in groups for item in group.items])
        self.assertTrue(matrix["SEL_UPGRADE"]["zero"])
        self.assertTrue(matrix["SEL_UPGRADE"]["positive"])
        self.assertEqual(matrix["SEL_INIT"], {"zero": [], "positive": []})
        # The closed unknown port fills no zero-value cell; with value it is accepted before the state is read.
        accepted = unknown.base_id + gen.MUTATION_MARK + ".".join(gen.VALUE_PATH) + "/value"
        self.assertEqual(accepted, "machine-tx/a-upgrade/unknown-closed/mut/ctx.action.value/value")
        self.assertEqual(matrix[gen.A_UNKNOWN], {"zero": [], "positive": [accepted]})
