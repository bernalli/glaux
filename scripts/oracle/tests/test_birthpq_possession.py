# SPDX-License-Identifier: MIT
"""Real SLH possession in op=4 and PQ certificates, spec §§6.2, 7.4, 7.7, 11.3-bis."""

import shutil
import subprocess
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path

import pytest
from eth_utils import keccak

from scripts.oracle.gen_birthpq import OpenSSL, public_seed
from scripts.oracle.glaux_oracle import encoding, machine, signatures, slh
from scripts.oracle.glaux_oracle.errors import ErrorCode, GlauxError
from scripts.oracle.tests import birth_support as birth
from scripts.oracle.tests import birthpq_spec_decoder as spec
from scripts.oracle.tests import world_support as w

FAMILIES = ("reserve", "certificate")
MUTATIONS = ("pk", "context", "prehash", "nodes")
ZERO = bytes(32)
V04 = machine.Profile.V04  # The birth paths are identical under both profiles; plan for the v0.4.0 runtime.


@dataclass(frozen=True)
class Proof:
    index: int
    pk: bytes
    digest: bytes
    sig: bytes

    def wire(self):
        return bytes([self.index]) + self.pk + self.sig


class Signer:
    """Only public deterministic fixture seeds. Cache signatures across independent world snapshots."""

    def __init__(self, openssl):
        self.openssl = openssl
        self.seeds = tuple(public_seed(f"possession-conformance/key/{i}") for i in range(6))
        self.keys = tuple(openssl.key(s) if openssl else slh.keypair(s)[1] for s in self.seeds)
        self.ids = tuple(keccak(pk) for pk in self.keys)
        assert len(set(self.ids)) == 6 and ZERO not in self.ids

    @lru_cache(maxsize=128)
    def sign(self, index, key_id, message, ctx=b"", prehash=False):
        k = self.ids.index(key_id)
        if self.openssl:
            pk, sig = self.openssl.sign(self.seeds[k], message, ctx, "SHA2-256" if prehash else None)
        else:
            sk, pk = slh.keypair(self.seeds[k])
            sig = (slh.hash_sign if prehash else slh.sign)(sk, message, ctx)
        assert pk == self.keys[k]
        proof = Proof(index, pk, message, sig)
        self.check(proof, True, ctx=ctx, prehash=prehash)
        return proof

    def check(self, proof, expected, *, ctx=b"", prehash=False):
        args = proof.pk, proof.digest, proof.sig, ctx
        assert (slh.hash_verify if prehash else slh.verify)(*args) is expected
        if self.openssl:
            assert self.openssl.verify(*args, prehash="SHA2-256" if prehash else None) is expected


@pytest.fixture(scope="module")
def signer():
    # macOS may put LibreSSL first even when Homebrew OpenSSL is installed.
    candidates = (
        shutil.which("openssl"),
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        "/opt/homebrew/bin/openssl",
    )
    for binary in dict.fromkeys(candidates):
        if not binary or not Path(binary).is_file():
            continue
        listing = subprocess.run([binary, "list", "-signature-algorithms"], capture_output=True, timeout=60)
        if listing.returncode or b"SLH-DSA-SHA2-128s" not in listing.stdout:
            continue
        with pytest.MonkeyPatch.context() as mp:
            mp.setenv("PATH", str(Path(binary).parent), prepend=":")
            backend = OpenSSL()
        with backend:
            yield Signer(backend)
        return
    pytest.fail("OpenSSL with SLH-DSA-SHA2-128s is required: possession signatures must be checked on two SLH backends")


@dataclass(frozen=True)
class Transition:
    family: str
    before: w.Config
    after: w.Config
    prefix: bytes
    proofs: tuple[Proof, ...]

    def wire(self):
        return self.prefix + b"".join(p.wire() for p in self.proofs)

    def world(self):
        return w.make_world(self.before, state=w.pq_state(self.before, rotated=True))

    def success(self, result):
        assert result.status == "success"
        storage = result.world.accounts[self.before.address].storage
        assert storage[w.ROOT_SLOT] == int.from_bytes(self.after.pq_root, "big")
        assert storage[w.STATE_SLOT] == w.pq_state(self.after, rotated=True, update_nonce=int(self.family == "reserve"))
        assert len(result.events) == (2 if self.family == "reserve" else 1)


def config_digest(cfg, after):
    return w.digest(
        w.CONFIG_TYPE,
        cfg.address,
        ["uint16", "uint8", "uint8", "bytes32", "bytes32"],
        [1, 4, 0, after.pq_root, after.salt],
    )


def reserve_proof(signer, cfg, after, config_message, index):
    key_id = after.key_ids[index]
    message = w.digest(
        birth.RESERVEKEY,
        cfg.address,
        ["bytes32", "bytes32", "bytes32", "uint8", "bytes32"],
        [config_message, cfg.pq_root, after.pq_root, index, key_id],
    )
    return signer.sign(index, key_id, message)


def reserve(signer, old, new):
    cfg = w.Config(key_ids=old, pq_epoch=int(any(x != ZERO for x in old)), salt=ZERO)
    after = replace(cfg, key_ids=new, pq_epoch=cfg.pq_epoch + 1, salt=w.word(22))
    d = config_digest(cfg, after)
    voters = cfg.keys[:2]
    votes = tuple(w.vote_digest(cfg.address, d, i, key.slot_hash) for i, key in enumerate(voters))
    auth = b"".join(key.sign(vote, cfg.address) for key, vote in zip(voters, votes, strict=True))
    prefix = (
        spec.CONFIG
        + cfg.curve_opening()
        + auth
        + b"\x04\x00"
        + cfg.pq_root
        + cfg.salt
        + after.salt
        + w.pq_opening(cfg)
        + b"".join(new)
    )
    proofs = []
    for i, (v, key_id) in enumerate(zip(old, new, strict=True)):
        if v == ZERO and key_id != ZERO:
            proofs.append(reserve_proof(signer, cfg, after, d, i))
    tx = Transition("reserve", cfg, after, prefix, tuple(proofs))
    block = encoding.parse_operation(tx.wire()).block
    for key, vote, signature in zip(voters, votes, (block.sig0, block.sig1), strict=True):
        assert signatures.verify(key.kind, key.key, vote, signature, cfg.address)
    return tx


def certificate(signer, new):
    old = (*signer.ids[:2], ZERO, ZERO)
    cfg = w.Config(key_ids=old, pq_epoch=1, salt=ZERO)
    after = replace(cfg, key_ids=new, pq_epoch=2)
    roots = [cfg.pq_root, after.pq_root]
    d = w.digest(w.PQ_CERT_TYPE, cfg.address, ["bytes32", "bytes32"], roots)
    pair = b"".join(signer.sign(i, old[i], d).wire() for i in (0, 1))
    prefix = spec.CERT + b"\x01" + cfg.hash_opening() + b"".join(new) + pair
    proofs = []
    for i, key_id in enumerate(new):
        if key_id != ZERO and key_id not in old:
            dk = w.digest(birth.CERTKEY, cfg.address, ["bytes32", "bytes32", "uint8", "bytes32"], [*roots, i, key_id])
            proofs.append(signer.sign(i, key_id, dk))
    return Transition("certificate", cfg, after, prefix, tuple(proofs))


@pytest.fixture(scope="module", params=FAMILIES)
def transition(request, signer):
    a, b, c, d = signer.ids[:4]
    if request.param == "reserve":
        return reserve(signer, (a, ZERO, ZERO, ZERO), (a, c, ZERO, d))
    return certificate(signer, (b, c, ZERO, d))


def mutations(signer, tx, target, j):
    # Mutate proof j while every other proof stays valid: a machine that skips any one proof is red.
    p = tx.proofs[j]
    if target == "nodes":
        for offset in range(0, len(p.sig), 16):  # FIPS 205 n=16; R, FORS, WOTS+ and authentication paths.
            sig = p.sig[:offset] + bytes([p.sig[offset] ^ 1]) + p.sig[offset + 1 :]
            yield replace(p, sig=sig)
    elif target == "pk":
        # A genuine signature on this exact digest, made by an unregistered key.
        other = signer.sign(p.index, signer.ids[-1], p.digest)
        assert keccak(other.pk) != tx.after.key_ids[p.index]
        yield other
    else:
        yield signer.sign(
            p.index, keccak(p.pk), p.digest, b"G" if target == "context" else b"", prehash=target == "prehash"
        )


def test_birthpq_crypto_controls(signer, transition):
    """Spec lines 1663-1669, 2272-2276, 3364-3371, 3399-3401: independent verifier and OpenSSL verdicts."""
    if not signer.openssl:
        pytest.skip("OpenSSL with SLH-DSA support is required for the two-backend comparison")
    for j, p in enumerate(transition.proofs):
        signer.check(p, True)
        for target in MUTATIONS:
            for q in mutations(signer, transition, target, j):
                # Foreign key verifies; only its fingerprint binding fails. Other variants fail Pure/empty.
                signer.check(q, target == "pk")
                assert (keccak(q.pk) == transition.after.key_ids[q.index]) is (target != "pk")


def exercise_mutation(signer, tx, target):
    pre = tx.world()
    tx.success(w.run(pre, tx.wire()))
    for j in range(len(tx.proofs)):
        for changed in mutations(signer, tx, target, j):
            proofs = tx.proofs[:j] + (changed,) + tx.proofs[j + 1 :]
            wire = tx.prefix + b"".join(q.wire() for q in proofs)
            assert len(wire) == len(tx.wire()) and wire != tx.wire()
            spec.decode(wire)
            encoding.parse_operation(wire)
            w.assert_revert(w.run(pre, wire), pre, "BadAuth")


@pytest.mark.parametrize("target", MUTATIONS)
def test_birthpq_native_possession_transition(signer, transition, target):
    """Spec lines 1673-1675, 2130-2142, 2271-2286, 3369-3371. Full native positive then exact atomic negative."""
    exercise_mutation(signer, transition, target)


@pytest.mark.parametrize("target", MUTATIONS)
def test_birthpq_real_verifier_transition(monkeypatch, signer, transition, target):
    """Verify the machine's possession digests with the independent OpenSSL backend."""
    monkeypatch.setattr(machine, "slh", signer.openssl)
    exercise_mutation(signer, transition, target)


@pytest.mark.parametrize("pattern", range(16))
def test_birthpq_multikey_proof_order(signer, pattern):
    """Spec lines 2271-2277, 2291-2295, 3395-3398. Every subset of the four positions can need a proof."""
    ids = [signer.ids[2 + i] if pattern & (1 << i) else ZERO for i in range(4)]
    # Keep or move one old ID when possible. An empty mask needs both old IDs for quorum.
    retained = (signer.ids[1], signer.ids[0]) if pattern == 0 else (signer.ids[1],)
    empty = (i for i, key in enumerate(ids) if key == ZERO)
    for i, key in zip(empty, retained, strict=False):
        ids[i] = key
    tx = certificate(signer, tuple(ids))
    pre = tx.world()
    tx.success(w.run(pre, tx.wire()))
    proofs = tx.proofs
    assert tuple(q.index for q in proofs) == tuple(i for i in range(4) if pattern & (1 << i))
    # One extra complete leg, even when the correct proof list is empty.
    wire = tx.wire() + tx.prefix[-spec.PQ_SIZE :]
    bad_wires = [wire]
    for j, proof in enumerate(proofs):
        variants = [(), (proof, proof)]
        variants.extend((replace(proof, index=i),) for i in range(4) if i != proof.index)
        for changed in variants:
            tail = proofs[:j] + changed + proofs[j + 1 :]
            bad_wires.append(tx.prefix + b"".join(q.wire() for q in tail))
        if j:
            tail = proofs[: j - 1] + (proof, proofs[j - 1]) + proofs[j + 1 :]
            bad_wires.append(tx.prefix + b"".join(q.wire() for q in tail))
    for wire in bad_wires:
        with pytest.raises(spec.Rejection) as err:
            spec.decode(wire)
        assert err.value.args == ("BadEncoding",)
        w.assert_revert(w.run(pre, wire), pre, "BadEncoding")


@pytest.mark.parametrize(
    ("old", "new", "step"),
    [
        ("a...", "b.c.", "8e: position 0 changed"),  # replace old ID, plus a proved addition
        ("a...", ".ac.", "8e: position 0 changed"),  # move
        ("a...", "..c.", "8e: position 0 changed"),  # remove
        ("a...", "aa..", "8f: additions"),  # copy retained ID
        ("....", "bb..", "8f: additions"),  # duplicate among new IDs
        ("....", "....", "8f: additions"),
        ("a...", "a...", "8f: additions"),
        ("ab..", "abc.", "8d: old vector"),
        ("abc.", "abcd", "8d: old vector"),
        ("abcd", "abcd", "8d: old vector"),
        ("abcd", "abce", "8d: old vector"),
    ],
)
def test_birthpq_r1c_bad_config(signer, old, new, step):
    """Spec lines 1644-1655, 2105-2134, 3471-3472. Real CONFIG pair and all on-wire additions are signed."""
    ids = dict(zip("abcde.", (*signer.ids[:5], ZERO), strict=True))
    tx = reserve(signer, tuple(ids[k] for k in old), tuple(ids[k] for k in new))
    pre = tx.world()
    wire = tx.wire()
    assert spec.decode(wire)["block"]["reserve_proofs"] == tuple(
        dict(index=q.index, pk=q.pk, sig=q.sig) for q in tx.proofs
    )
    wires = [wire]
    # A has no slot for a replacement proof. Also offer every changed nonzero
    # key's genuine proof: R1-c must still fail before consuming the proof list.
    replacements = [
        reserve_proof(signer, tx.before, tx.after, config_digest(tx.before, tx.after), i)
        for i, (v, key_id) in enumerate(zip(tx.before.key_ids, tx.after.key_ids, strict=True))
        if v != ZERO and key_id != ZERO and v != key_id
    ]
    if replacements:
        all_proofs = sorted((*tx.proofs, *replacements), key=lambda q: q.index)
        wires.append(tx.prefix + b"".join(q.wire() for q in all_proofs))
    for candidate in wires:
        with pytest.raises(GlauxError) as err:
            machine.plan_call(pre, w.context(), tx.before.address, candidate, 0, w.ORIGIN, profile=V04)
        assert err.value.code is ErrorCode.BAD_CONFIG and err.value.detail == "CONFIG " + step
        w.assert_revert(w.run(pre, candidate, profile=V04), pre, "BadConfig")


@pytest.mark.parametrize("count", (0, 1))
def test_birthpq_certificate_needs_quorum(signer, count):
    """Spec lines 2265-2268, 2291-2294. Signed old authority and proofs of every new ID cannot install <2."""
    tx = certificate(signer, (signer.ids[2] if count else ZERO, ZERO, ZERO, ZERO))
    pre = tx.world()
    wire = tx.wire()
    spec.decode(wire)
    with pytest.raises(GlauxError) as err:
        machine.plan_call(pre, w.context(), tx.before.address, wire, 0, w.ORIGIN, profile=V04)
    assert err.value.code is ErrorCode.BAD_CONFIG and err.value.detail == "3c: key ids"
    w.assert_revert(w.run(pre, wire, profile=V04), pre, "BadConfig")
