# SPDX-License-Identifier: MIT
"""Wire-level account conformance for the reserve operations (spec §5.6, §6.2, §7.7–7.8)."""

from __future__ import annotations

from dataclasses import dataclass, replace
from functools import cache
from itertools import combinations

import pytest
from eth_utils import keccak

from scripts.oracle.glaux_oracle import encoding, machine, slh
from scripts.oracle.glaux_oracle.errors import ErrorCode, GlauxError
from scripts.oracle.glaux_oracle.world import WorldState
from scripts.oracle.tests import world_support as w

LEG = 1 + 32 + 7856
PAIR = 2 * LEG
ACCOUNT = w.Config(salt=w.ZERO).address
SIGNER = w.PqSigner()
MAX_EPOCH = 2**32 - 1
ROWS = ("curve3", "pq", "migra", "spend", "module")
CERT_MODES = ("curve3", "curve4", "pq", "prefix")
NAMES = {
    "curve3": "pqCert",
    "curve4": "pqCert",
    "pq": "pqCert",
    "prefix": "migra",
    "migra": "migra",
    "spend": "pqSpend",
    "module": "pqSetModule",
}
CALLS = ((w.RECIPIENT, 0, b""),)


def splice(data: bytes, at: int, size: int, new: bytes) -> bytes:
    """Replace exactly one field, preserving both neighboring byte strings."""
    assert 0 <= at <= at + size <= len(data)
    return data[:at] + new + data[at + size :]


def flip(data: bytes, at: int) -> bytes:
    return splice(data, at, 1, bytes([data[at] ^ 1]))


@cache
def config(mode: str, mask: int = 6) -> w.Config:
    """Use all four physical positions, including holes in the middle."""
    keys = tuple(w.Key(3, i + 1) for i in range(4 if mode == "curve4" else 3))
    ids = tuple(value if mask & (1 << i) else w.ZERO for i, value in enumerate(SIGNER.key_ids))
    return w.Config(keys=keys, salt=w.ZERO, key_ids=ids, pq_epoch=1)


def snapshot(cfg: w.Config, mode: str, *, nonce: int = 0) -> WorldState:
    state = w.pq_state(cfg, mode_pq=mode in ("pq", "spend", "module"), rotated=True, nonce=nonce)
    return w.make_world(cfg, account=ACCOUNT, state=state)


def reject(pre: WorldState, data: bytes, error: str) -> None:
    """Check the external error, all accounts, storage, balances, logs and child calls."""
    result = w.run(pre, data, to=ACCOUNT)
    w.assert_revert(result, pre, error)
    assert all(frame.to != w.RECIPIENT for frame in result.frames)


@dataclass(frozen=True)
class Site:
    """Offset and independently signed digest of one authorization."""

    offset: int
    digest: bytes


@dataclass(frozen=True)
class Packet:
    cfg: w.Config
    mode: str
    wire: bytes
    sites: tuple[Site, ...]
    successors: tuple[w.Config, ...]

    def success(self, pre: WorldState, wire: bytes) -> None:
        """Check exact account slots, event payloads in order and call dispatch."""
        result = w.run(pre, wire, to=ACCOUNT)
        assert result.status == "success", result.returndata.hex()
        storage = dict(pre.accounts[ACCOUNT].storage)
        events = []
        for cfg in self.successors:
            storage[w.ROOT_SLOT] = int.from_bytes(cfg.pq_root)
            if self.mode.startswith("curve"):
                storage[w.STATE_SLOT] = (
                    (storage[w.STATE_SLOT] & (2**64 - 1)) | w.ROTATED | (int.from_bytes(cfg.c) & ~(2**64 - 1))
                )
            events.append(
                ((keccak(text="PqChanged(uint32,bytes32[4])"),), w.word(cfg.pq_epoch) + b"".join(cfg.key_ids))
            )
        if self.mode in ("migra", "prefix"):
            storage[w.STATE_SLOT] |= w.MODE_PQ
            events.append(((keccak(text="Migrated(address,bytes32,bytes32)"),), bytes(96)))
        elif self.mode == "module":
            storage[w.MODULE_SLOT] = (1 << 160) | int.from_bytes(w.MODULE)
            storage[w.MODULE_HASH_SLOT] = int.from_bytes(keccak(b"module"))
            events.append(
                (
                    (keccak(text="ModuleChanged(uint32,address,bytes32,bytes32)"),),
                    w.word(1) + w.MODULE.rjust(32, b"\0") + keccak(b"module") + w.ZERO,
                )
            )
        elif self.mode == "spend":
            storage[w.STATE_SLOT] += 1
            events.append(((self.sites[-1].digest,), b""))
        assert result.world.accounts[ACCOUNT].storage == storage
        assert all(log.address == ACCOUNT for log in result.events)
        assert [(log.topics, log.data) for log in result.events] == events
        assert sum(frame.to == w.RECIPIENT for frame in result.frames) == int(self.mode == "spend")
        assert all(entry.balance == result.world.accounts[addr].balance for addr, entry in pre.accounts.items())


@cache
def packet(mode: str, k: int = 0, mask: int = 6) -> Packet:
    """Construct the bytes and track field boundaries while emitting them (spec §5.6)."""
    cfg = config(mode, mask)
    current = cfg
    pair = tuple(i for i in range(4) if mask & (1 << i))[:2]
    sites = []
    successors = []
    wire = w.sel(NAMES[mode])
    if mode in CERT_MODES or mode == "migra":
        wire += bytes([k])
    for _ in range(k):
        after = replace(current, pq_epoch=current.pq_epoch + 1)
        d = w.digest(w.PQ_CERT_TYPE, ACCOUNT, ["bytes32", "bytes32"], [current.pq_root, after.pq_root])
        opening = current.hash_opening() if mode.startswith("curve") else w.pq_opening(current)
        wire += opening + b"".join(current.key_ids)
        sites.append(Site(len(wire), d))
        wire += SIGNER.pair(d, pair)
        successors.append(after)
        current = after
    if mode in ("migra", "prefix", "module", "spend"):
        if mode == "spend":
            wire += w.DEADLINE.to_bytes(5, "big") + w.pq_opening(current)
            d = w.pq_spend_digest(current, ACCOUNT, calls=CALLS)
        elif mode == "module":
            wire += w.pq_opening(current) + w.MODULE + keccak(b"module") + w.ZERO
            d = w.digest(
                w.PQ_MODULE_TYPE,
                ACCOUNT,
                ["bytes32", "uint32", "address", "bytes32", "bytes32"],
                [current.pq_root, 1, w.MODULE, keccak(b"module"), w.ZERO],
            )
        else:
            wire += w.pq_opening(current) + bytes(84)
            d = w.digest(w.MIGRA_TYPE, ACCOUNT, ["bytes32", "address", "bytes32", "bytes32"],
                         [current.pq_root, bytes(20), w.ZERO, w.ZERO])
        sites.append(Site(len(wire), d))
        wire += SIGNER.pair(d, pair)
        if mode == "spend":
            wire += w.calls_bytes(CALLS)
    return Packet(cfg, mode, wire, tuple(sites), tuple(successors))


CONTEXTS = [(mode, k) for mode in CERT_MODES for k in range(1, 5)]
CONTEXTS += [("migra", 0), ("spend", 0), ("module", 0)]
MASKS = [mask for mask in range(16) if mask.bit_count() >= 2]


@pytest.mark.parametrize("mask", MASKS)
@pytest.mark.parametrize("mode,k", CONTEXTS)
def test_ordered_and_reversed_pairs(mode: str, k: int, mask: int) -> None:
    """For each occupied pair and site change only the order of two fully signed legs."""
    p = packet(mode, k, mask)
    pre = snapshot(p.cfg, mode)
    for site in p.sites:
        for a, b in combinations((i for i in range(4) if mask & (1 << i)), 2):
            signed = SIGNER.pair(site.digest, (a, b))
            ordered = splice(p.wire, site.offset, PAIR, signed)
            p.success(pre, ordered)
            swapped = signed[LEG:] + signed[:LEG]
            parsed, end = encoding.parse_pq_pair(swapped, 0)
            assert (parsed.a.index, parsed.b.index, end) == (b, a, PAIR)
            reject(pre, splice(ordered, site.offset, PAIR, swapped), "BadAuth")


class UnexpectedVerification(Exception):
    """The pair reached the cryptographic backend."""


@pytest.mark.parametrize("mode,k", CONTEXTS)
def test_pair_predicates_before_slh(mode: str, k: int, monkeypatch: pytest.MonkeyPatch) -> None:
    """Calibrate a tripwire at each site, allowing genuine checks of preceding certificates."""
    p = packet(mode, k)
    pre = snapshot(p.cfg, mode)
    real_verify = slh.verify
    for site in p.sites:
        pair = p.wire[site.offset : site.offset + PAIR]
        left, right = pair[:LEG], pair[LEG:]
        # The occupied positions are 1 and 2. Both null-index variants preserve strict order.
        variants = (
            right + left,
            left + left,
            right + right,
            b"\0" + left[1:] + right,
            left + b"\3" + right[1:],
            flip(pair, 1),
            flip(pair, LEG + 1),
        )
        calls = []

        def tripwire(pk: bytes, message: bytes, sig: bytes, context: bytes = b"") -> bool:
            calls.append(message)
            if message == site.digest:
                raise UnexpectedVerification
            return real_verify(pk, message, sig, context)

        with monkeypatch.context() as patch:
            patch.setattr(slh, "verify", tripwire)
            with pytest.raises(UnexpectedVerification):
                w.run(pre, p.wire, to=ACCOUNT)
            earlier = tuple(calls[:-1])
            for variant in variants:
                parsed, end = encoding.parse_pq_pair(variant, 0)
                assert (parsed.a.index, parsed.b.index, end) == (variant[0], variant[LEG], PAIR)
                calls.clear()
                reject(pre, splice(p.wire, site.offset, PAIR, variant), "BadAuth")
                assert tuple(calls) == earlier


@pytest.mark.parametrize("mode,k", CONTEXTS)
def test_single_false_signature_each_leg(mode: str, k: int) -> None:
    """Flip a signature byte on exactly one leg at each position, including the final tail."""
    p = packet(mode, k)
    pre = snapshot(p.cfg, mode)
    for site in p.sites:
        for offset in (33, LEG + 33):
            reject(pre, flip(p.wire, site.offset + offset), "BadAuth")


@pytest.mark.parametrize("mode", ROWS)
def test_synthetic_equal_fingerprints_before_slh(mode: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only a synthetic old root can contain [K,K,L,0] (spec §6.2, §11.2)."""
    base = config(mode)
    key, other = SIGNER.key_ids[:2]
    cfg = replace(base, key_ids=(key, key, other, w.ZERO))
    pre = snapshot(cfg, mode)
    if mode in ("curve3", "pq"):
        # The proposed vector must itself pass the independent new-vector check.
        new = (key, w.ZERO, other, w.ZERO)
        opening = cfg.hash_opening() if mode == "curve3" else w.pq_opening(cfg)
        head = w.sel("pqCert") + b"\1" + opening + b"".join(new)
        tail = b""
    else:
        p = packet(mode)
        head = p.wire[: p.sites[0].offset]
        off = 9 if mode == "spend" else 5 if mode == "migra" else 4
        head = splice(head, off, 132, w.pq_opening(cfg))
        tail = p.wire[p.sites[0].offset + PAIR :]
    # Same pk on both legs satisfies both hash bindings. Signatures are opaque before SLH.
    pk = SIGNER.public(0)
    leg = pk + bytes(7856)
    wire = head + b"\0" + leg + b"\1" + leg + tail

    def forbidden(*args: object) -> bool:
        raise UnexpectedVerification

    monkeypatch.setattr(slh, "verify", forbidden)
    # Same pre-state and key on the left; selecting L on the right reaches the backend.
    with pytest.raises(UnexpectedVerification):
        w.run(pre, head + b"\0" + leg + b"\2" + SIGNER.public(1) + bytes(7856) + tail, to=ACCOUNT)
    reject(pre, wire, "BadAuth")


@cache
def introduced(mode: str) -> tuple[bytes, w.Config]:
    """Introduce two previously absent keys at positions 0 and 3."""
    cfg = config(mode)
    return w.pq_cert_block(
        cfg, SIGNER.key_ids, SIGNER, account=ACCOUNT, mode_pq=not mode.startswith("curve"), pair=(1, 2)
    )


CERT_ORDER = (
    ("1-2", "BadState"),
    ("2-3a", "BadEncoding"),
    ("3a-3e", "BadConfig"),
    ("3b-3g", "BadConfig"),
    ("3c-3e", "BadConfig"),
    ("3d-3g", "Overflow"),
    ("3e-order-3g", "BadAuth"),
    ("3e-signature-3g", "BadAuth"),
    ("3g-j-jnext", "BadAuth"),
    ("3e-next-3a", "BadAuth"),
    ("3e-4", "BadAuth"),
    ("3g-4", "BadAuth"),
)


@pytest.mark.parametrize("steps,error", CERT_ORDER)
def test_certificate_precedence(steps: str, error: str) -> None:
    """Two simultaneous defects in standalone transport (spec §7.7)."""
    cfg = config("curve3")
    pre = snapshot(cfg, "curve3")
    opening = cfg.hash_opening()
    start = len(opening) + 128
    proof = start + PAIR
    block, _ = introduced("curve3")
    header = w.sel("pqCert") + b"\1"
    slots = pre.accounts[ACCOUNT].storage
    if steps == "1-2":
        slots[w.STATE_SLOT] &= ~w.ANCHORED
        wire = w.sel("pqCert") + b"\5" + block
    elif steps == "2-3a":
        bad_commitment = flip(block, 1)
        reject(pre, w.pq_certs((bad_commitment,)), "BadConfig")
        wire = w.sel("pqCert") + b"\5" + bad_commitment
    elif steps == "3a-3e":
        wire = header + splice(flip(block, 1), start, 1, b"\4")
    elif steps == "3b-3g":
        slots[w.ROOT_SLOT] ^= 1
        wire = header + splice(block, proof, 1, b"\4")
    elif steps == "3c-3e":
        duplicate = splice(block, len(opening), 32, SIGNER.key_ids[1])
        wire = header + splice(duplicate, start, 1, b"\4")
    elif steps == "3d-3g":
        cfg = replace(cfg, pq_epoch=MAX_EPOCH)
        pre = snapshot(cfg, "curve3")
        wire = header + cfg.hash_opening() + splice(block, proof, 1, b"\4")[len(opening) :]
    elif steps == "3e-order-3g":
        a, b = block[start : start + LEG], block[start + LEG : proof]
        wire = header + block[:start] + b + a + b"\4" + block[proof + 1 :]
    elif steps == "3e-signature-3g":
        wire = header + flip(block, start + 33)[: proof + LEG - 1]
    elif steps == "3g-j-jnext":
        wire = header + flip(block, proof + 33)[:-1]
    elif steps == "3e-next-3a":
        wire = w.pq_certs((flip(block, start + 33), b"\xff"))
    elif steps == "3e-4":
        wire = header + flip(block, start + LEG + 33) + b"!"
    elif steps == "3g-4":
        wire = header + flip(block, proof + 33) + b"!"
    else:
        raise ValueError(steps)
    reject(pre, wire, error)


MIGRA_ORDER = (
    ("1-2", "BadState"),
    ("2-3", "BadEncoding"),
    ("3e-5", "BadAuth"),
    ("3g-4", "BadAuth"),
    ("4-5", "BadConfig"),
    ("5-6", "BadEncoding"),
    ("6-7", "BadConfig"),
)


@pytest.mark.parametrize("steps,error", MIGRA_ORDER)
def test_migration_precedence(steps: str, error: str) -> None:
    """Exercise both the staged certificate authority and final migration authority (spec §7.8)."""
    p = packet("migra")
    pre = snapshot(p.cfg, "migra")
    wire = p.wire
    if steps == "1-2":
        pre.accounts[ACCOUNT].storage[w.STATE_SLOT] |= w.MODE_PQ
        wire = splice(wire, 4, 1, b"\5")
    elif steps == "2-3":
        batch = packet("prefix", 1)
        wrong_root = flip(batch.wire, 5)  # Valid nonzero epoch, wrong full root.
        reject(pre, wrong_root, "BadConfig")
        wire = splice(wrong_root, 4, 1, b"\5")
    elif steps == "3e-5":
        batch = packet("prefix", 1)
        wire = flip(batch.wire, batch.sites[0].offset + 33) + b"!"
    elif steps == "3g-4":
        block, after = introduced("prefix")
        tail = w.pq_migra(after, SIGNER, account=ACCOUNT, certificates=(block,), pair=(1, 2))
        wire = flip(flip(tail, 5 + len(block) - LEG + 33), 5 + len(block) + 3)
    elif steps == "4-5":
        pre.accounts[ACCOUNT].storage[w.ROOT_SLOT] ^= 1
        wire = wire[:-1]
    elif steps == "5-6":
        wire = flip(wire, 5 + 132 + 20) + b"!"
    elif steps == "6-7":
        # Single structural auth fault, independent of the invalid module/hash combination.
        invalid_hash = b"\1" + bytes(31)
        d = w.digest(w.MIGRA_TYPE, ACCOUNT, ["bytes32", "address", "bytes32", "bytes32"],
                     [p.cfg.pq_root, bytes(20), invalid_hash, w.ZERO])
        signed = SIGNER.pair(d, (1, 2))
        wire = wire[: 5 + 132 + 20] + invalid_hash + w.ZERO + signed[LEG:] + signed[:LEG]
    else:
        raise ValueError(steps)
    reject(pre, wire, error)


SPEND_ORDER = (
    ("1-2", "BadState"),
    ("2-3", "BadEncoding"),
    ("3-4", "Expired"),
    ("4-5", "BadConfig"),
    ("5-6", "Overflow"),
    ("6-7", "BadAuth"),
)


@pytest.mark.parametrize("steps,error", SPEND_ORDER)
def test_spend_precedence(steps: str, error: str) -> None:
    """Validate the order down to the signed call gas floor (spec §7.8)."""
    p = packet("spend")
    pre = snapshot(p.cfg, "spend")
    slots = pre.accounts[ACCOUNT].storage
    wire = p.wire
    if steps == "1-2":
        slots[w.STATE_SLOT] &= ~w.MODE_PQ
        wire = wire[:-1]
    elif steps == "2-3":
        wire = w.pq_spend(p.cfg, SIGNER, account=ACCOUNT, valid_until=999, calls=CALLS, pair=(1, 2)) + b"!"
    elif steps == "3-4":
        slots[w.ROOT_SLOT] ^= 1
        wire = w.pq_spend(p.cfg, SIGNER, account=ACCOUNT, valid_until=0, calls=CALLS, pair=(1, 2))
    elif steps == "4-5":
        slots[w.ROOT_SLOT] ^= 1
        slots[w.STATE_SLOT] |= w.MAX_NONCE
    elif steps == "5-6":
        slots[w.STATE_SLOT] |= w.MAX_NONCE
        at = p.sites[0].offset
        d = w.pq_spend_digest(p.cfg, ACCOUNT, nonce=w.MAX_NONCE, calls=CALLS)
        signed = SIGNER.pair(d, (1, 2))
        wire = splice(wire, at, PAIR, signed[LEG:] + signed[:LEG])
    elif steps == "6-7":
        # minCallGas exceeds the transaction gas limit. Sign its actual digest with
        # both keys, then corrupt only one signature. Gas consumption is an EVM observable.
        gas = 2**32 - 1
        calls_hash = keccak(
            keccak(keccak(text=w.CALL_TYPE) + w.RECIPIENT.rjust(32, b"\0") + w.word(0) + w.word(gas) + keccak(b""))
        )
        d = w.digest(
            w.PQ_SPEND_TYPE,
            ACCOUNT,
            ["bytes32", "uint256", "uint64", "uint40", "bytes32"],
            [p.cfg.pq_root, 1, 0, w.DEADLINE, calls_hash],
        )
        at = p.sites[0].offset
        wire = wire[:at] + flip(SIGNER.pair(d, (1, 2)), 33) + splice(wire[at + PAIR :], 22, 4, gas.to_bytes(4, "big"))
    else:
        raise ValueError(steps)
    reject(pre, wire, error)


MODULE_ORDER = (
    ("1-2", "BadState"),
    ("2-3", "BadEncoding"),
    ("3-4", "BadConfig"),
    ("4-5", "BadConfig"),
    ("5-6", "BadState"),
)


@pytest.mark.parametrize("steps,error", MODULE_ORDER)
def test_module_precedence(steps: str, error: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Overlapping defects in the module transport (spec §7.8)."""
    p = packet("module")
    pre = snapshot(p.cfg, "module")
    slots = pre.accounts[ACCOUNT].storage
    wire = p.wire
    if steps == "1-2":
        slots[w.STATE_SLOT] &= ~w.MODE_PQ
        wire = wire[:-1]
    elif steps == "2-3":
        slots[w.ROOT_SLOT] ^= 1
        wire += b"!"
    elif steps == "3-4":
        slots[w.ROOT_SLOT] ^= 1
        wire = w.pq_module(p.cfg, SIGNER, account=ACCOUNT, module=bytes(20), pair=(1, 2))
        # Both failures return BadConfig. Observe the module check on the single-defect
        # control and require zero calls when the stale root is present as well.
        calls = []
        real_check = machine.valid_module_pair

        def observed(module: bytes, module_hash: bytes) -> bool:
            calls.append((module, module_hash))
            return real_check(module, module_hash)

        monkeypatch.setattr(machine, "valid_module_pair", observed)
        reject(snapshot(p.cfg, "module"), wire, "BadConfig")
        assert calls == [(bytes(20), keccak(b"module"))]
        calls.clear()
        reject(pre, wire, error)
        assert not calls
        return
    elif steps == "4-5":
        slots[w.MODULE_SLOT] = MAX_EPOCH << 160
        wire = splice(wire, 136, 20, bytes(20))
    elif steps == "5-6":
        slots[w.MODULE_SLOT] = MAX_EPOCH << 160
        at = p.sites[0].offset
        wire = wire[:at] + wire[at + LEG :] + wire[at : at + LEG]
    else:
        raise ValueError(steps)
    reject(pre, wire, error)


@pytest.mark.parametrize("mode", CERT_MODES)
def test_extra_proof_before_next_opening(mode: str) -> None:
    """Decode a repeated proof as the next opening, starting at its index byte (spec §5.6)."""
    cfg = config(mode)
    block, following = introduced(mode)
    extra = block[-2 * LEG : -LEG]  # First newly introduced position is zero.
    assert extra[0] == 0
    pre = snapshot(cfg, mode)
    if mode.startswith("curve"):
        # n=0 cannot begin a HashOpening, even with a whole valid certificate behind it.
        error = "BadEncoding"
    else:
        # index || pk[:3] gives a nonzero epoch; the following 128 bytes give a
        # canonical vector, but its root differs from the staged successor.
        epoch = int.from_bytes(extra[:4])
        ids = tuple(extra[i : i + 32] for i in range(4, 132, 32))
        assert epoch and any(x != w.ZERO for x in ids)
        assert keccak(b"\x12" + extra[:132]) != following.pq_root
        error = "BadConfig"
    second, last = w.pq_cert_block(
        following, following.key_ids, SIGNER, account=ACCOUNT, mode_pq=not mode.startswith("curve"), pair=(1, 2)
    )
    blocks = (block + extra, second)
    if mode == "prefix":
        reject(pre, w.pq_migra(last, SIGNER, account=ACCOUNT, certificates=blocks), error)
        # The very same 132 bytes are also consumed as the final migration opening.
        reject(pre, w.pq_migra(following, SIGNER, account=ACCOUNT, certificates=(block + extra,)), error)
    else:
        reject(pre, w.pq_certs(blocks), error)
        reject(pre, w.pq_certs((block + extra,)), "BadEncoding")


@pytest.mark.parametrize("mode", (*CERT_MODES, "migra", "module", "spend"))
def test_other_mode_opening(mode: str) -> None:
    """Derive the first broken field from the width and order of the selected grammar."""
    p = packet(mode, int(mode in CERT_MODES))
    cfg = p.cfg
    offset = 9 if mode == "spend" else 4 if mode == "module" else 5
    if mode.startswith("curve"):
        # The high byte of epoch 1 is 0, which is not n in {3,4}.
        wire = splice(p.wire, offset, len(cfg.hash_opening()), w.pq_opening(cfg))
        error = "BadEncoding"
    else:
        if mode == "spend":
            # In a four-slot HashOpening byte 132 is the last epoch byte.
            # The spend parser takes this 255 for the first PqSig.index.
            cfg = replace(config("curve4"), pq_epoch=255)
        opening = cfg.hash_opening()
        assert int.from_bytes(opening[:4]) and any(opening[4:132])
        assert keccak(b"\x12" + opening[:132]) != cfg.pq_root
        wire = splice(p.wire, offset, 132, opening)
        if mode in ("module", "spend"):
            # Module has a fixed-width suffix and cannot consume the extra bytes.
            error = "BadEncoding"
        else:
            error = "BadConfig"
    reject(snapshot(cfg, mode), wire, error)


@pytest.mark.parametrize("mode", ROWS)
def test_bad_indices_lengths_and_trailing_bytes(mode: str) -> None:
    """Both transported indices range over the entire invalid byte domain (spec §5.6)."""
    p = packet(mode, int(mode in CERT_MODES))
    pre = snapshot(p.cfg, mode)
    at = p.sites[0].offset
    for index in range(4, 256):
        for offset in (at, at + LEG):
            reject(pre, splice(p.wire, offset, 1, bytes([index])), "BadEncoding")
    for tail in (b"\0", bytes(LEG)):
        reject(pre, p.wire + tail, "BadEncoding")


@pytest.mark.parametrize("mode", (*CERT_MODES, "migra", "spend", "module"))
def test_opening_single_byte_flips(mode: str) -> None:
    """Change each opening byte in isolation, including the epoch/canonicality boundary."""
    p = packet(mode, int(mode in CERT_MODES))
    pre = snapshot(p.cfg, mode)
    at = 9 if mode == "spend" else 4 if mode == "module" else 5
    long = mode.startswith("curve")
    opening = p.cfg.hash_opening() if long else w.pq_opening(p.cfg)
    epoch = 1 + 32 * len(p.cfg.keys) if long else 0
    for i in range(len(opening)):
        # n=3 becomes 2; n=4 becomes 5. Epoch 1 becomes 0 with occupied slots.
        error = "BadEncoding" if (long and i == 0) or i == epoch + 3 else "BadConfig"
        reject(pre, flip(p.wire, at + i), error)


@pytest.mark.parametrize("mode", (*ROWS, "prefix"))
def test_all_truncated_prefixes(mode: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Cut at every byte; before four bytes the dispatch rules apply (spec §5.6, §5.9)."""
    p = packet(mode, int(mode in CERT_MODES))
    pre = snapshot(p.cfg, mode)
    boundaries = {4}
    offset = 9 if mode == "spend" else 4 if mode == "module" else 5
    widths = [1, 32, 32, 32, 4, 32, 32, 32, 32, 32] if mode == "curve3" else [4, 32, 32, 32, 32]
    if mode in CERT_MODES:
        block, following = introduced(mode)
        widths += [32] * 4 + [1, 32, 7856] * 4
        if mode == "prefix":
            second, end = w.pq_cert_block(
                following, following.key_ids, SIGNER, account=ACCOUNT, mode_pq=True, pair=(1, 2)
            )
            wire = w.pq_migra(end, SIGNER, account=ACCOUNT, certificates=(block, second), pair=(1, 2))
            widths += [4] + [32] * 8 + [1, 32, 7856] * 2
            widths += [4] + [32] * 4 + [20, 32, 32] + [1, 32, 7856] * 2
        else:
            wire = w.pq_certs((block,))
    else:
        wire = p.wire
        if mode != "spend":
            widths += [20, 32, 32]
        widths += [1, 32, 7856] * 2
        if mode == "spend":
            widths += [1, 20, 1, 4, 3]
    for width in widths:
        boundaries.update((offset, offset + 1, offset + width - 1, offset + width))
        offset += width
    assert offset == len(wire)
    assert w.run(pre, b"", to=ACCOUNT).status == "success"
    for cut in (1, 2, 3):
        reject(pre, wire[:cut], "NoModule")
    # Real backend at field boundaries, including truncation after complete proofs.
    for cut in sorted(boundaries):
        if cut < len(wire):
            reject(pre, wire[:cut], "BadEncoding")
    reject(pre, wire + b"!", "BadEncoding")
    # The pure planning entry avoids copying a complete world for every prefix.
    # Only the expensive primitive is stubbed; index, hash and order predicates stay live.
    ctx = w.context()
    monkeypatch.setattr(slh, "verify", lambda *args: True)
    for cut in range(4, len(wire)):
        with pytest.raises(GlauxError) as caught:
            machine.plan_call(pre, ctx, ACCOUNT, wire[:cut], 0, w.ORIGIN, profile=machine.Profile.SPEC)
        assert caught.value.code is ErrorCode.BAD_ENCODING, cut


@pytest.mark.parametrize("mode", ROWS)
def test_wrong_signature_domain(mode: str) -> None:
    """Only one leg changes family, Pure context or signing mode (spec §5.7, §6.1)."""
    p = packet(mode, int(mode in CERT_MODES))
    site = p.sites[0]
    sk, pk = slh.keypair(bytes([2]) * 48)  # Public fixture seed for position 1.
    assert pk == p.wire[site.offset + 1 : site.offset + 33]
    other = packet("module" if mode == "spend" else "spend").sites[0].digest
    assert other != site.digest
    signatures = (SIGNER.sign(1, other), slh.sign(sk, site.digest, b"other"), slh.hash_sign(sk, site.digest))
    for sig in signatures:
        reject(snapshot(p.cfg, mode), splice(p.wire, site.offset + 33, 7856, sig), "BadAuth")


@pytest.mark.parametrize("mode", ("pq", "migra"))
def test_invalid_counts(mode: str) -> None:
    """Zero is allowed only in migration; five through 255 exceed either limit."""
    p = packet(mode, int(mode == "pq"))
    pre = snapshot(p.cfg, mode)
    for k in range(5, 256):
        reject(pre, splice(p.wire, 4, 1, bytes([k])), "BadEncoding")
    if mode == "pq":
        reject(pre, w.sel("pqCert") + b"\0", "BadEncoding")


def test_malformed_calls() -> None:
    """Counts, canonical value, minimum gas and data length are checked before authorization."""
    p = packet("spend")
    pre = snapshot(p.cfg, "spend")
    head = p.wire[: p.sites[0].offset + PAIR]
    call = w.calls_bytes(CALLS)
    for count in (0, 2, 255):
        reject(pre, head + bytes([count]) + call[1:], "BadEncoding")
    for body in (
        splice(call, 21, 1, b"\x21"),
        splice(call, 21, 1, b"\1\0"),
        splice(call, 22, 4, bytes(4)),
        call[:25],
        call[:-1] + b"\1",
    ):
        reject(pre, head + body, "BadEncoding")


@pytest.mark.parametrize("mode", CERT_MODES)
def test_proof_list_and_staged_roots(mode: str) -> None:
    """Proof lists have no count; the next certificate must open exactly the staged root."""
    cfg = config(mode)
    pre = snapshot(cfg, mode)
    block, following = introduced(mode)
    first, second = block[-2 * LEG : -LEG], block[-LEG:]
    following_block, last = w.pq_cert_block(
        following, following.key_ids, SIGNER, account=ACCOUNT, mode_pq=not mode.startswith("curve"), pair=(1, 2)
    )

    def transport(blocks: tuple[bytes, ...], final: w.Config) -> bytes:
        if mode == "prefix":
            return w.pq_migra(final, SIGNER, account=ACCOUNT, certificates=blocks, pair=(1, 2))
        return w.pq_certs(blocks)

    for proofs in (second + first, first + first):
        reject(pre, transport((block[: -2 * LEG] + proofs,), following), "BadEncoding")
    reject(pre, transport((block, block), last), "BadConfig")
    reject(pre, transport((following_block, block), last), "BadConfig")
    # Remove and then reintroduce a key. Its original possession proof names old roots.
    remove, removed = w.pq_cert_block(
        following, cfg.key_ids, SIGNER, account=ACCOUNT, mode_pq=not mode.startswith("curve"), pair=(1, 2)
    )
    again, end = w.pq_cert_block(
        removed, following.key_ids, SIGNER, account=ACCOUNT, mode_pq=not mode.startswith("curve"), pair=(1, 2)
    )
    replay = again[: -2 * LEG] + first + again[-LEG:]
    reject(pre, transport((block, remove, replay), end), "BadAuth")


def test_replay_and_mode_transitions() -> None:
    """Retain the actual post-migration world for replay and curve reserve rejection."""
    p = packet("migra")
    pre = snapshot(p.cfg, "migra")
    for mode in ("spend", "module"):
        reject(pre, packet(mode).wire, "BadState")
    result = w.run(pre, p.wire, to=ACCOUNT)
    assert result.status == "success"
    reject(result.world, p.wire, "BadState")
    block, _ = w.update(p.cfg, op=4, index=0, new_key_ids=SIGNER.key_ids, account=ACCOUNT)
    # The reserve update is well formed: before migration it reaches the vector rule (spec §6.2).
    reject(pre, w.sel("config") + block, "BadConfig")
    reject(result.world, w.sel("config") + block, "BadState")


@pytest.mark.parametrize("mode", ("curve3", "pq", "migra"))
def test_lost_key_subsets(mode: str) -> None:
    """Loss changes the available signatures, never the on-chain vector (spec §11.3)."""
    p = packet(mode, int(mode != "migra"), 15)
    pre = snapshot(p.cfg, mode)
    site = p.sites[0]
    for lost in range(16):
        available = [i for i in range(4) if not lost & (1 << i)]
        if len(available) >= 2:
            pair = SIGNER.pair(site.digest, tuple(available[:2]))
            p.success(pre, splice(p.wire, site.offset, PAIR, pair))
        else:
            # Each physical signature is genuine. With one survivor use it twice;
            # with no survivors use a foreign key in the two claimed positions.
            if available:
                index = available[0]
                pair = SIGNER.pair(site.digest, (index, index))
            else:
                pair = SIGNER.pair(site.digest, (0, 1), (4, 4))
            reject(pre, splice(p.wire, site.offset, PAIR, pair), "BadAuth")


@pytest.mark.parametrize("mode", ("curve3", "pq"))
def test_certificate_replay_after_vector_cycle(mode: str) -> None:
    """Return to the old slots at a new epoch and replay the original bytes (spec §6.2)."""
    start, intermediate = introduced(mode)
    cfg = config(mode)
    back, end = w.pq_cert_block(intermediate, cfg.key_ids, SIGNER, account=ACCOUNT, mode_pq=mode == "pq", pair=(1, 2))
    assert end.key_ids == cfg.key_ids and end.pq_epoch == cfg.pq_epoch + 2
    pre = snapshot(cfg, mode)
    result = w.run(pre, w.pq_certs((start, back)), to=ACCOUNT)
    assert result.status == "success"
    assert result.world.accounts[ACCOUNT].storage[w.ROOT_SLOT] == int.from_bytes(end.pq_root)
    reject(result.world, w.pq_certs((start,)), "BadConfig")


@pytest.mark.parametrize("mode", ROWS)
def test_synthetic_unused_counters(mode: str) -> None:
    """Saturate unrelated counters and check exact state, root and module words (spec §7.8)."""
    p = packet(mode, int(mode in CERT_MODES))
    pre = snapshot(p.cfg, mode)
    slots = pre.accounts[ACCOUNT].storage
    slots[w.STATE_SLOT] |= w.MAX_UPDATE << 40
    if mode != "spend":
        slots[w.STATE_SLOT] |= w.MAX_NONCE
    if mode in ("pq", "spend"):
        slots[w.MODULE_SLOT] = (MAX_EPOCH << 160) | int.from_bytes(w.MODULE)
        slots[w.MODULE_HASH_SLOT] = int.from_bytes(keccak(b"module"))
    p.success(pre, p.wire)


@pytest.mark.parametrize("mode", CERT_MODES)
def test_proof_grammar_for_every_new_subset(mode: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Enumerate all sixteen masks, including the empty list and gaps (spec §5.6, §7.7)."""
    cfg = config(mode, 15)
    pre = snapshot(cfg, mode)
    opening = cfg.hash_opening() if mode.startswith("curve") else w.pq_opening(cfg)
    public = tuple(SIGNER.public(4 + i) for i in range(4))
    sig = bytes(7856)
    pair = b"".join(bytes([i]) + SIGNER.public(i) + sig for i in (0, 1))
    monkeypatch.setattr(slh, "verify", lambda *args: True)
    for mask in range(16):
        new = tuple(keccak(public[i]) if mask & (1 << i) else cfg.key_ids[i] for i in range(4))
        end = replace(cfg, key_ids=new, pq_epoch=2)
        block = opening + b"".join(new) + pair
        positions = [i for i in range(4) if mask & (1 << i)]
        proofs = [bytes([i]) + public[i] + sig for i in positions]
        final_pk = tuple(public[i] if i in positions else SIGNER.public(i) for i in (0, 1))
        migra_tail = w.pq_opening(end) + bytes(84) + b"".join(bytes([i]) + pk + sig for i, pk in enumerate(final_pk))
        header = w.sel(NAMES[mode]) + b"\1" + block
        tail = migra_tail if mode == "prefix" else b""
        data = header + b"".join(proofs) + tail
        assert w.run(pre, data, to=ACCOUNT).status == "success", (mode, mask)
        for j, index in enumerate(positions):
            # One wrong index in an otherwise complete list, including the singleton cases.
            bad = splice(data, len(header) + j * LEG, 1, bytes([(index + 1) % 4]))
            reject(pre, bad, "BadEncoding")
            reject(pre, header + b"".join(proofs[:j]) + proofs[j][:-1], "BadEncoding")
        if len(proofs) >= 2:
            reject(pre, header + proofs[1] + proofs[0] + b"".join(proofs[2:]) + tail, "BadEncoding")
