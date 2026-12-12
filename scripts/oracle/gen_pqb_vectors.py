# SPDX-License-Identifier: MIT
"""Generate self-contained account conformance vectors from public synthetic keys.

The initial account is the empty clone derived from the opening in its init call.
Every history declares its world: the account, its balance before the first
step, the clock and sender of every step, and the echo module. Infrastructure code belongs
to the four components and the three canonical contracts. With PQ mode active
the only supported module with code is the echo. A signed call of a spend names neither
infrastructure nor, with calldata, the account itself. A curve step carries no calldata. Its
recipe declares the action, the authorization (operation, new material, signed
nonce, voting seats and their public test scalars) and the transported opening
with its relation to the account. curve_data rebuilds the transaction from that
recipe, the account and the chain alone, and the generator executes those bytes.
In mutation shards each case independently replays the control prefix and its own
final transaction. The shard budget is the maximum for one such test. For the
synthetic counter-limit case, curveKeys contains public scalar numbers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
import tempfile
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from functools import lru_cache
from itertools import combinations
from pathlib import Path
from typing import Any, Protocol
from unittest.mock import patch

from eth_abi import encode as abi_encode

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.oracle.gen_birthpq import OpenSSL, hx, raw, unique_object
from scripts.oracle.glaux_oracle import commitment, consts, digest, encoding, machine, pq_proofs, slh, state, world
from scripts.oracle.glaux_oracle.errors import ErrorCode, GlauxError, OracleModelError, error_from_returndata
from scripts.oracle.tests import world_support as w

Doc = dict[str, Any]
Ids = tuple[bytes, ...]
Pair = tuple[int, int]
ZERO = bytes(32)
EMPTY = bytes(20)
#: The account semantics every history is executed under, passed explicitly to `world.apply_action`.
CORPUS_PROFILE = machine.Profile.V04
IMPL, ENTRY, SOFT, VERIFIER, MODULE, OTHER = (i.to_bytes(20, "big") for i in range(0xA001, 0xA007))
COMPONENTS = dict(impl=IMPL, entry=ENTRY, p256Soft=SOFT, slhVerifier=VERIFIER)
ECHO_RUNTIME = bytes.fromhex("366000600037366000f3")
ECHO_HASH = digest.keccak(ECHO_RUNTIME)
CHAIN = 31337
CLOCK = 1000
FUNDS = 10**6
SCALARS = 5
SLOTS = dict(zip(("state", "pqRoot", "module", "moduleHash", "published"), world.ACCOUNT_SLOTS, strict=True))
LEG = 7889
BUDGET = 64
SPEC = {
    "VS-1": "spec §6.2:1770",
    "VS-2": "spec §11.2:3445",
    "VS-3": "spec §7.7:2433",
    "VS-4": "spec §7.8:2483",
    "VS-5": "spec §11.3:3614",
    "VS-6": "spec §7.8:2516",
    "VS-7": "spec §11.2:3468",
    "VS-8": "spec §11.3:3566",
    "VS-9": "spec §11.1:3287",
    "VS-10": "spec §5.6:1344",
    "VS-12": "spec §11.2:3480",
    "VS-13": "spec §11.3:3590",
    "VS-14": "spec §5.7",
}
MODES = ("det", "hedged")
FAMILIES = ("BIRTHPQ", "PQRESERVEKEY", "PQCERTKEY", "PQCERT", "MIGRA", "PQSPEND", "PQMODULE")
ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "test/vectors/pqb/PQB-MANIFEST.json"
DEFAULT_PINS = ROOT / "test/pq/PqbVectorPins.sol"
DEFAULT_SEED = "account-pq-1"


def _derive(seed: str, label: str, size: int) -> bytes:
    return hashlib.shake_256(b"glaux/pq/v1\0" + seed.encode() + b"\0" + label.encode()).digest(size)


def _hedged(
    backend: OpenSSL, seed: bytes, message: bytes, entropy: bytes, ctx: bytes, ph: str | None
) -> tuple[bytes, bytes]:
    pk = backend.key(seed)
    path = backend.path / "message"
    path.write_bytes(backend.message(message, ctx, ph))
    sig = backend.run(
        "pkeyutl",
        "-sign",
        "-rawin",
        "-in",
        path,
        "-inkey",
        backend.path / "key.der",
        "-keyform",
        "DER",
        "-pkeyopt",
        "hextest-entropy:" + entropy.hex(),
        "-pkeyopt",
        "message-encoding:0",
    ).stdout
    return pk, sig


class ProofSource(Protocol):
    records: dict[bytes, Doc]
    verify: Callable[[bytes, bytes, bytes], bool]

    def proof(self, family: str, index: int, kid: bytes, d: bytes, mode: str, variant: str = "") -> bytes: ...


class Signer:
    """Cache only genuine signatures checked by both independent verifiers."""

    def __init__(self, seed: str, backend: OpenSSL) -> None:
        self.seed = seed
        self.backend = backend
        self.seeds: dict[bytes, bytes] = {}
        self.keys: dict[int, bytes] = {}
        self.cache: dict[tuple, bytes] = {}
        self.records: dict[bytes, Doc] = {}
        self.verify = lru_cache(maxsize=4096)(slh.verify)

    def key(self, index: int) -> bytes:
        """Return the public fingerprint for a synthetic key number."""
        if index not in self.keys:
            seed = _derive(self.seed, f"key/{index}", 48)
            kid = commitment.key_id(self.backend.key(seed))
            self.keys[index] = kid
            self.seeds[kid] = seed
        return self.keys[index]

    def ids(self, mask: int, bank: int = 0) -> Ids:
        """Select positions independently of the number of active curve keys."""
        return tuple(self.key(bank * 4 + i) if mask & (1 << i) else ZERO for i in range(4))

    def proof(self, family: str, index: int, kid: bytes, d: bytes, mode: str, variant: str = "") -> bytes:
        """Sign the declared domain, checking alternate domains in both directions."""
        cache_key = family, kid, d, mode, variant
        if cache_key not in self.cache:
            seed = self.seeds[kid]
            ctx = b"test" if variant == "context" else b""
            ph = "SHA2-256" if variant == "prehash" else None
            msg = digest.keccak(d) if variant == "digest" else d
            if variant not in ("", "context", "prehash", "digest") or len(d) != 32:
                raise ValueError("invalid signature domain")
            if mode == "det":
                pk, sig = self.backend.sign(seed, msg, ctx, ph)
            elif mode == "hedged":
                entropy = _derive(self.seed, kid.hex() + msg.hex() + variant, 16)
                pk, sig = _hedged(self.backend, seed, msg, entropy, ctx, ph)
            else:
                raise ValueError("unsupported signing mode")
            valid = slh.hash_verify(pk, msg, sig, ctx, ph) if ph else self.verify(pk, msg, sig, ctx)
            if not valid or not self.backend.verify(pk, msg, sig, ctx, ph) or commitment.key_id(pk) != kid:
                raise ValueError("signature verification failed")
            if variant and (self.verify(pk, d, sig) or self.backend.verify(pk, d, sig)):
                raise ValueError("alternate signature accepted in the operation domain")
            self.cache[cache_key] = pk + sig
            self.records[pk + sig] = dict(
                family=family, pk=hx(pk), digest=hx(msg), mode=mode, pythonVerified=True, opensslVerified=True
            )
        return bytes([index]) + self.cache[cache_key]


ORACLE_COMPONENTS = dict(impl=IMPL, entry=ENTRY, p256_soft=SOFT, slh_verifier=VERIFIER)
INFRASTRUCTURE = {ORACLE_COMPONENTS[k]: v for k, v in world.COMPONENT_KINDS.items()} | world.FIXED_KINDS


def _world(account: bytes) -> world.WorldState:
    components = ORACLE_COMPONENTS.copy()
    kinds = INFRASTRUCTURE.copy()
    kinds.update({MODULE: "module", OTHER: "eoa", w.ORIGIN: "eoa", w.RECIPIENT: "eoa", account: "glaux_account"})
    entries = {}
    for address, kind in kinds.items():
        size = 0 if kind == "eoa" else 1
        code_hash = digest.keccak(kind.encode() if size else b"")
        fixture = {}
        slots = {}
        runtime_code = None
        if address == account:
            slots = dict.fromkeys(SLOTS.values(), 0)
            fixture = {"impl": IMPL}
            size, code_hash = 52, machine.clone_code_hash(IMPL)
        elif address == MODULE:
            size, code_hash = len(ECHO_RUNTIME), ECHO_HASH
            fixture = {"behavior": "echo"}
            runtime_code = ECHO_RUNTIME
        entries[address] = world.AccountEntry(
            kind, FUNDS, int(bool(size)), size, code_hash, slots, fixture, runtime_code=runtime_code
        )
    return world.WorldState(components, entries)


def _observations(result: world.ActionResult, account: bytes) -> Doc:
    error = error_from_returndata(result.returndata) if result.status == "revert" else None
    slots = result.world.accounts[account].storage
    return dict(
        outcome=error.value if error else result.status,
        slots={k: hx(slots[s].to_bytes(32, "big")) for k, s in SLOTS.items()},
        events=[dict(address=hx(e.address), topics=list(map(hx, e.topics)), data=hx(e.data)) for e in result.events],
        returndata=hx(result.returndata),
    )


@dataclass(frozen=True)
class Packet:
    data: bytes
    proofs: tuple[bytes, ...] = ()

    def swap(self, start: int, form: str) -> Packet:
        """Change only the two whole wire legs at a known pair boundary."""
        a, b = self.data[start : start + LEG], self.data[start + LEG : start + 2 * LEG]
        legs = {"reverse": (b, a), "repeat-a": (a, a), "repeat-b": (b, b)}[form]
        wire = self.data[:start] + b"".join(legs) + self.data[start + 2 * LEG :]
        encoding.parse_pq_pair(wire, start)
        index = self.proofs.index(a)
        if self.proofs[index : index + 2] != (a, b):
            raise ValueError("pair is not at a recorded signature boundary")
        return Packet(wire, self.proofs[:index] + legs + self.proofs[index + 2 :])


def _opening(value: Any) -> encoding.HashOpening:
    data = raw(value)
    try:
        opening, end = encoding.parse_hash_opening(data, 0)
    except GlauxError as exc:
        raise ValueError("invalid hash opening") from exc
    if end != len(data):
        raise ValueError("invalid hash opening")
    return opening


def _calls(value: Any) -> encoding.Calls:
    data = raw(value)
    try:
        calls, end = encoding.parse_calls(data, 0)
    except GlauxError as exc:
        raise ValueError("invalid calls") from exc
    if end != len(data):
        raise ValueError("invalid calls")
    return calls


@lru_cache(maxsize=None)
def _seat(scalar: int) -> w.Key:
    return w.Key(3, scalar)


def curve_data(c: Doc, account: bytes, chain: int) -> bytes:
    """Rebuild a curve transaction from its declared recipe, the account and the chain alone (spec §6.3)."""
    opening = _opening(c["opening"])
    voters = dict(zip(c["voters"], map(_seat, c["voterScalars"]), strict=True))
    a, b = voters
    seats = b"".join(b"\x03" + voters[i].key if i in voters else h for i, h in enumerate(opening.slot_hashes))
    revealed = bytes([a | b << 2 | (opening.n == 4) << 4]) + seats + opening.x

    def votes(d: bytes) -> bytes:
        return b"".join(
            key.sign(digest.vote_digest(account, d, i, key.slot_hash), account) for i, key in voters.items()
        )

    if c["action"] == "spend":
        d = digest.spend_digest(account, chain, c["nonce"], c["validUntil"], digest.calls_hash(_calls(c["calls"])))
        return consts.SEL_SPEND + c["validUntil"].to_bytes(5, "big") + revealed + votes(d) + raw(c["calls"])
    op, salt = c["op"], raw(c["newSalt"])
    subject, tail = ZERO, b""
    if op == 4:
        ids = tuple(map(raw, c["newKeyIds"]))
        subject = commitment.pq_root(opening.pq_epoch + 1, ids)
    elif op < 3:
        subject = commitment.slot_hash(c["newKind"], raw(c["newKey"]))
    d = digest.config_digest(account, c["nonce"], op, c["index"], subject, salt)
    if op == 4:
        proofs = b"".join(map(raw, c["reserveProofs"]))
        tail = opening.pq_epoch.to_bytes(4, "big") + b"".join(opening.key_ids) + b"".join(ids) + proofs
    elif op < 3:
        tail = bytes([c["newKind"]]) + raw(c["newKey"]) + _seat(c["newKeyScalar"]).sign(d, account)
    block = revealed + votes(d) + bytes([op, c["index"]]) + opening.pq_root + opening.salt + salt + tail
    return consts.SEL_CONFIG + block


class History[Bank: ProofSource]:
    """One reachable, replayable branch, including its genuine birth."""

    def __init__(self, bank: Bank, mode: str, n: int, ids: Ids, chain: int = CHAIN, *, born: bool = True) -> None:
        self.bank, self.mode, self.chain = bank, mode, chain
        self.cfg = w.Config(tuple(w.Key(3, i + 1) for i in range(n)), ZERO, ids, int(any(k != ZERO for k in ids)))
        self.account = commitment.create2_address(self.cfg.c, consts.init_hash(IMPL))
        self.state = _world(self.account)
        self.funds = self.state.accounts[self.account].balance
        self.steps: list[Doc] = []
        self.signatures: list[Doc] = []
        self.count = 0
        self.pre: Doc | None = None
        if born:
            self.step(self.birth_packet(), kind="birth")

    def birth_packet(self) -> Packet:
        opening = self.cfg.hash_opening()
        curves = b""
        for i, key in enumerate(self.cfg.keys):
            _, d = digest.birth_digest(self.account, self.cfg.c, i, key.slot_hash)
            curves += bytes([key.kind]) + key.key + key.sign(d, self.account)
        proofs = tuple(
            self.proof("BIRTHPQ", i, kid, pq_proofs.birthpq_digest(self.account, self.cfg.c, i, kid))
            for i, kid in enumerate(self.cfg.key_ids)
            if kid != ZERO
        )
        return Packet(consts.SEL_INIT + opening + curves + b"".join(proofs), proofs)

    def fork(self) -> History[Bank]:
        """Share immutable oracle inputs, with independent output lists."""
        from copy import copy

        branch = copy(self)
        branch.steps, branch.signatures = self.steps.copy(), self.signatures.copy()
        return branch

    def proof(self, family: str, i: int, kid: bytes, d: bytes, variant: str = "") -> bytes:
        """Build one real SLH leg."""
        return self.bank.proof(family, i, kid, d, self.mode, variant)

    def pair(self, family: str, ids: Ids, d: bytes, pair: Pair, variant: str = "") -> tuple[bytes, ...]:
        """Only the second leg uses the optional alternate domain."""
        return tuple(self.proof(family, i, ids[i], d, variant if j == 1 else "") for j, i in enumerate(pair))

    def step(self, packet: Packet, want: str | None = "success", *, kind: str = "pq", curve: Doc | None = None) -> Doc:
        """Execute the oracle, preserving its exact return, storage and ordered logs."""
        count = 0
        evidence = {q[1:] for q in packet.proofs}

        def observed(pk: bytes, msg: bytes, sig: bytes) -> bool:
            nonlocal count
            count += 1
            accepted = self.bank.verify(pk, msg, sig)
            if accepted:
                key = pk + sig
                record = self.bank.records.get(key)
                if (
                    key not in evidence
                    or not record
                    or record["digest"] != hx(msg)
                    or record["opensslVerified"] is not True
                ):
                    raise ValueError("missing independent signature evidence")
            return accepted

        def counted_pair(d: bytes, ids: Ids, pair: encoding.PqPair, **backend: Any) -> bool:
            # The machine passes its verifier hook (`verify_signature`); it still reaches the patched `slh.verify`.
            nonlocal count
            before = count
            valid = slh.pq_pair_verify(d, ids, pair, **backend)
            if count - before == 1:
                # Either leg may be tried first on chain (spec §6.2).
                count += 1
            return valid

        state_word = self.state.accounts[self.account].storage[consts.STATE_SLOT]
        if state_word & (consts.LOCK | consts.UPGRADED):
            raise ValueError("unsupported dispatch state")
        if any(e.kind == "module" and e.fixture.get("behavior") != "echo" for e in self.state.accounts.values()):
            raise ValueError("unsupported module return")
        if packet.data.startswith(consts.SEL_PQ_SPEND):
            try:
                spend = encoding.parse_operation(packet.data)
            except GlauxError:
                pass
            else:
                if any(call.to == self.account for call in spend.calls.calls):
                    raise ValueError("nested account calls are outside the corpus")

        with patch.object(slh, "verify", observed), patch.object(machine, "pq_pair_verify", counted_pair):
            result = world.apply_action(
                self.state,
                w.context(self.chain, CLOCK),
                world.Action(w.ORIGIN, self.account, 0, packet.data, 100_000_000),
                profile=CORPUS_PROFILE,
            )
        expected = _observations(result, self.account)
        actual = expected["outcome"]
        if actual == "revert" or (want is not None and actual != want):
            raise ValueError(f"{packet.data[:4].hex()}: expected {want}, got {actual} ({result.returndata.hex()})")
        if result.status == "revert":
            w.assert_rollback(result, self.state)
        if self.count + count > BUDGET:
            raise ValueError("history exceeds real verification budget")
        self.state = result.world
        self.count += count
        body = dict(curve=curve) if kind == "curve" else dict(calldata=hx(packet.data))
        step = dict(kind=kind, **body, value=0, expected=expected)
        self.steps.append(step)
        for proof in packet.proofs:
            if proof[1:] in packet.data:
                self.signatures.append(self.bank.records[proof[1:]])
        return step

    def document(self, family: str, name: str) -> Doc:
        """Export a history without references to another vector."""
        return dict(
            id=f"{family.lower()}-{name}-{self.mode}",
            family=family,
            spec=SPEC[family],
            chainId=self.chain,
            components={k: hx(v) for k, v in COMPONENTS.items()},
            world=dict(
                account=hx(self.account),
                balance=self.funds,
                timestamp=CLOCK,
                sender=hx(w.ORIGIN),
                echoModule=hx(MODULE),
                echoRuntime=hx(ECHO_RUNTIME),
            ),
            steps=self.steps,
            signatures=self.signatures,
            slhVerifications=self.count,
            **({"pre": self.pre} if self.pre is not None else {}),
        )

    def certificate(
        self, cfg: w.Config, ids: Ids, pq: bool, pair: Pair = (0, 1), variant: str = "", proof_variant: str = ""
    ) -> tuple[Packet, w.Config]:
        """One certificate, in either transport, including only genuinely new fingerprints."""
        nxt = replace(cfg, pq_epoch=cfg.pq_epoch + 1, key_ids=ids)
        d = digest.pqcert_digest(self.account, cfg.pq_root, nxt.pq_root)
        proofs = self.pair("PQCERT", cfg.key_ids, d, pair, variant)
        for i, kid in enumerate(ids):
            if kid != ZERO and kid not in cfg.key_ids:
                dk = pq_proofs.pqcertkey_digest(self.account, cfg.pq_root, nxt.pq_root, i, kid)
                proofs += (self.proof("PQCERTKEY", i, kid, dk, proof_variant),)
        opening = w.pq_opening(cfg) if pq else cfg.hash_opening()
        return Packet(opening + b"".join(ids) + b"".join(proofs), proofs), nxt

    def tail(
        self,
        role: str,
        cfg: w.Config,
        pair: Pair = (0, 1),
        *,
        module: bytes = EMPTY,
        code: bytes = ZERO,
        epoch: int = 1,
        nonce: int = 0,
        calls: Sequence[w.Call] = (),
        variant: str = "",
    ) -> Packet:
        """Authorize migration, spend or module change on the supplied root."""
        root, opening = cfg.pq_root, w.pq_opening(cfg)
        if role == "migra":
            d = digest.migra_digest(self.account, root, module, code, v04=True)
            prefix, suffix, family = opening + module + code, b"", "MIGRA"
        elif role == "spend":
            d = digest.pqspend_digest(self.account, root, self.chain, nonce, w.DEADLINE, w.calls_hash(calls))
            prefix = consts.SEL_PQ_SPEND + w.DEADLINE.to_bytes(5, "big") + opening
            suffix, family = w.calls_bytes(calls), "PQSPEND"
        elif role == "module":
            d = digest.pqmodule_digest(self.account, root, epoch, module, code, v04=True)
            prefix, suffix, family = consts.SEL_PQ_MODULE + opening + module + code, b"", "PQMODULE"
        else:
            raise ValueError("unknown operation")
        legs = self.pair(family, cfg.key_ids, d, pair, variant)
        return Packet(prefix + b"".join(legs) + suffix, legs)

    def migrate(self, pair: Pair = (0, 1)) -> None:
        """Enable PQ mode through an authorized operation."""
        self.step(_batch([], self.tail("migra", self.cfg, pair)))

    def change(self, ids: Ids, pq: bool, pair: Pair = (0, 1)) -> Packet:
        """Execute a certificate and retain its original transport."""
        block, nxt = self.certificate(self.cfg, ids, pq, pair)
        packet = _batch([block])
        self.step(packet)
        self.cfg = nxt
        return packet

    def seats(self) -> Doc:
        """Declare the transported opening and the two voting seats with their public test scalars."""
        return dict(
            opening=hx(self.cfg.hash_opening()), voters=[0, 1], voterScalars=[k.secret for k in self.cfg.keys[:2]]
        )

    def prepare_curve(
        self, op: int, ids: Ids | None = None, variant: str = ""
    ) -> tuple[Doc, tuple[bytes, ...], w.Config]:
        """Authorize a config update as a recipe, with the genuine reserve proofs and the successor."""
        cfg = self.cfg
        index = {1: 2, 2: 3, 3: 3, 4: 0}[op]
        st = self.state.accounts[self.account].storage[consts.STATE_SLOT]
        nonce = min(((st >> 40) & 65535) + 1, 65535)
        salt = w.word(100 + nonce)
        key = _seat(SCALARS)
        recipe = dict(action="config", op=op, index=index, newSalt=hx(salt), nonce=nonce, **self.seats())
        if op != 4:
            if op < 3:
                recipe.update(newKind=key.kind, newKey=hx(key.key), newKeyScalar=key.secret)
            return recipe, (), cfg.changed(op, index, key, salt)
        if ids is None:
            raise ValueError("reserve vector required")
        nxt = replace(cfg, key_ids=ids, pq_epoch=cfg.pq_epoch + 1, salt=salt)
        d = digest.config_digest(self.account, nonce, op, index, nxt.pq_root, salt)
        attested = tuple(
            self.proof(
                "PQRESERVEKEY",
                i,
                kid,
                pq_proofs.pqreservekey_digest(self.account, d, cfg.pq_root, nxt.pq_root, i, kid),
                variant if i == 0 and variant not in ("pk", "sig") else "",
            )
            for i, kid in enumerate(nxt.key_ids)
            if kid != ZERO and cfg.key_ids[i] == ZERO
        )
        proofs = attested
        if variant in ("pk", "sig"):
            proofs = (_damage_leg(attested[0], variant), *attested[1:])
        recipe.update(newKeyIds=list(map(hx, ids)), reserveProofs=list(map(hx, proofs)))
        return recipe, attested, nxt

    def spending(self) -> Doc:
        """Authorize an ordinary spend without calls at the current nonce."""
        st = self.state.accounts[self.account].storage[consts.STATE_SLOT]
        return dict(
            action="spend",
            nonce=st & consts.MAX_NONCE,
            validUntil=w.DEADLINE,
            calls=hx(w.calls_bytes(())),
            **self.seats(),
        )

    def deliver(self, recipe: Doc, want: str = "success", evidence: tuple[bytes, ...] = ()) -> Doc:
        """Stamp the relation of the opening to the account and execute the bytes rebuilt from the recipe alone."""
        entry = self.state.accounts[self.account]
        opening = _opening(recipe["opening"])
        st, root = entry.storage[consts.STATE_SLOT], w.word(entry.storage[consts.PQ_ROOT_SLOT])
        held = commitment.check_commitment(st, opening.c, self.account, consts.init_hash(IMPL))
        curve = dict(recipe, transport="current" if held and root == opening.pq_root else "stale")
        return self.step(Packet(curve_data(curve, self.account, self.chain), evidence), want, kind="curve", curve=curve)

    def curve(self, op: int, ids: Ids | None = None, want: str = "success", variant: str = "") -> None:
        """Execute a config update and retain the successor only on success."""
        recipe, attested, nxt = self.prepare_curve(op, ids, variant)
        self.deliver(recipe, want, attested)
        if want == "success":
            self.cfg = nxt


def _batch(blocks: Sequence[Packet], tail: Packet | None = None) -> Packet:
    prefix = (consts.SEL_MIGRA if tail else consts.SEL_PQ_CERT) + bytes([len(blocks)])
    parts = tuple(blocks) + ((tail,) if tail else ())
    return Packet(prefix + b"".join(p.data for p in parts), tuple(q for p in parts for q in p.proofs))


def _chain(h: History, k: int, pq: bool, pair: Pair, *, introductions: int = 0) -> tuple[list[Packet], w.Config]:
    blocks = []
    cfg = h.cfg
    for j in range(k):
        ids = tuple(h.bank.key((j + 1) * 4 + i) if i < introductions else kid for i, kid in enumerate(cfg.key_ids))
        block, cfg = h.certificate(cfg, ids, pq, pair)
        blocks.append(block)
    return blocks, cfg


def _contexts(h: History, pair: Pair) -> Iterator[tuple[str, History, Packet, list[int]]]:
    for role in ("hash", "pq", "migra"):
        base = h.fork()
        if role == "pq":
            base.migrate(pair)
        for k in range(0 if role == "migra" else 1, 5):
            blocks, cfg = _chain(base, k, role != "hash", pair)
            tail = base.tail("migra", cfg, pair) if role == "migra" else None
            packet = _batch(blocks, tail)
            starts = []
            cursor = 5
            for block in blocks:
                starts.append(cursor + len(block.data) - 2 * LEG)
                cursor += len(block.data)
            if tail:
                starts.append(len(packet.data) - 2 * LEG)
            yield f"{role}-k{k}", base, packet, starts
    base = h.fork()
    base.migrate(pair)
    for role in ("spend", "module"):
        packet = base.tail(role, base.cfg, pair)
        yield role, base, packet, [packet.data.index(packet.proofs[0])]


def pair_vectors(bank: Signer, mode: str, grid: bool) -> Iterator[Doc]:
    """All pair contexts, including every certificate position and migration tail (spec §6.2)."""
    family = "VS-2" if grid else "VS-1"
    for mask in range(1, 16) if grid else [3]:
        positions = [i for i in range(4) if mask & (1 << i)]
        if len(positions) < 2:
            continue
        for n in (3, 4):
            h = History(bank, mode, n, bank.ids(mask))
            for pair in combinations(positions, 2):
                for label, base, packet, starts in _contexts(h, pair):
                    name = f"n{n}-m{mask:x}-p{pair[0]}{pair[1]}-{label}"
                    pos = base.fork()
                    pos.step(packet)
                    yield pos.document(family, name)
                    if grid and mode == "det":
                        for j, start in enumerate(starts):
                            for form in ("reverse", "repeat-a", "repeat-b"):
                                neg = base.fork()
                                neg.step(packet.swap(start, form), "BadAuth")
                                yield neg.document(family, f"{name}-{j}-{form}")


def certificate_vectors(bank: Signer, mode: str) -> Iterator[Doc]:
    """Certify every new-position mask, every lost subset and a reintroduced fingerprint."""
    start = History(bank, mode, 4, bank.ids(15))
    for k in range(1, 5):
        for migrate in (False, True):
            h = start.fork()
            blocks, cfg = _chain(h, k, migrate, (0, 1), introductions=1)
            h.step(_batch(blocks, h.tail("migra", cfg) if migrate else None))
            yield h.document("VS-3", f"chain-{int(migrate)}-{k}")
    for mask in range(1, 16):
        h = start.fork()
        h.change(tuple(bank.key(4 + i) if mask >> i & 1 else v for i, v in enumerate(h.cfg.key_ids)), False)
        yield h.document("VS-3", f"new-{mask:x}")
    for lost in range(16):
        available = [i for i in range(4) if not lost >> i & 1]
        for role in ("cert", "migra"):
            h = start.fork()
            if not available:
                # Missing evidence is a declared negative. Never sign with an unavailable key.
                absent = bytes(LEG) + b"\x01" + bytes(LEG - 1)
                if role == "cert":
                    packet = _batch([Packet(h.cfg.hash_opening() + b"".join(h.cfg.key_ids) + absent)])
                else:
                    packet = _batch([], Packet(w.pq_opening(h.cfg) + EMPTY + ZERO + absent))
            else:
                pair = (available[0], available[-1])
                if role == "cert":
                    block, _ = h.certificate(h.cfg, h.cfg.key_ids, False, pair)
                    packet = _batch([block])
                else:
                    packet = _batch([], h.tail("migra", h.cfg, pair))
            h.step(packet, "success" if len(available) >= 2 else "BadAuth")
            yield h.document("VS-3", f"lost-{lost:x}-{role}")
    h = start.fork()
    a, b, c, d = h.cfg.key_ids
    h.change((b, a, d, c), False)
    yield h.document("VS-3", "moved")
    h = start.fork()
    old = h.cfg.key_ids
    new = (old[0], old[1], bank.key(4), old[3])
    first = h.change(new, False)
    h.change(old, False)
    fresh, _ = h.certificate(h.cfg, new, False)
    replay = Packet(fresh.data[:-LEG] + first.data[-LEG:], fresh.proofs[:-1] + first.proofs[-1:])
    h.step(_batch([replay]), "BadAuth")
    h.step(_batch([fresh]))
    yield h.document("VS-3", "reintroduced")


def migration_vectors(bank: Signer, mode: str) -> Iterator[Doc]:
    """Exercise every proof count of every batch size without generating gas qualification cells."""
    start = History(bank, mode, 4, bank.ids(15))
    for k in range(5):
        # q is the total number of new-key proofs in the entire batch. A certificate has four
        # positions (spec §5.6), so q runs from 0 to 4k. It is spread evenly over the
        # certificates; the earliest ones take the remainder.
        for q in range(4 * k + 1):
            h = start.fork()
            cfg, blocks = h.cfg, []
            for j in range(k):
                count = q // k + int(j < q % k)
                ids = tuple(bank.key(4 * (j + 1) + i) if i < count else v for i, v in enumerate(cfg.key_ids))
                block, cfg = h.certificate(cfg, ids, True)
                blocks.append(block)
            for module, code in ((EMPTY, ZERO), (OTHER, ECHO_HASH)):
                branch = h.fork()
                branch.step(_batch(blocks, h.tail("migra", cfg, module=module, code=code)))
                yield branch.document("VS-4", f"k{k}-q{q}-module{int(module != EMPTY)}")


def spending_vectors(bank: Signer, mode: str) -> Iterator[Doc]:
    """Use the identical signed spend in three separate snapshot branches (spec §11.3)."""
    for chain in (CHAIN, CHAIN + 1):
        start = History(bank, mode, 3, bank.ids(15), chain)
        start.migrate()
        for count in (0, 1, 2, 255):
            h = start.fork()
            calls = tuple((w.RECIPIENT, i + 1, bytes([i])) for i in range(count))
            h.step(h.tail("spend", h.cfg, calls=calls))
            yield h.document("VS-5", f"chain{chain}-calls{count}")
        old = start.tail("spend", start.cfg)
        control = start.fork()
        control.step(old)
        yield control.document("VS-5", f"chain{chain}-control")
        for remove in (False, True):
            h = start.fork()
            old_ids = h.cfg.key_ids
            if remove:
                h.change((ZERO, *old_ids[1:]), True)
                h.change(old_ids, True, (1, 2))
            else:
                h.change(old_ids, True)
            h.step(old, "BadConfig")
            h.step(Packet(old.data[:9] + w.pq_opening(h.cfg) + old.data[141:], old.proofs), "BadAuth")
            h.step(h.tail("spend", h.cfg))
            yield h.document("VS-5", f"chain{chain}-{'reinsert' if remove else 'retain'}")


def module_vectors(bank: Signer, mode: str) -> Iterator[Doc]:
    """Install, change, remove and reinstall, then replay the original wire bytes."""
    h = History(bank, mode, 3, bank.ids(3))
    h.migrate()
    unknown = Packet(b"\xde\xad\xbe\xef")
    for epoch, module in enumerate((MODULE, OTHER, EMPTY, MODULE), 1):
        p = h.tail("module", h.cfg, module=module, code=ECHO_HASH if module != EMPTY else ZERO, epoch=epoch)
        h.step(p)
        h.step(unknown, "success" if module == MODULE else "NoModule")
        if module == MODULE and h.steps[-1]["expected"]["returndata"] != hx(unknown.data):
            raise ValueError("echo fixture did not return the original bytes")
    h.step(p, "BadAuth")
    yield h.document("VS-6", "module-cycle")


def domain_vectors(bank: Signer, mode: str) -> Iterator[Doc]:
    """One mismatched signing domain per negative, with a same-state positive control."""
    for role in FAMILIES:
        for variant in ("context", "prehash", "digest", "pk", "sig"):
            h = History(bank, mode, 3, bank.ids(0 if role == "PQRESERVEKEY" else 3))
            wrong = variant if variant in ("context", "prehash", "digest") else ""
            if role == "PQRESERVEKEY":
                # Carry complete reserve proofs in both the private transaction and the public recipe.
                h.curve(4, bank.ids(3), "BadAuth", variant=variant)
                h.curve(4, bank.ids(3))
            elif role == "BIRTHPQ":
                data = raw(h.steps[0]["calldata"])
                parsed = encoding.parse_operation(data).segment
                sources = tuple(bytes([p.index]) + p.pk + p.sig for p in parsed.pq_proofs)
                d = pq_proofs.birthpq_digest(h.account, h.cfg.c, 1, h.cfg.key_ids[1])
                leg = h.proof(role, 1, h.cfg.key_ids[1], d, wrong)
                leg = _damage_leg(leg, variant)
                h.state, h.steps, h.signatures, h.count = _world(h.account), [], [], 0
                h.step(
                    Packet(data[:-LEG] + leg, (sources[0], leg) if wrong else (sources[0],)), "BadAuth", kind="birth"
                )
                h.step(Packet(data, sources), kind="birth")
            else:
                if role in ("PQSPEND", "PQMODULE"):
                    h.migrate()

                def operation(v: str) -> Packet:
                    if role in ("PQCERT", "PQCERTKEY"):
                        ids = (h.cfg.key_ids[0], h.cfg.key_ids[1], bank.key(2), ZERO)
                        block, _ = h.certificate(
                            h.cfg,
                            ids,
                            False,
                            variant=v if role == "PQCERT" else "",
                            proof_variant=v if role == "PQCERTKEY" else "",
                        )
                        return _batch([block])
                    if role == "MIGRA":
                        return _batch([], h.tail("migra", h.cfg, variant=v))
                    return h.tail("spend" if role == "PQSPEND" else "module", h.cfg, variant=v)

                good, bad = operation(""), operation(wrong)
                if not wrong:
                    leg = bad.proofs[1 if role != "PQCERTKEY" else -1]
                    bad = replace(bad, data=bad.data.replace(leg, _damage_leg(leg, variant), 1))
                h.step(bad, "BadAuth")
                h.step(good)
            yield h.document("VS-7", f"{role.lower()}-{variant}")


def _synthetic(h: History, *, pq: bool, nonce: int = 0, module_epoch: int = 0) -> None:
    """Install the declared, rotated pre-state of a two-transaction fixture (spec §6.2)."""
    slots = dict.fromkeys(SLOTS.values(), 0)
    slots[consts.STATE_SLOT] = w.pq_state(h.cfg, mode_pq=pq, rotated=True, nonce=nonce)
    slots[consts.PQ_ROOT_SLOT] = int.from_bytes(h.cfg.pq_root, "big")
    if module_epoch:
        slots[consts.MODULE_SLOT] = state.pack_module(MODULE, module_epoch)
        slots[consts.MODULE_HASH_SLOT] = int.from_bytes(ECHO_HASH, "big")
    entries = h.state.accounts
    entries[h.account] = replace(entries[h.account], storage=slots)
    entries[w.RECIPIENT] = replace(entries[w.RECIPIENT], balance=0)
    h.pre = dict(
        opening=hx(h.cfg.hash_opening()),
        curveKeys=[key.secret for key in h.cfg.keys],
        slots={name: hx(w.word(slots[slot])) for name, slot in SLOTS.items()},
    )


def _origin_message(role: str, cfg: w.Config, account: bytes, seat: int) -> bytes:
    """Return the full static ABI preimage signed in the source family (spec §5.7)."""
    root, ids = cfg.pq_root, cfg.key_ids
    if role == "PQCERT":
        fields = [root, replace(cfg, pq_epoch=2).pq_root]
    elif role == "MIGRA":
        fields = [root, w.word(0), ZERO]
    elif role == "PQMODULE":
        fields = [root, w.word(1), w.word(0), ZERO]
    elif role == "PQSPEND":
        fields = [root, w.word(CHAIN), w.word(0), w.word(w.DEADLINE), w.calls_hash(())]
    elif role == "BIRTHPQ":
        fields = [cfg.c, w.word(seat), ids[seat]]
    elif role == "PQCERTKEY":
        old = replace(cfg, key_ids=(ZERO, ZERO, *ids[2:]))
        fields = [old.pq_root, replace(cfg, pq_epoch=2).pq_root, w.word(seat), ids[seat]]
    elif role == "PQRESERVEKEY":
        new_root = replace(cfg, key_ids=(*ids[:2], ZERO, ZERO)).pq_root
        config = digest.config_digest(account, 1, 4, 0, new_root, w.word(101))
        fields = [config, ZERO, new_root, w.word(seat), ids[seat]]
    else:
        raise ValueError("unknown source family")
    return digest.keccak(text=TYPE_TEXT[role]) + b"".join(fields)


EXCHANGE_TARGETS = tuple(f for f in FAMILIES if f != "PQRESERVEKEY")
COUNTERS = ("nonce", "pqEpoch", "moduleEpoch")


def _exchange_case(bank: ProofSource, mode: str, ids: Ids, origin: str, target: str, form: str) -> Doc:
    if origin not in FAMILIES or target not in EXCHANGE_TARGETS or origin == target:
        raise ValueError("invalid exchange families")
    single = form == "single-leg"
    if form != "canonical" and not (single and (origin, target) == ("BIRTHPQ", "MIGRA")):
        raise ValueError("invalid exchange form")
    h = History(bank, mode, 3, ids, born=False)
    source = h.cfg
    if target == "PQCERTKEY":
        h.cfg = replace(source, key_ids=(ZERO, ZERO, *ids[2:]))
    if target != "BIRTHPQ":
        _synthetic(h, pq=target in ("PQMODULE", "PQSPEND"))
    if target == "BIRTHPQ":
        good = h.birth_packet()
        pos = 0
    elif target in ("PQCERT", "PQCERTKEY"):
        new_keys = target == "PQCERTKEY"
        block, _ = h.certificate(h.cfg, ids, False, (2, 3) if new_keys else (0, 1))
        good = _batch([block])
        pos = 2 if new_keys else 0
    elif target == "MIGRA":
        good, pos = _batch([], h.tail("migra", h.cfg)), 0
    else:
        good, pos = h.tail("spend" if target == "PQSPEND" else "module", h.cfg), 0
    preimages = [_origin_message(origin, source, h.account, i) for i in range(1 if single else 2)]
    foreign = tuple(
        h.proof(origin, i, ids[i], digest.wrap(h.account, digest.keccak(msg))) for i, msg in enumerate(preimages)
    )
    offset = good.data.index(b"".join(good.proofs[pos : pos + 2]))
    bad = Packet(
        good.data[:offset] + b"".join(foreign) + good.data[offset + 2 * LEG :],
        good.proofs[:pos] + foreign + good.proofs[pos + 2 :],
    )
    kind = "birth" if target == "BIRTHPQ" else "pq"
    h.step(bad, "BadEncoding" if single else "BadAuth", kind=kind)
    h.step(good, kind=kind)
    doc = h.document("VS-12", f"{origin.lower()}-as-{target.lower()}-{form}")
    doc["exchange"] = dict(origin=origin, target=target, form=form, structPreimages=list(map(hx, preimages)))
    return doc


def exchange_vectors(bank: Signer, mode: str) -> Iterator[Doc]:
    ids = bank.ids(15)
    for origin in FAMILIES:
        for target in EXCHANGE_TARGETS:
            if origin != target:
                yield _exchange_case(bank, mode, ids, origin, target, "canonical")
    yield _exchange_case(bank, mode, ids, "BIRTHPQ", "MIGRA", "single-leg")


def _counter_case(bank: ProofSource, mode: str, ids: Ids, counter: str) -> Doc:
    if counter not in COUNTERS:
        raise ValueError("invalid limit counter")
    h = History(bank, mode, 3, ids, born=False)
    if counter == "pqEpoch":
        h.cfg = replace(h.cfg, pq_epoch=consts.MAX_PQ_EPOCH - 1)
    _synthetic(
        h,
        pq=True,
        nonce=consts.MAX_NONCE - 1 if counter == "nonce" else 0,
        module_epoch=consts.MAX_MODULE_EPOCH - 1 if counter == "moduleEpoch" else 0,
    )
    if counter == "nonce":
        calls = ((w.RECIPIENT, 7, b""),)
        good, last = (h.tail("spend", h.cfg, nonce=n, calls=calls) for n in (consts.MAX_NONCE - 1, consts.MAX_NONCE))
    elif counter == "moduleEpoch":
        good = last = h.tail("module", h.cfg, epoch=consts.MAX_MODULE_EPOCH)
    else:
        block, nxt = h.certificate(h.cfg, ids, True)
        good = _batch([block])
        # No successor digest exists at the maximum. Transport the current opening with the last genuine pair.
        last = _batch([Packet(w.pq_opening(nxt) + b"".join(ids + block.proofs), block.proofs)])
    after = []
    for packet, outcome in ((good, "success"), (last, "Overflow")):
        h.step(packet, outcome)
        after.append(dict(account=h.state.accounts[h.account].balance, recipient=h.state.accounts[w.RECIPIENT].balance))
    doc = h.document("VS-13", counter.lower())
    doc.update(counter=counter, settlement=dict(recipient=hx(w.RECIPIENT), recipientBefore=0, after=after))
    return doc


def counter_vectors(bank: Signer, mode: str) -> Iterator[Doc]:
    for counter in COUNTERS:
        yield _counter_case(bank, mode, bank.ids(3), counter)


TYPE_TEXT = {
    "VOTE": "GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)",
    "SPEND": "GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)",
    "CALL": "GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)",
    "USEROP": "GlauxUserOp(bytes32 userOpHash,uint40 validUntil)",
    "MESSAGE": "GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)",
    "CONFIG": "GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)",
    "PQCERT": "GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)",
    "MIGRA": "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)",
    "PQSPEND": "GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)",
    "PQMODULE": "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash)",
    "UPGRADE": (
        "GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,uint40 validUntil,"
        "bytes32 pqRoot,bytes32 curveConfig)"
    ),
    "BIRTH": "GlauxBirth(bytes32 config,uint8 index,bytes32 subject)",
    "BIRTHPQ": "GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)",
    "PQCERTKEY": "GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)",
    "PQRESERVEKEY": (
        "GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)"
    ),
    # The readable EIP-712 vote structs of kind 4: the fields of the operation, then the seat of the voter.
    "CONFIG_VOTE": (
        "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,"
        "uint8 voterIndex,bytes32 voterSlotHash)"
    ),
    "RESERVE_CONFIG_VOTE": (
        "GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,"
        "bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
    ),
    "SPEND_VOTE": (
        "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,"
        "uint8 voterIndex,bytes32 voterSlotHash)"
    ),
    "USEROP_VOTE": "GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)",
    "MESSAGE_VOTE": (
        "GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
    ),
}


EXTERNAL_TYPE_TEXT = {
    "DOMAIN": "EIP712Domain(string name,string version,address verifyingContract)",
    "CHAIN_DOMAIN": "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    "PERMIT": "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)",
    "SAFE_TX": (
        "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,"
        "uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
    ),
    "SAFE_MESSAGE": "SafeMessage(bytes message)",
}


def type_catalog() -> Doc:
    """Fixed hashing examples, including both authority encodings (spec §5.7)."""

    def rows(names: dict[str, str]) -> list[Doc]:
        return [dict(name=name, text=text, typehash=hx(digest.keccak(text=text))) for name, text in names.items()]

    account, destination = bytes.fromhex("11" * 20), bytes.fromhex("22" * 20)
    code, n, valid_until = bytes.fromhex("33" * 32), 0x01020304, 0x0102030405
    upgrade = []
    for root, curve in ((ZERO, bytes.fromhex("44" * 32)), (bytes.fromhex("55" * 32), ZERO)):
        struct = digest.keccak(
            abi_encode(
                ["bytes32", "address", "bytes32", "uint32", "uint40", "bytes32", "bytes32"],
                [digest.keccak(text=TYPE_TEXT["UPGRADE"]), destination, code, n, valid_until, root, curve],
            )
        )
        upgrade.append(
            dict(
                account=hx(account),
                destination=hx(destination),
                codeHash=hx(code),
                n=n,
                validUntil=valid_until,
                pqRoot=hx(root),
                curveConfig=hx(curve),
                structHash=hx(struct),
                base=hx(digest.wrap(account, struct)),
            )
        )
    return dict(
        id="vs-14-signature-types",
        family="VS-14",
        spec=SPEC["VS-14"],
        slhVerifications=0,
        types=rows(TYPE_TEXT),
        externalTypes=rows(EXTERNAL_TYPE_TEXT),
        upgrade=upgrade,
    )


class _WireEvidence:
    """Supply previously verified wire legs to the same oracle scenario, without a signing backend."""

    def __init__(self, legs: Sequence[encoding.PqSig]) -> None:
        self.records: dict[bytes, Doc] = {}
        self.verify = lru_cache(maxsize=64)(slh.verify)
        self.legs = legs

    def proof(self, family: str, index: int, kid: bytes, d: bytes, mode: str, variant: str = "") -> bytes:
        for leg in self.legs:
            if leg.index == index and commitment.key_id(leg.pk) == kid and self.verify(leg.pk, d, leg.sig):
                material = leg.pk + leg.sig
                self.records[material] = dict(
                    family=family, pk=hx(leg.pk), digest=hx(d), mode=mode, pythonVerified=True, opensslVerified=True
                )
                return bytes([index]) + material
        raise ValueError("missing wire signature for the declared message")


def _case_material(wire: bytes, pq: bool) -> tuple[Ids, tuple[encoding.PqSig, ...]]:
    op = encoding.parse_operation(wire, mode_pq=pq, v04=True)
    if isinstance(op, encoding.Initialize):
        return op.segment.opening.key_ids, op.segment.pq_proofs
    if isinstance(op, encoding.PqCert) and len(op.certificates) == 1:
        cert = op.certificates[0]
        return cert.new_key_ids, (cert.pair.a, cert.pair.b, *cert.proofs)
    if isinstance(op, (encoding.Migra, encoding.PqSpend, encoding.PqSetModule)):
        return op.opening.key_ids, (op.pair.a, op.pair.b)
    raise ValueError("invalid control operation")


def _check_signed_case(v: Doc) -> None:
    """Rebuild both transactions from authenticated wire evidence and compare all declared oracle observations."""
    steps = v.get("steps")
    if (
        type(steps) is not list
        or len(steps) != 2
        or any(
            type(s) is not dict
            or s.get("kind") not in ("birth", "pq")
            or type(s.get("calldata")) is not str
            or len(s["calldata"]) > 2 + 2 * (4 * LEG + 1024)
            for s in steps
        )
    ):
        raise ValueError("expected two bounded compact transactions")
    if len(_list(v.get("signatures"), True)) > 8:
        raise ValueError("too many signature records")
    exchange = v["family"] == "VS-12"
    if exchange:
        x = v.get("exchange")
        _obj(x, "origin target form structPreimages")
    mode = v["id"].rsplit("-", 1)[-1]
    if mode not in MODES:
        raise ValueError("unknown signing mode")
    try:
        first, second = _history_wires(v)
        pq = "pre" in v and bool(int(v["pre"]["slots"]["state"], 16) & consts.MODE_PQ)
        ids, control = _case_material(second, pq)
        if exchange and x["form"] == "single-leg":
            # The canonical MIGRA header is followed by exactly one complete leg (spec §5.6).
            leg, end = encoding.parse_pq_sig(first, 4 + 1 + 132 + 20 + 32)
            if end != len(first):
                raise ValueError("invalid single-leg transport")
            submitted = (leg,)
        else:
            _, submitted = _case_material(first, pq)
    except GlauxError as exc:
        raise ValueError("invalid fixture encoding") from exc
    bank = _WireEvidence((*control, *submitted))
    if exchange:
        if ZERO in ids or len(set(ids)) != 4:
            raise ValueError("invalid exchange fingerprints")
        reference = _exchange_case(bank, mode, ids, x["origin"], x["target"], x["form"])
    else:
        if "pre" not in v:
            raise ValueError("missing limit pre-state")
        ids = _opening(v["pre"]["opening"]).key_ids
        if ZERO in ids[:2] or ids[0] == ids[1] or ids[2:] != (ZERO, ZERO):
            raise ValueError("invalid counter fingerprints")
        reference = _counter_case(bank, mode, ids, v["counter"])
    if _json(v) != _json(reference):
        raise ValueError("declared fixture differs from oracle replay")


def _damage_leg(leg: bytes, variant: str) -> bytes:
    if variant not in ("pk", "sig"):
        return leg
    offset = 1 if variant == "pk" else 33
    return leg[:offset] + bytes([leg[offset] ^ 1]) + leg[offset + 1 :]


def sequence_vectors(bank: Signer, mode: str) -> Iterator[Doc]:
    """Transport and reserve histories with independently replayable chain branches."""
    yield from _adoptions(bank, mode)
    yield from _transports(bank, mode)
    yield from _recoveries(bank, mode)


def _adoptions(bank: Signer, mode: str) -> Iterator[Doc]:
    for n in (3, 4):
        for initial in (0, 1, 2, 4, 8):
            h = History(bank, mode, n, bank.ids(initial))
            for final in range(1, 16):
                if final == initial or final & initial != initial:
                    continue
                branch = h.fork()
                branch.curve(4, bank.ids(final))
                if final.bit_count() >= 2:
                    pair = tuple(i for i in range(4) if final >> i & 1)[:2]
                    branch.change(bank.ids(final), False, pair)
                yield branch.document("VS-8", f"adopt-n{n}-{initial:x}-{final:x}")


def _transports(bank: Signer, mode: str) -> Iterator[Doc]:
    ids = bank.ids(15)
    for op in (1, 2, 3):
        n = 4 if op == 3 else 3
        start = History(bank, mode, n, ids)
        for chain in (CHAIN, CHAIN + 1):
            h = start.fork()
            h.chain = chain
            old = h.cfg
            block, nxt = h.certificate(old, old.key_ids, False)
            h.curve(op)
            h.step(_batch([block]), "BadConfig")
            rebuilt = Packet(h.cfg.hash_opening() + block.data[len(old.hash_opening()) :], block.proofs)
            h.step(_batch([rebuilt]))
            yield h.document("VS-8", f"cert-after-curve-{op}-{chain}")
            h = start.fork()
            h.chain = chain
            recipe, _, _ = h.prepare_curve(op)
            h.step(_batch([block]))
            h.cfg = nxt
            saved = h.deliver(recipe, "BadConfig")["curve"]
            # Only the transported opening follows the reserve. The authorization keeps every field.
            rebuilt = h.deliver(dict(recipe, opening=hx(nxt.hash_opening())))["curve"]
            if (saved["transport"], rebuilt["transport"]) != ("stale", "current"):
                raise ValueError("transport rebuild did not follow the reserve")
            yield h.document("VS-8", f"curve-after-cert-{op}-{chain}")
        for k in range(5):
            h = start.fork()
            blocks, cfg = _chain(h, k, True, (0, 1))
            saved = _batch(blocks, h.tail("migra", cfg))
            h.curve(op)
            for published in (False, True) if k else (False,):
                branch = h.fork()
                if published:
                    branch.step(Packet(consts.SEL_PUBLISH + branch.cfg.hash_opening()))
                branch.step(saved)
                if k:
                    branch.cfg = replace(branch.cfg, key_ids=cfg.key_ids, pq_epoch=cfg.pq_epoch)
                    previous = branch.cfg.hash_opening()
                    branch.change(cfg.key_ids, True)
                    for opening in (previous, branch.cfg.hash_opening()):
                        branch.step(Packet(consts.SEL_PUBLISH + opening), "BadConfig")
                yield branch.document("VS-8", f"migration-after-curve-{op}-k{k}-published{int(published)}")

        # The binding of a PQ certificate survives exhaustion of the independent curve counter.
        h = start.fork()
        old = h.cfg
        saved, _ = h.certificate(old, ids, False)
        h.curve(op)
        storage = h.state.accounts[h.account].storage.copy()
        storage[consts.STATE_SLOT] |= 65535 << 40
        h.state.accounts[h.account] = replace(h.state.accounts[h.account], storage=storage)
        h.pre = dict(
            opening=hx(h.cfg.hash_opening()),
            curveKeys=[k.secret for k in h.cfg.keys],
            slots={name: hx(w.word(storage[slot])) for name, slot in SLOTS.items()},
        )
        h.steps, h.signatures, h.count = [], [], 0
        h.curve(3 if len(h.cfg.keys) == 4 else 1, want="Overflow")
        h.step(_batch([saved]), "BadConfig")
        rebuilt = Packet(h.cfg.hash_opening() + saved.data[len(old.hash_opening()) :], saved.proofs)
        h.step(_batch([rebuilt]))
        yield h.document("VS-8", f"synthetic-counter-limit-{op}")


def _recoveries(bank: Signer, mode: str) -> Iterator[Doc]:
    ids = bank.ids(15)
    start = History(bank, mode, 3, bank.ids(0))
    reserve, attested, adopted = start.prepare_curve(4, bank.ids(3))
    block, nxt = start.certificate(adopted, bank.ids(7), False)
    migra = _batch([], start.tail("migra", nxt))
    for chain in (CHAIN, CHAIN + 1):
        # Both chains receive exactly the archive prepared before delivery.
        h = start.fork()
        h.chain = chain
        if chain != CHAIN:
            h.step(_batch([block]), "BadConfig")
            h.step(migra, "BadConfig")
        h.deliver(reserve, evidence=attested)
        h.step(_batch([block]))
        h.step(migra)
        yield h.document("VS-8", f"catch-up-{chain}")
    for route in ("lost-after", "lost-before", "available"):
        h = History(bank, mode, 3, bank.ids(1))
        h.curve(4, bank.ids(7 if route == "lost-before" else 3))
        if route == "lost-after":
            block, _ = h.certificate(h.cfg, bank.ids(7), False, (1, 1))
            h.step(_batch([block]), "BadAuth")
            h.step(_batch([], h.tail("migra", h.cfg, (1, 1))), "BadAuth")
            h.curve(4, bank.ids(7), "BadConfig")
            # The curve keys still spend. The recipe declares the deadline, the nonce and the empty calls.
            h.deliver(h.spending())
        else:
            pair = (1, 2) if route == "lost-before" else (0, 1)
            weak, _ = h.certificate(h.cfg, bank.ids(2), False, pair)
            h.step(_batch([weak]), "BadConfig")
            h.change(bank.ids(6), False, pair)
            h.migrate((1, 2))
        yield h.document("VS-8", f"single-{route}")
    h = History(bank, mode, 4, ids)
    first = h.change(bank.ids(7), False)
    h.change(ids, False)
    h.step(first, "BadConfig")
    for bad in ((ids[0], ZERO, ZERO, ZERO), (ids[0], ids[0], ZERO, ZERO)):
        block, _ = h.certificate(h.cfg, bad, False)
        h.step(_batch([block]), "BadConfig")
    # The successor epoch is implicit on the wire. Sign the proposed root with the
    # wrong epoch on one leg, keeping the grammar, current opening and other leg valid.
    good, _ = h.certificate(h.cfg, ids, False)
    for epoch in (h.cfg.pq_epoch - 1, h.cfg.pq_epoch, h.cfg.pq_epoch + 2):
        wrong = commitment.pq_root(epoch, ids)
        d = digest.pqcert_digest(h.account, h.cfg.pq_root, wrong)
        leg = h.proof("PQCERT", 1, ids[1], d)
        h.step(_batch([Packet(good.data[:-LEG] + leg, (good.proofs[0], leg))]), "BadAuth")
    h.step(_batch([good]))
    yield h.document("VS-8", "epoch-cycle")


def mutation_vectors(bank: Signer, mode: str, *, small: bool = False) -> Iterator[Doc]:
    """Flip one seeded bit per field of four complete operations, including nested elements."""
    rng = random.Random(bank.seed)
    start = History(bank, mode, 4, bank.ids(15))
    cases: list[Doc] = []
    bases: list[Doc] = []
    shard = 0

    def document() -> Doc:
        return dict(
            id=f"vs-9-fields-{shard:02}-{mode}",
            family="VS-9",
            spec=SPEC["VS-9"],
            seed=bank.seed,
            bases=bases,
            cases=cases,
            slhCases=sum(c["mutationSlhVerifications"] > 0 for c in cases),
            slhVerifications=max(c["slhVerifications"] for c in cases),
        )

    for role in ("hash", "pq", "migra", "spend", "module"):
        h = start.fork()
        if role in ("pq", "spend", "module"):
            h.migrate()
        if role in ("hash", "pq", "migra"):
            blocks, cfg = _chain(h, 2, role != "hash", (0, 1), introductions=1)
            packet = _batch(blocks, h.tail("migra", cfg) if role == "migra" else None)
        elif role == "spend":
            packet = h.tail(role, h.cfg, calls=((w.RECIPIENT, 2, b"data"), (w.RECIPIENT, 0, b"second")))
        else:
            packet = h.tail(role, h.cfg, module=MODULE, code=ECHO_HASH)
        good = h.fork()
        good.step(packet)
        control = good.document("VS-9", f"control-{role}")
        parts = encoding.layout(encoding.parse_operation(packet.data, mode_pq=role == "pq", v04=True), v04=True)
        cursor = 0
        for field, part in parts:
            if not part:
                continue
            positions = range(len(part)) if not small and "opening/" in field else [rng.randrange(len(part))]
            for delta in positions:
                if not bases or bases[-1] is not control:
                    bases.append(control)
                offset = cursor + delta
                bit = 1 << rng.randrange(8)
                wire = packet.data[:offset] + bytes([packet.data[offset] ^ bit]) + packet.data[offset + 1 :]
                branch = h.fork()
                expected = branch.step(Packet(wire, packet.proofs), None)["expected"]
                cases.append(
                    dict(
                        base=len(bases) - 1,
                        field=field,
                        offset=offset,
                        xor=bit,
                        expected=expected,
                        slhVerifications=branch.count,
                        mutationSlhVerifications=branch.count - h.count,
                    )
                )
                if len(cases) == 1000:
                    yield document()
                    cases, bases, shard = [], [], shard + 1
            cursor += len(part)
    if cases:
        yield document()


PARSERS = ("pqPair", "pqSig", "pqOpening", "pqProofList", "kPqCert", "kMigra")
INDEX_BYTES = (0, 1, 2, 3, 4, 5, 6, 7, 128, 255)


def _codec_opening(rng: random.Random) -> bytes:
    """Pair a zero, unit or random epoch with a null, single or full vector (spec §5.6)."""
    epoch = (bytes(4), (1).to_bytes(4, "big"), rng.randbytes(4))[rng.randrange(3)]
    ids = rng.randbytes(128)
    shape = rng.randrange(3)
    if shape == 0:
        ids = bytes(128)
    elif shape == 1:
        at = 32 * rng.randrange(4)
        ids = bytes(at) + ids[at : at + 32] + bytes(96 - at)
    return epoch + ids


def codec_result(parser: str, data: bytes, offset: int, mask: int) -> Doc:
    """Hash the exact ABI return tuple (including nested ends and derived root)."""
    leg_type = "(uint8,bytes32,bytes,uint256)"

    def leg(p: encoding.PqSig, end: int) -> tuple:
        return p.index, p.pk, p.sig, end

    try:
        if parser in ("kPqCert", "kMigra"):
            reader = encoding._Reader(data, offset)
            k = encoding._read_count(reader, int(parser == "kPqCert"), 4, "k")
            end = reader.pos
            abi_type, value = "(uint256,uint256)", (k, end)
        elif parser == "pqProofList":
            proofs, end = encoding.parse_pq_proofs(data, offset, mask)
            abi_type = f"({leg_type}[],uint256)"
            value = ([leg(p, offset + (i + 1) * LEG) for i, p in enumerate(proofs)], end)
        elif parser == "pqSig":
            sig, end = encoding.parse_pq_sig(data, offset)
            abi_type, value = leg_type, leg(sig, end)
        elif parser == "pqPair":
            pair, end = encoding.parse_pq_pair(data, offset)
            abi_type = f"({leg_type},{leg_type},uint256)"
            value = (leg(pair.a, offset + LEG), leg(pair.b, end), end)
        elif parser == "pqOpening":
            opening, end = encoding.parse_pq_opening(data, offset)
            abi_type = "(uint32,bytes32[4],bytes32,uint256)"
            value = (opening.pq_epoch, opening.key_ids, opening.pq_root, end)
        else:
            raise ValueError("unknown element parser")
        return dict(outcome="success", end=end, hash=hx(digest.keccak(abi_encode([abi_type], [value]))))
    except GlauxError as exc:
        return dict(outcome=exc.code.value, end=0, hash=hx(ZERO))


def codec_vectors(bank: Signer, small: bool) -> Iterator[Doc]:
    """Shard seeded grammar inputs; exact bytes, offsets and masks are part of each case."""
    rng = random.Random("codec/" + bank.seed)
    for shard in range(1 if small else 10):
        cases = []
        for i in range(24 if small else 1000):
            parser = PARSERS[(1000 * shard + i) % len(PARSERS)]
            mask, offset = rng.randrange(16), rng.randrange(8)
            legs = 0
            if parser.startswith("k"):
                data = bytes([rng.choice([0, 1, 2, 3, 4, 5, 255])])
            elif parser == "pqOpening":
                data = _codec_opening(rng)
            else:
                indices = (
                    [j for j in range(4) if mask & (1 << j)]
                    if parser == "pqProofList"
                    else [rng.randrange(4) for _ in range(2 if parser == "pqPair" else 1)]
                )
                data = b"".join(bytes([j]) + rng.randbytes(LEG - 1) for j in indices)
                legs = len(indices)
            if data and rng.randrange(4) == 0:
                data = data[: rng.randrange(len(data))]
            elif legs and rng.randrange(4) == 0:
                # Any leg may carry any index: outside [0, 3], or in range at another position.
                at = LEG * rng.randrange(legs)
                data = data[:at] + bytes([rng.choice(INDEX_BYTES)]) + data[at + 1 :]
            elif data and not legs and rng.randrange(4) == 0:
                data = b"\xff" + data[1:]
            data = rng.randbytes(offset) + data + rng.randbytes(rng.randrange(3))
            cases.append(
                dict(
                    parser=parser,
                    input=hx(data),
                    offset=offset,
                    mask=mask,
                    expected=codec_result(parser, data, offset, mask),
                )
            )
        yield dict(
            id=f"vs-10-{shard:02}", family="VS-10", spec=SPEC["VS-10"], seed=bank.seed, cases=cases, slhVerifications=0
        )


def _obj(value: Any, fields: str) -> None:
    if type(value) is not dict or set(value) != set(fields.split()):
        raise ValueError(f"expected object with fields {fields}")


def _uint(value: Any, maximum: int = 2**256 - 1) -> None:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError("invalid unsigned integer")


def _bytes(value: Any, size: int | None = None) -> bytes:
    data = raw(value)
    if size is not None and len(data) != size:
        raise ValueError("incorrect byte length")
    return data


def _list(value: Any, nonempty: bool = False) -> list:
    if type(value) is not list or (nonempty and not value):
        raise ValueError("invalid array")
    return value


def _expected(e: Doc) -> None:
    _obj(e, "outcome slots events returndata")
    _obj(e["slots"], " ".join(SLOTS))
    for word in e["slots"].values():
        _bytes(word, 32)
    ret = _bytes(e["returndata"])
    for event in _list(e["events"]):
        _obj(event, "address topics data")
        _bytes(event["address"], 20)
        for topic in _list(event["topics"]):
            _bytes(topic, 32)
        _bytes(event["data"])
    if e["outcome"] != "success":
        error = error_from_returndata(ret)
        if error is None or error.value != e["outcome"] or e["events"]:
            raise ValueError("invalid revert outcome")


WORLD = "account balance timestamp sender echoModule echoRuntime"
KNOWN = frozenset((*consts.SELECTOR_NAMES, *consts.ABI_SELECTOR_NAMES))
UNBORN = dict.fromkeys(SLOTS, hx(ZERO))
CURVE_COMMON = "action opening transport voters voterScalars nonce"
CURVE_SHAPES = {
    "spend": "validUntil calls",
    1: "op index newSalt newKind newKey newKeyScalar",
    2: "op index newSalt newKind newKey newKeyScalar",
    3: "op index newSalt",
    4: "op index newSalt newKeyIds reserveProofs",
}


def _scalar(value: Any) -> None:
    _uint(value, SCALARS)
    if value == 0:
        raise ValueError("invalid test scalar")


def _named(label: str, check: Callable[..., Any], *args: Any) -> Any:
    try:
        return check(*args)
    except ValueError as exc:
        raise ValueError(f"{label}: {exc}") from exc


def _field(name: str, check: Callable[..., Any], *args: Any) -> Any:
    return _named(f"curve.{name}", check, *args)


def _declared(wd: Any) -> Doc:
    """Close the declared world: the account, its funds, the clock, the sender and the echo module."""
    fields = set(WORLD.split())
    if type(wd) is not dict:
        raise ValueError("world: expected object")
    if set(wd) != fields:
        raise ValueError(
            f"world: missing fields {sorted(fields - set(wd))}, unexpected fields {sorted(set(wd) - fields)}"
        )
    named = [_named(f"world.{name}", _bytes, wd[name], 20) for name in ("account", "sender", "echoModule")]
    _named("world.balance", _uint, wd["balance"])
    _named("world.timestamp", _uint, wd["timestamp"], 2**64 - 1)
    if wd["echoRuntime"] != hx(ECHO_RUNTIME):
        raise ValueError("world.echoRuntime: unexpected echo runtime")
    if len({*named, *INFRASTRUCTURE}) != len(named) + len(INFRASTRUCTURE):
        raise ValueError("world: account, sender, echo module and components must differ")
    return wd


def _module_domain(slots: Doc, wd: Doc) -> None:
    """Restrict the active PQ module in every declared snapshot to the corpus domain."""
    if int(slots["state"], 16) & consts.MODE_PQ:
        module, _ = state.unpack_module(int(slots["module"], 16))
        if module != EMPTY and (module in INFRASTRUCTURE or module == raw(wd["account"])):
            raise ValueError("world.module: outside the corpus domain")


def _forward(data: bytes, value: int, before: Doc, wd: Doc) -> tuple[str, bytes]:
    """Base dispatch for an unknown selector, in guard order (spec §5.10).

    Under v0.4.0 the fallback receives value only with empty calldata. Non-empty calldata is dispatched through
    the module guards whatever its value, so a value never short-circuits to success here.
    """
    del value  # Kept for caller compatibility: under v0.4.0 the value does not select the dispatch path.
    st =int(before["state"], 16)
    refused = "NoModule", ErrorCode.NO_MODULE.selector
    if st & (consts.ANCHORED | consts.MODE_PQ | consts.LOCK | consts.UPGRADED) != (consts.ANCHORED | consts.MODE_PQ):
        return refused
    module, _ = state.unpack_module(int(before["module"], 16))
    if module == EMPTY:
        return refused
    if module == raw(wd["echoModule"]):
        code_hash = ECHO_HASH
    elif module in INFRASTRUCTURE:
        code_hash = digest.keccak(INFRASTRUCTURE[module].encode())
    elif module == raw(wd["account"]):
        code_hash = machine.clone_code_hash(IMPL)
    else:
        return refused
    if raw(before["moduleHash"]) != code_hash:
        return refused
    if module != raw(wd["echoModule"]):
        raise ValueError("world.module: delegation outside the corpus domain")
    return "success", data


def _curve(c: Any, before: Doc, account: bytes) -> None:
    """Check the closed curve recipe and the relation of its opening to the preceding snapshot."""
    if type(c) is not dict:
        raise ValueError("curve: expected object")
    shape = c.get("action")
    if type(shape) is not str or shape not in ("config", "spend"):
        raise ValueError("curve.action: unknown action")
    if shape == "config":
        shape = c.get("op")
        if type(shape) is not int or shape not in (1, 2, 3, 4):
            raise ValueError("curve.op: invalid config operation")
    fields = set(f"{CURVE_COMMON} {CURVE_SHAPES[shape]}".split())
    if set(c) != fields:
        raise ValueError(
            f"curve: missing fields {sorted(fields - set(c))}, unexpected fields {sorted(set(c) - fields)}"
        )
    opening = _field("opening", _opening, c["opening"])
    voters = _field("voters", _list, c["voters"])
    for i in voters:
        _field("voters", _uint, i, opening.n - 1)
    if len(voters) != 2 or voters[0] >= voters[1]:
        raise ValueError("curve.voters: expected two ascending seats")
    scalars = _field("voterScalars", _list, c["voterScalars"])
    for s in scalars:
        _field("voterScalars", _scalar, s)
    if len(scalars) != 2:
        raise ValueError("curve.voterScalars: expected two scalars")
    if any(_seat(s).slot_hash != opening.slot_hashes[i] for i, s in zip(voters, scalars, strict=True)):
        raise ValueError("curve.voterScalars: scalars do not open the voting seats")
    st = int(before["state"], 16)
    held = commitment.check_commitment(st, opening.c, account, consts.init_hash(IMPL))
    held = held and raw(before["pqRoot"]) == opening.pq_root
    if type(c["transport"]) is not str or c["transport"] not in ("current", "stale"):
        raise ValueError("curve.transport: unknown transport")
    if (c["transport"] == "current") != held:
        raise ValueError("curve.transport: does not match the state before the step")
    if shape == "spend":
        _field("nonce", _uint, c["nonce"], 2**64 - 1)
        _field("validUntil", _uint, c["validUntil"], 2**40 - 1)
        _field("calls", _calls, c["calls"])
        return
    _field("nonce", _uint, c["nonce"], consts.MAX_UPDATE_NONCE)
    _field("index", _uint, c["index"], 3)
    _field("newSalt", _bytes, c["newSalt"], 32)
    if shape in (1, 2):
        if type(c["newKind"]) is not int or c["newKind"] != 3:
            raise ValueError("curve.newKind: unsupported key kind")
        _field("newKeyScalar", _scalar, c["newKeyScalar"])
        if _field("newKey", _bytes, c["newKey"], 20) != _seat(c["newKeyScalar"]).key:
            raise ValueError("curve.newKey: key does not match its scalar")
    elif shape == 4:
        if opening.pq_epoch == 0xFFFFFFFF:
            raise ValueError("curve.opening: reserve successor epoch exceeds uint32")
        ids = _field("newKeyIds", _list, c["newKeyIds"])
        for kid in ids:
            _field("newKeyIds", _bytes, kid, 32)
        if len(ids) != 4:
            raise ValueError("curve.newKeyIds: expected four identifiers")
        added = [
            i for i, (old, new) in enumerate(zip(opening.key_ids, ids, strict=True)) if old == ZERO and raw(new) != ZERO
        ]
        indices = []
        for proof in _field("reserveProofs", _list, c["reserveProofs"]):
            indices.append(_field("reserveProofs", _bytes, proof, LEG)[0])
        if indices != added:
            raise ValueError("curve.reserveProofs: expected the added seats in order")


def _initial_world(wd: Doc, slots: Doc) -> world.WorldState:
    account, sender, echo = (raw(wd[name]) for name in ("account", "sender", "echoModule"))
    entries = {
        a: world.AccountEntry(kind, 0, 1, 1, digest.keccak(kind.encode()), {}, {}) for a, kind in INFRASTRUCTURE.items()
    }
    if echo != EMPTY:
        entries[echo] = world.AccountEntry(
            "module", 0, 1, len(ECHO_RUNTIME), ECHO_HASH, {}, {"behavior": "echo"}, runtime_code=ECHO_RUNTIME
        )
    storage = {slot: int(slots[name], 16) for name, slot in SLOTS.items()}
    entries[account] = world.AccountEntry(
        "glaux_account", wd["balance"], 1, 52, machine.clone_code_hash(IMPL), storage, {"impl": IMPL}
    )
    entries[sender] = _eoa()
    return world.WorldState(ORACLE_COMPONENTS.copy(), entries)


def _eoa() -> world.AccountEntry:
    return world.AccountEntry("eoa", 0, 0, 0, digest.keccak(b""), {}, {})


def _replay_step(
    pre: world.WorldState, wd: Doc, chain: int, wire: bytes, value: int, expected: Doc
) -> world.WorldState:
    """Execute from the verified prefix. A mutation branches before its control's final action."""
    sender, account = raw(wd["sender"]), raw(wd["account"])
    held = pre.accounts[account]
    _named("world.balance", _uint, held.balance + value)
    module, _ = state.unpack_module(held.storage[consts.MODULE_SLOT])
    if wire and wire[:4] not in KNOWN:
        before = {name: hx(held.storage[slot].to_bytes(32, "big")) for name, slot in SLOTS.items()}
        outcome, returned = _forward(wire, value, before, wd)
        if (expected["outcome"], expected["returndata"]) != (outcome, hx(returned)):
            raise ValueError("world.echoModule: forwarding does not match the outcome")
    targets = {module}
    try:
        op = encoding.parse_operation(wire, mode_pq=bool(held.storage[consts.STATE_SLOT] & consts.MODE_PQ), v04=True)
    except (GlauxError, ValueError):
        pass  # The oracle decides which guard runs before a malformed wire is decoded.
    else:
        if isinstance(op, encoding.UpdateAndSpend):
            op = op.spend
        if isinstance(op, (encoding.PqSpend, encoding.Spend)):
            for call in op.calls.calls:
                # Infrastructure code and the dispatch of the account under LOCK (spec §5.10) are not decided
                # here: such a call is refused whatever its value, the funds and the declared outcome.
                if call.to in INFRASTRUCTURE:
                    raise ValueError("world.calls: a call to infrastructure is outside the corpus domain")
                if call.to == account and call.data:
                    raise ValueError("world.calls: a call into the account dispatch is outside the corpus domain")
            targets.update(call.to for call in op.calls.calls)
    entries = pre.accounts.copy()
    for address in targets - entries.keys():
        entries[address] = _eoa()
    if entries[sender].balance < value:
        entries[sender] = replace(entries[sender], balance=value)
    action = world.Action(sender, account, value, wire, 100_000_000)
    try:
        result = world.apply_action(
            replace(pre, accounts=entries), w.context(chain, wd["timestamp"]), action, profile=CORPUS_PROFILE
        )
    except OracleModelError as exc:
        raise ValueError(f"world: {exc}") from exc
    actual = _observations(result, account)
    if expected != actual:
        if expected["outcome"] != actual["outcome"]:
            raise ValueError(f"expected.outcome: declared {expected['outcome']}, oracle returned {actual['outcome']}")
        field = next(name for name in actual if actual[name] != expected[name])
        raise ValueError(f"expected.{field}: differs from oracle replay")
    return result.world


def _history_wires(v: Doc) -> list[bytes]:
    """Check the closed history schema and reconstruct each submitted transaction."""
    fields = "id family spec chainId components world steps signatures slhVerifications"
    fields += {"VS-12": " exchange", "VS-13": " counter settlement"}.get(v["family"], "")
    _obj(v, fields + (" pre" if "pre" in v else ""))
    wd = _declared(v["world"])
    if "pre" in v:
        pre = v["pre"]
        _obj(pre, "opening curveKeys slots")
        keys = _list(pre["curveKeys"])
        opening = _opening(pre["opening"])
        if len(keys) != opening.n:
            raise ValueError("invalid synthetic opening")
        for i, key in enumerate(keys):
            _uint(key, 5)
            if key == 0 or w.Key(3, key).slot_hash != opening.slot_hashes[i]:
                raise ValueError("invalid synthetic test key")
        _obj(pre["slots"], " ".join(SLOTS))
        for value in pre["slots"].values():
            _bytes(value, 32)
        _module_domain(pre["slots"], wd)
        st = int(pre["slots"]["state"], 16)
        if st & (consts.LOCK | consts.UPGRADED) or not st & consts.ANCHORED:
            raise ValueError("unsupported synthetic state")
        # Synthetic pre pins high-192 commitment bits and pqRoot (matching PqbKit._pre);
        # _curve checks ROTATED via check_commitment.
        if (int.from_bytes(opening.c, "big") ^ st) >> 64 != 0 or _bytes(pre["slots"]["pqRoot"]) != opening.pq_root:
            raise ValueError("synthetic commitment mismatch")
    _uint(v["chainId"])
    if v["components"] != {k: hx(a) for k, a in COMPONENTS.items()}:
        raise ValueError("unexpected component addresses")
    steps = _list(v["steps"], True)
    if not isinstance(steps[0], dict) or (steps[0].get("kind") == "birth") == ("pre" in v):
        raise ValueError("missing birth")
    before = v["pre"]["slots"] if "pre" in v else UNBORN
    wires = []
    for s in steps:
        kind = s.get("kind") if isinstance(s, dict) else None
        if kind not in ("birth", "curve", "pq"):
            raise ValueError("invalid step kind")
        _obj(s, f"kind value expected {'curve' if kind == 'curve' else 'calldata'}")
        _uint(s["value"])
        _expected(s["expected"])
        _module_domain(s["expected"]["slots"], wd)
        if kind == "curve":
            _curve(s["curve"], before, raw(wd["account"]))
            wire = curve_data(s["curve"], raw(wd["account"]), v["chainId"])
        else:
            wire = _bytes(s["calldata"])
            if kind == "birth":
                if not wire.startswith(consts.SEL_INIT):
                    raise ValueError("invalid birth selector")
                try:
                    born = encoding.parse_hash_opening(wire, 4)[0].c
                except GlauxError as exc:
                    raise ValueError("world.account: the birth carries no opening") from exc
                if commitment.create2_address(born, consts.init_hash(IMPL)) != raw(wd["account"]):
                    raise ValueError("world.account: does not match the birth")
        wires.append(wire)
        before = s["expected"]["slots"]
    for sig in _list(v["signatures"]):
        _obj(sig, "family pk digest mode pythonVerified opensslVerified")
        if sig["family"] not in FAMILIES or sig["mode"] not in MODES:
            raise ValueError("unknown signature domain")
        _bytes(sig["pk"], 32)
        _bytes(sig["digest"], 32)
        if sig["pythonVerified"] is not True or sig["opensslVerified"] is not True:
            raise ValueError("unverified signature")
    return wires


def _history(v: Doc) -> world.WorldState:
    wires = _history_wires(v)
    current = _initial_world(v["world"], v["pre"]["slots"] if "pre" in v else UNBORN)
    for step, wire in zip(v["steps"], wires, strict=True):
        last = current
        current = _replay_step(last, v["world"], v["chainId"], wire, step["value"], step["expected"])
    return last


def validate(v: Doc) -> None:
    """Validate every nested field and enforce the closed family and budget boundaries."""
    if type(v) is not dict or type(v.get("id")) is not str or type(v.get("family")) is not str:
        raise ValueError("invalid vector header")
    f = v["family"]
    if f not in SPEC or v.get("spec") != SPEC[f] or not re.fullmatch(f.lower() + r"-[a-z0-9-]+", v["id"]):
        raise ValueError("unknown vector class or id")
    if set(v["id"].split("-")) & {"lock", "g3", "stateguard"}:
        raise ValueError("unsupported vector class")
    _uint(v.get("slhVerifications"), BUDGET)
    if f == "VS-14":
        if _json(v) != _json(type_catalog()):
            raise ValueError("incorrect signature type catalog")
        return
    if f in ("VS-12", "VS-13"):
        _check_signed_case(v)
        return
    if f not in ("VS-9", "VS-10"):
        _history(v)
        return
    _obj(v, "id family spec seed cases slhVerifications" + (" bases slhCases" if f == "VS-9" else ""))
    if type(v["seed"]) is not str or not 1 <= len(_list(v["cases"])) <= 1000:
        raise ValueError("invalid shard")
    if f == "VS-9":
        controls = []
        for base in _list(v["bases"], True):
            if (
                type(base) is not dict
                or base.get("family") != f
                or base.get("spec") != SPEC[f]
                or not isinstance(base.get("id"), str)
                or not re.fullmatch("vs-9-control-(hash|pq|migra|spend|module)-(det|hedged)", base["id"])
            ):
                raise ValueError("invalid mutation control")
            last = base.get("steps")
            last = last[-1] if type(last) is list and last else None
            if type(last) is not dict or last.get("kind") != "pq":
                raise ValueError("mutation control must end with a compact operation")
            controls.append(_history(base))
            _uint(base["slhVerifications"], BUDGET)
        for c in v["cases"]:
            _obj(c, "base field offset xor expected slhVerifications mutationSlhVerifications")
            _uint(c["base"], len(v["bases"]) - 1)
            final = v["bases"][c["base"]]["steps"][-1]
            wire = raw(final["calldata"])
            _uint(c["offset"], len(wire) - 1)
            _uint(c["xor"], 255)
            if c["xor"].bit_count() != 1 or type(c["field"]) is not str:
                raise ValueError("invalid field mutation")
            _uint(c["slhVerifications"], BUDGET)
            _uint(c["mutationSlhVerifications"], c["slhVerifications"])
            _expected(c["expected"])
            wire = wire[: c["offset"]] + bytes([wire[c["offset"]] ^ c["xor"]]) + wire[c["offset"] + 1 :]
            base = v["bases"][c["base"]]
            _module_domain(c["expected"]["slots"], base["world"])
            _replay_step(controls[c["base"]], base["world"], base["chainId"], wire, final["value"], c["expected"])
        _uint(v["slhCases"], len(v["cases"]))
        if v["slhCases"] != sum(c["mutationSlhVerifications"] > 0 for c in v["cases"]):
            raise ValueError("incorrect count of cryptographic mutations")
        if v["slhVerifications"] != max(c["slhVerifications"] for c in v["cases"]):
            raise ValueError("incorrect shard budget")
    else:
        if v["slhVerifications"]:
            raise ValueError("codec calls do not verify signatures")
        for c in v["cases"]:
            _obj(c, "parser input offset mask expected")
            _uint(c["mask"], 15)
            data = _bytes(c["input"])
            _uint(c["offset"], len(data))
            if c["parser"] not in PARSERS:
                raise ValueError("unknown parser")
            e = c["expected"]
            _obj(e, "outcome end hash")
            _bytes(e["hash"], 32)
            _uint(e["end"], len(data))
            if e != codec_result(c["parser"], data, c["offset"], c["mask"]):
                raise ValueError("expected codec result differs from the decoded tuple")


def _json(value: Doc) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def _load(path: Path) -> Doc:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"expected regular file: {path}")
    return json.loads(path.read_bytes(), object_pairs_hook=unique_object)


def read_vectors(directory: Path, manifest_path: Path, seed: str) -> Iterator[Doc]:
    """Read vectors in manifest order, checking the requested seed, inventory and bytes."""
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"expected corpus directory: {directory}")
    manifest = _load(manifest_path)
    _obj(manifest, "files seed")
    if manifest["seed"] != seed:
        raise ValueError(f"manifest seed mismatch: expected {seed!r}, got {manifest['seed']!r}")
    rows = _list(manifest["files"], True)
    paths = []
    for row in rows:
        _obj(row, "path sha256 family spec")
        path = row["path"]
        if type(path) is not str or not re.fullmatch(r"vs-[0-9]+-[a-z0-9-]+\.json", path):
            raise ValueError("invalid vector path")
        if not isinstance(row["sha256"], str) or not re.fullmatch("[0-9a-f]{64}", row["sha256"]):
            raise ValueError("invalid sha256")
        paths.append(path)
    for previous, current in zip(paths, paths[1:]):
        if previous == current:
            raise ValueError(f"duplicate manifest path: {current}")
        if previous > current:
            raise ValueError(f"manifest paths out of order: {previous} before {current}")
    expected = set(paths)
    actual = {p.name for p in directory.iterdir()}
    if expected != actual:
        raise ValueError(
            f"corpus inventory mismatch: missing={sorted(expected - actual)}, extra={sorted(actual - expected)}"
        )
    for row in rows:
        path = directory / row["path"]
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"expected regular vector file: {path}")
        data = path.read_bytes()
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != row["sha256"]:
            raise ValueError(f"{path.name}: sha256 mismatch: expected {row['sha256']}, got {actual_sha}")
        try:
            v = json.loads(data, object_pairs_hook=unique_object)
            validate(v)
        except ValueError as exc:
            raise ValueError(f"{path.name}: {exc}") from exc
        if v["id"] + ".json" != path.name or v["family"] != row["family"] or v["spec"] != row["spec"]:
            raise ValueError(f"{path.name}: manifest metadata mismatch")
        if "seed" in v and v["seed"] != seed:
            raise ValueError(f"{path.name}: vector seed mismatch: expected {seed!r}, got {v['seed']!r}")
        yield v


def documents(bank: Signer, families: Sequence[str], small: bool) -> Iterator[Doc]:
    """Stream complete families, or one case per signing mode per family for a smoke run."""
    factories: dict[str, Callable[[Signer, str], Iterator[Doc]]] = {
        "VS-1": lambda b, m: pair_vectors(b, m, False),
        "VS-2": lambda b, m: pair_vectors(b, m, True),
        "VS-3": certificate_vectors,
        "VS-4": migration_vectors,
        "VS-5": spending_vectors,
        "VS-6": module_vectors,
        "VS-7": domain_vectors,
        "VS-8": sequence_vectors,
        "VS-12": exchange_vectors,
        "VS-13": counter_vectors,
        "VS-9": lambda b, m: mutation_vectors(b, m, small=small),
    }
    for family in families:
        if family not in SPEC:
            raise ValueError("unsupported vector class")
        if family == "VS-14":
            yield type_catalog()
            continue
        if family == "VS-10":
            yield from codec_vectors(bank, small)
            continue
        for mode in MODES:
            for doc in factories[family](bank, mode):
                yield doc
                if small:
                    break


def _publish(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete_on_close=False) as f:
        f.write(data)
        f.close()
        Path(f.name).replace(path)


def generate(
    directory: Path, manifest_path: Path, pins: Path, seed: str, families: Sequence[str], small: bool, check: bool
) -> None:
    """Generate in fresh storage and either compare the references or publish the outputs."""
    paths = (directory, manifest_path, pins)
    if any(p.is_symlink() for p in paths):
        raise ValueError("output paths must not be symlinks")
    directory, manifest_path, pins = (p.resolve() for p in paths)
    if directory.is_relative_to(ROOT):
        raise ValueError(f"corpus directory must be outside the repository: {directory}")
    if any(p == q or p in q.parents or q in p.parents for p, q in combinations((directory, manifest_path, pins), 2)):
        raise ValueError("corpus directory, manifest and pins must be separate")
    for p in (manifest_path, pins):
        if p.exists() and not p.is_file():
            raise ValueError(f"expected regular file: {p}")
    if not check:
        directory.parent.mkdir(parents=True, exist_ok=True)
    rows = {}
    with tempfile.TemporaryDirectory(dir=None if check else directory.parent) as tmp, OpenSSL() as backend:
        stage = Path(tmp)
        bank = Signer(seed, backend)
        for doc in documents(bank, families, small):
            validate(doc)
            name = doc["id"] + ".json"
            if name in rows:
                raise ValueError("duplicate vector id")
            data = _json(doc)
            (stage / name).write_bytes(data)
            rows[name] = dict(
                path=name, sha256=hashlib.sha256(data).hexdigest(), family=doc["family"], spec=doc["spec"]
            )
        manifest = _json(dict(seed=seed, files=[rows[name] for name in sorted(rows)]))
        sha = hashlib.sha256(manifest).hexdigest()
        solidity = (
            "// SPDX-License-Identifier: MIT\npragma solidity =0.8.28;\n\nlibrary PqbVectorPins {\n"
            f"    bytes32 internal constant MANIFEST_SHA256 = 0x{sha};\n"
            f"    uint256 internal constant GENERATED_FILES = {len(rows)};\n}}\n"
        ).encode()
        if check:
            for reference, generated in ((manifest_path, manifest), (pins, solidity)):
                if not reference.is_file():
                    raise ValueError(f"missing reference: {reference}")
                if reference.read_bytes() != generated:
                    raise ValueError(f"regenerated bytes differ: {reference}")
        else:
            directory.mkdir(exist_ok=True)
            for p in sorted(directory.iterdir()):
                if p.name not in rows or p.is_symlink() or not p.is_file():
                    raise ValueError(f"unexpected existing corpus entry: {p}")
            for name in sorted(rows):
                (stage / name).replace(directory / name)
            _publish(pins, solidity)
            _publish(manifest_path, manifest)
        print(f"{len(rows)} vectors, {len(bank.cache)} distinct signatures, manifest sha256 {sha}")


def main(argv: Sequence[str] | None = None) -> int:
    """Generate a corpus, reproduce its references or verify a prepared directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out", type=Path, help="corpus destination (default: glaux-pqb under the system temp directory)"
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="manifest (default: %(default)s)")
    parser.add_argument("--pins", type=Path, default=DEFAULT_PINS, help="Solidity pins (default: %(default)s)")
    parser.add_argument("--seed", default=DEFAULT_SEED, help="expected corpus seed (default: %(default)s)")
    parser.add_argument("--family", choices=tuple(SPEC), action="append")
    parser.add_argument("--small", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check", action="store_true", help="regenerate in a fresh directory and compare manifest and pins"
    )
    mode.add_argument(
        "--verify", type=Path, metavar="DIR", help="verify a prepared corpus against the manifest and seed"
    )
    args = parser.parse_args(argv)
    if args.verify is not None:
        if args.out or args.small or args.family:
            parser.error("--verify takes its directory and checks the complete manifest")
        count = sum(1 for _ in read_vectors(args.verify, args.manifest, args.seed))
        print(f"verified {count} vectors against {args.manifest}, seed {args.seed!r}")
    else:
        if not args.check and (args.small or args.family or args.seed != DEFAULT_SEED):
            if {args.manifest.resolve(), args.pins.resolve()} & {DEFAULT_MANIFEST, DEFAULT_PINS}:
                parser.error("nonstandard generation requires separate --manifest and --pins paths")
        directory = args.out or Path(tempfile.gettempdir()) / "glaux-pqb"
        generate(directory, args.manifest, args.pins, args.seed, args.family or tuple(SPEC), args.small, args.check)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
