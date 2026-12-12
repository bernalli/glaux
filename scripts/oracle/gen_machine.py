"""The state-transition vectors (`machine.tx`) and the ordered sequences (`glaux.sequence/1`) of gen_vectors.

Every vector is one top-level action on a small declared world; its `expected` is the
result of `world.apply_action`. Each case also states the outcome it is built for
(`success` or the custom error, or the exact revert bytes) and the generator stops when
the oracle disagrees, so a builder mistake cannot silently turn a negative into another
negative. Keys come from fixed labels (P-256 and secp256k1 by SHA-256 of the label,
SLH-DSA by the deterministic variant of FIPS 205 from a fixed 48-byte seed): two runs
give the same bytes. Births carry a zero salt and sign each slot with the Birth digest;
each PQ possession proof signs its family digest with Pure SLH-DSA and an empty context.

The vectors come in groups (interface §5.2 v2.10), written to the same file: a base, the
positive `machine-tx/<row>/<case>` of a dispatch operation or specification interface §9 (or of an
EntryPoint, fixture or entry case), then its mutations `<base id>/mut/<field path>[/<case>]`.
A mutation changes exactly one field of the base inputs (`calldata`, `ctx.action.value`,
`ctx.action.sender`, `pre.world.accounts.<address>.storage.<slot>`, ...); the case label
names the step it negates (`n4-commitment` = step 4) and is present whenever a base has
several mutations of one field. Every mutation is checked against its base with the
reader's own rule (`vectors.mutation_difference`), and the corpus must fill the callvalue
matrix of interface §5.3 (`require_callvalue_matrix`), or the generation stops.
Sequences are `s-<nn>-<name>`: the scenario S-nn of spec §11.3 when it needs more than
one action.

Every vector and sequence is generated under one explicit `machine.Profile`: `machine_groups(profile=...)` and
`sequence_tree(profile=...)` bind it for the generation they run, and every `world.apply_action` of the generator
passes it. Outside those two calls no profile is bound and a builder refuses to run. A case whose outcome depends
on the profile states both outcomes (`by_profile`). Run as a script, the generator takes `--profile spec|v04`
(required) and refreshes the SLH signature fixture.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass, replace
from functools import cache
from pathlib import Path
from time import perf_counter
from typing import Any

from eth_abi import encode as abi_encode
from eth_utils import keccak

if __package__:
    from .glaux_oracle import (
        commitment,
        consts,
        digest,
        encoding,
        k1,
        machine,
        p256,
        pq_proofs,
        slh,
        vectors,
        webauthn,
        world,
    )
    from .glaux_oracle.encoding import (
        Call,
        Calls,
        CurveSig,
        PqCertificate,
        PqPair,
        PqSig,
        Spend,
        UpdateBlock,
    )
    from .glaux_oracle.errors import ERC1271_FAIL, ERC1271_MAGIC, VALIDATION_FAILED, error_from_returndata
    from .glaux_oracle.state import nonce, pack_module, update_nonce
else:
    from glaux_oracle import (
        commitment,
        consts,
        digest,
        encoding,
        k1,
        machine,
        p256,
        pq_proofs,
        slh,
        vectors,
        webauthn,
        world,
    )
    from glaux_oracle.encoding import Call, Calls, CurveSig, PqCertificate, PqPair, PqSig, Spend, UpdateBlock
    from glaux_oracle.errors import ERC1271_FAIL, ERC1271_MAGIC, VALIDATION_FAILED, error_from_returndata
    from glaux_oracle.state import nonce, pack_module, update_nonce

Json = dict[str, Any]
OP = "machine.tx"
ID_PREFIX = "machine-tx"
LABEL_DOMAIN = b"glaux.machine/1 "
GAS = 30_000_000
CHAIN_A, CHAIN_B = 1, 10
TIMESTAMP = 1_000_000
DEADLINE = 2_000_000
ORIGIN_BALANCE = 10**18
ACCOUNT_BALANCE = 10**9
CLIENT_FIELDS = b'"origin":"https://example.invalid"'
W = consts.WORD_LENGTH
ZERO = consts.ZERO_WORD
hb = vectors.hex_bytes
hx = vectors.hex_uint


def at(number: int) -> bytes:
    """A fixed address of the vector worlds."""
    return number.to_bytes(consts.ADDRESS_LENGTH, "big")


IMPL, ENTRY = at(0xA001), at(0xA002)
COLD = bytes.fromhex("3b7a0ba150d21f5081ad382e325d26a9536882da")
CHECKS = bytes.fromhex("d09dfd9daef8a1c6b89b54c759351913917d3a2d")
CORE = at(0xC006)
P256_SOFT = bytes.fromhex("a8aa7d6525ab427d1a4a51ce2a4b2ad7d97d6ef3")
SLH_VERIFIER = bytes.fromhex("8e54ce06a80620061bf0c54251f5f888b800caf9")
ORIGIN, COINBASE, RECIPIENT = at(0xB001), at(0xB002), at(0xB003)
TOKEN, REVERTER, MODULE, CALLER, FACTORY_EOA = at(0xC001), at(0xC002), at(0xC003), at(0xC004), at(0xC005)
EP, CREATOR, NICK = consts.ENTRYPOINT, consts.SENDER_CREATOR, consts.NICK
CTX_A = world.WorldContext(CHAIN_A, 100, TIMESTAMP, 0, COINBASE, keccak(b"prevrandao"), 0)
CTX_B = replace(CTX_A, chain_id=CHAIN_B)
#: The profile of the generation in progress. It has no default: only `generating` binds it.
_GENERATION_PROFILE: ContextVar[machine.Profile] = ContextVar("generation_profile")
#: The `--profile` choices of the command line.
PROFILE_CHOICES: dict[str, machine.Profile] = {profile.value: profile for profile in machine.Profile}


@contextmanager
def generating(profile: machine.Profile) -> Iterator[machine.Profile]:
    """Bind `profile` for the builders run inside the block, and unbind it on exit."""
    if type(profile) is not machine.Profile:
        raise TypeError(f"profile must be a machine.Profile, not {type(profile).__name__}")
    token = _GENERATION_PROFILE.set(profile)
    try:
        yield profile
    finally:
        _GENERATION_PROFILE.reset(token)


def current_profile() -> machine.Profile:
    """The profile bound by `generating`; RuntimeError when a builder runs outside a generation."""
    try:
        return _GENERATION_PROFILE.get()
    except LookupError:
        raise RuntimeError("no profile is bound: generate inside generating(profile)") from None


def label_digest(label: str) -> bytes:
    """32 bytes derived from a label."""
    return hashlib.sha256(LABEL_DOMAIN + label.encode()).digest()


# ---------------------------------------------------------------------------
# Keys and wallets.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Key:
    """A curve key: kind, secret and the public form the opening reveals (64-byte point or address)."""

    kind: int
    secret: bytes
    public: bytes


def curve_key(kind: int, label: str) -> Key:
    """A deterministic curve key of `kind`."""
    seed = label_digest("key " + label)
    if kind in (consts.KIND_P256_RAW, consts.KIND_P256_WEBAUTHN):
        secret, public = p256.keypair(seed)
    else:
        secret, public = k1.keypair(seed)
    return Key(kind, secret, public)


def curve_sign(key: Key, d: bytes, account: bytes) -> CurveSig:
    """A valid signature of `key` over the word `d` of `account`, as `signatures.verify` reads it.

    `d` is the account digest for kinds 1 to 3. For kind 4 it is the hash of a readable EIP-712 struct, signed
    under the domain of `account`.
    """
    if key.kind == consts.KIND_P256_RAW:
        r, s = p256.sign(key.secret, d)
        return CurveSig(key.kind, r, s, b"", b"")
    if key.kind == consts.KIND_P256_WEBAUTHN:
        return webauthn.sign(key.secret, d, CLIENT_FIELDS)
    # Test signer derived from public fixed seeds (test material, no secret): gitleaks false positive.
    message = d if key.kind == consts.KIND_SECP256K1_RAW else digest.eip712_typed_digest(account, d)  # gitleaks:allow
    r, vs = k1.sign(key.secret, message)
    return CurveSig(key.kind, r, vs, b"", b"")


def curve_vote(
    key: Key, account: bytes, ballot: digest.Ballot, opening: encoding.CurveOpening, index: int
) -> CurveSig:
    """Sign the vote bound to the revealed pre-state slot: `GlauxVote`, or the readable vote struct for kind 4."""
    return curve_sign(key, ballot.signed_word(account, key.kind, index, opening.slot_hashes[index]), account)


_SLH_KEYS: dict[int, tuple[bytes, bytes]] = {}
SIGNATURE_FIXTURE = Path(__file__).parent / "tests" / "fixtures" / "machine_slh.json"


@cache
def saved_signatures() -> dict[str, dict[str, str]]:
    """Public keys mapped to their signed digests and deterministic signatures."""
    return json.loads(SIGNATURE_FIXTURE.read_bytes())


def fixture_signature(index: int, d: bytes) -> bytes:
    """Look up the signature for this exact key and digest; a missing fixture is an error."""
    try:
        return bytes.fromhex(saved_signatures()[slh_pk(index).hex()][d.hex()])
    except KeyError as exc:
        raise ValueError(f"missing machine SLH fixture for key {index}, digest {d.hex()}") from exc


def slh_proof(position: int, key_index: int, d: bytes) -> PqSig:
    """A fixed-width proof of possession or a leg of a two-key authorization."""
    return PqSig(position, slh_pk(key_index), fixture_signature(key_index, d))


def slh_key(index: int) -> tuple[bytes, bytes]:
    """The SLH-DSA key pair number `index` (seed = 48 bytes derived from a label)."""
    if index not in _SLH_KEYS:
        seed = (label_digest(f"slh {index}") + label_digest(f"slh {index} tail"))[: 3 * 16]
        _SLH_KEYS[index] = slh.keypair(seed)
    return _SLH_KEYS[index]


def slh_id(index: int) -> bytes:
    """The key id (fingerprint) of SLH key `index`."""
    return commitment.key_id(slh_key(index)[1])


def pq_pair(d: bytes, a: int, b: int, slot_a: int = 0, slot_b: int = 1) -> PqPair:
    """Two SLH signatures of keys `a`, `b` over `d`, at the positions `slot_a`, `slot_b` of the vector."""
    return PqPair(slh_proof(slot_a, a, d), slh_proof(slot_b, b, d))


@dataclass(frozen=True)
class Wallet:
    """A configuration: the curve keys of the posts, the salt and the PQ vector (epoch and key ids)."""

    keys: tuple[Key, ...]
    salt: bytes
    pq_epoch: int = 0
    key_ids: tuple[bytes, ...] = (ZERO, ZERO, ZERO, ZERO)
    pq_keys: tuple[int, ...] = ()

    @property
    def n(self) -> int:
        """Number of posts."""
        return len(self.keys)

    @property
    def slot_hashes(self) -> tuple[bytes, ...]:
        """The slot hashes of the posts."""
        return tuple(commitment.slot_hash(key.kind, key.public) for key in self.keys)

    @property
    def root(self) -> bytes:
        """The PQ root."""
        return commitment.pq_root(self.pq_epoch, self.key_ids)

    @property
    def x(self) -> bytes:
        """X of the configuration."""
        return commitment.x_value(self.root, self.salt)

    @property
    def c(self) -> bytes:
        """The commitment."""
        return commitment.commitment(self.n, self.slot_hashes, self.x)

    def hash_opening(self) -> encoding.HashOpening:
        """The HashOpening of the configuration."""
        return encoding.build_hash_opening(self.n, self.slot_hashes, self.pq_epoch, self.key_ids, self.salt)

    def pq_opening(self) -> encoding.PqOpening:
        """The PqOpening of the reserve."""
        return encoding.build_pq_opening(self.pq_epoch, self.key_ids)

    def curve_opening(self, i0: int = 0, i1: int = 1) -> encoding.CurveOpening:
        """The CurveOpening revealing posts `i0 < i1`."""
        opaque = [h for position, h in enumerate(self.slot_hashes) if position not in (i0, i1)]
        a, b = self.keys[i0], self.keys[i1]
        return encoding.build_curve_opening(self.n, i0, i1, a.kind, a.public, b.kind, b.public, opaque, self.x)

    def pair(self, d: bytes, a: int = 0, b: int = 1) -> PqPair:
        """A PqPair over `d` by the PQ keys at positions `a < b` of the vector."""
        return pq_pair(d, self.pq_keys[a], self.pq_keys[b], a, b)


def wallet(label: str, kinds: Sequence[int] = (1, 3, 4), pq: bool = False, epoch: int = 1) -> Wallet:
    """A wallet with one key per kind and, with `pq`, a reserve of the SLH keys 0, 1, 2."""
    keys = tuple(curve_key(kind, f"{label} {position}") for position, kind in enumerate(kinds))
    salt = label_digest("salt " + label)
    if not pq:
        return Wallet(keys, salt)
    return Wallet(keys, salt, epoch, (slh_id(0), slh_id(1), slh_id(2), ZERO), (0, 1, 2))


def twin_wallet(label: str, kind: int) -> Wallet:
    """Posts 0 and 1 hold one secret under the two kinds of its curve; post 2 holds a key of the other curve."""
    first = curve_key(kind, f"{label} twin")
    return Wallet(
        (first, replace(first, kind=kind + 1), curve_key(4 - kind, f"{label} twin 2")),
        label_digest("salt twin " + label),
    )


def address_of(w: Wallet) -> bytes:
    """The CREATE2 address of a wallet born with this configuration."""
    return commitment.create2_address(w.c, consts.init_hash(IMPL))


def settled(w: Wallet, low: int = consts.ANCHORED) -> int:
    """The state word that holds the configuration of `w`: the flags and counters of `low`, ROTATED, its high bits.

    A birth leaves this word. An opening is checked against it alone: a state without ROTATED opens nothing.
    """
    return commitment.with_commitment(low, w.c)


def born(label: str, kinds: Sequence[int] = (1, 3, 4), pq_keys: Sequence[int] = ()) -> Wallet:
    """A configuration a birth can carry: zero salt and the SLH keys `pq_keys` from position 0 (epoch 1)."""
    keys = tuple(curve_key(kind, f"{label} {position}") for position, kind in enumerate(kinds))
    ids = tuple(slh_id(index) for index in pq_keys) + (ZERO,) * (consts.PQ_SLOTS - len(pq_keys))
    return Wallet(keys, ZERO, 1 if pq_keys else 0, ids, tuple(pq_keys))


def slh_pk(index: int) -> bytes:
    """The public key of SLH key `index`."""
    return slh_key(index)[1]


def slh_index(key_id: bytes) -> int:
    """The number (0 to 7) of the SLH key of a fingerprint; -1 for the zero word."""
    if key_id == ZERO:
        return -1
    for index in range(8):
        if slh_id(index) == key_id:
            return index
    raise RuntimeError("no SLH test key has this fingerprint")


def birth_segment(w: Wallet, account: bytes | None = None) -> encoding.BirthSegment:
    """The BirthSegment of `w`, its curve and PQ proofs bound to `account` (default: the wallet's own address).

    A key without a secret (the zero address) signs with zero words.
    """
    account = address_of(w) if account is None else account
    opening = w.hash_opening()
    curve = []
    for position, key in enumerate(w.keys):
        slot = opening.slot_hashes[position]
        struct_hash, d = digest.birth_digest(account, opening.c, position, slot)
        signed = digest.signed_word(key.kind, d, struct_hash)
        sig = curve_sign(key, signed, account) if key.secret else CurveSig(key.kind, ZERO, ZERO, b"", b"")
        curve.append(encoding.BirthCurveProof(key.kind, key.public, slot, sig))
    mask = encoding.nonzero_mask(w.key_ids)
    proofs = tuple(
        slh_proof(
            position,
            w.pq_keys[position],
            pq_proofs.birthpq_digest(account, opening.c, position, w.key_ids[position]),
        )
        for position in encoding.mask_positions(mask)
    )
    return encoding.BirthSegment(opening, tuple(curve), mask, proofs)


def birth(w: Wallet, account: bytes | None = None) -> bytes:
    """The bytes of the BirthSegment of `w`."""
    return encoding.encode_birth_segment(birth_segment(w, account))


def init_data(segment: encoding.BirthSegment) -> bytes:
    """Calldata of `SEL_INIT` carrying `segment`."""
    return consts.SEL_INIT + encoding.encode_birth_segment(segment)


# ---------------------------------------------------------------------------
# Worlds.
# ---------------------------------------------------------------------------


def contract(kind: str, fixture: Json | None = None, balance: int = 0) -> world.AccountEntry:
    """A declared contract of a fixture kind."""
    return world.AccountEntry(kind, balance, 1, 1, keccak(kind.encode()), {}, fixture or {})


def eoa(balance: int = 0, nonce_value: int = 0) -> world.AccountEntry:
    """A declared EOA."""
    return world.AccountEntry("eoa", balance, nonce_value, 0, consts.EMPTY_CODE_HASH, {}, {})


NONE = world.AccountEntry("none", 0, 0, 0, ZERO, {}, {})


def account_entry(st: int, root: bytes, module: int = 0, module_hash: int = 0) -> world.AccountEntry:
    """A clone of IMPL with its declared storage."""
    runtime = consts.clone_runtime(IMPL)
    storage = {
        consts.STATE_SLOT: st,
        consts.PQ_ROOT_SLOT: int.from_bytes(root, "big"),
        consts.MODULE_SLOT: module,
        consts.MODULE_HASH_SLOT: module_hash,
        consts.PUBLISHED_SLOT: 0,
    }
    if _GENERATION_PROFILE.get(None) is machine.Profile.SPEC:
        storage.update({consts.PQ_SCHEME_SLOT: 0, consts.PQ_SCHEME_HASH_SLOT: 0, consts.INIT_POLICY_SLOT: 0})
    return world.AccountEntry(
        "glaux_account", ACCOUNT_BALANCE, 1, len(runtime), keccak(runtime), storage, {"impl": IMPL}
    )


def make_world(accounts: dict[bytes, world.AccountEntry], holders: Sequence[bytes] = ()) -> world.WorldState:
    """The fixed components plus `accounts`; the EntryPoint declares deposits and nonces of `holders`."""
    ep_fixture = {
        "deposits": {holder: (0, False, 0, 0, 0) for holder in holders},
        "nonces": {holder: {0: 0} for holder in holders},
    }
    declared: dict[bytes, world.AccountEntry] = {
        IMPL: contract("glaux_impl"),
        ENTRY: contract("glaux_entry"),
        P256_SOFT: contract("p256_soft"),
        SLH_VERIFIER: contract("slh_verifier"),
        EP: contract("entrypoint", ep_fixture),
        CREATOR: contract("sender_creator"),
        NICK: contract("nick"),
        ORIGIN: eoa(ORIGIN_BALANCE, 5),
        COINBASE: eoa(),
        RECIPIENT: eoa(),
    }
    declared.update(accounts)
    components = {"impl": IMPL, "entry": ENTRY, "p256_soft": P256_SOFT, "slh_verifier": SLH_VERIFIER}
    if _GENERATION_PROFILE.get(None) is machine.Profile.SPEC:
        components.update(cold=COLD, checks=CHECKS)
        declared.update({COLD: contract("glaux_cold"), CHECKS: contract("glaux_checks")})
    return world.WorldState(components, declared)


def token(account: bytes) -> world.AccountEntry:
    """An erc20 fixture with a balance for the account."""
    return contract("erc20", {"mode": "revert", "balances": {account: 1000, RECIPIENT: 0}, "allowances": {}})


def reverter() -> world.AccountEntry:
    """A reverter fixture."""
    return contract("reverter", {"revert_data": b"fixture revert"})


def module_fixture(behavior: str = "echo") -> world.AccountEntry:
    """A module fixture."""
    return contract("module", {"behavior": behavior, "slot": 7, "value": 9, "revert_data": b"module revert"})


def anchored(w: Wallet, st: int | None = None, root: bytes | None = None, **extra: world.AccountEntry) -> Any:
    """A world where the wallet's account is anchored at state `st` (default: the state its birth leaves)."""
    address = address_of(w)
    entries: dict[bytes, world.AccountEntry] = {
        address: account_entry(settled(w) if st is None else st, w.root if root is None else root)
    }
    entries.update({at(int(name[1:], 16)) if name.startswith("x") else globals()[name]: e for name, e in extra.items()})
    return make_world(entries, (address,))


# ---------------------------------------------------------------------------
# Vectors.
# ---------------------------------------------------------------------------

Expect = str | bytes


def by_profile(*, spec: Expect, v04: Expect) -> Expect:
    """The outcome a case is built for under the profile of the generation in progress."""
    return v04 if current_profile() is machine.Profile.V04 else spec


def _check(vid: str, result: world.ActionResult, expect: Expect) -> None:
    """The oracle reaches the outcome the case was built for."""
    if isinstance(expect, bytes):
        ok = result.status == "revert" and result.returndata == expect
    elif expect == "success":
        ok = result.status == "success"
    else:
        code = error_from_returndata(result.returndata)
        ok = result.status == "revert" and code is not None and code.solidity_name == expect
    if not ok:
        raise RuntimeError(f"{vid}: built for {expect!r}, the oracle gives {result.status} 0x{result.returndata.hex()}")


def vector(
    identifier: str,
    pre: world.WorldState,
    data: bytes,
    expect: Expect,
    *,
    to: bytes,
    sender: bytes = ORIGIN,
    value: int = 0,
    ctx: world.WorldContext = CTX_A,
) -> Json:
    """One `machine.tx` vector with the full id `identifier`, under the profile of the generation in progress."""
    action = world.Action(sender, to, value, data, GAS)
    profile = current_profile()
    result = world.apply_action(pre, ctx, action, profile=profile)
    _check(identifier, result, expect)
    return {
        "id": identifier,
        "op": OP,
        "calldata": hb(data),
        "pre": {"world": world.world_to_json(pre)},
        "ctx": {
            **({"profile": profile.value} if profile is machine.Profile.SPEC else {}),
            "context": world.context_to_json(ctx),
            "action": {"sender": hb(sender), "to": hb(to), "value": hx(value), "gas": hx(GAS)},
        },
        "expected": world.result_to_json(result),
    }


def tx(
    vid: str,
    pre: world.WorldState,
    data: bytes,
    expect: Expect,
    *,
    to: bytes,
    sender: bytes = ORIGIN,
    value: int = 0,
    ctx: world.WorldContext = CTX_A,
) -> Json:
    """One `machine.tx` vector with the id `machine-tx/<vid>`."""
    return vector(f"{ID_PREFIX}/{vid}", pre, data, expect, to=to, sender=sender, value=value, ctx=ctx)


MUTATION_MARK = "/mut/"
CALLDATA_PATH = ("calldata",)
VALUE_PATH = ("ctx", "action", "value")
SENDER_PATH = ("ctx", "action", "sender")
TIMESTAMP_PATH = ("ctx", "context", "timestamp")


def account_path(address: bytes, *rest: str) -> tuple[str, ...]:
    """The field path of a field of a declared account in `pre` (map keys as written in the JSON)."""
    return ("pre", "world", "accounts", hb(address), *rest)


@dataclass
class Group:
    """A base vector followed by its one-field mutations (interface §5.2 v2.10), written to the same file.

    A mutation id is `<base id>/mut/<field path>[/<case>]`; every mutation is built from the
    base inputs with exactly one field changed and is checked against the base with the
    reader's own rule before it is kept, so the generator and the reader apply the same test.
    """

    pre: world.WorldState
    data: bytes
    to: bytes
    sender: bytes
    value: int
    ctx: world.WorldContext
    items: list[Json]

    @property
    def base_id(self) -> str:
        """The id of the base vector."""
        return str(self.items[0]["id"])

    def mutate(
        self,
        field_path: tuple[str, ...],
        case: str | None,
        expect: Expect,
        *,
        pre: world.WorldState | None = None,
        data: bytes | None = None,
        sender: bytes | None = None,
        value: int | None = None,
        ctx: world.WorldContext | None = None,
    ) -> Json:
        """Add the mutation of the field at `field_path` (inputs not given are the base inputs)."""
        identifier = self.base_id + MUTATION_MARK + ".".join(field_path) + ("" if case is None else "/" + case)
        item = vector(
            identifier,
            self.pre if pre is None else pre,
            self.data if data is None else data,
            expect,
            to=self.to,
            sender=self.sender if sender is None else sender,
            value=self.value if value is None else value,
            ctx=self.ctx if ctx is None else ctx,
        )
        reason = vectors.mutation_difference(self.items[0], item, field_path)
        if reason is not None:
            raise RuntimeError(f"{identifier}: {reason}")
        self.items.append(item)
        return item

    def calldata(self, case: str, data: bytes, expect: Expect) -> Json:
        """A calldata mutation (a re-signed body is one calldata mutation)."""
        return self.mutate(CALLDATA_PATH, case, expect, data=data)

    def value_of(self, value: int, expect: Expect, case: str | None = None) -> Json:
        """A mutation of the call value of the action."""
        return self.mutate(VALUE_PATH, case, expect, value=value)

    def sender_of(self, sender: bytes, expect: Expect, case: str | None = None) -> Json:
        """A mutation of the sender (origin) of the action."""
        return self.mutate(SENDER_PATH, case, expect, sender=sender)

    def timestamp(self, timestamp: int, expect: Expect, case: str | None = None) -> Json:
        """A mutation of the block timestamp."""
        return self.mutate(TIMESTAMP_PATH, case, expect, ctx=replace(self.ctx, timestamp=timestamp))

    def storage(self, account: bytes, slot: int, value: int, expect: Expect, case: str | None = None) -> Json:
        """A mutation of one declared storage slot of an account."""
        pre = deepcopy(self.pre)
        pre.accounts[account].storage[slot] = value
        return self.mutate(account_path(account, "storage", hx(slot)), case, expect, pre=pre)

    def fixture_field(
        self, address: bytes, name: str, json_name: str, value: Any, expect: Expect, case: str | None = None
    ) -> Json:
        """A mutation of one scalar field of the fixture state of a declared contract."""
        pre = deepcopy(self.pre)
        pre.accounts[address].fixture[name] = value
        return self.mutate(account_path(address, "fixture", json_name), case, expect, pre=pre)

    def account_field(
        self, address: bytes, name: str, json_name: str, value: int, expect: Expect, case: str | None = None
    ) -> Json:
        """A mutation of one scalar field (balance, nonce) of a declared account entry."""
        pre = deepcopy(self.pre)
        pre.accounts[address] = replace(pre.accounts[address], **{name: value})
        return self.mutate(account_path(address, json_name), case, expect, pre=pre)


def group(
    vid: str,
    pre: world.WorldState,
    data: bytes,
    expect: Expect,
    *,
    to: bytes,
    sender: bytes = ORIGIN,
    value: int = 0,
    ctx: world.WorldContext = CTX_A,
) -> Group:
    """A new group whose base is the vector `machine-tx/<vid>` (a positive of its row or case)."""
    base = tx(vid, pre, data, expect, to=to, sender=sender, value=value, ctx=ctx)
    return Group(deepcopy(pre), data, to, sender, value, ctx, [base])


def flip(raw: bytes, index: int) -> bytes:
    """`raw` with the low bit of byte `index` inverted (negative index from the end)."""
    position = index % len(raw)
    return raw[:position] + bytes([raw[position] ^ 1]) + raw[position + 1 :]


def put(raw: bytes, index: int, value: bytes) -> bytes:
    """`raw` with `value` written at `index`."""
    return raw[:index] + value + raw[index + len(value) :]


# ---------------------------------------------------------------------------
# Operation builders.
# ---------------------------------------------------------------------------


def eth(to: bytes, value: int, data: bytes = b"", *, budget: int = 120_000) -> Call:
    """A call of the signed batch."""
    return Call(to, value, budget, data)


def spend_op(
    w: Wallet,
    account: bytes,
    st: int,
    calls: Sequence[Call] = (),
    vu: int = DEADLINE,
    signers: tuple[int, int] = (0, 1),
    chain_id: int = CHAIN_A,
) -> Spend:
    """A signed spend at the native nonce of `st`."""
    batch = Calls(tuple(calls))
    opening = w.curve_opening(*signers)
    ballot = digest.spend_ballot(account, chain_id, nonce(st), vu, digest.calls_hash(batch))
    return Spend(
        vu,
        opening,
        curve_vote(w.keys[signers[0]], account, ballot, opening, signers[0]),
        curve_vote(w.keys[signers[1]], account, ballot, opening, signers[1]),
        batch,
    )


def spend(w: Wallet, account: bytes, st: int, calls: Sequence[Call] = (), **kwargs: Any) -> bytes:
    """Calldata of a signed spend."""
    return encoding.encode_operation(spend_op(w, account, st, calls, **kwargs))


def update_block(
    w: Wallet,
    account: bytes,
    st: int,
    op: int,
    index: int,
    new_key: Key | None = None,
    new_salt: bytes | None = None,
    new_key_ids: tuple[bytes, ...] = (),
    signers: tuple[int, int] = (0, 1),
    signing_keys: dict[int, Key] | None = None,
) -> tuple[UpdateBlock, Wallet, int]:
    """A signed configuration block, the wallet after it and the state after it."""
    new_salt = label_digest(f"salt {op} {index} {update_nonce(st)}") if new_salt is None else new_salt
    keys = list(w.keys)
    epoch, ids, pq_keys = w.pq_epoch, w.key_ids, w.pq_keys
    old_opening: encoding.PqOpening | None = None
    if op == consts.OP_REPLACE:
        assert new_key is not None
        keys[index] = new_key
        subject = commitment.slot_hash(new_key.kind, new_key.public)
    elif op == consts.OP_ADD:
        assert new_key is not None
        keys.append(new_key)
        subject = commitment.slot_hash(new_key.kind, new_key.public)
    elif op == consts.OP_REMOVE:
        keys = keys[:3]
        subject = ZERO
    else:
        old_opening = w.pq_opening()
        epoch, ids = w.pq_epoch + 1, new_key_ids
        pq_keys = tuple(slh_index(key_id) for key_id in new_key_ids)
        # Past the last epoch the block meets Overflow (step 8g) before its digest matters.
        subject = commitment.pq_root(epoch, new_key_ids) if epoch <= consts.MAX_PQ_EPOCH else ZERO
    after = Wallet(tuple(keys), new_salt, epoch, ids, pq_keys)
    next_update = update_nonce(st) + 1
    if op == consts.OP_INIT_RESERVE:
        # A kind-4 voter signs the vector itself. Past the last epoch the block meets Overflow (step 8g) before
        # its votes matter, and the struct holds no such epoch: the vote then names the last one.
        ballot = digest.reserve_config_ballot(
            account, next_update, w.root, min(epoch, consts.MAX_PQ_EPOCH), new_key_ids, subject, new_salt
        )
    else:
        ballot = digest.config_ballot(account, next_update, op, index, subject, new_salt)
    d = ballot.d
    opening = w.curve_opening(*signers)
    signing = {**dict(enumerate(w.keys)), **(signing_keys or {})}
    sig0 = curve_vote(signing[signers[0]], account, ballot, opening, signers[0])
    sig1 = curve_vote(signing[signers[1]], account, ballot, opening, signers[1])
    possession = None
    if new_key is not None:
        # The candidate signs the change itself: its account digest, or `GlauxConfig` as typed data for kind 4.
        change = digest.config_struct_hash(next_update, op, index, subject, new_salt)
        possession = curve_sign(new_key, digest.signed_word(new_key.kind, d, change), account)
    proofs: tuple[PqSig, ...] = ()
    if old_opening is not None:
        additions = encoding.reserve_mask(old_opening.key_ids, new_key_ids)
        proofs = tuple(
            reserve_proof(account, d, w.root, subject, position, new_key_ids[position])
            for position in encoding.mask_positions(additions)
        )
    block = UpdateBlock(
        opening,
        sig0,
        sig1,
        op,
        index,
        w.root,
        w.salt,
        new_salt,
        new_key.kind if new_key else 0,
        new_key.public if new_key else b"",
        possession,
        new_key_ids,
        old_opening,
        proofs,
    )
    if after.n not in (3, 4) or epoch > consts.MAX_PQ_EPOCH:
        return block, w, st
    return block, after, commitment.with_commitment(st + (1 << consts.UPDATE_NONCE_SHIFT), after.c)


def reserve_proof(account: bytes, d: bytes, old_root: bytes, new_root: bytes, position: int, key_id: bytes) -> PqSig:
    """The ReserveProof of one addition (CONFIG step 12b): `d` is the configuration digest of the block."""
    return slh_proof(
        position, slh_index(key_id), pq_proofs.pqreservekey_digest(account, d, old_root, new_root, position, key_id)
    )


def cert_proof(account: bytes, old_root: bytes, new_root: bytes, position: int, key_id: bytes) -> PqSig:
    """The NewKeyProof of one new fingerprint of a certificate (PQCERT step 3g)."""
    d = pq_proofs.pqcertkey_digest(account, old_root, new_root, position, key_id)
    return slh_proof(position, slh_index(key_id), d)


def config(block: UpdateBlock) -> bytes:
    """Calldata of `SEL_CONFIG`."""
    return encoding.encode_operation(encoding.Config(block))


def update_and_spend(blocks: Sequence[UpdateBlock], final: Spend) -> bytes:
    """Calldata of `SEL_UPDATE_SPEND`."""
    return encoding.encode_operation(encoding.UpdateAndSpend(tuple(blocks), final))


def exec4337(w: Wallet, st: int, calls: Sequence[Call] = ()) -> bytes:
    """Calldata of `SEL_EXEC4337` bound to the configuration and the update nonce of `st`."""
    return encoding.encode_operation(encoding.Execute4337(w.c, update_nonce(st), Calls(tuple(calls))))


def wrapper(
    w: Wallet, account: bytes, ballot: digest.Ballot, vu: int = DEADLINE, signers: tuple[int, int] = (0, 1)
) -> bytes:
    """A wrapper signature pair bound to the voters in the opening; `vu` is the deadline the ballot was built with."""
    opening = w.curve_opening(*signers)
    sig0, sig1 = (
        curve_vote(w.keys[signers[0]], account, ballot, opening, signers[0]),
        curve_vote(w.keys[signers[1]], account, ballot, opening, signers[1]),
    )
    return encoding.encode_operation(encoding.WrapperSignature(vu, opening, sig0, sig1))


def user_op(
    w: Wallet,
    account: bytes,
    call_data: bytes,
    op_nonce: int = 0,
    init_code: bytes = b"",
    suffix: bytes = b"",
    signers: tuple[int, int] = (0, 1),
) -> tuple[Any, ...]:
    """A signed zero-fee user operation as the ABI tuple; `suffix` (a birth segment) follows the signature prefix."""
    limits = (1_000_000 << 128 | 1_000_000).to_bytes(W, "big")
    op = digest.PackedUserOperation(account, op_nonce, init_code, call_data, limits, 50_000, ZERO, b"", b"")
    h = digest.user_op_hash(op, CHAIN_A, EP)
    signature = wrapper(w, account, digest.userop_ballot(account, h, DEADLINE), signers=signers) + suffix
    return (account, op_nonce, init_code, call_data, limits, 50_000, ZERO, b"", signature)


def validate_data(op: tuple[Any, ...], missing: int = 0, op_hash: bytes | None = None) -> bytes:
    """Calldata of `validateUserOp(op, userOpHash, missingAccountFunds)` (the true hash unless `op_hash`)."""
    if op_hash is None:
        op_hash = digest.user_op_hash(digest.PackedUserOperation(*op[:8], b""), CHAIN_A, EP)
    types = [consts.PACKED_USER_OPERATION, "bytes32", "uint256"]
    return consts.ABI_VALIDATE_USER_OP + abi_encode(types, [op, op_hash, missing])


def with_signature(op: tuple[Any, ...], signature: bytes) -> tuple[Any, ...]:
    """The user operation `op` with another signature."""
    return (*op[:8], signature)


def handle_ops(ops: Sequence[tuple[Any, ...]]) -> bytes:
    """Calldata of `handleOps(ops, COINBASE)`."""
    signature = "handleOps(" + consts.PACKED_USER_OPERATION + "[],address)"
    return keccak(text=signature)[:4] + abi_encode(
        [consts.PACKED_USER_OPERATION + "[]", "address"], [list(ops), COINBASE]
    )


def abi(signature: str, types: Sequence[str], values: Sequence[Any]) -> bytes:
    """Calldata of an ABI function."""
    return keccak(text=signature)[:4] + abi_encode(list(types), list(values))


def pq_cert_op(
    w: Wallet,
    account: bytes,
    new_ids: tuple[bytes, ...],
    pq: bool,
    new_keys: tuple[int, ...],
    *,
    signers: tuple[int, int] = (0, 1),
) -> tuple[PqCertificate, Wallet]:
    """One certificate from the wallet's reserve to `new_ids` (SLH keys `new_keys`) and the wallet after it."""
    opening = w.pq_opening() if pq else w.hash_opening()
    after = Wallet(w.keys, w.salt, w.pq_epoch + 1, new_ids, new_keys)
    d = digest.pqcert_digest(account, w.root, after.root)
    mask = encoding.new_key_mask(w.key_ids, new_ids)
    proofs = tuple(
        cert_proof(account, w.root, after.root, position, new_ids[position])
        for position in encoding.mask_positions(mask)
    )
    return PqCertificate(opening, new_ids, w.pair(d, *signers), mask, proofs), after


def rotated_ids() -> tuple[tuple[bytes, ...], tuple[int, ...]]:
    """The key ids of SLH keys 1, 2, 3 (the vector after one certificate)."""
    return (slh_id(1), slh_id(2), slh_id(3), ZERO), (1, 2, 3)


def migra(w: Wallet, account: bytes, certs: Sequence[PqCertificate], final: Wallet, module: bytes, mch: bytes) -> bytes:
    """Calldata of `SEL_MIGRA` signed by the final reserve."""
    v04 = current_profile() is machine.Profile.V04
    d = digest.migra_digest(account, final.root, module, mch, v04=v04)
    op = encoding.Migra(tuple(certs), final.pq_opening(), module, mch, final.pair(d))
    return encoding.encode_operation(op, v04=v04)


def pq_spend(w: Wallet, account: bytes, st: int, calls: Sequence[Call] = (), vu: int = DEADLINE) -> bytes:
    """Calldata of `SEL_PQ_SPEND`."""
    batch = Calls(tuple(calls))
    d = digest.pqspend_digest(account, w.root, CHAIN_A, nonce(st), vu, digest.calls_hash(batch))
    return encoding.encode_operation(encoding.PqSpend(vu, w.pq_opening(), w.pair(d), batch))


def pq_module(w: Wallet, account: bytes, epoch: int, module: bytes, mch: bytes) -> bytes:
    """Calldata of `SEL_PQ_MODULE` for the module epoch `epoch` (the next one)."""
    v04 = current_profile() is machine.Profile.V04
    d = digest.pqmodule_digest(account, w.root, epoch, module, mch, v04=v04)
    op = encoding.PqSetModule(w.pq_opening(), module, mch, w.pair(d))
    return encoding.encode_operation(op, v04=v04)


MODULE_HASH = keccak(b"module")


# ---------------------------------------------------------------------------
# Rows: one group per positive base, its negatives as one-field mutations.
# ---------------------------------------------------------------------------

Builder = Callable[[], list[Group]]
STATE, ROOT, MODULE_WORD, MODULE_HASH_WORD = (
    consts.STATE_SLOT,
    consts.PQ_ROOT_SLOT,
    consts.MODULE_SLOT,
    consts.MODULE_HASH_SLOT,
)


def _fresh(w: Wallet) -> tuple[bytes, world.WorldState]:
    """The address of `w` and a world where its clone exists with the zero state."""
    account = address_of(w)
    return account, make_world({account: account_entry(0, ZERO)}, (account,))


def row_init() -> list[Group]:
    """INIT (spec §5.8): one negative per step on n 3 and n 4, with and without PQ keys."""
    w = born("init")
    account, fresh = _fresh(w)
    segment = birth_segment(w)
    data = init_data(segment)
    g = group("a-init/pos", fresh, data, "success", to=account)
    g.value_of(7, "success")
    g.storage(account, STATE, consts.ANCHORED, "BadState", "n1-initialised")
    g.calldata("n2-truncated", data[:-1], "BadEncoding")
    g.calldata("n2-trailing", data + b"\x00", "BadEncoding")
    g.calldata("n2-opening-only", consts.SEL_INIT + encoding.encode_hash_opening(w.hash_opening()), "BadEncoding")
    g.calldata("n3-salt", init_data(birth_segment(replace(w, salt=label_digest("init salt")), account)), "BadConfig")
    g.calldata("n4-other-commitment", init_data(birth_segment(born("init other"))), "BadConfig")
    other_key = curve_key(4, "init other slot")
    moved = encoding.BirthCurveProof(
        4, other_key.public, commitment.slot_hash(4, other_key.public), segment.curve_proofs[2].sig
    )
    g.calldata(
        "n5-slot-hash", init_data(replace(segment, curve_proofs=(*segment.curve_proofs[:2], moved))), "BadConfig"
    )
    forged = replace(segment.curve_proofs[0], sig=curve_sign(w.keys[0], keccak(b"other digest"), account))
    g.calldata("n6-signature", init_data(replace(segment, curve_proofs=(forged, *segment.curve_proofs[1:]))), "BadAuth")
    groups = [g]
    # The same 64 key bytes as a raw and as a WebAuthn P-256 key: distinct slot hashes, Duplicate at step 5.
    first = curve_key(1, "init duplicate 0")
    duplicate = Wallet((first, Key(2, first.secret, first.public), curve_key(3, "init duplicate 2")), ZERO)
    first_k1 = curve_key(3, "init duplicate k1")
    duplicate_k1 = Wallet(
        (
            first_k1,
            replace(first_k1, kind=4),
            curve_key(1, "init duplicate k1 independent"),
        ),
        ZERO,
    )
    zero_key = Wallet(
        (curve_key(1, "init zero 0"), Key(3, b"", consts.ZERO_ADDRESS), curve_key(4, "init zero 2")), ZERO
    )
    for case, wallet_of, expect in (
        ("duplicate-keys", duplicate, "Duplicate"),
        ("zero-address", zero_key, "BadConfig"),
        ("duplicate-keys-k1", duplicate_k1, "Duplicate"),
    ):
        target, world_of = _fresh(wallet_of)
        view = group(f"a-init/pos-state-before-{case}", world_of, consts.ABI_STATE, "success", to=target)
        view.calldata(f"n5-{case}", init_data(birth_segment(wallet_of)), expect)
        groups.append(view)
    pq = born("init pq", (2, 4, 3, 1), (0,))
    pq_account, pq_world = _fresh(pq)
    pq_segment = birth_segment(pq)
    pq_data = init_data(pq_segment)
    q = group("a-init/pqproof/pos-n4-one-key", pq_world, pq_data, "success", to=pq_account)
    proof = pq_segment.pq_proofs[0]
    wrong_key = replace(pq_segment, pq_proofs=(PqSig(0, slh_pk(1), proof.sig),))
    q.calldata("n7-key-id", init_data(wrong_key), "BadAuth")
    q.calldata("n7-signature", flip(pq_data, -1), "BadAuth")
    q.calldata("n7-missing-proof", pq_data[: len(pq_data) - consts.PQ_PROOF_LEN], "BadEncoding")
    q.calldata("n2-trailing", pq_data + b"\x00", "BadEncoding")
    q.calldata("n3-epoch-two", init_data(birth_segment(replace(pq, pq_epoch=2), pq_account)), "BadConfig")
    twice = replace(pq, key_ids=(slh_id(0), slh_id(0), ZERO, ZERO), pq_keys=(0, 0))
    q.calldata("n3-duplicate-key-ids", init_data(birth_segment(twice, pq_account)), "BadConfig")
    groups.append(q)
    two = born("init pq two", (1, 3, 4), (0, 1))
    two_account, two_world = _fresh(two)
    groups.append(
        group("a-init/pqproof/pos-two-keys", two_world, init_data(birth_segment(two)), "success", to=two_account)
    )
    return groups


def row_entry() -> list[Group]:
    """ENTRY (the creation revert of Nick's factory bubbles unchanged)."""
    w = born("entry")
    account = address_of(w)
    segment = birth(w)
    head = w.c + len(segment).to_bytes(2, "big")
    empty_head = w.c + bytes(2)
    unborn = make_world({account: NONE}, (account,))
    eoa_target = make_world({account: eoa()}, (account,))
    deployed = make_world({account: account_entry(0, ZERO)}, (account,))
    born_world = anchored(w)
    other = birth(born("entry other"))
    foreign = w.c + len(other).to_bytes(2, "big") + other
    first_spend = spend(w, account, settled(w), (eth(RECIPIENT, 5),))
    birth_group = group("a-entry/pos-birth", unborn, head + segment, "success", to=ENTRY)
    birth_group.value_of(11, "success")
    birth_group.calldata("n1-birth-length", w.c + (5).to_bytes(2, "big") + segment, "BadEncoding")
    birth_group.calldata("n1-truncated", head + segment[:-1], "BadEncoding")
    birth_group.calldata("n1-birth-commitment", foreign, "BadConfig")
    birth_group.calldata("n3-birth-missing", empty_head, "BadEncoding")
    with_spend = group(
        "a-entry/pos-birth-and-spend", unborn, head + segment + first_spend, "success", to=ENTRY, value=11
    )
    # A creation onto a declared EOA without nonce succeeds; with nonce 1 Nick's creation reverts and bubbles.
    collision = group("a-entry/pos-birth-eoa-target", eoa_target, head + segment, "success", to=ENTRY)
    collision.account_field(account, "nonce", "nonce", 1, b"", "n3-creation-failed")
    uninitialised = group("a-entry/pos-deployed-uninitialised", deployed, head + segment, "success", to=ENTRY)
    uninitialised.calldata("n4-birth-missing", empty_head, "BadEncoding")
    uninitialised.calldata("n4-birth-signature", head + flip(segment, -1), "BadAuth")
    anchored_group = group("a-entry/pos-anchored", born_world, empty_head, "success", to=ENTRY)
    anchored_group.value_of(3, "success")
    anchored_group.calldata("returndata", empty_head + consts.ABI_STATE, "success")
    anchored_group.calldata("pos-with-segment", head + segment, "success")
    anchored_group.calldata("n1-anchored-commitment", foreign, "BadConfig")
    # On an anchored account the segment is still exact: bytes inside birthLen after the segment are BadEncoding.
    anchored_group.calldata(
        "n2-segment-trailing", w.c + (len(segment) + 1).to_bytes(2, "big") + segment + b"\x00", "BadEncoding"
    )
    anchored_group.calldata(
        "n2-segment-trailing-commitment", w.c + (len(other) + 32).to_bytes(2, "big") + other + bytes(32), "BadEncoding"
    )
    anchored_group.calldata("n7-account-revert", empty_head + consts.SEL_SPEND, "BadEncoding")
    # A birth carrying a PQ proof: one byte appended inside birthLen breaks the exact segment (step 2); one byte
    # appended after the segment is account data by grammar, so it reaches the account as a 1-byte call.
    pq = born("entry pq", pq_keys=(0,))
    pq_account = address_of(pq)
    pq_segment = birth(pq)
    pq_unborn = make_world({pq_account: NONE}, (pq_account,))
    pq_data = pq.c + len(pq_segment).to_bytes(2, "big") + pq_segment
    pq_group = group("a-entry/pqproof/pos-birth", pq_unborn, pq_data, "success", to=ENTRY)
    extended = pq.c + (len(pq_segment) + 1).to_bytes(2, "big") + pq_segment + b"\x00"
    pq_group.calldata("n2-segment-trailing", extended, "BadEncoding")
    pq_group.calldata("account-data-one-byte", pq_data + b"\x00", "NoModule")
    return [birth_group, with_spend, collision, uninitialised, anchored_group, pq_group]


def row_spend() -> list[Group]:
    """SPEND."""
    w = wallet("spend")
    account = address_of(w)
    st = settled(w)
    pre = anchored(w, TOKEN=token(account), REVERTER=reverter())
    transfer = abi("transfer(address,uint256)", ["address", "uint256"], [RECIPIENT, 31])
    calls = (eth(RECIPIENT, 5), eth(TOKEN, 0, transfer))
    data = spend(w, account, st, calls)
    sig_start = 4 + 5 + len(encoding.encode_curve_opening(w.curve_opening()))
    g = group("a-spend/pos", pre, data, "success", to=account)
    g.value_of(13, "success")
    g.storage(account, STATE, 0, "BadState", "n1-not-anchored")
    for name, flag in (("lock", consts.LOCK), ("mode-pq", consts.MODE_PQ), ("upgraded", consts.UPGRADED)):
        error = by_profile(spec="NoModule", v04="BadState") if flag == consts.UPGRADED else "BadState"
        g.storage(account, STATE, st | flag, error, f"n2-{name}")
    # Step 4 on a state without ROTATED: the opening of the account's own CREATE2 commitment opens nothing.
    g.storage(account, STATE, consts.ANCHORED, "BadConfig", "n4-not-rotated")
    g.calldata("n3-truncated", data[:8], "BadEncoding")
    g.calldata("n3-expired", spend(w, account, st, calls, vu=TIMESTAMP - 1), "Expired")
    g.calldata("n3-zero", spend(w, account, st, calls, vu=0), "Expired")
    g.calldata("n4-grammar", put(data, 9, b"\xe0"), "BadEncoding")
    g.calldata("n4-commitment", flip(data, sig_start - 1), "BadConfig")
    g.calldata("n5-signature", data[: sig_start + 40], "BadEncoding")
    g.calldata("n6-calls", data[:-1], "BadEncoding")
    g.calldata("n6-trailing", data + b"\x00", "BadEncoding")
    # Step 7 precedes the signatures: the base body signed at nonce 0 meets the counter at its maximum.
    g.storage(account, STATE, st | consts.MAX_NONCE, "Overflow", "n7-overflow")
    g.calldata("n9-signature", put(data, sig_start, bytes(W)), "BadAuth")
    g.calldata("n10-call-revert", spend(w, account, st, (eth(RECIPIENT, 1), eth(REVERTER, 0, b"x"))), b"fixture revert")
    # Two posts that reveal the same secp256k1 address (kinds 3 and 4): distinct posts, equal keys (step 8).
    twin = Wallet((curve_key(3, "twin"), replace(curve_key(3, "twin"), kind=4), curve_key(1, "twin 2")), w.salt)
    twin_account = address_of(twin)
    pair = group(
        "a-spend/pos-twin", anchored(twin), spend(twin, twin_account, st, signers=(0, 2)), "success", to=twin_account
    )
    pair.calldata("n8-same-key", spend(twin, twin_account, st), "BadAuth")
    p256_twin = twin_wallet("spend", 1)
    p256_account = address_of(p256_twin)
    p256_pair = group(
        "a-spend/pos-twin-p256",
        anchored(p256_twin),
        spend(p256_twin, p256_account, st, signers=(0, 2)),
        "success",
        to=p256_account,
    )
    p256_pair.calldata("n8-same-key", spend(p256_twin, p256_account, st), "BadAuth")
    return [g, pair, p256_pair]


def row_config() -> list[Group]:
    """CONFIG (and S-05, S-06, S-07 single actions)."""
    w = wallet("config")
    w4 = wallet("config four", (1, 2, 3, 4))
    bare = wallet("config bare")
    reserved = wallet("config reserved", pq=True)
    account, account4 = address_of(w), address_of(w4)
    reserved_account = address_of(reserved)
    st = settled(w)
    pre = anchored(w)
    new = curve_key(2, "config new")
    replace_block, _, _ = update_block(w, account, st, consts.OP_REPLACE, 2, new)
    data = config(replace_block)
    add_block, _, _ = update_block(w, account, st, consts.OP_ADD, 3, curve_key(1, "config added"))
    remove_block, _, _ = update_block(w4, account4, st, consts.OP_REMOVE, 3)
    opening_len = len(encoding.encode_curve_opening(replace_block.opening))
    op_at = 4 + opening_len + 2 * 64
    tail_at = op_at + 2 + 3 * W
    candidate_blocked, _, _ = update_block(w, account, st, consts.OP_REPLACE, 2, w.keys[0])
    twin_blocked, _, _ = update_block(w, account, st, consts.OP_REPLACE, 2, replace(w.keys[0], kind=2))
    twin_blocked_k1, _, _ = update_block(w, account, st, consts.OP_ADD, 3, replace(w.keys[1], kind=4))
    max_update = st | (consts.MAX_UPDATE_NONCE << consts.UPDATE_NONCE_SHIFT)
    zero_block = replace(
        replace_block,
        new_kind=3,
        new_key=consts.ZERO_ADDRESS,
        possession_sig=curve_sign(curve_key(3, "z"), ZERO, account),
    )
    wrong_possession = replace(replace_block, possession_sig=curve_sign(new, keccak(b"other digest"), account))
    single_signer, _, _ = update_block(w, account, st, consts.OP_ADD, 3, w.keys[2])
    g = group("a-config/pos-replace", pre, data, "success", to=account)
    g.value_of(17, "success")
    for name, flag in (("lock", consts.LOCK), ("mode-pq", consts.MODE_PQ), ("upgraded", consts.UPGRADED)):
        error = by_profile(spec="NoModule", v04="BadState") if flag == consts.UPGRADED else "BadState"
        g.storage(account, STATE, st | flag, error, f"n1-{name}")
    g.storage(account, STATE, 0, "BadState", "n2-not-anchored")
    g.storage(account, STATE, consts.ANCHORED, "BadConfig", "n3-not-rotated")
    # Step 10 precedes the signatures: the base block meets the update counter at its maximum.
    g.storage(account, STATE, max_update, "Overflow", "n10-overflow")
    g.calldata("n3-grammar", put(data, 4, b"\xe0"), "BadEncoding")
    g.calldata("n3-commitment", flip(data, 4 + opening_len - 1), "BadConfig")
    g.calldata("n3-signature", data[: 4 + opening_len + 10], "BadEncoding")
    g.calldata("n4-op", put(data, op_at, b"\x05"), "BadEncoding")
    g.calldata("n4-truncated", data[: op_at + 2 + W], "BadEncoding")
    g.calldata("n5-old-salt", flip(data, op_at + 2 + W + 3), "BadConfig")
    g.storage(account, ROOT, int.from_bytes(keccak(b"another root"), "big"), "BadConfig", "n6-root")
    g.calldata("n7-replace-index", put(data, op_at + 1, b"\x03"), "BadEncoding")
    g.calldata("n7-remove-three", config(update_block(w, account, st, consts.OP_REMOVE, 3)[0]), "BadEncoding")
    g.calldata("n9-new-kind", put(data, tail_at, b"\x05"), "BadEncoding")
    g.calldata("n9-zero-address", config(zero_block), "BadConfig")
    g.calldata("n9-duplicate", config(candidate_blocked), "Duplicate")
    g.calldata("n9-duplicate-twin", config(twin_blocked), "Duplicate")
    g.calldata("n9-duplicate-twin-k1", config(twin_blocked_k1), "Duplicate")
    g.calldata("n11-signature", put(data, 4 + opening_len, bytes(W)), "BadAuth")
    g.calldata("n12-possession", config(wrong_possession), "BadAuth")
    g.calldata("n13-trailing", data + b"\x00", "BadEncoding")
    g.calldata("s05-candidate-signer", config(single_signer), "Duplicate")
    add = group("a-config/pos-add", pre, config(add_block), "success", to=account)
    remove = group("a-config/pos-remove", anchored(w4), config(remove_block), "success", to=account4)
    remove.calldata("n7-add-four", config(update_block(w4, account4, st, consts.OP_ADD, 3, new)[0]), "BadEncoding")
    groups = [g, add, remove, *_init_reserve_rows(bare, op_at)]
    # A reserve of three keys: the positive is a REPLACE on the reserved wallet; INIT_RESERVE meets step 8d.
    replace_reserved, _, _ = update_block(reserved, reserved_account, st, consts.OP_REPLACE, 2, new)
    set_reserve = group(
        "a-config/pqproof/pos-replace-reserved",
        anchored(reserved),
        config(replace_reserved),
        "success",
        to=reserved_account,
    )
    full = (*reserved.key_ids[:3], slh_id(3))
    second_reserve = update_block(reserved, reserved_account, st, consts.OP_INIT_RESERVE, 0, new_key_ids=full)[0]
    set_reserve.calldata("n8d-reserve-set", config(second_reserve), "BadConfig")
    groups.append(set_reserve)
    twins = []
    for name, kind in (("p256", 1), ("k1", 3)):
        tw = twin_wallet("config " + name, kind)
        tw_account = address_of(tw)
        good_block, _, _ = update_block(tw, tw_account, st, consts.OP_REPLACE, 2, new, signers=(0, 2))
        same_block, _, _ = update_block(tw, tw_account, st, consts.OP_REPLACE, 2, new)
        tg = group(f"a-config/pos-twin-{name}", anchored(tw), config(good_block), "success", to=tw_account)
        tg.calldata("n11-same-key", config(same_block), "BadAuth")
        twins.append(tg)
    return [*groups, *twins]


def _init_reserve_rows(bare: Wallet, op_at: int) -> list[Group]:
    """INIT_RESERVE (CONFIG steps 8a-8g, 10b, 12b): 0 → 1, 0 → 2, 1 → 2, and a negative per step."""
    account = address_of(bare)
    st = settled(bare)
    one = (slh_id(0), ZERO, ZERO, ZERO)
    two = (slh_id(0), slh_id(1), ZERO, ZERO)
    block, _, _ = update_block(bare, account, st, consts.OP_INIT_RESERVE, 0, new_key_ids=one)
    data = config(block)
    old_at = op_at + 2 + 3 * W
    new_at = old_at + consts.PQ_OPENING_LEN
    proofs_at = new_at + consts.PQ_SLOTS * W
    reserve = group("a-config/pqproof/pos-init-reserve", anchored(bare), data, "success", to=account)
    reserve.calldata("n7-reserve-index", put(data, op_at + 1, b"\x01"), "BadEncoding")
    reserve.calldata("n8a-epoch-rule", put(data, old_at, (1).to_bytes(4, "big")), "BadEncoding")
    reserve.calldata("n8b-truncated", data[: new_at + W], "BadEncoding")
    other_old = encoding.encode_pq_opening(encoding.build_pq_opening(1, one))
    reserve.calldata("n8c-old-opening", put(data, old_at, other_old), "BadConfig")
    for case, key_ids in (
        ("n8f-no-addition", (ZERO,) * consts.PQ_SLOTS),
        ("n8f-duplicate", (one[0], one[0], ZERO, ZERO)),
    ):
        reserve.calldata(
            case,
            config(update_block(bare, account, st, consts.OP_INIT_RESERVE, 0, new_key_ids=key_ids)[0]),
            "BadConfig",
        )
    max_update = st | (consts.MAX_UPDATE_NONCE << consts.UPDATE_NONCE_SHIFT)
    reserve.storage(account, STATE, max_update, "Overflow", "n10-overflow")
    reserve.calldata("n10b-missing-proof", data[:proofs_at], "BadEncoding")
    reserve.calldata("n10b-proof-index", put(data, proofs_at, b"\x01"), "BadEncoding")
    reserve.calldata("n10b-extra-proof", data + data[proofs_at:], "BadEncoding")
    reserve.calldata("n13-trailing", data + b"\x00", "BadEncoding")
    wrong_key = replace(block, reserve_proofs=(PqSig(0, slh_pk(1), block.reserve_proofs[0].sig),))
    reserve.calldata("n12b-key-id", config(wrong_key), "BadAuth")
    reserve.calldata("n12b-signature", flip(data, -1), "BadAuth")
    pair, _, _ = update_block(bare, account, st, consts.OP_INIT_RESERVE, 0, new_key_ids=two)
    groups = [
        reserve,
        group("a-config/pqproof/pos-init-reserve-zero-to-two", anchored(bare), config(pair), "success", to=account),
    ]
    single = replace(wallet("config single"), pq_epoch=1, key_ids=one, pq_keys=(0,))
    single_account = address_of(single)
    grow, _, _ = update_block(single, single_account, st, consts.OP_INIT_RESERVE, 0, new_key_ids=two)
    grown = group(
        "a-config/pqproof/pos-init-reserve-one-to-two", anchored(single), config(grow), "success", to=single_account
    )
    moved = (slh_id(1), slh_id(2), ZERO, ZERO)
    changed = update_block(single, single_account, st, consts.OP_INIT_RESERVE, 0, new_key_ids=moved)[0]
    grown.calldata("n8e-changed-key", config(changed), "BadConfig")
    same = update_block(single, single_account, st, consts.OP_INIT_RESERVE, 0, new_key_ids=one)[0]
    grown.calldata("n8f-same-vector", config(same), "BadConfig")
    groups.append(grown)
    # Step 8g: a one-key reserve at the last epoch; its world has no positive INIT_RESERVE, so the base is PUBLISH.
    last = replace(single, pq_epoch=consts.MAX_PQ_EPOCH)
    last_account = address_of(last)
    exhausted = group(
        "a-config/pqproof/pos-publish-last-epoch", anchored(last), _publish(last), "success", to=last_account
    )
    over = update_block(last, last_account, st, consts.OP_INIT_RESERVE, 0, new_key_ids=two)[0]
    exhausted.calldata("n8g-overflow", config(over), "Overflow")
    groups.append(exhausted)
    near = replace(single, pq_epoch=consts.MAX_PQ_EPOCH - 1)
    near_account = address_of(near)
    last_grow, _, _ = update_block(
        near,
        near_account,
        st,
        consts.OP_INIT_RESERVE,
        0,
        new_key_ids=two,
    )
    groups.append(
        group(
            "a-config/pqproof/pos-init-reserve-last-epoch",
            anchored(near),
            config(last_grow),
            "success",
            to=near_account,
        )
    )
    return groups


def row_update_spend() -> list[Group]:
    """UPDSPEND."""
    w = wallet("updspend", pq=False)
    bare = wallet("updspend bare")
    account, bare_account = address_of(w), address_of(bare)
    st = settled(w)
    block, after, st_after = update_block(w, account, st, consts.OP_REPLACE, 2, curve_key(4, "updspend new"))
    final = spend_op(after, account, st_after, (eth(RECIPIENT, 4),))
    data = update_and_spend([block], final)
    ids = (slh_id(0), ZERO, ZERO, ZERO)
    reserve, reserved, st_reserved = update_block(bare, bare_account, st, consts.OP_INIT_RESERVE, 0, new_key_ids=ids)
    stale = spend_op(w, account, st_after, (eth(RECIPIENT, 4),))
    pre = anchored(w, REVERTER=reverter())
    signed_spend = spend(w, account, st, (eth(RECIPIENT, 2),))
    g = group("a-updspend/pos", pre, data, "success", to=account)
    g.value_of(19, "success")
    g.storage(account, STATE, st | consts.LOCK, "BadState", "n1-lock")
    g.storage(account, STATE, st | consts.MODE_PQ, "BadState", "n1-mode-pq")
    g.calldata("n2-zero-blocks", put(data, 4, b"\x00"), "BadEncoding")
    # Step 2 with k = 0 followed by a complete signed spend: the count alone rejects it.
    g.calldata("n2-zero-blocks-valid-spend", consts.SEL_UPDATE_SPEND + b"\x00" + signed_spend[4:], "BadEncoding")
    g.calldata(
        "n3-block-signature", put(data, 5 + len(encoding.encode_curve_opening(block.opening)), bytes(W)), "BadAuth"
    )
    g.calldata("n4-stale-spend", update_and_spend([block], stale), "BadConfig")
    g.calldata(
        "n5-call-revert",
        update_and_spend([block], spend_op(after, account, st_after, (eth(REVERTER, 0),))),
        b"fixture revert",
    )
    reserve_data = update_and_spend([reserve], spend_op(reserved, bare_account, st_reserved))
    init_reserve = group(
        "a-updspend/pqproof/pos-init-reserve", anchored(bare), reserve_data, "success", to=bare_account
    )
    init_reserve.calldata("n4-trailing", reserve_data + b"\x00", "BadEncoding")
    two = (slh_id(0), slh_id(1), ZERO, ZERO)
    second, reserved2, st2 = update_block(
        reserved, bare_account, st_reserved, consts.OP_INIT_RESERVE, 0, new_key_ids=two
    )
    batch = group(
        "a-updspend/pqproof/pos-init-reserve-batch",
        anchored(bare),
        update_and_spend([reserve, second], spend_op(reserved2, bare_account, st2)),
        "success",
        to=bare_account,
    )
    # 0 → 2, then 2 → 3 meets step 8d: the whole action reverts, nothing is committed.
    first, after2, st_a = update_block(bare, bare_account, st, consts.OP_INIT_RESERVE, 0, new_key_ids=two)
    three = (*two[:2], slh_id(2), ZERO)
    third, _, _ = update_block(after2, bare_account, st_a, consts.OP_INIT_RESERVE, 0, new_key_ids=three)
    batch.calldata(
        "n8d-zero-two-three", update_and_spend([first, third], spend_op(after2, bare_account, st_a)), "BadConfig"
    )
    twins = []
    for name, kind in (("p256", 1), ("k1", 3)):
        tw = twin_wallet("updspend " + name, kind)
        target = address_of(tw)
        candidate = curve_key(4, "updspend candidate " + name)
        good, following, next_state = update_block(
            tw,
            target,
            st,
            consts.OP_REPLACE,
            2,
            candidate,
            signers=(0, 2),
        )
        bad = update_block(
            tw,
            target,
            st,
            consts.OP_REPLACE,
            2,
            candidate,
            signers=(0, 1),
        )[0]
        final_spend = spend_op(following, target, next_state, (), signers=(0, 2))
        twin = group(
            f"a-updspend/pos-twin-{name}",
            anchored(tw),
            update_and_spend([good], final_spend),
            "success",
            to=target,
        )
        twin.calldata(
            "n3-same-key",
            update_and_spend([bad], final_spend),
            "BadAuth",
        )
        twins.append(twin)
    return [g, init_reserve, batch, *twins]


def row_publish() -> list[Group]:
    """PUBLISH."""
    w = wallet("publish")
    account = address_of(w)
    data = consts.SEL_PUBLISH + encoding.encode_hash_opening(w.hash_opening())
    other = consts.SEL_PUBLISH + encoding.encode_hash_opening(wallet("publish other").hash_opening())
    g = group("a-publish/pos", anchored(w), data, "success", to=account)
    g.value_of(23, "success")
    g.storage(account, STATE, settled(w) | consts.LOCK, by_profile(spec="BadState", v04="success"), "pos-lock")
    g.storage(account, STATE, settled(w) | consts.UPGRADED, by_profile(spec="NoModule", v04="success"), "pos-upgraded")
    g.storage(account, STATE, 0, "BadState", "n1-not-anchored")
    g.calldata("n2-truncated", data[:-1], "BadEncoding")
    g.calldata("n2-trailing", data + b"\x00", "BadEncoding")
    g.calldata("n3-commitment", other, "BadConfig")
    g.storage(account, STATE, consts.ANCHORED, "BadConfig", "n3-not-rotated")
    g.storage(account, ROOT, int.from_bytes(keccak(b"another root"), "big"), "BadConfig", "n3-root")
    g.storage(account, consts.PUBLISHED_SLOT, 1 << 48, "Duplicate", "n4-duplicate")
    return [g]


def row_exec4337() -> list[Group]:
    """EXEC4337 and VALIDATE (sender = EntryPoint at the top level)."""
    w = wallet("exec")
    account = address_of(w)
    st = settled(w)
    pre = anchored(w)
    pre.accounts[EP] = replace(pre.accounts[EP], balance=100)
    data = exec4337(w, st, (eth(RECIPIENT, 6),))
    raw_op = user_op(w, account, exec4337(w, st))
    op_hash = digest.user_op_hash(digest.PackedUserOperation(*raw_op[:8], b""), CHAIN_A, EP)
    validate_types = [consts.PACKED_USER_OPERATION, "bytes32", "uint256"]
    validate = consts.ABI_VALIDATE_USER_OP + abi_encode(validate_types, [raw_op, op_hash, 0])
    paying = consts.ABI_VALIDATE_USER_OP + abi_encode(validate_types, [raw_op, op_hash, 5])
    forged = consts.ABI_VALIDATE_USER_OP + abi_encode(validate_types, [raw_op, keccak(b"other"), 0])
    g = group("a-exec4337/pos", pre, data, "success", to=account, sender=EP)
    g.value_of(9, "success")
    g.sender_of(ORIGIN, "BadState", "n1-sender")
    g.storage(account, STATE, st | consts.LOCK, "BadState", "n2-lock")
    g.storage(account, STATE, st | consts.MODE_PQ, "BadState", "n2-mode-pq")
    no_core = by_profile(spec="NoModule", v04="BadState")
    g.storage(account, STATE, st | consts.UPGRADED, no_core, "n2-upgraded")
    g.storage(account, STATE, st | consts.MODE_PQ | consts.UPGRADED, no_core, "n2-mode-pq-upgraded")
    g.storage(account, STATE, 0, "BadState", "n2-not-anchored")
    g.storage(account, STATE, consts.ANCHORED, "BadConfig", "n5-not-rotated")
    g.calldata("n3-truncated", data[:-1], "BadEncoding")
    g.calldata("n4-update-nonce", put(data, 4 + W, b"\x00\x01"), "BadConfig")
    g.calldata("n5-config", flip(data, 4), "BadConfig")
    validation = group("a-validate/pos", pre, validate, "success", to=account, sender=EP)
    validation.value_of(5, "success")
    validation.calldata("pos-missing-funds", paying, "success")
    validation.calldata("fail-signature", forged, "success")
    validation.calldata("fail-prefix", validate_data(with_signature(raw_op, raw_op[8][:-1])), "success")
    for label, payload in (("empty", raw_op[3]), ("one", data)):
        historical = keccak(text="glaux.execute4337")[:4] + payload[4:]
        signed = user_op(w, account, historical)
        rejected = validation.calldata("historical-" + label, validate_data(signed), "success")
        _require(rejected["expected"]["returndata"] == _VALIDATION_FAILED_WORD, "historical execution selector")
    original = user_op(w, account, data)
    other = exec4337(w, st, (eth(RECIPIENT, 6, budget=120_001),))
    changed = with_signature(user_op(w, account, other), original[8])
    rejected = validation.calldata("changed-budget", validate_data(changed), "success")
    _require(rejected["expected"]["returndata"] == _VALIDATION_FAILED_WORD, "changed signed gas budget")
    validation.sender_of(ORIGIN, "success", "fail-sender")
    validation.storage(account, STATE, st | consts.LOCK, "success", "fail-lock")
    paid = group(
        "a-validate/pos-paying",
        pre,
        paying,
        "success",
        to=account,
        sender=EP,
    )
    for label, flag in (
        ("mode-pq", consts.MODE_PQ),
        ("lock", consts.LOCK),
        ("upgraded", consts.UPGRADED),
        ("mode-pq-upgraded", consts.MODE_PQ | consts.UPGRADED),
    ):
        rejected = paid.storage(account, STATE, st | flag, "success", "fail-" + label)
        _require(
            rejected["expected"]["returndata"] == _VALIDATION_FAILED_WORD,
            "a-validate early rejection: " + label,
        )
    bundle = group("entrypoint/pos-bundle", pre, handle_ops([raw_op]), "success", to=EP)
    twins = []
    for name, kind in (("p256", 1), ("k1", 3)):
        tw = twin_wallet("exec " + name, kind)
        tw_account = address_of(tw)

        def twin_validate(signers: tuple[int, int], tw: Wallet = tw, tw_account: bytes = tw_account) -> bytes:
            op = user_op(tw, tw_account, exec4337(tw, st), signers=signers)
            h = digest.user_op_hash(digest.PackedUserOperation(*op[:8], b""), CHAIN_A, EP)
            return consts.ABI_VALIDATE_USER_OP + abi_encode(validate_types, [op, h, 0])

        tg = group(
            f"a-validate/pos-twin-{name}", anchored(tw), twin_validate((0, 2)), "success", to=tw_account, sender=EP
        )
        tg.calldata("fail-same-key", twin_validate((0, 1)), "success")
        twins.append(tg)
    decode_userop = group(
        "a-decode/userop",
        pre,
        machine.decode_input(1, raw_op[3], raw_op[8], op_hash),
        "success",
        to=account,
    )
    decode_userop.storage(
        account,
        STATE,
        st | consts.MODE_PQ,
        "BadState",
        "n3-mode-pq",
    )
    return [g, validation, bundle, *twins, paid, decode_userop, *_validate_birth_rows()]


def _validate_birth_rows() -> list[Group]:
    """VALIDATE with a birth segment after the signature prefix, on a pre-created clone (empty initCode)."""
    w = born("validate birth")
    account, fresh = _fresh(w)
    segment = birth(w)
    other = birth(born("validate other"))
    raw_op = user_op(w, account, exec4337(w, 0), suffix=segment)
    prefix = raw_op[8][: len(raw_op[8]) - len(segment)]
    pre = deepcopy(fresh)
    pre.accounts[EP] = replace(pre.accounts[EP], balance=100)
    zero = group("a-validate/pos-birth", pre, validate_data(raw_op), "success", to=account, sender=EP)
    zero.calldata("pos-birth-missing-funds", validate_data(raw_op, 5), "success")
    zero.calldata("fail-birth-truncated", validate_data(with_signature(raw_op, prefix + segment[:-1]), 5), "success")
    zero.calldata("fail-birth-extended", validate_data(with_signature(raw_op, raw_op[8] + b"\x00"), 5), "success")
    zero.calldata("fail-birth-foreign", validate_data(with_signature(raw_op, prefix + other), 5), "success")
    zero.calldata("fail-signature-after-birth", validate_data(raw_op, 5, keccak(b"other")), "success")
    born_world = anchored(w)
    born_world.accounts[EP] = replace(born_world.accounts[EP], balance=100)
    st = settled(w)
    signed = user_op(w, account, exec4337(w, st), suffix=segment)
    signed_prefix = signed[8][: len(signed[8]) - len(segment)]
    on_anchored = group(
        "a-validate/pos-anchored-birth-suffix", born_world, validate_data(signed, 5), "success", to=account, sender=EP
    )
    on_anchored.calldata(
        "fail-birth-truncated", validate_data(with_signature(signed, signed_prefix + segment[:-1]), 5), "success"
    )
    on_anchored.calldata(
        "fail-birth-foreign", validate_data(with_signature(signed, signed_prefix + other), 5), "success"
    )
    return [zero, on_anchored, *_validate_pq_birth_rows()]


def _validate_pq_birth_rows() -> list[Group]:
    """A birth suffix carrying a PQ proof, plus one byte: INIT step 2 on the zero state, DECODE 4d when anchored."""
    w = born("validate pq birth", pq_keys=(0,))
    account, fresh = _fresh(w)
    raw_op = user_op(w, account, exec4337(w, 0), suffix=birth(w))
    trailing = with_signature(raw_op, raw_op[8] + b"\x00")
    pre = deepcopy(fresh)
    pre.accounts[EP] = replace(pre.accounts[EP], balance=100)
    zero = group("a-validate/pqproof/pos-birth", pre, validate_data(raw_op, 5), "success", to=account, sender=EP)
    zero.calldata("fail-birth-trailing", validate_data(trailing, 5), "success")
    born_world = anchored(w)
    born_world.accounts[EP] = replace(born_world.accounts[EP], balance=100)
    on_anchored = group(
        "a-validate/pqproof/pos-anchored-birth-suffix",
        born_world,
        validate_data(raw_op, 5),
        "success",
        to=account,
        sender=EP,
    )
    on_anchored.calldata("fail-birth-trailing", validate_data(trailing, 5), "success")
    op_hash = digest.user_op_hash(digest.PackedUserOperation(*raw_op[:8], b""), CHAIN_A, EP)
    decode = group(
        "a-decode/pqproof/user-op-birth-suffix",
        born_world,
        machine.decode_input(1, raw_op[3], raw_op[8], op_hash),
        "success",
        to=account,
    )
    decode.calldata("n4d-trailing", machine.decode_input(1, raw_op[3], trailing[8], op_hash), "BadEncoding")
    return [zero, on_anchored, decode]


def row_views() -> list[Group]:
    """EIP-1271, HOOKS, the views and the value rule of the closed view list (interface §4.2)."""
    w = wallet("views")
    account = address_of(w)
    st = settled(w)
    pre = anchored(w)
    locked = anchored(w, st=st | consts.LOCK)
    message = keccak(b"message")
    good = wrapper(w, account, digest.message_ballot(account, CHAIN_A, message, DEADLINE))
    call_1271 = consts.ABI_IS_VALID_SIGNATURE + abi_encode(["bytes32", "bytes"], [message, good])
    bad_1271 = consts.ABI_IS_VALID_SIGNATURE + abi_encode(["bytes32", "bytes"], [message, flip(good, -1)])
    hook_721 = consts.ABI_ON_721 + abi_encode(["address", "address", "uint256", "bytes"], [ORIGIN, ORIGIN, 1, b""])
    hook_1155 = consts.ABI_ON_1155 + abi_encode(
        ["address", "address", "uint256", "uint256", "bytes"], [ORIGIN, ORIGIN, 1, 2, b""]
    )
    hook_batch = consts.ABI_ON_1155_BATCH + abi_encode(
        ["address", "address", "uint256[]", "uint256[]", "bytes"], [ORIGIN, ORIGIN, [1, 2], [3, 4], b""]
    )
    interface = consts.ABI_SUPPORTS_INTERFACE + abi_encode(["bytes4"], [consts.IFACE_1155R])
    no_interface = consts.ABI_SUPPORTS_INTERFACE + abi_encode(["bytes4"], [b"\x12\x34\x56\x78"])
    received = consts.ABI_TOKENS_RECEIVED + abi_encode(
        ["address", "address", "address", "uint256", "bytes", "bytes"], [ORIGIN, ORIGIN, account, 1, b"", b""]
    )
    magic = group("a-1271/pos-magic", pre, call_1271, "success", to=account)
    magic.calldata("fail", bad_1271, "success")
    magic.value_of(1, b"")
    for label, closed in (
        ("not-anchored", 0),
        ("not-rotated", consts.ANCHORED),
        ("mode-pq", st | consts.MODE_PQ),
        ("upgraded", st | consts.UPGRADED),
        ("mode-pq-upgraded", st | consts.MODE_PQ | consts.UPGRADED),
    ):
        rejected = magic.storage(account, STATE, closed, "success", "fail-" + label)
        _require(rejected["expected"]["returndata"] == _ERC1271_FAIL_WORD, "a-1271 closed state: " + label)
    split = group("a-decode/split", pre, machine.decode_input(0, b"", good, ZERO), "success", to=account)
    split.value_of(1, b"")
    split.calldata("n1-mode", machine.decode_input(3, b"", good, ZERO), "BadEncoding")
    split.calldata("n2-prefix", machine.decode_input(0, b"", good[:-1], ZERO), "BadEncoding")
    split.calldata("n4c-call-data", machine.decode_input(1, consts.SEL_SPEND, good, ZERO), "BadEncoding")
    decoded = group("a-decode/message", pre, machine.decode_input(2, b"", good, message), "success", to=account)
    decoded.storage(account, STATE, 0, "BadState", "n3-not-anchored")
    decoded.storage(account, STATE, st | consts.MODE_PQ, "BadState", "n3-mode-pq")
    decoded.storage(account, STATE, st | consts.UPGRADED, "BadState", "n3-upgraded")
    decoded.storage(account, STATE, consts.ANCHORED, "BadConfig", "n5d-not-rotated")
    decoded.storage(account, STATE, st | consts.LOCK, "success", "pos-lock")
    # The hooks ignore LOCK and accept value.
    on_721 = group("a-hooks/pos-721-locked", locked, hook_721, "success", to=account)
    on_721.value_of(2, "success")
    on_1155 = group("a-hooks/pos-1155", pre, hook_1155, "success", to=account)
    on_1155.value_of(3, "success")
    on_batch = group("a-hooks/pos-1155-batch", locked, hook_batch, "success", to=account)
    on_batch.value_of(4, "success")
    supports = group("a-hooks/supports", pre, interface, "success", to=account)
    supports.calldata("not-supported", no_interface, "success")
    supports.value_of(1, b"")
    tokens = group("a-hooks/tokens-received", pre, received, "success", to=account)
    tokens.value_of(1, b"")
    groups = [magic, split, decoded, on_721, on_1155, on_batch, supports, tokens]
    for name, kind in (("p256", 1), ("k1", 3)):
        tw = twin_wallet("views " + name, kind)
        tw_account = address_of(tw)
        tw_ballot = digest.message_ballot(tw_account, CHAIN_A, message, DEADLINE)
        calls_1271 = [
            consts.ABI_IS_VALID_SIGNATURE
            + abi_encode(["bytes32", "bytes"], [message, wrapper(tw, tw_account, tw_ballot, signers=s)])
            for s in ((0, 2), (0, 1))
        ]
        tg = group(f"a-1271/pos-twin-{name}", anchored(tw), calls_1271[0], "success", to=tw_account)
        tg.calldata("fail-same-key", calls_1271[1], "success")
        groups.append(tg)
    for name, selector_bytes in (
        ("state", consts.ABI_STATE),
        ("module", consts.ABI_MODULE),
        ("init-hash", consts.ABI_INIT_HASH),
        ("pq-root", consts.ABI_PQ_ROOT),
    ):
        view = group(f"a-views/{name}", pre, selector_bytes, "success", to=account)
        view.value_of(1, b"")
        groups.append(view)
    if current_profile() is machine.Profile.SPEC:
        mode = group("a-views/is-pq-mode", pre, consts.SEL_IS_PQ_MODE, "success", to=account)
        mode.value_of(1, b"")
        mode.storage(account, STATE, st | consts.MODE_PQ, "success", "active")
        groups.append(mode)
        pq_reserve = consts.ABI_SUPPORTS_INTERFACE + abi_encode(["bytes4"], [consts.IID_PQ_RESERVE])
        supports.calldata("pq-reserve", pq_reserve, "success")
    groups.append(group("a-receive/value", pre, b"", "success", to=account, value=21))
    return groups


def row_unknown() -> list[Group]:
    """UNKNOWN."""
    w = wallet("unknown", pq=True)
    account = address_of(w)
    st = consts.ANCHORED | consts.MODE_PQ
    module_word = pack_module(MODULE, 1)
    module_hash = int.from_bytes(MODULE_HASH, "big")
    pre = make_world(
        {account: account_entry(st, w.root, module_word, module_hash), MODULE: module_fixture()}, (account,)
    )
    writer = make_world(
        {account: account_entry(st, w.root, module_word, module_hash), MODULE: module_fixture("write")}, (account,)
    )
    writer.accounts[account].storage[7] = 0
    echo = group("a-unknown/pos2-delegate-echo", pre, b"\x99\x88\x77\x66\x55", "success", to=account)
    echo.value_of(5, "success", "n1-value")
    echo.storage(account, STATE, consts.ANCHORED, by_profile(spec="success", v04="NoModule"), "n3-mode-off")
    upgraded = by_profile(spec="success", v04="NoModule")
    echo.storage(account, STATE, st | consts.UPGRADED, upgraded, "n3-upgraded")
    echo.storage(account, STATE, consts.ANCHORED | consts.UPGRADED, upgraded, "n3-upgraded-mode-off")
    echo.storage(account, STATE, st | consts.LOCK, "NoModule", "n3-lock")
    echo.storage(account, MODULE_WORD, 0, "NoModule", "n3-no-module")
    echo.storage(account, MODULE_HASH_WORD, int.from_bytes(keccak(b"another module"), "big"), "NoModule", "n3-hash")
    write = group("a-unknown/pos2-delegate-write", writer, b"\x99", "success", to=account)
    return [echo, write]


def row_upgrade() -> list[Group]:
    """Signed activation and scheme forwarding in v0.5.0, historical dispatch in v0.4.0."""
    if current_profile() is machine.Profile.SPEC:
        return _row_upgrade_v050()
    reserved = consts.SEL_UPGRADE + b"\x00" + (3).to_bytes(4, "big") + MODULE + MODULE_HASH
    w = wallet("upgrade")
    account = address_of(w)
    pre = anchored(w, MODULE=module_fixture())
    curve = group("a-upgrade/curve-unknown", pre, reserved, "NoModule", to=account)
    curve.value_of(7, "NoModule", "value")
    curve.storage(account, STATE, settled(w) | consts.LOCK, "NoModule", "lock")
    curve.storage(account, STATE, 0, "NoModule", "not-anchored")
    curve.calldata("transport", consts.SEL_UPGRADE + b"\x01\x99", "NoModule")

    pq = wallet("upgrade pq", pq=True)
    pq_account = address_of(pq)
    st = consts.ANCHORED | consts.MODE_PQ
    module_word, module_hash = pack_module(MODULE, 1), int.from_bytes(MODULE_HASH, "big")
    pre = make_world(
        {pq_account: account_entry(st, pq.root, module_word, module_hash), MODULE: module_fixture()}, (pq_account,)
    )
    # Like any unknown selector, the reserved one reaches the admissible module with the original calldata.
    forward = group("a-upgrade/pq-forward", pre, reserved, "success", to=pq_account)
    forward.value_of(7, "success", "value")
    forward.calldata("transport", consts.SEL_UPGRADE + b"\x01\x99", "success")
    forward.storage(pq_account, STATE, st | consts.UPGRADED, "NoModule", "upgraded")
    forward.storage(pq_account, STATE, st | consts.LOCK, "NoModule", "lock")
    forward.storage(pq_account, MODULE_WORD, 0, "NoModule", "no-module")

    # A state that carries the reserved flag selects its admissible module on no port: a known compact operation
    # meets its own state guard and an unknown selector, the reserved one included, finds no module.
    closed = deepcopy(pre)
    closed.accounts[pq_account].storage[STATE] = st | consts.UPGRADED
    known = group("a-upgrade/known-closed", closed, consts.SEL_INIT, "BadState", to=pq_account)
    known.storage(pq_account, MODULE_WORD, 0, "BadState", "missing-a")
    unknown = group("a-upgrade/unknown-closed", closed, b"\x99\x88\x77\x66\x55", "NoModule", to=pq_account)
    unknown.value_of(5, "NoModule", "value")
    unknown.storage(pq_account, MODULE_WORD, 0, "NoModule", "missing-a")
    unknown.calldata("reserved", reserved, "NoModule")
    return [curve, forward, known, unknown]


@cache
def _upgrade_pair(d: bytes) -> PqPair:
    """Sign the v0.5.0 activation vector with the deterministic public test keys."""
    return PqPair(*(PqSig(i, slh_pk(i), slh.sign(slh_key(i)[0], d)) for i in (0, 1)))


def _row_upgrade_v050() -> list[Group]:
    w = wallet("upgrade pq", pq=True)
    account = address_of(w)
    st = settled(w, consts.ANCHORED | consts.MODE_PQ)
    core_runtime = (
        bytes.fromhex("3460425736600414156042575f3560e01c63")
        + consts.SEL_LAYOUT
        + bytes.fromhex("14156042577f")
        + consts.CORE_LAYOUT
        + bytes.fromhex("5f5260205ff35b5f5ffd")
    )
    assert len(core_runtime) == 70
    core = world.AccountEntry(
        "core_module",
        0,
        1,
        len(core_runtime),
        keccak(core_runtime),
        {},
        {**module_fixture().fixture, "layout": consts.CORE_LAYOUT, "layout_revert": False},
        runtime_code=core_runtime,
    )
    pre = _pq_world(w, st, pack_module(MODULE, 7), MODULE=module_fixture())
    pre.accounts[CORE] = core
    pre.accounts[account].storage[MODULE_HASH_WORD] = int.from_bytes(MODULE_HASH, "big")
    n = 3
    d = digest.upgrade_digest(account, CORE, core.code_hash, n, DEADLINE, w.root)
    upgrade = encoding.Upgrade(n, DEADLINE, CORE, core.code_hash, w.pq_opening(), _upgrade_pair(d))
    data = encoding.encode_operation(upgrade)
    activation = group("a-upgrade/activate", pre, data, "success", to=account)
    activation.value_of(7, "success")
    activation.calldata("missing-tag", consts.SEL_UPGRADE, "BadEncoding")
    activation.calldata("unknown-tag", put(data, 4, b"\x02"), "BadEncoding")
    activation.calldata("zero-epoch", put(data, 5, bytes(4)), "BadState")
    activation.calldata("zero-expiry", put(data, 9, bytes(5)), "BadEncoding")
    activation.calldata("short", data[:-1], "BadEncoding")
    activation.calldata("bad-pair", flip(data, -1), "BadAuth")
    activation.storage(account, STATE, st | consts.LOCK, "BadState", "lock")

    post = world.read_world(activation.items[0]["expected"]["post"])
    transport = encoding.encode_operation(encoding.SchemeCall(b"\x99"))
    forward = group("a-upgrade/scheme", post, transport, "success", to=account)
    forward.value_of(7, "success")
    forward.calldata("empty", transport[:5], "BadEncoding")
    forward.calldata("known", transport[:5] + consts.SEL_SPEND, "BadEncoding")
    forward.storage(account, STATE, st | consts.UPGRADED | consts.LOCK, "NoModule", "lock")
    forward.storage(account, consts.PQ_SCHEME_SLOT, 0, "NoModule", "no-scheme")
    return [activation, forward]


def _pq_world(w: Wallet, st: int, module_word: int = 0, **extra: world.AccountEntry) -> world.WorldState:
    account = address_of(w)
    entries = {account: account_entry(st, w.root, module_word)}
    entries.update({globals()[name]: entry for name, entry in extra.items()})
    return make_world(entries, (account,))


def _publish(w: Wallet) -> bytes:
    """Calldata of `SEL_PUBLISH` for the wallet's configuration (a positive on its anchored world)."""
    return consts.SEL_PUBLISH + encoding.encode_hash_opening(w.hash_opening())


def row_pq_cert() -> list[Group]:
    """PQCERT (interface §9)."""
    w = wallet("pqcert", pq=True)
    account = address_of(w)
    new_ids, new_keys = rotated_ids()
    bare = wallet("pqcert bare")
    bare_account = address_of(bare)
    groups = []
    for pq, label in ((False, "curve"), (True, "pq")):
        mode = consts.MODE_PQ if pq else 0
        st = settled(w, consts.ANCHORED | mode)
        cert, after = pq_cert_op(w, account, new_ids, pq, new_keys)
        data = encoding.encode_operation(encoding.PqCert((cert,)))
        opening_len = consts.PQ_OPENING_LEN if pq else len(encoding.encode_hash_opening(w.hash_opening()))
        pair_at = 5 + opening_len + 4 * W
        proof_at = pair_at + consts.PQ_PAIR_LEN
        g = group(f"a-pqcert/{label}/pqproof/pos", _pq_world(w, st), data, "success", to=account)
        g.value_of(6, "success")
        g.storage(account, STATE, st | consts.LOCK, "BadState", "n1-lock")
        g.storage(account, STATE, st | consts.UPGRADED, by_profile(spec="NoModule", v04="BadState"), "n1-upgraded")
        if not pq:
            g.storage(account, STATE, 0, "BadState", "n1-not-anchored")
            g.storage(account, STATE, consts.ANCHORED, "BadConfig", "n3a-not-rotated")
        g.calldata("n2-zero", put(data, 4, b"\x00"), "BadEncoding")
        g.calldata("n2-five", put(data, 4, b"\x05"), "BadEncoding")
        # Step 2 on the bare count 0 with nothing after it.
        g.calldata("n2-zero-alone", consts.SEL_PQ_CERT + b"\x00", "BadEncoding")
        g.calldata("n3a-grammar", data[: 5 + opening_len - 1], "BadEncoding")
        if not pq:
            g.calldata("n3a-commitment", flip(data, 5 + opening_len - 1), "BadConfig")
        g.storage(account, ROOT, int.from_bytes(keccak(b"other root"), "big"), "BadConfig", "n3b-root")
        g.calldata("n3c-key-ids", put(data, 5 + opening_len, b"".join((new_ids[0], ZERO, ZERO, ZERO))), "BadConfig")
        g.calldata("n3e-index", put(data, pair_at, b"\x04"), "BadEncoding")
        g.calldata("n3e-signature", flip(data, pair_at + 40), "BadAuth")
        g.calldata("n3g-missing-proof", data[:proof_at], "BadEncoding")
        g.calldata("n3g-proof-index", put(data, proof_at, b"\x03"), "BadEncoding")
        wrong_key = replace(cert, proofs=(PqSig(cert.proofs[0].index, slh_pk(0), cert.proofs[0].sig),))
        g.calldata("n3g-key-id", encoding.encode_operation(encoding.PqCert((wrong_key,))), "BadAuth")
        g.calldata("n3g-signature", flip(data, -1), "BadAuth")
        g.calldata("n4-trailing", data + b"\x00", "BadEncoding")
        # Step 3b on a zero root: the bare wallet's opening matches the stored zero root, which is refused.
        opening = (
            encoding.encode_pq_opening(bare.pq_opening()) if pq else encoding.encode_hash_opening(bare.hash_opening())
        )
        certificate = opening + b"".join(new_ids) + bytes(consts.PQ_PAIR_LEN)
        bare_st = settled(bare, consts.ANCHORED | mode)
        zero_root = group(
            f"a-pqcert/{label}/pos-publish-zero-root",
            _pq_world(bare, bare_st),
            _publish(bare),
            "success",
            to=bare_account,
        )
        zero_root.calldata("n3b-zero-root", consts.SEL_PQ_CERT + b"\x01" + certificate, "BadConfig")
        # Step 3: the second certificate opens the staged state and root left by the first one.
        second, _ = pq_cert_op(after, account, w.key_ids, pq, w.pq_keys)
        chain = group(
            f"a-pqcert/{label}/pos-two-certificates",
            _pq_world(w, st),
            encoding.encode_operation(encoding.PqCert((cert, second))),
            "success",
            to=account,
        )
        # The same certificate twice: the second opening meets the staged commitment (3a) or the staged root (3b).
        chain.calldata(
            "n3b-repeated" if pq else "n3a-repeated",
            encoding.encode_operation(encoding.PqCert((cert, cert))),
            "BadConfig",
        )
        groups += [g, zero_root, chain]
    # Step 3d: a reserve at the last epoch; its world has no positive certificate, so the base is PUBLISH.
    exhausted = wallet("pqcert", pq=True, epoch=consts.MAX_PQ_EPOCH)
    over = encoding.encode_pq_opening(exhausted.pq_opening()) + b"".join(new_ids) + bytes(consts.PQ_PAIR_LEN)
    last = group(
        "a-pqcert/pq/pos-publish-exhausted",
        _pq_world(exhausted, settled(exhausted, consts.ANCHORED | consts.MODE_PQ)),
        _publish(exhausted),
        "success",
        to=address_of(exhausted),
    )
    last.calldata("n3d-overflow", consts.SEL_PQ_CERT + b"\x01" + over, "Overflow")
    groups.append(last)
    # S-21: the last epoch increment (MAX - 1 -> MAX) succeeds.
    penultimate = wallet("pqcert", pq=True, epoch=consts.MAX_PQ_EPOCH - 1)
    penultimate_account = address_of(penultimate)
    final_cert, _ = pq_cert_op(penultimate, penultimate_account, new_ids, True, new_keys)
    groups.append(
        group(
            "a-pqcert/pq/pos-last-epoch",
            _pq_world(penultimate, settled(penultimate, consts.ANCHORED | consts.MODE_PQ)),
            encoding.encode_operation(encoding.PqCert((final_cert,))),
            "success",
            to=penultimate_account,
        )
    )
    return groups


def row_migra() -> list[Group]:
    """MIGRA (interface §9)."""
    w = wallet("migra", pq=True)
    account = address_of(w)
    st = settled(w)
    data = migra(w, account, (), w, MODULE, MODULE_HASH)
    new_ids, new_keys = rotated_ids()
    cert, after = pq_cert_op(w, account, new_ids, True, new_keys)
    with_cert = migra(w, account, (cert,), after, consts.ZERO_ADDRESS, ZERO)
    pre = _pq_world(w, st, MODULE=module_fixture())
    tail_at = 5 + consts.PQ_OPENING_LEN
    g = group("a-migra/pos-module", pre, data, "success", to=account)
    for name, flag in (("mode-pq", consts.MODE_PQ), ("lock", consts.LOCK), ("upgraded", consts.UPGRADED)):
        error = by_profile(spec="NoModule", v04="BadState") if flag == consts.UPGRADED else "BadState"
        g.storage(account, STATE, st | flag, error, f"n1-{name}")
    g.calldata("n2-five", put(data, 4, b"\x05"), "BadEncoding")
    g.calldata("n4-grammar", put(data, 5, bytes(4)), "BadEncoding")
    g.storage(account, ROOT, int.from_bytes(keccak(b"other root"), "big"), "BadConfig", "n4-root")
    g.calldata("n5-truncated", data[: tail_at + 10], "BadEncoding")
    g.calldata("n5-trailing", data + b"\x00", "BadEncoding")
    g.calldata("n6-module-pair", put(data, tail_at + consts.ADDRESS_LENGTH, ZERO), "BadConfig")
    g.calldata("n7-signature", flip(data, -1), "BadAuth")
    certified = group("a-migra/pqproof/pos-certificate-no-module", pre, with_cert, "success", to=account)
    certified.value_of(4, "success")
    certified.calldata("n5-trailing", with_cert + b"\x00", "BadEncoding")
    certified.calldata("n3-certificate-signature", flip(with_cert, 5 + consts.PQ_OPENING_LEN + 4 * W + 40), "BadAuth")
    return [g, certified]


def row_pq_spend() -> list[Group]:
    """PQSPEND (interface §9)."""
    w = wallet("pqspend", pq=True)
    account = address_of(w)
    st = consts.ANCHORED | consts.MODE_PQ
    calls = (eth(RECIPIENT, 8),)
    data = pq_spend(w, account, st, calls)
    g = group("a-pqspend/pos", _pq_world(w, st, REVERTER=reverter()), data, "success", to=account)
    g.value_of(3, "success")
    g.storage(account, STATE, consts.ANCHORED, "BadState", "n1-mode-off")
    g.storage(account, STATE, st | consts.LOCK, "BadState", "n1-lock")
    g.calldata("n2-truncated", data[:-1], "BadEncoding")
    g.calldata("n2-trailing", data + b"\x00", "BadEncoding")
    g.calldata("n3-expired", pq_spend(w, account, st, calls, vu=TIMESTAMP - 1), "Expired")
    g.storage(account, ROOT, int.from_bytes(keccak(b"other root"), "big"), "BadConfig", "n4-root")
    g.storage(account, STATE, st | consts.MAX_NONCE, "Overflow", "n5-overflow")
    g.calldata("n6-signature", flip(data, 4 + 5 + consts.PQ_OPENING_LEN + 40), "BadAuth")
    g.calldata("n7-call-revert", pq_spend(w, account, st, (eth(REVERTER, 0),)), b"fixture revert")
    return [g]


def row_pq_module() -> list[Group]:
    """PQMOD (interface §9; R-PQMOD-1)."""
    w = wallet("pqmod", pq=True)
    account = address_of(w)
    st = consts.ANCHORED | consts.MODE_PQ | (23 << 0)
    data = pq_module(w, account, 1, MODULE, MODULE_HASH)
    g = group("a-pqmod/pos", _pq_world(w, st), data, "success", to=account)
    g.value_of(17, "success")
    g.storage(account, STATE, consts.ANCHORED, "BadState", "n1-mode-off")
    g.calldata("n2-truncated", data[:-1], "BadEncoding")
    g.storage(account, ROOT, int.from_bytes(keccak(b"other root"), "big"), "BadConfig", "n3-root")
    g.calldata(
        "n4-module-pair",
        put(data, 4 + consts.PQ_OPENING_LEN + consts.ADDRESS_LENGTH, consts.EMPTY_CODE_HASH),
        "BadConfig",
    )
    g.storage(
        account, MODULE_WORD, pack_module(consts.ZERO_ADDRESS, consts.MAX_MODULE_EPOCH),
        by_profile(spec="BadState", v04="Overflow"), "n5-overflow"
    )
    g.calldata("n6-signature", flip(data, -1), "BadAuth")
    # S-21: the last module epoch increment (MAX - 1 -> MAX) succeeds; one more is Overflow.
    last = group(
        "a-pqmod/pos-last-epoch",
        _pq_world(w, st, pack_module(consts.ZERO_ADDRESS, consts.MAX_MODULE_EPOCH - 1)),
        pq_module(w, account, consts.MAX_MODULE_EPOCH, MODULE, MODULE_HASH),
        "success",
        to=account,
    )
    last.storage(
        account, MODULE_WORD, pack_module(consts.ZERO_ADDRESS, consts.MAX_MODULE_EPOCH),
        by_profile(spec="BadState", v04="Overflow"), "n5-overflow"
    )
    return [g, last]


def row_scenarios() -> list[Group]:
    """Single-action scenarios of spec §11.3: S-05, S-12, S-14, S-16, S-18, S-23."""
    w = wallet("scenario", pq=True)
    account = address_of(w)
    st = consts.ANCHORED
    inner = spend(w, account, st + 1)
    caller = {"target": account, "data": inner, "value": 0, "mode": "catch"}
    catching = anchored(w, CALLER=contract("caller", caller))
    outer = spend(w, account, st, (eth(CALLER, 0, b"reenter"),))
    add_block, _, _ = update_block(w, account, st, consts.OP_ADD, 3, curve_key(1, "scenario added"))
    nested = exec4337(w, st, (eth(account, 0, spend(w, account, st, (eth(RECIPIENT, 3),)), budget=800_000),))
    bundle_world = anchored(w, TOKEN=token(account))
    migrate = migra(w, account, (), w, consts.ZERO_ADDRESS, ZERO)
    first = user_op(w, account, exec4337(w, st, (eth(account, 0, migrate), eth(RECIPIENT, 2))))
    second = user_op(w, account, exec4337(w, st, (eth(RECIPIENT, 7),)), op_nonce=1)
    change, _, _ = update_block(w, account, st, consts.OP_REPLACE, 2, curve_key(3, "scenario s18"))
    changing = user_op(w, account, exec4337(w, st, (eth(account, 0, config(change), budget=800_000),)))
    stale = user_op(w, account, exec4337(w, st, (eth(RECIPIENT, 7),)), op_nonce=1)
    same_post = group("s05/pos-add", anchored(w), config(add_block), "success", to=account)
    same_post.calldata("same-post-twice", put(config(add_block), 4, bytes([0x00])), "BadEncoding")
    reentry = group("s12/reentry-catch", catching, outer, "success", to=account)
    reentry.fixture_field(CALLER, "mode", "mode", "bubble", "BadState", "reentry-bubble")
    groups = [
        same_post,
        reentry,
        group(
            "s14/native-spend-in-execute4337", bundle_world, handle_ops([user_op(w, account, nested)]), "success", to=EP
        ),
        group("s16/migra-then-stale-userop", bundle_world, handle_ops([first, second]), "success", to=EP),
        group("s18/config-then-stale-userop", bundle_world, handle_ops([changing, stale]), "success", to=EP),
    ]
    one_key = born("s23 one key", pq_keys=(0,))
    target, fresh = _fresh(one_key)
    groups.append(
        group("s23/pqproof/initialize-one-key", fresh, init_data(birth_segment(one_key)), "success", to=target)
    )
    # The same key id twice is refused at birth (step 3); the clone's world has no positive birth of it.
    twice = replace(born("s23 twice"), pq_epoch=1, key_ids=(slh_id(0), slh_id(0), ZERO, ZERO), pq_keys=(0, 0))
    target, fresh = _fresh(twice)
    view = group("s23/pqproof/pos-state-before-initialize-twice", fresh, consts.ABI_STATE, "success", to=target)
    view.calldata("initialize-twice", init_data(birth_segment(twice)), "BadConfig")
    groups.append(view)
    return groups


FAILED_AA22 = keccak(text="FailedOp(uint256,string)")[:4] + abi_encode(
    ["uint256", "string"], [0, "AA22 expired or not due"]
)
FAILED_AA24 = keccak(text="FailedOp(uint256,string)")[:4] + abi_encode(
    ["uint256", "string"], [0, "AA24 signature error"]
)
REENTRANT_CALL = keccak(text="ReentrancyGuardReentrantCall()")[:4]
HANDLE_OPS_SELECTOR = keccak(text="handleOps(" + consts.PACKED_USER_OPERATION + "[],address)")[:4]


def row_entrypoint_time() -> list[Group]:
    """The EntryPoint time rule with validUntil 0 (no limit) and a validAfter reached or in the future.

    The op's sender is a `caller` fixture that forwards validateUserOp to `state()` of an account whose
    state word is the validation data, so the validation data is a declared storage value.
    """
    timer = wallet("late timer")
    timer_account = address_of(timer)
    caller = {"target": timer_account, "data": consts.ABI_STATE, "value": 0, "mode": "bubble"}
    limits = (1_000_000 << 128 | 1_000_000).to_bytes(W, "big")
    op = (CALLER, 0, b"", b"\x01", limits, 50_000, ZERO, b"", b"")
    pre = make_world(
        {timer_account: account_entry((TIMESTAMP - 1) << 208, ZERO), CALLER: contract("caller", caller)}, (CALLER,)
    )
    g = group("entrypoint/valid-until-zero-valid-after-reached", pre, handle_ops([op]), "success", to=EP)
    g.storage(timer_account, STATE, (TIMESTAMP + 1) << 208, FAILED_AA22, "valid-after-future")
    return [g]


def _require(condition: bool, message: str) -> None:
    """Stop the generation when a vector does not show the property it is built for."""
    if not condition:
        raise RuntimeError(message)


def _frames(item: Json) -> list[Json]:
    return list(item["expected"]["frames"])


def row_entrypoint_depth() -> list[Group]:
    """`handleOps` at any call depth behind its reentrancy guard, and the account LOCK case (interface §4.4, §5.3).

    - `entrypoint/pos-through-caller`: origin → caller → EntryPoint.handleOps executes one op;
    - `entrypoint/pos-direct-bundle` and its calldata mutation `reentrant`: the op's callData reaches
      the caller, whose call to handleOps meets the ENTERED guard (`ReentrancyGuardReentrantCall()`);
    - `entrypoint/pos-lock-catch` and its `bubble` mutation: a native spend calls handleOps through a
      caller with an op of the same account; validation reads LOCK and returns 1, so the nested
      handleOps reverts with `FailedOp(0, "AA24 signature error")`, caught or bubbled.
    """
    w = wallet("depth")
    account = address_of(w)
    st = consts.ANCHORED
    nested = user_op(w, account, exec4337(w, st, (eth(RECIPIENT, 9),)), op_nonce=1 << 64)
    forward = {"target": EP, "data": handle_ops([nested]), "value": 0, "mode": "bubble"}
    pre = anchored(w, CALLER=contract("caller", forward))
    pre.accounts[EP].fixture["nonces"][account] = {0: 0, 1: 0}
    through = group("entrypoint/pos-through-caller", pre, b"", "success", to=CALLER)
    item = through.items[0]
    calls = item["expected"]["userOps"]
    handle = _frames(item)[1]
    _require(
        len(calls) == 1
        and calls[0]["frameIndex"] == "0x1"
        and calls[0]["status"] == "success"
        and [r["success"] for r in calls[0]["results"]] == [True]
        and handle["depth"] == "0x1"
        and handle["sender"] == hb(CALLER),
        "entrypoint/pos-through-caller: handleOps did not execute one op at depth 1",
    )
    direct = group(
        "entrypoint/pos-direct-bundle",
        pre,
        handle_ops([user_op(w, account, exec4337(w, st, (eth(RECIPIENT, 7),)))]),
        "success",
        to=EP,
    )
    again = user_op(w, account, exec4337(w, st, (eth(CALLER, 0, b"again"),)))
    reentrant = direct.calldata("reentrant", handle_ops([again]), "success")
    calls = reentrant["expected"]["userOps"]
    _require(
        len(calls) == 2
        and calls[0]["results"][0]["success"] is False
        and calls[0]["results"][0]["revertReason"] == hb(REENTRANT_CALL)
        and calls[1]["status"] == "revert"
        and calls[1]["results"] == []
        and _frames(reentrant)[int(calls[1]["frameIndex"], 16)]["output"] == hb(REENTRANT_CALL),
        "entrypoint reentrant: the nested handleOps did not stop on the guard",
    )
    same = user_op(w, account, exec4337(w, st, (eth(RECIPIENT, 5),)))
    catching = anchored(
        w, CALLER=contract("caller", {"target": EP, "data": handle_ops([same]), "value": 0, "mode": "catch"})
    )
    lock = group(
        "entrypoint/pos-lock-catch",
        catching,
        spend(w, account, st, (eth(CALLER, 0, b"locked", budget=3_000_000),)),
        "success",
        to=account,
    )
    lock.fixture_field(CALLER, "mode", "mode", "bubble", FAILED_AA24, "bubble")
    for case in lock.items:
        calls = case["expected"]["userOps"]
        nonces = case["expected"]["post"]["accounts"][hb(EP)]["fixture"]["nonces"]
        _require(
            len(calls) == 1
            and calls[0]["status"] == "revert"
            and [(r["validated"], r["success"]) for r in calls[0]["results"]] == [(False, False)]
            and _frames(case)[int(calls[0]["frameIndex"], 16)]["output"] == hb(FAILED_AA24)
            and nonces == case["pre"]["world"]["accounts"][hb(EP)]["fixture"]["nonces"],
            f"{case['id']}: the nested handleOps did not fail with AA24 leaving the nonce unchanged",
        )
    return [through, direct, lock]


def _slots_written(case: Json) -> list[tuple[int, int]]:
    """(slot, value) of the non-reverted writes of a vector, in order."""
    return [(int(w["slot"], 16), int(w["value"], 16)) for w in case["expected"]["writes"] if not w["reverted"]]


def row_migra_roots() -> list[Group]:
    """MIGRA root writes: a certificate renewing the same key ids still changes the root; k = 0 never writes it."""
    w = wallet("migra roots", pq=True)
    account = address_of(w)
    st = consts.ANCHORED
    pre = _pq_world(w, st, MODULE=module_fixture())
    same, renewed = pq_cert_op(w, account, w.key_ids, True, w.pq_keys)
    chain, current = [], w
    rotated, rotated_keys = rotated_ids()
    for step in range(4):
        ids, keys = (rotated, rotated_keys) if step % 2 == 0 else (w.key_ids, w.pq_keys)
        cert, current = pq_cert_op(current, account, ids, True, keys)
        chain.append(cert)
    groups = [
        group(
            "a-migra/pos-certificate-same-keys",
            pre,
            migra(w, account, (same,), renewed, MODULE, MODULE_HASH),
            "success",
            to=account,
        ),
        group(
            "a-migra/pos-k0-no-root-write",
            pre,
            migra(w, account, (), w, consts.ZERO_ADDRESS, ZERO),
            "success",
            to=account,
        ),
        group(
            "a-migra/pqproof/pos-four-certificates",
            pre,
            migra(w, account, tuple(chain), current, MODULE, MODULE_HASH),
            "success",
            to=account,
        ),
    ]
    cases = [g.items[0] for g in groups]
    order = [slot for slot, _ in _slots_written(cases[0])]
    expected_order = [consts.STATE_SLOT, consts.PQ_ROOT_SLOT, consts.MODULE_SLOT, consts.MODULE_HASH_SLOT]
    if current_profile() is machine.Profile.SPEC:
        expected_order.append(consts.INIT_POLICY_SLOT)
    root_after = dict(_slots_written(cases[0]))[consts.PQ_ROOT_SLOT]
    if order != expected_order or root_after == int.from_bytes(w.root, "big") or renewed.key_ids != w.key_ids:
        raise RuntimeError("a-migra/pos-certificate-same-keys: unexpected migration writes or unchanged root")
    if consts.PQ_ROOT_SLOT in [slot for slot, _ in _slots_written(cases[1])]:
        raise RuntimeError("a-migra/pos-k0-no-root-write: PQ_ROOT_SLOT written")
    roots = [value for slot, value in _slots_written(cases[2]) if slot == consts.PQ_ROOT_SLOT]
    if (
        roots != [int.from_bytes(current.root, "big")]
        or [slot for slot, _ in _slots_written(cases[2])] != expected_order
    ):
        raise RuntimeError("a-migra/pos-four-certificates: ROOT not written once with the final root")
    return groups


ROWS: tuple[Builder, ...] = (
    row_init,
    row_entry,
    row_spend,
    row_config,
    row_update_spend,
    row_publish,
    row_exec4337,
    row_views,
    row_unknown,
    row_upgrade,
    row_pq_cert,
    row_migra,
    row_pq_spend,
    row_pq_module,
    row_scenarios,
    row_entrypoint_time,
    row_entrypoint_depth,
    row_migra_roots,
)


# ---------------------------------------------------------------------------
# The callvalue matrix (specification §5.3 callvalue boundary).
# ---------------------------------------------------------------------------

MATRIX_COMPACT = tuple(consts.SELECTORS_BY_NAME)
MATRIX_ABI = tuple(consts.ABI_SELECTOR_NAMES.values())
GLAUX_ENTRY = "GLAUX_ENTRY"
A_UNKNOWN = "A_UNKNOWN"
MATRIX_ENTRIES = (*MATRIX_COMPACT, GLAUX_ENTRY, *MATRIX_ABI, A_UNKNOWN)
MATRIX_ENTRIES_V04 = tuple(entry for entry in MATRIX_ENTRIES if entry not in ("SEL_UPGRADE", "ABI_IS_PQ_MODE"))
#: The closed view/pure list of interface §4.2: a CALL with value reverts with empty data.
MATRIX_VIEWS = (
    "ABI_IS_VALID_SIGNATURE",
    "ABI_SUPPORTS_INTERFACE",
    "ABI_STATE",
    "ABI_MODULE",
    "ABI_INIT_HASH",
    "ABI_PQ_ROOT",
    "ABI_IS_PQ_MODE",
    "ABI_TOKENS_RECEIVED",
    "ABI_DECODE_VALIDATION",
)
_VALIDATION_FAILED_WORD = hb(VALIDATION_FAILED.to_bytes(W, "big"))
_MAGIC_WORD = hb(abi_encode(["bytes4"], [ERC1271_MAGIC]))
_ERC1271_FAIL_WORD = hb(abi_encode(["bytes4"], [ERC1271_FAIL]))


def _entry_of(data: bytes, *, profile: machine.Profile = machine.Profile.SPEC) -> str:
    """The selected entry for the account revision recorded by the vector."""
    head = data[:consts.SELECTOR_LENGTH]
    if profile is machine.Profile.V04 and head in consts.V050_SELECTORS:
        return A_UNKNOWN
    if len(data) >= consts.SELECTOR_LENGTH and head in consts.ABI_SELECTOR_NAMES:
        return consts.ABI_SELECTOR_NAMES[head]
    if len(data) >= consts.SELECTOR_LENGTH and head in consts.SELECTOR_NAMES:
        return consts.SELECTOR_NAMES[head]
    return A_UNKNOWN


def _outcome_holds(entry: str, frame: Json, positive_value: bool) -> bool:
    """The frame shows the outcome interface §4.2 gives the entry with this value class."""
    if entry in MATRIX_VIEWS and positive_value:
        return frame["status"] == "revert" and frame["output"] == "0x"
    if frame["status"] != "success":
        return False
    if entry == "ABI_VALIDATE_USER_OP":
        return frame["output"] != _VALIDATION_FAILED_WORD
    if entry == "ABI_IS_VALID_SIGNATURE":
        return frame["output"] == _MAGIC_WORD
    return True


def callvalue_matrix(
    items: Sequence[Json], *, profile: machine.Profile = machine.Profile.SPEC
) -> dict[str, dict[str, list[str]]]:
    """Entry → {"zero", "positive"} → ids of the vectors with a CALL frame to that entry showing its outcome."""
    entries = MATRIX_ENTRIES if profile is machine.Profile.SPEC else MATRIX_ENTRIES_V04
    matrix: dict[str, dict[str, list[str]]] = {entry: {"zero": [], "positive": []} for entry in entries}
    for item in items:
        expected = item["expected"]
        declared = (*item["pre"]["world"]["accounts"].items(), *expected["post"]["accounts"].items())
        clones = {address for address, entry in declared if entry["kind"] == "glaux_account"}
        entry_address = item["pre"]["world"]["components"]["entry"]
        for frame in expected["frames"]:
            if frame["kind"] != "CALL":
                continue
            data = bytes.fromhex(frame["input"][2:])
            if frame["to"] == entry_address:
                entry = GLAUX_ENTRY
            elif frame["to"] in clones and data:
                entry = _entry_of(data, profile=profile)
            else:
                continue
            positive_value = frame["value"] != "0x0"
            if _outcome_holds(entry, frame, positive_value):
                cell = matrix[entry]["positive" if positive_value else "zero"]
                if item["id"] not in cell:
                    cell.append(item["id"])
    return matrix


def require_callvalue_matrix(
    items: Sequence[Json], *, profile: machine.Profile = machine.Profile.SPEC
) -> dict[str, dict[str, list[str]]]:
    """The matrix of interface §5.3; RuntimeError naming every empty cell."""
    matrix = callvalue_matrix(items, profile=profile)
    missing = [f"{entry} {cell}" for entry, cells in matrix.items() for cell, ids in cells.items() if not ids]
    if missing:
        raise RuntimeError("the callvalue matrix is incomplete: " + ", ".join(missing))
    return matrix


def machine_groups(*, profile: machine.Profile) -> list[list[Json]]:
    """Every `machine.tx` group under `profile`: a base and its mutations, never split across files.

    Each group is checked with the reader's mutation rule, and the corpus must fill the callvalue
    matrix of interface §5.3.
    """
    with generating(profile):
        groups = [g.items for builder in ROWS for g in builder()]
    for items in groups:
        vectors.check_machine_mutations(items)
    require_callvalue_matrix([item for items in groups for item in items], profile=profile)
    return groups


# ---------------------------------------------------------------------------
# Sequences (spec §11.3).
# ---------------------------------------------------------------------------


@dataclass
class Run:
    """A sequence under construction: the worlds as they evolve and the steps."""

    name: str
    worlds: dict[str, tuple[world.WorldState, world.WorldContext]]

    def __post_init__(self) -> None:
        """Remember the initial worlds."""
        self.initial = dict(self.worlds)
        self.steps: list[Json] = []

    def step(self, name: str, to: bytes, data: bytes, expect: Expect, *, sender: bytes = ORIGIN, value: int = 0) -> Any:
        """Apply one action to world `name`, under the profile of the generation in progress, and record it."""
        state, ctx = self.worlds[name]
        action = world.Action(sender, to, value, data, GAS)
        result = world.apply_action(state, ctx, action, profile=current_profile())
        _check(f"{self.name} step {len(self.steps)}", result, expect)
        self.worlds[name] = (result.world, ctx)
        self.steps.append(
            {"world": name, "action": world.action_to_json(action), "expected": world.result_to_json(result)}
        )
        return result

    def state(self, name: str, account: bytes) -> int:
        """The current state word of an account."""
        return self.worlds[name][0].accounts[account].storage[consts.STATE_SLOT]

    def document(self) -> Json:
        """The `glaux.sequence/1` document."""
        worlds = {
            name: {"pre": world.world_to_json(state), "context": world.context_to_json(ctx)}
            for name, (state, ctx) in self.initial.items()
        }
        return {"format": vectors.FORMAT_SEQUENCE, "id": f"sequence/{self.name}", "worlds": worlds, "steps": self.steps}


def _one(w: Wallet, **extra: world.AccountEntry) -> Run:
    return Run("", {"A": (anchored(w, **extra), CTX_A)})


def seq_replay_and_skip() -> list[Run]:
    """S-01 replay of an applied change, S-02 skipped update nonce, S-04 replaced signer, S-09 atomicity."""
    w = wallet("s01")
    account = address_of(w)
    st = consts.ANCHORED
    first, after, st1 = update_block(w, account, st, consts.OP_REPLACE, 2, curve_key(4, "s01 new"))
    skipped, _, _ = update_block(
        w, account, st + (1 << consts.UPDATE_NONCE_SHIFT), consts.OP_REPLACE, 2, curve_key(1, "s01 skip")
    )
    run1 = replace(_one(w), name="s-01-replay")
    run1.__post_init__()
    run1.step("A", account, config(first), "success")
    run1.step("A", account, config(first), "BadConfig")
    unchanged, _, _ = update_block(after, account, st1, consts.OP_REPLACE, 2, after.keys[2], new_salt=after.salt)
    run1.step("A", account, config(unchanged), "success")
    run1.step("A", account, config(unchanged), "BadAuth")
    run2 = Run("s-02-skip", {"A": (anchored(w), CTX_A)})
    run2.step("A", account, config(skipped), "BadAuth")
    run2.step("A", account, config(first), "success")
    run4 = Run("s-04-replaced-signer", {"A": (anchored(w), CTX_A)})
    run4.step("A", account, config(first), "success")
    replaced, _, _ = update_block(after, account, st1, consts.OP_REPLACE, 1, curve_key(3, "s04 next"), signers=(0, 2))
    stale_signer, _, _ = update_block(
        after, account, st1, consts.OP_REPLACE, 1, curve_key(3, "s04 next"), signers=(0, 2), signing_keys={2: w.keys[2]}
    )
    run4.step("A", account, config(stale_signer), "BadAuth")
    run4.step("A", account, config(replaced), "success")
    return [run1, run2, run4]


def seq_two_worlds() -> list[Run]:
    """S-03 two different changes at the same counter on two chains; S-08 a block of A applied on B."""
    w = wallet("s03")
    account = address_of(w)
    st = consts.ANCHORED
    on_a, _, _ = update_block(w, account, st, consts.OP_REPLACE, 2, curve_key(1, "s03 a"))
    on_b, after_b, st_b = update_block(w, account, st, consts.OP_REPLACE, 2, curve_key(4, "s03 b"))
    run3 = Run("s-03-fork", {"A": (anchored(w), CTX_A), "B": (anchored(w), CTX_B)})
    run3.step("A", account, config(on_a), "success")
    run3.step("B", account, config(on_b), "success")
    run8 = Run("s-08-cross-chain", {"A": (anchored(w), CTX_A), "B": (anchored(w), CTX_B)})
    run8.step("B", account, config(on_b), "success")
    run8.step("A", account, config(on_a), "success")
    following, _, _ = update_block(after_b, account, st_b, consts.OP_REPLACE, 0, curve_key(3, "s08 b2"))
    run8.step("A", account, config(following), "BadConfig")
    run8.step("B", account, config(following), "success")
    return [run3, run8]


def seq_pq() -> list[Run]:
    """S-10 stale certificates, S-11 curve operations after MIGRA, S-17 INIT_RESERVE then certificate, S-25, S-26."""
    w = wallet("s10", pq=True)
    account = address_of(w)
    new_ids, new_keys = rotated_ids()
    cert, after = pq_cert_op(w, account, new_ids, True, new_keys)
    st = consts.ANCHORED | consts.MODE_PQ
    run10 = Run("s-10-certificate-epochs", {"A": (_pq_world(w, st), CTX_A)})
    cert_data = encoding.encode_operation(encoding.PqCert((cert,)))
    run10.step("A", account, cert_data, "success")
    run10.step("A", account, cert_data, "BadConfig")
    back_ids = (slh_id(0), slh_id(1), slh_id(2), ZERO)
    back, _ = pq_cert_op(after, account, back_ids, True, (0, 1, 2))
    run10.step("A", account, encoding.encode_operation(encoding.PqCert((back,))), "success")
    run10.step("A", account, cert_data, "BadConfig")

    m = wallet("s11", pq=True)
    m_account = address_of(m)
    m_st = settled(m)
    run11 = Run("s-11-after-migra", {"A": (_pq_world(m, m_st), CTX_A)})
    m_op = user_op(m, m_account, exec4337(m, m_st))
    m_hash = digest.user_op_hash(digest.PackedUserOperation(*m_op[:8], b""), CHAIN_A, EP)
    m_validate = consts.ABI_VALIDATE_USER_OP + abi_encode(
        [consts.PACKED_USER_OPERATION, "bytes32", "uint256"], [m_op, m_hash, 5]
    )
    m_message = keccak(b"s11 message")
    m_signature = wrapper(m, m_account, digest.message_ballot(m_account, CHAIN_A, m_message, DEADLINE))
    m_1271 = consts.ABI_IS_VALID_SIGNATURE + abi_encode(["bytes32", "bytes"], [m_message, m_signature])
    m_block, m_next, m_st_next = update_block(
        m, m_account, consts.ANCHORED, consts.OP_REPLACE, 2, curve_key(1, "s11 update and spend")
    )
    m_update_spend = update_and_spend([m_block], spend_op(m_next, m_account, m_st_next, (eth(RECIPIENT, 1),)))
    # Controls before MIGRA: the same curve authorisations are valid on this state.
    control = run11.step("A", m_account, m_validate, "success", sender=EP)
    _require(control.returndata == (DEADLINE << 160).to_bytes(W, "big"), "s-11: validateUserOp control")
    control = run11.step("A", m_account, m_1271, "success")
    _require(control.returndata == abi_encode(["bytes4"], [ERC1271_MAGIC]), "s-11: isValidSignature control")
    run11.step("A", m_account, migra(m, m_account, (), m, consts.ZERO_ADDRESS, ZERO), "success")
    run11.step("A", m_account, spend(m, m_account, consts.ANCHORED), "BadState")
    run11.step("A", m_account, m_update_spend, "BadState")
    rejected = run11.step("A", m_account, m_validate, "success", sender=EP)
    _require(rejected.returndata == VALIDATION_FAILED.to_bytes(W, "big"), "s-11: validateUserOp after MIGRA")
    rejected = run11.step("A", m_account, m_1271, "success")
    _require(rejected.returndata == abi_encode(["bytes4"], [b"\xff\xff\xff\xff"]), "s-11: 1271 after MIGRA")
    run11.step(
        "A",
        m_account,
        exec4337(m, consts.ANCHORED),
        "BadState",
        sender=EP,
    )
    run11.step(
        "A",
        m_account,
        migra(m, m_account, (), m, consts.ZERO_ADDRESS, ZERO),
        "BadState",
    )
    run11.step(
        "A",
        m_account,
        config(update_block(m, m_account, consts.ANCHORED, consts.OP_REPLACE, 2, curve_key(1, "s11 new"))[0]),
        "BadState",
    )
    run11.step(
        "A", m_account, pq_spend(m, m_account, consts.ANCHORED | consts.MODE_PQ, (eth(RECIPIENT, 2),)), "success"
    )

    bare = wallet("s17")
    b_account = address_of(bare)
    ids = (slh_id(0), slh_id(1), ZERO, ZERO)
    reserve, reserved, st_r = update_block(bare, b_account, consts.ANCHORED, consts.OP_INIT_RESERVE, 0, new_key_ids=ids)
    run17 = Run("s-17-init-reserve", {"A": (anchored(bare), CTX_A)})
    run17.step("A", b_account, config(reserve), "success")
    run17.step("A", b_account, consts.SEL_PUBLISH + encoding.encode_hash_opening(reserved.hash_opening()), "success")
    run17.step(
        "A",
        b_account,
        config(update_block(reserved, b_account, st_r, consts.OP_INIT_RESERVE, 0, new_key_ids=ids)[0]),
        "BadConfig",
    )
    two_ids, two_keys = (slh_id(1), slh_id(0), ZERO, ZERO), (1, 0)
    renewed, _ = pq_cert_op(reserved, b_account, two_ids, False, two_keys)
    run17.step("A", b_account, encoding.encode_operation(encoding.PqCert((renewed,))), "success")

    # S-25: a sequence cannot restore a snapshot and its two worlds sit on distinct chains, while every branch keeps
    # the chainId of the signed spend. Each branch is therefore its own sequence from the same MODE_PQ world, nonce n.
    snapshot = _pq_world(w, st)
    calls = (eth(RECIPIENT, 1),)
    signed = pq_spend(w, account, st, calls)
    run25 = Run("s-25-pq-spend-snapshot-control", {"A": (snapshot, CTX_A)})
    run25.step("A", account, signed, "success")
    # Kept signers: slots 0 and 1 keep SLH keys 0 and 1, only the third fingerprint moves.
    keep, kept = pq_cert_op(w, account, (slh_id(0), slh_id(1), ZERO, slh_id(2)), True, (0, 1, -1, 2))
    # Reinserted signer: slot 0 is removed, then restored by the remaining slots 1 and 2.
    remove, removed = pq_cert_op(w, account, (ZERO, slh_id(1), slh_id(2), ZERO), True, (-1, 1, 2))
    restore, restored = pq_cert_op(removed, account, w.key_ids, True, w.pq_keys, signers=(1, 2))
    branches25: list[Run] = []
    for label, certificates, current in (
        ("kept-signers", (keep,), kept),
        ("reinserted-signer", (remove, restore), restored),
    ):
        branch = Run(f"s-25-pq-spend-snapshot-{label}", {"A": (snapshot, CTX_A)})
        for certificate in certificates:
            branch.step("A", account, encoding.encode_operation(encoding.PqCert((certificate,))), "success")
        _require(branch.state("A", account) == st, f"s-25 {label}: the certificates leave nonce n unspent")
        branch.step("A", account, signed, "BadConfig")
        transported = replace(encoding.parse_operation(signed), opening=current.pq_opening())
        branch.step("A", account, encoding.encode_operation(transported), "BadAuth")
        branch.step("A", account, pq_spend(current, account, st, calls), "success")
        _require(branch.document()["worlds"] == run25.document()["worlds"], f"s-25 {label}: same snapshot as control")
        branches25.append(branch)

    c = wallet("s26", pq=True)
    c_account = address_of(c)
    signed_migra = migra(c, c_account, (), c, consts.ZERO_ADDRESS, ZERO)
    run26 = Run("s-26-migra-after-curve-update", {"A": (_pq_world(c, settled(c)), CTX_A)})
    run26.step(
        "A",
        c_account,
        config(update_block(c, c_account, settled(c), consts.OP_REPLACE, 2, curve_key(3, "s26 new"))[0]),
        "success",
    )
    run26.step("A", c_account, signed_migra, "success")
    run26.step("A", c_account, consts.SEL_PUBLISH + encoding.encode_hash_opening(c.hash_opening()), "BadConfig")
    return [run10, run11, run17, run25, *branches25, run26]


def seq_modules_and_counters() -> list[Run]:
    """S-20 module install, removal and reinstallation; S-21 counters at maximum − 1 then maximum."""
    w = wallet("s20", pq=True)
    account = address_of(w)
    st = consts.ANCHORED | consts.MODE_PQ
    run20 = Run("s-20-modules", {"A": (_pq_world(w, st, MODULE=module_fixture()), CTX_A)})
    install = pq_module(w, account, 1, MODULE, MODULE_HASH)
    run20.step("A", account, install, "success")
    run20.step("A", account, b"\x99", "success")
    run20.step("A", account, install, "BadAuth")
    run20.step("A", account, pq_module(w, account, 2, consts.ZERO_ADDRESS, ZERO), "success")
    run20.step("A", account, b"\x99", "NoModule")
    run20.step("A", account, pq_module(w, account, 3, MODULE, MODULE_HASH), "success")
    run20.step("A", account, b"\x99", "success")

    v = wallet("s21")
    v_account = address_of(v)
    near = settled(v, consts.ANCHORED | (consts.MAX_NONCE - 1))
    run21 = Run("s-21-native-counter", {"A": (anchored(v, st=near), CTX_A)})
    run21.step("A", v_account, spend(v, v_account, near), "success")
    run21.step("A", v_account, spend(v, v_account, near + 1), "Overflow")
    near_update = settled(v, consts.ANCHORED | ((consts.MAX_UPDATE_NONCE - 1) << consts.UPDATE_NONCE_SHIFT))
    last, _, st_last = update_block(v, v_account, near_update, consts.OP_REPLACE, 2, curve_key(1, "s21 last"))
    run21b = Run("s-21-update-counter", {"A": (anchored(v, st=near_update), CTX_A)})
    run21b.step("A", v_account, config(last), "success")
    after_last = Wallet((v.keys[0], v.keys[1], curve_key(1, "s21 last")), last.new_salt)
    run21b.step(
        "A",
        v_account,
        config(
            update_block(
                after_last,
                v_account,
                st_last - (1 << consts.UPDATE_NONCE_SHIFT),
                consts.OP_REPLACE,
                2,
                curve_key(1, "s21 over"),
            )[0]
        ),
        "Overflow",
    )
    return [run20, run21, run21b]


def seq_births() -> list[Run]:
    """S-15 births by Entry and by EntryPoint give the same address; S-24 clone created by a third party.

    In S-24 the clone exists with the zero state and the user operation has an empty initCode: the
    birth segment follows the signature prefix and validateUserOp initialises the account.
    """
    w = born("s15")
    account = address_of(w)
    segment = birth(w)
    init_code = ENTRY + w.c + len(segment).to_bytes(2, "big") + segment
    unborn = make_world({account: NONE}, (account,))
    run15 = Run("s-15-two-births", {"A": (unborn, CTX_A), "B": (unborn, CTX_B)})
    run15.step("A", ENTRY, init_code[consts.ADDRESS_LENGTH :], "success")
    limits = (1_000_000 << 128 | 1_000_000).to_bytes(W, "big")
    op = digest.PackedUserOperation(account, 0, init_code, exec4337(w, 0), limits, 50_000, ZERO, b"", b"")
    h = digest.user_op_hash(op, CHAIN_B, EP)
    sig = wrapper(w, account, digest.userop_ballot(account, h, DEADLINE))
    raw = (account, 0, init_code, exec4337(w, 0), limits, 50_000, ZERO, b"", sig)
    run15.step("B", EP, handle_ops([raw]), "success")
    run15.step("A", ENTRY, init_code[consts.ADDRESS_LENGTH :], "success")

    third = born("s24")
    t_account = address_of(third)
    run24 = Run("s-24-third-party-clone", {"A": (make_world({t_account: NONE}, (t_account,)), CTX_A)})
    run24.step("A", NICK, third.c + consts.clone_init_code(IMPL), "success")
    op = user_op(third, t_account, exec4337(third, 0, (eth(RECIPIENT, 0),)), suffix=birth(third))
    run24.step("A", EP, handle_ops([op]), "success")
    if not run24.state("A", t_account) & consts.ANCHORED:
        raise RuntimeError("s-24: validateUserOp did not initialise the clone from the signature suffix")
    return [run15, run24]


def _publish_birth(name: str, kinds: tuple[int, ...] = (1, 3, 4)) -> tuple[Run, Wallet, bytes]:
    w = born(name, kinds)
    account, initial = _fresh(w)
    initial.accounts[RECIPIENT] = eoa(ORIGIN_BALANCE)
    initial.accounts[REVERTER] = reverter()
    run = Run("s-29-" + name, {"A": (initial, CTX_A)})
    run.step("A", account, init_data(birth_segment(w)), "success")
    return run, w, account


def _publication_history(n: int) -> Run:
    """Publish every observed opening after each change, modelling surviving (updateNonce, epoch) pairs."""
    run, current, account = _publish_birth(f"history-n{n}", (1, 3, 4, 2)[:n])
    initial = current
    history = [current]
    published: set[tuple[int, int]] = set()
    u = 0
    marker = 0

    def probe(candidate: Wallet) -> None:
        nonlocal marker
        pair = (u, current.pq_epoch)
        verdict = "BadConfig" if candidate.c != current.c else "Duplicate" if pair in published else "success"
        storage = dict(run.worlds["A"][0].accounts[account].storage)
        _require(storage[consts.PUBLISHED_SLOT] == marker, "S-29: marker changed between publications")
        sample = label_digest(f"{run.name} probe {len(run.steps)}")
        sender = (ORIGIN, RECIPIENT)[sample[0] % 2]
        result = run.step("A", account, _publish(candidate), verdict, sender=sender, value=len(run.steps) % 2)
        if verdict == "success":
            published.add(pair)
            marker = (1 << 48) | (u << 32) | current.pq_epoch
            storage[consts.PUBLISHED_SLOT] = marker
            data = abi_encode(
                ["uint8", "bytes32[4]", "uint32", "bytes32[4]", "bytes32"],
                [
                    current.n,
                    current.slot_hashes + (ZERO,) * (4 - current.n),
                    current.pq_epoch,
                    current.key_ids,
                    current.salt,
                ],
            )
            _require(result.events == (world.Log(account, (consts.TOPIC_CONFIGURED,), data),), "S-29: publication log")
        else:
            _require(not result.events, "S-29: reverted publication logged")
        _require(result.world.accounts[account].storage == storage, "S-29: publication storage")

    def change(op: int, index: int, **kwargs: Any) -> None:
        nonlocal current, u
        block, following, _ = update_block(current, account, run.state("A", account), op, index, **kwargs)
        probe(following)
        run.step("A", account, config(block), "success")
        u += 1
        current = following
        history.append(current)
        for previous in history:
            probe(previous)

    probe(current)
    probe(current)
    run.step("A", account, spend(current, account, run.state("A", account)), "success")
    probe(current)
    change(consts.OP_REPLACE, 2, new_key=curve_key(4, "s29 replacement"))
    change(consts.OP_REPLACE, 2, new_key=initial.keys[2], new_salt=initial.salt)
    _require(current.c == initial.c and marker == 0x1000200000000, "S-29: restored opening at a new nonce")
    if current.n == 4:
        change(consts.OP_REMOVE, 3)
    change(consts.OP_ADD, 3, new_key=curve_key(2, "s29 addition"))
    change(consts.OP_REMOVE, 3)
    change(consts.OP_INIT_RESERVE, 0, new_key_ids=(slh_id(0), ZERO, ZERO, ZERO))
    change(consts.OP_INIT_RESERVE, 0, new_key_ids=(slh_id(0), slh_id(1), ZERO, ZERO))

    for count in (1, 2, 3):
        blocks = []
        st = run.state("A", account)
        following = current
        for i in range(count):
            key = curve_key(3, f"s29 bundled {count} {i}")
            block, following, st = update_block(following, account, st, consts.OP_REPLACE, 2, key)
            blocks.append(block)
            history.append(following)
        probe(following)
        run.step("A", account, update_and_spend(blocks, spend_op(following, account, st)), "success")
        current = following
        u += count
        for previous in history:
            probe(previous)
        probe(current)
    return run


def _publish_in_spend(rollback: bool) -> Run:
    run, w, account = _publish_birth("spend-rollback" if rollback else "spend")
    if current_profile() is machine.Profile.SPEC:
        publish = _publish(w)
        st = run.state("A", account)
        if rollback:
            before_recipient = run.worlds["A"][0].accounts[RECIPIENT].balance
            calls = (eth(RECIPIENT, 1), eth(account, 0, publish))
            result = run.step("A", account, spend(w, account, st, calls), "BadState")
            _require(
                result.world.accounts[RECIPIENT].balance == before_recipient,
                "S-29: earlier spend child effect rolled back",
            )
        else:
            calls = (eth(account, 0, publish),)
            run.step("A", account, spend(w, account, st, calls), "BadState")
        run.step("A", account, publish, "success")
        return run
    for generation in range(2):
        publish = _publish(w)
        st = run.state("A", account)
        before = dict(run.worlds["A"][0].accounts[account].storage)
        call = eth(account, generation, publish)
        marker = (1 << 48) | (generation << 32)
        if rollback:
            result = run.step("A", account, spend(w, account, st, (call, eth(REVERTER, 0))), b"fixture revert")
            _require(result.world.accounts[account].storage == before and not result.events, "S-29: spend rollback")
            _require(
                any(
                    item.slot == consts.PUBLISHED_SLOT and item.value == marker and item.reverted
                    for item in result.writes
                ),
                "S-29: missing rolled-back publication",
            )
            result = run.step("A", account, publish, "success")
        else:
            result = run.step("A", account, spend(w, account, st, (call,)), "success")
            d = digest.spend_digest(account, CHAIN_A, nonce(st), DEADLINE, digest.calls_hash(Calls((call,))))
            _require(
                [event.topics for event in result.events] == [(consts.TOPIC_CONFIGURED,), (d,)],
                "S-29: nested publication events",
            )
        before[consts.PUBLISHED_SLOT] = marker
        before[consts.STATE_SLOT] = st if rollback else st + 1
        _require(result.world.accounts[account].storage == before, "S-29: storage after publication")
        run.step("A", account, publish, "Duplicate", sender=RECIPIENT)
        st = run.state("A", account)
        result = run.step("A", account, spend(w, account, st, (call,)), "Duplicate")
        _require(not result.events and result.world.accounts[account].storage == before, "S-29: duplicate rollback")
        run.step("A", account, spend(w, account, st), "success")
        if generation == 0:
            block, w, _ = update_block(
                w, account, run.state("A", account), consts.OP_REPLACE, 2, curve_key(1, "s29 spend")
            )
            run.step("A", account, config(block), "success")
    return run


def _publish_in_bundle(name: str, ops: tuple[int, ...], marker: int) -> Run:
    run, w, account = _publish_birth("bundle-" + name)
    st = run.state("A", account)
    openings = [w]
    blocks = []
    topics: list[tuple[bytes, ...]] = []
    for i, op in enumerate(ops):
        if op == consts.OP_REPLACE:
            block, w, st = update_block(w, account, st, op, 2, curve_key(3, "s29 bundle"))
        else:
            ids = list(w.key_ids)
            ids[i] = slh_id(i)
            block, w, st = update_block(w, account, st, op, 0, new_key_ids=tuple(ids))
            topics.append((consts.TOPIC_PQ_CHANGED,))
        blocks.append(block)
        openings.append(w)
        topics.append((consts.TOPIC_KEY_CHANGED,))
        if op == consts.OP_REPLACE:
            # A replacement announces its new slot hash right after KeyChanged; a reserve block announces none.
            topics.append((consts.TOPIC_DISCOVER, w.slot_hashes[2]))
    before = dict(run.worlds["A"][0].accounts[account].storage)
    for opening in openings:
        final = opening == w
        call = eth(account, 0, _publish(opening))
        data = update_and_spend(blocks, spend_op(w, account, st, (call,)))
        spec = current_profile() is machine.Profile.SPEC
        result = run.step("A", account, data, "BadState" if spec else ("success" if final else "BadConfig"))
        storage = result.world.accounts[account].storage
        if final and not spec:
            _require(storage[consts.PUBLISHED_SLOT] == marker, "S-29: final bundle marker")
            d = digest.spend_digest(account, CHAIN_A, nonce(st), DEADLINE, digest.calls_hash(Calls((call,))))
            _require(
                [event.topics for event in result.events] == [*topics, (consts.TOPIC_CONFIGURED,), (d,)],
                "S-29: final bundle events",
            )
        else:
            _require(storage == before and not result.events, "S-29: stale bundle rollback")
    return run


def seq_publish() -> list[Run]:
    """S-29 publication through curve spends and configuration changes."""
    replace_key, reserve = consts.OP_REPLACE, consts.OP_INIT_RESERVE
    return [
        _publication_history(3),
        _publication_history(4),
        _publish_in_spend(False),
        _publish_in_spend(True),
        _publish_in_bundle("replace", (replace_key,), 0x1000100000000),
        _publish_in_bundle("replace-reserve", (replace_key, reserve), 0x1000200000001),
        _publish_in_bundle("reserve-reserve", (reserve, reserve), 0x1000200000002),
    ]


SEQUENCES: tuple[Callable[[], list[Run]], ...] = (
    seq_replay_and_skip,
    seq_two_worlds,
    seq_pq,
    seq_modules_and_counters,
    seq_births,
    seq_publish,
)


def sequence_tree(*, profile: machine.Profile) -> dict[str, bytes]:
    """Every sequence file by name under `profile`, in the writer format of interface §10, read back by the reader."""
    tree: dict[str, bytes] = {}
    with generating(profile):
        runs = [run for builder in SEQUENCES for run in builder()]
    for run in runs:
        text = json.dumps(run.document(), indent=2, ensure_ascii=True) + "\n"
        vectors.load_document(text)
        raw = text.encode("ascii")
        if len(raw) > vectors.MAX_FILE_BYTES:
            raise RuntimeError(f"sequence {run.name} holds {len(raw)} bytes")
        tree[f"{run.name}.json"] = raw
    return dict(sorted(tree.items()))


def parse_profile(argv: Sequence[str] | None = None) -> machine.Profile:
    """The mandatory `--profile spec|v04` of the command line."""
    parser = argparse.ArgumentParser(description="Refresh the SLH signature fixture of the machine vectors.")
    parser.add_argument(
        "--profile",
        choices=tuple(PROFILE_CHOICES),
        required=True,
        help="account semantics of the generation: the current or v0.4.0 runtime",
    )
    return PROFILE_CHOICES[parser.parse_args(None if argv is None else list(argv)).profile]


if __name__ == "__main__":
    # Run with python -m scripts.oracle.gen_machine --profile <spec|v04> to refresh the public signature fixture.
    chosen_profile = parse_profile()
    previous_rows = saved_signatures() if SIGNATURE_FIXTURE.exists() else {}
    fixture_rows: dict[str, dict[str, str]] = {pk: rows.copy() for pk, rows in previous_rows.items()}
    signing_times: list[float] = []

    def collect_signature(index: int, d: bytes) -> bytes:
        sk, pk = slh_key(index)
        signed = fixture_rows.setdefault(pk.hex(), {})
        if d.hex() not in signed:
            signature = previous_rows.get(pk.hex(), {}).get(d.hex())
            if signature is None:
                started = perf_counter()
                signature = slh.sign(sk, d).hex()
                signing_times.append(perf_counter() - started)
            signed[d.hex()] = signature
        return bytes.fromhex(signed[d.hex()])

    fixture_signature = collect_signature
    machine_groups(profile=chosen_profile)
    sequence_tree(profile=chosen_profile)
    temporary = SIGNATURE_FIXTURE.with_suffix(".tmp")
    temporary.write_text(json.dumps(fixture_rows, sort_keys=True, indent=2) + "\n")
    temporary.replace(SIGNATURE_FIXTURE)
    print(f"{len(signing_times)} new signatures in {sum(signing_times):.3f}s (profile {chosen_profile.value})")
