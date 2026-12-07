"""Independent encodings and possession proofs for birth and reserve tests."""

from __future__ import annotations

from dataclasses import replace
from functools import lru_cache
from typing import Any

from eth_utils import keccak

from scripts.oracle.tests import support as s
from scripts.oracle.tests import world_support as w

SEED = 0xC20261113
PROOF_LEN = 7889
BIRTH = w.BIRTH_TYPE
BIRTHPQ = "GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)"
CERTKEY = "GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)"
RESERVEKEY = "GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)"
DECODE_ABI = "decodeValidation(uint8,bytes,bytes,bytes32)"


def bits(mask: int) -> tuple[int, ...]:
    """Enumerate positions, including positions carrying repeated values."""
    return tuple(i for i in range(4) if mask & (1 << i))


def mask(ids: tuple[bytes, ...]) -> int:
    """Derive the nonzero-position mask without a tested helper."""
    return sum(1 << i for i, value in enumerate(ids) if value != s.ZERO)


def reserve_mask(old: tuple[bytes, ...], new: tuple[bytes, ...]) -> int:
    """Select strictly empty-to-nonempty positions."""
    return sum(1 << i for i in range(4) if old[i] == s.ZERO and new[i] != s.ZERO)


def new_mask(old: tuple[bytes, ...], new: tuple[bytes, ...]) -> int:
    """Select positions containing a value absent from the entire old vector."""
    return sum(1 << i for i in range(4) if new[i] != s.ZERO and new[i] not in old)


@lru_cache(maxsize=512)
def placeholder(pk: bytes, message: bytes) -> bytes:
    """Construct the retired signature format for rejection tests."""
    return b"".join(keccak(b"glaux.test.pq-proof" + pk + message + s.uint(i, 2)) for i in range(246))[:7856]


def public(index: int) -> bytes:
    """Return a deterministic public key from the possession-proof test bank."""
    return w.PqSigner().public(8 + index)


def ids(pattern: int, bank: int = 0) -> tuple[bytes, ...]:
    """Build a distinct fingerprint at each selected position."""
    return tuple(keccak(public(bank + i)) if pattern & (1 << i) else s.ZERO for i in range(4))


@lru_cache(maxsize=None)
def signing_index(pk: bytes) -> int:
    signer = w.PqSigner()
    for i in range(24):
        if signer.public(i) == pk:
            return i
    raise ValueError("unknown proof key")


def proof(index: int, pk: bytes | None = None, message: bytes | None = None, *, wire_pk: bytes | None = None) -> bytes:
    """Encode either opaque grammar bytes or independently computed proof bytes."""
    pk = public(index) if pk is None else pk
    sig = bytes([index + 1]) * 7856 if message is None else w.PqSigner().sign(signing_index(pk), message)
    return bytes([index]) + (pk if wire_pk is None else wire_pk) + sig


def proofs(pattern: int) -> bytes:
    """Encode the increasing proof list with no transmitted count."""
    return b"".join(proof(i) for i in bits(pattern))


def config(n: int = 3, pattern: int = 0, kinds: tuple[int, ...] | None = None) -> w.Config:
    """Build canonical zero-salt birth preimages from public fixture keys."""
    kinds = (3,) * n if kinds is None else kinds
    return w.Config(tuple(w.Key(kind, i + 1) for i, kind in enumerate(kinds)), s.ZERO, ids(pattern), int(bool(pattern)))


def curve_parts(kinds: tuple[int, ...], ad_len: int = 37, cf_len: int = 0) -> tuple[bytes, ...]:
    """Construct grammar-only birth proofs whose signatures need not authorize anything."""
    return tuple(
        bytes([kind]) + bytes([i + 1]) * (64 if kind < 3 else 20) + s.curve_sig(kind, ad_len, b"a" * cf_len)
        for i, kind in enumerate(kinds)
    )


def grammar_birth(
    n: int = 3,
    pattern: int = 0,
    kinds: tuple[int, ...] | None = None,
    epoch: int | None = None,
    key_ids: tuple[bytes, ...] | None = None,
    salt: bytes = s.ZERO,
    ad_len: int = 37,
    cf_len: int = 0,
) -> bytes:
    """Encode a segment with deliberately opaque signatures and matching slot hashes."""
    kinds = (3,) * n if kinds is None else kinds
    key_ids = ids(pattern) if key_ids is None else key_ids
    epoch = int(bool(mask(key_ids))) if epoch is None else epoch
    parts = curve_parts(kinds, ad_len, cf_len)
    slots = tuple(s.slot(k, p[1:65] if k < 3 else p[1:21]) for k, p in zip(kinds, parts, strict=True))
    head = bytes([n]) + b"".join(slots) + s.uint(epoch, 4) + b"".join(key_ids) + salt
    return head + b"".join(parts) + proofs(mask(key_ids))


def public_for(key_id: bytes) -> bytes:
    """Resolve declared test material; unknown identifiers intentionally cannot prove possession."""
    for i in range(16):
        if keccak(public(i)) == key_id:
            return public(i)
    signer = w.PqSigner()
    for i in range(8):
        if keccak(signer.public(i)) == key_id:
            return signer.public(i)
    return signer.public(0)


def birth(cfg: w.Config, *, account: bytes | None = None) -> bytes:
    """Sign every ordinary slot and every nonzero position over its own birth domain."""
    account = cfg.address if account is None else account
    curve = b""
    for i, key in enumerate(cfg.keys):
        d = w.digest(BIRTH, account, ["bytes32", "uint8", "bytes32"], [cfg.c, i, key.slot_hash])
        curve += bytes([key.kind]) + key.key + key.sign(d, account)
    pq = b""
    for i in bits(mask(cfg.key_ids)):
        pk = public_for(cfg.key_ids[i])
        d = w.digest(BIRTHPQ, account, ["bytes32", "uint8", "bytes32"], [cfg.c, i, cfg.key_ids[i]])
        pq += proof(i, pk, d)
    return cfg.hash_opening() + curve + pq


def entry(cfg: w.Config, account_data: bytes = b"", include_birth: bool = True) -> bytes:
    """Frame a complete birth segment and an uninterpreted forwarding suffix."""
    segment = birth(cfg) if include_birth else b""
    return cfg.c + s.uint(len(segment), 2) + segment + account_data


def reserve_tail(old: tuple[bytes, ...], new: tuple[bytes, ...], epoch: int | None = None) -> bytes:
    """Encode the canonical old opening, new vector and position-derived proof list."""
    epoch = int(bool(mask(old))) if epoch is None else epoch
    return s.uint(epoch, 4) + b"".join(old + new) + proofs(reserve_mask(old, new))


def reserve_update(
    cfg: w.Config,
    new: tuple[bytes, ...],
    *,
    account: bytes | None = None,
    update_nonce: int = 1,
    new_salt: bytes = s.uint(22),
    proof_changes: dict[str, Any] | None = None,
    pair: tuple[int, int] = (0, 1),
) -> tuple[bytes, w.Config]:
    """Build a signed conservative update; override only the proof transcript in negatives."""
    account = cfg.address if account is None else account
    following = replace(cfg, key_ids=new, pq_epoch=cfg.pq_epoch + 1, salt=new_salt)
    d = w.digest(
        w.CONFIG_TYPE,
        account,
        ["uint16", "uint8", "uint8", "bytes32", "bytes32"],
        [update_nonce, 4, 0, following.pq_root, new_salt],
    )
    w.declare_reserve(d, cfg.pq_root, following.pq_epoch, new)
    body = (
        cfg.curve_opening(pair)
        + b"".join(cfg.keys[i].sign(w.vote_digest(account, d, i, cfg.keys[i].slot_hash), account) for i in pair)
        + b"\x04\x00"
        + cfg.pq_root
        + cfg.salt
        + new_salt
        + w.pq_opening(cfg)
        + b"".join(new)
    )
    changes = {} if proof_changes is None else proof_changes
    for i in bits(reserve_mask(cfg.key_ids, new)):
        pk = public_for(new[i])
        dk = w.digest(
            changes.get("family", RESERVEKEY),
            changes.get("account", account),
            ["bytes32", "bytes32", "bytes32", "uint8", "bytes32"],
            [
                changes.get("configDigest", d),
                changes.get("oldRoot", cfg.pq_root),
                changes.get("newRoot", following.pq_root),
                changes.get("index", i),
                changes.get("keyId", new[i]),
            ],
        )
        body += proof(i, pk, dk, wire_pk=changes.get("pk"))
    return body, following


def certificate(
    cfg: w.Config,
    new: tuple[bytes, ...],
    signer: w.PqSigner,
    *,
    account: bytes | None = None,
    mode_pq: bool = False,
    pair: tuple[int, int] = (0, 1),
    proof_changes: dict[str, Any] | None = None,
) -> tuple[bytes, w.Config]:
    """Sign the certificate with the current pair and prove possession of each added key."""
    account = cfg.address if account is None else account
    following = replace(cfg, key_ids=new, pq_epoch=cfg.pq_epoch + 1)
    d = w.digest(w.PQ_CERT_TYPE, account, ["bytes32", "bytes32"], [cfg.pq_root, following.pq_root])
    opening = w.pq_opening(cfg) if mode_pq else cfg.hash_opening()
    key_indices = tuple(signer.key_index(cfg.key_ids[i]) for i in pair)
    raw = opening + b"".join(new) + signer.pair(d, pair, key_indices)
    changes = {} if proof_changes is None else proof_changes
    for i in bits(new_mask(cfg.key_ids, new)):
        pk = signer.public(signer.key_index(new[i]))
        d = w.digest(
            CERTKEY,
            changes.get("account", account),
            ["bytes32", "bytes32", "uint8", "bytes32"],
            [
                changes.get("oldRoot", cfg.pq_root),
                changes.get("newRoot", following.pq_root),
                changes.get("index", i),
                changes.get("keyId", new[i]),
            ],
        )
        raw += proof(i, pk, d, wire_pk=changes.get("pk"))
    return raw, following


def decode(mode: int, call_data: bytes = b"", signature: bytes = b"", message: bytes = s.ZERO) -> bytes:
    """Encode the fixed public decoder ABI using an independent library."""
    return w.abi_call(DECODE_ABI, ["uint8", "bytes", "bytes", "bytes32"], [mode, call_data, signature, message])


def anchored_state(cfg: w.Config, low: int = 0) -> int:
    """Apply withCommitment's high-bit replacement and ROTATED flag independently."""
    return (int.from_bytes(cfg.c, "big") & ~((1 << 64) - 1)) | w.ANCHORED | w.ROTATED | low
