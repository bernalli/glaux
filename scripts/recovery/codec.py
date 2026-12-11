"""Strict compact calldata codec for glaux account operations (Specification §5.6)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace

from . import crypto


class CodecError(ValueError):
    """Raised when compact calldata violates the normative §5.6 grammar."""


@dataclass(frozen=True, slots=True)
class CurveSig:
    """Classical signature payload for kinds 1–4."""

    kind: int
    word0: bytes
    word1: bytes
    authenticator_data: bytes = b""
    client_data_fields: bytes = b""

    def __post_init__(self) -> None:
        crypto.require_uint("kind", self.kind, 8)
        if self.kind not in crypto.VALID_KINDS:
            raise CodecError(f"unsupported signature kind {self.kind}")
        crypto.require_bytes("word0", self.word0, crypto.WORD_LEN)
        crypto.require_bytes("word1", self.word1, crypto.WORD_LEN)
        crypto.require_bytes("authenticator_data", self.authenticator_data)
        crypto.require_bytes("client_data_fields", self.client_data_fields)
        if self.kind == crypto.KIND_P256_WEBAUTHN:
            if not crypto.MIN_AD_LEN <= len(self.authenticator_data) <= crypto.MAX_AD_LEN:
                raise CodecError("authenticator_data length out of [37, 255]")
            if len(self.client_data_fields) > crypto.MAX_CF_LEN:
                raise CodecError("client_data_fields exceeds 1966 bytes")
        elif self.authenticator_data or self.client_data_fields:
            raise CodecError("non-WebAuthn signature cannot carry WebAuthn fields")


@dataclass(frozen=True, slots=True)
class CurveOpening:
    """Opened two-of-n classical slot header and commitment verification envelope."""

    n: int
    i0: int
    i1: int
    kind0: int
    key0: bytes
    kind1: int
    key1: bytes
    slot_hashes: tuple[bytes, ...]
    x: bytes
    c: bytes

    def __post_init__(self) -> None:
        crypto.require_uint("n", self.n, 8)
        crypto.require_uint("i0", self.i0, 8)
        crypto.require_uint("i1", self.i1, 8)
        if self.n not in (3, 4) or not (0 <= self.i0 < self.i1 < self.n):
            raise CodecError("invalid curve opening indices")
        crypto.require_bytes("key0", self.key0, crypto.key_length(self.kind0))
        crypto.require_bytes("key1", self.key1, crypto.key_length(self.kind1))
        if len(self.slot_hashes) != self.n:
            raise CodecError("slot_hashes length mismatch")
        for item in self.slot_hashes:
            crypto.require_bytes("slot_hash", item, crypto.WORD_LEN)
        crypto.require_bytes("x", self.x, crypto.WORD_LEN)
        crypto.require_bytes("c", self.c, crypto.WORD_LEN)


@dataclass(frozen=True, slots=True)
class HashOpening:
    """Full commitment opening carrying slot hashes, PQ vector, epoch, and salt."""

    n: int
    slot_hashes: tuple[bytes, ...]
    pq_epoch: int
    key_ids: tuple[bytes, ...]
    salt: bytes
    pq_root: bytes
    x: bytes
    c: bytes


@dataclass(frozen=True, slots=True)
class PqOpening:
    """Post-quantum reserve opening (`pqEpoch || keyId[0..3]`)."""

    pq_epoch: int
    key_ids: tuple[bytes, ...]
    pq_root: bytes


@dataclass(frozen=True, slots=True)
class PqSig:
    """One SLH-DSA signature leg (`index(1) || pk(32) || sig(7856)`)."""

    index: int
    pk: bytes
    sig: bytes

    def __post_init__(self) -> None:
        crypto.require_uint("index", self.index, 8)
        if self.index >= crypto.PQ_SLOTS:
            raise CodecError(f"PqSig index out of range: {self.index}")
        crypto.require_bytes("pk", self.pk, crypto.SLH_PK_LEN)
        crypto.require_bytes("sig", self.sig, crypto.SLH_SIG_LEN)


@dataclass(frozen=True, slots=True)
class BirthCurveProof:
    """Classical key material, computed slot hash, and creation proof."""

    kind: int
    key: bytes
    slot_hash: bytes
    sig: CurveSig


@dataclass(frozen=True, slots=True)
class BirthSegment:
    """Atomic creation payload for a classical or native PQ account."""

    opening: HashOpening
    curve_proofs: tuple[BirthCurveProof, ...]
    pq_proofs: tuple[PqSig, ...]
    module_config: crypto.ModuleConfig = crypto.ModuleConfig()


@dataclass(frozen=True, slots=True)
class UpdateBlock:
    """One chain-agnostic classical configuration update block."""

    opening: CurveOpening
    sig0: CurveSig
    sig1: CurveSig
    op: int
    index: int
    pq_root: bytes
    old_salt: bytes
    new_salt: bytes
    new_kind: int = 0
    new_key: bytes = b""
    possession_sig: CurveSig | None = None
    new_key_ids: tuple[bytes, ...] = ()
    old_pq_opening: PqOpening | None = None
    reserve_proofs: tuple[PqSig, ...] = ()
    module_config: crypto.ModuleConfig = crypto.ModuleConfig()


@dataclass(frozen=True, slots=True)
class PqPair:
    """Two SLH-DSA legs over one digest (`PqSig || PqSig`). Their order and keys are authentication rules."""

    a: PqSig
    b: PqSig


@dataclass(frozen=True, slots=True)
class PqCertificate:
    """One reserve certificate: `CertOpening || newKeyId[4] || PqPair || NewKeyProofs` (Specification §7.7).

    `opening` is a `HashOpening` inside a `glaux.pqCert` sent with MODE_PQ clear, and a `PqOpening` otherwise,
    `glaux.migra` included. `proofs` holds one possession proof per fingerprint the certificate adds
    (`crypto.new_key_mask`), in increasing position. The pair signs `GlauxPqCert(oldPqRoot, newPqRoot)` and each
    proof `GlauxPqCertKey(oldPqRoot, newPqRoot, index, keyId)`: nothing signs the opening, which is transport.
    """

    opening: HashOpening | PqOpening
    new_key_ids: tuple[bytes, ...]
    pair: PqPair
    proofs: tuple[PqSig, ...]


@dataclass(frozen=True, slots=True)
class PqCertPayload:
    """Decoded `glaux.pqCert` body (`k(1) || PqCertificate × k`, `k` in [1, 4]); one opening type throughout."""

    certificates: tuple[PqCertificate, ...]


@dataclass(frozen=True, slots=True)
class MigraPayload:
    """Decoded `glaux.migra` body (Specification §7.8).

    The certificates open the reserve. The final pair signs its root, the module, its code hash and initial policy.
    """

    certificates: tuple[PqCertificate, ...]
    opening: PqOpening
    module: bytes
    module_code_hash: bytes
    pair: PqPair
    init_policy_hash: bytes | None = crypto.ZERO_WORD


@dataclass(frozen=True, slots=True)
class EntryPayload:
    """Full `GlauxEntry` payload (`c(32) || birthLen(2) || BirthSegment? || accountCalldata`)."""

    c: bytes
    birth: BirthSegment | None
    account_calldata: bytes


@dataclass(frozen=True, slots=True)
class SpendPayload:
    """Decoded `glaux.spend` body."""

    valid_until: int
    opening: CurveOpening
    sig0: CurveSig
    sig1: CurveSig
    calls: tuple[crypto.CallSpec, ...]


@dataclass(frozen=True, slots=True)
class UpdateAndSpendPayload:
    """Decoded `glaux.updateAndSpend` body."""

    updates: tuple[UpdateBlock, ...]
    spend: SpendPayload


@dataclass(frozen=True, slots=True)
class UserOpSignature:
    """Decoded ERC-4337 `userOp.signature` (`validUntil(5) || CurveOpening || CurveSig || CurveSig || BirthSegment?`).

    The trailing `BirthSegment` is the one `validateUserOp` passes to `glaux.initialize` on an untouched account.
    """

    valid_until: int
    opening: CurveOpening
    sig0: CurveSig
    sig1: CurveSig
    birth: BirthSegment | None = None


@dataclass(frozen=True, slots=True)
class Execute4337Payload:
    """Decoded `glaux.execute4337WithCallGas` body (`expectedConfig(32) || expectedUpdateNonce(2) || Calls`)."""

    expected_config: bytes
    expected_update_nonce: int
    calls: tuple[crypto.CallSpec, ...]


class _Cursor:
    """Bounds-checked forward byte reader raising `CodecError` on truncation."""

    def __init__(self, data: bytes, pos: int = 0) -> None:
        crypto.require_bytes("data", data)
        crypto.require_uint("offset", pos, 64)
        if pos > len(data):
            raise CodecError("offset beyond end of buffer")
        self.data = data
        self.pos = pos

    def take(self, size: int, field: str) -> bytes:
        if size < 0 or self.pos + size > len(self.data):
            raise CodecError(f"truncated field {field}")
        chunk = self.data[self.pos : self.pos + size]
        self.pos += size
        return chunk

    def uint(self, size: int, field: str) -> int:
        return int.from_bytes(self.take(size, field), "big")


def _encode_uint(value: int, width: int, field: str) -> bytes:
    crypto.require_uint(field, value, width * 8)
    return value.to_bytes(width, "big")


def _read_kind(cur: _Cursor, field: str) -> int:
    kind = cur.uint(1, field)
    if kind not in crypto.VALID_KINDS:
        raise CodecError(f"invalid kind {kind} in {field}")
    return kind


def _read_pq_vector(cur: _Cursor) -> tuple[int, tuple[bytes, ...]]:
    pq_epoch = cur.uint(4, "pqEpoch")
    key_ids = tuple(cur.take(crypto.WORD_LEN, f"keyId{idx}") for idx in range(crypto.PQ_SLOTS))
    all_zero = all(word == crypto.ZERO_WORD for word in key_ids)
    if all_zero != (pq_epoch == 0):
        raise CodecError("pqEpoch zero state disagrees with keyIds vector")
    return pq_epoch, key_ids


def _read_pq_proofs(cur: _Cursor, mask: int) -> tuple[PqSig, ...]:
    proofs: list[PqSig] = []
    for position in range(crypto.PQ_SLOTS):
        if mask & (1 << position):
            sig = parse_pq_sig_cursor(cur)
            if sig.index != position:
                raise CodecError(f"expected PQ proof for index {position}, got {sig.index}")
            proofs.append(sig)
    return tuple(proofs)


def _reserve_mask(old_ids: Sequence[bytes], new_ids: Sequence[bytes]) -> int:
    mask = 0
    for idx, (old_id, new_id) in enumerate(zip(old_ids, new_ids, strict=True)):
        if old_id == crypto.ZERO_WORD and new_id != crypto.ZERO_WORD:
            mask |= 1 << idx
    return mask


def parse_pq_sig_cursor(cur: _Cursor) -> PqSig:
    """Parse one 7,889-byte `PqSig` from `cur`."""
    index = cur.uint(1, "pq.index")
    if index >= crypto.PQ_SLOTS:
        raise CodecError(f"PqSig index out of range: {index}")
    pk = cur.take(crypto.SLH_PK_LEN, "pq.pk")
    sig = cur.take(crypto.SLH_SIG_LEN, "pq.sig")
    return PqSig(index=index, pk=pk, sig=sig)


def parse_pq_sig(data: bytes, offset: int = 0) -> tuple[PqSig, int]:
    """Parse one `PqSig` at `offset`."""
    cur = _Cursor(data, offset)
    return parse_pq_sig_cursor(cur), cur.pos


def encode_pq_sig(sig: PqSig) -> bytes:
    """Encode a `PqSig`."""
    if type(sig) is not PqSig:
        raise TypeError(f"expected PqSig, got {type(sig).__name__}")
    return _encode_uint(sig.index, 1, "index") + sig.pk + sig.sig


def _read_curve_sig(cur: _Cursor, kind: int) -> CurveSig:
    if kind not in crypto.VALID_KINDS:
        raise CodecError(f"invalid signature kind {kind}")
    auth_data = b""
    client_fields = b""
    if kind == crypto.KIND_P256_WEBAUTHN:
        ad_len = cur.uint(1, "adLen")
        if not crypto.MIN_AD_LEN <= ad_len <= crypto.MAX_AD_LEN:
            raise CodecError(f"adLen {ad_len} out of bounds")
        auth_data = cur.take(ad_len, "authenticatorData")
        cf_len = cur.uint(2, "cfLen")
        if cf_len > crypto.MAX_CF_LEN:
            raise CodecError(f"cfLen {cf_len} out of bounds")
        client_fields = cur.take(cf_len, "clientDataFields")
    word0 = cur.take(crypto.WORD_LEN, "word0")
    word1 = cur.take(crypto.WORD_LEN, "word1")
    return CurveSig(
        kind=kind,
        word0=word0,
        word1=word1,
        authenticator_data=auth_data,
        client_data_fields=client_fields,
    )


def parse_curve_sig(data: bytes, offset: int, kind: int) -> tuple[CurveSig, int]:
    """Parse a `CurveSig(kind)` starting at `offset`."""
    crypto.require_uint("kind", kind, 8)
    cur = _Cursor(data, offset)
    return _read_curve_sig(cur, kind), cur.pos


def encode_curve_sig(sig: CurveSig) -> bytes:
    """Encode a `CurveSig`."""
    if type(sig) is not CurveSig:
        raise TypeError(f"expected CurveSig, got {type(sig).__name__}")
    if sig.kind == crypto.KIND_P256_WEBAUTHN:
        prefix = (
            _encode_uint(len(sig.authenticator_data), 1, "adLen")
            + sig.authenticator_data
            + _encode_uint(len(sig.client_data_fields), 2, "cfLen")
            + sig.client_data_fields
        )
    else:
        prefix = b""
    return prefix + sig.word0 + sig.word1


def _encode_curve_sig_as(sig: object, kind: int, field: str) -> bytes:
    """Encode `sig` only when its kind is the slot kind the parser will use to read it back."""
    if type(sig) is not CurveSig:
        raise TypeError(f"{field} must be CurveSig, got {type(sig).__name__}")
    if sig.kind != kind:
        raise ValueError(f"{field} kind {sig.kind} disagrees with slot kind {kind}")
    return encode_curve_sig(sig)


def _read_curve_opening(cur: _Cursor) -> CurveOpening:
    hdr = cur.uint(1, "hdr")
    if hdr >> 5:
        raise CodecError("reserved hdr bits must be zero")
    i0 = hdr & 0x03
    i1 = (hdr >> 2) & 0x03
    n = 4 if (hdr & 0x10) else 3
    if not (i0 < i1 < n):
        raise CodecError(f"invalid hdr indices i0={i0}, i1={i1}, n={n}")
    revealed: list[tuple[int, bytes]] = []
    slot_hashes: list[bytes] = []
    for pos in range(n):
        if pos in (i0, i1):
            kind = _read_kind(cur, f"slot{pos}.kind")
            key = cur.take(crypto.key_length(kind), f"slot{pos}.key")
            revealed.append((kind, key))
            slot_hashes.append(crypto.slot_hash(kind, key))
        else:
            slot_hashes.append(cur.take(crypto.WORD_LEN, f"slot{pos}.hash"))
    x = cur.take(crypto.WORD_LEN, "X")
    c = crypto.config_commitment(n, slot_hashes, x)
    (kind0, key0), (kind1, key1) = revealed
    return CurveOpening(
        n=n,
        i0=i0,
        i1=i1,
        kind0=kind0,
        key0=key0,
        kind1=kind1,
        key1=key1,
        slot_hashes=tuple(slot_hashes),
        x=x,
        c=c,
    )


def parse_curve_opening(data: bytes, offset: int = 0) -> tuple[CurveOpening, int]:
    """Parse a `CurveOpening` starting at `offset`."""
    cur = _Cursor(data, offset)
    return _read_curve_opening(cur), cur.pos


def encode_curve_opening(opening: CurveOpening) -> bytes:
    """Encode a `CurveOpening` deterministically."""
    if type(opening) is not CurveOpening:
        raise TypeError(f"expected CurveOpening, got {type(opening).__name__}")
    hdr = opening.i0 | (opening.i1 << 2) | (0x10 if opening.n == 4 else 0)
    parts = [bytes([hdr])]
    for pos in range(opening.n):
        if pos == opening.i0:
            if crypto.slot_hash(opening.kind0, opening.key0) != opening.slot_hashes[pos]:
                raise ValueError("slot_hashes[i0] disagrees with key0")
            parts.append(bytes([opening.kind0]) + opening.key0)
        elif pos == opening.i1:
            if crypto.slot_hash(opening.kind1, opening.key1) != opening.slot_hashes[pos]:
                raise ValueError("slot_hashes[i1] disagrees with key1")
            parts.append(bytes([opening.kind1]) + opening.key1)
        else:
            parts.append(opening.slot_hashes[pos])
    if crypto.config_commitment(opening.n, opening.slot_hashes, opening.x) != opening.c:
        raise ValueError("CurveOpening commitment disagrees with fields")
    parts.append(opening.x)
    return b"".join(parts)


def _read_calls(cur: _Cursor) -> tuple[crypto.CallSpec, ...]:
    count = cur.uint(1, "calls.count")
    items: list[crypto.CallSpec] = []
    for idx in range(count):
        to = cur.take(crypto.ADDRESS_LEN, f"call{idx}.to")
        vlen = cur.uint(1, f"call{idx}.vlen")
        if vlen > 32:
            raise CodecError(f"call{idx}.vlen {vlen} > 32")
        raw_val = cur.take(vlen, f"call{idx}.value")
        if vlen and raw_val[0] == 0:
            raise CodecError(f"call{idx}.value has leading zero")
        min_call_gas = cur.uint(4, f"call{idx}.minCallGas")
        if min_call_gas == 0:
            raise CodecError(f"call{idx}.minCallGas must be non-zero")
        dlen = cur.uint(3, f"call{idx}.dlen")
        data = cur.take(dlen, f"call{idx}.data")
        items.append(crypto.CallSpec(to=to, value=int.from_bytes(raw_val, "big"), min_call_gas=min_call_gas, data=data))
    return tuple(items)


def parse_calls(data: bytes, offset: int = 0) -> tuple[tuple[crypto.CallSpec, ...], int]:
    """Parse `Calls` starting at `offset`."""
    cur = _Cursor(data, offset)
    return _read_calls(cur), cur.pos


def encode_calls(calls: Sequence[crypto.CallSpec]) -> bytes:
    """Encode `Calls` canonically."""
    if len(calls) > 255:
        raise ValueError("at most 255 calls allowed")
    parts = [bytes([len(calls)])]
    for item in calls:
        if type(item) is not crypto.CallSpec:
            raise TypeError(f"expected CallSpec, got {type(item).__name__}")
        val_bytes = b"" if item.value == 0 else item.value.to_bytes((item.value.bit_length() + 7) // 8, "big")
        if len(item.data) >= (1 << 24):
            raise ValueError("call data exceeds 2^24 - 1 bytes")
        parts.append(
            item.to
            + bytes([len(val_bytes)])
            + val_bytes
            + item.min_call_gas.to_bytes(4, "big")
            + len(item.data).to_bytes(3, "big")
            + item.data
        )
    return b"".join(parts)


def _read_hash_opening(cur: _Cursor) -> HashOpening:
    n = cur.uint(1, "n")
    if n not in (3, 4):
        raise CodecError(f"invalid n={n}")
    slot_hashes = tuple(cur.take(crypto.WORD_LEN, f"slotHash{idx}") for idx in range(n))
    pq_epoch, key_ids = _read_pq_vector(cur)
    salt = cur.take(crypto.WORD_LEN, "salt")
    root = crypto.pq_root(pq_epoch, key_ids)
    x = crypto.x_hash(root, salt)
    c = crypto.config_commitment(n, slot_hashes, x)
    return HashOpening(
        n=n, slot_hashes=slot_hashes, pq_epoch=pq_epoch, key_ids=key_ids, salt=salt, pq_root=root, x=x, c=c
    )


def parse_hash_opening(data: bytes, offset: int = 0) -> tuple[HashOpening, int]:
    """Parse a `HashOpening` starting at `offset`."""
    cur = _Cursor(data, offset)
    return _read_hash_opening(cur), cur.pos


def encode_hash_opening(opening: HashOpening) -> bytes:
    """Encode a `HashOpening` canonically."""
    if type(opening) is not HashOpening:
        raise TypeError(f"expected HashOpening, got {type(opening).__name__}")
    if opening.n not in (3, 4) or len(opening.slot_hashes) != opening.n:
        raise ValueError("invalid HashOpening slot count")
    if len(opening.key_ids) != crypto.PQ_SLOTS:
        raise ValueError("HashOpening must carry 4 PQ key_ids")
    all_zero = all(word == crypto.ZERO_WORD for word in opening.key_ids)
    if all_zero != (opening.pq_epoch == 0):
        raise ValueError("HashOpening pq_epoch disagrees with key_ids")
    root = crypto.pq_root(opening.pq_epoch, opening.key_ids)
    x = crypto.x_hash(root, opening.salt)
    c = crypto.config_commitment(opening.n, opening.slot_hashes, x)
    if (root, x, c) != (opening.pq_root, opening.x, opening.c):
        raise ValueError("HashOpening derived hashes disagree with fields")
    return (
        bytes([opening.n])
        + b"".join(opening.slot_hashes)
        + _encode_uint(opening.pq_epoch, 4, "pq_epoch")
        + b"".join(opening.key_ids)
        + opening.salt
    )


def _read_pq_opening(cur: _Cursor) -> PqOpening:
    pq_epoch, key_ids = _read_pq_vector(cur)
    return PqOpening(pq_epoch=pq_epoch, key_ids=key_ids, pq_root=crypto.pq_root(pq_epoch, key_ids))


def parse_pq_opening(data: bytes, offset: int = 0) -> tuple[PqOpening, int]:
    """Parse a 132-byte `PqOpening` starting at `offset`."""
    cur = _Cursor(data, offset)
    return _read_pq_opening(cur), cur.pos


def encode_pq_opening(opening: PqOpening) -> bytes:
    """Encode a `PqOpening`."""
    if type(opening) is not PqOpening:
        raise TypeError(f"expected PqOpening, got {type(opening).__name__}")
    if len(opening.key_ids) != crypto.PQ_SLOTS:
        raise ValueError("PqOpening must carry 4 key_ids")
    all_zero = all(word == crypto.ZERO_WORD for word in opening.key_ids)
    if all_zero != (opening.pq_epoch == 0):
        raise ValueError("PqOpening pq_epoch disagrees with key_ids")
    if crypto.pq_root(opening.pq_epoch, opening.key_ids) != opening.pq_root:
        raise ValueError("PqOpening pq_root disagrees with fields")
    return _encode_uint(opening.pq_epoch, 4, "pq_epoch") + b"".join(opening.key_ids)


def _read_pq_pair(cur: _Cursor) -> PqPair:
    a = parse_pq_sig_cursor(cur)
    b = parse_pq_sig_cursor(cur)
    return PqPair(a=a, b=b)


def parse_pq_pair(data: bytes, offset: int = 0) -> tuple[PqPair, int]:
    """Parse a 15,778-byte `PqPair` starting at `offset`."""
    cur = _Cursor(data, offset)
    return _read_pq_pair(cur), cur.pos


def encode_pq_pair(pair: PqPair) -> bytes:
    """Encode a `PqPair`."""
    if type(pair) is not PqPair:
        raise TypeError(f"expected PqPair, got {type(pair).__name__}")
    return encode_pq_sig(pair.a) + encode_pq_sig(pair.b)


def _read_pq_certificate(cur: _Cursor, *, hash_opening: bool) -> PqCertificate:
    opening: HashOpening | PqOpening = _read_hash_opening(cur) if hash_opening else _read_pq_opening(cur)
    new_key_ids = tuple(cur.take(crypto.WORD_LEN, f"newKeyId{idx}") for idx in range(crypto.PQ_SLOTS))
    pair = _read_pq_pair(cur)
    proofs = _read_pq_proofs(cur, crypto.new_key_mask(opening.key_ids, new_key_ids))
    return PqCertificate(opening=opening, new_key_ids=new_key_ids, pair=pair, proofs=proofs)


def parse_pq_certificate(data: bytes, offset: int = 0, *, hash_opening: bool) -> tuple[PqCertificate, int]:
    """Parse one `PqCertificate` at `offset`; `hash_opening` selects a `HashOpening` or a `PqOpening` in front."""
    if type(hash_opening) is not bool:
        raise TypeError(f"hash_opening must be bool, not {type(hash_opening).__name__}")
    cur = _Cursor(data, offset)
    return _read_pq_certificate(cur, hash_opening=hash_opening), cur.pos


def encode_pq_certificate(cert: PqCertificate) -> bytes:
    """Encode a `PqCertificate` with the opening its own type selects."""
    if type(cert) is not PqCertificate:
        raise TypeError(f"expected PqCertificate, got {type(cert).__name__}")
    if type(cert.opening) is HashOpening:
        head = encode_hash_opening(cert.opening)
    elif type(cert.opening) is PqOpening:
        head = encode_pq_opening(cert.opening)
    else:
        raise TypeError(f"certificate opening must be HashOpening or PqOpening, got {type(cert.opening).__name__}")
    if type(cert.new_key_ids) is not tuple or len(cert.new_key_ids) != crypto.PQ_SLOTS:
        raise ValueError(f"certificate must carry a tuple of {crypto.PQ_SLOTS} new_key_ids")
    for idx, word in enumerate(cert.new_key_ids):
        crypto.require_bytes(f"new_key_ids[{idx}]", word, crypto.WORD_LEN)
    mask = crypto.new_key_mask(cert.opening.key_ids, cert.new_key_ids)
    expected_positions = [pos for pos in range(crypto.PQ_SLOTS) if mask & (1 << pos)]
    if type(cert.proofs) is not tuple or [getattr(p, "index", None) for p in cert.proofs] != expected_positions:
        raise ValueError("certificate proofs disagree with the fingerprints it adds")
    return (
        head
        + b"".join(cert.new_key_ids)
        + encode_pq_pair(cert.pair)
        + b"".join(encode_pq_sig(proof) for proof in cert.proofs)
    )


def certificate_pq_form(cert: PqCertificate) -> PqCertificate:
    """Return `cert` under the `PqOpening` of its old reserve: the chain-neutral form a descriptor stores.

    The signatures bind the account and the two roots alone, so dropping the slots and the salt of a `HashOpening`
    loses nothing a replay needs: they are those of the state the certificate is applied to.
    """
    if type(cert) is not PqCertificate:
        raise TypeError(f"expected PqCertificate, got {type(cert).__name__}")
    opening = cert.opening
    pq_opening = PqOpening(pq_epoch=opening.pq_epoch, key_ids=opening.key_ids, pq_root=opening.pq_root)
    return PqCertificate(opening=pq_opening, new_key_ids=cert.new_key_ids, pair=cert.pair, proofs=cert.proofs)


def rebuild_certificate_opening(cert: PqCertificate, opening: HashOpening | PqOpening) -> PqCertificate:
    """Replace the transport opening of `cert` with `opening`, which must open the same old reserve."""
    if type(cert) is not PqCertificate:
        raise TypeError(f"expected PqCertificate, got {type(cert).__name__}")
    if type(opening) not in (HashOpening, PqOpening):
        raise TypeError(f"opening must be HashOpening or PqOpening, got {type(opening).__name__}")
    if (opening.pq_epoch, opening.key_ids, opening.pq_root) != (
        cert.opening.pq_epoch,
        cert.opening.key_ids,
        cert.opening.pq_root,
    ):
        raise CodecError("a rebuilt certificate opening must open the same reserve")
    return PqCertificate(opening=opening, new_key_ids=cert.new_key_ids, pair=cert.pair, proofs=cert.proofs)


def _read_module(cur: _Cursor) -> crypto.ModuleConfig:
    try:
        return crypto.ModuleConfig(
            cur.take(20, "module"), cur.take(32, "moduleCodeHash"), cur.take(32, "initPolicyHash")
        )
    except ValueError as exc:
        raise CodecError(str(exc)) from exc


def _pq_birth_opening(vector: PqOpening, salt: bytes, config: crypto.ModuleConfig) -> HashOpening:
    active = [key for key in vector.key_ids if key != crypto.ZERO_WORD]
    if vector.pq_epoch != 1 or salt != crypto.ZERO_WORD or len(active) < 2 or len(active) != len(set(active)):
        raise CodecError("PQ-only birth requires epoch 1, zero salt, and at least two distinct fingerprints")
    x = crypto.x_hash(vector.pq_root, salt)
    return HashOpening(0, (), 1, vector.key_ids, salt, vector.pq_root, x, crypto.pq_birth_commitment(config, x))


def _read_birth_segment(cur: _Cursor) -> BirthSegment:
    config = crypto.ModuleConfig()
    if cur.data[cur.pos : cur.pos + 1] == b"\x00":
        cur.pos += 1
        vector = _read_pq_opening(cur)
        salt = cur.take(32, "salt")
        config = _read_module(cur)
        opening = _pq_birth_opening(vector, salt, config)
    else:
        opening = _read_hash_opening(cur)
    curve_proofs: list[BirthCurveProof] = []
    for idx in range(opening.n):
        kind = _read_kind(cur, f"birth{idx}.kind")
        key = cur.take(crypto.key_length(kind), f"birth{idx}.key")
        sig = _read_curve_sig(cur, kind)
        curve_proofs.append(BirthCurveProof(kind=kind, key=key, slot_hash=crypto.slot_hash(kind, key), sig=sig))
    pq_mask = sum(1 << idx for idx, word in enumerate(opening.key_ids) if word != crypto.ZERO_WORD)
    pq_proofs = _read_pq_proofs(cur, pq_mask)
    return BirthSegment(opening=opening, curve_proofs=tuple(curve_proofs), pq_proofs=pq_proofs, module_config=config)


def parse_birth_segment(data: bytes, offset: int = 0) -> tuple[BirthSegment, int]:
    """Parse a `BirthSegment` starting at `offset`."""
    cur = _Cursor(data, offset)
    return _read_birth_segment(cur), cur.pos


def encode_birth_segment(segment: BirthSegment) -> bytes:
    """Encode a `BirthSegment` canonically."""
    if type(segment) is not BirthSegment:
        raise TypeError(f"expected BirthSegment, got {type(segment).__name__}")
    if len(segment.curve_proofs) != segment.opening.n:
        raise ValueError("curve_proofs count disagrees with opening.n")
    opening = segment.opening
    if opening.n == 0:
        vector = PqOpening(opening.pq_epoch, opening.key_ids, opening.pq_root)
        if _pq_birth_opening(vector, opening.salt, segment.module_config) != opening:
            raise ValueError("PQ-only birth opening disagrees with derived fields")
        parts = [b"\x00" + encode_pq_opening(vector) + opening.salt + segment.module_config.packed]
    else:
        if segment.module_config != crypto.ModuleConfig():
            raise ValueError("classical birth cannot set a module")
        parts = [encode_hash_opening(opening)]
    for proof in segment.curve_proofs:
        if type(proof) is not BirthCurveProof:
            raise TypeError(f"expected BirthCurveProof, got {type(proof).__name__}")
        if crypto.slot_hash(proof.kind, proof.key) != proof.slot_hash:
            raise ValueError("BirthCurveProof slot_hash disagrees with key")
        parts.append(bytes([proof.kind]) + proof.key + _encode_curve_sig_as(proof.sig, proof.kind, "birth sig"))
    expected_positions = [idx for idx, word in enumerate(segment.opening.key_ids) if word != crypto.ZERO_WORD]
    if [proof.index for proof in segment.pq_proofs] != expected_positions:
        raise ValueError("pq_proofs indices disagree with non-zero key_ids")
    for proof in segment.pq_proofs:
        parts.append(encode_pq_sig(proof))
    return b"".join(parts)


def parse_entry_payload(data: bytes) -> EntryPayload:
    """Parse a full `GlauxEntry` payload."""
    cur = _Cursor(data, 0)
    c = cur.take(crypto.WORD_LEN, "c")
    birth_len = cur.uint(2, "birthLen")
    if cur.pos + birth_len > len(data):
        raise CodecError("birthLen exceeds calldata length")
    birth: BirthSegment | None = None
    if birth_len:
        segment_end = cur.pos + birth_len
        inner = _Cursor(data[:segment_end], cur.pos)
        birth = _read_birth_segment(inner)
        if inner.pos != segment_end:
            raise CodecError("unconsumed trailing bytes inside BirthSegment")
        cur.pos = segment_end
    return EntryPayload(c=c, birth=birth, account_calldata=data[cur.pos :])


def encode_entry_payload(payload: EntryPayload) -> bytes:
    """Encode a full `GlauxEntry` payload."""
    if type(payload) is not EntryPayload:
        raise TypeError(f"expected EntryPayload, got {type(payload).__name__}")
    crypto.require_bytes("c", payload.c, crypto.WORD_LEN)
    crypto.require_bytes("account_calldata", payload.account_calldata)
    birth_bytes = b"" if payload.birth is None else encode_birth_segment(payload.birth)
    if len(birth_bytes) >= (1 << 16):
        raise ValueError("BirthSegment exceeds uint16 birthLen")
    return payload.c + len(birth_bytes).to_bytes(2, "big") + birth_bytes + payload.account_calldata


def _read_update_block(cur: _Cursor, *, allow_module: bool = True) -> UpdateBlock:
    opening = _read_curve_opening(cur)
    sig0 = _read_curve_sig(cur, opening.kind0)
    sig1 = _read_curve_sig(cur, opening.kind1)
    op = cur.uint(1, "op")
    if op not in crypto.VALID_OPS:
        raise CodecError(f"invalid op {op}")
    index = cur.uint(1, "index")
    if op == crypto.OP_SET_MODULE and not allow_module:
        raise CodecError("SET_MODULE requires standalone config")
    if op in (crypto.OP_INIT_RESERVE, crypto.OP_SET_MODULE) and index != 0:
        raise CodecError(f"{crypto.OP_NAMES[op]} requires index 0, got {index}")
    pq_root_word = cur.take(crypto.WORD_LEN, "pqRoot")
    old_salt = cur.take(crypto.WORD_LEN, "oldSalt")
    new_salt = cur.take(crypto.WORD_LEN, "newSalt")

    new_kind = 0
    new_key = b""
    possession_sig: CurveSig | None = None
    new_key_ids: tuple[bytes, ...] = ()
    old_pq_opening: PqOpening | None = None
    reserve_proofs: tuple[PqSig, ...] = ()

    config = crypto.ModuleConfig()
    if op == crypto.OP_SET_MODULE:
        config = _read_module(cur)
    elif op in (crypto.OP_REPLACE, crypto.OP_ADD):
        new_kind = _read_kind(cur, "newKind")
        new_key = cur.take(crypto.key_length(new_kind), "newKey")
        possession_sig = _read_curve_sig(cur, new_kind)
    elif op == crypto.OP_INIT_RESERVE:
        old_pq_opening = _read_pq_opening(cur)
        new_key_ids = tuple(cur.take(crypto.WORD_LEN, f"newKeyId{idx}") for idx in range(crypto.PQ_SLOTS))
        mask = _reserve_mask(old_pq_opening.key_ids, new_key_ids)
        reserve_proofs = _read_pq_proofs(cur, mask)

    return UpdateBlock(
        opening=opening,
        sig0=sig0,
        sig1=sig1,
        op=op,
        index=index,
        pq_root=pq_root_word,
        old_salt=old_salt,
        new_salt=new_salt,
        new_kind=new_kind,
        new_key=new_key,
        possession_sig=possession_sig,
        new_key_ids=new_key_ids,
        old_pq_opening=old_pq_opening,
        reserve_proofs=reserve_proofs,
        module_config=config,
    )


def parse_update_block(data: bytes, offset: int = 0) -> tuple[UpdateBlock, int]:
    """Parse one `UpdateBlock` starting at `offset`."""
    cur = _Cursor(data, offset)
    return _read_update_block(cur), cur.pos


def encode_update_block(block: UpdateBlock) -> bytes:
    """Encode an `UpdateBlock` canonically."""
    if type(block) is not UpdateBlock:
        raise TypeError(f"expected UpdateBlock, got {type(block).__name__}")
    if block.op not in crypto.VALID_OPS:
        raise ValueError(f"invalid op {block.op}")
    if block.op in (crypto.OP_INIT_RESERVE, crypto.OP_SET_MODULE) and block.index != 0:
        raise ValueError(f"{crypto.OP_NAMES[block.op]} requires index 0")
    if block.op != crypto.OP_SET_MODULE and block.module_config != crypto.ModuleConfig():
        raise ValueError("only SET_MODULE carries a module")
    crypto.require_uint("index", block.index, 8)
    crypto.require_bytes("pq_root", block.pq_root, crypto.WORD_LEN)
    crypto.require_bytes("old_salt", block.old_salt, crypto.WORD_LEN)
    crypto.require_bytes("new_salt", block.new_salt, crypto.WORD_LEN)

    parts = [
        encode_curve_opening(block.opening),
        _encode_curve_sig_as(block.sig0, block.opening.kind0, "sig0"),
        _encode_curve_sig_as(block.sig1, block.opening.kind1, "sig1"),
        bytes([block.op, block.index]),
        block.pq_root,
        block.old_salt,
        block.new_salt,
    ]
    if block.op in (crypto.OP_REPLACE, crypto.OP_ADD):
        if block.possession_sig is None or block.possession_sig.kind != block.new_kind:
            raise ValueError("REPLACE/ADD requires matching possession_sig")
        crypto.require_bytes("new_key", block.new_key, crypto.key_length(block.new_kind))
        if block.new_key_ids or block.old_pq_opening is not None or block.reserve_proofs:
            raise ValueError("REPLACE/ADD cannot carry reserve tail fields")
        parts.append(bytes([block.new_kind]) + block.new_key + encode_curve_sig(block.possession_sig))
    elif block.op in (crypto.OP_REMOVE, crypto.OP_SET_MODULE):
        if (
            block.new_kind != 0
            or block.new_key
            or block.possession_sig is not None
            or block.new_key_ids
            or block.old_pq_opening is not None
            or block.reserve_proofs
        ):
            raise ValueError(f"{crypto.OP_NAMES[block.op]} cannot carry key fields")
        if block.op == crypto.OP_SET_MODULE:
            parts.append(block.module_config.packed)
    else:
        if block.new_kind != 0 or block.new_key or block.possession_sig is not None:
            raise ValueError("INIT_RESERVE cannot carry curve tail fields")
        if block.old_pq_opening is None or len(block.new_key_ids) != crypto.PQ_SLOTS:
            raise ValueError("INIT_RESERVE requires old_pq_opening and 4 new_key_ids")
        for idx, word in enumerate(block.new_key_ids):
            crypto.require_bytes(f"new_key_ids[{idx}]", word, crypto.WORD_LEN)
        mask = _reserve_mask(block.old_pq_opening.key_ids, block.new_key_ids)
        expected_positions = [pos for pos in range(crypto.PQ_SLOTS) if mask & (1 << pos)]
        if [proof.index for proof in block.reserve_proofs] != expected_positions:
            raise ValueError("INIT_RESERVE reserve_proofs disagree with additions mask")
        parts.append(encode_pq_opening(block.old_pq_opening) + b"".join(block.new_key_ids))
        for proof in block.reserve_proofs:
            parts.append(encode_pq_sig(proof))
    return b"".join(parts)


def rebuild_update_block_opening(
    block: UpdateBlock,
    *,
    new_opening: CurveOpening,
    new_pq_root: bytes,
    new_old_salt: bytes,
) -> UpdateBlock:
    """Rebuild transport opening fields of `REPLACE`/`ADD`/`REMOVE` without touching signed fields."""
    if block.op == crypto.OP_INIT_RESERVE:
        raise CodecError("INIT_RESERVE transport openings must not be rewritten")
    if new_opening.i0 != block.opening.i0 or new_opening.i1 != block.opening.i1:
        raise CodecError("voter slot indices cannot change when rebuilding opening")
    if (new_opening.kind0, new_opening.key0, new_opening.kind1, new_opening.key1) != (
        block.opening.kind0,
        block.opening.key0,
        block.opening.kind1,
        block.opening.key1,
    ):
        raise CodecError("revealed voters cannot change when rebuilding opening")
    if crypto.x_hash(new_pq_root, new_old_salt) != new_opening.x:
        raise CodecError("new_opening.x disagrees with new_pq_root and new_old_salt")
    return replace(block, opening=new_opening, pq_root=new_pq_root, old_salt=new_old_salt)


def _require_selector(calldata: bytes, expected: bytes) -> _Cursor:
    crypto.require_bytes("calldata", calldata)
    if calldata[: crypto.SELECTOR_LEN] != expected:
        raise CodecError(f"unexpected selector: expected 0x{expected.hex()}")
    return _Cursor(calldata, crypto.SELECTOR_LEN)


def _require_eof(cur: _Cursor) -> None:
    if cur.pos != len(cur.data):
        raise CodecError(f"{len(cur.data) - cur.pos} trailing bytes")


def parse_config_calldata(calldata: bytes) -> UpdateBlock:
    """Parse `glaux.config` calldata and require exact EOF."""
    cur = _require_selector(calldata, crypto.SEL_CONFIG)
    block = _read_update_block(cur)
    _require_eof(cur)
    return block


def encode_config_calldata(block: UpdateBlock) -> bytes:
    """Encode `glaux.config` calldata."""
    return crypto.SEL_CONFIG + encode_update_block(block)


def _read_spend_body(cur: _Cursor) -> SpendPayload:
    valid_until = cur.uint(5, "validUntil")
    opening = _read_curve_opening(cur)
    sig0 = _read_curve_sig(cur, opening.kind0)
    sig1 = _read_curve_sig(cur, opening.kind1)
    calls = _read_calls(cur)
    return SpendPayload(valid_until=valid_until, opening=opening, sig0=sig0, sig1=sig1, calls=calls)


def _encode_spend_body(payload: SpendPayload) -> bytes:
    if type(payload) is not SpendPayload:
        raise TypeError(f"expected SpendPayload, got {type(payload).__name__}")
    return (
        _encode_uint(payload.valid_until, 5, "valid_until")
        + encode_curve_opening(payload.opening)
        + _encode_curve_sig_as(payload.sig0, payload.opening.kind0, "sig0")
        + _encode_curve_sig_as(payload.sig1, payload.opening.kind1, "sig1")
        + encode_calls(payload.calls)
    )


def parse_spend_calldata(calldata: bytes) -> SpendPayload:
    """Parse `glaux.spend` calldata and require exact EOF."""
    cur = _require_selector(calldata, crypto.SEL_SPEND)
    body = _read_spend_body(cur)
    _require_eof(cur)
    return body


def encode_spend_calldata(payload: SpendPayload) -> bytes:
    """Encode `glaux.spend` calldata."""
    return crypto.SEL_SPEND + _encode_spend_body(payload)


def parse_update_and_spend_calldata(calldata: bytes) -> UpdateAndSpendPayload:
    """Parse `glaux.updateAndSpend` calldata and require exact EOF."""
    cur = _require_selector(calldata, crypto.SEL_UPDATE_SPEND)
    k = cur.uint(1, "k")
    if not 1 <= k <= 255:
        raise CodecError(f"updateAndSpend count k={k} out of [1, 255]")
    updates = tuple(_read_update_block(cur, allow_module=False) for _ in range(k))
    spend = _read_spend_body(cur)
    _require_eof(cur)
    return UpdateAndSpendPayload(updates=updates, spend=spend)


def encode_update_and_spend_calldata(payload: UpdateAndSpendPayload) -> bytes:
    """Encode `glaux.updateAndSpend` calldata."""
    if type(payload) is not UpdateAndSpendPayload:
        raise TypeError(f"expected UpdateAndSpendPayload, got {type(payload).__name__}")
    if any(block.op == crypto.OP_SET_MODULE for block in payload.updates):
        raise ValueError("SET_MODULE requires standalone config")
    if not 1 <= len(payload.updates) <= 255:
        raise ValueError("updates count must be in [1, 255]")
    return (
        crypto.SEL_UPDATE_SPEND
        + bytes([len(payload.updates)])
        + b"".join(encode_update_block(block) for block in payload.updates)
        + _encode_spend_body(payload.spend)
    )


def parse_userop_signature(signature: bytes) -> UserOpSignature:
    """Parse an ERC-4337 `userOp.signature`: the curve prefix, then an optional `BirthSegment` up to exact EOF."""
    cur = _Cursor(signature, 0)
    valid_until = cur.uint(5, "validUntil")
    opening = _read_curve_opening(cur)
    sig0 = _read_curve_sig(cur, opening.kind0)
    sig1 = _read_curve_sig(cur, opening.kind1)
    birth: BirthSegment | None = None
    if cur.pos != len(signature):
        if signature[cur.pos] == 0:
            raise CodecError("a classical UserOp signature cannot initialize a PQ-only birth")
        birth = _read_birth_segment(cur)
        _require_eof(cur)
    return UserOpSignature(valid_until=valid_until, opening=opening, sig0=sig0, sig1=sig1, birth=birth)


def encode_userop_signature(payload: UserOpSignature) -> bytes:
    """Encode an ERC-4337 `userOp.signature`."""
    if type(payload) is not UserOpSignature:
        raise TypeError(f"expected UserOpSignature, got {type(payload).__name__}")
    if payload.birth is not None and payload.birth.opening.n == 0:
        raise ValueError("a classical UserOp signature cannot initialize a PQ-only birth")
    return (
        _encode_uint(payload.valid_until, 5, "valid_until")
        + encode_curve_opening(payload.opening)
        + _encode_curve_sig_as(payload.sig0, payload.opening.kind0, "sig0")
        + _encode_curve_sig_as(payload.sig1, payload.opening.kind1, "sig1")
        + (b"" if payload.birth is None else encode_birth_segment(payload.birth))
    )


def parse_execute4337_calldata(calldata: bytes) -> Execute4337Payload:
    """Parse `glaux.execute4337WithCallGas` calldata and require exact EOF."""
    cur = _require_selector(calldata, crypto.SEL_EXEC4337)
    expected_config = cur.take(crypto.WORD_LEN, "expectedConfig")
    expected_update_nonce = cur.uint(2, "expectedUpdateNonce")
    calls = _read_calls(cur)
    _require_eof(cur)
    return Execute4337Payload(
        expected_config=expected_config, expected_update_nonce=expected_update_nonce, calls=calls
    )


def encode_execute4337_calldata(payload: Execute4337Payload) -> bytes:
    """Encode `glaux.execute4337WithCallGas` calldata."""
    if type(payload) is not Execute4337Payload:
        raise TypeError(f"expected Execute4337Payload, got {type(payload).__name__}")
    crypto.require_bytes("expected_config", payload.expected_config, crypto.WORD_LEN)
    return (
        crypto.SEL_EXEC4337
        + payload.expected_config
        + _encode_uint(payload.expected_update_nonce, 2, "expected_update_nonce")
        + encode_calls(payload.calls)
    )


def _read_certificate_batch(cur: _Cursor, *, minimum: int, hash_opening: bool) -> tuple[PqCertificate, ...]:
    count = cur.uint(1, "k")
    if not minimum <= count <= crypto.MAX_CERTIFICATES:
        raise CodecError(f"certificate count k={count} out of [{minimum}, {crypto.MAX_CERTIFICATES}]")
    return tuple(_read_pq_certificate(cur, hash_opening=hash_opening) for _ in range(count))


def _parse_pq_cert_form(calldata: bytes, *, hash_opening: bool) -> PqCertPayload:
    cur = _require_selector(calldata, crypto.SEL_PQ_CERT)
    certificates = _read_certificate_batch(cur, minimum=1, hash_opening=hash_opening)
    _require_eof(cur)
    return PqCertPayload(certificates=certificates)


def parse_pq_cert_calldata(calldata: bytes, *, mode_pq: bool | None = None) -> PqCertPayload:
    """Parse `glaux.pqCert` calldata and require exact EOF.

    The state of the account selects the opening of every certificate: a `HashOpening` with MODE_PQ clear, a
    `PqOpening` with it set (`GlauxCold._pqCert`). `mode_pq` names that state. With `None` the calldata alone
    decides: exactly one of the two readings must hold, and calldata that both accept raises `CodecError`.
    """
    if mode_pq is not None:
        if type(mode_pq) is not bool:
            raise TypeError(f"mode_pq must be bool or None, not {type(mode_pq).__name__}")
        return _parse_pq_cert_form(calldata, hash_opening=not mode_pq)
    readings: list[PqCertPayload] = []
    errors: list[str] = []
    for hash_opening in (True, False):
        try:
            readings.append(_parse_pq_cert_form(calldata, hash_opening=hash_opening))
        except CodecError as exc:
            errors.append(str(exc))
    if len(readings) == 2:
        raise CodecError("pqCert calldata is ambiguous: it parses with a HashOpening and with a PqOpening")
    if not readings:
        raise CodecError(f"pqCert calldata parses with neither opening: {errors[0]}; {errors[1]}")
    return readings[0]


def encode_pq_cert_calldata(payload: PqCertPayload) -> bytes:
    """Encode `glaux.pqCert` calldata; every certificate must carry the same opening type."""
    if type(payload) is not PqCertPayload:
        raise TypeError(f"expected PqCertPayload, got {type(payload).__name__}")
    certificates = payload.certificates
    if type(certificates) is not tuple or not 1 <= len(certificates) <= crypto.MAX_CERTIFICATES:
        raise ValueError(f"pqCert carries a tuple of 1 to {crypto.MAX_CERTIFICATES} certificates")
    if len({type(getattr(cert, "opening", None)) for cert in certificates}) != 1:
        raise ValueError("every certificate of one pqCert call carries the same opening type")
    return (
        crypto.SEL_PQ_CERT
        + bytes([len(certificates)])
        + b"".join(encode_pq_certificate(cert) for cert in certificates)
    )


def parse_migra_calldata(calldata: bytes, *, legacy: bool | None = False) -> MigraPayload:
    """Parse an exact MIGRA payload. For observed history, None identifies the layout by its fixed-size tail."""
    cur = _require_selector(calldata, crypto.SEL_MIGRA)
    certificates = _read_certificate_batch(cur, minimum=0, hash_opening=False)
    opening = _read_pq_opening(cur)
    module = cur.take(crypto.ADDRESS_LEN, "module")
    module_code_hash = cur.take(crypto.WORD_LEN, "moduleCodeHash")
    if legacy is None:
        legacy = len(calldata) - cur.pos == crypto.PQ_PAIR_LEN
    policy = None if legacy else cur.take(crypto.WORD_LEN, "initPolicyHash")
    try:
        crypto.ModuleConfig(module, module_code_hash, policy if policy is not None else crypto.ZERO_WORD)
    except ValueError as exc:
        raise CodecError(str(exc)) from exc
    pair = _read_pq_pair(cur)
    _require_eof(cur)
    return MigraPayload(
        certificates=certificates, opening=opening, module=module, module_code_hash=module_code_hash,
        pair=pair, init_policy_hash=policy,
    )


def encode_migra_calldata(payload: MigraPayload) -> bytes:
    """Encode `glaux.migra` calldata."""
    if type(payload) is not MigraPayload:
        raise TypeError(f"expected MigraPayload, got {type(payload).__name__}")
    certificates = payload.certificates
    if type(certificates) is not tuple or len(certificates) > crypto.MAX_CERTIFICATES:
        raise ValueError(f"migra carries a tuple of 0 to {crypto.MAX_CERTIFICATES} certificates")
    if any(type(getattr(cert, "opening", None)) is not PqOpening for cert in certificates):
        raise ValueError("every certificate of migra carries a PqOpening")
    policy = payload.init_policy_hash
    crypto.ModuleConfig(payload.module, payload.module_code_hash, policy if policy is not None else crypto.ZERO_WORD)
    return (
        crypto.SEL_MIGRA
        + bytes([len(certificates)])
        + b"".join(encode_pq_certificate(cert) for cert in certificates)
        + encode_pq_opening(payload.opening)
        + payload.module
        + payload.module_code_hash
        + (policy if policy is not None else b"")
        + encode_pq_pair(payload.pair)
    )
