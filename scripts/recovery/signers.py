"""Independent classical signers, operation builders, and descriptor merge helpers."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Final, Protocol, runtime_checkable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_keys import keys as eth_keys

from . import chain, codec, crypto, descriptor, signatures

P256_N: Final = signatures.P256_N
SECP256K1_N: Final = signatures.SECP256K1_N
WEBAUTHN_REQUIRED_FLAGS: Final = signatures.WEBAUTHN_REQUIRED_FLAGS
DEFAULT_WEBAUTHN_FIELDS: Final = b'"origin":"https://glaux.local","crossOrigin":false'

# The verifier lives in `signatures`, below `descriptor`, so that a descriptor is checked without any signer.
verify_curve_sig = signatures.verify_curve_sig


class SignerError(ValueError):
    """Raised when signer configuration, key material, or signing inputs are invalid."""


@dataclass(frozen=True, slots=True)
class UpdateIntent:
    """The classical update a pair of voters is about to sign, fixed before any signature is produced.

    `config_digest` is the `GlauxConfig` operation digest every vote and the possession proof commit to. It binds
    `(account, update_nonce, op, index, subject, new_salt)` and no chain id: a signed update is valid on every chain
    the account lives on. `base_commitment`, `pq_root` and `old_salt` describe the state the update opens.
    """

    account: bytes
    update_nonce: int
    op: int
    index: int
    subject: bytes
    new_salt: bytes
    base_commitment: bytes
    pq_root: bytes
    old_salt: bytes
    config_digest: bytes


@dataclass(frozen=True, slots=True)
class PreparedTx:
    """Unsigned EVM transaction `(to, calldata)` ready for external submission."""

    to: bytes
    calldata: bytes
    description: str


@runtime_checkable
class CurveSigner(Protocol):
    """Minimal classical signer interface for glaux key kinds 1–4."""

    @property
    def kind(self) -> int: ...

    @property
    def public_key(self) -> bytes: ...

    @property
    def slot_hash(self) -> bytes: ...

    def sign_digest(self, account: bytes, digest: bytes) -> codec.CurveSig:
        """Sign the 32-byte `digest` for `account`.

        Kinds 1–3 take the EIP-191 wrapped digest. Kind 4 takes the EIP-712 struct hash of the readable typed struct
        and signs `eip712_typed_digest(account, digest)`.
        """
        ...


def _validate_webauthn_fields(authenticator_data: bytes, client_data_fields: bytes) -> None:
    crypto.require_bytes("authenticator_data", authenticator_data)
    crypto.require_bytes("client_data_fields", client_data_fields)
    if not crypto.MIN_AD_LEN <= len(authenticator_data) <= crypto.MAX_AD_LEN:
        raise SignerError(f"authenticator_data length {len(authenticator_data)} out of [37, 255]")
    if authenticator_data[32] & WEBAUTHN_REQUIRED_FLAGS != WEBAUTHN_REQUIRED_FLAGS:
        raise SignerError("authenticator_data flags must set both UP (0x01) and UV (0x04)")
    if len(client_data_fields) > crypto.MAX_CF_LEN:
        raise SignerError(f"client_data_fields length {len(client_data_fields)} exceeds {crypto.MAX_CF_LEN}")


def _p256_public_key_bytes(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    nums = private_key.public_key().public_numbers()
    return nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")


def _p256_sign_prehashed(private_key: ec.EllipticCurvePrivateKey, msg_hash: bytes) -> tuple[bytes, bytes]:
    digest_int = int.from_bytes(msg_hash, "big")
    if digest_int in (0, P256_N):
        raise SignerError("P-256 digest cannot be 0 or N_P256")
    der = private_key.sign(msg_hash, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der)
    if s > P256_N // 2:
        s = P256_N - s
    return r.to_bytes(32, "big"), s.to_bytes(32, "big")


class LocalP256Signer:
    """In-memory raw P-256 (`KIND_P256_RAW`) signer for testing and local recovery."""

    def __init__(self, private_scalar: int) -> None:
        if type(private_scalar) is not int or not (1 <= private_scalar < P256_N):
            raise SignerError("P-256 private scalar must be an integer in [1, N_P256 - 1]")
        self._priv = ec.derive_private_key(private_scalar, ec.SECP256R1())
        self._pub = _p256_public_key_bytes(self._priv)
        self._slot_hash = crypto.slot_hash(crypto.KIND_P256_RAW, self._pub)

    @property
    def kind(self) -> int:
        return crypto.KIND_P256_RAW

    @property
    def public_key(self) -> bytes:
        return self._pub

    @property
    def slot_hash(self) -> bytes:
        return self._slot_hash

    def sign_digest(self, account: bytes, digest: bytes) -> codec.CurveSig:
        crypto.require_bytes("account", account, crypto.ADDRESS_LEN)
        crypto.require_bytes("digest", digest, crypto.WORD_LEN)
        r_bytes, s_bytes = _p256_sign_prehashed(self._priv, digest)
        return codec.CurveSig(kind=crypto.KIND_P256_RAW, word0=r_bytes, word1=s_bytes)


class LocalWebAuthnP256Signer:
    """In-memory WebAuthn P-256 (`KIND_P256_WEBAUTHN`) signer producing UP+UV assertions."""

    def __init__(
        self,
        private_scalar: int,
        *,
        rp_id: str = "glaux.local",
        authenticator_data: bytes | None = None,
        client_data_fields: bytes = DEFAULT_WEBAUTHN_FIELDS,
        sign_count: int = 1,
    ) -> None:
        if type(private_scalar) is not int or not (1 <= private_scalar < P256_N):
            raise SignerError("P-256 private scalar must be an integer in [1, N_P256 - 1]")
        if authenticator_data is None:
            crypto.require_uint("sign_count", sign_count, 32)
            rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
            ad = rp_hash + bytes([WEBAUTHN_REQUIRED_FLAGS]) + sign_count.to_bytes(4, "big")
        else:
            ad = authenticator_data
        _validate_webauthn_fields(ad, client_data_fields)
        self._priv = ec.derive_private_key(private_scalar, ec.SECP256R1())
        self._pub = _p256_public_key_bytes(self._priv)
        self._slot_hash = crypto.slot_hash(crypto.KIND_P256_WEBAUTHN, self._pub)
        self._ad = ad
        self._fields = client_data_fields

    @property
    def kind(self) -> int:
        return crypto.KIND_P256_WEBAUTHN

    @property
    def public_key(self) -> bytes:
        return self._pub

    @property
    def slot_hash(self) -> bytes:
        return self._slot_hash

    def sign_digest(self, account: bytes, digest: bytes) -> codec.CurveSig:
        crypto.require_bytes("account", account, crypto.ADDRESS_LEN)
        crypto.require_bytes("digest", digest, crypto.WORD_LEN)
        msg_hash = signatures.webauthn_message_hash(digest, self._ad, self._fields)
        r_bytes, s_bytes = _p256_sign_prehashed(self._priv, msg_hash)
        return codec.CurveSig(
            kind=crypto.KIND_P256_WEBAUTHN,
            word0=r_bytes,
            word1=s_bytes,
            authenticator_data=self._ad,
            client_data_fields=self._fields,
        )


class LocalSecp256k1Signer:
    """In-memory secp256k1 signer for `KIND_SECP256K1_RAW` (3) and `KIND_SECP256K1_EIP712` (4).

    Kind 3 signs the supplied digest as is. Kind 4 treats it as an EIP-712 struct hash and signs
    `eip712_typed_digest(account, struct_hash)`.
    """

    def __init__(self, private_key_bytes: bytes, *, kind: int = crypto.KIND_SECP256K1_RAW) -> None:
        if kind not in (crypto.KIND_SECP256K1_RAW, crypto.KIND_SECP256K1_EIP712):
            raise SignerError(f"secp256k1 signer requires kind 3 or 4, got {kind}")
        crypto.require_bytes("private_key_bytes", private_key_bytes, crypto.WORD_LEN)
        scalar = int.from_bytes(private_key_bytes, "big")
        if not (1 <= scalar < SECP256K1_N):
            raise SignerError("secp256k1 private scalar out of [1, SECP256K1_N - 1]")
        self._kind = kind
        self._priv = eth_keys.PrivateKey(private_key_bytes)
        self._pub = self._priv.public_key.to_canonical_address()
        self._slot_hash = crypto.slot_hash(kind, self._pub)

    @property
    def kind(self) -> int:
        return self._kind

    @property
    def public_key(self) -> bytes:
        return self._pub

    @property
    def slot_hash(self) -> bytes:
        return self._slot_hash

    def sign_digest(self, account: bytes, digest: bytes) -> codec.CurveSig:
        crypto.require_bytes("account", account, crypto.ADDRESS_LEN)
        crypto.require_bytes("digest", digest, crypto.WORD_LEN)
        target = crypto.eip712_typed_digest(account, digest) if self._kind == crypto.KIND_SECP256K1_EIP712 else digest
        if int.from_bytes(target, "big") in (0, SECP256K1_N):
            raise SignerError("secp256k1 digest cannot be 0 or SECP256K1_N")
        sig = self._priv.sign_msg_hash(target)
        r_val = sig.r
        s_val = sig.s
        y_parity = sig.v
        if s_val > SECP256K1_N // 2:
            s_val = SECP256K1_N - s_val
            y_parity = 1 - y_parity
        vs_val = (y_parity << 255) | s_val
        return codec.CurveSig(
            kind=self._kind,
            word0=r_val.to_bytes(32, "big"),
            word1=vs_val.to_bytes(32, "big"),
        )


def signer_from_secret_hex(
    kind: int,
    secret_hex: str,
    *,
    rp_id: str = "glaux.local",
    client_data_fields: bytes = DEFAULT_WEBAUTHN_FIELDS,
) -> CurveSigner:
    """Instantiate a local `CurveSigner` from a 32-byte hex private scalar."""
    text = secret_hex.strip()
    if text.startswith(("0x", "0X")):
        text = text[2:]
    if len(text) != 64:
        raise SignerError("private key hex must represent exactly 32 bytes")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise SignerError("private key contains non-hex characters") from exc
    scalar = int.from_bytes(raw, "big")
    if kind == crypto.KIND_P256_RAW:
        return LocalP256Signer(scalar)
    if kind == crypto.KIND_P256_WEBAUTHN:
        return LocalWebAuthnP256Signer(scalar, rp_id=rp_id, client_data_fields=client_data_fields)
    if kind in (crypto.KIND_SECP256K1_RAW, crypto.KIND_SECP256K1_EIP712):
        return LocalSecp256k1Signer(raw, kind=kind)
    raise SignerError(f"unsupported key kind {kind}")


def _sign_payload(signer: CurveSigner, account: bytes, wrapped_digest: bytes, struct_hash: bytes) -> codec.CurveSig:
    """Sign the readable EIP-712 `struct_hash` with a kind 4 key, or the EIP-191 `wrapped_digest` with kinds 1–3."""
    typed = signer.kind == crypto.KIND_SECP256K1_EIP712
    return signer.sign_digest(account, struct_hash if typed else wrapped_digest)


def build_birth_segment(
    curve_signers: Sequence[CurveSigner],
    *,
    deployment: descriptor.DeploymentRef,
    key_ids: Sequence[bytes] = (crypto.ZERO_WORD,) * crypto.PQ_SLOTS,
    pq_proofs: Sequence[codec.PqSig] = (),
    module_config: crypto.ModuleConfig = crypto.ModuleConfig(),
) -> tuple[bytes, bytes, codec.BirthSegment]:
    """Build and sign a deterministic `BirthSegment`, returning `(account, commitment, BirthSegment)`."""
    descriptor.validate_deployment(deployment)
    n = len(curve_signers)
    if n not in (0, 3, 4):
        raise SignerError(f"birth requires 0, 3 or 4 classical signers, got {n}")
    if n and module_config != crypto.ModuleConfig():
        raise SignerError("classical birth cannot set a module")
    for first in range(n):
        s_a = curve_signers[first]
        if s_a.kind in (crypto.KIND_SECP256K1_RAW, crypto.KIND_SECP256K1_EIP712) and (
            s_a.public_key == crypto.ZERO_ADDRESS
        ):
            raise SignerError(f"signer {first} has zero secp256k1 address")
        for second in range(first + 1, n):
            s_b = curve_signers[second]
            if crypto.same_key_material(s_a.kind, s_a.public_key, s_b.kind, s_b.public_key):
                raise SignerError(f"duplicate key material across birth slots {first} and {second}")

    key_ids_tuple = tuple(key_ids)
    if len(key_ids_tuple) != crypto.PQ_SLOTS:
        raise SignerError(f"key_ids must have {crypto.PQ_SLOTS} entries")
    nonzero_ids = [w for w in key_ids_tuple if w != crypto.ZERO_WORD]
    if len(set(nonzero_ids)) != len(nonzero_ids):
        raise SignerError("birth PQ fingerprints must be distinct")
    if not n and len(nonzero_ids) < 2:
        raise SignerError("PQ-only birth requires at least two reserve keys")
    pq_epoch = 1 if nonzero_ids else 0
    expected_pq_positions = [idx for idx, w in enumerate(key_ids_tuple) if w != crypto.ZERO_WORD]
    if [p.index for p in pq_proofs] != expected_pq_positions:
        raise SignerError("pq_proofs indices disagree with non-zero key_ids")
    for proof in pq_proofs:
        if crypto.key_id(proof.pk) != key_ids_tuple[proof.index]:
            raise SignerError(f"birth PQ proof {proof.index} key_id mismatch")

    slot_hashes = tuple(s.slot_hash for s in curve_signers)
    pq_r = crypto.pq_root(pq_epoch, key_ids_tuple)
    x_val = crypto.x_hash(pq_r, crypto.ZERO_WORD)
    c0 = crypto.config_commitment(n, slot_hashes, x_val) if n else crypto.pq_birth_commitment(module_config, x_val)
    account = crypto.create2_address(c0, deployment.init_hash, deployment.deployer)

    opening = codec.HashOpening(
        n=n,
        slot_hashes=slot_hashes,
        pq_epoch=pq_epoch,
        key_ids=key_ids_tuple,
        salt=crypto.ZERO_WORD,
        pq_root=pq_r,
        x=x_val,
        c=c0,
    )
    curve_proofs = []
    for idx, signer in enumerate(curve_signers):
        struct_hash, digest = crypto.birth_digest(account, c0, idx, signer.slot_hash)
        sig = _sign_payload(signer, account, digest, struct_hash)
        curve_proofs.append(
            codec.BirthCurveProof(kind=signer.kind, key=signer.public_key, slot_hash=signer.slot_hash, sig=sig)
        )
    segment = codec.BirthSegment(opening, tuple(curve_proofs), tuple(pq_proofs), module_config)
    return account, c0, segment


def _build_curve_opening(
    state: descriptor.DerivedAccountState,
    voter0: tuple[int, CurveSigner],
    voter1: tuple[int, CurveSigner],
) -> tuple[codec.CurveOpening, int, CurveSigner, int, CurveSigner]:
    i0, s0 = voter0
    i1, s1 = voter1
    if not (0 <= i0 < i1 < state.n):
        raise SignerError(f"voter indices ({i0}, {i1}) must satisfy 0 <= i0 < i1 < {state.n}")
    if s0.slot_hash != state.slot_hashes[i0]:
        raise SignerError(f"voter0 slot_hash does not match slot {i0}")
    if s1.slot_hash != state.slot_hashes[i1]:
        raise SignerError(f"voter1 slot_hash does not match slot {i1}")
    if crypto.same_key_material(s0.kind, s0.public_key, s1.kind, s1.public_key):
        raise SignerError("voter0 and voter1 carry identical key material")
    x_val = crypto.x_hash(state.pq_root, state.salt)
    opening = codec.CurveOpening(
        n=state.n,
        i0=i0,
        i1=i1,
        kind0=s0.kind,
        key0=s0.public_key,
        kind1=s1.kind,
        key1=s1.public_key,
        slot_hashes=state.slot_hashes,
        x=x_val,
        c=state.commitment,
    )
    return opening, i0, s0, i1, s1


def build_update_block(
    state: descriptor.DerivedAccountState,
    *,
    voter0: tuple[int, CurveSigner],
    voter1: tuple[int, CurveSigner],
    op: int,
    index: int,
    new_salt: bytes,
    new_signer: CurveSigner | None = None,
    module_config: crypto.ModuleConfig | None = None,
    before_sign: Callable[[UpdateIntent], None] | None = None,
) -> tuple[codec.UpdateBlock, descriptor.DerivedAccountState]:
    """Build and sign a key change or a module configuration update.

    `before_sign`, when given, receives the `UpdateIntent` after every input check and before the first signature.
    An exception it raises aborts the update with nothing signed.
    """
    if op not in (crypto.OP_REPLACE, crypto.OP_ADD, crypto.OP_REMOVE, crypto.OP_SET_MODULE):
        raise SignerError(f"unsupported classical update op {op}")
    if (op == crypto.OP_SET_MODULE) != (module_config is not None):
        raise SignerError("module configuration is required only for SET_MODULE")
    crypto.require_bytes("new_salt", new_salt, crypto.WORD_LEN)
    if state.update_nonce >= crypto.MAX_UPDATE_NONCE:
        raise SignerError("update_nonce overflow")

    opening, i0, s0, i1, s1 = _build_curve_opening(state, voter0, voter1)
    next_nonce = state.update_nonce + 1
    new_hashes = list(state.slot_hashes)
    new_n = state.n

    if module_config is not None:
        if index != 0 or new_signer is not None:
            raise SignerError("SET_MODULE requires index zero and no new signer")
        subject = crypto.keccak(module_config.packed)
    elif op == crypto.OP_REMOVE:
        if state.n != 4 or index != 3:
            raise SignerError("REMOVE requires n == 4 and index == 3")
        if new_signer is not None:
            raise SignerError("REMOVE must not supply new_signer")
        subject = crypto.ZERO_WORD
        new_n = 3
        new_hashes = new_hashes[:3]
    else:
        if new_signer is None:
            raise SignerError("REPLACE and ADD require new_signer")
        if op == crypto.OP_REPLACE:
            if not (0 <= index < state.n):
                raise SignerError(f"REPLACE index {index} out of range for n={state.n}")
        elif state.n != 3 or index != 3:
            raise SignerError("ADD requires n == 3 and index == 3")
        if new_signer.kind in (crypto.KIND_SECP256K1_RAW, crypto.KIND_SECP256K1_EIP712) and (
            new_signer.public_key == crypto.ZERO_ADDRESS
        ):
            raise SignerError("incoming secp256k1 key cannot be zero address")
        twin = crypto.slot_hash(crypto.sibling_kind(new_signer.kind), new_signer.public_key)
        for pos in range(state.n):
            if pos == index:
                continue
            if state.slot_hashes[pos] in (new_signer.slot_hash, twin):
                raise SignerError(f"incoming key material duplicates slot {pos}")
        subject = new_signer.slot_hash
        if op == crypto.OP_REPLACE:
            new_hashes[index] = subject
        else:
            new_n = 4
            new_hashes.append(subject)

    op_digest = crypto.config_digest(state.account, next_nonce, op, index, subject, new_salt)
    if before_sign is not None:
        before_sign(
            UpdateIntent(
                account=state.account,
                update_nonce=next_nonce,
                op=op,
                index=index,
                subject=subject,
                new_salt=new_salt,
                base_commitment=state.commitment,
                pq_root=state.pq_root,
                old_salt=state.salt,
                config_digest=op_digest,
            )
        )

    def _vote(voter_index: int, voter: CurveSigner) -> codec.CurveSig:
        # Kind 4 signs the typed operation fields. Other voters sign the slot-bound vote.
        typed_hash = (
            crypto.module_config_vote_struct_hash(next_nonce, module_config, new_salt, voter_index, voter.slot_hash)
            if module_config is not None else
            crypto.config_vote_struct_hash(next_nonce, op, index, subject, new_salt, voter_index, voter.slot_hash)
        )
        return _sign_payload(
            voter,
            state.account,
            crypto.vote_digest(state.account, op_digest, voter_index, voter.slot_hash),
            typed_hash,
        )

    sig0 = _vote(i0, s0)
    sig1 = _vote(i1, s1)
    # The candidate proves possession over the operation itself: kind 4 signs the readable `GlauxConfig` struct.
    possession_sig = (
        None
        if new_signer is None
        else _sign_payload(
            new_signer,
            state.account,
            op_digest,
            crypto.config_struct_hash(next_nonce, op, index, subject, new_salt),
        )
    )

    block = codec.UpdateBlock(
        opening=opening,
        sig0=sig0,
        sig1=sig1,
        op=op,
        index=index,
        pq_root=state.pq_root,
        old_salt=state.salt,
        new_salt=new_salt,
        new_kind=0 if new_signer is None else new_signer.kind,
        new_key=b"" if new_signer is None else new_signer.public_key,
        possession_sig=possession_sig,
        module_config=module_config or crypto.ModuleConfig(),
    )
    next_x = crypto.x_hash(state.pq_root, new_salt)
    next_c = crypto.config_commitment(new_n, new_hashes, next_x)
    next_state = replace(
        state,
        module_config=module_config or state.module_config,
        module_epoch=state.module_epoch + int(module_config is not None),
        n=new_n,
        slot_hashes=tuple(new_hashes),
        pq_epoch=state.pq_epoch,
        key_ids=state.key_ids,
        pq_root=state.pq_root,
        salt=new_salt,
        commitment=next_c,
        update_nonce=next_nonce,
    )
    return block, next_state


def build_spend_payload(
    state: descriptor.DerivedAccountState,
    *,
    chain_id: int,
    spend_nonce: int,
    valid_until: int,
    voter0: tuple[int, CurveSigner],
    voter1: tuple[int, CurveSigner],
    calls: Sequence[crypto.CallSpec],
) -> codec.SpendPayload:
    """Build and sign a classical `SEL_SPEND` / `SEL_UPDATE_SPEND` spend payload."""
    crypto.require_uint("chain_id", chain_id, 256)
    if chain_id == 0:
        raise SignerError("chain_id must be positive")
    crypto.require_uint("spend_nonce", spend_nonce, crypto.NONCE_BITS)
    crypto.require_uint("valid_until", valid_until, 40)
    if valid_until == 0:
        raise SignerError("valid_until must be positive")
    opening, i0, s0, i1, s1 = _build_curve_opening(state, voter0, voter1)
    calls_tuple = tuple(calls)
    calls_digest = crypto.calls_hash(calls_tuple)
    op_digest = crypto.spend_digest(state.account, chain_id, spend_nonce, valid_until, calls_digest)

    def _vote(voter_index: int, voter: CurveSigner) -> codec.CurveSig:
        # Kinds 1–3 sign the slot-bound vote over the operation digest; kind 4 signs the readable `GlauxSpendVote`.
        return _sign_payload(
            voter,
            state.account,
            crypto.vote_digest(state.account, op_digest, voter_index, voter.slot_hash),
            crypto.spend_vote_struct_hash(
                chain_id, spend_nonce, valid_until, calls_digest, voter_index, voter.slot_hash
            ),
        )

    sig0 = _vote(i0, s0)
    sig1 = _vote(i1, s1)
    return codec.SpendPayload(
        valid_until=valid_until,
        opening=opening,
        sig0=sig0,
        sig1=sig1,
        calls=calls_tuple,
    )


@dataclass(frozen=True, slots=True)
class _Step:
    """One planned account operation before the optional spend: an update block or a pending certificate."""

    label: str
    block: codec.UpdateBlock | None = None
    change: descriptor.PqChangeRecord | None = None


def _update_opens(state: descriptor.DerivedAccountState, block: codec.UpdateBlock) -> bool:
    """Tell whether the transport opening of `block` opens `state` exactly: commitment, slots, root and old salt."""
    return (
        block.opening.c == state.commitment
        and block.opening.n == state.n
        and block.opening.slot_hashes == state.slot_hashes
        and block.pq_root == state.pq_root
        and block.old_salt == state.salt
    )


def _spend_opens(state: descriptor.DerivedAccountState, spend: codec.SpendPayload) -> bool:
    return (
        spend.opening.c == state.commitment
        and spend.opening.n == state.n
        and spend.opening.slot_hashes == state.slot_hashes
    )


def _birth_derived_state(account: bytes, birth_seg: codec.BirthSegment) -> descriptor.DerivedAccountState:
    opening = birth_seg.opening
    return descriptor.DerivedAccountState(
        account=account,
        n=opening.n,
        slot_hashes=opening.slot_hashes,
        pq_epoch=opening.pq_epoch,
        key_ids=opening.key_ids,
        pq_root=opening.pq_root,
        salt=opening.salt,
        commitment=opening.c,
        update_nonce=0,
        module_config=birth_seg.module_config,
        module_epoch=int(birth_seg.module_config.module != crypto.ZERO_ADDRESS),
    )


def _start_state(
    view: chain.ChainAccountView,
    deployment: descriptor.DeploymentRef,
    birth_seg: codec.BirthSegment | None,
    *,
    classical: bool,
) -> descriptor.DerivedAccountState:
    """Return the full state the first planned operation meets on the chain of `view` (Specification §7.4).

    For a pending birth it is the birth configuration. Otherwise it is the applied history of the view (birth,
    applied updates and applied certificates) replayed, and it must be the live state: same update nonce, same
    root, and, with MODE_PQ clear, the live commitment. A live root the history does not reach means a certificate
    ran on this copy that the history lacks: every stored opening is then stale.
    """
    if birth_seg is not None:
        if classical and birth_seg.opening.n == 0:
            raise SignerError("PQ-only birth forbids classical updates and spends")
        return _birth_derived_state(view.account, birth_seg)
    live = view.state
    if live is None or not view.deployed or not live.anchored:
        raise SignerError("view without a pending birth must carry live anchored state")
    if live.lock or live.upgraded or (live.mode_pq and classical):
        raise SignerError("live state forbids classical updates and spends (MODE_PQ, LOCK or UPGRADED set)")
    if view.birth is None:
        raise SignerError("view carries no birth record: the state its operations open cannot be derived")
    history = descriptor.RecoveryDescriptor(
        schema=descriptor.DESCRIPTOR_SCHEMA,
        protocol_version=descriptor.DEFAULT_PROTOCOL_VERSION,
        account=view.account,
        deployment=deployment,
        birth=view.birth,
        updates=view.updates,
        snapshots=(),
        pq_changes=view.pq_changes,
    )
    try:
        # The view was built from validated records: here the history is replayed for its state alone.
        state = descriptor.validate_descriptor(history, verify_signatures=False)
    except descriptor.DescriptorError as exc:
        raise SignerError(f"the applied history of the view does not replay: {exc}") from exc
    if state.update_nonce != live.update_nonce:
        raise SignerError(
            f"live updateNonce={live.update_nonce} disagrees with the applied history ({state.update_nonce})"
        )
    if state.pq_root != live.pq_root:
        raise SignerError(
            "live pqRoot moved through a certificate the history does not hold: the pending operations open a stale "
            "pqRoot; add that certificate or rebuild their openings (Specification §6.3)"
        )
    if not live.mode_pq and not crypto.check_commitment(
        live.raw_word, state.commitment, view.account, deployment.init_hash
    ):
        raise SignerError("first operation opening does not open the live commitment")
    return state


def _interleave_steps(
    start_nonce: int,
    updates: Sequence[codec.UpdateBlock],
    pq_changes: Sequence[descriptor.PqChangeRecord],
) -> list[_Step]:
    """Order the pending updates and certificates: each certificate right after the update it is recorded after."""
    changes = list(pq_changes)
    for idx, change in enumerate(changes):
        if type(change) is not descriptor.PqChangeRecord:
            raise SignerError(f"pq_changes[{idx}] must be a PqChangeRecord, got {type(change).__name__}")
    steps: list[_Step] = []
    next_change = 0

    def take_changes(after: int) -> None:
        nonlocal next_change
        while next_change < len(changes) and changes[next_change].after_update_nonce == after:
            change = changes[next_change]
            steps.append(_Step(label=f"pqCert[pq_epoch={change.pq_epoch}]", change=change))
            next_change += 1

    nonce = start_nonce
    take_changes(nonce)
    for idx, block in enumerate(updates):
        if type(block) is not codec.UpdateBlock:
            raise SignerError(f"updates[{idx}] must be an UpdateBlock, got {type(block).__name__}")
        nonce += 1
        steps.append(_Step(label=f"config[{idx}]", block=block))
        take_changes(nonce)
    if next_change != len(changes):
        stray = changes[next_change]
        raise SignerError(
            f"pending certificate pq_epoch={stray.pq_epoch} is recorded after update_nonce={stray.after_update_nonce}"
            f", which is not one of the update nonces {start_nonce}..{nonce} this plan reaches, in order"
        )
    return steps


def _step_update_state(
    state: descriptor.DerivedAccountState, step: _Step
) -> descriptor.DerivedAccountState:
    """Return the state `step` leaves when it runs on `state`; a step that cannot run raises `SignerError`.

    A certificate is verified with its signatures: it is about to be sent, and one the account rejects reverts.
    """
    try:
        if step.block is not None:
            record = descriptor.UpdateRecord(
                update_nonce=state.update_nonce + 1,
                op=crypto.OP_NAMES[step.block.op],
                block_bytes=codec.encode_update_block(step.block),
            )
            return descriptor.apply_update(state, record, verify_signatures=False)
        if step.change is None:
            raise SignerError(f"{step.label} carries neither an update nor a certificate")
        return descriptor.apply_pq_change(state, step.change, verify_signatures=True)
    except (descriptor.DescriptorError, codec.CodecError, ValueError, TypeError) as exc:
        if isinstance(exc, SignerError):
            raise
        raise SignerError(f"{step.label} cannot run on the state it meets: {exc}") from exc


def _require_operations_chain(
    view: chain.ChainAccountView,
    deployment: descriptor.DeploymentRef,
    birth_seg: codec.BirthSegment | None,
    steps: Sequence[_Step],
    spend: codec.SpendPayload | None,
) -> list[descriptor.DerivedAccountState]:
    """Fail closed unless every planned operation opens the state the previous one leaves (§7.4).

    The first step opens the state of `_start_state`, every later step the post-state of the step before it, and
    the spend the state the last step leaves. An operation that opens any other state reverts with `BadConfig()`
    on delivery, so the plan is refused instead. Returns the state each step meets, in order.
    """
    classical = spend is not None or any(step.block is not None for step in steps)
    state = _start_state(view, deployment, birth_seg, classical=classical)
    met: list[descriptor.DerivedAccountState] = []
    previous = "the birth" if birth_seg is not None else "the live state"
    for idx, step in enumerate(steps):
        if step.block is not None and not _update_opens(state, step.block):
            if idx == 0 and birth_seg is not None:
                raise SignerError("first operation does not open the birth configuration")
            if idx == 0:
                raise SignerError("first operation opening does not open the live commitment")
            raise SignerError(f"{step.label} does not open the state left by {previous}: it would revert (BadConfig)")
        if step.change is not None and step.change.after_update_nonce != state.update_nonce:
            raise SignerError(
                f"{step.label} is recorded after update_nonce={step.change.after_update_nonce}, but it meets "
                f"update_nonce={state.update_nonce}"
            )
        met.append(state)
        state = _step_update_state(state, step)
        previous = step.label
    if spend is not None and not _spend_opens(state, spend):
        if not steps and birth_seg is not None:
            raise SignerError("first operation does not open the birth configuration")
        if not steps:
            raise SignerError("first operation opening does not open the live commitment")
        raise SignerError(f"spend does not open the state left by {previous}: it would revert (BadConfig)")
    return met


def _pq_cert_calldata(
    state: descriptor.DerivedAccountState, change: descriptor.PqChangeRecord, *, mode_pq: bool
) -> bytes:
    """Encode one `glaux.pqCert` call delivering `change` on a copy that holds `state`.

    The stored certificate carries the chain-neutral `PqOpening`. With MODE_PQ clear the account reads a
    `HashOpening` of its current configuration instead, rebuilt here from `state`: the opening is transport, and
    nothing signs it (Specification §7.7).
    """
    try:
        cert = descriptor.parse_change_certificate(change)
        opening: codec.HashOpening | codec.PqOpening
        if mode_pq:
            opening = codec.PqOpening(pq_epoch=state.pq_epoch, key_ids=state.key_ids, pq_root=state.pq_root)
        else:
            opening = codec.HashOpening(
                n=state.n,
                slot_hashes=state.slot_hashes,
                pq_epoch=state.pq_epoch,
                key_ids=state.key_ids,
                salt=state.salt,
                pq_root=state.pq_root,
                x=crypto.x_hash(state.pq_root, state.salt),
                c=state.commitment,
            )
        rebuilt = codec.rebuild_certificate_opening(cert, opening)
        return codec.encode_pq_cert_calldata(codec.PqCertPayload(certificates=(rebuilt,)))
    except (descriptor.DescriptorError, codec.CodecError, ValueError, TypeError) as exc:
        raise SignerError(f"cannot encode pqCert for pq_epoch={change.pq_epoch}: {exc}") from exc


def pending_pq_changes(
    view: chain.ChainAccountView, desc: descriptor.RecoveryDescriptor
) -> tuple[descriptor.PqChangeRecord, ...]:
    """Return the certificates of `desc` that the copy behind `view` has not run yet, in order.

    The certificates a view reconciled with `desc` lists are a prefix of those of `desc`
    (`chain.reconstruct_with_descriptor`); any other view raises `SignerError`.
    """
    applied = view.pq_changes
    if desc.pq_changes[: len(applied)] != applied:
        raise SignerError("the certificates the view applied are not a prefix of those of the descriptor")
    return desc.pq_changes[len(applied) :]


def build_catchup_transactions(
    view: chain.ChainAccountView,
    *,
    deployment: descriptor.DeploymentRef,
    updates: Sequence[codec.UpdateBlock] = (),
    spend: codec.SpendPayload | None = None,
    chunk_size: int = 14,
    pq_changes: Sequence[descriptor.PqChangeRecord] = (),
) -> tuple[PreparedTx, ...]:
    """Assemble minimal `(to, calldata)` transactions to initialize, catch up, and optionally spend.

    `updates` are the pending update blocks in order, the first one at the next update nonce of the copy.
    `pq_changes` are the pending certificates (`pending_pq_changes`): each is sent as its own `glaux.pqCert` right
    after the update it is recorded after, with the opening the copy reads at that point (`_pq_cert_calldata`).
    Every operation must open the state the one before it leaves (`_require_operations_chain`), so no planned
    transaction reverts with `BadConfig()`; a certificate without its signed bytes raises `SignerError`. A descriptor
    records no `glaux.migra` tail, so no plan moves another copy to a module: its certificates alone are replayed.

    With a spend, the updates after the last certificate travel in one `updateAndSpend` (the excess beyond
    `chunk_size` first, through `glaux.config`); everything before goes out one transaction per operation.
    """
    descriptor.validate_deployment(deployment)
    if type(chunk_size) is not int or not (1 <= chunk_size <= 255):
        raise SignerError(f"chunk_size must be an integer in [1, 255], got {chunk_size}")

    birth_seg: codec.BirthSegment | None = None
    birth_c: bytes = crypto.ZERO_WORD
    if view.needs_birth:
        if view.birth is None:
            raise SignerError("view.needs_birth is True but view.birth is missing")
        birth_seg, consumed = codec.parse_birth_segment(view.birth.segment_bytes, 0)
        if consumed != len(view.birth.segment_bytes):
            raise SignerError("view.birth.segment_bytes contains trailing bytes")
        birth_c = view.birth.commitment

    start_nonce = 0 if birth_seg is not None or view.state is None else view.state.update_nonce
    steps = _interleave_steps(start_nonce, tuple(updates), tuple(pq_changes))
    met = _require_operations_chain(view, deployment, birth_seg, steps, spend)
    mode_pq = birth_seg.opening.n == 0 if birth_seg is not None else view.state is not None and view.state.mode_pq
    txs: list[PreparedTx] = []
    needs_birth = view.needs_birth

    def _emit_entry_or_direct(account_calldata: bytes, desc: str) -> None:
        nonlocal needs_birth
        if needs_birth:
            payload = codec.encode_entry_payload(
                codec.EntryPayload(c=birth_c, birth=birth_seg, account_calldata=account_calldata)
            )
            txs.append(PreparedTx(to=deployment.entry, calldata=payload, description=f"entry(birth)+{desc}"))
            needs_birth = False
        else:
            txs.append(PreparedTx(to=view.account, calldata=account_calldata, description=desc))

    def _emit_step(position: int) -> None:
        step = steps[position]
        if step.block is not None:
            _emit_entry_or_direct(codec.encode_config_calldata(step.block), step.label)
        elif step.change is not None:
            _emit_entry_or_direct(_pq_cert_calldata(met[position], step.change, mode_pq=mode_pq), step.label)

    if spend is not None:
        # A certificate or module change must be delivered separately before batching the remaining updates.
        last_separate = max(
            (pos for pos, step in enumerate(steps) if step.block is None or step.block.op == crypto.OP_SET_MODULE),
            default=-1,
        )
        for position in range(last_separate + 1):
            _emit_step(position)
        tail = list(range(last_separate + 1, len(steps)))
        if not tail:
            _emit_entry_or_direct(codec.encode_spend_calldata(spend), "spend")
        else:
            # Deliver excess updates beyond one `updateAndSpend` chunk first via `SEL_CONFIG`.
            prefix_count = max(0, len(tail) - chunk_size)
            for position in tail[:prefix_count]:
                _emit_step(position)
            # Every step after the last certificate is an update block.
            tail_blocks = tuple(
                block for position in tail[prefix_count:] if (block := steps[position].block) is not None
            )
            uas = codec.UpdateAndSpendPayload(updates=tail_blocks, spend=spend)
            _emit_entry_or_direct(
                codec.encode_update_and_spend_calldata(uas),
                f"updateAndSpend({len(tail_blocks)})",
            )
    else:
        if not steps:
            if needs_birth:
                _emit_entry_or_direct(b"", "birth-only")
        else:
            for position in range(len(steps)):
                _emit_step(position)

    return tuple(txs)


def export_descriptor_from_view(
    view: chain.ChainAccountView,
    *,
    deployment: descriptor.DeploymentRef,
    protocol_version: str = descriptor.DEFAULT_PROTOCOL_VERSION,
    allow_mode_pq: bool = False,
) -> descriptor.RecoveryDescriptor:
    """Build and validate a non-secret `RecoveryDescriptor` from a reconstructed `ChainAccountView`.

    The certificates the view lists are exported as `pq_changes`, each at its place between the updates.

    A view under MODE_PQ is refused unless `allow_mode_pq` is True: module code governs such an account, so the
    snapshot would pin a state word and a root that nothing authenticates against the active module. A view whose
    verified live `pq_epoch` is ahead of the certificates it lists is refused as well: its snapshot would be
    ahead of the history written next to it.
    """
    descriptor.validate_deployment(deployment)
    if type(allow_mode_pq) is not bool:
        raise TypeError(f"allow_mode_pq must be bool, not {type(allow_mode_pq).__name__}")
    if view.birth is None or view.state is None or view.needs_birth or not view.deployed or not view.state.anchored:
        raise SignerError("cannot export descriptor from an uninitialized ChainAccountView")
    if view.state.mode_pq and not allow_mode_pq:
        raise SignerError(
            "cannot export a descriptor from an account under MODE_PQ: its curve view and its pqRoot are not "
            "authenticated against the active module (allow_mode_pq overrides)"
        )

    base_desc = descriptor.RecoveryDescriptor(
        schema=descriptor.DESCRIPTOR_SCHEMA,
        protocol_version=protocol_version,
        account=view.account,
        deployment=deployment,
        birth=view.birth,
        updates=view.updates,
        snapshots=(),
        pq_changes=view.pq_changes,
    )
    derived = descriptor.validate_descriptor(base_desc)
    if view.state.update_nonce != derived.update_nonce:
        raise SignerError(
            f"view live updateNonce={view.state.update_nonce} disagrees with its history ({derived.update_nonce})"
        )
    # A certificate moves the root and the epoch together (Specification §7.7, §7.9): the snapshot must carry the
    # live epoch verified by the chain reader, not the epoch derived from classical history alone.
    snap_pq_epoch = derived.pq_epoch if view.pq_epoch is None else view.pq_epoch
    if view.state.pq_root != derived.pq_root and snap_pq_epoch <= derived.pq_epoch:
        raise SignerError("live pqRoot moved but the view carries no verified live pq_epoch")
    if snap_pq_epoch > derived.pq_epoch:
        # The copy ran a certificate the view does not list (a view reconciled with a descriptor that lacks it):
        # the snapshot would name an epoch no state of the exported history reaches.
        raise SignerError(
            f"view live pq_epoch={snap_pq_epoch} is ahead of the certificates it lists (pq_epoch={derived.pq_epoch}): "
            "the snapshot would be ahead of the exported history"
        )
    # Past the two checks above the live root is the derived one: the derived commitment is the live commitment.
    snap = descriptor.NetworkSnapshot(
        chain_id=view.chain_id,
        block_number=view.block_number,
        block_hash=view.block_hash,
        update_nonce=view.state.update_nonce,
        pq_epoch=snap_pq_epoch,
        commitment=derived.commitment,
        pq_root=view.state.pq_root,
        mode_pq=view.state.mode_pq,
    )
    full_desc = descriptor.RecoveryDescriptor(
        schema=base_desc.schema,
        protocol_version=base_desc.protocol_version,
        account=base_desc.account,
        deployment=base_desc.deployment,
        birth=base_desc.birth,
        updates=base_desc.updates,
        snapshots=(snap,),
        pq_changes=base_desc.pq_changes,
    )
    descriptor.validate_descriptor(full_desc)
    return full_desc


def _merge_pq_changes(
    base_changes: Sequence[descriptor.PqChangeRecord],
    incoming_changes: Sequence[descriptor.PqChangeRecord],
) -> tuple[descriptor.PqChangeRecord, ...]:
    """Join the certificates of two histories by epoch, the same way whatever the order of the two sides.

    One epoch names one reserve change: two records of it must install the same fingerprints. Two copies may have
    run it at different places between the updates (a certificate signs roots, not an update nonce, and an update
    signs no root), so the earliest place is kept. A record carrying the signed certificate wins over one without;
    of two certificates, the smaller encoding is kept.
    """
    by_epoch: dict[int, descriptor.PqChangeRecord] = {}
    for change in (*base_changes, *incoming_changes):
        prev = by_epoch.get(change.pq_epoch)
        if prev is None:
            by_epoch[change.pq_epoch] = change
            continue
        if prev.key_ids != change.key_ids:
            raise descriptor.DescriptorError(f"conflicting pq_changes at pq_epoch={change.pq_epoch}")
        certificates = [raw for raw in (prev.certificate, change.certificate) if raw]
        by_epoch[change.pq_epoch] = descriptor.PqChangeRecord(
            after_update_nonce=min(prev.after_update_nonce, change.after_update_nonce),
            pq_epoch=change.pq_epoch,
            key_ids=change.key_ids,
            certificate=min(certificates) if certificates else b"",
        )
    return tuple(by_epoch[epoch] for epoch in sorted(by_epoch))


def _merged_anchors(
    update_nonce: int, variants: Sequence[descriptor.UpdateRecord]
) -> tuple[descriptor.TxAnchor, ...]:
    """Join the `published_on` anchors of every variant of one update, one per chain, ordered by chain id."""
    anchors_by_chain: dict[int, descriptor.TxAnchor] = {}
    for variant in variants:
        for anchor in variant.published_on:
            if anchors_by_chain.setdefault(anchor.chain_id, anchor) != anchor:
                raise descriptor.DescriptorError(
                    f"conflicting published_on anchor at update_nonce={update_nonce} chain_id={anchor.chain_id}"
                )
    return tuple(anchors_by_chain[cid] for cid in sorted(anchors_by_chain))


def _reconciled_block_bytes(
    state: descriptor.DerivedAccountState, update_nonce: int, variants: Sequence[descriptor.UpdateRecord]
) -> bytes:
    """Pick the transport bytes of one update that open `state`, rebuilding a classical opening when none does."""
    parsed: list[tuple[bytes, codec.UpdateBlock]] = []
    for raw in sorted({variant.block_bytes for variant in variants}):
        try:
            block, consumed = codec.parse_update_block(raw, 0)
        except (codec.CodecError, ValueError, TypeError) as exc:
            raise descriptor.DescriptorError(f"invalid UpdateBlock at update_nonce={update_nonce}: {exc}") from exc
        if consumed != len(raw):
            raise descriptor.DescriptorError(f"UpdateBlock at update_nonce={update_nonce} has trailing bytes")
        parsed.append((raw, block))
    for raw, block in parsed:
        if _update_opens(state, block):
            return raw
    raw, block = parsed[0]
    if block.op == crypto.OP_INIT_RESERVE:
        raise descriptor.DescriptorError(
            f"update_nonce={update_nonce} INIT_RESERVE opens no state of the merged history: it signs the root it "
            "opens, so its opening cannot be rebuilt"
        )
    opening = block.opening
    try:
        new_opening = codec.CurveOpening(
            n=state.n,
            i0=opening.i0,
            i1=opening.i1,
            kind0=opening.kind0,
            key0=opening.key0,
            kind1=opening.kind1,
            key1=opening.key1,
            slot_hashes=state.slot_hashes,
            x=crypto.x_hash(state.pq_root, state.salt),
            c=state.commitment,
        )
        rebuilt = codec.rebuild_update_block_opening(
            block, new_opening=new_opening, new_pq_root=state.pq_root, new_old_salt=state.salt
        )
        return codec.encode_update_block(rebuilt)
    except (codec.CodecError, ValueError, TypeError) as exc:
        raise descriptor.DescriptorError(
            f"update_nonce={update_nonce} cannot be reconciled with the merged history: {exc}"
        ) from exc


def _reconcile_updates(
    birth_desc: descriptor.RecoveryDescriptor,
    variants_by_nonce: dict[int, list[descriptor.UpdateRecord]],
    merged_changes: tuple[descriptor.PqChangeRecord, ...],
) -> tuple[descriptor.UpdateRecord, ...]:
    """Replay the merged order and return one record per update nonce whose opening opens the state it meets.

    The running state `(n, slot_hashes, pq_root, salt, commitment)` starts at the birth, moves with every chosen
    update and with every certificate of `merged_changes` at its place. Signatures were verified on both inputs
    and are verified again on the merged descriptor: here the replay runs for the states alone.
    """
    state = descriptor.birth_state(birth_desc, verify_signatures=False)
    next_change = 0

    def apply_changes(after: int) -> None:
        nonlocal state, next_change
        while next_change < len(merged_changes) and merged_changes[next_change].after_update_nonce == after:
            state = descriptor.apply_pq_change(state, merged_changes[next_change], verify_signatures=False)
            next_change += 1

    apply_changes(0)
    merged: list[descriptor.UpdateRecord] = []
    for update_nonce in sorted(variants_by_nonce):
        variants = variants_by_nonce[update_nonce]
        record = descriptor.UpdateRecord(
            update_nonce=update_nonce,
            op=variants[0].op,
            block_bytes=_reconciled_block_bytes(state, update_nonce, variants),
            published_on=_merged_anchors(update_nonce, variants),
        )
        state = descriptor.apply_update(state, record, verify_signatures=False)
        merged.append(record)
        apply_changes(update_nonce)
    return tuple(merged)


def merge_descriptors(
    base: descriptor.RecoveryDescriptor,
    incoming: descriptor.RecoveryDescriptor,
) -> descriptor.RecoveryDescriptor:
    """Merge two validated descriptors for the same account while rejecting equivocation.

    The updates, certificates and snapshots of the result do not depend on the order of the two sides; the birth
    anchor and the protocol version of `base` win. Every update nonce collects the records of both sides
    (`variants_by_nonce`): they
    must share one signed identity and op label, and their `published_on` anchors are joined by chain. The
    certificates are joined by epoch (`_merge_pq_changes`). The history is then replayed in the merged order, and
    each update keeps the variant whose transport opening opens the state reached there, certificates included;
    when none does, the opening of a classical block is rebuilt for that state (its votes do not sign it). An
    `INIT_RESERVE` signs the root it opens, so one that opens no variant of that state raises `DescriptorError`.
    """
    descriptor.validate_descriptor(base)
    descriptor.validate_descriptor(incoming)
    if base.account != incoming.account or base.deployment != incoming.deployment:
        raise descriptor.DescriptorError("cannot merge descriptors for different accounts or deployments")
    if base.birth.commitment != incoming.birth.commitment or base.birth.segment_bytes != incoming.birth.segment_bytes:
        raise descriptor.DescriptorError("cannot merge descriptors with conflicting birth records")

    base_anchor = base.birth.anchor
    incoming_anchor = incoming.birth.anchor
    if (
        base_anchor is not None
        and incoming_anchor is not None
        and base_anchor.chain_id == incoming_anchor.chain_id
        and base_anchor != incoming_anchor
    ):
        raise descriptor.DescriptorError(f"conflicting birth anchors on chain_id={base_anchor.chain_id}")
    merged_anchor = base_anchor if base_anchor is not None else incoming_anchor
    merged_birth = descriptor.BirthRecord(
        commitment=base.birth.commitment,
        segment_bytes=base.birth.segment_bytes,
        anchor=merged_anchor,
    )

    variants_by_nonce: dict[int, list[descriptor.UpdateRecord]] = {}
    for record in (*base.updates, *incoming.updates):
        variants = variants_by_nonce.setdefault(record.update_nonce, [])
        descriptor.check_no_equivocation(variants, record)
        variants.append(record)

    merged_changes = _merge_pq_changes(base.pq_changes, incoming.pq_changes)
    merged_updates = _reconcile_updates(
        descriptor.RecoveryDescriptor(
            schema=base.schema,
            protocol_version=base.protocol_version,
            account=base.account,
            deployment=base.deployment,
            birth=merged_birth,
            updates=(),
            snapshots=(),
        ),
        variants_by_nonce,
        merged_changes,
    )

    if base.migra is not None and incoming.migra is not None and base.migra != incoming.migra:
        raise descriptor.DescriptorError("conflicting descriptor MIGRA payloads")
    merged = descriptor.RecoveryDescriptor(
        schema=base.schema,
        protocol_version=base.protocol_version,
        account=base.account,
        deployment=base.deployment,
        birth=merged_birth,
        updates=merged_updates,
        snapshots=descriptor.merge_snapshots((*base.snapshots, *incoming.snapshots)),
        migra=base.migra or incoming.migra,
        pq_changes=merged_changes,
    )
    descriptor.validate_descriptor(merged)
    return merged
