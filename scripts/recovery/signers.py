"""Independent classical signers, operation builders, and descriptor merge helpers."""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_keys import keys as eth_keys
from eth_keys.exceptions import BadSignature, ValidationError

from . import chain, codec, crypto, descriptor

P256_N: Final = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
SECP256K1_N: Final = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
WEBAUTHN_REQUIRED_FLAGS: Final = 0x05
DEFAULT_WEBAUTHN_FIELDS: Final = b'"origin":"https://glaux.local","crossOrigin":false'


class SignerError(ValueError):
    """Raised when signer configuration, key material, or signing inputs are invalid."""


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


def _webauthn_message_hash(digest: bytes, authenticator_data: bytes, client_data_fields: bytes) -> bytes:
    crypto.require_bytes("digest", digest, crypto.WORD_LEN)
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=")
    client_data_json = b'{"type":"webauthn.get","challenge":"' + challenge + b'",' + client_data_fields + b"}"
    client_hash = hashlib.sha256(client_data_json).digest()
    return hashlib.sha256(authenticator_data + client_hash).digest()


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
        if int.from_bytes(digest, "big") in (0, P256_N):
            raise SignerError("WebAuthn challenge digest cannot be 0 or N_P256")
        msg_hash = _webauthn_message_hash(digest, self._ad, self._fields)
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
        if int.from_bytes(digest, "big") in (0, SECP256K1_N) or int.from_bytes(target, "big") in (0, SECP256K1_N):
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


def _verify_p256_raw(public_key: bytes, msg_hash: bytes, r_bytes: bytes, s_bytes: bytes) -> bool:
    if len(public_key) != 64:
        return False
    h_int = int.from_bytes(msg_hash, "big")
    if h_int in (0, P256_N):
        return False
    r_int = int.from_bytes(r_bytes, "big")
    s_int = int.from_bytes(s_bytes, "big")
    if not (1 <= r_int < P256_N and 1 <= s_int < P256_N):
        return False
    x_int = int.from_bytes(public_key[:32], "big")
    y_int = int.from_bytes(public_key[32:], "big")
    try:
        pub = ec.EllipticCurvePublicNumbers(x_int, y_int, ec.SECP256R1()).public_key()
        der = utils.encode_dss_signature(r_int, s_int)
        pub.verify(der, msg_hash, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except (ValueError, InvalidSignature):
        return False
    return True


def verify_curve_sig(
    account: bytes,
    kind: int,
    public_key: bytes,
    digest: bytes,
    sig: codec.CurveSig,
) -> bool:
    """Locally verify a classical `CurveSig` under the exact rules of `GlauxVerify.sol`.

    `digest` is the EIP-191 wrapped digest for kinds 1–3 and the EIP-712 struct hash of the readable typed struct for
    kind 4, which is checked against `eip712_typed_digest(account, digest)`.
    """
    crypto.require_bytes("account", account, crypto.ADDRESS_LEN)
    crypto.require_bytes("digest", digest, crypto.WORD_LEN)
    if type(sig) is not codec.CurveSig:
        raise TypeError(f"expected CurveSig, got {type(sig).__name__}")
    if kind not in crypto.VALID_KINDS or sig.kind != kind:
        return False
    if kind != crypto.KIND_P256_WEBAUTHN and (sig.authenticator_data or sig.client_data_fields):
        return False
    if kind == crypto.KIND_P256_RAW:
        return _verify_p256_raw(public_key, digest, sig.word0, sig.word1)
    if kind == crypto.KIND_P256_WEBAUTHN:
        if not crypto.MIN_AD_LEN <= len(sig.authenticator_data) <= crypto.MAX_AD_LEN:
            return False
        if len(sig.client_data_fields) > crypto.MAX_CF_LEN:
            return False
        if sig.authenticator_data[32] & WEBAUTHN_REQUIRED_FLAGS != WEBAUTHN_REQUIRED_FLAGS:
            return False
        msg_hash = _webauthn_message_hash(digest, sig.authenticator_data, sig.client_data_fields)
        return _verify_p256_raw(public_key, msg_hash, sig.word0, sig.word1)

    # secp256k1 raw (3) or EIP-712 typed struct (4)
    if len(public_key) != crypto.ADDRESS_LEN or public_key == crypto.ZERO_ADDRESS:
        return False
    target = crypto.eip712_typed_digest(account, digest) if kind == crypto.KIND_SECP256K1_EIP712 else digest
    if int.from_bytes(target, "big") in (0, SECP256K1_N):
        return False
    r_int = int.from_bytes(sig.word0, "big")
    vs_int = int.from_bytes(sig.word1, "big")
    s_int = vs_int & ((1 << 255) - 1)
    v_bit = vs_int >> 255
    if not (1 <= r_int < SECP256K1_N and 1 <= s_int <= SECP256K1_N // 2):
        return False
    try:
        eth_sig = eth_keys.Signature(vrs=(v_bit, r_int, s_int))
        recovered = eth_sig.recover_public_key_from_msg_hash(target).to_canonical_address()
    except (BadSignature, ValidationError, ValueError):
        return False
    return recovered != crypto.ZERO_ADDRESS and recovered == public_key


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
) -> tuple[bytes, bytes, codec.BirthSegment]:
    """Build and sign a deterministic `BirthSegment`, returning `(account, commitment, BirthSegment)`."""
    descriptor.validate_deployment(deployment)
    n = len(curve_signers)
    if n not in (3, 4):
        raise SignerError(f"birth requires 3 or 4 classical signers, got {n}")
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
    c0 = crypto.config_commitment(n, slot_hashes, x_val)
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
    segment = codec.BirthSegment(opening=opening, curve_proofs=tuple(curve_proofs), pq_proofs=tuple(pq_proofs))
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
) -> tuple[codec.UpdateBlock, descriptor.DerivedAccountState]:
    """Build and sign a classical `REPLACE`, `ADD`, or `REMOVE` `UpdateBlock`."""
    if op not in (crypto.OP_REPLACE, crypto.OP_ADD, crypto.OP_REMOVE):
        raise SignerError(f"unsupported classical update op {op}")
    crypto.require_bytes("new_salt", new_salt, crypto.WORD_LEN)
    if state.update_nonce >= crypto.MAX_UPDATE_NONCE:
        raise SignerError("update_nonce overflow")

    opening, i0, s0, i1, s1 = _build_curve_opening(state, voter0, voter1)
    next_nonce = state.update_nonce + 1
    new_hashes = list(state.slot_hashes)
    new_n = state.n

    if op == crypto.OP_REMOVE:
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

    def _vote(voter_index: int, voter: CurveSigner) -> codec.CurveSig:
        # Kinds 1–3 sign the slot-bound vote over the operation digest; kind 4 signs the readable `GlauxConfigVote`.
        return _sign_payload(
            voter,
            state.account,
            crypto.vote_digest(state.account, op_digest, voter_index, voter.slot_hash),
            crypto.config_vote_struct_hash(next_nonce, op, index, subject, new_salt, voter_index, voter.slot_hash),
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
    )
    next_x = crypto.x_hash(state.pq_root, new_salt)
    next_c = crypto.config_commitment(new_n, new_hashes, next_x)
    next_state = descriptor.DerivedAccountState(
        account=state.account,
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


def _require_first_operation_opens(
    view: chain.ChainAccountView,
    deployment: descriptor.DeploymentRef,
    birth_seg: codec.BirthSegment | None,
    updates: Sequence[codec.UpdateBlock],
    spend: codec.SpendPayload | None,
) -> None:
    """Fail closed when the first planned operation cannot open the state it meets on this chain (§7.4)."""
    if updates:
        opening_c = updates[0].opening.c
    elif spend is not None:
        opening_c = spend.opening.c
    else:
        return
    first_root = updates[0].pq_root if updates else None
    if birth_seg is not None:
        if opening_c != birth_seg.opening.c or first_root not in (None, birth_seg.opening.pq_root):
            raise SignerError("first operation does not open the birth configuration")
        return
    live = view.state
    if live is None or not view.deployed or not live.anchored:
        raise SignerError("view without a pending birth must carry live anchored state")
    if live.mode_pq or live.lock or live.upgraded:
        raise SignerError("live state forbids classical updates and spends (MODE_PQ, LOCK or UPGRADED set)")
    if first_root is not None and first_root != live.pq_root:
        raise SignerError("first update block opens a stale pqRoot; rebuild its opening (Specification §6.3)")
    if not crypto.check_commitment(live.raw_word, opening_c, view.account, deployment.init_hash):
        raise SignerError("first operation opening does not open the live commitment")


def build_catchup_transactions(
    view: chain.ChainAccountView,
    *,
    deployment: descriptor.DeploymentRef,
    updates: Sequence[codec.UpdateBlock] = (),
    spend: codec.SpendPayload | None = None,
    chunk_size: int = 14,
) -> tuple[PreparedTx, ...]:
    """Assemble minimal `(to, calldata)` transactions to initialize, catch up, and optionally spend."""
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

    remaining = list(updates)
    _require_first_operation_opens(view, deployment, birth_seg, remaining, spend)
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

    if spend is not None:
        if not remaining:
            _emit_entry_or_direct(codec.encode_spend_calldata(spend), "spend")
        else:
            # Deliver excess updates beyond one `updateAndSpend` chunk first via `SEL_CONFIG`.
            prefix_count = max(0, len(remaining) - chunk_size)
            for idx in range(prefix_count):
                _emit_entry_or_direct(codec.encode_config_calldata(remaining[idx]), f"config[{idx}]")
            tail_blocks = tuple(remaining[prefix_count:])
            uas = codec.UpdateAndSpendPayload(updates=tail_blocks, spend=spend)
            _emit_entry_or_direct(
                codec.encode_update_and_spend_calldata(uas),
                f"updateAndSpend({len(tail_blocks)})",
            )
    else:
        if not remaining:
            if needs_birth:
                _emit_entry_or_direct(b"", "birth-only")
        else:
            for idx, blk in enumerate(remaining):
                _emit_entry_or_direct(codec.encode_config_calldata(blk), f"config[{idx}]")

    return tuple(txs)


def export_descriptor_from_view(
    view: chain.ChainAccountView,
    *,
    deployment: descriptor.DeploymentRef,
    protocol_version: str = "0.1.1",
) -> descriptor.RecoveryDescriptor:
    """Build and validate a non-secret `RecoveryDescriptor` from a reconstructed `ChainAccountView`."""
    descriptor.validate_deployment(deployment)
    if view.birth is None or view.state is None or view.needs_birth or not view.deployed or not view.state.anchored:
        raise SignerError("cannot export descriptor from an uninitialized ChainAccountView")

    base_desc = descriptor.RecoveryDescriptor(
        schema=descriptor.DESCRIPTOR_SCHEMA,
        protocol_version=protocol_version,
        account=view.account,
        deployment=deployment,
        birth=view.birth,
        updates=view.updates,
        snapshots=(),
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
    snap_commitment = derived.commitment
    if not view.state.mode_pq and view.state.pq_root != derived.pq_root:
        snap_commitment = crypto.config_commitment(
            derived.n, derived.slot_hashes, crypto.x_hash(view.state.pq_root, derived.salt)
        )
    snap = descriptor.NetworkSnapshot(
        chain_id=view.chain_id,
        block_number=view.block_number,
        block_hash=view.block_hash,
        update_nonce=view.state.update_nonce,
        pq_epoch=snap_pq_epoch,
        commitment=snap_commitment,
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
    )
    descriptor.validate_descriptor(full_desc)
    return full_desc


def merge_descriptors(
    base: descriptor.RecoveryDescriptor,
    incoming: descriptor.RecoveryDescriptor,
) -> descriptor.RecoveryDescriptor:
    """Merge two validated descriptors for the same account while rejecting equivocation."""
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

    by_nonce: dict[int, descriptor.UpdateRecord] = {u.update_nonce: u for u in base.updates}
    for inc in incoming.updates:
        descriptor.check_no_equivocation(list(by_nonce.values()), inc)
        if inc.update_nonce not in by_nonce:
            by_nonce[inc.update_nonce] = inc
        else:
            existing = by_nonce[inc.update_nonce]
            anchors_by_chain: dict[int, descriptor.TxAnchor] = {a.chain_id: a for a in existing.published_on}
            for anchor in inc.published_on:
                if anchor.chain_id in anchors_by_chain and anchors_by_chain[anchor.chain_id] != anchor:
                    raise descriptor.DescriptorError(
                        f"conflicting published_on anchor at update_nonce={inc.update_nonce} chain_id={anchor.chain_id}"
                    )
                anchors_by_chain[anchor.chain_id] = anchor
            ordered_anchors = tuple(anchors_by_chain[cid] for cid in sorted(anchors_by_chain))
            by_nonce[inc.update_nonce] = descriptor.UpdateRecord(
                update_nonce=existing.update_nonce,
                op=existing.op,
                block_bytes=existing.block_bytes,
                published_on=ordered_anchors,
            )

    merged_updates = tuple(by_nonce[n] for n in sorted(by_nonce))

    snaps_by_chain: dict[int, descriptor.NetworkSnapshot] = {s.chain_id: s for s in base.snapshots}
    for snap in incoming.snapshots:
        prev = snaps_by_chain.get(snap.chain_id)
        if prev is None or prev == snap:
            snaps_by_chain[snap.chain_id] = snap
            continue
        if prev.block_number == snap.block_number:
            raise descriptor.DescriptorError(
                f"conflicting snapshot at chain_id={snap.chain_id} block={snap.block_number}"
            )
        older, newer = (prev, snap) if prev.block_number < snap.block_number else (snap, prev)
        # Neither counter ever decreases on a copy and MODE_PQ never clears (Specification §5.4).
        if (
            newer.update_nonce < older.update_nonce
            or newer.pq_epoch < older.pq_epoch
            or (older.mode_pq and not newer.mode_pq)
        ):
            raise descriptor.DescriptorError(
                f"snapshot regression at chain_id={snap.chain_id}: block {newer.block_number} is behind "
                f"block {older.block_number}"
            )
        snaps_by_chain[snap.chain_id] = newer

    merged = descriptor.RecoveryDescriptor(
        schema=base.schema,
        protocol_version=base.protocol_version,
        account=base.account,
        deployment=base.deployment,
        birth=merged_birth,
        updates=merged_updates,
        snapshots=tuple(snaps_by_chain[cid] for cid in sorted(snaps_by_chain)),
    )
    descriptor.validate_descriptor(merged)
    return merged
