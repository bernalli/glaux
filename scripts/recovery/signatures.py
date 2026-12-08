"""Offline signature verification under the rules of the account: curve key kinds 1–4 and SLH-DSA reserve keys.

The module sits below `descriptor` and `signers`, so a descriptor can be checked without any signing key material.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_keys import keys as eth_keys
from eth_keys.exceptions import BadSignature, ValidationError

from . import codec, crypto, slh

P256_N: Final = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
SECP256K1_N: Final = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
WEBAUTHN_REQUIRED_FLAGS: Final = 0x05


def webauthn_message_hash(digest: bytes, authenticator_data: bytes, client_data_fields: bytes) -> bytes:
    """Compute the P-256 message of a WebAuthn assertion whose challenge is `digest`."""
    crypto.require_bytes("digest", digest, crypto.WORD_LEN)
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=")
    client_data_json = b'{"type":"webauthn.get","challenge":"' + challenge + b'",' + client_data_fields + b"}"
    client_hash = hashlib.sha256(client_data_json).digest()
    return hashlib.sha256(authenticator_data + client_hash).digest()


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
        msg_hash = webauthn_message_hash(digest, sig.authenticator_data, sig.client_data_fields)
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


def verify_slh_sig(public_key: bytes, digest: bytes, signature: bytes) -> bool:
    """Verify an SLH-DSA-SHA2-128s possession proof over a 32-byte account digest.

    The account verifies reserve keys in pure mode with an empty context and no pre-hash, on the 32 bytes of the
    digest itself (Specification §6.1). A public key or a signature of the wrong length answers False.
    """
    crypto.require_bytes("public_key", public_key)
    crypto.require_bytes("digest", digest, crypto.WORD_LEN)
    crypto.require_bytes("signature", signature)
    if len(public_key) != crypto.SLH_PK_LEN or len(signature) != crypto.SLH_SIG_LEN:
        return False
    return slh.verify(public_key, digest, signature)
