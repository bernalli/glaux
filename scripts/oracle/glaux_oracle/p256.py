"""NIST P-256 (secp256r1): the verification rule of kinds 1 and 2 and a deterministic test signer.

`verify` is the precompile rule of spec §5.2: the key is a finite point of the curve
with both coordinates in the field, `1 <= r, s < n`, and the ECDSA equation holds on
the 32-byte message. Both `s` and `n - s` are accepted (no low-s rule). Malformed
input answers False and never raises, so every backend gives the same verdict.

`sign` uses the deterministic nonces of RFC 6979 through `cryptography`
(`deterministic_signing=True`), checked against the RFC 6979 §A.2.5 known answer
when the module is imported (PP-28): the same digest always gives the same bytes.
"""

import hashlib
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from .errors import require_bytes

P: Final = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N: Final = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
A: Final = P - 3
B: Final = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX: Final = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY: Final = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

KEY_LENGTH: Final = 64
SCALAR_LENGTH: Final = 32
MESSAGE_LENGTH: Final = 32
_SEED_DOMAIN: Final = b"glaux.oracle.p256.seed"


def is_on_curve(x: int, y: int) -> bool:
    """True when `(x, y)` has both coordinates in [0, p) and satisfies `y^2 = x^3 - 3x + b` (never infinity)."""
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def verify(key: bytes, message: bytes, r: bytes, s: bytes) -> bool:
    """The P-256 rule on a 32-byte message: the verdict of the precompile `0x100` and of the software verifier."""
    for name, value in (("key", key), ("message", message), ("r", r), ("s", s)):
        require_bytes(name, value)
    if len(key) != KEY_LENGTH or len(message) != MESSAGE_LENGTH:
        return False
    if len(r) != SCALAR_LENGTH or len(s) != SCALAR_LENGTH:
        return False
    r_value, s_value = int.from_bytes(r, "big"), int.from_bytes(s, "big")
    if not (1 <= r_value < N and 1 <= s_value < N):
        return False
    x, y = int.from_bytes(key[:32], "big"), int.from_bytes(key[32:], "big")
    if not is_on_curve(x, y):
        return False
    try:
        public = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        public.verify(utils.encode_dss_signature(r_value, s_value), message, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except (InvalidSignature, ValueError):
        return False
    return True


def _private_key(sk: bytes) -> ec.EllipticCurvePrivateKey:
    """The library key of a 32-byte scalar in [1, n)."""
    require_bytes("sk", sk, SCALAR_LENGTH)
    scalar = int.from_bytes(sk, "big")
    if not 1 <= scalar < N:
        raise ValueError("a P-256 secret scalar must be in [1, n)")
    return ec.derive_private_key(scalar, ec.SECP256R1())


def public_key(sk: bytes) -> bytes:
    """The 64-byte key material `x ‖ y` of a secret scalar."""
    numbers = _private_key(sk).public_key().public_numbers()
    return numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")


def keypair(seed: bytes) -> tuple[bytes, bytes]:
    """A deterministic test key from a seed: `(sk, x ‖ y)`, the scalar derived with SHA-256 into [1, n)."""
    require_bytes("seed", seed)
    scalar = int.from_bytes(hashlib.sha256(_SEED_DOMAIN + seed).digest(), "big") % (N - 1) + 1
    sk = scalar.to_bytes(SCALAR_LENGTH, "big")
    return sk, public_key(sk)


def sign(sk: bytes, digest32: bytes) -> tuple[bytes, bytes]:
    """RFC 6979 signature `(r, s)` of a 32-byte message, verified by the library before it is returned."""
    require_bytes("digest32", digest32, MESSAGE_LENGTH)
    private = _private_key(sk)
    algorithm = ec.ECDSA(utils.Prehashed(hashes.SHA256()), deterministic_signing=True)
    der = private.sign(digest32, algorithm)
    private.public_key().verify(der, digest32, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r_value, s_value = utils.decode_dss_signature(der)
    r, s = r_value.to_bytes(SCALAR_LENGTH, "big"), s_value.to_bytes(SCALAR_LENGTH, "big")
    if not verify(public_key(sk), digest32, r, s):
        raise RuntimeError("a fresh P-256 signature failed the verification rule")
    return r, s


def _check_rfc6979() -> None:
    """RFC 6979 §A.2.5 (P-256, SHA-256, message "sample"): the library must give the published (r, s)."""
    sk = bytes.fromhex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721")
    r, s = sign(sk, hashlib.sha256(b"sample").digest())
    expected_r = bytes.fromhex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716")
    expected_s = bytes.fromhex("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")
    if (r, s) != (expected_r, expected_s):
        raise RuntimeError("cryptography does not sign P-256 deterministically as RFC 6979")


_check_rfc6979()
