"""secp256k1: the verification rule of kinds 3 and 4 and a deterministic test signer.

`recover` follows the `ecrecover` precompile: `x = r` (never `r + n`), the parity
selects `y`, and the result is `Q = r^-1 (sR - zG)`; a failure is None (the
precompile returns no data and Solidity reads `address(0)`). `verify` adds the
rules of spec §5.2 for EIP-2098 signatures `r ‖ vs`: a 20-byte non-zero address,
`1 <= r < n`, the parity bit split off `vs` before `1 <= s <= floor(n/2)`, and a
recovered address equal to the key.

The point arithmetic is written here (Jacobian coordinates), independent of the
signing library; `sign` uses `eth_keys` (RFC 6979, low-s) and checks its output
with both verifiers.
"""

import hashlib
from typing import Final

from eth_keys import keys
from eth_utils import keccak

from .errors import require_bytes, require_int

P: Final = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N: Final = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
B: Final = 7
GX: Final = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY: Final = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
HALF_N: Final = N // 2

ADDRESS_LENGTH: Final = 20
SCALAR_LENGTH: Final = 32
_PARITY_SHIFT: Final = 255
_S_MASK: Final = (1 << _PARITY_SHIFT) - 1
_SEED_DOMAIN: Final = b"glaux.oracle.secp256k1.seed"

_Jacobian = tuple[int, int, int]
_INFINITY: Final[_Jacobian] = (0, 1, 0)


def _double(point: _Jacobian) -> _Jacobian:
    """Point doubling on `y^2 = x^3 + 7` in Jacobian coordinates."""
    x, y, z = point
    if z == 0 or y == 0:
        return _INFINITY
    ysq = y * y % P
    s = 4 * x * ysq % P
    m = 3 * x * x % P
    nx = (m * m - 2 * s) % P
    ny = (m * (s - nx) - 8 * ysq * ysq) % P
    return nx, ny, 2 * y * z % P


def _add(left: _Jacobian, right: _Jacobian) -> _Jacobian:
    """Point addition in Jacobian coordinates."""
    if left[2] == 0:
        return right
    if right[2] == 0:
        return left
    x1, y1, z1 = left
    x2, y2, z2 = right
    z1sq, z2sq = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2sq % P, x2 * z1sq % P
    s1, s2 = y1 * z2sq * z2 % P, y2 * z1sq * z1 % P
    if u1 == u2:
        return _double(left) if s1 == s2 else _INFINITY
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h2 = h * h % P
    h3 = h * h2 % P
    u1h2 = u1 * h2 % P
    nx = (r * r - h3 - 2 * u1h2) % P
    ny = (r * (u1h2 - nx) - s1 * h3) % P
    return nx, ny, h * z1 * z2 % P


def _multiply(point: _Jacobian, scalar: int) -> _Jacobian:
    """Double-and-add scalar multiplication (scalar reduced modulo n)."""
    result = _INFINITY
    addend = point
    scalar %= N
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _double(addend)
        scalar >>= 1
    return result


def _affine(point: _Jacobian) -> tuple[int, int] | None:
    """Affine coordinates, or None for the point at infinity."""
    x, y, z = point
    if z == 0:
        return None
    inverse = pow(z, -1, P)
    inverse2 = inverse * inverse % P
    return x * inverse2 % P, y * inverse2 * inverse % P


def address_of_point(x: int, y: int) -> bytes:
    """Ethereum address of a public point: the last 20 bytes of keccak256(x ‖ y)."""
    return keccak(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[12:]


def recover(digest32: bytes, r: int, s: int, parity: int) -> bytes | None:
    """`ecrecover(digest, 27 + parity, r, s)`: the signer's address, or None when the precompile fails."""
    require_bytes("digest32", digest32, 32)
    for name, value in (("r", r), ("s", s), ("parity", parity)):
        require_int(name, value)
    if parity not in (0, 1) or not (1 <= r < N and 1 <= s < N):
        return None
    alpha = (r * r * r + B) % P
    beta = pow(alpha, (P + 1) // 4, P)
    if beta * beta % P != alpha:
        return None
    y = beta if beta % 2 == parity else P - beta
    z = int.from_bytes(digest32, "big") % N
    r_inverse = pow(r, -1, N)
    u1 = (-z * r_inverse) % N
    u2 = (s * r_inverse) % N
    q = _add(_multiply((GX, GY, 1), u1), _multiply((r, y, 1), u2))
    affine = _affine(q)
    if affine is None:
        return None
    return address_of_point(*affine)


def verify(address: bytes, digest32: bytes, r: bytes, vs: bytes) -> bool:
    """The kind-3 rule on `digest32`: EIP-2098 `r ‖ vs`, low-s, non-zero key, recovery equal to the key."""
    for name, value in (("address", address), ("digest32", digest32), ("r", r), ("vs", vs)):
        require_bytes(name, value)
    if len(address) != ADDRESS_LENGTH or address == bytes(ADDRESS_LENGTH) or len(digest32) != 32:
        return False
    if len(r) != SCALAR_LENGTH or len(vs) != SCALAR_LENGTH:
        return False
    r_value = int.from_bytes(r, "big")
    vs_value = int.from_bytes(vs, "big")
    parity, s_value = vs_value >> _PARITY_SHIFT, vs_value & _S_MASK
    if not (1 <= r_value < N and 1 <= s_value <= HALF_N):
        return False
    recovered = recover(digest32, r_value, s_value, parity)
    return recovered is not None and recovered != bytes(ADDRESS_LENGTH) and recovered == address


def address_of(sk: bytes) -> bytes:
    """The address of a 32-byte secret scalar in [1, n)."""
    require_bytes("sk", sk, SCALAR_LENGTH)
    scalar = int.from_bytes(sk, "big")
    if not 1 <= scalar < N:
        raise ValueError("a secp256k1 secret scalar must be in [1, n)")
    point = _affine(_multiply((GX, GY, 1), scalar))
    if point is None:
        raise RuntimeError("a non-zero scalar below n cannot give infinity")
    return address_of_point(*point)


def keypair(seed: bytes) -> tuple[bytes, bytes]:
    """A deterministic test key from a seed: `(sk, address)`, the scalar derived with SHA-256 into [1, n)."""
    require_bytes("seed", seed)
    scalar = int.from_bytes(hashlib.sha256(_SEED_DOMAIN + seed).digest(), "big") % (N - 1) + 1
    sk = scalar.to_bytes(SCALAR_LENGTH, "big")
    return sk, address_of(sk)


def sign(sk: bytes, digest32: bytes) -> tuple[bytes, bytes]:
    """RFC 6979 low-s signature in EIP-2098 form `(r, vs)`, checked by the library and by `verify`."""
    require_bytes("digest32", digest32, 32)
    address = address_of(sk)
    private = keys.PrivateKey(sk)
    signature = private.sign_msg_hash(digest32)
    if not signature.verify_msg_hash(digest32, private.public_key):
        raise RuntimeError("the library rejected its own signature")
    if signature.s > HALF_N:
        raise RuntimeError("the library returned a high-s signature")
    r = signature.r.to_bytes(SCALAR_LENGTH, "big")
    vs = (signature.s | signature.v << _PARITY_SHIFT).to_bytes(SCALAR_LENGTH, "big")
    if not verify(address, digest32, r, vs):
        raise RuntimeError("a fresh secp256k1 signature failed the verification rule")
    return r, vs
