"""Independent byte grammar, hash formulas and library signing for blind tests.

The exact client-data prefix has 36 bytes; its complete envelope has 82 bytes
of overhead. Grammar therefore pins a 1966-byte client-data-fields limit.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_abi import encode
from eth_keys import keys
from eth_utils import keccak

from scripts.oracle.glaux_oracle.errors import ErrorCode, GlauxError

ZERO = bytes(32)
ACCOUNT = bytes.fromhex("1234567890123456789012345678901234567890")
NICK = bytes.fromhex("4e59b44847b379578588920ca78fbf26c0b4956c")
PREFIX = b'{"type":"webauthn.get","challenge":"'
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SEED = 0xC20261105
TYPE_STRINGS = {
    "VOTE": "GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)",
    "SPEND": "GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)",
    "CALL": "GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)",
    "USEROP": "GlauxUserOp(bytes32 userOpHash,uint40 validUntil)",
    "MESSAGE": "GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)",
    "CONFIG": "GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)",
    "PQCERT": "GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)",
    "MIGRA": "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)",
    "PQSPEND": "GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)",
    "PQMODULE": (
        "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
    ),
    "CONFIG_VOTE": (
        "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,"
        "uint8 voterIndex,bytes32 voterSlotHash)"
    ),
    "MODULE_CONFIG_VOTE": (
        "GlauxModuleConfigVote(uint16 updateNonce,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash,"
        "bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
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
# The retired envelope of an opaque digest: no constant names it and no verification accepts it.
BLIND_AUTHORIZE = "GlauxAuthorize(bytes32 digest)"
DOMAIN ="EIP712Domain(string name,string version,address verifyingContract)"
SELECTOR_STRINGS = {
    "SPEND": "glaux.spend",
    "UPDATE_SPEND": "glaux.updateAndSpend",
    "CONFIG": "glaux.config",
    "PQ_CERT": "glaux.pqCert",
    "MIGRA": "glaux.migra",
    "PQ_SPEND": "glaux.pqSpend",
    "PQ_MODULE": "glaux.pqSetModule",
    "PUBLISH": "glaux.publishConfig",
    "INIT": "glaux.initialize",
    "EXEC4337": "glaux.execute4337WithCallGas",
    "UPGRADE": "glaux.upgrade",
}


def uint(value: int, length: int = 32) -> bytes:
    """Encode an unsigned big-endian integer of an explicitly chosen width."""
    return value.to_bytes(length, "big")


def selector(name: str) -> bytes:
    """Compute a selector from a normative string independent of constants."""
    return keccak(text=SELECTOR_STRINGS[name])[:4]


def assert_reject(function: Callable[[], Any], code: ErrorCode = ErrorCode.BAD_ENCODING) -> None:
    """Require exactly the specified contract rejection, never another exception."""
    with pytest.raises(GlauxError) as caught:
        function()
    assert caught.value.code is code


def flip(raw: bytes, byte: int, bit: int = 0) -> bytes:
    """Mutate one bit and retain every other byte."""
    return raw[:byte] + bytes([raw[byte] ^ (1 << bit)]) + raw[byte + 1 :]


def slot(kind: int, key: bytes) -> bytes:
    """Compute the packed slot-hash formula."""
    return keccak(bytes([kind]) + key)


def root(epoch: int, ids: tuple[bytes, ...]) -> bytes:
    """Compute the zero rule or the tagged reserve hash."""
    return keccak(b"\x12" + uint(epoch, 4) + b"".join(ids)) if any(ids) and any(x != ZERO for x in ids) else ZERO


def opening(
    n: int = 3, i0: int = 0, i1: int = 1, kinds: tuple[int, int] = (1, 3), equal: bool = False
) -> tuple[bytes, dict[str, Any]]:
    """Encode a curve opening and independently derive its decoded fields."""
    key0 = bytes([17]) * (64 if kinds[0] <= 2 else 20)
    key1 = key0 if equal else bytes([29]) * (64 if kinds[1] <= 2 else 20)
    slots = tuple(
        slot(kinds[0], key0) if j == i0 else slot(kinds[1], key1) if j == i1 else bytes([j + 40]) * 32 for j in range(n)
    )
    x = bytes([91]) * 32
    raw = bytes([i0 | i1 << 2 | (n == 4) << 4])
    for j in range(n):
        raw += bytes([kinds[0]]) + key0 if j == i0 else bytes([kinds[1]]) + key1 if j == i1 else slots[j]
    raw += x
    return raw, dict(
        n=n,
        i0=i0,
        i1=i1,
        kind0=kinds[0],
        key0=key0,
        kind1=kinds[1],
        key1=key1,
        slot_hashes=slots,
        x=x,
        c=keccak(b"\x10" + bytes([n]) + b"".join(slots) + x),
    )


def curve_sig(kind: int, ad_len: int = 37, fields: bytes = b'"origin":"https://example.invalid"') -> bytes:
    """Encode structurally valid signatures without asserting cryptographic validity."""
    words = uint(1) + uint(2)
    return bytes([ad_len]) + bytes(ad_len) + uint(len(fields), 2) + fields + words if kind == 2 else words


def calls(rows: tuple[tuple[bytes, int, bytes], ...] = ()) -> bytes:
    """Encode count, minimally encoded values and three-byte data lengths."""
    out = bytes([len(rows)])
    for address, value, data in rows:
        length = (value.bit_length() + 7) // 8
        out += address + bytes([length]) + uint(value, length) + uint(1_000_000, 4) + uint(len(data), 3) + data
    return out


def hash_opening(n: int = 3, epoch: int = 0, ids: tuple[bytes, ...] = (ZERO,) * 4) -> tuple[bytes, dict[str, Any]]:
    """Build a hash opening and every derived field from the specification."""
    slots = tuple(bytes([j + 1]) * 32 for j in range(n))
    salt = bytes([99]) * 32
    pq_root = root(epoch, ids)
    x = keccak(b"\x11" + pq_root + salt)
    raw = bytes([n]) + b"".join(slots) + uint(epoch, 4) + b"".join(ids) + salt
    return raw, dict(
        n=n,
        slot_hashes=slots,
        pq_epoch=epoch,
        key_ids=ids,
        salt=salt,
        pq_root=pq_root,
        x=x,
        c=keccak(b"\x10" + bytes([n]) + b"".join(slots) + x),
    )


def update(op: int = 3, index: int = 3, kind: int = 1, candidate: bytes | None = None) -> bytes:
    """Build an update block; index constraints other than INIT belong to the machine."""
    raw, _ = opening()
    raw += curve_sig(1) + curve_sig(3) + bytes([op, index]) + ZERO * 3
    if op in (1, 2):
        key = candidate if candidate is not None else bytes([8]) * (64 if kind <= 2 else 20)
        raw += bytes([kind]) + key + curve_sig(kind)
    elif op == 4:
        raw += ZERO * 4 + bytes(132)
    return raw


def _birth_grammar(n: int) -> bytes:
    from scripts.oracle.tests.birth_support import grammar_birth

    return grammar_birth(n)


def operation(
    name: str,
    n: int = 3,
    pair: tuple[int, int] = (0, 1),
    kinds: tuple[int, int] = (1, 3),
    rows: tuple[tuple[bytes, int, bytes], ...] = (),
    k: int = 1,
) -> bytes:
    """Build all phase-one operation bodies directly from the compact grammar."""
    opened, _ = opening(n, *pair, kinds)
    wrapper = uint(1, 5) + opened + curve_sig(kinds[0]) + curve_sig(kinds[1])
    bodies = {
        "SPEND": wrapper + calls(rows),
        "UPDATE_SPEND": bytes([k]) + update() * k + wrapper + calls(rows),
        "CONFIG": update(),
        "PUBLISH": hash_opening(n)[0],
        "INIT": _birth_grammar(n),
        "EXEC4337": ZERO + uint(0, 2) + calls(rows),
        "WRAPPER": wrapper,
    }
    return bodies[name] if name == "WRAPPER" else selector(name) + bodies[name]


def client_json(digest: bytes, fields: bytes) -> bytes:
    """Rebuild the exact literal JSON byte layout, without parsing its fields."""
    return PREFIX + base64.urlsafe_b64encode(digest).rstrip(b"=") + b'",' + fields + b"}"


def domain(account: bytes = ACCOUNT, name: str = "Glaux", version: str = "1") -> bytes:
    """Compute the chain-independent EIP-712 domain."""
    return keccak(
        encode(
            ["bytes32", "bytes32", "bytes32", "address"],
            [keccak(text=DOMAIN), keccak(text=name), keccak(text=version), account],
        )
    )


def typed(struct_hash: bytes, account: bytes = ACCOUNT, name: str = "Glaux", version: str = "1") -> bytes:
    """Place the hash of a readable struct under the domain: the message of a kind-4 signature."""
    return keccak(b"\x19\x01" + domain(account, name, version) + struct_hash)


def blind_authorize(digest: bytes, account: bytes = ACCOUNT) -> bytes:
    """Compute the retired envelope of an opaque digest, for the tests of its rejection."""
    return typed(keccak(encode(["bytes32", "bytes32"], [keccak(text=BLIND_AUTHORIZE), digest])), account)


def p256_sign(digest: bytes, secret: int = 19) -> tuple[bytes, bytes, bytes]:
    """Sign and independently verify using the allowed P-256 library."""
    sk = ec.derive_private_key(secret, ec.SECP256R1())
    signature = sk.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()), deterministic_signing=True))
    sk.public_key().verify(signature, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(signature)
    point = sk.public_key().public_numbers()
    return uint(point.x) + uint(point.y), uint(r), uint(s)


def k1_sign(digest: bytes, secret: int = 23) -> tuple[bytes, bytes, bytes]:
    """Sign and verify directly with the independent secp256k1 library."""
    sk = keys.PrivateKey(uint(secret))
    signature = sk.sign_msg_hash(digest)
    assert signature.verify_msg_hash(digest, sk.public_key)
    return sk.public_key.to_canonical_address(), uint(signature.r), uint(signature.s | signature.v << 255)


def webauthn_sign(digest: bytes, fields: bytes, flags: int = 5, ad_len: int = 37) -> tuple[bytes, bytes, bytes, bytes]:
    """Sign reconstructed bytes even when the flags intentionally violate policy."""
    ad = bytes(32) + bytes([flags]) + bytes(ad_len - 33)
    message = hashlib.sha256(ad + hashlib.sha256(client_json(digest, fields)).digest()).digest()
    key, r, s = p256_sign(message)
    return key, r, s, ad


def point_add(left: tuple[int, int] | None, right: tuple[int, int] | None) -> tuple[int, int] | None:
    """Add P-256 points using the field equations, only for independent boundary fixtures."""
    if left is None:
        return right
    if right is None:
        return left
    x, y = left
    u, v = right
    if x == u and (y + v) % P256_P == 0:
        return None
    slope = ((3 * x * x - 3) * pow(2 * y, -1, P256_P) if left == right else (v - y) * pow(u - x, -1, P256_P)) % P256_P
    out_x = (slope * slope - x - u) % P256_P
    return out_x, (slope * (x - out_x) - y) % P256_P


def point_mul(scalar: int, point: tuple[int, int]) -> tuple[int, int] | None:
    """Use double-and-add solely to construct boundary inputs, never to judge the oracle."""
    result = None
    addend: tuple[int, int] | None = point
    scalar %= P256_N
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


def p256_boundary_signature(digest: bytes, s: int) -> tuple[bytes, bytes, bytes]:
    """Construct Q=(sR-zG)/r, then independently verify the chosen boundary s."""
    generator = ec.derive_private_key(1, ec.SECP256R1()).public_key().public_numbers()
    ephemeral = ec.derive_private_key(11, ec.SECP256R1()).public_key().public_numbers()
    r = ephemeral.x % P256_N
    numerator = point_add(
        point_mul(s, (ephemeral.x, ephemeral.y)), point_mul(-int.from_bytes(digest), (generator.x, generator.y))
    )
    assert numerator is not None
    point = point_mul(pow(r, -1, P256_N), numerator)
    assert point is not None
    public = ec.EllipticCurvePublicNumbers(*point, ec.SECP256R1()).public_key()
    public.verify(utils.encode_dss_signature(r, s), digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    return uint(point[0]) + uint(point[1]), uint(r), uint(s)


def slh_acvp() -> dict[str, Any]:
    """Read only the committed public ACVP subset, never an external implementation."""
    import json
    from pathlib import Path

    path = Path(__file__).with_name("fixtures") / "slh_acvp_sha2_128s.json"
    raw = path.read_bytes()
    assert len(raw) <= 200000
    return json.loads(raw)


def slh_case(mode: str, tg_id: int, tc_id: int) -> dict[str, Any]:
    """Resolve one original ACVP case by its preserved group and test identifiers."""
    rows = [row for row in slh_acvp()["corpora"][mode]["cases"] if (row["tgId"], row["tcId"]) == (tg_id, tc_id)]
    assert len(rows) == 1
    return rows[0]


def pq_opening(epoch: int = 1, ids: tuple[bytes, ...] = (uint(1), uint(2), ZERO, ZERO)) -> tuple[bytes, dict[str, Any]]:
    """Encode the fixed 132-byte PQ opening and independently derive its root."""
    raw = uint(epoch, 4) + b"".join(ids)
    return raw, {"pq_epoch": epoch, "key_ids": ids, "pq_root": root(epoch, ids)}


def pq_pair_bytes(indices: tuple[int, int] = (0, 1)) -> bytes:
    """Use opaque, distinguishable fixed-size signature bytes without any signer."""
    return (
        bytes([indices[0]])
        + bytes([17]) * 32
        + bytes([51]) * 7856
        + bytes([indices[1]])
        + bytes([34]) * 32
        + bytes([68]) * 7856
    )


def pq_operation_segments(
    name: str,
    *,
    mode_pq: bool = False,
    k: int = 1,
    n: int = 3,
    epoch: int = 1,
    ids: tuple[bytes, ...] = (uint(1), uint(2), ZERO, ZERO),
    new_ids: tuple[bytes, ...] = (uint(3), uint(4), ZERO, ZERO),
    valid_until: int = 1,
    module: bytes = ACCOUNT,
    module_hash: bytes = uint(9),
    init_policy_hash: bytes = ZERO,
    rows: tuple[tuple[bytes, int, bytes], ...] = (),
    pair: bytes | None = None,
) -> tuple[tuple[str, bytes], ...]:
    """Build each PQ operation in wire order, retaining field boundaries for mutations.

    Certificate transitions are intentionally not applied: grammar accepts
    repeated openings, arbitrary new fingerprints and opaque signature content.
    Only standalone certificates select the opening from mode_pq.
    """
    proof = pq_pair_bytes() if pair is None else pair
    short = pq_opening(epoch, ids)[0]
    parts: list[tuple[str, bytes]] = [("selector", selector(name))]
    if name in ("PQ_CERT", "MIGRA"):
        parts.append(("count", bytes([k])))
        for i in range(k):
            opened = hash_opening(n, epoch, ids)[0] if name == "PQ_CERT" and not mode_pq else short
            parts.extend(
                [(f"cert{i}.opening", opened), (f"cert{i}.new_key_ids", b"".join(new_ids)), (f"cert{i}.pair", proof)]
            )
            from scripts.oracle.tests.birth_support import new_mask, proofs

            parts.append((f"cert{i}.proofs", proofs(new_mask(ids, new_ids))))
    if name == "PQ_SPEND":
        parts.extend(
            [("valid_until", uint(valid_until, 5)), ("opening", short), ("pair", proof), ("calls", calls(rows))]
        )
    elif name in ("MIGRA", "PQ_MODULE"):
        parts.extend([("opening", short), ("module", module), ("module_hash", module_hash),
                      ("init_policy_hash", init_policy_hash), ("pair", proof)])
    elif name != "PQ_CERT":
        raise ValueError("not a PQ operation")
    return tuple(parts)


def pq_operation(name: str, **kwargs: Any) -> bytes:
    """Concatenate independently encoded named segments, without oracle encoders."""
    return b"".join(raw for _, raw in pq_operation_segments(name, **kwargs))
