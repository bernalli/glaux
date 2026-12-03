"""Independent closed-schema documents for the added codec and digest operations."""

from __future__ import annotations

from typing import Any

from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.tests import birth_support as b
from scripts.oracle.tests import support as s

NEW_OPS = (
    "codec.reserveTail",
    "codec.pqProofs",
    "codec.birthCurveProofs",
    "codec.birthSegment",
    "codec.entryPrefix",
    "codec.certificate",
    "codec.userOpSplit",
    "digest.birth",
)


def hb(value: bytes) -> str:
    """Keep every byte, including leading zeroes."""
    return "0x" + value.hex()


def pq_value(epoch: int, ids: tuple[bytes, ...]) -> dict[str, Any]:
    """Serialize the independently derived reserve root."""
    return {"pqEpoch": hex(epoch), "keyIds": list(map(hb, ids)), "pqRoot": hb(s.root(epoch, ids))}


def proof_value(index: int) -> dict[str, Any]:
    """Pin the hash of the opaque grammar proof payload."""
    return {"index": hex(index), "pk": hb(b.public(index)), "sigKeccak": hb(keccak(bytes([index + 1]) * 7856))}


def birth_value(n: int = 3, pattern: int = 3) -> dict[str, Any]:
    """Build all nested decoded fields without a system-under-test parser or serializer."""
    key_ids = b.ids(pattern)
    slots = tuple(s.slot(3, bytes([i + 1]) * 20) for i in range(n))
    root = s.root(int(bool(pattern)), key_ids)
    x = keccak(b"\x11" + root + s.ZERO)
    c = keccak(b"\x10" + bytes([n]) + b"".join(slots) + x)
    opening = {
        "n": hex(n),
        "slotHashes": list(map(hb, slots)),
        "pqEpoch": hex(int(bool(pattern))),
        "keyIds": list(map(hb, key_ids)),
        "salt": hb(s.ZERO),
        "pqRoot": hb(root),
        "x": hb(x),
        "c": hb(c),
    }
    curve = [
        {
            "kind": "0x3",
            "key": hb(bytes([i + 1]) * 20),
            "slotHash": hb(slots[i]),
            "sig": {
                "kind": "0x3",
                "word0": hb(s.uint(1)),
                "word1": hb(s.uint(2)),
                "authenticatorData": "0x",
                "clientDataFields": "0x",
            },
        }
        for i in range(n)
    ]
    return {
        "opening": opening,
        "curveProofs": curve,
        "pqMask": hex(pattern),
        "pqProofs": [proof_value(i) for i in b.bits(pattern)],
    }


def document(op: str, *, offset: int = 0, mode_pq: bool = False, pattern: int = 3) -> dict[str, Any]:
    """Supply a fully independent positive representative of every new op id."""
    pre: dict[str, Any] = {"offset": hex(offset)}
    birth = birth_value(pattern=pattern)
    raw = b.grammar_birth(pattern=pattern)
    value: dict[str, Any] = birth
    if op == "codec.pqProofs":
        pre["mask"] = hex(pattern)
        raw, value = b.proofs(pattern), {"proofs": [proof_value(i) for i in b.bits(pattern)]}
    elif op == "codec.reserveTail":
        old, new = (s.ZERO,) * 4, b.ids(pattern)
        raw = b.reserve_tail(old, new)
        value = {
            "oldPqOpening": pq_value(0, old),
            "newKeyIds": list(map(hb, new)),
            "mask": hex(pattern),
            "proofs": [proof_value(i) for i in b.bits(pattern)],
        }
    elif op == "codec.birthCurveProofs":
        pre["n"] = "0x3"
        raw, value = b"".join(b.curve_parts((3, 3, 3))), {"proofs": birth["curveProofs"]}
    elif op == "codec.entryPrefix":
        raw = bytes.fromhex(birth["opening"]["c"][2:]) + s.uint(len(raw), 2) + raw
        value = {
            "c": birth["opening"]["c"],
            "birthLen": hex(len(raw) - 34),
            "birth": birth,
            "accountDataOffset": hex(offset + len(raw)),
        }
    elif op == "codec.certificate":
        pre["modePq"] = mode_pq
        old = (s.ZERO,) * 4
        opening, fields = s.hash_opening(epoch=0, ids=old)
        hash_value = {
            "n": "0x3",
            "slotHashes": list(map(hb, fields["slot_hashes"])),
            "pqEpoch": "0x0",
            "keyIds": [hb(s.ZERO)] * 4,
            "salt": hb(fields["salt"]),
            "pqRoot": hb(fields["pq_root"]),
            "x": hb(fields["x"]),
            "c": hb(fields["c"]),
        }
        pair_raw = s.pq_pair_bytes()
        pair = {
            leg: {
                "index": hex(i),
                "pk": hb(bytes([17 * (i + 1)]) * 32),
                "sigKeccak": hb(keccak(bytes([51 + 17 * i]) * 7856)),
            }
            for i, leg in enumerate(("a", "b"))
        }
        raw = (
            (s.pq_opening(0, old)[0] if mode_pq else opening) + b"".join(b.ids(pattern)) + pair_raw + b.proofs(pattern)
        )
        value = {
            "modePq": mode_pq,
            "hashOpening": None if mode_pq else hash_value,
            "pqOpening": pq_value(0, old) if mode_pq else None,
            "newKeyIds": list(map(hb, b.ids(pattern))),
            "pair": pair,
            "newMask": hex(pattern),
            "proofs": [proof_value(i) for i in b.bits(pattern)],
        }
    elif op == "codec.userOpSplit":
        pre = {}
        prefix = s.operation("WRAPPER")
        raw = prefix + raw
        value = {"prefixLength": hex(len(prefix)), "suffixLength": hex(len(raw) - len(prefix))}
    expected: dict[str, Any] = {"status": "ok", "error": None, "end": hex(offset + len(raw)), "value": value}
    if op == "codec.userOpSplit":
        expected["end"] = value["prefixLength"]
    elif op == "digest.birth":
        raw = b""
        pre = {"account": hb(s.ACCOUNT), "c": hb(s.uint(7)), "index": "0x2", "subject": hb(s.uint(9))}
        struct = keccak(
            encode(["bytes32", "bytes32", "uint8", "bytes32"], [keccak(text=b.BIRTH), s.uint(7), 2, s.uint(9)])
        )
        expected = {"structHash": hb(struct), "value": hb(keccak(b"\x19\0" + s.ACCOUNT + struct))}
    return {
        "format": "glaux.vectors/1",
        "op": op,
        "seed": hex(b.SEED),
        "vectors": [
            {
                "id": op.lower().replace(".", "-") + "/pqproof/base",
                "op": op,
                "calldata": hb(bytes([0xA5]) * offset + raw),
                "pre": pre,
                "ctx": {},
                "expected": expected,
            }
        ],
    }
