# SPDX-License-Identifier: MIT
"""Deterministic synthetic possession vectors for spec.

All secret material derives from public labels in this file. Never use it for
funds. Run with Python -I -B; only the existing oracle, stdlib and OpenSSL are
used. Temporary files live in the system temporary directory (TMPDIR) and are
removed on exit.

Public sources: FIPS 205 (August 2024), parameter set SLH-DSA-SHA2-128s, and
the NIST ACVP SLH-DSA vectors. The ACVP subset used here is the fixture
tests/fixtures/slh_acvp_sha2_128s.json, which pins the SHA-256 of the NIST
prompt and expectedResults files; metadata.json repeats those pins together
with the SHA-256 of the fixture.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

if __package__:
    from .glaux_oracle import commitment, consts, digest, encoding, k1, p256, slh, webauthn
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from glaux_oracle import commitment, consts, digest, encoding, k1, p256, slh, webauthn

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "test/birthpq-vectors"
ACVP = Path(__file__).resolve().parent / "tests/fixtures/slh_acvp_sha2_128s.json"
ZERO = bytes(32)
IMPL = (0xA001).to_bytes(20, "big")
K = digest.keccak
LABEL = b"glaux.birthpq.synthetic.public.v1/"
KEY_TAG = K(b"glaux.birthkit.key")
SPKI_PREFIX = bytes.fromhex("3030300b0609608648016503040314032100")
TYPE_STRINGS = {
    "BIRTH": "GlauxBirth(bytes32 config,uint8 index,bytes32 subject)",
    "BIRTHPQ": "GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)",
    "PQCERTKEY": "GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)",
    "PQRESERVEKEY": (
        "GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)"
    ),
    "PQCERT": "GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)",
    "MIGRA": "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)",
}
for _family, _text in TYPE_STRINGS.items():
    if K(_text.encode()) != getattr(consts, f"{_family}_TYPEHASH"):
        raise RuntimeError(f"{_family} type string disagrees with glaux_oracle.consts")
LIMITATIONS = [
    "Cryptographic domain and binding qualification remains unverified.",
    "No gas measurements or ERC-4337 admission evidence; births with PQ proofs are outside the canonical mempool.",
    "No Solidity verifier qualification or account execution evidence; these are oracle vectors.",
    "Certificates preceding MIGRA and certificates with MODE_PQ enabled are outside this corpus.",
    "All keys and seeds are public synthetic test material. Deterministic signing is not a production signer policy.",
]


def hx(value: bytes) -> str:
    """Canonical byte-string JSON representation."""
    return "0x" + value.hex()


def raw(value: str) -> bytes:
    """Read a prefixed, even-length hex byte string without accepting whitespace."""
    if not isinstance(value, str) or not value.startswith("0x") or len(value) % 2:
        raise ValueError("expected an even-length 0x byte string")
    result = bytes.fromhex(value[2:])
    if hx(result) != value:
        raise ValueError("noncanonical byte string")
    return result


def word(value: int) -> bytes:
    """ABI uint256 word (all domain indices are validated separately)."""
    return value.to_bytes(32, "big")


def public_seed(identifier: str, length: int = 48) -> bytes:
    """Public deterministic seed; label and entry identity are the only inputs."""
    return hashlib.shake_256(LABEL + identifier.encode("ascii")).digest(length)


def domain(family: str, account: bytes, *fields: bytes | int) -> bytes:
    """The exact spec §5.7 ABI struct hash inside the EIP-191 wrap."""
    words = [word(v) if isinstance(v, int) else v for v in fields]
    if any(len(v) != 32 for v in words):
        raise ValueError("domain fields must be ABI words")
    return digest.wrap(account, K(K(TYPE_STRINGS[family].encode()) + b"".join(words)))


def encode_pq_proof(q: dict[str, Any]) -> bytes:
    """Validate the individual fields before serializing a PqSig."""
    index, pk, sig = q["index"], raw(q["pk"]), raw(q["sig"])
    if type(index) is not int or not 0 <= index < 4 or len(pk) != 32 or len(sig) != 7856:
        raise ValueError("invalid PqSig field")
    return bytes([index]) + pk + sig


def parse_pq_proofs(data: bytes, indices: list[int]) -> list[dict[str, Any]]:
    """Consume exactly the prescribed ordered positions, without a count field."""
    if indices != sorted(set(indices)) or any(type(i) is not int or not 0 <= i < 4 for i in indices):
        raise ValueError("invalid required positions")
    if len(data) != 7889 * len(indices):
        raise ValueError("missing, extra or truncated PqSig")
    result = []
    for offset, index in zip(range(0, len(data), 7889), indices, strict=True):
        if data[offset] != index:
            raise ValueError("wrong PqSig position")
        result.append(
            {"index": index, "pk": hx(data[offset + 1 : offset + 33]), "sig": hx(data[offset + 33 : offset + 7889])}
        )
    return result


class OpenSSL:
    """Independent SLH backend; all file inputs are synthetic and temporary."""

    def __init__(self) -> None:
        self.binary = shutil.which("openssl")
        if self.binary is None:
            raise RuntimeError("OpenSSL with SLH-DSA support is required")
        listed = subprocess.run([self.binary, "list", "-signature-algorithms"], capture_output=True, timeout=60)
        if listed.returncode or b"SLH-DSA-SHA2-128s" not in listed.stdout:
            raise RuntimeError("the openssl found on PATH has no SLH-DSA-SHA2-128s; OpenSSL 3.5 or later is required")
        self.directory: tempfile.TemporaryDirectory | None = None

    def __enter__(self) -> OpenSSL:
        self.directory = tempfile.TemporaryDirectory(prefix="birthpq-")
        self.path = Path(self.directory.name)
        return self

    def __exit__(self, *exc: object) -> None:
        if self.directory is not None:
            self.directory.cleanup()

    def run(self, *args: object, check: bool = True) -> subprocess.CompletedProcess:
        """Run a bounded local subprocess without a shell; key paths are supplied explicitly."""
        result = subprocess.run([self.binary, *map(str, args)], capture_output=True, timeout=60)
        if check and result.returncode:
            raise RuntimeError("OpenSSL operation failed: " + result.stderr.decode(errors="replace"))
        return result

    def key(self, seed: bytes) -> bytes:
        """Import the FIPS 205 seed order and return the public key."""
        if len(seed) != 48:
            raise ValueError("SLH seed must be 48 bytes")
        key = self.run(
            "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-pkeyopt", "hexseed:" + seed.hex(), "-outform", "DER"
        ).stdout
        (self.path / "key.der").write_bytes(key)
        public = self.run("pkey", "-in", self.path / "key.der", "-inform", "DER", "-pubout", "-outform", "DER").stdout
        if not public.startswith(SPKI_PREFIX) or len(public) != len(SPKI_PREFIX) + 32:
            raise RuntimeError("unexpected SLH public-key encoding")
        return public[-32:]

    @staticmethod
    def message(message: bytes, context: bytes = b"", prehash: str | None = None) -> bytes:
        """FIPS 205 external-interface encoding, independent of the Python oracle."""
        if len(context) > 255:
            raise ValueError("context too long")
        if prehash is None:
            return b"\x00" + bytes([len(context)]) + context + message
        names = {"SHA2-256": ("sha256", "0609608648016503040201"), "SHA2-512": ("sha512", "0609608648016503040203")}
        name, oid = names[prehash]
        return b"\x01" + bytes([len(context)]) + context + bytes.fromhex(oid) + hashlib.new(name, message).digest()

    def sign(
        self, seed: bytes, message: bytes, context: bytes = b"", prehash: str | None = None
    ) -> tuple[bytes, bytes]:
        """Deterministic Pure by default; explicit alternate domains for negatives."""
        pk = self.key(seed)
        pure_empty = context == b"" and prehash is None
        (self.path / "message").write_bytes(message if pure_empty else self.message(message, context, prehash))
        sig = self.run(
            "pkeyutl",
            "-sign",
            "-rawin",
            "-in",
            self.path / "message",
            "-inkey",
            self.path / "key.der",
            "-keyform",
            "DER",
            "-pkeyopt",
            "deterministic:1",
            "-pkeyopt",
            "message-encoding:" + str(int(pure_empty)),
        ).stdout
        if len(sig) != 7856:
            raise RuntimeError("unexpected SLH signature length")
        return pk, sig

    def verify(
        self, pk: bytes, message: bytes, signature: bytes, context: bytes = b"", prehash: str | None = None
    ) -> bool:
        """Verify through OpenSSL; infrastructure failures never count as rejection."""
        if len(pk) != 32 or len(signature) != 7856 or len(context) > 255:
            return False
        (self.path / "public.der").write_bytes(SPKI_PREFIX + pk)
        (self.path / "message").write_bytes(self.message(message, context, prehash))
        (self.path / "signature").write_bytes(signature)
        result = self.run(
            "pkeyutl",
            "-verify",
            "-rawin",
            "-in",
            self.path / "message",
            "-pubin",
            "-inkey",
            self.path / "public.der",
            "-keyform",
            "DER",
            "-sigfile",
            self.path / "signature",
            "-pkeyopt",
            "message-encoding:0",
            check=False,
        )
        if result.returncode == 0:
            return True
        if result.returncode == 1 and b"Signature Verification Failure" in result.stdout:
            return False
        raise RuntimeError("OpenSSL verifier infrastructure failure: " + result.stderr.decode(errors="replace"))


def acvp_check(ossl: OpenSSL) -> dict[str, Any]:
    """Check every pinned subset case, recording the limits of its coverage."""
    source = json.loads(ACVP.read_text())
    counts = {}
    for mode, corpus in source["corpora"].items():
        for row in corpus["cases"]:
            q, r, group = row["prompt"], row["result"], row["group"]

            def b(name: str) -> bytes:
                return bytes.fromhex(q[name])

            if mode == "keygen":
                seed = b("skSeed") + b("skPrf") + b("pkSeed")
                sk, pk = slh.keypair(seed)
                assert sk.hex() == r["sk"] and pk.hex() == r["pk"] and ossl.key(seed) == pk
            else:
                msg, ctx = b("message"), b("context")
                sig = bytes.fromhex(r["signature"]) if mode == "siggen" else b("signature")
                pk = b("sk")[32:] if mode == "siggen" else b("pk")
                expected = True if mode == "siggen" else r["testPassed"]
                prehash = None if group["preHash"] == "pure" else q["hashAlg"]
                actual = (
                    slh.verify(pk, msg, sig, ctx) if prehash is None else slh.hash_verify(pk, msg, sig, ctx, prehash)
                )
                assert actual is expected and ossl.verify(pk, msg, sig, ctx, prehash) is expected
                if mode == "siggen" and group["deterministic"]:
                    actual_sig = (
                        slh.sign(b("sk"), msg, ctx) if prehash is None else slh.hash_sign(b("sk"), msg, ctx, prehash)
                    )
                    assert actual_sig == sig
                    assert ossl.sign(b("sk")[:48], msg, ctx, prehash) == (pk, sig)
            print(f"ACVP {mode} {row['tgId']}/{row['tcId']}: PASS", flush=True)
        counts[mode] = len(corpus["cases"])
    return {
        "covered": counts,
        "originalCountsFromPinnedMetadata": source["selection"]["original_case_counts"],
        "missingCases": "NOT VERIFIED",
        "hedgedSiggen": "original signature verified, not regenerated",
        "fixtureSha256": hashlib.sha256(ACVP.read_bytes()).hexdigest(),
        "nistSourceSha256": {
            mode: {"prompt": corpus["source"]["prompt_sha256"], "expectedResults": corpus["source"]["expected_sha256"]}
            for mode, corpus in source["corpora"].items()
        },
    }


def curve_key(kind: int, seed: bytes, index: int) -> dict[str, Any]:
    """BirthKit.makeKey with its per-position seed, not the oracle keypair seed recipe."""
    slot_seed = K(seed + word(index))
    order = p256.N if kind <= 2 else k1.N
    sk = word(int.from_bytes(K(KEY_TAG + word(kind) + slot_seed), "big") % (order - 1) + 1)
    key = p256.public_key(sk) if kind <= 2 else k1.address_of(sk)
    return {"kind": kind, "slotSeed": hx(slot_seed), "sk": hx(sk), "key": hx(key)}


def curve_sign(key: dict[str, Any], account: bytes, d: bytes, maximum: bool = False) -> bytes:
    """CurveSig with real signatures; kind-2 grammar endpoints are intentional.

    `d` is the word the verifier receives: an account digest for kinds 1 to 3 and the
    hash of a readable struct, signed as EIP-712 typed data, for kind 4.
    """
    kind, sk = key["kind"], raw(key["sk"])
    if kind == 2:
        fields = b'"padding":"' + b"a" * 1954 + b'"' if maximum else b""
        proof = webauthn.sign(sk, d, fields, ad_len=255 if maximum else 37)
        key.update(authenticatorData=hx(proof.authenticator_data), fields=hx(fields))
        return encoding.encode_curve_sig(proof)
    if kind <= 2:
        r, s = p256.sign(sk, d)
        s = word(min(int.from_bytes(s, "big"), p256.N - int.from_bytes(s, "big")))
        return r + s
    return b"".join(k1.sign(sk, digest.eip712_typed_digest(account, d) if kind == 4 else d))


def possession(ossl: OpenSSL, index: int, seed: bytes, d: bytes) -> dict[str, Any]:
    """Every positive is signed by both implementations and verified by both."""
    sk, pk = slh.keypair(seed)
    other_pk, sig = ossl.sign(seed, d)
    assert other_pk == pk and slh.sign(sk, d) == sig
    assert slh.verify(pk, d, sig) and ossl.verify(pk, d, sig)
    result = {
        "index": index,
        "seed": hx(seed),
        "pk": hx(pk),
        "digest": hx(d),
        "sig": hx(sig),
        "pythonVerified": True,
        "opensslVerified": True,
        "signaturesByteIdentical": True,
    }
    result["encoded"] = hx(encode_pq_proof(result))
    return result


def birth(ossl: OpenSSL, n: int, mask: int, maximum: bool = False) -> dict[str, Any]:
    """A complete birth; each PQ position has an entry-specific synthetic key."""
    identifier = f"n{n}-mask{mask:04b}" + ("-maximum" if maximum else "")
    seed = public_seed(identifier + "/curve", 32)
    keys = [curve_key(2 if maximum else (mask + j) % 4 + 1, seed, j) for j in range(n)]
    hashes = [commitment.slot_hash(key["kind"], raw(key["key"])) for key in keys]
    pq_seeds = [public_seed(identifier + f"/pq/{j}") for j in range(4)]
    pks = [ossl.key(pq_seeds[j]) if mask >> j & 1 else b"" for j in range(4)]
    ids = [commitment.key_id(pk) if pk else ZERO for pk in pks]
    epoch = int(mask != 0)
    root = commitment.pq_root(epoch, ids)
    x = commitment.x_value(root, ZERO)
    c = commitment.commitment(n, hashes, x)
    account = commitment.create2_address(c, consts.init_hash(IMPL))
    segment = bytes([n]) + b"".join(hashes) + epoch.to_bytes(4, "big") + b"".join(ids) + ZERO
    for j, key in enumerate(keys):
        d = domain("BIRTH", account, c, j, hashes[j])
        signed = digest.signed_word(key["kind"], d, digest.birth_struct_hash(c, j, hashes[j]))
        signature = curve_sign(key, account, signed, maximum or mask % 2 == 0)
        key.update(digest=hx(d), signature=hx(signature))
        segment += bytes([key["kind"]]) + raw(key["key"]) + signature
    proofs = [
        possession(ossl, j, pq_seeds[j], domain("BIRTHPQ", account, c, j, ids[j])) for j in range(4) if mask >> j & 1
    ]
    segment += b"".join(raw(q["encoded"]) for q in proofs)
    if maximum:
        assert len(segment) == 41261
    result = {
        "id": identifier,
        "n": n,
        "pqMask": mask,
        "seed": hx(seed),
        "curves": keys,
        "slotHashes": list(map(hx, hashes)),
        "pqPublicKeys": list(map(hx, pks)),
        "keyIds": list(map(hx, ids)),
        "pqEpoch": epoch,
        "salt": hx(ZERO),
        "pqRoot": hx(root),
        "X": hx(x),
        "c": hx(c),
        "account": hx(account),
        "pqProofs": proofs,
        "birthSegment": hx(segment),
        "birthLength": len(segment),
        "entryCalldata": hx(c + len(segment).to_bytes(2, "big") + segment),
        "expected": "success",
    }
    return result


DOCUMENTS: dict[str, dict[str, Any]] = {}


def closed(value: Any, *shapes: str) -> None:
    """Reject missing/extra fields; each alternative is an exact object shape."""
    if not isinstance(value, dict) or set(value) not in [set(s.split()) for s in shapes]:
        raise ValueError("closed object schema mismatch")


def byte_id(value: bytes) -> str:
    """Stable content identity, independent of traversal and shard boundaries."""
    return "sha256:" + hashlib.sha256(value).hexdigest()


class BytePool:
    """Intern bytes once; larger transport objects compose existing byte strings."""

    def __init__(self) -> None:
        self.entries: dict[str, dict[str, Any]] = {}
        self.values: dict[bytes, str] = {}

    def add(self, value: bytes) -> dict[str, str]:
        """Reuse existing atoms, slices or concatenations without duplicating signatures."""
        if value in self.values:
            return {"ref": self.values[value]}
        identifier = byte_id(value)
        # Longest existing match first. Small literal framing bytes stay inline.
        candidates = sorted((v for v in self.values if len(v) >= 32), key=lambda v: (-len(v), v))

        def parts(data: bytes) -> list[Any]:
            for known in candidates:
                offset = data.find(known)
                if offset >= 0:
                    return parts(data[:offset]) + [{"ref": self.values[known]}] + parts(data[offset + len(known) :])
                offset = known.find(data) if len(data) >= 32 else -1
                if offset >= 0:
                    return [{"ref": self.values[known], "offset": offset, "length": len(data)}]
            return [hx(data)] if data else []

        composed = parts(value)
        if any(isinstance(p, dict) for p in composed):
            entry = {"id": identifier, "parts": composed}
        else:
            entry = {"id": identifier, "hex": hx(value)}
        self.entries[identifier] = entry
        self.values[value] = identifier
        return {"ref": identifier}

    def mutate(self, base: bytes, value: bytes, field: str, *, xor_offset: int | None = None) -> dict[str, Any]:
        """Represent one splice or XOR against the positive byte-string identity."""
        base_id = self.add(base)["ref"]
        if xor_offset is not None:
            mutation = {"field": field, "offset": xor_offset, "xor": base[xor_offset] ^ value[xor_offset]}
        else:
            start = 0
            while start < min(len(base), len(value)) and base[start] == value[start]:
                start += 1
            end = 0
            while end < min(len(base), len(value)) - start and base[-1 - end] == value[-1 - end]:
                end += 1
            inserted = value[start : len(value) - end]
            mutation = {
                "field": field,
                "offset": start,
                "delete": len(base) - start - end,
                "insert": self.add(inserted) if len(inserted) >= 32 else hx(inserted),
            }
        expression = {"base": base_id, "mutation": mutation}
        identifier = byte_id(value)
        if value not in self.values:
            self.entries[identifier] = {"id": identifier, **expression}
            self.values[value] = identifier
        return expression

    def encode(self, value: Any) -> Any:
        """Replace every byte string of at least 32 bytes by its catalog reference."""
        if isinstance(value, str) and value.startswith("0x"):
            data = raw(value)
            return self.add(data) if len(data) >= 32 else value
        if isinstance(value, list):
            return [self.encode(v) for v in value]
        if isinstance(value, dict):
            return {k: self.encode(v) for k, v in value.items()}
        return value


class ByteReader:
    """Closed byte-expression grammar with bounded slices and checked content ids."""

    def __init__(self, entries: list[dict[str, Any]]) -> None:
        self.entries: dict[str, dict[str, Any]] = {}
        self.cache: dict[str, bytes] = {}
        self.active: set[str] = set()
        for entry in entries:
            closed(entry, "id hex", "id parts", "id base mutation")
            identifier = entry["id"]
            if not isinstance(identifier, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", identifier):
                raise ValueError("invalid byte id")
            if identifier in self.entries:
                raise ValueError("duplicate byte id")
            self.entries[identifier] = entry

    def get(self, identifier: str) -> bytes:
        """Resolve exactly one existing id, rejecting cycles and wrong hashes."""
        if not isinstance(identifier, str) or identifier not in self.entries:
            raise ValueError("unknown byte id")
        if identifier in self.cache:
            return self.cache[identifier]
        if identifier in self.active or len(self.active) > 64:
            raise ValueError("cyclic or excessive reference depth")
        self.active.add(identifier)
        entry = self.entries[identifier]
        if "hex" in entry:
            result = raw(entry["hex"])
        elif "parts" in entry:
            if not isinstance(entry["parts"], list):
                raise ValueError("parts must be a list")
            result = b"".join(self.resolve(part) for part in entry["parts"])
        else:
            result = self.resolve({"base": entry["base"], "mutation": entry["mutation"]})
        self.active.remove(identifier)
        if len(result) > 1_000_000 or byte_id(result) != identifier:
            raise ValueError("byte id or size mismatch")
        self.cache[identifier] = result
        return result

    @staticmethod
    def bounds(value: Any, maximum: int) -> int:
        """Do not accept booleans, negative offsets or Python slice clipping."""
        if type(value) is not int or not 0 <= value <= maximum:
            raise ValueError("byte offset/length out of range")
        return value

    def resolve(self, value: Any) -> bytes:
        """Materialize a literal, reference, slice or mutation expression."""
        if isinstance(value, str):
            return raw(value)
        closed(value, "ref", "ref offset length", "base mutation")
        if "ref" in value:
            result = self.get(value["ref"])
            if "offset" in value:
                offset = self.bounds(value["offset"], len(result))
                length = self.bounds(value["length"], len(result) - offset)
                result = result[offset : offset + length]
            return result
        base, mutation = self.get(value["base"]), value["mutation"]
        closed(mutation, "field offset xor", "field offset delete insert")
        if mutation["field"] not in {"sig", "birthSegment", "entryCalldata", "encodedBlock", "payload"}:
            raise ValueError("unknown mutation field")
        offset = self.bounds(mutation["offset"], len(base))
        if "xor" in mutation:
            if offset == len(base) or type(mutation["xor"]) is not int or not 1 <= mutation["xor"] <= 255:
                raise ValueError("invalid XOR mutation")
            return base[:offset] + bytes([base[offset] ^ mutation["xor"]]) + base[offset + 1 :]
        deleted = self.bounds(mutation["delete"], len(base) - offset)
        return base[:offset] + self.resolve(mutation["insert"]) + base[offset + deleted :]

    def decode(self, value: Any) -> Any:
        """Restore the expanded semantic document for independent cryptographic checks."""
        if isinstance(value, list):
            return [self.decode(v) for v in value]
        if isinstance(value, dict):
            if "ref" in value or "mutation" in value and "base" in value:
                return hx(self.resolve(value))
            return {k: self.decode(v) for k, v in value.items()}
        return value


def write_json(name: str, value: dict[str, Any]) -> None:
    """Stage expanded data in memory; only compact references reach disk."""
    DOCUMENTS[name] = value


def save_compact(documents: dict[str, dict[str, Any]], destination: Path) -> None:
    """Persist only compact files; no expanded corpus is ever written to disk.

    Catalog entries use content ids. Transport bytes are concatenations/slices;
    negative transports splice a positive base. E node mutations stay inline
    rather than allocating thousands of almost-identical signature atoms.
    """
    pool = BytePool()
    compact: dict[str, Any] = {}
    for name, value in documents.items():
        if name[0] in "afg" and name[1:2] == "-":
            compact[name] = pool.encode(value)
    for name, value in documents.items():
        if name[0] not in "bch" or name[1:2] != "-":
            continue
        if name.startswith("h-"):
            base = documents[value["sourceFile"]]
        else:
            base = documents["a-" + value["base"] + ".json"]
        rows = []
        for row in value["cases"]:
            changed = dict(row)
            if name.startswith("h-"):
                block = base["blocks"][row["blockIndex"]]
                original, target, field = raw(block["encoded"]), raw(row["encodedBlock"]), "encodedBlock"
                proofs = block["proofs"]
            else:
                original, target, field = raw(base["birthSegment"]), raw(row["birthSegment"]), "birthSegment"
                proofs = base["pqProofs"]
            if row["expected"] == "BadAuth":
                # Intern the complete alternate PK/signature, not a trimmed
                # random splice that would duplicate it in the verifier corpus.
                offset = len(target) - len(proofs) * 7889
                for q in parse_pq_proofs(target[offset:], [q["index"] for q in proofs]):
                    pool.add(raw(q["pk"]))
                    pool.add(raw(q["sig"]))
            expression = pool.mutate(original, target, field)
            changed[field] = expression
            if "entryCalldata" in row:
                changed["entryCalldata"] = pool.mutate(
                    raw(base["entryCalldata"]), raw(row["entryCalldata"]), "entryCalldata"
                )
            if "payload" in row:
                changed["payload"] = pool.mutate(raw(base["payload"]), raw(row["payload"]), "payload")
            # Expressions are already compact; encode the semantic leaves only.
            rows.append(
                {k: v if k in {field, "entryCalldata", "payload"} else pool.encode(v) for k, v in changed.items()}
            )
        compact[name] = {k: rows if k == "cases" else pool.encode(v) for k, v in value.items()}
    for name, value in documents.items():
        if name in compact:
            continue
        if name == "e-verifier.json":
            rows = []
            for row in value["cases"]:
                if row["id"].startswith("d/"):
                    _, base_name, position, offset = row["id"].split("/")
                    proof = next(
                        q for q in documents["a-" + base_name + ".json"]["pqProofs"] if q["index"] == int(position)
                    )
                    expression = {
                        "base": pool.add(raw(proof["sig"]))["ref"],
                        "mutation": {"field": "sig", "offset": int(offset), "xor": 1},
                    }
                    rows.append({k: expression if k == "sig" else pool.encode(v) for k, v in row.items()})
                else:
                    rows.append(pool.encode(row))
            compact[name] = {"cases": rows}
        else:
            compact[name] = pool.encode(value)

    def serialize(value: Any) -> bytes:
        return (json.dumps(value, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")

    output = {
        name: serialize({"format": "glaux.birthpq/2", "limitations": LIMITATIONS, "vector": value})
        for name, value in compact.items()
    }
    # Shard only the byte catalog; stable insertion order and fixed byte budget.
    shard: list[dict[str, Any]] = []
    size, number = 0, 0
    for entry in pool.entries.values():
        encoded_size = len(serialize(entry))
        if shard and size + encoded_size > 2_000_000:
            output[f"bytes-{number:03}.json"] = serialize({"format": "glaux.birthpq.bytes/1", "entries": shard})
            shard, size, number = [], 0, number + 1
        shard.append(entry)
        size += encoded_size
    output[f"bytes-{number:03}.json"] = serialize({"format": "glaux.birthpq.bytes/1", "entries": shard})
    if any(len(data) > 3_000_000 for data in output.values()) or sum(map(len, output.values())) > 9_990_000:
        raise ValueError("compact corpus exceeds byte budget")
    destination.mkdir(parents=True, exist_ok=True)
    stale = sorted(p.name for p in destination.glob("*.json") if p.name not in output)
    if stale:
        raise ValueError("output directory holds files this run does not produce: " + ", ".join(stale))
    for name, data in output.items():
        (destination / name).write_bytes(data)
    # Validate the serialized form, including unreferenced catalog entries.
    restored = load_corpus(destination)
    for name, value in documents.items():
        if restored[name]["vector"] != value:
            raise ValueError("compact roundtrip mismatch: " + name)
    print("Compact bytes:", sum(map(len, output.values())), "; files:", len(output), flush=True)


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate JSON keys before the parser can discard them."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def load_corpus(directory: Path) -> dict[str, dict[str, Any]]:
    """Load closed-schema documents and materialize every byte expression."""
    documents = {
        p.name: json.loads(p.read_text(), object_pairs_hook=unique_object) for p in sorted(directory.glob("*.json"))
    }
    entries = []
    for name, doc in documents.items():
        if name.startswith("bytes-"):
            closed(doc, "format entries")
            if doc["format"] != "glaux.birthpq.bytes/1" or not isinstance(doc["entries"], list):
                raise ValueError("invalid catalog document")
            entries.extend(doc["entries"])
        else:
            closed(doc, "format limitations vector")
            if doc["format"] != "glaux.birthpq/2" or doc["limitations"] != LIMITATIONS:
                raise ValueError("invalid vector format/limitations")
    reader = ByteReader(entries)
    for identifier in reader.entries:
        reader.get(identifier)
    result = {}
    for name, doc in documents.items():
        if not name.startswith("bytes-"):
            restored = reader.decode(doc)
            validate_vector(name, restored["vector"])
            result[name] = restored
    positives = {}
    for name, doc in result.items():
        if name.startswith(("a-", "f-", "g-")):
            identifier = doc["vector"]["id"]
            if identifier in positives:
                raise ValueError("duplicate positive id")
            positives[identifier] = name
    for name, doc in result.items():
        value = doc["vector"]
        if "base" in value:
            if value["base"] not in positives:
                raise ValueError("unknown positive base")
            source = positives[value["base"]]
            if name.startswith("h-"):
                if value["sourceFile"] != source or not source.startswith(("f-", "g-")):
                    raise ValueError("incorrect positive base source file")
            elif not source.startswith("a-"):
                raise ValueError("incorrect birth positive base")
    return result


def validate_vector(name: str, value: dict[str, Any]) -> None:
    """Closed semantic schemas, including every nested object and variant.

    Byte-expression structure is checked by ByteReader. Cryptographic and
    protocol relations are reconstructed independently by the readback tests.
    """

    def rows(items: Any) -> list[Any]:
        if not isinstance(items, list):
            raise ValueError("expected array")
        return items

    def curve(key: dict[str, Any], signer: bool = False) -> None:
        shape = "kind slotSeed sk key digest signature"
        if key.get("kind") == 2:
            shape += " authenticatorData fields"
        if signer:
            shape += " index vote"
        closed(key, shape)

    def proof(q: dict[str, Any]) -> None:
        closed(q, "index seed pk digest sig pythonVerified opensslVerified signaturesByteIdentical encoded")
        encode_pq_proof(q)

    def state(s: dict[str, Any]) -> None:
        closed(s, "pqRoot pqEpoch updateNonce salt commitment modePq spendNonce")

    if name.startswith("a-"):
        closed(
            value,
            "id n pqMask seed curves slotHashes pqPublicKeys keyIds pqEpoch salt pqRoot X c account "
            "pqProofs birthSegment birthLength entryCalldata expected",
        )
        for key in rows(value["curves"]):
            curve(key)
        for q in rows(value["pqProofs"]):
            proof(q)
    elif name.startswith(("f-", "g-")):
        shape = "id family base account n slotHashes blocks after payload expected"
        if value.get("id") == "reserve-batch-0-1-2":
            shape += " spend"
        closed(value, shape)
        state(value["after"])
        for block in rows(value["blocks"]):
            shape = "id before V W after proofs encoded"
            if name.startswith("f-"):
                shape += " A configDigest curveOpening curveSigners curveSignatures"
            else:
                shape += " certOpening pqcertDigest pairSigners pqPair"
            closed(block, shape)
            state(block["before"])
            state(block["after"])
            for q in rows(block["proofs"]) + rows(block.get("pqPair", [])):
                proof(q)
            for key in rows(block.get("curveSignatures", [])):
                curve(key, True)
        if "spend" in value:
            spend = value["spend"]
            closed(spend, "chainId nonce validUntil calls digest curveSignatures body expectedSpendNonce")
            if spend["calls"] != []:
                raise ValueError("only the empty spend is part of this corpus")
            for key in rows(spend["curveSignatures"]):
                curve(key, True)
    elif name.startswith(("b-", "c-", "h-")):
        closed(
            value,
            "base cases"
            if name.startswith("b-")
            else "base cases inapplicable"
            if name.startswith("c-")
            else "sourceFile base cases",
        )
        if "inapplicable" in value:
            closed(value["inapplicable"], "decreasingAndDuplicate nullPosition")
        identifiers = []
        for row in rows(value["cases"]):
            identifiers.append(row.get("id"))
            shape = "id mutation expected spec"
            if name.startswith("b-"):
                shape += " index details expectedDigest birthSegment entryCalldata pythonVerified opensslVerified"
                closed(row["details"], "signedDigest context mode", "mutation", "signatureFromIndex")
            elif name.startswith("c-"):
                shape += " birthSegment birthLength entryCalldata"
            else:
                shape += " blockIndex encodedBlock payload"
                if row.get("expected") == "BadAuth":
                    shape += " index signedDigest pythonVerified opensslVerified"
            closed(row, shape)
        if len(set(identifiers)) != len(identifiers):
            raise ValueError("duplicate case id")
    elif name.startswith("d-"):
        closed(value, "base proofs")
        for q in rows(value["proofs"]):
            closed(q, "index nodes")
            for node in rows(q["nodes"]):
                closed(node, "offset xor pythonVerified opensslVerified")
                ByteReader.bounds(node["offset"], 7855)
                if type(node["xor"]) is not int or not 1 <= node["xor"] <= 255:
                    raise ValueError("invalid node XOR")
    elif name == "e-verifier.json":
        closed(value, "cases")
        identifiers = []
        for row in rows(value["cases"]):
            closed(row, "id pk msg ctx sig expected")
            identifiers.append(row["id"])
        if len(set(identifiers)) != len(identifiers):
            raise ValueError("duplicate verifier id")
    elif name == "metadata.json":
        closed(value, "standard acvp completedSections counts notCompleted")
        closed(
            value["acvp"],
            "covered originalCountsFromPinnedMetadata missingCases hedgedSiggen fixtureSha256 nistSourceSha256",
        )
        for key in ("covered", "originalCountsFromPinnedMetadata", "nistSourceSha256"):
            closed(value["acvp"][key], "keygen siggen sigver")
        for pins in value["acvp"]["nistSourceSha256"].values():
            closed(pins, "prompt expectedResults")
        closed(value["counts"], " ".join(value["completedSections"]))
        if set(value["completedSections"]) - set("ABCDFGHE"):
            raise ValueError("unknown section")
    else:
        raise ValueError("unknown corpus file")


def checksums(directory: Path) -> str:
    """sha256sum-compatible inventory of every JSON in this dedicated corpus."""
    return "".join(
        hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n" for p in sorted(directory.glob("*.json"))
    )


def reject_signature(ossl: OpenSSL, pk: bytes, d: bytes, sig: bytes) -> None:
    """Fail at the first disagreement or unexpected acceptance."""
    assert slh.verify(pk, d, sig) is False
    assert ossl.verify(pk, d, sig) is False


def birth_negatives(ossl: OpenSSL, base: dict[str, Any], other: dict[str, Any]) -> tuple[int, int, int]:
    """Sections B/C/D, changing one proof field or grammar condition at a time."""
    original = raw(base["birthSegment"])
    proofs = base["pqProofs"]
    prefix = original[: -7889 * len(proofs)]
    account, c, root = (raw(base[name]) for name in ("account", "c", "pqRoot"))
    auth_cases = []
    for position, proof in enumerate(proofs):
        j, pk, expected = proof["index"], raw(proof["pk"]), raw(proof["digest"])
        key_id = raw(base["keyIds"][j])
        seed = raw(proof["seed"])
        messages = {
            "other-birth-config": domain("BIRTHPQ", account, raw(other["c"]), j, key_id),
            "other-digest-index": domain("BIRTHPQ", account, c, (j + 1) % 4, key_id),
            "other-subject": domain("BIRTHPQ", account, c, j, K(key_id)),
            "other-account": domain("BIRTHPQ", raw(other["account"]), c, j, key_id),
            "family-birth": domain("BIRTH", account, c, j, key_id),
            "family-pqcertkey": domain("PQCERTKEY", account, root, root, j, key_id),
            "family-pqreservekey": domain("PQRESERVEKEY", account, expected, root, root, j, key_id),
            "family-migra": domain("MIGRA", account, root, word(0), c, ZERO),
        }
        variants: list[tuple[str, bytes, bytes, dict[str, Any]]] = []
        for label, message in messages.items():
            signed_pk, sig = ossl.sign(seed, message)
            assert signed_pk == pk and ossl.verify(pk, message, sig) and slh.verify(pk, message, sig)
            variants.append((label, pk, sig, {"signedDigest": hx(message), "context": "0x", "mode": "Pure"}))
        for size in (1, 255):
            context = b"c" * size
            signed_pk, sig = ossl.sign(seed, expected, context)
            assert (
                signed_pk == pk and slh.verify(pk, expected, sig, context) and ossl.verify(pk, expected, sig, context)
            )
            variants.append(
                (f"context-{size}", pk, sig, {"signedDigest": hx(expected), "context": hx(context), "mode": "Pure"})
            )
        signed_pk, sig = ossl.sign(seed, expected, prehash="SHA2-256")
        assert (
            signed_pk == pk
            and slh.hash_verify(pk, expected, sig)
            and ossl.verify(pk, expected, sig, prehash="SHA2-256")
        )
        variants.append(
            (
                "hash-slh-sha256",
                pk,
                sig,
                {"signedDigest": hx(expected), "context": "0x", "mode": "HashSLH-DSA-SHA2-256"},
            )
        )
        alternate_pk = ossl.key(public_seed(base["id"] + f"/alternate/{j}"))
        assert K(alternate_pk) != key_id
        variants.append(("other-public-key", alternate_pk, raw(proof["sig"]), {"mutation": "pk only"}))
        if len(proofs) > 1:
            neighbor = proofs[(position + 1) % len(proofs)]
            variants.append(
                ("other-position-signature", pk, raw(neighbor["sig"]), {"signatureFromIndex": neighbor["index"]})
            )
        for label, changed_pk, signature, details in variants:
            reject_signature(ossl, changed_pk, expected, signature)
            parts = [raw(q["encoded"]) for q in proofs]
            parts[position] = bytes([j]) + changed_pk + signature
            segment = prefix + b"".join(parts)
            parse_pq_proofs(segment[len(prefix) :], [q["index"] for q in proofs])
            auth_cases.append(
                {
                    "id": f"{base['id']}/{j}/{label}",
                    "index": j,
                    "mutation": label,
                    "details": details,
                    "expectedDigest": hx(expected),
                    "birthSegment": hx(segment),
                    "entryCalldata": hx(c + len(segment).to_bytes(2, "big") + segment),
                    "expected": "BadAuth",
                    "spec": "Specification §5.8 step 7",
                    "pythonVerified": False,
                    "opensslVerified": False,
                }
            )
    write_json("b-" + base["id"] + ".json", {"base": base["id"], "cases": auth_cases})

    parts = [raw(q["encoded"]) for q in proofs]
    grammar: list[tuple[str, bytes, int | None]] = [
        ("missing", prefix + b"".join(parts[:-1]), None),
        ("extra", original + parts[-1], None),
        ("truncated-one-byte", original[:-1], None),
        ("index-out-of-range", prefix + b"\x04" + parts[0][1:] + b"".join(parts[1:]), None),
        ("birthlen-minus-one", original, len(original) - 1),
        ("birthlen-plus-one", original, len(original) + 1),
    ]
    if len(parts) > 1:
        grammar += [
            ("decreasing", prefix + parts[1] + parts[0] + b"".join(parts[2:]), None),
            ("duplicate", prefix + parts[0] + parts[0][:1] + parts[1][1:] + b"".join(parts[2:]), None),
        ]
    empty = [j for j, key_id in enumerate(base["keyIds"]) if raw(key_id) == ZERO]
    if empty:
        grammar.append(("null-position", prefix + bytes([empty[0]]) + parts[0][1:] + b"".join(parts[1:]), None))
    grammar_cases = []
    for label, segment, length in grammar:
        length = len(segment) if length is None else length
        try:
            if length > len(segment):
                raise ValueError("truncated segment")
            parse_pq_proofs(segment[:length][len(prefix) :], [q["index"] for q in proofs])
        except ValueError:
            pass
        else:
            raise RuntimeError("grammar negative accepted")
        grammar_cases.append(
            {
                "id": base["id"] + "/" + label,
                "mutation": label,
                "birthSegment": hx(segment),
                "birthLength": length,
                "entryCalldata": hx(c + length.to_bytes(2, "big") + segment),
                "expected": "BadEncoding",
                "spec": "Specification §5.6; §5.8 step 2",
            }
        )
    write_json(
        "c-" + base["id"] + ".json",
        {
            "base": base["id"],
            "cases": grammar_cases,
            "inapplicable": {
                "decreasingAndDuplicate": "requires at least two proofs" if len(parts) == 1 else None,
                "nullPosition": "no null position in a full mask" if not empty else None,
            },
        },
    )

    nodes = []
    for proof in proofs:
        checks = []
        for offset in range(0, 7856, 16):
            signature = bytearray(raw(proof["sig"]))
            signature[offset] ^= 1
            reject_signature(ossl, raw(proof["pk"]), raw(proof["digest"]), bytes(signature))
            checks.append({"offset": offset, "xor": 1, "pythonVerified": False, "opensslVerified": False})
        nodes.append({"index": proof["index"], "nodes": checks})
        print("D", base["id"], proof["index"], "491/491 rejected", flush=True)
    write_json("d-" + base["id"] + ".json", {"base": base["id"], "proofs": nodes})
    return len(auth_cases), len(grammar_cases), len(proofs) * 491


def public_state(base: dict[str, Any], ids: list[bytes], epoch: int, salt: bytes, nonce: int) -> dict[str, Any]:
    """Recompute all committed state fields, with MODE_PQ disabled throughout."""
    root = commitment.pq_root(epoch, ids)
    c = commitment.commitment(base["n"], [raw(h) for h in base["slotHashes"]], commitment.x_value(root, salt))
    return {
        "pqRoot": hx(root),
        "pqEpoch": epoch,
        "updateNonce": nonce,
        "salt": hx(salt),
        "commitment": hx(c),
        "modePq": False,
        "spendNonce": 0,
    }


def hash_opening(base: dict[str, Any], state: dict[str, Any], ids: list[bytes]) -> bytes:
    """HashOpening in public-data order, spec §5.6."""
    return (
        bytes([base["n"]])
        + b"".join(raw(h) for h in base["slotHashes"])
        + state["pqEpoch"].to_bytes(4, "big")
        + b"".join(ids)
        + raw(state["salt"])
    )


def curve_opening(base: dict[str, Any], state: dict[str, Any]) -> bytes:
    """Reveal curve positions 0 and 1, leaving the other slot hashes opaque."""
    out = bytes([4 | (16 if base["n"] == 4 else 0)])
    for j, key in enumerate(base["curves"]):
        out += bytes([key["kind"]]) + raw(key["key"]) if j < 2 else raw(base["slotHashes"][j])
    return out + commitment.x_value(raw(state["pqRoot"]), raw(state["salt"]))


def signed_curves(base: dict[str, Any], ballot: digest.Ballot) -> list[dict[str, Any]]:
    """Sign each current voter's slot-bound vote and retain the operation digest.

    `vote` is the word the verifier receives: the seat-vote digest for kinds 1 to 3 and
    the hash of the readable vote struct of the operation for kind 4.
    """
    result = []
    account = raw(base["account"])
    for i in (0, 1):
        key = copy.deepcopy(base["curves"][i])
        vote = ballot.signed_word(account, key["kind"], i, raw(base["slotHashes"][i]))
        signature = curve_sign(key, account, vote)
        key.update(index=i, digest=hx(ballot.d), vote=hx(vote), signature=hx(signature))
        result.append(key)
    return result


def reserve_block(
    ossl: OpenSSL, base: dict[str, Any], before: dict[str, Any], old: list[bytes], positions: list[int], identifier: str
) -> dict[str, Any]:
    """One conservative INIT_RESERVE transition with every addition proved."""
    assert sum(x != ZERO for x in old) < 2 and positions
    assert all(old[i] == ZERO for i in positions)
    new = list(old)
    seeds = {i: public_seed(identifier + f"/pq/{i}") for i in positions}
    for i in positions:
        new[i] = K(ossl.key(seeds[i]))
    assert len(set(new) - {ZERO}) == sum(x != ZERO for x in new)
    after = public_state(
        base, new, before["pqEpoch"] + 1, public_seed(identifier + "/salt", 32), before["updateNonce"] + 1
    )
    account, old_root, new_root = raw(base["account"]), raw(before["pqRoot"]), raw(after["pqRoot"])
    ballot = digest.reserve_config_ballot(
        account, after["updateNonce"], old_root, after["pqEpoch"], new, new_root, raw(after["salt"])
    )
    d = ballot.d
    curves = signed_curves(base, ballot)
    proofs = [
        possession(ossl, i, seeds[i], domain("PQRESERVEKEY", account, d, old_root, new_root, i, new[i]))
        for i in positions
    ]
    opening = curve_opening(base, before)
    encoded = (
        opening
        + b"".join(raw(q["signature"]) for q in curves)
        + b"\x04\x00"
        + old_root
        + raw(before["salt"])
        + raw(after["salt"])
        + before["pqEpoch"].to_bytes(4, "big")
        + b"".join(old)
        + b"".join(new)
        + b"".join(raw(q["encoded"]) for q in proofs)
    )
    return {
        "id": identifier,
        "before": before,
        "V": list(map(hx, old)),
        "W": list(map(hx, new)),
        "A": positions,
        "after": after,
        "configDigest": hx(d),
        "curveOpening": hx(opening),
        "curveSigners": [0, 1],
        "curveSignatures": curves,
        "proofs": proofs,
        "encoded": hx(encoded),
    }


def reserve_vectors(ossl: OpenSSL, births: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Seven R1-c transitions and a two-block 0→1→2 update-and-spend."""
    results = []
    scenarios = [(0, [0]), (0, [1, 3]), (0, [0, 2, 3]), (0, [0, 1, 2, 3]), (1, [3]), (1, [1, 2]), (1, [1, 2, 3])]
    for case, (old_count, additions) in enumerate(scenarios):
        n = 3 + case % 2
        base = next(v for v in births if v["n"] == n and v["pqMask"] == old_count)
        old = list(map(raw, base["keyIds"]))
        state = public_state(base, old, base["pqEpoch"], ZERO, 0)
        identifier = f"reserve-{old_count}-to-{old_count + len(additions)}-n{n}"
        block = reserve_block(ossl, base, state, old, additions, identifier)
        result = {
            "id": identifier,
            "family": "PQRESERVEKEY",
            "base": base["id"],
            "account": base["account"],
            "n": n,
            "slotHashes": base["slotHashes"],
            "blocks": [block],
            "after": block["after"],
            "payload": hx(consts.SEL_CONFIG + raw(block["encoded"])),
            "expected": "success",
        }
        write_json("f-" + identifier + ".json", result)
        results.append(result)
    base = next(v for v in births if v["n"] == 4 and v["pqMask"] == 0)
    identifier = "reserve-batch-0-1-2"
    first = reserve_block(ossl, base, public_state(base, [ZERO] * 4, 0, ZERO, 0), [ZERO] * 4, [2], identifier + "/0")
    second = reserve_block(ossl, base, first["after"], list(map(raw, first["W"])), [1], identifier + "/1")
    valid_until = (1 << 40) - 1
    spend_ballot = digest.spend_ballot(raw(base["account"]), 1, 0, valid_until, K(b""))
    spend_digest = spend_ballot.d
    signatures = signed_curves(base, spend_ballot)
    spend = (
        valid_until.to_bytes(5, "big")
        + curve_opening(base, second["after"])
        + b"".join(raw(q["signature"]) for q in signatures)
        + b"\x00"
    )
    result = {
        "id": identifier,
        "family": "PQRESERVEKEY",
        "base": base["id"],
        "account": base["account"],
        "n": 4,
        "slotHashes": base["slotHashes"],
        "blocks": [first, second],
        "after": {**second["after"], "spendNonce": 1},
        "spend": {
            "chainId": 1,
            "nonce": 0,
            "validUntil": valid_until,
            "calls": [],
            "digest": hx(spend_digest),
            "curveSignatures": signatures,
            "body": hx(spend),
            "expectedSpendNonce": 1,
        },
        "payload": hx(consts.SEL_UPDATE_SPEND + b"\x02" + raw(first["encoded"]) + raw(second["encoded"]) + spend),
        "expected": "success",
    }
    write_json("f-" + identifier + ".json", result)
    results.append(result)
    return results


def certificate_block(
    ossl: OpenSSL,
    base: dict[str, Any],
    before: dict[str, Any],
    old: list[bytes],
    new: list[bytes],
    seeds: dict[bytes, bytes],
    identifier: str,
) -> dict[str, Any]:
    """Standalone MODE_PQ-off certificate, with membership-based possession proofs."""
    assert sum(x != ZERO for x in old) >= 2 and sum(x != ZERO for x in new) >= 2
    assert len(set(new) - {ZERO}) == sum(x != ZERO for x in new)
    after = public_state(base, new, before["pqEpoch"] + 1, raw(before["salt"]), before["updateNonce"])
    account, old_root, new_root = raw(base["account"]), raw(before["pqRoot"]), raw(after["pqRoot"])
    d = digest.pqcert_digest(account, old_root, new_root)
    signers = [i for i in range(4) if old[i] != ZERO][:2]
    pair = [possession(ossl, i, seeds[old[i]], d) for i in signers]
    additions = [i for i in range(4) if new[i] != ZERO and new[i] not in old]
    proofs = [
        possession(ossl, i, seeds[new[i]], domain("PQCERTKEY", account, old_root, new_root, i, new[i]))
        for i in additions
    ]
    opening = hash_opening(base, before, old)
    encoded = opening + b"".join(new) + b"".join(raw(q["encoded"]) for q in pair + proofs)
    return {
        "id": identifier,
        "before": before,
        "V": list(map(hx, old)),
        "W": list(map(hx, new)),
        "after": after,
        "certOpening": hx(opening),
        "pqcertDigest": hx(d),
        "pairSigners": signers,
        "pqPair": pair,
        "proofs": proofs,
        "encoded": hx(encoded),
    }


def certificate_vectors(ossl: OpenSSL, births: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Replacement, addition, removal, move without proof, and a chained pair."""
    results = []
    for label, mask in (("replace", 3), ("add", 3), ("remove", 7), ("move", 3), ("batch", 3)):
        base = next(v for v in births if v["n"] == 4 and v["pqMask"] == mask)
        old = list(map(raw, base["keyIds"]))
        seeds = {K(raw(q["pk"])): raw(q["seed"]) for q in base["pqProofs"]}
        state = public_state(base, old, 1, ZERO, 0)
        blocks = []
        identifier = "certificate-" + label
        for step in range(2 if label == "batch" else 1):
            new = list(old)
            if label == "remove":
                new[2] = ZERO
            elif label == "move":
                new[2], new[0] = new[0], ZERO
            else:
                position = 2 if label == "add" else step
                seed = public_seed(identifier + f"/{step}/new-key")
                new[position] = K(ossl.key(seed))
                seeds[new[position]] = seed
            block = certificate_block(ossl, base, state, old, new, seeds, identifier + f"/{step}")
            blocks.append(block)
            state, old = block["after"], new
        result = {
            "id": identifier,
            "family": "PQCERTKEY",
            "base": base["id"],
            "account": base["account"],
            "n": 4,
            "slotHashes": base["slotHashes"],
            "blocks": blocks,
            "after": state,
            "payload": hx(consts.SEL_PQ_CERT + bytes([len(blocks)]) + b"".join(raw(b["encoded"]) for b in blocks)),
            "expected": "success",
        }
        write_json("g-" + identifier + ".json", result)
        results.append(result)
    return results


def transition_negative_block(ossl: OpenSSL, base: dict[str, Any], block_index: int) -> list[dict[str, Any]]:
    """H: mutate one block while preserving every other block of its batch."""
    block = base["blocks"][block_index]
    proofs = block["proofs"]
    encoded = raw(block["encoded"])
    prefix = encoded[: -len(proofs) * 7889] if proofs else encoded
    account = raw(base["account"])
    old_root, new_root = raw(block["before"]["pqRoot"]), raw(block["after"]["pqRoot"])
    family = base["family"]
    cases = []
    for position, q in enumerate(proofs):
        i, key_id = q["index"], raw(block["W"][q["index"]])
        config = raw(block["configDigest"]) if family == "PQRESERVEKEY" else raw(block["before"]["commitment"])

        def proof_digest(
            *,
            acct: bytes = account,
            old: bytes = old_root,
            new: bytes = new_root,
            idx: int = i,
            kid: bytes = key_id,
            cfg: bytes = config,
        ) -> bytes:
            fields = (cfg, old, new, idx, kid) if family == "PQRESERVEKEY" else (old, new, idx, kid)
            return domain(family, acct, *fields)

        messages = {
            "other-old-root": proof_digest(old=K(old_root)),
            "other-new-root": proof_digest(new=K(new_root)),
            "other-index": proof_digest(idx=(i + 1) % 4),
            "other-keyid": proof_digest(kid=K(key_id)),
            "other-account": proof_digest(acct=K(account)[12:]),
        }
        if family == "PQRESERVEKEY":
            next_nonce = block["after"]["updateNonce"]
            salt = raw(block["after"]["salt"])
            alternate_vector = list(map(raw, block["W"]))
            alternate_vector[i] = K(alternate_vector[i])
            alternate_root = commitment.pq_root(block["after"]["pqEpoch"], alternate_vector)
            alternatives = {
                "config-nonce": digest.config_digest(account, next_nonce + 1, 4, 0, new_root, salt),
                "config-salt": digest.config_digest(account, next_nonce, 4, 0, new_root, K(salt)),
                "config-vector": digest.config_digest(account, next_nonce, 4, 0, alternate_root, salt),
            }
            messages.update({name: proof_digest(cfg=value) for name, value in alternatives.items()})
        swapped = {
            "PQRESERVEKEY": domain("PQRESERVEKEY", account, config, old_root, new_root, i, key_id),
            "PQCERTKEY": domain("PQCERTKEY", account, old_root, new_root, i, key_id),
            "BIRTHPQ": domain("BIRTHPQ", account, raw(block["before"]["commitment"]), i, key_id),
            "PQCERT": domain("PQCERT", account, old_root, new_root),
        }
        messages.update({"family-" + name.lower(): value for name, value in swapped.items() if name != family})
        for label, signed_digest in messages.items():
            pk, signature = ossl.sign(raw(q["seed"]), signed_digest)
            assert pk == raw(q["pk"])
            assert slh.verify(pk, signed_digest, signature) and ossl.verify(pk, signed_digest, signature)
            reject_signature(ossl, pk, raw(q["digest"]), signature)
            parts = [raw(proof["encoded"]) for proof in proofs]
            parts[position] = bytes([i]) + pk + signature
            mutated = prefix + b"".join(parts)
            cases.append(
                {
                    "id": f"{base['id']}/block{block_index}/{i}/{label}",
                    "blockIndex": block_index,
                    "index": i,
                    "mutation": label,
                    "signedDigest": hx(signed_digest),
                    "encodedBlock": hx(mutated),
                    "payload": hx(raw(base["payload"]).replace(encoded, mutated, 1)),
                    "expected": "BadAuth",
                    "pythonVerified": False,
                    "opensslVerified": False,
                    "spec": "Specification §6.2; §7.7",
                }
            )
    parts = [raw(q["encoded"]) for q in proofs]
    grammar = []
    if parts:
        grammar += [
            ("missing", prefix + b"".join(parts[:-1])),
            ("extra", encoded + parts[0]),
            ("duplicated", prefix + parts[0] + b"".join(parts)),
            ("index-out-of-range", prefix + b"\x04" + parts[0][1:] + b"".join(parts[1:])),
        ]
        if raw(base["payload"]).endswith(encoded):
            # Only the last element of a payload can be truncated. Before another element the missing byte is
            # refilled by the next one: the proof stays well formed and fails in signature verification, which
            # the per-block order of spec §7.4 and §7.7 reaches before the next element is parsed. That
            # outcome depends on the neighbour's bytes and is not a grammar vector.
            grammar.insert(1, ("truncated", encoded[:-1]))
        if len(parts) > 1:
            grammar.append(("out-of-order", prefix + parts[1] + parts[0] + b"".join(parts[2:])))
        for label, candidate in (
            (
                "unchanged-position",
                next((i for i in range(4) if block["V"][i] == block["W"][i] and raw(block["W"][i]) != ZERO), None),
            ),
            ("null-position", next((i for i in range(4) if raw(block["W"][i]) == ZERO), None)),
        ):
            if candidate is not None:
                grammar.append((label, prefix + bytes([candidate]) + parts[0][1:] + b"".join(parts[1:])))
    else:
        extra = raw(block["pqPair"][0]["encoded"])
        label = "proof-for-moved-fingerprint" if base["id"] == "certificate-move" else "extra-proof"
        if label == "proof-for-moved-fingerprint":
            extra = b"\x02" + extra[1:]
        grammar.append((label, encoded + extra))
    for label, mutated in grammar:
        try:
            parse_pq_proofs(mutated[len(prefix) :], [q["index"] for q in proofs])
        except ValueError:
            pass
        else:
            raise RuntimeError("transition grammar negative accepted")
        cases.append(
            {
                "id": f"{base['id']}/block{block_index}/{label}",
                "blockIndex": block_index,
                "mutation": label,
                "encodedBlock": hx(mutated),
                "payload": hx(raw(base["payload"]).replace(encoded, mutated, 1)),
                "expected": "BadEncoding",
                "spec": "Specification §5.6; §6.2; §7.7",
            }
        )
    return cases


def transition_negatives(ossl: OpenSSL, base: dict[str, Any]) -> int:
    """Cover every block, including the intermediate state of both batch kinds."""
    cases = [case for index in range(len(base["blocks"])) for case in transition_negative_block(ossl, base, index)]
    source = ("f-" if base["family"] == "PQRESERVEKEY" else "g-") + base["id"] + ".json"
    write_json("h-" + base["id"] + ".json", {"sourceFile": source, "base": base["id"], "cases": cases})
    return len(cases)


def flat_corpus() -> int:
    """E: materialize all recorded SLH checks in one flat verifier-only corpus."""
    cases = []
    births = {p.stem[2:]: DOCUMENTS[p.name] for p in [Path(n) for n in sorted(DOCUMENTS) if n.startswith("a-")]}

    def add(identifier: str, pk: str, msg: str, sig: str, expected: bool) -> None:
        cases.append({"id": identifier, "pk": pk, "msg": msg, "ctx": "0x", "sig": sig, "expected": expected})

    for name, value in births.items():
        for q in value["pqProofs"]:
            add(f"a/{name}/{q['index']}", q["pk"], q["digest"], q["sig"], True)
    for path in [Path(n) for n in sorted(DOCUMENTS) if n.startswith("b-")]:
        doc = DOCUMENTS[path.name]
        base = births[doc["base"]]
        indices = [q["index"] for q in base["pqProofs"]]
        length = len(indices) * 7889
        for row in doc["cases"]:
            q = next(
                q for q in parse_pq_proofs(raw(row["birthSegment"])[-length:], indices) if q["index"] == row["index"]
            )
            add("b/" + row["id"], q["pk"], row["expectedDigest"], q["sig"], False)
    for path in [Path(n) for n in sorted(DOCUMENTS) if n.startswith("d-")]:
        doc = DOCUMENTS[path.name]
        base = births[doc["base"]]
        for nodes in doc["proofs"]:
            q = next(q for q in base["pqProofs"] if q["index"] == nodes["index"])
            for row in nodes["nodes"]:
                signature = bytearray(raw(q["sig"]))
                signature[row["offset"]] ^= row["xor"]
                add(f"d/{doc['base']}/{q['index']}/{row['offset']}", q["pk"], q["digest"], hx(bytes(signature)), False)
    for prefix in ("f", "g"):
        for path in [Path(n) for n in sorted(DOCUMENTS) if n.startswith(prefix + "-")]:
            doc = DOCUMENTS[path.name]
            for block in doc["blocks"]:
                for collection in ("proofs", "pqPair"):
                    for q in block.get(collection, []):
                        add(f"{prefix}/{block['id']}/{collection}/{q['index']}", q["pk"], q["digest"], q["sig"], True)
    for path in [Path(n) for n in sorted(DOCUMENTS) if n.startswith("h-")]:
        doc = DOCUMENTS[path.name]
        base = DOCUMENTS[doc["sourceFile"]]
        for row in doc["cases"]:
            if row["expected"] != "BadAuth":
                continue
            block = base["blocks"][row["blockIndex"]]
            indices = [q["index"] for q in block["proofs"]]
            q = next(
                q
                for q in parse_pq_proofs(raw(row["encodedBlock"])[-len(indices) * 7889 :], indices)
                if q["index"] == row["index"]
            )
            original = next(q for q in block["proofs"] if q["index"] == row["index"])
            add("h/" + row["id"], q["pk"], original["digest"], q["sig"], False)
    assert len({row["id"] for row in cases}) == len(cases)
    write_json("e-verifier.json", {"cases": cases})
    return len(cases)


def main() -> None:
    """Generate the completed sections, failing immediately on a discrepancy."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--through", choices=("A", "D", "G", "E"), default="E")
    parser.add_argument("--out", type=Path, default=OUT, help="output directory (default: the committed corpus)")
    args = parser.parse_args()
    with OpenSSL() as ossl:
        acvp = acvp_check(ossl)
        births = []
        for n in (3, 4):
            for mask in range(1, 16):
                value = birth(ossl, n, mask)
                births.append(value)
                write_json("a-" + value["id"] + ".json", value)
                print("A", value["id"], value["birthLength"], "PASS", flush=True)
        value = birth(ossl, 4, 15, maximum=True)
        write_json("a-" + value["id"] + ".json", value)
        counts = {"A": 31}
        if args.through in ("D", "G", "E"):
            counts.update(B=0, C=0, D=0)
            for name in ("n3-mask0001", "n3-mask1010", "n4-mask1111"):
                base = next(v for v in births if v["id"] == name)
                for section, count in zip(("B", "C", "D"), birth_negatives(ossl, base, births[1]), strict=True):
                    counts[section] += count
        if args.through in ("G", "E"):
            for n in (3, 4):
                value = birth(ossl, n, 0)
                births.append(value)
                write_json("a-" + value["id"] + ".json", value)
            counts["A"] += 2
            reserves = reserve_vectors(ossl, births)
            certificates = certificate_vectors(ossl, births)
            counts["F"] = len(reserves)
            counts["G"] = len(certificates)
            if args.through == "E":
                counts["H"] = sum(transition_negatives(ossl, v) for v in reserves + certificates)
                counts["E"] = flat_corpus()
        write_json(
            "metadata.json",
            {
                "standard": "FIPS 205 (August 2024), SLH-DSA-SHA2-128s, pure signing, empty context",
                "acvp": acvp,
                "completedSections": list(counts),
                "counts": counts,
                "notCompleted": [s for s in ("A", "B", "C", "D", "F", "G", "H", "E") if s not in counts],
            },
        )
    save_compact(DOCUMENTS, args.out)
    (args.out / "SHA256SUMS").write_text(checksums(args.out))
    print("PASS:", counts, "; SHA256SUMS written", flush=True)


if __name__ == "__main__":
    main()
