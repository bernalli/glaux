# SPDX-License-Identifier: MIT
"""Flat test vectors for births that install post-quantum fingerprints.

The Solidity tests cannot resolve the content-addressed byte pool of the
possession corpus, so this generator expands the copied corpus files of
test/vectors/birthpq into one flat JSON document per case and adds the cases
the corpus does not hold: hedged signatures, duplicate fingerprints, wrong
signing domains and the parity vector of the birth possession digest.

Every secret derives from a public label in this file or in the corpus
generator: the material is synthetic and must never guard funds.

Sources of the values:
- deterministic signatures of the birth cases: the copied corpus files, checked
  against SHA256SUMS, re-derived here and verified again with both backends;
- every other signature: signed here by the Python oracle and by OpenSSL, the
  two results byte-identical, then verified by both.

No curve signature and no curve vote digest is written to the birth, duplicate
and pure post-quantum negative files: the tests sign the curve proofs
themselves. The one exception is pqa-cross-curve-*.json, which holds
post-quantum signatures over digests of the curve families; it must be
regenerated whenever those digest formulas change, and the Solidity test
recomputes each digest before it uses the file.

Usage (Python -I -B, from any directory):

    gen_pqa_vectors.py            write the vectors and the Solidity pins
    gen_pqa_vectors.py --check    exit 1 when the files on disk differ
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts" / "oracle"))

import gen_birthpq as corpus  # noqa: E402
from glaux_oracle import commitment, consts, slh  # noqa: E402

SOURCE = ROOT / "test" / "birthpq-vectors"
OUT = ROOT / "test" / "vectors" / "birthpq"
PINS = ROOT / "test" / "pqa" / "PqaVectorPins.sol"
LOCK = ROOT / "codehash.lock"
LABEL = b"glaux.pqa.synthetic.public.v1/"
ZERO = bytes(32)
IMPL = (0xA001).to_bytes(20, "big")
K = corpus.K
hx = corpus.hx
raw = corpus.raw
word = corpus.word

#: Birth cases copied from the corpus: every m from 1 to 4 for n = 3 and n = 4,
#: every single position 0 to 3 at m = 1.
BIRTHS = (
    "n3-mask0001",
    "n3-mask1000",
    "n3-mask1010",
    "n3-mask0111",
    "n3-mask1111",
    "n4-mask0010",
    "n4-mask0100",
    "n4-mask0101",
    "n4-mask1011",
    "n4-mask1111",
)
POOLS = ("bytes-000.json",)
NEGATIVE_BASE = "n3-mask0001"
SECOND_BASE = "n4-mask0101"
OTHER_CONFIG = "n3-mask0111"

#: The 18 type strings of the signing domains, written from the specification.
TYPE_STRINGS = {
    "SPEND": "GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)",
    "CALL": "GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)",
    "USEROP": "GlauxUserOp(bytes32 userOpHash,uint40 validUntil)",
    "MESSAGE": "GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)",
    "CONFIG": "GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)",
    "PQCERT": "GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)",
    "MIGRA": "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)",
    "PQSPEND": "GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)",
    "PQMODULE": "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash)",
    "CONFIG_VOTE": (
        "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,"
        "uint8 voterIndex,bytes32 voterSlotHash)"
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
    "BIRTH": "GlauxBirth(bytes32 config,uint8 index,bytes32 subject)",
    "BIRTHPQ": "GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)",
    "PQCERTKEY": "GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)",
    "PQRESERVEKEY": (
        "GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)"
    ),
}


def label_bytes(identifier: str, length: int) -> bytes:
    """Public deterministic bytes; the label and the identifier are the only inputs."""
    return hashlib.shake_256(LABEL + identifier.encode("ascii")).digest(length)


def struct_hash(family: str, words: list[bytes]) -> bytes:
    """keccak256(typehash || word_0 || ... ) with static ABI words only."""
    if any(len(w) != 32 for w in words):
        raise ValueError("struct fields must be ABI words")
    return K(K(TYPE_STRINGS[family].encode("ascii")) + b"".join(words))


def wrap(account: bytes, inner: bytes) -> bytes:
    """keccak256(0x19 || 0x00 || account || structHash)."""
    if len(account) != 20 or len(inner) != 32:
        raise ValueError("wrap needs a 20-byte account and a 32-byte struct hash")
    return K(b"\x19\x00" + account + inner)


def birth_pq_digest(account: bytes, c: bytes, index: int, key_id: bytes) -> bytes:
    """The possession digest of the fingerprint at `index`, cross-checked with the corpus generator."""
    d = wrap(account, struct_hash("BIRTHPQ", [c, word(index), key_id]))
    if d != corpus.domain("BIRTHPQ", account, c, index, key_id):
        raise RuntimeError("the two digest formulas disagree")
    return d


def hedged_internal(message: bytes, sk: bytes, addrnd: bytes) -> bytes:
    """FIPS 205 Algorithm 19 with opt_rand = addrnd (the hedged variant), from the oracle primitives."""
    n = slh.N
    if len(sk) != 4 * n or len(addrnd) != n:
        raise ValueError("invalid secret key or randomizer length")
    sk_seed, sk_prf, pk_seed, pk_root = sk[:n], sk[n : 2 * n], sk[2 * n : 3 * n], sk[3 * n :]
    hashes = slh._Hashes(pk_seed)
    r = slh._prf_msg(sk_prf, addrnd, message)
    md, idx_tree, idx_leaf = slh._split_digest(slh._h_msg(r, pk_seed, pk_root, message))
    adrs = slh._Address()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(slh.FORS_TREE)
    adrs.set_key_pair(idx_leaf)
    sig_fors = slh._fors_sign(hashes, md, sk_seed, adrs)
    pk_fors = slh._fors_pk_from_sig(hashes, sig_fors, md, adrs)
    return r + sig_fors + slh._ht_sign(hashes, pk_fors, sk_seed, idx_tree, idx_leaf)


class Backend(corpus.OpenSSL):
    """The corpus OpenSSL backend plus hedged signing with a fixed randomizer."""

    def sign_hedged(self, seed: bytes, message: bytes, addrnd: bytes) -> tuple[bytes, bytes]:
        """Pure signature with the empty context and opt_rand = addrnd."""
        pk = self.key(seed)
        (self.path / "message").write_bytes(message)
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
            "hextest-entropy:" + addrnd.hex(),
            "-pkeyopt",
            "message-encoding:1",
        ).stdout
        if len(sig) != 7856:
            raise RuntimeError("unexpected SLH signature length")
        return pk, sig


class Signer:
    """One synthetic SLH key: both backends sign, both verify, the bytes agree."""

    def __init__(self, ossl: Backend, seed: bytes) -> None:
        if len(seed) != 48:
            raise ValueError("SLH seed must be 48 bytes")
        self.ossl = ossl
        self.seed = seed
        self.sk, self.pk = slh.keypair(seed)
        if ossl.key(seed) != self.pk:
            raise RuntimeError("the two backends derive different public keys")
        self.key_id = commitment.key_id(self.pk)

    def pure(self, message: bytes, context: bytes = b"") -> bytes:
        """Deterministic pure signature; a non-empty context is a wrong-domain negative."""
        sig = slh.sign(self.sk, message, context)
        if self.ossl.sign(self.seed, message, context) != (self.pk, sig):
            raise RuntimeError("deterministic signatures differ between the backends")
        if not (slh.verify(self.pk, message, sig, context) and self.ossl.verify(self.pk, message, sig, context)):
            raise RuntimeError("a signature does not verify in its own domain")
        if context and (slh.verify(self.pk, message, sig) or self.ossl.verify(self.pk, message, sig)):
            raise RuntimeError("a context signature verifies with the empty context")
        return sig

    def prehash(self, message: bytes, hash_alg: str) -> bytes:
        """Deterministic pre-hash signature with the empty context: never valid as a pure signature."""
        sig = slh.hash_sign(self.sk, message, b"", hash_alg)
        if self.ossl.sign(self.seed, message, b"", hash_alg) != (self.pk, sig):
            raise RuntimeError("pre-hash signatures differ between the backends")
        if not slh.hash_verify(self.pk, message, sig, b"", hash_alg):
            raise RuntimeError("a pre-hash signature does not verify in its own domain")
        if slh.verify(self.pk, message, sig) or self.ossl.verify(self.pk, message, sig):
            raise RuntimeError("a pre-hash signature verifies as a pure signature")
        return sig

    def hedged(self, message: bytes, addrnd: bytes) -> bytes:
        """Hedged pure signature with the empty context and a public randomizer."""
        sig = hedged_internal(b"\x00\x00" + message, self.sk, addrnd)
        if self.ossl.sign_hedged(self.seed, message, addrnd) != (self.pk, sig):
            raise RuntimeError("hedged signatures differ between the backends")
        if not (slh.verify(self.pk, message, sig) and self.ossl.verify(self.pk, message, sig)):
            raise RuntimeError("a hedged signature does not verify")
        return sig


def sha256_hex(data: bytes) -> str:
    return "0x" + hashlib.sha256(data).hexdigest()


def read_sums(path: Path) -> dict[str, str]:
    """Parse a SHA256SUMS file: one `<hex>  <name>` line per file, no duplicates."""
    rows: dict[str, str] = {}
    for line in path.read_text(encoding="ascii").splitlines():
        digest_hex, separator, name = line.partition("  ")
        if not separator or len(digest_hex) != 64 or name in rows or "/" in name:
            raise ValueError("malformed SHA256SUMS line")
        rows[name] = digest_hex
    return rows


def check_copies() -> dict[str, str]:
    """Every copied file has the hash of its line; the line is the corpus line and the bytes are the corpus bytes."""
    sums = read_sums(OUT / "SHA256SUMS")
    expected = {f"a-{name}.json" for name in BIRTHS} | set(POOLS)
    if set(sums) != expected:
        raise RuntimeError("SHA256SUMS does not list exactly the copied files")
    source_sums = read_sums(SOURCE / "SHA256SUMS") if SOURCE.is_dir() else None
    for name, digest_hex in sums.items():
        data = (OUT / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest_hex:
            raise RuntimeError(f"copied file {name} differs from its SHA256SUMS line")
        if source_sums is not None:
            if source_sums.get(name) != digest_hex or (SOURCE / name).read_bytes() != data:
                raise RuntimeError(f"copied file {name} differs from the corpus")
    return sums


def load_copied() -> dict[str, dict[str, Any]]:
    """Expand the copied birth vectors through the corpus byte reader."""
    entries: list[dict[str, Any]] = []
    for pool in POOLS:
        document = json.loads((OUT / pool).read_text(encoding="utf-8"))
        if document.get("format") != "glaux.birthpq.bytes/1":
            raise ValueError("unexpected byte pool format")
        entries.extend(document["entries"])
    reader = corpus.ByteReader(entries)
    result = {}
    for name in BIRTHS:
        document = json.loads((OUT / f"a-{name}.json").read_text(encoding="utf-8"))
        if document.get("format") != "glaux.birthpq/2":
            raise ValueError("unexpected birth vector format")
        result[name] = reader.decode(document)["vector"]
    return result


def opening(n: int, kinds: list[int], curve_seed: bytes, key_ids: list[bytes]) -> dict[str, Any]:
    """Slot hashes, root, c and account of a birth opening, from public key material only."""
    keys = [corpus.curve_key(kinds[j], curve_seed, j) for j in range(n)]
    hashes = [commitment.slot_hash(key["kind"], raw(key["key"])) for key in keys]
    epoch = int(any(k != ZERO for k in key_ids))
    root = commitment.pq_root(epoch, key_ids)
    c = commitment.commitment(n, hashes, commitment.x_value(root, ZERO))
    account = commitment.create2_address(c, consts.init_hash(IMPL))
    return {"slotHashes": hashes, "pqEpoch": epoch, "pqRoot": root, "c": c, "account": account}


def birth_case(ossl: Backend, name: str, v: dict[str, Any], source_sha: str) -> dict[str, Any]:
    """One corpus birth, re-derived from its public seeds and extended with hedged signatures."""
    n, mask = v["n"], v["pqMask"]
    if v["id"] != name or name != f"n{n}-mask{mask:04b}":
        raise RuntimeError("corpus vector identity mismatch")
    curve_seed = corpus.public_seed(name + "/curve", 32)
    kinds = [(mask + j) % 4 + 1 for j in range(n)]
    signers = {j: Signer(ossl, corpus.public_seed(name + f"/pq/{j}")) for j in range(4) if mask >> j & 1}
    key_ids = [signers[j].key_id if j in signers else ZERO for j in range(4)]
    o = opening(n, kinds, curve_seed, key_ids)
    checks = (
        (hx(curve_seed), v["seed"]),
        ([hx(h) for h in o["slotHashes"]], v["slotHashes"]),
        ([hx(k) for k in key_ids], v["keyIds"]),
        (o["pqEpoch"], v["pqEpoch"]),
        (hx(o["pqRoot"]), v["pqRoot"]),
        (hx(o["c"]), v["c"]),
        (hx(o["account"]), v["account"]),
        (kinds, [key["kind"] for key in v["curves"]]),
        (sorted(signers), [q["index"] for q in v["pqProofs"]]),
    )
    if any(a != b for a, b in checks):
        raise RuntimeError(f"corpus vector {name} does not match its public derivation")
    proofs = []
    for q in v["pqProofs"]:
        j, signer = q["index"], signers[q["index"]]
        d = birth_pq_digest(o["account"], o["c"], j, signer.key_id)
        deterministic = signer.pure(d)
        if hx(signer.pk) != q["pk"] or hx(d) != q["digest"] or hx(deterministic) != q["sig"]:
            raise RuntimeError(f"corpus proof {name}/{j} does not match its public derivation")
        addrnd = label_bytes(f"{name}/pq/{j}/addrnd", 16)
        hedged = signer.hedged(d, addrnd)
        if hedged == deterministic or hedged[:16] == deterministic[:16]:
            raise RuntimeError("the hedged signature does not differ from the deterministic one")
        proofs.append(
            {
                "index": j,
                "pk": hx(signer.pk),
                "keyId": hx(signer.key_id),
                "digest": hx(d),
                "sigDeterministic": hx(deterministic),
                "addrnd": hx(addrnd),
                "sigHedged": hx(hedged),
            }
        )
        print(f"birth {name} position {j}: deterministic and hedged signatures checked", flush=True)
    return {
        "format": "glaux.pqa.birth/1",
        "id": name,
        "source": {"file": f"a-{name}.json", "sha256": "0x" + source_sha},
        "expected": "success",
        "n": n,
        "pqMask": mask,
        "curveSeed": hx(curve_seed),
        "kinds": kinds,
        "slotHashes": [hx(h) for h in o["slotHashes"]],
        "pqEpoch": o["pqEpoch"],
        "keyIds": [hx(k) for k in key_ids],
        "pqRoot": hx(o["pqRoot"]),
        "c": hx(o["c"]),
        "account": hx(o["account"]),
        "pqCount": len(proofs),
        "pq": proofs,
    }


def duplicate_case(ossl: Backend, name: str, n: int, layout: list[int | None]) -> dict[str, Any]:
    """A birth opening that repeats a fingerprint; every proof is a real signature on its own digest.

    `layout[j]` names the synthetic key whose fingerprint sits at position j. The opening is otherwise
    a complete birth of its own CREATE2 address, so the repeated fingerprint is the only defect.
    """
    curve_seed = label_bytes(name + "/curve", 32)
    kinds = [3, 4, 3, 4][:n]
    signers = {i: Signer(ossl, label_bytes(f"{name}/pq/{i}", 48)) for i in sorted({i for i in layout if i is not None})}
    key_ids = [signers[i].key_id if i is not None else ZERO for i in layout]
    o = opening(n, kinds, curve_seed, key_ids)
    proofs = []
    for j, i in enumerate(layout):
        if i is None:
            continue
        d = birth_pq_digest(o["account"], o["c"], j, signers[i].key_id)
        proofs.append(
            {
                "index": j,
                "pk": hx(signers[i].pk),
                "keyId": hx(signers[i].key_id),
                "digest": hx(d),
                "sigDeterministic": hx(signers[i].pure(d)),
            }
        )
        print(f"duplicate {name} position {j}: signature checked", flush=True)
    return {
        "format": "glaux.pqa.birth/1",
        "id": name,
        "expected": "BadConfig",
        "n": n,
        "pqMask": sum(1 << j for j, i in enumerate(layout) if i is not None),
        "curveSeed": hx(curve_seed),
        "kinds": kinds,
        "slotHashes": [hx(h) for h in o["slotHashes"]],
        "pqEpoch": o["pqEpoch"],
        "keyIds": [hx(k) for k in key_ids],
        "pqRoot": hx(o["pqRoot"]),
        "c": hx(o["c"]),
        "account": hx(o["account"]),
        "pqCount": len(proofs),
        "pq": proofs,
    }


def family_entry(signer: Signer, identifier: str, family: str, account: bytes, words: list[bytes]) -> dict[str, Any]:
    """A pure signature of `signer` on wrap(account, structHash(family, words))."""
    d = wrap(account, struct_hash(family, words))
    return {
        "id": identifier,
        "mode": "pure",
        "family": family,
        "account": hx(account),
        "words": [hx(w) for w in words],
        "signed": hx(d),
        "pk": hx(signer.pk),
        "sig": hx(signer.pure(d)),
    }


def pq_negatives(ossl: Backend, base: dict[str, Any], other: dict[str, Any], index: int, full: bool) -> dict[str, Any]:
    """Wrong-domain signatures for the proof at `index` of `base`; no curve family is involved."""
    name = base["id"]
    signer = Signer(ossl, corpus.public_seed(name + f"/pq/{index}"))
    account, c, root = raw(base["account"]), raw(base["c"]), raw(base["pqRoot"])
    key_id = signer.key_id
    d = birth_pq_digest(account, c, index, key_id)
    stranger = Signer(ossl, label_bytes(f"{name}/stranger/{index}", 48))
    context = b"glaux"
    cases: list[dict[str, Any]] = [
        {
            "id": "context",
            "mode": "context",
            "context": hx(context),
            "signed": hx(d),
            "pk": hx(signer.pk),
            "sig": hx(signer.pure(d, context)),
        },
        {
            "id": "prehash-sha2-256",
            "mode": "prehash",
            "hashAlg": "SHA2-256",
            "signed": hx(d),
            "pk": hx(signer.pk),
            "sig": hx(signer.prehash(d, "SHA2-256")),
        },
        {
            "id": "stranger",
            "mode": "pure",
            "signed": hx(d),
            "pk": hx(stranger.pk),
            "sig": hx(stranger.pure(d)),
        },
        family_entry(signer, "family-pqcertkey", "PQCERTKEY", account, [ZERO, root, word(index), key_id]),
    ]
    if full:
        module = (0xC003).to_bytes(32, "big")
        code_hash = K(b"glaux.pqa.module")
        valid_until = word(2_000_000_000)
        other_subject = K(b"glaux.pqa.other subject")
        bare = struct_hash("BIRTHPQ", [c, word(index), key_id])
        cases += [
            {
                "id": "prehash-sha2-512",
                "mode": "prehash",
                "hashAlg": "SHA2-512",
                "signed": hx(d),
                "pk": hx(signer.pk),
                "sig": hx(signer.prehash(d, "SHA2-512")),
            },
            {
                "id": "bare-struct-hash",
                "mode": "pure",
                "signed": hx(bare),
                "pk": hx(signer.pk),
                "sig": hx(signer.pure(bare)),
            },
            family_entry(signer, "birthpq-other-index", "BIRTHPQ", account, [c, word((index + 1) % 4), key_id]),
            family_entry(signer, "birthpq-other-config", "BIRTHPQ", account, [raw(other["c"]), word(index), key_id]),
            family_entry(signer, "birthpq-other-account", "BIRTHPQ", raw(other["account"]), [c, word(index), key_id]),
            family_entry(signer, "birthpq-other-subject", "BIRTHPQ", account, [c, word(index), other_subject]),
            family_entry(
                signer,
                "family-pqreservekey",
                "PQRESERVEKEY",
                account,
                [K(b"glaux.pqa.synthetic config digest"), ZERO, root, word(index), key_id],
            ),
            family_entry(signer, "family-pqcert", "PQCERT", account, [ZERO, root]),
            family_entry(signer, "family-migra", "MIGRA", account, [root, module, code_hash]),
            family_entry(signer, "family-pqspend", "PQSPEND", account, [root, word(31337), ZERO, valid_until, K(b"")]),
            family_entry(signer, "family-pqmodule", "PQMODULE", account, [root, ZERO, module, code_hash]),
        ]
    for row in cases:
        print(f"negative {name}/{index}/{row['id']}: checked", flush=True)
    return {
        "format": "glaux.pqa.negatives/1",
        "base": name,
        "index": index,
        "pk": hx(signer.pk),
        "keyId": hx(key_id),
        "digest": hx(d),
        "count": len(cases),
        "cases": cases,
    }


def cross_curve(ossl: Backend, base: dict[str, Any], index: int) -> dict[str, Any]:
    """Post-quantum signatures over digests of the curve families, for the proof at `index` of `base`.

    These digests follow the curve formulas in force when the file is generated. The Solidity test
    recomputes each of them and fails when a formula changed: regenerate the file then.
    """
    name = base["id"]
    signer = Signer(ossl, corpus.public_seed(name + f"/pq/{index}"))
    account, c, root = raw(base["account"]), raw(base["c"]), raw(base["pqRoot"])
    key_id = signer.key_id
    valid_until = word(2_000_000_000)
    cases = [
        family_entry(signer, "family-birth-same-fields", "BIRTH", account, [c, word(index), key_id]),
        family_entry(signer, "family-birth-slot", "BIRTH", account, [c, word(index), raw(base["slotHashes"][index])]),
        family_entry(signer, "family-spend", "SPEND", account, [word(31337), ZERO, valid_until, K(b"")]),
        family_entry(signer, "family-config", "CONFIG", account, [word(1), word(4), ZERO, root, ZERO]),
        family_entry(signer, "family-message", "MESSAGE", account, [word(31337), K(b"glaux.pqa.message"), valid_until]),
        family_entry(signer, "family-userop", "USEROP", account, [K(b"glaux.pqa.userOpHash"), valid_until]),
    ]
    for row in cases:
        print(f"cross-curve {name}/{index}/{row['id']}: checked", flush=True)
    return {
        "format": "glaux.pqa.negatives/1",
        "base": name,
        "index": index,
        "pk": hx(signer.pk),
        "keyId": hx(key_id),
        "digest": hx(birth_pq_digest(account, c, index, key_id)),
        "count": len(cases),
        "cases": cases,
    }


def reserve_cross(ossl: Backend) -> dict[str, Any]:
    """A birth possession signature offered as the proof of a reserve addition.

    `plain` is the opening without fingerprints (the account that receives the addition), `born` the
    opening of the same curve keys with the fingerprint at position 0. `sigBorn` is the valid birth
    possession signature of `born`; `sigAligned` signs the birth possession struct with the account
    and the commitment of `plain`. Neither is a signature of the reserve addition family.
    """
    name = "reserve-cross"
    n, kinds = 3, [3, 4, 3]
    curve_seed = label_bytes(name + "/curve", 32)
    signer = Signer(ossl, label_bytes(name + "/pq/0", 48))
    plain = opening(n, kinds, curve_seed, [ZERO] * 4)
    key_ids = [signer.key_id, ZERO, ZERO, ZERO]
    born = opening(n, kinds, curve_seed, key_ids)
    d_born = birth_pq_digest(born["account"], born["c"], 0, signer.key_id)
    d_aligned = birth_pq_digest(plain["account"], plain["c"], 0, signer.key_id)
    print("reserve-cross: two signatures", flush=True)
    return {
        "format": "glaux.pqa.reserve-cross/1",
        "n": n,
        "curveSeed": hx(curve_seed),
        "kinds": kinds,
        "slotHashes": [hx(h) for h in plain["slotHashes"]],
        "pk": hx(signer.pk),
        "keyId": hx(signer.key_id),
        "plain": {"c": hx(plain["c"]), "account": hx(plain["account"])},
        "born": {
            "c": hx(born["c"]),
            "account": hx(born["account"]),
            "pqRoot": hx(born["pqRoot"]),
            "keyIds": [hx(k) for k in key_ids],
        },
        "digestBorn": hx(d_born),
        "sigBorn": hx(signer.pure(d_born)),
        "digestAligned": hx(d_aligned),
        "sigAligned": hx(signer.pure(d_aligned)),
    }


def digest_parity(births: list[dict[str, Any]]) -> dict[str, Any]:
    """The birth possession digest on the generated cases and on boundary inputs."""
    rows = []

    def add(identifier: str, account: bytes, c: bytes, index: int, subject: bytes) -> None:
        inner = struct_hash("BIRTHPQ", [c, word(index), subject])
        rows.append(
            {
                "id": identifier,
                "account": hx(account),
                "c": hx(c),
                "index": index,
                "subject": hx(subject),
                "structHash": hx(inner),
                "value": hx(birth_pq_digest(account, c, index, subject)),
            }
        )

    for case in births:
        for q in case["pq"]:
            add(f"{case['id']}/{q['index']}", raw(case["account"]), raw(case["c"]), q["index"], raw(q["keyId"]))
    ones = b"\xff" * 32
    for index in range(4):
        add(f"boundary/zero/{index}", bytes(20), ZERO, index, ZERO)
        add(f"boundary/ones/{index}", b"\xff" * 20, ones, index, ones)
    for i in range(8):
        seed = label_bytes(f"digest/{i}", 20 + 32 + 32 + 1)
        add(f"random/{i}", seed[:20], seed[20:52], seed[84] % 4, seed[52:84])
    return {
        "format": "glaux.pqa.digest/1",
        "op": "digest.birthPq",
        "typeString": TYPE_STRINGS["BIRTHPQ"],
        "typehash": hx(K(TYPE_STRINGS["BIRTHPQ"].encode("ascii"))),
        "count": len(rows),
        "vectors": rows,
    }


def typehashes() -> dict[str, Any]:
    """The 18 type strings with their Keccak values, cross-checked with the oracle constants."""
    rows = []
    for name, text in TYPE_STRINGS.items():
        value = K(text.encode("ascii"))
        if getattr(consts, name + "_TYPEHASH") != value:
            raise RuntimeError(f"type string {name} differs from the oracle constant")
        rows.append({"name": name, "string": text, "typehash": hx(value)})
    if len({row["typehash"] for row in rows}) != len(TYPE_STRINGS):
        raise RuntimeError(f"the {len(TYPE_STRINGS)} typehashes are not distinct")
    return {"format": "glaux.pqa.typehashes/1", "count": len(rows), "typehashes": rows}


def verifier_lock() -> str:
    """Runtime code hash of the SLH verifier recorded in codehash.lock."""
    contracts = json.loads(LOCK.read_text(encoding="utf-8"))["contracts"]
    rows = [row for row in contracts if row["name"] == "GlauxSlhVerifier"]
    if len(rows) != 1 or not rows[0]["runtime_keccak"].startswith("0x") or len(rows[0]["runtime_keccak"]) != 66:
        raise RuntimeError("codehash.lock has no single GlauxSlhVerifier entry")
    return rows[0]["runtime_keccak"]


def dump(document: dict[str, Any]) -> bytes:
    return (json.dumps(document, indent=1, ensure_ascii=True) + "\n").encode("ascii")


def build() -> dict[Path, bytes]:
    """Every generated file, keyed by its absolute path."""
    sums = check_copies()
    copied = load_copied()
    tree: dict[str, bytes] = {}
    with Backend() as ossl:
        births = [birth_case(ossl, name, copied[name], sums[f"a-{name}.json"]) for name in BIRTHS]
        by_id = {case["id"]: case for case in births}
        for case in births:
            tree[f"pqa-birth-{case['id']}.json"] = dump(case)
        duplicates = [
            duplicate_case(ossl, "n3-dup-kk00", 3, [0, 0, None, None]),
            duplicate_case(ossl, "n4-dup-kkl0", 4, [0, 0, 1, None]),
            duplicate_case(ossl, "n4-dup-k0lk", 4, [0, None, 1, 0]),
        ]
        for case in duplicates:
            tree[f"pqa-birth-{case['id']}.json"] = dump(case)
        tree[f"pqa-negatives-{NEGATIVE_BASE}.json"] = dump(
            pq_negatives(ossl, by_id[NEGATIVE_BASE], by_id[OTHER_CONFIG], 0, True)
        )
        tree[f"pqa-negatives-{SECOND_BASE}.json"] = dump(
            pq_negatives(ossl, by_id[SECOND_BASE], by_id[OTHER_CONFIG], 2, False)
        )
        tree[f"pqa-cross-curve-{NEGATIVE_BASE}.json"] = dump(cross_curve(ossl, by_id[NEGATIVE_BASE], 0))
        tree["pqa-reserve-cross.json"] = dump(reserve_cross(ossl))
    tree["pqa-digest-birthPq.json"] = dump(digest_parity(births))
    tree["pqa-typehashes.json"] = dump(typehashes())
    manifest = {
        "format": "glaux.pqa.manifest/1",
        "copied": [{"path": name, "sha256": "0x" + sums[name]} for name in sorted(sums)],
        "generated": [{"path": name, "sha256": sha256_hex(tree[name])} for name in sorted(tree)],
    }
    tree["PQA-MANIFEST.json"] = dump(manifest)
    result = {OUT / name: data for name, data in tree.items()}
    pins = pins_source(sha256_hex(tree["PQA-MANIFEST.json"]), verifier_lock(), len(manifest["generated"]))
    result[PINS] = pins.encode("ascii")
    return result


def pins_source(manifest_sha: str, verifier_keccak: str, generated: int) -> str:
    """The Solidity library that pins the manifest and the canonical verifier code hash."""
    return (
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity =0.8.28;\n"
        "\n"
        "/// SHA-256 of test/vectors/birthpq/PQA-MANIFEST.json, the number of generated files it lists and the "
        "runtime\n"
        "/// code hash of GlauxSlhVerifier recorded in codehash.lock. Written by test/pqa/gen/gen_pqa_vectors.py "
        "(do not\n"
        "/// edit); `gen_pqa_vectors.py --check` fails when this file and the vectors disagree.\n"
        "library PqaVectorPins {\n"
        f"    bytes32 internal constant MANIFEST_SHA256 = {manifest_sha};\n"
        f"    uint256 internal constant GENERATED_FILES = {generated};\n"
        "    bytes32 internal constant SLH_VERIFIER_RUNTIME_KECCAK =\n"
        f"        {verifier_keccak};\n"
        "}\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare with the files on disk, write nothing")
    arguments = parser.parse_args()
    tree = build()
    if arguments.check:
        changed = sorted(
            str(path.relative_to(ROOT))
            for path, data in tree.items()
            if not path.is_file() or path.read_bytes() != data
        )
        stale = sorted(str(path.relative_to(ROOT)) for path in OUT.glob("pqa-*.json") if path not in tree)
        for name in changed + stale:
            print(f"differs: {name}")
        return 1 if changed or stale else 0
    for stale in sorted(path for path in OUT.glob("pqa-*.json") if path not in tree):
        stale.unlink()
    for path, data in tree.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    print(f"wrote {len(tree)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
