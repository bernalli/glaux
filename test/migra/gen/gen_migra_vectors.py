# SPDX-License-Identifier: MIT
"""Real post-quantum signatures for the MIGRA conformance tests.

The account is the one of the birth vector n4-mask0101 of test/vectors/birthpq: two fingerprints, at positions 0
and 2. This generator signs three MIGRA operations of that account with the Python oracle:

- plain.module: no certificate in front, a module and its code hash;
- plain.none: no certificate in front, no module;
- chain: two certificates in front (the first swaps the two fingerprints, the second adds a new fingerprint at
  position 1), then the MIGRA tail signed by the new key and by one old key.

Every secret derives from a public label in this file or in the corpus generator: the material is synthetic and
must never guard funds. Every signature is verified again before it is written.

The file holds signatures only. The Solidity test rebuilds each vector, each root, each digest and the calldata by
itself, and compares its digests with the ones recorded here before it uses a signature.

Usage (Python -I -B, from any directory):

    gen_migra_vectors.py            write the vectors and the Solidity pin
    gen_migra_vectors.py --check    exit 1 when the files on disk differ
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
from glaux_oracle import commitment, digest, slh  # noqa: E402

BASE = "n4-mask0101"
SOURCE = ROOT / "test" / "vectors" / "birthpq" / f"pqa-birth-{BASE}.json"
OUT = ROOT / "test" / "vectors" / "migra" / "migra-conformance.json"
PINS = ROOT / "test" / "migra" / "MigraVectorPins.sol"
LABEL = "migra-conformance"
ZERO = bytes(32)
K = corpus.K
hx = corpus.hx
raw = corpus.raw

TYPE_STRINGS = {
    "PQCERT": "GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)",
    "PQCERTKEY": "GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)",
    "MIGRA": "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)",
}

#: The module pair of plain.module and of chain: any address and any hash other than zero and the empty-code hash.
MODULE = K(b"glaux.migra.conformance.module")[12:]
MODULE_CODE_HASH = K(b"glaux.migra.conformance.module.code")


def family(name: str, account: bytes, *words: bytes) -> bytes:
    """wrap(account, keccak256(typehash || words)): every word is one ABI word."""
    if any(len(word) != 32 for word in words):
        raise ValueError("domain fields must be ABI words")
    return digest.wrap(account, K(K(TYPE_STRINGS[name].encode()) + b"".join(words)))


def address_word(address: bytes) -> bytes:
    """A 20-byte address as an ABI word."""
    if len(address) != 20:
        raise ValueError("an address has 20 bytes")
    return bytes(12) + address


def signed(identifier: str, seed: bytes, message: bytes) -> dict[str, str]:
    """One signature by the key of `seed` on `message`, verified before it is returned."""
    sk, pk = slh.keypair(seed)
    signature = slh.sign(sk, message)
    if len(signature) != 7856 or not slh.verify(pk, message, signature):
        raise RuntimeError(f"{identifier}: the signature does not verify")
    return {"id": identifier, "pk": hx(pk), "digest": hx(message), "sig": hx(signature)}


def build() -> dict[str, Any]:
    """The whole document."""
    base = json.loads(SOURCE.read_text(encoding="utf-8"))
    account = raw(base["account"])
    ids = [raw(value) for value in base["keyIds"]]
    seeds = [corpus.public_seed(f"{BASE}/pq/{j}") for j in range(4)]
    for j in (0, 2):
        if commitment.key_id(slh.keypair(seeds[j])[1]) != ids[j]:
            raise RuntimeError(f"the seed of position {j} does not give the fingerprint of the vector")
    if ids[1] != ZERO or ids[3] != ZERO or base["pqEpoch"] != 1:
        raise RuntimeError("the base vector is not n4-mask0101")
    root0 = commitment.pq_root(1, ids)
    if hx(root0) != base["pqRoot"]:
        raise RuntimeError("the root of the base vector differs")

    new_seed = corpus.public_seed(f"{LABEL}/pq/new")
    new_pk = slh.keypair(new_seed)[1]
    new_id = commitment.key_id(new_pk)

    # chain: [id0, 0, id2, 0] -> [id2, 0, id0, 0] -> [id2, new, id0, 0].
    swapped = [ids[2], ZERO, ids[0], ZERO]
    grown = [ids[2], new_id, ids[0], ZERO]
    root1 = commitment.pq_root(2, swapped)
    root2 = commitment.pq_root(3, grown)
    module_word = address_word(MODULE)

    # v0.6.0: the MIGRA struct has a 4th word, initPolicyHash, always zero in these vectors.
    d_module = family("MIGRA", account, root0, module_word, MODULE_CODE_HASH, ZERO)
    d_none = family("MIGRA", account, root0, ZERO, ZERO, ZERO)
    d_cert0 = family("PQCERT", account, root0, root1)
    d_cert1 = family("PQCERT", account, root1, root2)
    d_proof = family("PQCERTKEY", account, root1, root2, (1).to_bytes(32, "big"), new_id)
    d_chain = family("MIGRA", account, root2, module_word, MODULE_CODE_HASH, ZERO)

    signatures = [
        signed("plain.module.a", seeds[0], d_module),
        signed("plain.module.b", seeds[2], d_module),
        signed("plain.none.a", seeds[0], d_none),
        signed("plain.none.b", seeds[2], d_none),
        # First certificate: the pair of the old vector, positions 0 and 2.
        signed("chain.cert0.a", seeds[0], d_cert0),
        signed("chain.cert0.b", seeds[2], d_cert0),
        # Second certificate: the pair of the swapped vector, where position 0 holds the key of seed 2.
        signed("chain.cert1.a", seeds[2], d_cert1),
        signed("chain.cert1.b", seeds[0], d_cert1),
        signed("chain.cert1.proof", new_seed, d_proof),
        # Tail: positions 1 (the new key) and 2 of the final vector.
        signed("chain.migra.a", new_seed, d_chain),
        signed("chain.migra.b", seeds[0], d_chain),
    ]
    return {
        "format": "glaux.migra.conformance/1",
        "base": BASE,
        "account": hx(account),
        "module": hx(MODULE),
        "moduleCodeHash": hx(MODULE_CODE_HASH),
        "newPk": hx(new_pk),
        "newKeyId": hx(new_id),
        "count": len(signatures),
        "signatures": signatures,
    }


def render(document: dict[str, Any]) -> tuple[bytes, str]:
    """The bytes of the vector file and the text of the Solidity pin."""
    data = (json.dumps(document, indent=1, sort_keys=True) + "\n").encode("ascii")
    pin = (
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity =0.8.28;\n"
        "\n"
        "/// SHA-256 of test/vectors/migra/migra-conformance.json and the number of signatures it holds. Written by\n"
        "/// test/migra/gen/gen_migra_vectors.py (do not edit); `gen_migra_vectors.py --check` fails when this file "
        "and\n"
        "/// the vectors disagree.\n"
        "library MigraVectorPins {\n"
        f"    bytes32 internal constant VECTORS_SHA256 = 0x{hashlib.sha256(data).hexdigest()};\n"
        f"    uint256 internal constant SIGNATURES = {document['count']};\n"
        "}\n"
    )
    return data, pin


def main() -> int:
    """Write the two files, or compare them with the disk."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="exit 1 when the files on disk differ")
    args = parser.parse_args()
    data, pin = render(build())
    if args.check:
        same = OUT.is_file() and OUT.read_bytes() == data and PINS.is_file() and PINS.read_text("ascii") == pin
        print("migra vectors: up to date" if same else "migra vectors: the files on disk differ")
        return 0 if same else 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(data)
    PINS.write_text(pin, encoding="ascii")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(data)} bytes) and {PINS.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
