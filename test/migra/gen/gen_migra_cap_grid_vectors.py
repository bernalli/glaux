# SPDX-License-Identifier: MIT
"""Real post-quantum signatures for the 2^24 gas-cap grid of test/migra/MigraCapGrid2p24.t.sol.

Three groups of files are written under test/vectors/migra-grid, one file per cell:

- cell-k<k>-q<q>.json: the 45 MIGRA cells, k in [0, 4] certificates in front and q in [0, 4k] new fingerprints.
  The account is the one of the birth vector n4-mask1111 of test/vectors/birthpq. Cell (k, q) follows one path of
  k certificates: floor(q / 4) certificates that replace the four fingerprints, then one certificate that replaces
  the first q mod 4 positions, then certificates that swap positions 0 and 1 and add no key. A prefix of a path is
  the path of a smaller cell, so a file holds only what its cell adds: the pair and the new-key proofs of its last
  certificate, and the pair of its MIGRA tail. The standalone certificate batches reuse the certificates of the
  cells (k, 4k): the certificate digest binds the two roots only.
- init-n<n>-m<m>.json: the possession proofs of a birth with n WebAuthn slots and m fingerprints at positions
  0..m-1 (n in {3, 4}, m in 1..4). The curve keys are the ones BirthKit.makeBirth derives from the same seed.
- reserve-<name>.json: the addition proofs of INIT_RESERVE for 0->1, 0->2, 0->3, 0->4, 1->2, 1->3, 1->4 and the
  two-block 0->1->2, on the accounts of the births n = 4, m = 0 and n = 4, m = 1.

Every secret derives from a public label in this file or in the corpus generator: the material is synthetic and
must never guard funds. Every signature is verified again before it is written.

The files hold signatures only. The Solidity test rebuilds each vector, each root, each digest and the calldata by
itself, and compares its digests with the ones recorded here before it uses a signature.

Usage (Python -I -B, from any directory):

    gen_migra_cap_grid_vectors.py              write the vectors and their manifest
    gen_migra_cap_grid_vectors.py --jobs 8     the same, with 8 worker processes
    gen_migra_cap_grid_vectors.py --check      exit 1 when the files on disk do not match

Signing is deterministic, so two runs write the same bytes. --check does not sign again: it rebuilds every key,
root and digest, compares them with the files, verifies every recorded signature and compares the manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts" / "oracle"))

import gen_birthpq as corpus  # noqa: E402
from glaux_oracle import commitment, consts, digest, slh  # noqa: E402

BASE = "n4-mask1111"
SOURCE = ROOT / "test" / "vectors" / "birthpq" / f"pqa-birth-{BASE}.json"
OUT = ROOT / "test" / "vectors" / "migra-grid"
MANIFEST = "MANIFEST.json"
LABEL = "migra-cap-grid"
FORMAT = "glaux.migra.cap-grid/1"
ZERO = bytes(32)
K = corpus.K
hx = corpus.hx
raw = corpus.raw

#: The module pair of every MIGRA tail: any address and any hash other than zero and the empty-code hash.
MODULE = K(b"glaux.migra.cap-grid.module")[12:]
MODULE_CODE_HASH = K(b"glaux.migra.cap-grid.module.code")
#: Tag of the curve seed of a birth: the test computes keccak256(abi.encodePacked(tag, uint8 n, uint8 m)).
CURVE_TAG = b"glaux.migra.cap-grid.curve"
KIND_WEBAUTHN = 2
MAX_CERTIFICATES = 4
PQ_SLOTS = 4

#: name, fingerprints of the starting account, positions added by each block.
RESERVES: tuple[tuple[str, int, tuple[tuple[int, ...], ...]], ...] = (
    ("0-to-1", 0, ((0,),)),
    ("0-to-2", 0, ((0, 1),)),
    ("0-to-3", 0, ((0, 1, 2),)),
    ("0-to-4", 0, ((0, 1, 2, 3),)),
    ("1-to-2", 1, ((1,),)),
    ("1-to-3", 1, ((1, 2),)),
    ("1-to-4", 1, ((1, 2, 3),)),
    ("batch-0-1-2", 0, ((0,), (1,))),
)

#: One signature to produce: its name in the file, the label of the signing seed, the 32-byte message.
Job = tuple[str, str, bytes]
#: File name -> (fields of the document, signatures in file order).
Plan = dict[str, tuple[dict[str, Any], list[Job]]]
KeyLookup = Callable[[str], bytes]


def canonical_path(k: int, q: int) -> list[int]:
    """New fingerprints of each of the k certificates of cell (k, q): 4s, then q mod 4, then 0s."""
    if not 0 <= k <= MAX_CERTIFICATES or not 0 <= q <= PQ_SLOTS * k:
        raise ValueError("cell outside the grid")
    full, rest = divmod(q, PQ_SLOTS)
    if full == k:
        return [PQ_SLOTS] * k
    return [PQ_SLOTS] * full + [rest] + [0] * (k - full - 1)


def node_name(path: list[int]) -> str:
    """The name of the vector reached by `path`, used in the labels of the keys it introduces."""
    return ".".join(str(step) for step in path)


def advance(
    state: tuple[int, list[bytes], list[str]], fresh: int, node: str, pk_of: KeyLookup
) -> tuple[int, list[bytes], list[str]]:
    """One certificate: `fresh` new keys at positions 0..fresh-1, or positions 0 and 1 swapped when it adds none."""
    epoch, ids, labels = state[0], list(state[1]), list(state[2])
    if fresh == 0:
        ids[0], ids[1] = ids[1], ids[0]
        labels[0], labels[1] = labels[1], labels[0]
    else:
        for j in range(fresh):
            labels[j] = f"{LABEL}/cell/{node}/pq/{j}"
            ids[j] = commitment.key_id(pk_of(labels[j]))
    return epoch + 1, ids, labels


def plan_cells(pk_of: KeyLookup, strict: bool) -> Plan:
    """The 45 MIGRA cells on the account of the base birth vector."""
    base = json.loads(SOURCE.read_text(encoding="utf-8"))
    account = raw(base["account"])
    ids = [raw(value) for value in base["keyIds"]]
    labels = [f"{BASE}/pq/{j}" for j in range(PQ_SLOTS)]
    for j, label in enumerate(labels):
        if commitment.key_id(pk_of(label)) != ids[j] and strict:
            raise RuntimeError(f"the seed of position {j} does not give the fingerprint of the vector")
    if base["pqEpoch"] != 1 or hx(commitment.pq_root(1, ids)) != base["pqRoot"]:
        raise RuntimeError(f"the base vector is not {BASE}")

    documents: Plan = {}
    for k in range(MAX_CERTIFICATES + 1):
        for q in range(PQ_SLOTS * k + 1):
            path = canonical_path(k, q)
            previous = state = (1, ids, labels)
            for depth in range(1, k + 1):
                previous = state
                state = advance(state, path[depth - 1], node_name(path[:depth]), pk_of)
            root = commitment.pq_root(state[0], state[1])
            jobs: list[Job] = []
            if k:
                old_root = commitment.pq_root(previous[0], previous[1])
                pair = corpus.domain("PQCERT", account, old_root, root)
                jobs += [("cert.a", previous[2][0], pair), ("cert.b", previous[2][1], pair)]
                for j in range(path[-1]):
                    proof = corpus.domain("PQCERTKEY", account, old_root, root, j, state[1][j])
                    jobs.append((f"cert.proof.{j}", state[2][j], proof))
            # v0.6.0: the MIGRA struct has a 4th word, initPolicyHash, zero in the grid.
            tail = corpus.domain("MIGRA", account, root, bytes(12) + MODULE, MODULE_CODE_HASH, ZERO)
            jobs += [("tail.a", state[2][0], tail), ("tail.b", state[2][1], tail)]
            fields = {"id": f"cell-k{k}-q{q}", "account": hx(account), "k": k, "q": q, "path": path, "pqRoot": hx(root)}
            documents[f"cell-k{k}-q{q}.json"] = (fields, jobs)
    return documents


def birth_world(n: int, m: int, pk_of: KeyLookup) -> dict[str, Any]:
    """The public data of the birth with n WebAuthn slots and m fingerprints at positions 0..m-1."""
    seed = K(CURVE_TAG + bytes([n, m]))
    keys = [corpus.curve_key(KIND_WEBAUTHN, seed, j) for j in range(n)]
    hashes = [commitment.slot_hash(KIND_WEBAUTHN, raw(key["key"])) for key in keys]
    labels = [f"{LABEL}/init/n{n}-m{m}/pq/{j}" for j in range(m)]
    ids = [commitment.key_id(pk_of(label)) for label in labels] + [ZERO] * (PQ_SLOTS - m)
    epoch = int(m != 0)
    root = commitment.pq_root(epoch, ids)
    c = commitment.commitment(n, hashes, commitment.x_value(root, ZERO))
    account = commitment.create2_address(c, consts.init_hash(corpus.IMPL))
    return {"account": account, "c": c, "ids": ids, "labels": labels, "epoch": epoch, "root": root}


def plan_births(pk_of: KeyLookup) -> Plan:
    """The possession proofs of the births with at least one fingerprint."""
    documents: Plan = {}
    for n in (3, 4):
        for m in range(1, PQ_SLOTS + 1):
            world = birth_world(n, m, pk_of)
            jobs = [
                (f"pq.{j}", label, corpus.domain("BIRTHPQ", world["account"], world["c"], j, world["ids"][j]))
                for j, label in enumerate(world["labels"])
            ]
            fields = {
                "id": f"init-n{n}-m{m}",
                "account": hx(world["account"]),
                "c": hx(world["c"]),
                "n": n,
                "m": m,
                "pqRoot": hx(world["root"]),
            }
            documents[f"init-n{n}-m{m}.json"] = (fields, jobs)
    return documents


def plan_reserves(pk_of: KeyLookup) -> Plan:
    """The addition proofs of the INIT_RESERVE scenarios, block after block."""
    documents: Plan = {}
    for name, start, steps in RESERVES:
        world = birth_world(4, start, pk_of)
        account, ids, epoch, root = world["account"], list(world["ids"]), world["epoch"], world["root"]
        blocks: list[dict[str, Any]] = []
        jobs: list[Job] = []
        for index, positions in enumerate(steps):
            if sum(value != ZERO for value in ids) >= 2 or any(ids[i] != ZERO for i in positions):
                raise RuntimeError(f"{name}: not a conservative addition")
            new_ids = list(ids)
            labels = {i: f"{LABEL}/reserve/{name}/{index}/pq/{i}" for i in positions}
            for i in positions:
                new_ids[i] = commitment.key_id(pk_of(labels[i]))
            new_root = commitment.pq_root(epoch + 1, new_ids)
            new_salt = corpus.public_seed(f"{LABEL}/reserve/{name}/{index}/salt", 32)
            update_nonce = index + 1
            config = digest.config_digest(account, update_nonce, consts.OP_INIT_RESERVE, 0, new_root, new_salt)
            for i in positions:
                proof = corpus.domain("PQRESERVEKEY", account, config, root, new_root, i, new_ids[i])
                jobs.append((f"block{index}.proof.{i}", labels[i], proof))
            blocks.append(
                {
                    "positions": list(positions),
                    "newSalt": hx(new_salt),
                    "updateNonce": update_nonce,
                    "configDigest": hx(config),
                    "newPqRoot": hx(new_root),
                }
            )
            ids, epoch, root = new_ids, epoch + 1, new_root
        fields = {"id": f"reserve-{name}", "account": hx(account), "n": 4, "m": start, "blocks": blocks}
        documents[f"reserve-{name}.json"] = (fields, jobs)
    return documents


def plan(pk_of: KeyLookup, strict: bool = True) -> Plan:
    """Every file: its fields and the signatures it needs. `pk_of` gives the public key of a seed label."""
    return {**plan_cells(pk_of, strict), **plan_births(pk_of), **plan_reserves(pk_of)}


def seed_labels() -> list[str]:
    """The labels of every key the plan uses, found by a dry run with placeholder keys."""
    seen: list[str] = []

    def record(label: str) -> bytes:
        seen.append(label)
        return K(label.encode("ascii"))

    plan(record, strict=False)
    return sorted(set(seen))


def public_key(label: str) -> bytes:
    """The SLH-DSA public key of the seed of `label` (worker process entry point)."""
    return slh.keypair(corpus.public_seed(label))[1]


def sign_job(job: Job) -> dict[str, str]:
    """One signature, verified before it is returned (worker process entry point)."""
    identifier, label, message = job
    sk, pk = slh.keypair(corpus.public_seed(label))
    signature = slh.sign(sk, message)
    if len(signature) != slh.SIG_BYTES or not slh.verify(pk, message, signature):
        raise RuntimeError(f"{identifier}: the signature does not verify")
    return {"id": identifier, "pk": hx(pk), "digest": hx(message), "sig": hx(signature)}


def render(fields: dict[str, Any], signatures: list[dict[str, str]]) -> bytes:
    """The bytes of one vector file."""
    document = {"format": FORMAT, **fields, "count": len(signatures), "signatures": signatures}
    return (json.dumps(document, indent=1, sort_keys=True) + "\n").encode("ascii")


def render_manifest(files: dict[str, bytes], counts: dict[str, int]) -> bytes:
    """The manifest: the SHA-256 and the signature count of every vector file."""
    entries = [
        {"path": name, "sha256": "0x" + hashlib.sha256(files[name]).hexdigest(), "signatures": counts[name]}
        for name in sorted(files)
    ]
    document = {"format": FORMAT + "/manifest", "files": entries, "signatures": sum(counts.values())}
    return (json.dumps(document, indent=1, sort_keys=True) + "\n").encode("ascii")


def write(documents: Plan, signed: dict[str, list[dict[str, str]]]) -> None:
    """Write every vector file and the manifest, and remove the files this run does not produce."""
    files = {name: render(fields, signed[name]) for name, (fields, _) in documents.items()}
    counts = {name: len(signed[name]) for name in documents}
    OUT.mkdir(parents=True, exist_ok=True)
    for stale in sorted(path for path in OUT.glob("*.json") if path.name not in files and path.name != MANIFEST):
        stale.unlink()
    for name, data in files.items():
        (OUT / name).write_bytes(data)
    (OUT / MANIFEST).write_bytes(render_manifest(files, counts))
    total = sum(counts.values())
    print(f"wrote {len(files)} files and {MANIFEST} under {OUT.relative_to(ROOT)} ({total} signatures)")


def check(documents: Plan, pks: dict[str, bytes]) -> bool:
    """True when the files on disk hold the planned fields and a valid signature for every planned digest."""
    files: dict[str, bytes] = {}
    counts: dict[str, int] = {}
    for name, (fields, jobs) in documents.items():
        path = OUT / name
        if not path.is_file():
            print(f"{name}: missing")
            return False
        files[name] = path.read_bytes()
        document = json.loads(files[name])
        signatures = document.get("signatures", [])
        expected = {"format": FORMAT, **fields, "count": len(jobs)}
        if {key: value for key, value in document.items() if key != "signatures"} != expected:
            print(f"{name}: the fields differ")
            return False
        if len(signatures) != len(jobs):
            print(f"{name}: signature count")
            return False
        for entry, (identifier, label, message) in zip(signatures, jobs, strict=True):
            planned = {"id": identifier, "pk": hx(pks[label]), "digest": hx(message)}
            if {key: entry.get(key) for key in planned} != planned:
                print(f"{name}: {identifier} differs")
                return False
            if not slh.verify(pks[label], message, raw(entry["sig"])):
                print(f"{name}: {identifier} does not verify")
                return False
        counts[name] = len(jobs)
    manifest = OUT / MANIFEST
    if not manifest.is_file() or manifest.read_bytes() != render_manifest(files, counts):
        print(f"{MANIFEST}: differs")
        return False
    extra = sorted(path.name for path in OUT.glob("*.json") if path.name not in files and path.name != MANIFEST)
    if extra:
        print("unexpected files: " + ", ".join(extra))
        return False
    return True


def main() -> int:
    """Write the vectors, or compare them with the disk."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="exit 1 when the files on disk do not match")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1, help="worker processes (default: all cores)")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be at least 1")

    labels = seed_labels()
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:
        pks = dict(zip(labels, pool.map(public_key, labels, chunksize=1), strict=True))
        documents = plan(pks.__getitem__)
        if args.check:
            same = check(documents, pks)
            print("cap-grid vectors: up to date" if same else "cap-grid vectors: the files on disk do not match")
            return 0 if same else 1
        order = [(name, job) for name, (_, jobs) in documents.items() for job in jobs]
        print(f"signing {len(order)} messages with {len(labels)} keys on {args.jobs} processes", flush=True)
        signed: dict[str, list[dict[str, str]]] = {name: [] for name in documents}
        for (name, _), signature in zip(order, pool.map(sign_job, [job for _, job in order], chunksize=1), strict=True):
            signed[name].append(signature)
    write(documents, signed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
