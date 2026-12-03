"""Generate test/vectors/slh-gas/sample.json, the gas sample of the SLH-DSA-SHA2-128s verifier, deterministically.

Usage::

    gen_slh_gas_sample.py --probe-dir DIR [--root DIR]            write the sample under the repository root
    gen_slh_gas_sample.py --probe-dir DIR [--root DIR] --check    regenerate in memory and compare bytes

Every frame has the account shape of the verifier's caller: a 32-byte key, an empty context and a 32-byte
message. For each frame the file records X (WOTS+ chain steps, per layer and in total) and Y (right-child
authentication-path steps), computed by `slh_gas_profile` on the FIPS 205 oracle and, independently, by
the counting run of the oracle's own `verify`; the run stops when the two differ, or when the grinding
code below disagrees with them.

Frames:

- `corpus/...`: every distinct account-shape positive of test/vectors/slh-diff (read, never written);
- `probe/C`, `probe/D`, `probe/python`: the three fixtures of the earlier verifier probe, read from
  `--probe-dir` and checked against their pinned SHA-256 before use;
- `random/...`: negatives with uniformly random bytes (no grinding);
- `grind/...`: negatives built by grinding. The FORS part and the authentication paths are chosen layer
  by layer so that each WOTS+ message has a high (or low) step count, and the randomizer R so that Y is
  high or low. Each choice keeps the best of a fixed number of candidates derived from SEED; the counts
  are in the file. The signatures are not valid. The verifier has no early exit, so an invalid signature
  runs the same code path as a valid one with the same X and Y (the Foundry test checks the SHA-256 call
  counts on the binary).

Levels: `low` = the low-X grinds, `high` = the high-X grinds, `mid` = everything else.

Return codes: 0 success (or no difference under --check), 1 difference under --check, 2 usage, input
or generation error (nothing is written).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.slh import slh_gas_profile as gp  # noqa: E402
from scripts.slh import slh_vectors as sv  # noqa: E402

TOOL: Final = "gen_slh_gas_sample"
REPO_ROOT: Final = Path(__file__).resolve().parents[2]
SAMPLE_REL: Final = Path("test") / "vectors" / "slh-gas" / "sample.json"
DIFF_REL: Final = Path("test") / "vectors" / "slh-diff"
FORMAT: Final = "glaux.slh-gas-sample/1"
EXIT_OK, EXIT_DIFF, EXIT_ERROR = 0, 1, 2

SEED: Final = bytes.fromhex("f2a1c3d5e7f90b1d2f40516273849506a7b8c9daebfc0d1e2f30415263748596")
#: Candidates per grinding choice: randomizer, FORS leaf secret, and one authentication node per layer.
TRIALS_R: Final = 1 << 15
TRIALS_AUTH: Final = 1 << 15
#: The highest-X frame uses more candidates per choice.
TRIALS_MAX: Final = 1 << 17
RANDOM_FRAMES: Final = 3

#: Files of the probe fixtures (key, message, signature) and their SHA-256, checked before use.
PROBE_FILES: Final = {
    "C": ("slhC.pk.hex", "todo-C-r3migraA.digest", "sig-C-r3migraA.hex"),
    "D": ("slhD.pk.hex", "todo-D-r3migraA.digest", "sig-D-r3migraA.hex"),
    "python": ("python128s.pk.hex", "python128s.msg.hex", "python128s.sig.hex"),
}
PROBE_PINS: Final = {
    "slhC.pk.hex": "19968de1d30409e3ba426a94291469d9b6641d2ac5021635ca28a02f2c30289a",
    "slhD.pk.hex": "f4980ccef832a8e7f275bb49f688aebfbca623ecd51a039189c4fcaf1878c86e",
    "todo-C-r3migraA.digest": "8f4c1c8fd81d65c171e973ea1a8a5a3288efe949b9619d73ab01abcf0b958fc3",
    "todo-D-r3migraA.digest": "8f4c1c8fd81d65c171e973ea1a8a5a3288efe949b9619d73ab01abcf0b958fc3",
    "sig-C-r3migraA.hex": "d89c06d9c697e8234e8e687c3c2528c080d94cb5bc8c808e49eed72e3d11c440",
    "sig-D-r3migraA.hex": "dac8d63cbd912d07e54d8ba981063290eb989ecf7013fce49a2bd84799dd501e",
    "python128s.pk.hex": "708120ef1917e0eac3b1ce0a185a1b364cc0653428a07723535b709e217db8ca",
    "python128s.msg.hex": "e3c81e8f9c782505e84f7e844d72da8e2ed4b5812a57e0231db20da56c0fdcd7",
    "python128s.sig.hex": "445484cea8c7a5ca7cf22824c99c1720ad75269ad6255d588670b528f99fd1eb",
}

N, A, K, D, HP, LEN = gp.N, gp.A, gp.K, gp.D, gp.HP, gp.LEN
SIG_BYTES: Final = gp.SIG_BYTES
FORS_TREE_BYTES: Final = (A + 1) * N
SIG_FORS_BYTES: Final = K * FORS_TREE_BYTES
XMSS_BYTES: Final = (LEN + HP) * N
WOTS_BYTES: Final = LEN * N
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS = 0, 1, 2, 3, 4


class GenerationError(Exception):
    """An input or consistency failure; nothing is written."""


# ---------------------------------------------------------------------------
# Deterministic randomness.
# ---------------------------------------------------------------------------


def stream(label: str, length: int) -> bytes:
    """`length` bytes of SHA-256(SEED ‖ label ‖ block counter)."""
    out = bytearray()
    block = 0
    while len(out) < length:
        out += hashlib.sha256(SEED + label.encode("ascii") + block.to_bytes(4, "big")).digest()
        block += 1
    return bytes(out[:length])


# ---------------------------------------------------------------------------
# A fast, separate implementation of the verification path, used only to grind.
# ---------------------------------------------------------------------------


def address(layer: int, tree: int, kind: int, key_pair: int = 0, word2: int = 0, word3: int = 0) -> bytes:
    """ADRS^c: layer(1) ‖ tree(8) ‖ type(1) ‖ key pair(4) ‖ chain or height(4) ‖ hash or index(4)."""
    return (
        bytes([layer])
        + tree.to_bytes(8, "big")
        + bytes([kind])
        + key_pair.to_bytes(4, "big")
        + word2.to_bytes(4, "big")
        + word3.to_bytes(4, "big")
    )


class Hasher:
    """Trunc_16(SHA-256(PK.seed ‖ 0^48 ‖ ADRS^c ‖ data)) with the first block absorbed once."""

    def __init__(self, pk_seed: bytes) -> None:
        """Absorb PK.seed and the zero padding."""
        self.seeded = hashlib.sha256(pk_seed + bytes(64 - N))

    def __call__(self, adrs: bytes, data: bytes) -> bytes:
        """One tweakable hash."""
        state = self.seeded.copy()
        state.update(adrs + data)
        return state.digest()[:N]


def wots_digits(message: bytes) -> list[int]:
    """The 32 message nibbles followed by the 3 checksum nibbles."""
    digits = [nibble for byte in message for nibble in (byte >> 4, byte & 15)]
    checksum = sum(15 - digit for digit in digits)
    return digits + [(checksum >> 8) & 15, (checksum >> 4) & 15, checksum & 15]


def wots_steps(message: bytes) -> int:
    """Chain steps of one layer."""
    return sum(15 - digit for digit in wots_digits(message))


def digest_fields(r: bytes, pk: bytes, m_prime: bytes) -> tuple[bytes, int, int]:
    """H_msg (one MGF1 block), split into md (21 bytes), idx_tree (54 bits) and idx_leaf (9 bits)."""
    inner = hashlib.sha256(r + pk + m_prime).digest()
    digest = hashlib.sha256(r + pk[:N] + inner + bytes(4)).digest()[:30]
    tree = int.from_bytes(digest[21:28], "big") % (1 << 54)
    leaf = int.from_bytes(digest[28:30], "big") % (1 << HP)
    return digest[:21], tree, leaf


def right_steps(md: bytes, tree: int, leaf: int) -> int:
    """Y: one bits of the 14 FORS indices, of idx_leaf and of the 6 upper leaf indices (idx_tree)."""
    return bin(int.from_bytes(md, "big")).count("1") + bin(tree).count("1") + bin(leaf).count("1")


def fors_indices(md: bytes) -> list[int]:
    """The 14 12-bit FORS indices."""
    value = int.from_bytes(md, "big")
    return [(value >> (A * (K - 1 - i))) & ((1 << A) - 1) for i in range(K)]


def climb(
    hasher: Hasher, node: bytes, siblings: Sequence[bytes], index: int, adrs: Callable[[int, int], bytes]
) -> bytes:
    """Authentication path from a leaf at `index`; adrs(height, parent index) gives each address."""
    for height, sibling in enumerate(siblings):
        parent = index >> (height + 1)
        data = sibling + node if (index >> height) & 1 else node + sibling
        node = hasher(adrs(height + 1, parent), data)
    return node


def fors_root(hasher: Hasher, tree: int, leaf: int, i: int, idx: int, segment: bytes) -> bytes:
    """Root of FORS tree i from its 208-byte signature segment."""
    position = (i << A) + idx
    node = hasher(address(0, tree, FORS_TREE, leaf, 0, position), segment[:N])
    siblings = [segment[N + j * N : N + (j + 1) * N] for j in range(A)]
    return climb(hasher, node, siblings, position, lambda h, p: address(0, tree, FORS_TREE, leaf, h, p))


def wots_leaf(hasher: Hasher, layer: int, tree: int, leaf: int, message: bytes, part: bytes) -> bytes:
    """WOTS+ public key compressed (Algorithm 8) from the 560-byte WOTS+ signature part."""
    ends = []
    for chain, start in enumerate(wots_digits(message)):
        node = part[chain * N : (chain + 1) * N]
        for step in range(start, 15):
            node = hasher(address(layer, tree, WOTS_HASH, leaf, chain, step), node)
        ends.append(node)
    return hasher(address(layer, tree, WOTS_PK, leaf), b"".join(ends))


def xmss_root(hasher: Hasher, layer: int, tree: int, leaf: int, node: bytes, auth: bytes) -> bytes:
    """Root of the XMSS tree from the WOTS+ leaf and the 144-byte authentication path."""
    siblings = [auth[j * N : (j + 1) * N] for j in range(HP)]
    return climb(hasher, node, siblings, leaf, lambda h, p: address(layer, tree, TREE, 0, h, p))


# ---------------------------------------------------------------------------
# Grinding.
# ---------------------------------------------------------------------------


def better(goal: str, candidate: int, best: int | None) -> bool:
    """Strictly better for the goal; the first candidate wins ties."""
    if best is None:
        return True
    return candidate > best if goal == "max" else candidate < best


@dataclass(frozen=True)
class Grind:
    """Goals of one ground frame: `x` and `y` are "max", "min" or "none"."""

    frame_id: str
    level: str
    x: str
    y: str
    trials: int


#: The candidate counts differ between frames of one level, so that the frames reach different X.
GRINDS: Final = (
    Grind("grind/xlow-ylow", "low", "min", "min", TRIALS_AUTH),
    Grind("grind/xlow-ynone", "low", "min", "none", TRIALS_AUTH >> 3),
    Grind("grind/xlow-yhigh", "low", "min", "max", TRIALS_AUTH >> 6),
    Grind("grind/xhigh-ylow", "high", "max", "min", TRIALS_AUTH),
    Grind("grind/xhigh-ynone", "high", "max", "none", TRIALS_AUTH >> 3),
    Grind("grind/xhigh-yhigh", "high", "max", "max", TRIALS_AUTH >> 6),
    Grind("grind/xmax", "high", "max", "none", TRIALS_MAX),
)


def ground_frame(spec: Grind) -> tuple[bytes, bytes, bytes, tuple[int, ...], int]:
    """(pk, m, sig, X per layer, Y) of one ground negative; X and Y as the grinding code computed them."""
    label = spec.frame_id
    pk = stream(f"{label}/pk", 2 * N)
    message = stream(f"{label}/m", 32)
    sig = bytearray(stream(f"{label}/sig", SIG_BYTES))
    hasher = Hasher(pk[:N])
    m_prime = b"\x00\x00" + message

    if spec.y != "none":
        best_y: int | None = None
        for trial in range(TRIALS_R):
            r = stream(f"{label}/R/{trial}", N)
            y = right_steps(*digest_fields(r, pk, m_prime))
            if better(spec.y, y, best_y):
                best_y, sig[:N] = y, r
    md, tree, leaf = digest_fields(bytes(sig[:N]), pk, m_prime)
    y = right_steps(md, tree, leaf)
    indices = fors_indices(md)

    def segment(i: int) -> bytes:
        return bytes(sig[N + i * FORS_TREE_BYTES : N + (i + 1) * FORS_TREE_BYTES])

    roots = [fors_root(hasher, tree, leaf, i, indices[i], segment(i)) for i in range(K)]
    roots_adrs = address(0, tree, FORS_ROOTS, leaf)
    if spec.x != "none":
        best_x: int | None = None
        rest = segment(0)[N:]
        for trial in range(spec.trials):
            secret = stream(f"{label}/fors/{trial}", N)
            root0 = fors_root(hasher, tree, leaf, 0, indices[0], secret + rest)
            steps = wots_steps(hasher(roots_adrs, root0 + b"".join(roots[1:])))
            if better(spec.x, steps, best_x):
                best_x, sig[N : 2 * N] = steps, secret
        roots[0] = fors_root(hasher, tree, leaf, 0, indices[0], segment(0))
    message_l = hasher(roots_adrs, b"".join(roots))

    x_layers = []
    layer_tree, layer_leaf = tree, leaf
    for layer in range(D):
        x_layers.append(wots_steps(message_l))
        base = N + SIG_FORS_BYTES + layer * XMSS_BYTES
        node = wots_leaf(hasher, layer, layer_tree, layer_leaf, message_l, bytes(sig[base : base + WOTS_BYTES]))
        auth_at = base + WOTS_BYTES
        if layer < D - 1 and spec.x != "none":
            best_x = None
            rest = bytes(sig[auth_at + N : auth_at + HP * N])
            for trial in range(spec.trials):
                first = stream(f"{label}/auth{layer}/{trial}", N)
                steps = wots_steps(xmss_root(hasher, layer, layer_tree, layer_leaf, node, first + rest))
                if better(spec.x, steps, best_x):
                    best_x, sig[auth_at : auth_at + N] = steps, first
        message_l = xmss_root(hasher, layer, layer_tree, layer_leaf, node, bytes(sig[auth_at : auth_at + HP * N]))
        layer_leaf = layer_tree % (1 << HP)
        layer_tree >>= HP
    return pk, message, bytes(sig), tuple(x_layers), y


# ---------------------------------------------------------------------------
# Inputs and frames.
# ---------------------------------------------------------------------------


def hx(value: bytes) -> str:
    """`0x` + lowercase hex."""
    return "0x" + value.hex()


def corpus_positives(root: Path) -> list[tuple[str, bytes, bytes, bytes]]:
    """(id, pk, m, sig) of every distinct account-shape positive of the differential tree, in file order."""
    directory = root / DIFF_REL
    if not directory.resolve().is_relative_to(root.resolve()):
        raise GenerationError("differential corpus resolves outside the repository")

    try:
        manifest_path = directory / sv.MANIFEST_NAME
        if manifest_path.is_symlink() or not manifest_path.is_file():
            raise GenerationError("expected a regular differential manifest")
        raw_manifest = manifest_path.read_bytes()
        manifest = sv.read_diff_manifest(raw_manifest)
        names = {sv.MANIFEST_NAME, *(row["path"] for row in manifest["files"])}
        if {child.name for child in directory.iterdir()} != names:
            raise GenerationError("differential corpus differs from its manifest")
        files = {sv.MANIFEST_NAME: raw_manifest}
        for row in manifest["files"]:
            name = row["path"]
            path = directory / name
            if path.is_symlink() or not path.is_file():
                raise GenerationError(f"{name}: expected a regular corpus file")
            files[name] = path.read_bytes()
        documents = sv.check_diff_tree(files)
    except sv.SlhVectorError as exc:
        raise GenerationError(str(exc)) from exc

    seen: set[tuple[bytes, bytes, bytes]] = set()
    out = []
    for document in documents.values():
        for case in document["cases"]:
            if not (case["expected"] is True and case["api"] == "pure" and case["ctx"] == "0x"):
                continue
            pk, message, sig = (bytes.fromhex(case[key][2:]) for key in ("pk", "m", "sig"))
            if len(message) != 32 or (pk, message, sig) in seen:
                continue
            seen.add((pk, message, sig))
            out.append((f"corpus/{case['id']}", pk, message, sig))
    return out


def _hex_file(path: Path) -> bytes:
    """Bytes of a hex file, with or without 0x and surrounding white space, after its pin check."""
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != PROBE_PINS[path.name]:
        raise GenerationError(f"{path.name}: SHA-256 differs from the pinned value")
    text = raw.decode("ascii").strip()
    return bytes.fromhex(text[2:] if text.startswith("0x") else text)


def probe_frames(probe_dir: Path) -> list[tuple[str, bytes, bytes, bytes]]:
    """(id, pk, m, sig) of the three probe fixtures."""
    out = []
    for name, (pk_file, m_file, sig_file) in PROBE_FILES.items():
        pk, message, sig = (_hex_file(probe_dir / file) for file in (pk_file, m_file, sig_file))
        out.append((f"probe/{name}", pk, message, sig))
    return out


def certified(frame_id: str, level: str, source: str, pk: bytes, message: bytes, sig: bytes) -> dict[str, object]:
    """A frame after the two oracle counts agree; the oracle's verdict is its expected result."""
    profile = gp.profile(pk, message, sig)
    execution = gp.count_by_execution(pk, message, sig)
    if (
        execution.x_layers != profile.x_layers
        or execution.sha_calls != profile.sha_calls
        or (execution.y_fors, execution.y_xmss) != (profile.y_fors, profile.y_xmss)
        or execution.valid != profile.valid
    ):
        raise GenerationError(f"{frame_id}: the oracle counts disagree")
    frame: dict[str, object] = {
        "id": frame_id,
        "level": level,
        "source": source,
        "pk": hx(pk),
        "ctx": "0x",
        "m": hx(message),
        "sig": hx(sig),
        "expected": profile.valid,
        "x": profile.x,
        "xLayers": list(profile.x_layers),
        "y": profile.y,
        "yFors": profile.y_fors,
        "yXmss": profile.y_xmss,
        "shaCalls": profile.total_sha_calls,
    }
    if frame_id in ("probe/C", "grind/xmax"):
        frame["shaSequenceHash"] = gp.oracle_sequence_hash(pk, message, sig)
    return frame


def build(root: Path, probe_dir: Path) -> bytes:
    """The sample file's bytes."""
    frames: list[dict[str, object]] = []
    for frame_id, pk, message, sig in corpus_positives(root):
        frames.append(certified(frame_id, "mid", "slh-diff positive", pk, message, sig))
    for frame_id, pk, message, sig in probe_frames(probe_dir):
        frames.append(certified(frame_id, "mid", "probe fixture", pk, message, sig))
    for i in range(RANDOM_FRAMES):
        label = f"random/{i}"
        pk, message, sig = stream(f"{label}/pk", 2 * N), stream(f"{label}/m", 32), stream(f"{label}/sig", SIG_BYTES)
        frames.append(certified(label, "mid", "random negative", pk, message, sig))
    for spec in GRINDS:
        pk, message, sig, x_layers, y = ground_frame(spec)
        source = f"ground negative (x {spec.x}, y {spec.y}, {spec.trials} candidates per choice)"
        frame = certified(spec.frame_id, spec.level, source, pk, message, sig)
        if frame["xLayers"] != list(x_layers) or frame["y"] != y or frame["expected"] is not False:
            raise GenerationError(f"{spec.frame_id}: the grinding code and the oracle disagree")
        frames.append(frame)
        print(f"{TOOL}: {spec.frame_id} x={frame['x']} y={frame['y']}", file=sys.stderr)
    for level in ("low", "mid", "high"):
        if len({frame["x"] for frame in frames if frame["level"] == level}) < 3:
            raise GenerationError(f"level {level}: fewer than three distinct X")
    document = {
        "format": FORMAT,
        "seed": hx(SEED),
        "trialsR": TRIALS_R,
        "frameCount": len(frames),
        "frames": frames,
    }
    return (json.dumps(document, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def main(argv: Sequence[str] | None = None) -> int:
    """Command line entry point."""
    parser = argparse.ArgumentParser(prog=TOOL, description=(__doc__ or TOOL).splitlines()[0])
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--probe-dir", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    try:
        raw = build(args.root, args.probe_dir)
    except (GenerationError, OSError, ValueError, KeyError) as exc:
        print(f"{TOOL}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    target = args.root / SAMPLE_REL
    if args.check:
        if not target.is_file() or target.read_bytes() != raw:
            print(f"{TOOL}: {SAMPLE_REL} differs from the regenerated sample", file=sys.stderr)
            return EXIT_DIFF
        return EXIT_OK
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
