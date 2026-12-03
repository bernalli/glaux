"""X (WOTS+ chain steps) and Y (right-child path steps) of SLH-DSA-SHA2-128s verification, from the oracle.

The counts of `slh_gas_profile.profile` are checked against the counting run of the oracle's own `verify`,
against the separate grinding code of `gen_slh_gas_sample`, against closed forms, and on malformed input.
"""

from __future__ import annotations

import functools
import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from scripts.oracle.glaux_oracle import slh
from scripts.slh import gen_slh_gas_sample as gen
from scripts.slh import slh_gas_profile as gp

ROOT = Path(__file__).resolve().parents[2]
DIFF_ROOT = ROOT / "test" / "vectors" / "slh-diff"
SAMPLE = ROOT / gen.SAMPLE_REL


def _bytes(case: dict[str, Any], key: str) -> bytes:
    return bytes.fromhex(case[key][2:])


@functools.cache
def _pure_positives() -> tuple[tuple[str, bytes, bytes, bytes, bytes], ...]:
    """(id, pk, ctx, m, sig) of every pure positive of the differential tree."""
    out = []
    for path in sorted(DIFF_ROOT.glob("*.json")):
        if path.name == "MANIFEST.json":
            continue
        for case in json.loads(path.read_bytes())["cases"]:
            if case["expected"] is True and case["api"] == "pure":
                out.append((case["id"], *(_bytes(case, key) for key in ("pk", "ctx", "m", "sig"))))
    return tuple(out)


def _positive(case_id: str) -> tuple[bytes, bytes, bytes, bytes]:
    for row in _pure_positives():
        if row[0] == case_id:
            return row[1], row[2], row[3], row[4]
    raise AssertionError(f"no positive {case_id}")


def _digit_sum(value: int) -> int:
    return sum(int(char, 16) for char in f"{value:03x}")


# ---------------------------------------------------------------------------
# Closed forms.
# ---------------------------------------------------------------------------


def test_layer_steps_range_over_every_checksum_value() -> None:
    """A layer runs C + 45 - digitsum(C) steps for checksum C in [0, 480]: a multiple of 15 in [45, 510]."""
    steps = {checksum: checksum + 45 - _digit_sum(checksum) for checksum in range(32 * 15 + 1)}
    assert all(value % 15 == 0 for value in steps.values())
    assert max(steps.values()) == gp.MAX_LAYER_STEPS == 510
    assert [c for c, value in steps.items() if value == 510] == [480]
    assert min(steps.values()) == gp.MIN_LAYER_STEPS == 45
    assert (gp.MAX_STEPS, gp.MIN_STEPS, gp.PATH_STEPS) == (3570, 315, 231)


def test_layer_steps_extreme_and_hand_counted_messages() -> None:
    """0^16 is the costliest message, 0xff^16 the cheapest; 0x01^16 counted by hand gives 495."""
    assert gp.layer_steps(bytes(16)) == 510
    assert gp.layer_steps(b"\xff" * 16) == 45
    # digits 0,1 alternating: 16*15 + 16*14 = 464 = 0x1d0; checksum digits 1, 13, 0 add 14 + 2 + 15.
    assert gp.layer_steps(b"\x01" * 16) == 464 + 31


def test_layer_steps_agree_with_the_grinding_code_on_random_messages() -> None:
    """The oracle digits (Algorithms 4 and 7) and the generator's nibble code count the same steps."""
    for i in range(2000):
        message = hashlib.sha256(i.to_bytes(4, "big")).digest()[:16]
        assert gp.layer_steps(message) == gen.wots_steps(message)


def test_fors_indices_and_right_steps_agree_with_the_oracle_split() -> None:
    """The generator's FORS indices and Y match the oracle's base_2b and digest split."""
    for i in range(500):
        digest = hashlib.sha256(b"d" + i.to_bytes(4, "big")).digest()[:30]
        md, tree, leaf = slh._split_digest(digest)
        indices = slh._base_2b(md, gp.A, gp.K)
        assert gen.fors_indices(md) == indices
        leaves = [leaf] + [(tree >> (gp.HP * layer)) % (1 << gp.HP) for layer in range(gp.D - 1)]
        expected = sum(bin(x).count("1") for x in indices) + sum(bin(x).count("1") for x in leaves)
        assert gen.right_steps(md, tree, leaf) == expected


# ---------------------------------------------------------------------------
# Known signatures: profile against the counting run of the oracle.
# ---------------------------------------------------------------------------


def _assert_same(pk: bytes, message: bytes, sig: bytes, ctx: bytes, label: str) -> gp.VerifyProfile:
    """profile and count_by_execution agree on X per layer, Y, the SHA-256 calls and the verdict."""
    profile = gp.profile(pk, message, sig, ctx)
    execution = gp.count_by_execution(pk, message, sig, ctx)
    assert execution.valid == profile.valid, label
    assert execution.x_layers == profile.x_layers, label
    assert execution.sha_calls == profile.sha_calls, label
    assert (execution.y_fors, execution.y_xmss) == (profile.y_fors, profile.y_xmss), label
    return profile


def test_every_pure_positive_profile_matches_the_oracle_execution() -> None:
    """On every pure positive, X per layer, Y, the SHA-256 calls and the verdict agree with execution."""
    positives = _pure_positives()
    assert len(positives) >= 50
    for case_id, pk, ctx, message, sig in positives:
        profile = _assert_same(pk, message, sig, ctx, case_id)
        assert profile.valid, case_id
        assert sum(profile.sha_calls.values()) == profile.total_sha_calls == gp.FIXED_SHA_CALLS + profile.x
        assert gp.MIN_STEPS <= profile.x <= gp.MAX_STEPS, case_id
        assert 0 <= profile.y_fors <= gp.K * gp.A and 0 <= profile.y_xmss <= gp.D * gp.HP, case_id


def test_execution_counts_an_extra_chain_hash(monkeypatch: pytest.MonkeyPatch) -> None:
    pk, ctx, message, sig = _positive("pos/k0/d0/det")
    baseline = gp.profile(pk, message, sig, ctx)
    original = slh._chain

    def extra_hash(hashes, x, start, steps, adrs):
        hashes.seeded.copy().digest()
        return original(hashes, x, start, steps, adrs)

    monkeypatch.setattr(slh, "_chain", extra_hash)
    counted = gp.count_by_execution(pk, message, sig, ctx)
    assert counted.valid == baseline.valid
    assert counted.x_layers == tuple(x + gp.LEN for x in baseline.x_layers)


@pytest.mark.parametrize("index", [0, 1])
def test_execution_counts_equal_children_by_index(index: int, monkeypatch: pytest.MonkeyPatch) -> None:
    # Every path node and sibling is zero, regardless of concatenation order.
    node = bytes(gp.N)
    pairs = {slh.FORS_TREE: 0, slh.TREE: 0}

    def equal_nodes(hashes, adrs, data):
        kind = adrs.data[9]
        if len(data) == 2 * gp.N and kind in pairs:
            assert data == node + node
            pairs[kind] += 1
        return node

    monkeypatch.setattr(slh._Hashes, "tweak", equal_nodes)
    md = int(f"{index:012b}" * gp.K, 2).to_bytes(gp.K * gp.A // 8, "big")
    monkeypatch.setattr(slh, "_split_digest", lambda digest: (md, 0, index))
    counted = gp.count_by_execution(bytes(32), bytes(32), bytes(gp.SIG_BYTES))
    assert pairs == {slh.FORS_TREE: gp.K * gp.A, slh.TREE: gp.D * gp.HP}
    assert (counted.y_fors, counted.y_xmss) == (index * gp.K, index)


def test_pinned_counts_of_the_deterministic_positive() -> None:
    """Regression pin of pos/k0/d0/det (also the anchor of the existing gas threshold tests)."""
    pk, ctx, message, sig = _positive("pos/k0/d0/det")
    profile = gp.profile(pk, message, sig, ctx)
    assert profile.x_layers == (255, 255, 300, 225, 240, 300, 225)
    assert (profile.x, profile.y_fors, profile.y_xmss, profile.total_sha_calls) == (1800, 87, 36, 2055)
    assert gp.FIXED_SHA_CALLS == 255


def test_negative_wots_mutation_keeps_lower_layers_and_matches_execution() -> None:
    """A flipped WOTS+ node of layer 3 changes the verdict and the layers above it only."""
    pk, ctx, message, sig = _positive("pos/k0/d0/det")
    offset = gp.N + gp._SIG_FORS_BYTES + 3 * gp._XMSS_BYTES + 5 * gp.N
    mutated = sig[:offset] + bytes([sig[offset] ^ 0x01]) + sig[offset + 1 :]
    before = gp.profile(pk, message, sig, ctx)
    after = _assert_same(pk, message, mutated, ctx, "layer-3 flip")
    assert not after.valid
    assert after.x_layers[:4] == before.x_layers[:4]
    assert (after.y_fors, after.y_xmss) == (before.y_fors, before.y_xmss)


@pytest.mark.parametrize("change", ["message", "context"])
def test_message_and_context_change_the_digest_counts(change: str) -> None:
    """X and Y follow M' = 0x00 ‖ |ctx| ‖ ctx ‖ m: another message or context gives another profile."""
    pk, ctx, message, sig = _positive("pos/k0/d0/det")
    base = gp.profile(pk, message, sig, ctx)
    if change == "message":
        message = bytes([message[0] ^ 1]) + message[1:]
    else:
        ctx = b"\x00"
    changed = _assert_same(pk, message, sig, ctx, change)
    assert not changed.valid
    assert (changed.x_layers, changed.y) != (base.x_layers, base.y)


def test_ground_frames_of_the_generator_match_the_oracle() -> None:
    """The generator's fast verification path and the oracle agree on small grinds."""
    for spec in (
        gen.Grind("test/a", "high", "max", "none", 64),
        gen.Grind("test/b", "low", "min", "none", 64),
        gen.Grind("test/c", "mid", "none", "none", 1),
    ):
        pk, message, sig, x_layers, y = gen.ground_frame(spec)
        profile = _assert_same(pk, message, sig, b"", spec.frame_id)
        assert profile.x_layers == x_layers and profile.y == y and not profile.valid


def test_instrumentation_is_removed_after_a_failure() -> None:
    """The counting wrappers never outlive the call, even when the body raises."""
    originals = (slh._chain, slh._Hashes.tweak, slh._Hashes.__init__, slh.hashlib, slh._Address.set_tree_height)
    with pytest.raises(RuntimeError), gp._instrumented(gp._Recorder()):
        assert slh._chain is not originals[0]
        raise RuntimeError("body failure")
    assert (slh._chain, slh._Hashes.tweak, slh._Hashes.__init__, slh.hashlib, slh._Address.set_tree_height) == originals
    pk, ctx, message, sig = _positive("pos/k0/d0/det")
    gp.count_by_execution(pk, message, sig, ctx)
    assert (slh._chain, slh._Hashes.tweak, slh._Hashes.__init__, slh.hashlib, slh._Address.set_tree_height) == originals


# ---------------------------------------------------------------------------
# Malformed input.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pk_len", "sig_len", "ctx_len", "reason"),
    [
        (31, gp.SIG_BYTES, 0, "PK_LENGTH"),
        (33, gp.SIG_BYTES, 0, "PK_LENGTH"),
        (0, gp.SIG_BYTES, 0, "PK_LENGTH"),
        (32, gp.SIG_BYTES - 1, 0, "SIG_LENGTH"),
        (32, gp.SIG_BYTES + 1, 0, "SIG_LENGTH"),
        (32, 0, 0, "SIG_LENGTH"),
        (32, gp.SIG_BYTES, 256, "CONTEXT_LENGTH"),
        (32, gp.SIG_BYTES, 511, "CONTEXT_LENGTH"),
    ],
)
def test_malformed_lengths_are_early_rejections(pk_len: int, sig_len: int, ctx_len: int, reason: str) -> None:
    """Lengths the verifier rejects before hashing have no X: profile and execution raise with the reason."""
    pk, sig, ctx = bytes(pk_len), bytes(sig_len), bytes(ctx_len)
    assert gp.early_rejection(pk, sig, ctx) == reason
    for function in (gp.profile, gp.count_by_execution):
        with pytest.raises(gp.ProfileInputError) as caught:
            function(pk, bytes(32), sig, ctx)
        assert caught.value.reason == reason


def test_well_formed_lengths_are_not_early_rejections() -> None:
    """A 255-byte context and an empty message still reach the hashes."""
    assert gp.early_rejection(bytes(32), bytes(gp.SIG_BYTES), bytes(255)) is None
    assert not gp.profile(bytes(32), b"", bytes(gp.SIG_BYTES), bytes(255)).valid


@pytest.mark.parametrize("bad", [bytearray(32), "00" * 32, None, memoryview(bytes(32))])
def test_non_bytes_inputs_are_rejected(bad: object) -> None:
    """Only exact bytes are accepted, for every argument."""
    good: dict[str, object] = {"pk": bytes(32), "message": bytes(32), "sig": bytes(gp.SIG_BYTES), "context": b""}
    for name in good:
        arguments = dict(good, **{name: bad})
        with pytest.raises(gp.ProfileInputError) as caught:
            gp.profile(**arguments)  # type: ignore[arg-type]
        assert caught.value.reason == "TYPE"


@pytest.mark.parametrize("length", [0, 15, 17, 32])
def test_layer_steps_rejects_messages_that_are_not_16_bytes(length: int) -> None:
    """A WOTS+ message is exactly n = 16 bytes."""
    with pytest.raises(gp.ProfileInputError) as caught:
        gp.layer_steps(bytes(length))
    assert caught.value.reason == "MESSAGE_LENGTH"


# ---------------------------------------------------------------------------
# The committed sample.
# ---------------------------------------------------------------------------


@functools.cache
def _sample() -> dict[str, Any]:
    raw = SAMPLE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == (
        "293d56648865378d64e5f1dc072b5448fbed7aa71cb89d9e72c9d85900b6348c"
    ), "sample differs from the reviewed generator output"
    return json.loads(raw)


def test_generator_rejects_symlinked_corpus_member(tmp_path: Path) -> None:
    directory = tmp_path / gen.DIFF_REL
    shutil.copytree(DIFF_ROOT, directory)
    member = next(path for path in directory.iterdir() if path.name != "MANIFEST.json")
    original = tmp_path / member.name
    member.rename(original)
    member.symlink_to(original)
    with pytest.raises(gen.GenerationError, match="expected a regular corpus file"):
        gen.corpus_positives(tmp_path)


def test_generator_corpus_matches_committed_frames() -> None:
    frames = [frame for frame in _sample()["frames"] if frame["id"].startswith("corpus/")]
    expected = [(f["id"], _bytes(f, "pk"), _bytes(f, "m"), _bytes(f, "sig")) for f in frames]
    assert gen.corpus_positives(ROOT) == expected


def test_sample_frames_are_account_shaped_and_recertified_by_the_oracle() -> None:
    """Every frame: 32-byte key and message, empty context, X/Y/verdict equal to a fresh oracle profile."""
    document = _sample()
    assert document["format"] == gen.FORMAT
    frames = document["frames"]
    assert document["frameCount"] == len(frames) and len({frame["id"] for frame in frames}) == len(frames)
    for frame in frames:
        pk, ctx, message, sig = (_bytes(frame, key) for key in ("pk", "ctx", "m", "sig"))
        assert (len(pk), len(ctx), len(message), len(sig)) == (32, 0, 32, gp.SIG_BYTES), frame["id"]
        profile = gp.profile(pk, message, sig)
        assert frame["expected"] is profile.valid, frame["id"]
        assert frame["xLayers"] == list(profile.x_layers) and frame["x"] == profile.x, frame["id"]
        assert (frame["yFors"], frame["yXmss"], frame["y"]) == (profile.y_fors, profile.y_xmss, profile.y)
        assert frame["shaCalls"] == profile.total_sha_calls, frame["id"]


@pytest.mark.parametrize("frame_id", ["probe/C", "grind/xmax"])
def test_component_sequence_matches_oracle_and_distinguishes_adjacent_classes(frame_id: str) -> None:
    frame = next(f for f in _sample()["frames"] if f["id"] == frame_id)
    # SHA input length, ADRS layer and ADRS type. H_msg has no ADRS.
    shapes = [(82, 0, 0), (68, 0, 0)] + ([(102, 0, 3)] + [(118, 0, 3)] * gp.A) * gp.K + [(310, 0, 4)]
    for layer, steps in enumerate(frame["xLayers"]):
        shapes += [(102, layer, 0)] * steps + [(646, layer, 1)] + [(118, layer, 2)] * gp.HP

    def digest() -> str:
        return gp.sha256_hex(b"".join(bytes(28) + n.to_bytes(2, "big") + bytes([layer, t]) for n, layer, t in shapes))

    observed = gp.oracle_sequence_hash(*(_bytes(frame, key) for key in ("pk", "m", "sig")))
    assert frame["shaSequenceHash"] == observed == digest()
    shapes[1], shapes[2] = shapes[2], shapes[1]
    assert digest() != observed


def test_sample_levels_have_three_distinct_x_and_are_ordered() -> None:
    """Each level has at least three distinct X; every low X is below every mid X, below every high X."""
    frames = _sample()["frames"]
    by_level = {level: [frame["x"] for frame in frames if frame["level"] == level] for level in ("low", "mid", "high")}
    assert {frame["level"] for frame in frames} == set(by_level)
    for xs in by_level.values():
        assert len(set(xs)) >= 3
    assert max(by_level["low"]) < min(by_level["mid"]) and max(by_level["mid"]) < min(by_level["high"])
    assert all(not frame["expected"] for frame in frames if frame["id"].startswith(("grind/", "random/")))
    assert all(frame["expected"] for frame in frames if frame["id"].startswith(("corpus/", "probe/")))
