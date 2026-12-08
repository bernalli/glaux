# SPDX-License-Identifier: MIT
"""Prepare the reference decisions and test inputs for the kit reader (plan §3)."""

import argparse
import json
import random
import sys
from collections import Counter
from copy import deepcopy
from itertools import chain
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from scripts.oracle import gen_pqb_vectors as reference  # noqa: E402


def encoded(document):
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()


def rejection(data):
    try:
        document = json.loads(data, object_pairs_hook=reference.unique_object)
        reference.validate(document)
    except ValueError as exc:
        return str(exc)
    except (KeyError, IndexError, TypeError, OverflowError, RecursionError) as exc:
        raise RuntimeError("reference validation terminated without a verdict") from exc
    return None


def failed(before, outcome):
    return dict(
        events=[], slots=before, outcome=outcome, returndata=reference.hx(reference.ErrorCode(outcome).selector)
    )


def world_variants(payment, curve):
    for error in reference.ErrorCode:
        doc = deepcopy(payment)
        step = doc["steps"][-1]
        step["expected"] = failed(doc["steps"][-2]["expected"]["slots"], error.value)
        yield f"declared-{error.value}", encoded(doc)
    step = payment["steps"][-1]
    for key, value in (
        ("slots", payment["steps"][-2]["expected"]["slots"]),
        ("events", []),
        ("returndata", "0x00"),
    ):
        doc = deepcopy(payment)
        doc["steps"][-1]["expected"] = step["expected"] | {key: value}
        yield f"observation-{key}", encoded(doc)
    for slot in step["expected"]["slots"]:
        doc = deepcopy(payment)
        slots = doc["steps"][-1]["expected"]["slots"]
        slots[slot] = reference.hx((int(slots[slot], 16) ^ 1).to_bytes(32, "big"))
        yield f"observation-slot-{slot}", encoded(doc)
    targets = {**reference.INFRASTRUCTURE, reference.raw(curve["world"]["account"]): "account"}
    for address, role in targets.items():
        for value in (0, 1):
            doc = deepcopy(curve)
            last = doc["steps"][-1]
            data = b"\x00" if role == "account" else b""
            last["curve"]["calls"] = reference.hx(reference.w.calls_bytes(((address, value, data),)))
            for label in ["success", *(error.value for error in reference.ErrorCode)]:
                if label != "success":
                    last["expected"] = failed(doc["steps"][-2]["expected"]["slots"], label)
                yield f"{role}-{value}-{label}", encoded(doc)


def compact_domain_variants(payment, native):
    """The static exclusion also covers a submitted compact spend and the last spend after updates (plan §3)."""
    g = reference
    account = g.raw(native["world"]["account"])
    config = native["steps"][1]["curve"]
    # Rebuild the CONFIG and SPEND votes from the revealed seats for each operation.
    block = g.curve_data(config, account, native["chainId"])[4:]
    seats = {name: config[name] for name in ("opening", "transport", "voters", "voterScalars")}
    signed = g.raw(payment["steps"][-1]["calldata"])
    # Spec §5.6: selector, deadline, opening, pair, then the calls.
    prefix = signed[: 4 + 5 + 132 + 2 * g.LEG]
    for role, address in [("entry", g.ENTRY), ("account", account)]:
        for value in (0, 1):
            calls = ((g.w.RECIPIENT, 1, b""), (address, value, bytes(1)))
            call_bytes = g.w.calls_bytes(calls)
            raw_spend = g.curve_data(
                seats | dict(action="spend", calls=g.hx(call_bytes), nonce=0, validUntil=2000),
                account,
                native["chainId"],
            )
            for shape, source, wire in (
                ("curve-wire", native, raw_spend),
                ("update-spend", native, g.consts.SEL_UPDATE_SPEND + bytes([1]) + block + raw_spend[4:]),
                (
                    "pq-wire",
                    payment,
                    prefix
                    + g.w.calls_bytes(
                        (
                            (g.w.RECIPIENT, 1, b""),
                            (g.raw(payment["world"]["account"]) if role == "account" else address, value, bytes(1)),
                        )
                    ),
                ),
            ):
                doc = deepcopy(source)
                prev = doc["steps"][-2]["expected"]["slots"]
                doc["steps"][-1] = dict(kind="pq", value=0, calldata=g.hx(wire), expected=failed(prev, "BadAuth"))
                yield f"{shape}-{role}-{value}", encoded(doc)


def curve_variants(original):
    """Isolate the transport, quorum and per-call funds checks on a zero-reserve birth (spec §5.4, §7.1)."""
    birth, config = original["steps"]
    recipe = {k: config["curve"][k] for k in ("opening", "transport", "voters", "voterScalars")}
    account = reference.raw(original["world"]["account"])
    echo = reference.raw(original["world"]["echoModule"])
    ordinary = reference.w.RECIPIENT
    before = birth["expected"]["slots"]

    def payment(calls, balance, value=0, nonce=0, reason=None):
        doc = deepcopy(original)
        curve = recipe | dict(
            action="spend", calls=reference.hx(reference.w.calls_bytes(calls)), nonce=nonce, validUntil=2000
        )
        digest = reference.digest.spend_digest(account, doc["chainId"], 0, 2000, reference.w.calls_hash(calls))
        after = before | {"state": reference.hx((int(before["state"], 16) + 1).to_bytes(32, "big"))}
        event = dict(address=doc["world"]["account"], topics=[reference.hx(digest)], data="0x")
        expected = dict(outcome="success", slots=after, events=[event], returndata="0x")
        doc["world"]["balance"] = balance
        doc["steps"][1] = dict(
            kind="curve", curve=curve, value=value, expected=expected if reason is None else failed(before, reason)
        )
        return doc

    for self_first in (True, False):
        targets = (account, ordinary) if self_first else (ordinary, account)
        calls = tuple((target, 3, b"") for target in targets)
        minimum = 3 if self_first else 6
        yield f"valid-self-{int(self_first)}", encoded(payment(calls, minimum - 1, 1))
        for outcome in ("success", *(e.value for e in reference.ErrorCode)):
            reason = None if outcome == "success" else outcome
            yield f"funds-{int(self_first)}-{outcome}", encoded(payment(calls, minimum - 2, 1, reason=reason))
    calls = ((echo, 1, b""),)
    yield "echo-executed", encoded(payment(calls, 1))
    yield "valid-echo-failed-quorum", encoded(payment(calls, 1, nonce=1, reason="BadAuth"))
    doc = payment((), 0)
    _, spend = doc["steps"]
    # A state without ROTATED opens no commitment, even at the CREATE2 address of the opening and under its
    # high bits: the only transport it admits is stale, and the spend answers BadConfig.
    unrotated = int(before["state"], 16) & ~reference.consts.ROTATED
    pre = before | {"state": reference.hx(unrotated.to_bytes(32, "big"))}
    doc.update(pre=dict(slots=pre, opening=recipe["opening"], curveKeys=[1, 2, 3]), steps=[spend])
    spend["curve"]["transport"] = "stale"
    spend["expected"] = failed(pre, "BadConfig")
    yield "valid-unrotated-transport", encoded(doc)
    spend["curve"]["transport"] = "current"
    yield "unrotated-transport", encoded(doc)
    # A failed step restores the entry credit. A funded next payment is the positive control.
    rollback = payment((), 0, value=1, nonce=1, reason="BadAuth")
    rollback["steps"].append(payment(((ordinary, 1, b""),), 0)["steps"][1])
    yield "rollback-credit", encoded(rollback)
    rollback["steps"][-1]["value"] = 1
    yield "valid-rollback-credit", encoded(rollback)
    for field, val, error in (("nonce", 0, "BadAuth"), ("index", 1, "BadEncoding")):
        doc = deepcopy(original)
        last = doc["steps"][-1]
        last["curve"][field] = val
        yield f"update-{field}-success", encoded(doc)
        last["expected"] = failed(before, error)
        yield f"valid-update-{field}-{error}", encoded(doc)


def codec_variants(original):
    seen = set()
    for case in original["cases"]:
        expected = case["expected"]
        parser = case["parser"]
        state = parser, expected["outcome"]
        if state in seen:
            continue
        seen.add(state)
        prefix = "-".join(state)
        control = {**original, "cases": [case]}
        changes = {
            "hash": reference.hx((int(expected["hash"], 16) ^ 1).to_bytes(32, "big")),
            "outcome": "BadEncoding" if expected["outcome"] == "success" else "success",
        }
        for field, value in changes.items():
            yield f"{prefix}-{field}", encoded({**control, "cases": [{**case, "expected": expected | {field: value}}]})
        for delta in (-1, 1):
            moved = expected["end"] + delta
            # Retain a valid control when moving a successful cursor beyond the last byte.
            source = case
            if moved > len(bytes.fromhex(case["input"][2:])):
                source = {**case, "input": case["input"] + "00"}
                if rejection(encoded({**control, "cases": [source]})) is not None:
                    source = case
            yield (
                f"{prefix}-end{delta:+d}",
                encoded({**control, "cases": [{**source, "expected": expected | {"end": moved}}]}),
            )
    if seen != {(p, o) for p in reference.PARSERS for o in ("success", "BadEncoding")}:
        raise ValueError("missing codec control")


def variants(original):
    data = encoded(original)
    yield "duplicate", b'{"id":"duplicate",' + data[1:]
    yield "truncated", data.rstrip()[:-1]
    for tag, key, value in [
        ("extra", "unexpected", 0),
        ("type", "slhVerifications", True),
        ("range", "slhVerifications", reference.BUDGET + 1),
        ("unknown", "family", "VS-0"),
    ]:
        yield tag, encoded({**original, key: value})
    altered = original.copy()
    del altered["spec"]
    yield "missing", encoded(altered)
    family = original["family"]
    if family == "VS-14":
        altered = deepcopy(original)
        altered["types"][:2] = reversed(altered["types"][:2])
        yield "order", encoded(altered)
    elif family == "VS-10":
        pos = next(c for c in original["cases"] if c["expected"]["outcome"] == "success" and c["expected"]["end"])
        for tag, case in [
            ("null", None),
            ("parser", {**pos, "parser": "unknown"}),
            ("end", {**pos, "expected": {**pos["expected"], "end": pos["expected"]["end"] - 1}}),
        ]:
            yield tag, encoded({**original, "cases": [pos, case]})
        yield from codec_variants(original)
    elif family == "VS-9":
        altered = deepcopy(original)
        altered["cases"][0]["xor"] = 3
        yield "mask", encoded(altered)
        base = deepcopy(next(b for b in original["bases"] if b["id"] == "vs-9-control-spend-det"))
        step = base["steps"][-1]
        paid = deepcopy(step["expected"])
        wire = bytearray.fromhex(step["calldata"][2:])
        # One flipped signature byte makes the control invalid. The shard mutation restores
        # both genuine signatures, so the first payment reaches an empty balance (spec §7.8).
        offset = 4 + 5 + 132 + 2 * reference.LEG - 1
        wire[offset] ^= 1
        step["calldata"] = "0x" + wire.hex()
        step["expected"].update(
            outcome="BadAuth",
            events=[],
            slots=base["steps"][-2]["expected"]["slots"],
            returndata=reference.hx(reference.ErrorCode.BAD_AUTH.selector),
        )
        base["world"]["balance"] = 0
        case = dict(
            base=0,
            field="pair/b/sig",
            offset=offset,
            xor=1,
            expected=step["expected"],
            slhVerifications=base["slhVerifications"],
            mutationSlhVerifications=2,
        )
        doc = {
            **original,
            "bases": [base],
            "cases": [case],
            "slhCases": 1,
            "slhVerifications": case["slhVerifications"],
        }
        yield "restored-spend", encoded(doc)
        step["value"] = 2
        case["expected"] = paid
        yield "valid-restored-funded", encoded(doc)
        step["value"] = 1
        yield "restored-short-credit", encoded(doc)
    elif family == "VS-12":
        altered = deepcopy(original)
        a, b = altered["exchange"]["structPreimages"]
        assert a == b
        wire = bytearray.fromhex(altered["steps"][0]["calldata"][2:])
        # MIGRA with no certificates. Only the last byte of the second signature changes.
        assert len(wire) == 4 + 1 + 132 + 20 + 32 + 2 * reference.LEG
        wire[-1] ^= 1
        altered["steps"][0]["calldata"] = "0x" + wire.hex()
        yield "second-signature", encoded(altered)
        altered = deepcopy(original)
        altered["signatures"][:2] = reversed(altered["signatures"][:2])
        yield "record-order", encoded(altered)
        altered = deepcopy(original)
        altered["steps"][1]["expected"]["events"][0]["topics"][0] = "0x" + "00" * 32
        yield "event", encoded(altered)
        altered = deepcopy(original)
        altered["slhVerifications"] += 1
        yield "budget", encoded(altered)
    elif family == "VS-13":
        altered = deepcopy(original)
        altered["settlement"]["after"][0]["account"] += 1
        yield "settlement", encoded(altered)
        altered = deepcopy(original)
        altered["steps"][1]["expected"]["slots"]["published"] = "0x" + "11" * 32
        yield "rollback", encoded(altered)
        altered = deepcopy(original)
        altered["signatures"][-1]["digest"] = "0x" + "22" * 32
        yield "overflow-signature", encoded(altered)
        altered = deepcopy(original)
        altered["steps"][1]["calldata"] = altered["steps"][0]["calldata"]
        yield "reused-payment", encoded(altered)
    else:
        altered = deepcopy(original)
        altered["steps"][0], altered["steps"][-1] = altered["steps"][-1], altered["steps"][0]
        if altered != original:
            yield "order", encoded(altered)
        if family == "VS-5":
            altered = deepcopy(original)
            before = altered["steps"][-2]["expected"]["slots"]
            altered["steps"][-1]["expected"].update(
                slots=before,
                outcome="BadAuth",
                events=[],
                returndata=reference.hx(reference.ErrorCode.BAD_AUTH.selector),
            )
            yield "outcome", encoded(altered)


def branch_variants(shards):
    seen = set()
    for doc in shards:
        for i, base in enumerate(doc["bases"]):
            name = base["id"]
            if name in seen:
                continue
            final = base["steps"][-1]["expected"]["slots"]
            case = next(c for c in doc["cases"] if c["base"] == i and c["expected"]["slots"] != final)
            seen.add(name)
            case = dict(case, base=0, expected=case["expected"] | {"slots": final})
            yield (
                "final-slots-" + name,
                encoded(
                    dict(
                        doc,
                        bases=[base],
                        cases=[case],
                        slhCases=int(case["mutationSlhVerifications"] > 0),
                        slhVerifications=case["slhVerifications"],
                    )
                ),
            )
    if len(seen) != 5:
        raise ValueError("missing branch controls")


def abi_variants(original):
    """Exercise the declared ABI and reject truncated or extended encodings (spec §5.10)."""
    birth = original["steps"][0]
    slots = birth["expected"]["slots"]
    c = reference.consts
    address = reference.raw(original["world"]["account"])
    word = bytes(32)
    encode = reference.abi_encode
    op = (address, 0, b"", b"", word, 0, word, b"", b"")
    rows = [
        (c.ABI_STATE, (), (), reference.raw(slots["state"])),
        (c.ABI_MODULE, (), (), bytes(96)),
        (c.ABI_PQ_ROOT, (), (), word),
        (c.ABI_INIT_HASH, (), (), c.init_hash(reference.IMPL)),
        (c.ABI_SUPPORTS_INTERFACE, ("bytes4",), (c.IFACE_165,), (1).to_bytes(32, "big")),
        (c.ABI_IS_VALID_SIGNATURE, ("bytes32", "bytes"), (word, b""), bytes.fromhex("ffffffff") + bytes(28)),
        (c.ABI_DECODE_VALIDATION, ("uint8", "bytes", "bytes", "bytes32"), (0, b"", b"", word), "BadEncoding"),
        (
            c.ABI_VALIDATE_USER_OP,
            (c.PACKED_USER_OPERATION, "bytes32", "uint256"),
            (op, word, 0),
            (1).to_bytes(32, "big"),
        ),
        (
            c.ABI_ON_721,
            ("address", "address", "uint256", "bytes"),
            (address, address, 1, b"x"),
            c.ABI_ON_721 + bytes(28),
        ),
        (
            c.ABI_ON_1155,
            ("address", "address", "uint256", "uint256", "bytes"),
            (address, address, 1, 2, b"x"),
            c.ABI_ON_1155 + bytes(28),
        ),
        (
            c.ABI_ON_1155_BATCH,
            ("address", "address", "uint256[]", "uint256[]", "bytes"),
            (address, address, [1], [2], b"x"),
            c.ABI_ON_1155_BATCH + bytes(28),
        ),
        (
            c.ABI_TOKENS_RECEIVED,
            ("address", "address", "address", "uint256", "bytes", "bytes"),
            (address, address, address, 1, b"x", b""),
            b"",
        ),
    ]
    for selector, types, args, result in rows:
        wire = selector + encode(types, args)
        expected = (
            failed(slots, result)
            if isinstance(result, str)
            else dict(outcome="success", slots=slots, events=[], returndata=reference.hx(result))
        )
        last = dict(kind="pq", calldata=reference.hx(wire), value=0, expected=expected)
        doc = dict(original, steps=[birth, last])
        yield f"valid-abi-{selector.hex()}", encoded(doc)
        # Keep the selector intact, even for entries with an empty argument tuple.
        last["calldata"] = reference.hx(wire[:-1] if types else wire + bytes(1))
        yield f"bad-abi-{selector.hex()}", encoded(doc)


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("corpus", type=Path)
    args.add_argument("output", type=Path)
    args.add_argument("--manifest", type=Path, default=reference.DEFAULT_MANIFEST)
    ns = args.parse_args()
    output = ns.output.resolve()
    if output == ROOT or ROOT in output.parents:
        args.error("the output must be outside the source tree")
    corpus = []
    groups = {}
    for doc in reference.read_vectors(ns.corpus, ns.manifest, reference.DEFAULT_SEED):
        corpus.append(doc["id"])
        groups.setdefault(doc["family"], []).append(doc["id"])
    if len(corpus) != 7585:
        raise ValueError("incomplete corpus")
    output.mkdir(parents=True, exist_ok=False)
    manifest = {"corpus": corpus, "mutations": [], "accept": [], "causes": {}}
    rng = random.Random(0)
    for family, ids in sorted(groups.items()):
        vector = {
            "VS-5": "vs-5-chain31337-calls1-det",
            "VS-9": "vs-9-fields-01-det",
            "VS-12": "vs-12-pqspend-as-migra-canonical-det",
            "VS-13": "vs-13-nonce-det",
        }.get(family) or rng.choice(ids)
        decisions = Counter()
        original = reference._load(ns.corpus / (vector + ".json"))
        cases = variants(original)
        if family == "VS-5":
            curve = reference._load(ns.corpus / "vs-8-single-lost-after-det.json")
            native = reference._load(ns.corpus / "vs-8-adopt-n3-0-1-det.json")
            cases = chain(cases, world_variants(original, curve), compact_domain_variants(original, native))
        if family == "VS-8":
            native = reference._load(ns.corpus / "vs-8-adopt-n3-0-1-det.json")
            cases = chain(cases, curve_variants(native), abi_variants(native))
        if family == "VS-9":
            shards = (reference._load(ns.corpus / f"vs-9-fields-{part}-det.json") for part in ("00", "01"))
            cases = chain(cases, branch_variants(shards))
        for tag, data in cases:
            name = f"{family.lower()}-{tag}.json"
            if name in manifest["mutations"]:
                raise ValueError(f"duplicate mutation: {name}")
            (output / name).write_bytes(data)
            reason = rejection(data)
            accepted = reason is None
            if accepted != tag.startswith("valid-"):
                raise ValueError(f"{name}: unexpected reference verdict: {reason!r}")
            if reason and reason.startswith(
                ("expected.", "world.calls:", "world: direct call", "curve.transport:", "expected codec result")
            ):
                manifest["causes"][name] = reason
            manifest["causes"].setdefault(name, "")
            manifest["mutations"].append(name)
            if accepted:
                manifest["accept"].append(name)
            decisions[accepted] += 1
        print(f"{family} mutations {sum(decisions.values())}, accept {decisions[True]}, reject {decisions[False]}")
    (output / "index.json").write_bytes(encoded(manifest))
    print(f"corpus {len(corpus)}, mutations {len(manifest['mutations'])}")


if __name__ == "__main__":
    main()
