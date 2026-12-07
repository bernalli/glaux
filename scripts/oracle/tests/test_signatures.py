"""Pure signature policy with independently signed inputs and exact boundary tests.

The normative dispatcher is signatures.verify. Curve inputs use independent
libraries; the explicitly authorized SLH fallback is ACVP-pinned before use.
"""

import functools
import hashlib
import hmac
import json
import random
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_keys import keys
from eth_keys.exceptions import BadSignature
from eth_utils import keccak

from scripts.oracle.fixed_sig_inputs import FIXED_P256_N_MINUS_S, FIXED_SIG_INPUTS
from scripts.oracle.glaux_oracle import digest, encoding, k1, p256, signatures, slh, webauthn
from scripts.oracle.tests.support import (
    ACCOUNT,
    K1_N,
    P256_N,
    P256_P,
    blind_authorize,
    client_json,
    flip,
    k1_sign,
    p256_sign,
    slh_acvp,
    slh_case,
    typed,
    uint,
    webauthn_sign,
)

D = keccak(b"independent signature test message")
FIELDS = b'"origin":"https://example.invalid","challenge":"another challenge"'


def fixed_input(vector_id: str) -> tuple[int, bytes, bytes, encoding.CurveSig, bytes]:
    """Decode a historical input without signing or changing it."""
    pre = FIXED_SIG_INPUTS[vector_id]
    kind = int(pre["kind"], 16)
    words = pre["sig"]
    signature = encoding.CurveSig(
        int(words["kind"], 16),
        *(bytes.fromhex(words[name][2:]) for name in ("word0", "word1", "authenticatorData", "clientDataFields")),
    )
    return (
        kind,
        bytes.fromhex(pre["key"][2:]),
        bytes.fromhex(pre["digest"][2:]),
        signature,
        bytes.fromhex(pre["account"][2:]),
    )


@pytest.mark.parametrize("vector_id", FIXED_SIG_INPUTS)
def test_fixed_signature_verdict(vector_id: str) -> None:
    """Only the WebAuthn input stays valid: the kind-4 input signs the retired blind envelope of its digest."""
    args = fixed_input(vector_id)
    assert signatures.verify(*args) is (args[0] == 2)


def test_fixed_kind4_input_is_a_blind_envelope_signature() -> None:
    """The historical kind-4 signature is genuine over `GlauxAuthorize(digest)` and is no longer accepted."""
    kind, key, d, sig, account = fixed_input("sig-verify/kind4/zero-account-digest")
    assert kind == 4
    assert k1.verify(key, blind_authorize(d, account), sig.word0, sig.word1) is True
    assert k1.verify(key, typed(d, account), sig.word0, sig.word1) is False
    assert signatures.verify(kind, key, d, sig, account) is False


@pytest.mark.parametrize("kind", [1, 3])
@pytest.mark.parametrize("case", ["zero", "order"])
def test_fixed_raw_signature_satisfies_curve_backend(kind: int, case: str) -> None:
    _, key, message, sig, _ = fixed_input(f"sig-verify/kind{kind}/forged-digest-{case}")
    backend = p256 if kind == 1 else k1
    assert backend.verify(key, message, sig.word0, sig.word1) is True


@pytest.mark.parametrize("vector_id", FIXED_P256_N_MINUS_S)
def test_fixed_p256_n_minus_s_verdict(vector_id: str) -> None:
    kind, key, message, original, account = fixed_input(vector_id)
    sig = replace(original, word1=FIXED_P256_N_MINUS_S[vector_id])
    assert int.from_bytes(sig.word1) + int.from_bytes(original.word1) == P256_N
    assert p256.verify(key, message, sig.word0, sig.word1) is True
    assert signatures.verify(kind, key, message, sig, account) is False


def test_fixed_inputs_match_historical_vector_bytes() -> None:
    """Compare every byte-bearing field in the original JSON order against the pinned vector copy."""
    path = Path(__file__).resolve().parents[3] / "test/vectors/sig/sig-verify.json"
    encoded = json.dumps(FIXED_SIG_INPUTS, separators=(",", ":")).encode("ascii")
    assert hashlib.sha256(encoded).hexdigest() == "71172db431d9e98d3968fc515fcb67f2acb4b832789206c1bfd68a6525f31087"
    rows = json.loads(path.read_bytes())["vectors"]
    historical = {row["id"]: row["pre"] for row in rows if row["id"] in FIXED_SIG_INPUTS}
    assert json.dumps(historical, separators=(",", ":")).encode("ascii") == encoded


def test_signature_corpus_appends_only_fixed_inputs() -> None:
    """The 119 generated rows keep the encoding pinned by the lock and the six added rows keep their inputs."""
    path = Path(__file__).resolve().parents[3] / "test/vectors/sig/sig-verify.json"
    lock = json.loads((Path(__file__).parent / "fixtures" / "preserved_vectors.json").read_text())["signatureAppend"]
    document = json.loads(path.read_bytes())
    rows = document["vectors"]
    original_count = 119
    assert lock["historicalCount"] == original_count
    document["vectors"] = rows[:original_count]
    original = (json.dumps(document, indent=2) + "\n").encode("ascii")
    assert "0x" + hashlib.sha256(original).hexdigest() == lock["historicalSha256"]
    additions = rows[original_count:]
    assert [row["id"] for row in additions] == list(FIXED_SIG_INPUTS)
    for row in additions:
        assert row["pre"] == FIXED_SIG_INPUTS[row["id"]]
        assert row["expected"] == {"valid": row["pre"]["kind"] == "0x2"}


@pytest.mark.parametrize("kind", [2, 4])
@pytest.mark.parametrize("d", [0, P256_N, K1_N], ids=["zero", "p256-order", "k1-order"])
def test_signature_rehashed_zero_residue_account_digest_valid(kind: int, d: int) -> None:
    """Rejecting the received word before rehashing would discard genuine signatures."""
    key, sig = signed(kind, uint(d))
    assert signatures.verify(kind, key, uint(d), sig, ACCOUNT) is True


@pytest.mark.parametrize("kind", range(1, 5))
@pytest.mark.parametrize("at_order", [False, True], ids=["zero", "order"])
def test_signature_zero_residue_never_calls_backend(kind: int, at_order: bool, monkeypatch) -> None:
    """A forced zero-residue rehash tests the otherwise infeasible hash-preimage boundary."""
    backend = p256 if kind <= 2 else k1
    message = uint((P256_N if kind <= 2 else K1_N) if at_order else 0)
    key, sig = signed(kind)
    d = message if kind in (1, 3) else D
    if kind == 2:
        monkeypatch.setattr(webauthn, "webauthn_message_hash", lambda *args: message)
    elif kind == 4:
        monkeypatch.setattr(digest, "eip712_typed_digest", lambda *args: message)

    def forbidden_backend(*args):
        raise AssertionError("zero-residue hash reached the curve backend")

    monkeypatch.setattr(backend, "verify", forbidden_backend)
    assert signatures.verify(kind, key, d, sig, ACCOUNT) is False


@pytest.mark.parametrize("kind", [1, 3])
@pytest.mark.parametrize("at_order", [False, True], ids=["zero", "order"])
def test_signature_zero_residue_keeps_usage_errors(kind: int, at_order: bool) -> None:
    """The rule never turns a usage error into a verdict: types and the digest length are judged first."""
    case = "order" if at_order else "zero"
    _, key, d, sig, _ = fixed_input(f"sig-verify/kind{kind}/forged-digest-{case}")
    assert signatures.verify(kind, key, d, sig, ACCOUNT) is False
    for wrong in (bytearray(d), memoryview(d), int.from_bytes(d), d.hex(), None):
        with pytest.raises(TypeError):
            signatures.verify(kind, key, wrong, sig, ACCOUNT)
    for wrong in (d[1:], d + b"\0", b""):
        with pytest.raises(ValueError):
            signatures.verify(kind, key, wrong, sig, ACCOUNT)
    for arguments in (
        (True, key, d, sig, ACCOUNT),
        (kind, bytearray(key), d, sig, ACCOUNT),
        (kind, key, d, (sig.word0, sig.word1), ACCOUNT),
        (kind, key, d, sig, bytearray(ACCOUNT)),
    ):
        with pytest.raises(TypeError):
            signatures.verify(*arguments)


@pytest.mark.parametrize("kind", [2, 4])
@pytest.mark.parametrize("word", ["one", "order-minus-1", "order-plus-1", "other-order", "max"])
@pytest.mark.parametrize("verdict", [False, True], ids=["backend-false", "backend-true"])
def test_signature_forced_rehash_outside_excluded_pair_reaches_backend(
    kind: int, word: str, verdict: bool, monkeypatch
) -> None:
    """Only 0 and the kind's own order stop a rehashed message: any other word reaches the backend unchanged."""
    backend, own, other = (p256, P256_N, K1_N) if kind == 2 else (k1, K1_N, P256_N)
    values = {"one": 1, "order-minus-1": own - 1, "order-plus-1": own + 1, "other-order": other, "max": 2**256 - 1}
    message = uint(values[word])
    key, sig = signed(kind)
    seen = []
    if kind == 2:
        monkeypatch.setattr(webauthn, "webauthn_message_hash", lambda *args: message)
    else:
        monkeypatch.setattr(digest, "eip712_typed_digest", lambda *args: message)
    monkeypatch.setattr(backend, "verify", lambda *args: seen.append(args) or verdict)
    assert signatures.verify(kind, key, D, sig, ACCOUNT) is verdict
    assert seen == [(key, message, sig.word0, sig.word1)]


_DIGEST_RNG = random.Random(0xD0E2026)
NONZERO_DIGESTS = [1, P256_N - 1, P256_N, P256_N + 1, K1_N - 1, K1_N, K1_N + 1, 2**256 - 1]
NONZERO_DIGESTS += [_DIGEST_RNG.getrandbits(256) for _ in range(16)]


@pytest.mark.parametrize(
    "kind,d",
    [(kind, d) for kind in range(1, 5) for d in NONZERO_DIGESTS if (kind, d) not in ((1, P256_N), (3, K1_N))],
)
def test_signature_nonzero_residue_matches_raw_verdict(kind: int, d: int) -> None:
    """Seeded positives and corruptions preserve the raw verdict outside the two excluded hashes."""
    order = P256_N if kind <= 2 else K1_N
    key, sig = signed(kind, uint(d))
    if kind == 2:
        message = hashlib.sha256(
            sig.authenticator_data + hashlib.sha256(client_json(uint(d), sig.client_data_fields)).digest()
        ).digest()
    else:
        message = typed(uint(d)) if kind == 4 else uint(d)
    assert int.from_bytes(message) not in (0, order)
    backend = p256 if kind <= 2 else k1
    for candidate in (sig, replace(sig, word0=flip(sig.word0, 0)), replace(sig, word1=bytes(32))):
        expected = backend.verify(key, message, candidate.word0, candidate.word1)
        assert signatures.verify(kind, key, uint(d), candidate, ACCOUNT) is expected


def signed(kind: int, digest: bytes = D, account: bytes = ACCOUNT) -> tuple[bytes, encoding.CurveSig]:
    """Use external libraries to build a positive for the selected kind.

    For kind 4 the word is the hash of a readable struct, signed under the domain of the account.
    """
    if kind == 2:
        key, r, s, ad = webauthn_sign(digest, FIELDS)
        return key, encoding.CurveSig(kind, r, s, ad, FIELDS)
    if kind == 1:
        key, r, s = p256_sign(digest)
    else:
        key, r, s = k1_sign(typed(digest, account) if kind == 4 else digest)
    return key, encoding.CurveSig(kind, r, s, b"", b"")


def independent_p256(key: bytes, d: bytes, r: int, s: int) -> bool:
    """Compute the expected validity with the independent library and explicit ranges."""
    if len(key) != 64 or not (0 < r < P256_N and 0 < s < P256_N):
        return False
    x, y = int.from_bytes(key[:32]), int.from_bytes(key[32:])
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    try:
        public = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        public.verify(utils.encode_dss_signature(r, s), d, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except (ValueError, InvalidSignature):
        return False
    return True


def verification_message(kind: int, sig: encoding.CurveSig) -> bytes:
    """Reconstruct the exact independently signed P-256 message for either kind."""
    if kind == 1:
        return D
    return hashlib.sha256(
        sig.authenticator_data + hashlib.sha256(client_json(D, sig.client_data_fields)).digest()
    ).digest()


@pytest.mark.parametrize("kind", range(1, 5))
def test_signature_every_kind_independent_positive(kind: int) -> None:
    """Every validator accepts a genuine signature made without oracle signers."""
    key, sig = signed(kind)
    assert signatures.verify(kind, key, D, sig, ACCOUNT) is True


@pytest.mark.parametrize("kind,other_kind", [(1, 2), (2, 1), (3, 4), (4, 3)])
def test_verify_rejects_kind_label_mismatch(kind: int, other_kind: int) -> None:
    """A valid signature for the requested kind must also carry that exact API label."""
    key, sig = signed(kind)
    assert signatures.verify(kind, key, D, sig, ACCOUNT) is True
    # Keep both words and all auxiliary fields valid for the requested verifier.
    assert signatures.verify(kind, key, D, replace(sig, kind=other_kind), ACCOUNT) is False


@pytest.mark.parametrize("kind", [1, 2])
def test_signature_v06_p256_s_and_n_minus_s_both_valid(kind: int) -> None:
    """The pure validator must not impose low-s on either P-256 signature kind."""
    key, sig = signed(kind)
    assert signatures.verify(kind, key, D, sig, ACCOUNT) is True
    assert (
        signatures.verify(kind, key, D, replace(sig, word1=uint(P256_N - int.from_bytes(sig.word1))), ACCOUNT) is True
    )


@pytest.mark.parametrize("kind", range(1, 5))
@pytest.mark.parametrize("field", ["key", "message", "word0", "word1"])
def test_signature_wrong_binding_or_signature_false(kind: int, field: str) -> None:
    """One changed binding or scalar fails with a surviving independent control."""
    key, sig = signed(kind)
    assert signatures.verify(kind, key, D, sig, ACCOUNT) is True
    d = D
    if field == "key":
        key = flip(key, 0)
    elif field == "message":
        d = flip(d, 0)
    else:
        sig = replace(sig, **{field: flip(getattr(sig, field), 0)})
    assert signatures.verify(kind, key, d, sig, ACCOUNT) is False


@pytest.mark.parametrize("kind", [1, 2])
@pytest.mark.parametrize("coordinate", [0, P256_P - 1, P256_P, P256_P + 1])
@pytest.mark.parametrize("axis", [0, 1])
def test_signature_v16_p256_coordinate_boundary_false(kind: int, coordinate: int, axis: int) -> None:
    """Only one coordinate changes; the independent curve verifier decides the result."""
    key, sig = signed(kind)
    assert signatures.verify(kind, key, D, sig, ACCOUNT) is True
    message = verification_message(kind, sig)
    mutated = uint(coordinate) + key[32:] if axis == 0 else key[:32] + uint(coordinate)
    expected = independent_p256(mutated, message, int.from_bytes(sig.word0), int.from_bytes(sig.word1))
    assert signatures.verify(kind, mutated, D, sig, ACCOUNT) is expected


@pytest.mark.parametrize("kind", [1, 2])
@pytest.mark.parametrize("key", [bytes(64), b"\0", uint(1) + uint(1), bytes([255]) * 64])
def test_signature_v16_p256_infinity_offcurve_false(kind: int, key: bytes) -> None:
    """Infinity encodings and off-curve points return False without raising."""
    good_key, sig = signed(kind)
    assert signatures.verify(kind, good_key, D, sig, ACCOUNT) is True
    assert signatures.verify(kind, key, D, sig, ACCOUNT) is False


@pytest.mark.parametrize("kind", [1, 2])
@pytest.mark.parametrize("scalar", [0, 1, P256_N - 1, P256_N, P256_N + 1])
@pytest.mark.parametrize("field", ["word0", "word1"])
def test_signature_v16_p256_scalar_boundary_independent_verdict(kind: int, scalar: int, field: str) -> None:
    """A scalar's presence in range alone never makes its signature valid."""
    key, sig = signed(kind)
    assert signatures.verify(kind, key, D, sig, ACCOUNT) is True
    message = verification_message(kind, sig)
    changed = replace(sig, **{field: uint(scalar)})
    expected = independent_p256(key, message, int.from_bytes(changed.word0), int.from_bytes(changed.word1))
    assert signatures.verify(kind, key, D, changed, ACCOUNT) is expected


@pytest.mark.parametrize("flags", [0, 1, 4, 0xFA])
def test_signature_v09_missing_up_or_uv_false_even_resigned(flags: int) -> None:
    """The crypto signature is independently valid while a required flag is absent."""
    key, r, s, ad = webauthn_sign(D, FIELDS, flags)
    sig = encoding.CurveSig(2, r, s, ad, FIELDS)
    assert signatures.verify(2, key, D, sig, ACCOUNT) is False


@pytest.mark.parametrize("flags", [5, 7, 0xFF])
@pytest.mark.parametrize("ad_len", [37, 255])
def test_signature_v09_second_challenge_exact_bytes_valid(flags: int, ad_len: int) -> None:
    """No JSON interpretation: signed duplicate challenge text does not imply refusal."""
    key, r, s, ad = webauthn_sign(D, FIELDS, flags, ad_len)
    sig = encoding.CurveSig(2, r, s, ad, FIELDS)
    assert signatures.verify(2, key, D, sig, ACCOUNT) is True
    assert signatures.verify(2, key, D, replace(sig, client_data_fields=FIELDS + b" "), ACCOUNT) is False


@pytest.mark.parametrize(
    "account,name,version", [(bytes([7]) * 20, "Glaux", "1"), (ACCOUNT, "Other", "1"), (ACCOUNT, "Glaux", "2")]
)
def test_signature_v10_wrong_eip712_domain_false(account: bytes, name: str, version: str) -> None:
    """Each negative is signed under exactly one wrong domain field."""
    key, r, vs = k1_sign(typed(D, account, name, version))
    sig = encoding.CurveSig(4, r, vs, b"", b"")
    assert signatures.verify(4, key, D, sig, ACCOUNT) is False
    good_key, good_sig = signed(4)
    assert signatures.verify(4, good_key, D, good_sig, ACCOUNT) is True


@pytest.mark.parametrize("word", [D, bytes(32), keccak(b"another account digest")])
def test_signature_kind4_blind_authorize_envelope_false(word: bytes) -> None:
    """A genuine signature of the retired `GlauxAuthorize(digest)` envelope of the received word is refused."""
    key, r, vs = k1_sign(blind_authorize(word))
    sig = encoding.CurveSig(4, r, vs, b"", b"")
    assert k1.verify(key, blind_authorize(word), r, vs) is True
    assert signatures.verify(4, key, word, sig, ACCOUNT) is False
    good_key, r, vs = k1_sign(typed(word))
    assert good_key == key
    assert signatures.verify(4, key, word, encoding.CurveSig(4, r, vs, b"", b""), ACCOUNT) is True


@pytest.mark.parametrize("kind", [3, 4])
@pytest.mark.parametrize("r", [0, K1_N - 1, K1_N])
@pytest.mark.parametrize("s", [0, 1, K1_N // 2, K1_N // 2 + 1])
@pytest.mark.parametrize("parity", [0, 1])
def test_signature_v16_k1_scalars_and_parity_independent_recovery(kind: int, r: int, s: int, parity: int) -> None:
    """Recovery constructs positive boundary cases when mathematically recoverable."""
    key = ACCOUNT
    message = typed(D) if kind == 4 else D
    expected = False
    if 1 <= r < K1_N and 1 <= s <= K1_N // 2:
        try:
            independent = keys.Signature(vrs=(parity, r, s))
            recovered = independent.recover_public_key_from_msg_hash(message)
            key = recovered.to_canonical_address()
            expected = key != bytes(20) and independent.verify_msg_hash(message, recovered)
        except BadSignature:
            pass
    sig = encoding.CurveSig(kind, uint(r), uint(s | parity << 255), b"", b"")
    assert signatures.verify(kind, key, D, sig, ACCOUNT) is expected


@pytest.mark.parametrize("kind", [3, 4])
@pytest.mark.parametrize("s", [1, K1_N // 2])
@pytest.mark.parametrize("parity", [0, 1])
def test_signature_v16_k1_valid_low_s_boundaries_positive(kind: int, s: int, parity: int) -> None:
    """A fixed recoverable r yields genuine positives at s=1 and floor(n/2)."""
    message = typed(D) if kind == 4 else D
    _, r_bytes, _ = k1_sign(message)
    r = int.from_bytes(r_bytes)
    library_sig = keys.Signature(vrs=(parity, r, s))
    public = library_sig.recover_public_key_from_msg_hash(message)
    assert library_sig.verify_msg_hash(message, public)
    key = public.to_canonical_address()
    sig = encoding.CurveSig(kind, r_bytes, uint(s | parity << 255), b"", b"")
    assert signatures.verify(kind, key, D, sig, ACCOUNT) is True
    assert signatures.verify(kind, key, D, replace(sig, word1=uint(s | (1 - parity) << 255)), ACCOUNT) is False
    if s == K1_N // 2:
        twin = replace(sig, word1=uint((K1_N - s) | (1 - parity) << 255))
        assert keys.Signature(vrs=(1 - parity, r, K1_N - s)).recover_public_key_from_msg_hash(message) == public
        assert signatures.verify(kind, key, D, twin, ACCOUNT) is False


@pytest.mark.parametrize("kind", [3, 4])
def test_signature_v08_k1_zero_address_false(kind: int) -> None:
    """Even a well-formed signature never authorizes the zero address."""
    _, sig = signed(kind)
    assert signatures.verify(kind, bytes(20), D, sig, ACCOUNT) is False


@pytest.mark.parametrize("kind", range(1, 5))
@pytest.mark.parametrize(
    "field,length",
    [
        ("key", 0),
        ("key", 19),
        ("key", 63),
        ("key", 65),
        ("word0", 0),
        ("word0", 31),
        ("word0", 33),
        ("word1", 0),
        ("word1", 31),
        ("word1", 33),
    ],
)
def test_signature_malformed_byte_lengths_false_never_raise(kind: int, field: str, length: int) -> None:
    """Malformed byte values are verifier failures, not usage type errors."""
    key, sig = signed(kind)
    if field == "key":
        key = bytes(length)
    else:
        sig = replace(sig, **{field: bytes(length)})
    assert signatures.verify(kind, key, D, sig, ACCOUNT) is False


@pytest.mark.parametrize("length", [0, 1, 31, 32, 36, 256])
def test_signature_webauthn_malformed_authenticator_false(length: int) -> None:
    """Malformed authenticator arrays return a verdict without indexing errors."""
    key, sig = signed(2)
    assert signatures.verify(2, key, D, replace(sig, authenticator_data=bytes(length)), ACCOUNT) is False


@pytest.mark.parametrize("pk_len,sig_len", [(0, 7856), (31, 7856), (33, 7856), (32, 0), (32, 7855), (32, 7857)])
def test_signature_slh_malformed_lengths_false_never_raise(pk_len: int, sig_len: int) -> None:
    """SLH malformed buffers produce False, not framing or indexing exceptions."""
    assert slh.verify(bytes(pk_len), D, bytes(sig_len)) is False


@pytest.mark.parametrize("kind", [1, 2])
@pytest.mark.parametrize("s", [1, P256_N - 1])
def test_signature_v16_p256_valid_scalar_boundaries_positive(kind: int, s: int) -> None:
    """Genuine independently verified signatures must remain valid at both s extremes."""
    from scripts.oracle.tests.support import p256_boundary_signature

    _, sig = signed(kind)
    key, r, s_bytes = p256_boundary_signature(verification_message(kind, sig), s)
    assert signatures.verify(kind, key, D, replace(sig, word0=r, word1=s_bytes), ACCOUNT) is True


@pytest.mark.parametrize("total,accepted", [(2047, True), (2048, True), (2049, False)])
def test_signature_webauthn_total_length_boundary_independently_signed(total: int, accepted: bool) -> None:
    """Length policy is tested with otherwise cryptographically valid exact-byte signatures."""
    fields = b"x" * (total - 82)
    key, r, s, ad = webauthn_sign(D, fields)
    sig = encoding.CurveSig(2, r, s, ad, fields)
    assert len(client_json(D, fields)) == total
    assert independent_p256(key, verification_message(2, sig), int.from_bytes(r), int.from_bytes(s)) is True
    assert signatures.verify(2, key, D, sig, ACCOUNT) is accepted


@pytest.mark.parametrize("length,accepted", [(36, False), (37, True), (255, True), (256, False)])
def test_signature_webauthn_authenticator_length_boundary_independently_signed(length: int, accepted: bool) -> None:
    """A valid signature and required flags isolate the authenticator length guard."""
    key, r, s, ad = webauthn_sign(D, FIELDS, ad_len=length)
    sig = encoding.CurveSig(2, r, s, ad, FIELDS)
    assert independent_p256(key, verification_message(2, sig), int.from_bytes(r), int.from_bytes(s)) is True
    assert signatures.verify(2, key, D, sig, ACCOUNT) is accepted


@functools.cache
def pinned_slh_keys() -> tuple[tuple[bytes, bytes], ...]:
    """Pin two distinct test keys to exact deterministic ACVP signatures before reuse.

    No supplied ACVP message has 32 bytes. The permitted fallback signs fresh
    digests only after these byte-for-byte KATs pass. Such fresh inputs remain
    coupled to the tested signer; the preserved ACVP results are independent.
    """
    material = []
    for tg_id, tc_id in ((19, 161), (19, 162)):
        case = slh_case("siggen", tg_id, tc_id)
        prompt = case["prompt"]
        sk = bytes.fromhex(prompt["sk"])
        pk = sk[32:]
        message = bytes.fromhex(prompt["message"])
        context = bytes.fromhex(prompt["context"])
        expected = bytes.fromhex(case["result"]["signature"])
        assert case["group"]["deterministic"] is True
        assert slh.sign(sk, message, context) == expected
        assert slh.verify(pk, message, expected, context) is True
        material.append((sk, pk))
    assert material[0][1] != material[1][1]
    return tuple(material)


@functools.cache
def pinned_slh_prehash() -> None:
    """Fix the prehash API and pin SHA2-256 to a preserved deterministic ACVP result.

    Chosen spelling: hash_sign(sk, message, context=b'', hash_alg='SHA2-256')
    and hash_verify(pk, message, signature, context=b'', hash_alg='SHA2-256').
    The normative interface requires prehash support but leaves its spelling open.
    """
    case = slh_case("siggen", 20, 170)
    prompt = case["prompt"]
    sk = bytes.fromhex(prompt["sk"])
    message, context = bytes.fromhex(prompt["message"]), bytes.fromhex(prompt["context"])
    expected = bytes.fromhex(case["result"]["signature"])
    assert prompt["hashAlg"] == "SHA2-256"
    actual = slh.hash_sign(sk, message, context=context, hash_alg="SHA2-256")
    assert actual == expected
    assert slh.hash_verify(sk[32:], message, expected, context=context, hash_alg="SHA2-256") is True


@functools.cache
def slh_pair_material(message: bytes = D, context: bytes = b"") -> tuple[tuple[bytes, ...], encoding.PqPair]:
    """Build two real signatures after ACVP pinning; enforce independent key identities."""
    first, second = pinned_slh_keys()
    parts = []
    for index, (sk, pk) in enumerate((first, second)):
        signature = slh.sign(sk, message, context)
        assert len(signature) == 7856
        assert slh.verify(pk, message, signature, context) is True
        parts.append(encoding.PqSig(index, pk, signature))
    ids = (keccak(first[1]), keccak(second[1]), bytes(32), bytes(32))
    assert ids[0] != ids[1] and ids[0] != bytes(32) and ids[1] != bytes(32)
    return ids, encoding.PqPair(*parts)


def positive_slh_pair() -> tuple[tuple[bytes, ...], encoding.PqPair]:
    """Require the exact 32-byte/empty-context positive before every derived rejection."""
    ids, pair = slh_pair_material()
    assert len(D) == 32
    assert slh.pq_pair_verify(D, ids, pair) is True
    return ids, pair


def test_signature_slh_acvp_subset_identity_provenance_and_no_32_byte_source() -> None:
    """The trimmed corpus has exact ids, original source hashes and public provenance."""
    data = slh_acvp()
    assert "NIST ACVP" in data["source"] and "FIPS 205" in data["source"]
    assert data["selection"]["original_case_counts"] == {"keygen": 10, "siggen": 52, "sigver": 42}
    assert data["selection"]["original_32_byte_message_count"] == 0
    expected_ids = {
        "keygen": [(1, 1), (1, 2)],
        "siggen": [(19, 161), (19, 162), (20, 170), (55, 474)],
        "sigver": [(19, 260), (19, 266), (20, 268), (20, 279)],
    }
    for mode, ids in expected_ids.items():
        source = data["corpora"][mode]["source"]
        assert len(bytes.fromhex(source["expected_sha256"])) == 32
        assert len(bytes.fromhex(source["prompt_sha256"])) == 32
        rows = data["corpora"][mode]["cases"]
        assert [(row["tgId"], row["tcId"]) for row in rows] == ids
        for row in rows:
            assert row["group"]["parameterSet"] == "SLH-DSA-SHA2-128s"
            assert row["group"]["tgId"] == row["tgId"]
            assert row["prompt"]["tcId"] == row["tcId"]
            assert len(bytes.fromhex(row["prompt"].get("message", ""))) != 32
    # Touch the tested verifier too: fixture-only success cannot count as oracle coverage.
    case = slh_case("siggen", 19, 162)
    assert (
        slh.verify(
            bytes.fromhex(case["prompt"]["sk"])[32:],
            bytes.fromhex(case["prompt"]["message"]),
            bytes.fromhex(case["result"]["signature"]),
        )
        is True
    )


@pytest.mark.parametrize("tc_id", [1, 2])
def test_signature_slh_acvp_keygen_exact_known_answer(tc_id: int) -> None:
    """Seed48 means skSeed || skPrf || pkSeed; keypair returns (sk64, pk32).

    This is the fixed interpretation of the seed/keypair layout left implicit
    by the public interface, pinned to two FIPS 205 key-generation cases.
    """
    case = slh_case("keygen", 1, tc_id)
    seed = b"".join(bytes.fromhex(case["prompt"][name]) for name in ("skSeed", "skPrf", "pkSeed"))
    expected = bytes.fromhex(case["result"]["sk"]), bytes.fromhex(case["result"]["pk"])
    assert len(seed) == 48
    assert slh.keypair(seed) == expected
    assert slh.keypair(seed) == expected


@pytest.mark.parametrize("tg_id,tc_id", [(19, 161), (19, 162), (55, 474)])
def test_signature_slh_acvp_pure_original_empty_nonempty_context_positive(tg_id: int, tc_id: int) -> None:
    """Original signatures verify on arbitrary-length messages with their exact contexts."""
    case = slh_case("siggen", tg_id, tc_id)
    prompt = case["prompt"]
    pk = bytes.fromhex(prompt["sk"])[32:]
    message, context = bytes.fromhex(prompt["message"]), bytes.fromhex(prompt["context"])
    signature = bytes.fromhex(case["result"]["signature"])
    assert slh.verify(pk, message, signature, context) is True
    if case["group"]["deterministic"]:
        assert slh.sign(bytes.fromhex(prompt["sk"]), message, context) == signature


@pytest.mark.parametrize("tg_id,tc_id,expected", [(19, 260, False), (19, 266, True), (20, 268, True), (20, 279, False)])
def test_signature_slh_acvp_sigver_original_verdict(tg_id: int, tc_id: int, expected: bool) -> None:
    """Independent ACVP sigver positives and negatives exercise pure and prehash paths."""
    case = slh_case("sigver", tg_id, tc_id)
    prompt = case["prompt"]
    pk, message = bytes.fromhex(prompt["pk"]), bytes.fromhex(prompt["message"])
    signature, context = bytes.fromhex(prompt["signature"]), bytes.fromhex(prompt["context"])
    assert case["result"]["testPassed"] is expected
    if case["group"]["preHash"] == "pure":
        actual = slh.verify(pk, message, signature, context)
    else:
        actual = slh.hash_verify(pk, message, signature, context=context, hash_alg=prompt["hashAlg"])
    assert actual is expected


def test_signature_slh_acvp_prehash_exact_known_answer_and_wrong_pure_mode() -> None:
    """A preserved prehash signature cannot be accepted in pure mode with the same inputs."""
    pinned_slh_prehash()
    case = slh_case("siggen", 20, 170)
    prompt = case["prompt"]
    assert (
        slh.verify(
            bytes.fromhex(prompt["sk"])[32:],
            bytes.fromhex(prompt["message"]),
            bytes.fromhex(case["result"]["signature"]),
            bytes.fromhex(prompt["context"]),
        )
        is False
    )


def test_signature_slh_v17_exact_32_byte_empty_context_positive() -> None:
    """The authority positive has exactly 32 message bytes and two distinct keys."""
    ids, pair = positive_slh_pair()
    assert slh.verify(pair.a.pk, D, pair.a.sig, b"") is True
    assert slh.verify(pair.b.pk, D, pair.b.sig, b"") is True
    assert slh.pq_pair_verify(D, ids, pair) is True


@pytest.mark.parametrize("field", ["pk", "signature", "message"])
def test_signature_slh_v17_changed_binding_false(field: str) -> None:
    """Mutate one byte of exactly one cryptographic input after a real positive control."""
    _, pair = positive_slh_pair()
    pk, message, signature = pair.a.pk, D, pair.a.sig
    if field == "pk":
        pk = flip(pk, 0)
    elif field == "message":
        message = flip(message, 0)
    else:
        signature = flip(signature, 0)
    assert slh.verify(pk, message, signature) is False


@pytest.mark.parametrize("leg", ["a", "b"])
def test_signature_slh_v17_resigned_nonempty_context_false(leg: str) -> None:
    """Only the selected signature uses the wrong context; its own-context control passes."""
    ids, pair = positive_slh_pair()
    _, contextual = slh_pair_material(D, b"context-binding-negative")
    chosen = getattr(contextual, leg)
    assert slh.verify(chosen.pk, D, chosen.sig, b"context-binding-negative") is True
    assert slh.verify(chosen.pk, D, chosen.sig, b"") is False
    assert slh.pq_pair_verify(D, ids, replace(pair, **{leg: chosen})) is False


@pytest.mark.parametrize("leg", ["a", "b"])
def test_signature_slh_v17_resigned_prehash_mode_false(leg: str) -> None:
    """A same-key, same-message, empty-context prehash signature fails pure authority."""
    ids, pair = positive_slh_pair()
    pinned_slh_prehash()
    sk, pk = pinned_slh_keys()[0 if leg == "a" else 1]
    signature = slh.hash_sign(sk, D, context=b"", hash_alg="SHA2-256")
    assert len(signature) == 7856
    assert slh.hash_verify(pk, D, signature, context=b"", hash_alg="SHA2-256") is True
    assert slh.verify(pk, D, signature, b"") is False
    wrong = replace(getattr(pair, leg), sig=signature)
    assert slh.pq_pair_verify(D, ids, replace(pair, **{leg: wrong})) is False


@pytest.mark.parametrize("indices", [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)])
def test_signature_pq_pair_all_ordered_positions_positive(indices: tuple[int, int]) -> None:
    """Authority binds keys to positions, while unused positions may remain zero."""
    ids, pair = positive_slh_pair()
    new_ids = [bytes(32)] * 4
    new_ids[indices[0]], new_ids[indices[1]] = ids[:2]
    relocated = encoding.PqPair(replace(pair.a, index=indices[0]), replace(pair.b, index=indices[1]))
    assert slh.pq_pair_verify(D, tuple(new_ids), relocated) is True


def test_signature_pq_pair_pd04_reversed_indices_false() -> None:
    """Reordering otherwise valid legs violates only the strictly increasing-index condition."""
    ids, pair = positive_slh_pair()
    assert slh.pq_pair_verify(D, ids, encoding.PqPair(pair.b, pair.a)) is False


def test_signature_pq_pair_pd04_equal_indices_false() -> None:
    """Repeating one genuine leg cannot create a two-position authorization."""
    ids, pair = positive_slh_pair()
    assert slh.pq_pair_verify(D, ids, encoding.PqPair(pair.a, pair.a)) is False


def test_signature_pq_pair_v11_pd04_equal_fingerprints_false() -> None:
    """Two positions with the same genuine key/signature isolate the distinct-fingerprint guard."""
    ids, pair = positive_slh_pair()
    repeated = encoding.PqPair(pair.a, replace(pair.a, index=1))
    duplicate_ids = (ids[0], ids[0], *ids[2:])
    assert slh.verify(repeated.a.pk, D, repeated.a.sig) is True
    assert slh.verify(repeated.b.pk, D, repeated.b.sig) is True
    assert slh.pq_pair_verify(D, duplicate_ids, repeated) is False


@pytest.mark.parametrize("index", [0, 1])
def test_signature_pq_pair_v12_pd04_zero_fingerprint_false(index: int) -> None:
    """Each selected fingerprint must be nonzero; all transport and signatures stay intact."""
    ids, pair = positive_slh_pair()
    changed = list(ids)
    changed[index] = bytes(32)
    assert slh.pq_pair_verify(D, tuple(changed), pair) is False


@pytest.mark.parametrize("leg", ["a", "b"])
def test_signature_pq_pair_v12_pd04_key_fingerprint_mismatch_false(leg: str) -> None:
    """Substitute a different genuinely signed key while retaining the selected slot fingerprint."""
    ids, pair = positive_slh_pair()
    selected, other = getattr(pair, leg), getattr(pair, "b" if leg == "a" else "a")
    replacement = encoding.PqSig(selected.index, other.pk, other.sig)
    assert slh.verify(replacement.pk, D, replacement.sig) is True
    assert slh.pq_pair_verify(D, ids, replace(pair, **{leg: replacement})) is False


@pytest.mark.parametrize("leg", ["a", "b"])
def test_signature_pq_pair_pd04_bad_signature_false(leg: str) -> None:
    """Corrupt each signature separately while preserving keys, fingerprints and order."""
    ids, pair = positive_slh_pair()
    chosen = getattr(pair, leg)
    wrong = replace(chosen, sig=flip(chosen.sig, 0))
    assert slh.pq_pair_verify(D, ids, replace(pair, **{leg: wrong})) is False


def test_signature_pq_pair_pd04_different_message_false() -> None:
    """The authority predicate verifies the supplied digest rather than a fixture constant."""
    ids, pair = positive_slh_pair()
    assert slh.pq_pair_verify(flip(D, 0), ids, pair) is False


@pytest.mark.parametrize("length", [0, 31, 33])
def test_signature_pq_pair_pd04_wrong_message_length_false_even_resigned(length: int) -> None:
    """Pure SLH accepts arbitrary messages; authority requires exactly 32 digest bytes."""
    positive_slh_pair()
    message = bytes(length)
    ids, pair = slh_pair_material(message)
    assert slh.verify(pair.a.pk, message, pair.a.sig) is True
    assert slh.verify(pair.b.pk, message, pair.b.sig) is True
    assert slh.pq_pair_verify(message, ids, pair) is False


@pytest.mark.parametrize("leg", ["a", "b"])
@pytest.mark.parametrize("index", [-1, 4, 255])
def test_signature_pq_pair_malformed_index_false_never_raise(leg: str, index: int) -> None:
    """Direct pure-predicate calls must not leak out-of-bounds indexing exceptions."""
    ids, pair = positive_slh_pair()
    assert slh.pq_pair_verify(D, ids, replace(pair, **{leg: replace(getattr(pair, leg), index=index)})) is False


@pytest.mark.parametrize("leg", ["a", "b"])
@pytest.mark.parametrize("field,length", [("pk", 31), ("pk", 33), ("sig", 7855), ("sig", 7857)])
def test_signature_pq_pair_malformed_key_signature_length_false(leg: str, field: str, length: int) -> None:
    """The pure authority function returns False for malformed byte buffers in either leg."""
    ids, pair = positive_slh_pair()
    chosen = getattr(pair, leg)
    changed = replace(chosen, **{field: bytes(length)})
    assert slh.pq_pair_verify(D, ids, replace(pair, **{leg: changed})) is False


def fips205_randomizer(sk: bytes, message: bytes, context: bytes = b"") -> bytes:
    """Recompute R of a deterministic pure SLH-DSA-SHA2-128s signature with hmac and hashlib only.

    R = Trunc16(HMAC-SHA-256(SK.prf, PK.seed || 0x00 || len(ctx) || ctx || M)); the
    deterministic variant uses PK.seed as its randomizer. sk = SK.seed || SK.prf || PK.seed || PK.root.
    """
    prefixed = b"\x00" + bytes([len(context)]) + context + message
    return hmac.new(sk[16:32], sk[32:48] + prefixed, hashlib.sha256).digest()[:16]


def test_signature_slh_v17_32_byte_randomizer_recomputed_without_signer() -> None:
    """The message encoding of the 32-byte positives is checked independently of the signer.

    The formula is first pinned on both deterministic ACVP cases, then applied to the
    fresh 32-byte digest: a signer that treats 32 bytes as a prehash or as the internal
    interface produces another R, which the ACVP pin alone cannot see.
    """
    for tg_id, tc_id in ((19, 161), (19, 162)):
        case = slh_case("siggen", tg_id, tc_id)
        prompt = case["prompt"]
        message, context = bytes.fromhex(prompt["message"]), bytes.fromhex(prompt["context"])
        expected = bytes.fromhex(case["result"]["signature"])
        assert fips205_randomizer(bytes.fromhex(prompt["sk"]), message, context) == expected[:16]
    _, pair = positive_slh_pair()
    for (sk, pk), leg in zip(pinned_slh_keys(), (pair.a, pair.b), strict=True):
        assert sk[32:] == pk
        assert leg.sig[:16] == fips205_randomizer(sk, D)
