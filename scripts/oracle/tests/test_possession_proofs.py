"""Possession proofs at the account boundary, and the public signatures used in the corpus."""

import pytest
from eth_utils import keccak

from scripts.oracle import gen_machine
from scripts.oracle.glaux_oracle import slh
from scripts.oracle.tests import birth_support as b
from scripts.oracle.tests import support as s
from scripts.oracle.tests import world_support as w


def test_machine_signature_fixture() -> None:
    rows = gen_machine.saved_signatures()
    assert rows
    for public, signatures in rows.items():
        pk = bytes.fromhex(public)
        assert signatures
        for message, signature in signatures.items():
            digest = bytes.fromhex(message)
            assert len(digest) == 32
            assert slh.verify(pk, digest, bytes.fromhex(signature))


def test_machine_signature_fixture_holds_the_deterministic_signatures_of_the_seed_keys() -> None:
    """Each saved signature opens with the randomizer of the deterministic variant for its seed key.

    With the randomizer fixed, a signature that verifies has no second form short of a hash collision: together
    with the verification above, this pins every saved signature to the output of `slh.sign` without signing again.
    """
    secrets = {gen_machine.slh_pk(index).hex(): gen_machine.slh_key(index)[0] for index in range(8)}
    rows = gen_machine.saved_signatures()
    assert set(rows) <= set(secrets)
    for public, signatures in rows.items():
        sk = secrets[public]
        sk_prf, pk_seed = sk[slh.N : 2 * slh.N], sk[2 * slh.N : 3 * slh.N]
        for message, signature in signatures.items():
            randomizer = slh._prf_msg(sk_prf, pk_seed, slh._pure_message(b"", bytes.fromhex(message)))
            assert bytes.fromhex(signature)[: slh.N] == randomizer


def test_missing_machine_signature_stops_the_generation(monkeypatch: pytest.MonkeyPatch) -> None:
    """A digest without a saved signature is an error that names the key and the digest; nothing is signed."""
    monkeypatch.setattr(gen_machine, "saved_signatures", lambda: {})
    with pytest.raises(ValueError, match="missing machine SLH fixture for key 0, digest " + "00" * 32):
        gen_machine.fixture_signature(0, bytes(32))


@pytest.mark.parametrize("family", ["birth", "reserve", "certificate"])
def test_possession_proof_at_account_boundary(family: str) -> None:
    signer = w.PqSigner()
    if family == "birth":
        cfg = b.config(pattern=1)
        before = w.make_world(cfg, anchored=False)
        data = w.sel("initialize") + b.birth(cfg)
        d = w.digest(b.BIRTHPQ, cfg.address, ["bytes32", "uint8", "bytes32"], [cfg.c, 0, cfg.key_ids[0]])
    elif family == "reserve":
        cfg = b.config()
        before = w.make_world(cfg)
        block, after = b.reserve_update(cfg, b.ids(1))
        data = w.sel("config") + block
        cd = w.digest(
            w.CONFIG_TYPE,
            cfg.address,
            ["uint16", "uint8", "uint8", "bytes32", "bytes32"],
            [1, 4, 0, after.pq_root, after.salt],
        )
        d = w.digest(
            b.RESERVEKEY,
            cfg.address,
            ["bytes32", "bytes32", "bytes32", "uint8", "bytes32"],
            [cd, cfg.pq_root, after.pq_root, 0, after.key_ids[0]],
        )
    else:
        cfg = w.pq_config(signer)
        before = w.make_world(cfg)
        block, after = b.certificate(cfg, (keccak(signer.public(4)), *cfg.key_ids[1:]), signer)
        data = w.pq_certs((block,))
        d = w.digest(
            b.CERTKEY,
            cfg.address,
            ["bytes32", "bytes32", "uint8", "bytes32"],
            [cfg.pq_root, after.pq_root, 0, after.key_ids[0]],
        )
    pk, sig = data[-7888:-7856], data[-7856:]
    assert slh.verify(pk, d, sig)
    assert w.run(before, data).status == "success"
    for invalid in (b.placeholder(pk, d), signer.sign(7, d), signer.sign(b.signing_index(pk), s.flip(d, 0))):
        w.assert_revert(w.run(before, data[:-7856] + invalid), before, "BadAuth")
    w.assert_revert(w.run(before, data[:-1]), before, "BadEncoding")
