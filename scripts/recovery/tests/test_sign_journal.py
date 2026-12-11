"""Regression tests for the write-before-sign anti-equivocation journal of `sign-update`."""

from __future__ import annotations

import dataclasses
import errno
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from scripts.recovery import cli, codec, crypto, descriptor, journal, signers
from scripts.recovery.tests.test_chain import _deployment

P256_SK_A = int.from_bytes(bytes.fromhex("11" * 32), "big")
P256_SK_B = int.from_bytes(bytes.fromhex("22" * 32), "big")
SECP_SK_C = bytes.fromhex("33" * 32)
SECP_SK_D = bytes.fromhex("44" * 32)
P256_SK_F = int.from_bytes(bytes.fromhex("66" * 32), "big")
P256_SK_G = int.from_bytes(bytes.fromhex("77" * 32), "big")

SALT_1 = bytes.fromhex("a1" * 32)
SALT_2 = bytes.fromhex("b2" * 32)

ENV_V0 = "GLAUX_JOURNAL_TEST_V0"
ENV_V1 = "GLAUX_JOURNAL_TEST_V1"
ENV_F = "GLAUX_JOURNAL_TEST_F"
ENV_G = "GLAUX_JOURNAL_TEST_G"


@pytest.fixture
def birth_descriptor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, bytes]:
    """Write a birth-only descriptor (update nonce 0) and export the signing keys to the environment."""
    dep = _deployment()
    seats = (
        signers.LocalP256Signer(P256_SK_A),
        signers.LocalWebAuthnP256Signer(P256_SK_B, rp_id="glaux.example"),
        signers.LocalSecp256k1Signer(SECP_SK_C, kind=crypto.KIND_SECP256K1_RAW),
        signers.LocalSecp256k1Signer(SECP_SK_D, kind=crypto.KIND_SECP256K1_EIP712),
    )
    account, c0, birth_seg = signers.build_birth_segment(seats, deployment=dep)
    desc = descriptor.RecoveryDescriptor(
        schema=descriptor.DESCRIPTOR_SCHEMA,
        protocol_version=descriptor.DEFAULT_PROTOCOL_VERSION,
        account=account,
        deployment=dep,
        birth=descriptor.BirthRecord(commitment=c0, segment_bytes=codec.encode_birth_segment(birth_seg), anchor=None),
        updates=(),
        snapshots=(),
    )
    desc_path = tmp_path / "desc.json"
    desc_path.write_text(descriptor.dump_descriptor_json(desc), encoding="utf-8")
    monkeypatch.setenv(ENV_V0, SECP_SK_C.hex())
    monkeypatch.setenv(ENV_V1, SECP_SK_D.hex())
    monkeypatch.setenv(ENV_F, P256_SK_F.to_bytes(32, "big").hex())
    monkeypatch.setenv(ENV_G, P256_SK_G.to_bytes(32, "big").hex())
    return desc_path, account


def _sign(
    desc_path: Path,
    out_path: Path,
    *,
    index: int = 1,
    salt: bytes = SALT_1,
    new_env: str = ENV_F,
    journal_path: Path | None = None,
) -> int:
    argv = [
        "sign-update",
        "--descriptor",
        str(desc_path),
        "--out",
        str(out_path),
        "--op",
        "REPLACE",
        "--index",
        str(index),
        "--new-salt",
        "0x" + salt.hex(),
        "--voter0-index",
        "2",
        "--voter0-kind",
        "3",
        "--voter0-env",
        ENV_V0,
        "--voter1-index",
        "3",
        "--voter1-kind",
        "4",
        "--voter1-env",
        ENV_V1,
        "--new-kind",
        "1",
        "--new-key-env",
        new_env,
    ]
    if journal_path is not None:
        argv += ["--journal", str(journal_path)]
    return cli.main(argv)


def _default_journal(desc_path: Path) -> Path:
    return desc_path.with_name("desc.sign-journal.json")


def _entries(path: Path) -> list[dict[str, object]]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["schema"] == journal.JOURNAL_SCHEMA
    return doc["entries"]


def _count_signatures(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Count every classical signature produced from here on; return the live counter."""
    calls: list[int] = []
    for cls in (signers.LocalSecp256k1Signer, signers.LocalP256Signer):
        original = cls.sign_digest

        def counting(self: object, account: bytes, digest: bytes, _original: object = original) -> codec.CurveSig:
            calls.append(1)
            return _original(self, account, digest)  # type: ignore[operator]

        monkeypatch.setattr(cls, "sign_digest", counting)
    return calls


def test_fresh_sign_writes_journal_entry_before_the_first_signature(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    desc_path, account = birth_descriptor
    journal_path = _default_journal(desc_path)
    out_path = tmp_path / "out.json"

    seen_at_sign: list[list[dict[str, object]]] = []
    original = signers.LocalSecp256k1Signer.sign_digest

    def observing(self: signers.LocalSecp256k1Signer, acct: bytes, digest: bytes) -> codec.CurveSig:
        # Every signature must find the entry already durable on disk.
        seen_at_sign.append(_entries(journal_path))
        return original(self, acct, digest)

    monkeypatch.setattr(signers.LocalSecp256k1Signer, "sign_digest", observing)

    assert _sign(desc_path, out_path) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["journal"] == str(journal_path)
    assert result["journal_entry"] == journal.STATUS_RECORDED
    assert out_path.exists()

    assert len(seen_at_sign) == 2  # both secp256k1 voters signed, each after the journal write
    f_slot = signers.LocalP256Signer(P256_SK_F).slot_hash
    expected_digest = crypto.config_digest(account, 1, crypto.OP_REPLACE, 1, f_slot, SALT_1)
    for snapshot in seen_at_sign:
        assert len(snapshot) == 1
        assert snapshot[0]["config_digest"] == "0x" + expected_digest.hex()

    (entry,) = _entries(journal_path)
    assert entry["account"] == "0x" + account.hex()
    assert entry["update_nonce"] == 1
    assert entry["op"] == "REPLACE"
    assert entry["index"] == 1
    assert entry["subject"] == "0x" + f_slot.hex()
    assert entry["new_salt"] == "0x" + SALT_1.hex()
    assert entry["config_digest"] == "0x" + expected_digest.hex()
    # The journaled update is the one the descriptor now carries.
    signed = descriptor.load_descriptor_json(out_path.read_text(encoding="utf-8"))
    block, _ = codec.parse_update_block(signed.updates[-1].block_bytes, 0)
    assert (block.op, block.index, block.new_salt) == (crypto.OP_REPLACE, 1, SALT_1)
    # No temporary file of the atomic write is left behind.
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]


@pytest.mark.parametrize("alias", ["same", "relative", "symlink", "hardlink"])
def test_descriptor_output_cannot_alias_the_sign_journal(
    birth_descriptor: tuple[Path, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, alias: str
) -> None:
    desc_path, _ = birth_descriptor
    journal_path = _default_journal(desc_path)
    assert _sign(desc_path, tmp_path / "signed.json") == 0
    before = journal_path.read_bytes()
    signatures = _count_signatures(monkeypatch)
    out = journal_path
    if alias == "relative":
        monkeypatch.chdir(tmp_path)
        out = Path(journal_path.name)
    elif alias == "symlink":
        out = tmp_path / "alias"
        out.symlink_to(journal_path)
    elif alias == "hardlink":
        out = tmp_path / "alias"
        out.hardlink_to(journal_path)
    assert _sign(desc_path, out) == 2
    assert signatures == []
    assert journal_path.read_bytes() == before


def test_failed_in_place_descriptor_replace_preserves_descriptor_and_journal(
    birth_descriptor: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    desc_path, _ = birth_descriptor
    before = desc_path.read_bytes()
    real_replace = os.replace

    def fail_descriptor_replace(src: Path, dst: Path) -> None:
        if dst == desc_path:
            raise OSError("descriptor write interrupted")
        real_replace(src, dst)

    with monkeypatch.context() as patch:
        patch.setattr(cli.os, "replace", fail_descriptor_replace)
        assert _sign(desc_path, desc_path) == 2
    assert "descriptor write interrupted" in capsys.readouterr().err
    assert desc_path.read_bytes() == before
    assert len(_entries(_default_journal(desc_path))) == 1
    assert not list(desc_path.parent.glob("*.tmp"))
    assert _sign(desc_path, desc_path) == 0
    assert json.loads(capsys.readouterr().out)["journal_entry"] == journal.STATUS_ALREADY_RECORDED
    assert len(descriptor.load_descriptor_json(desc_path.read_text(encoding="utf-8")).updates) == 1


def test_identical_re_sign_is_idempotent_and_leaves_journal_unchanged(
    birth_descriptor: tuple[Path, bytes], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    desc_path, _ = birth_descriptor
    journal_path = _default_journal(desc_path)

    assert _sign(desc_path, tmp_path / "first.json") == 0
    assert json.loads(capsys.readouterr().out)["journal_entry"] == journal.STATUS_RECORDED
    before = journal_path.read_bytes()

    # Another output path, same descriptor and same update: allowed, nothing new journaled.
    assert _sign(desc_path, tmp_path / "second.json") == 0
    assert json.loads(capsys.readouterr().out)["journal_entry"] == journal.STATUS_ALREADY_RECORDED
    assert journal_path.read_bytes() == before

    first = descriptor.load_descriptor_json((tmp_path / "first.json").read_text(encoding="utf-8"))
    second = descriptor.load_descriptor_json((tmp_path / "second.json").read_text(encoding="utf-8"))
    assert descriptor.validate_descriptor(first).commitment == descriptor.validate_descriptor(second).commitment


@pytest.mark.parametrize(
    ("index", "salt", "new_env", "differs_in"),
    [
        (1, SALT_2, ENV_F, "new_salt"),
        (0, SALT_1, ENV_F, "index"),
        (1, SALT_1, ENV_G, "subject"),
    ],
)
def test_conflicting_update_at_same_nonce_is_refused_before_signing_and_without_writing(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    index: int,
    salt: bytes,
    new_env: str,
    differs_in: str,
) -> None:
    desc_path, account = birth_descriptor
    journal_path = _default_journal(desc_path)
    assert _sign(desc_path, tmp_path / "first.json") == 0
    capsys.readouterr()
    before = journal_path.read_bytes()

    signatures = _count_signatures(monkeypatch)
    conflict_out = tmp_path / "conflict.json"
    assert _sign(desc_path, conflict_out, index=index, salt=salt, new_env=new_env) == 2
    err = capsys.readouterr().err
    assert "refusing to sign" in err
    assert "update_nonce 1" in err
    assert "0x" + account.hex() in err
    assert differs_in in err
    assert signatures == []
    assert not conflict_out.exists()
    assert journal_path.read_bytes() == before


def test_conflict_is_caught_through_a_shared_explicit_journal(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    desc_path, _ = birth_descriptor
    shared = tmp_path / "shared" / "account.journal.json"
    shared.parent.mkdir()
    # A copy of the descriptor elsewhere would get its own default journal: the shared one still catches it.
    copy_dir = tmp_path / "copy"
    copy_dir.mkdir()
    copy_path = copy_dir / "desc.json"
    copy_path.write_bytes(desc_path.read_bytes())

    assert _sign(desc_path, tmp_path / "a.json", journal_path=shared) == 0
    capsys.readouterr()
    before = shared.read_bytes()
    signatures = _count_signatures(monkeypatch)
    assert _sign(copy_path, tmp_path / "b.json", salt=SALT_2, journal_path=shared) == 2
    assert "refusing to sign" in capsys.readouterr().err
    assert signatures == []
    assert shared.read_bytes() == before
    assert not _default_journal(desc_path).exists()
    assert not (copy_dir / "desc.sign-journal.json").exists()


def test_signing_failure_after_journal_write_still_blocks_a_conflicting_retry(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    desc_path, _ = birth_descriptor
    journal_path = _default_journal(desc_path)

    def failing(self: signers.LocalSecp256k1Signer, acct: bytes, digest: bytes) -> codec.CurveSig:
        raise signers.SignerError("signing device disconnected")

    with monkeypatch.context() as patch:
        patch.setattr(signers.LocalSecp256k1Signer, "sign_digest", failing)
        assert _sign(desc_path, tmp_path / "failed.json") == 2
    assert "signing device disconnected" in capsys.readouterr().err
    assert not (tmp_path / "failed.json").exists()
    # The intent was persisted before the signer ran.
    (entry,) = _entries(journal_path)
    assert entry["update_nonce"] == 1
    assert entry["new_salt"] == "0x" + SALT_1.hex()
    before = journal_path.read_bytes()

    # A retry with different parameters at the same nonce is an equivocation attempt: refused.
    assert _sign(desc_path, tmp_path / "other.json", salt=SALT_2) == 2
    assert "refusing to sign" in capsys.readouterr().err
    assert journal_path.read_bytes() == before

    # A retry of the identical update goes through.
    assert _sign(desc_path, tmp_path / "retry.json") == 0
    assert json.loads(capsys.readouterr().out)["journal_entry"] == journal.STATUS_ALREADY_RECORDED
    assert journal_path.read_bytes() == before


def test_unreadable_or_malformed_journal_fails_closed(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    desc_path, _ = birth_descriptor
    journal_path = _default_journal(desc_path)
    signatures = _count_signatures(monkeypatch)
    for text in (
        "not json",
        "[]",
        json.dumps({"schema": "other", "entries": []}),
        json.dumps({"schema": journal.JOURNAL_SCHEMA, "entries": [{"account": "0x00"}]}),
        '{"schema": "' + journal.JOURNAL_SCHEMA + '", "entries": [], "entries": []}',
    ):
        journal_path.write_text(text, encoding="utf-8")
        assert _sign(desc_path, tmp_path / "out.json") == 2
        assert "sign journal" in capsys.readouterr().err
        assert journal_path.read_text(encoding="utf-8") == text
    assert signatures == []
    assert not (tmp_path / "out.json").exists()

    assert cli.main(
        [
            "sign-update",
            "--descriptor",
            str(desc_path),
            "--out",
            str(tmp_path / "out.json"),
            "--journal",
            " ",
            "--op",
            "REPLACE",
            "--index",
            "1",
            "--new-salt",
            "0x" + SALT_1.hex(),
            "--voter0-index",
            "2",
            "--voter0-kind",
            "3",
            "--voter0-env",
            ENV_V0,
            "--voter1-index",
            "3",
            "--voter1-kind",
            "4",
            "--voter1-env",
            ENV_V1,
            "--new-kind",
            "1",
            "--new-key-env",
            ENV_F,
        ]
    ) == 2
    assert "--journal was given an empty path" in capsys.readouterr().err


def test_missing_fcntl_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "fcntl", None)
    with pytest.raises(journal.JournalError, match="sign journal locking requires POSIX fcntl"):
        with journal._locked(tmp_path / "journal.json"):
            pytest.fail("the journal was opened without a lock")


@pytest.mark.parametrize("operation", ["open", "fsync"])
@pytest.mark.parametrize("error_number", [errno.EINVAL, errno.EIO])
def test_directory_sync_only_ignores_unsupported_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str, error_number: int
) -> None:
    def fail(*args: object) -> None:
        raise OSError(error_number, os.strerror(error_number))

    with monkeypatch.context() as patch:
        patch.setattr(journal.os, operation, fail)
        if error_number == errno.EINVAL:
            journal._fsync_directory(tmp_path)
        else:
            with pytest.raises(journal.JournalError, match="failed syncing sign journal directory") as exc:
                journal._fsync_directory(tmp_path)
            assert isinstance(exc.value.__cause__, OSError)
            assert exc.value.__cause__.errno == errno.EIO


@pytest.mark.parametrize(
    ("field", "value", "error_field"),
    [
        ("account", "0x" + "12" * 19, "account"),
        ("subject", "0x" + "zz" * 32, "subject"),
        ("new_salt", "12" * 32, "new_salt"),
        ("base_commitment", "0x" + "12" * 31, "base_commitment"),
        ("pq_root", "0x" + "12" * 33, "pq_root"),
        ("old_salt", "0x" + "12 " * 32, "old_salt"),
        ("config_digest", "0x" + "12" * 31, "config_digest"),
        ("update_identity", "0x" + "g1" * 32, "update_identity"),
        ("update_identity", "0x" + "00" * 32, "update_identity"),
        ("new_salt", "0x" + "12" * 32, "update_identity"),
        ("op", "UNKNOWN", "op"),
        ("update_nonce", 1 << 256, "update_nonce"),
        ("index", 256, "index"),
    ],
)
def test_load_rejects_malformed_or_tampered_records(
    tmp_path: Path, field: str, value: object, error_field: str
) -> None:
    intent = signers.UpdateIntent(
        account=b"\x11" * 20,
        update_nonce=1,
        op=crypto.OP_REPLACE,
        index=0,
        subject=b"\x22" * 32,
        new_salt=SALT_1,
        base_commitment=b"\x33" * 32,
        pq_root=crypto.ZERO_WORD,
        old_salt=crypto.ZERO_WORD,
        config_digest=b"\x44" * 32,
    )
    path = tmp_path / "journal.json"
    record = journal.intent_record(intent)
    record[field] = value
    path.write_text(json.dumps({"schema": journal.JOURNAL_SCHEMA, "entries": [record]}), encoding="utf-8")

    with pytest.raises(journal.JournalError, match=rf"entries\[0\]\.{error_field}\b"):
        journal.load_journal(path)


def test_failed_atomic_replace_keeps_previous_journal_and_signs_nothing(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    desc_path, _ = birth_descriptor
    journal_path = _default_journal(desc_path)
    synced: list[int] = []
    real_fsync = os.fsync

    def recording_fsync(fd: int) -> None:
        synced.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(journal.os, "fsync", recording_fsync)

    def failing_replace(src: object, dst: object) -> None:
        raise OSError("disk full")

    signatures = _count_signatures(monkeypatch)
    with monkeypatch.context() as patch:
        patch.setattr(journal.os, "replace", failing_replace)
        assert _sign(desc_path, tmp_path / "out.json") == 2
    assert "failed writing sign journal" in capsys.readouterr().err
    assert synced, "the temporary journal must be fsynced before it replaces the journal"
    assert signatures == []
    assert not journal_path.exists()
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]


def test_identical_retry_requires_successful_journal_directory_sync(
    birth_descriptor: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    desc_path, _ = birth_descriptor
    journal_path = _default_journal(desc_path)
    out = tmp_path / "out.json"
    signatures = _count_signatures(monkeypatch)
    real_fsync = os.fsync

    def failing_directory_fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        real_fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(journal.os, "fsync", failing_directory_fsync)
        assert _sign(desc_path, out) == 2
        assert "failed syncing sign journal directory" in capsys.readouterr().err
        before = journal_path.read_bytes()
        inode = journal_path.stat().st_ino

        assert _sign(desc_path, out) == 2
        assert "failed syncing sign journal directory" in capsys.readouterr().err
        assert not out.exists()
        assert signatures == []

    assert _sign(desc_path, out) == 0
    assert json.loads(capsys.readouterr().out)["journal_entry"] == journal.STATUS_ALREADY_RECORDED
    assert len(signatures) == 3
    assert out.exists()
    assert journal_path.read_bytes() == before
    assert journal_path.stat().st_ino == inode


def test_build_update_block_calls_before_sign_with_the_digest_and_aborts_on_error() -> None:
    dep = _deployment()
    seats = (
        signers.LocalP256Signer(P256_SK_A),
        signers.LocalWebAuthnP256Signer(P256_SK_B, rp_id="glaux.example"),
        signers.LocalSecp256k1Signer(SECP_SK_C, kind=crypto.KIND_SECP256K1_RAW),
        signers.LocalSecp256k1Signer(SECP_SK_D, kind=crypto.KIND_SECP256K1_EIP712),
    )
    account, c0, birth_seg = signers.build_birth_segment(seats, deployment=dep)
    state0 = descriptor.validate_descriptor(
        descriptor.RecoveryDescriptor(
            schema=descriptor.DESCRIPTOR_SCHEMA,
            protocol_version=descriptor.DEFAULT_PROTOCOL_VERSION,
            account=account,
            deployment=dep,
            birth=descriptor.BirthRecord(
                commitment=c0, segment_bytes=codec.encode_birth_segment(birth_seg), anchor=None
            ),
            updates=(),
            snapshots=(),
        )
    )
    new_signer = signers.LocalP256Signer(P256_SK_F)
    intents: list[signers.UpdateIntent] = []
    signers.build_update_block(
        state0,
        voter0=(2, seats[2]),
        voter1=(3, seats[3]),
        op=crypto.OP_REPLACE,
        index=1,
        new_salt=SALT_1,
        new_signer=new_signer,
        before_sign=intents.append,
    )
    (intent,) = intents
    assert intent.account == account
    assert intent.update_nonce == 1
    assert intent.base_commitment == state0.commitment
    assert intent.config_digest == crypto.config_digest(
        account, 1, crypto.OP_REPLACE, 1, new_signer.slot_hash, SALT_1
    )
    assert journal.update_identity(intent) != journal.update_identity(dataclasses.replace(intent, new_salt=SALT_2))
    assert journal.update_identity(intent) != journal.update_identity(
        dataclasses.replace(intent, base_commitment=crypto.ZERO_WORD)
    )

    class Refused(Exception):
        pass

    class ExplodingSigner:
        kind = seats[2].kind
        public_key = seats[2].public_key
        slot_hash = seats[2].slot_hash

        def sign_digest(self, acct: bytes, digest: bytes) -> codec.CurveSig:
            raise AssertionError("signed after before_sign refused")

    def refuse(_intent: signers.UpdateIntent) -> None:
        raise Refused

    with pytest.raises(Refused):
        signers.build_update_block(
            state0,
            voter0=(2, ExplodingSigner()),
            voter1=(3, seats[3]),
            op=crypto.OP_REPLACE,
            index=1,
            new_salt=SALT_1,
            new_signer=new_signer,
            before_sign=refuse,
        )

    # Invalid input is rejected before the hook runs, so a typo never takes the nonce in the journal.
    with pytest.raises(signers.SignerError):
        signers.build_update_block(
            state0,
            voter0=(2, seats[2]),
            voter1=(3, seats[3]),
            op=crypto.OP_REPLACE,
            index=7,
            new_salt=SALT_1,
            new_signer=new_signer,
            before_sign=refuse,
        )
