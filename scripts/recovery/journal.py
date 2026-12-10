"""Write-before-sign journal that keeps `sign-update` from signing two different updates at one update nonce.

A classical update is chain-neutral: its `GlauxConfig` digest binds `(account, update_nonce, op, index, subject,
new_salt)` and no chain id, so one signed update is valid on every chain the account lives on. Two different updates
signed at the same `(account, update_nonce)` would let each chain take a different branch of the configuration
history. The journal therefore keys its entries by `(account, update_nonce)`, which covers every chain id at once.

Before any key signs, `record_intent` loads the journal and:

- records the intent and writes the journal durably (temporary file, `fsync`, `os.replace`) when the slot is free;
- accepts the intent without writing when the slot holds the identical intent (idempotent re-signing);
- raises `EquivocationError` and leaves the journal untouched when the slot holds a different intent.

Because the entry is on disk before the first signature, a signing failure part way through still leaves the slot
taken: a retry with different parameters is refused rather than producing a conflicting signature.
"""

from __future__ import annotations

import errno
import json
import os
import re
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

from . import crypto, signers

JOURNAL_SCHEMA: Final = "glaux-recovery-sign-journal/v1"
_IDENTITY_DOMAIN: Final = b"glaux-recovery-sign-journal/update-identity/v1"
_RECORD_FIELDS: Final = (
    "account",
    "update_nonce",
    "op",
    "index",
    "subject",
    "new_salt",
    "base_commitment",
    "pq_root",
    "old_salt",
    "config_digest",
    "update_identity",
)

STATUS_RECORDED: Final = "recorded"
STATUS_ALREADY_RECORDED: Final = "already-recorded"


class JournalError(ValueError):
    """Raised when the journal cannot be read, is malformed, or cannot be written."""


class EquivocationError(JournalError):
    """Raised when a different update was already journaled at the same `(account, update_nonce)`."""


def update_identity(intent: signers.UpdateIntent) -> bytes:
    """Return the 32-byte fingerprint of every field of `intent`, the operation digest included."""
    return crypto.keccak(
        _IDENTITY_DOMAIN
        + crypto.require_bytes("account", intent.account, crypto.ADDRESS_LEN)
        + intent.update_nonce.to_bytes(32, "big")
        + intent.op.to_bytes(1, "big")
        + intent.index.to_bytes(1, "big")
        + crypto.require_bytes("subject", intent.subject, crypto.WORD_LEN)
        + crypto.require_bytes("new_salt", intent.new_salt, crypto.WORD_LEN)
        + crypto.require_bytes("base_commitment", intent.base_commitment, crypto.WORD_LEN)
        + crypto.require_bytes("pq_root", intent.pq_root, crypto.WORD_LEN)
        + crypto.require_bytes("old_salt", intent.old_salt, crypto.WORD_LEN)
        + crypto.require_bytes("config_digest", intent.config_digest, crypto.WORD_LEN)
    )


def intent_record(intent: signers.UpdateIntent) -> dict[str, object]:
    """Return the journal entry of `intent`."""
    return {
        "account": "0x" + intent.account.hex(),
        "update_nonce": intent.update_nonce,
        "op": crypto.OP_NAMES[intent.op],
        "index": intent.index,
        "subject": "0x" + intent.subject.hex(),
        "new_salt": "0x" + intent.new_salt.hex(),
        "base_commitment": "0x" + intent.base_commitment.hex(),
        "pq_root": "0x" + intent.pq_root.hex(),
        "old_salt": "0x" + intent.old_salt.hex(),
        "config_digest": "0x" + intent.config_digest.hex(),
        "update_identity": "0x" + update_identity(intent).hex(),
    }


def _slot_key(record: dict[str, object]) -> tuple[str, int]:
    account = record["account"]
    nonce = record["update_nonce"]
    assert isinstance(account, str) and isinstance(nonce, int)
    return account.lower(), nonce


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise JournalError(f"sign journal has duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def _record_uint(value: object, label: str, bits: int) -> int:
    if type(value) is not int or not 0 <= value < (1 << bits):
        raise JournalError(f"{label} must be an unsigned {bits}-bit integer")
    return value


def _record_hex(value: object, label: str, length: int) -> bytes:
    if type(value) is not str or len(value) != 2 + 2 * length or re.fullmatch(r"0x[0-9a-fA-F]+", value) is None:
        raise JournalError(f"{label} must be a {length}-byte 0x-prefixed hex string")
    return bytes.fromhex(value[2:])


def _check_record(raw: object, position: int) -> dict[str, object]:
    label = f"sign journal entries[{position}]"
    if type(raw) is not dict:
        raise JournalError(f"{label} must be an object")
    if set(raw) != set(_RECORD_FIELDS):
        raise JournalError(f"{label} must have exactly the fields {list(_RECORD_FIELDS)}")
    op = raw["op"]
    if type(op) is not str or op not in crypto.NAME_TO_OP:
        raise JournalError(f"{label}.op must be one of {list(crypto.NAME_TO_OP)}")
    intent = signers.UpdateIntent(
        account=_record_hex(raw["account"], f"{label}.account", crypto.ADDRESS_LEN),
        update_nonce=_record_uint(raw["update_nonce"], f"{label}.update_nonce", 256),
        op=crypto.NAME_TO_OP[op],
        index=_record_uint(raw["index"], f"{label}.index", 8),
        subject=_record_hex(raw["subject"], f"{label}.subject", crypto.WORD_LEN),
        new_salt=_record_hex(raw["new_salt"], f"{label}.new_salt", crypto.WORD_LEN),
        base_commitment=_record_hex(raw["base_commitment"], f"{label}.base_commitment", crypto.WORD_LEN),
        pq_root=_record_hex(raw["pq_root"], f"{label}.pq_root", crypto.WORD_LEN),
        old_salt=_record_hex(raw["old_salt"], f"{label}.old_salt", crypto.WORD_LEN),
        config_digest=_record_hex(raw["config_digest"], f"{label}.config_digest", crypto.WORD_LEN),
    )
    saved_identity = _record_hex(raw["update_identity"], f"{label}.update_identity", crypto.WORD_LEN)
    record = intent_record(intent)
    if record["update_identity"] != "0x" + saved_identity.hex():
        raise JournalError(f"{label}.update_identity does not match the recorded update")
    return record


def load_journal(path: Path) -> list[dict[str, object]]:
    """Return the entries of the journal at `path`, or an empty list when the file does not exist.

    A journal that exists but cannot be parsed fails: reading it as empty would drop the record of what was signed.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise JournalError(f"failed reading sign journal {path}: {exc}") from exc
    try:
        doc = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except JournalError:
        raise
    except (ValueError, RecursionError) as exc:
        raise JournalError(f"sign journal {path} is not valid JSON: {exc}") from exc
    if type(doc) is not dict or set(doc) != {"schema", "entries"}:
        raise JournalError(f"sign journal {path} must be an object with exactly 'schema' and 'entries'")
    if doc["schema"] != JOURNAL_SCHEMA:
        raise JournalError(f"sign journal {path} has schema {doc['schema']!r}, expected {JOURNAL_SCHEMA!r}")
    entries = doc["entries"]
    if type(entries) is not list:
        raise JournalError(f"sign journal {path}: 'entries' must be a list")
    records = [_check_record(raw, pos) for pos, raw in enumerate(entries)]
    seen: set[tuple[str, int]] = set()
    for record in records:
        key = _slot_key(record)
        if key in seen:
            raise JournalError(f"sign journal {path} lists account {key[0]} update_nonce {key[1]} twice")
        seen.add(key)
    return records


def write_journal_atomic(path: Path, records: list[dict[str, object]]) -> None:
    """Write `records` to `path` durably: temporary file in the same directory, `fsync`, then `os.replace`."""
    doc = {"schema": JOURNAL_SCHEMA, "entries": sorted(records, key=_slot_key)}
    data = json.dumps(doc, indent=2) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", delete=False
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    except OSError as exc:
        raise JournalError(f"failed writing sign journal {path}: {exc}") from exc
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
    _fsync_directory(path.parent)


def _fsync_directory(directory: Path) -> None:
    """Persist the directory entry changed by `os.replace` if directory sync is supported."""
    try:
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EBADF):
            raise JournalError(f"failed syncing sign journal directory {directory}: {exc}") from exc


@contextmanager
def _locked(path: Path) -> Iterator[None]:
    """Hold an exclusive POSIX advisory lock on `<journal>.lock` across load, check and write."""
    try:
        import fcntl
    except ImportError as exc:
        raise JournalError("sign journal locking requires POSIX fcntl") from exc
    lock_path = path.with_name(path.name + ".lock")
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as exc:
        raise JournalError(f"failed opening sign journal lock {lock_path}: {exc}") from exc
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def record_intent(path: Path, intent: signers.UpdateIntent) -> str:
    """Journal `intent` before it is signed; return `STATUS_RECORDED` or `STATUS_ALREADY_RECORDED`.

    Raises `EquivocationError`, without writing, when another intent holds the same `(account, update_nonce)`.
    """
    record = intent_record(intent)
    key = _slot_key(record)
    with _locked(path):
        records = load_journal(path)
        for existing in records:
            if _slot_key(existing) != key:
                continue
            if existing == record:
                # A previous replace can be visible even when syncing the directory failed.
                _fsync_directory(path.parent)
                return STATUS_ALREADY_RECORDED
            differing = [name for name in _RECORD_FIELDS if existing[name] != record[name]]
            raise EquivocationError(
                f"refusing to sign: sign journal {path} already holds a different update for account {key[0]} at "
                f"update_nonce {key[1]} (differs in {differing}; journaled update_identity "
                f"{existing['update_identity']}, requested {record['update_identity']}). Signing it would equivocate: "
                "a signed update is valid on every chain of the account."
            )
        write_journal_atomic(path, [*records, record])
    return STATUS_RECORDED
