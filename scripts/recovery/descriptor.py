"""Versioned v1 non-secret Recovery Descriptor schema, strict parser, and validator."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from enum import Enum
from typing import Final

from eth_utils import to_checksum_address

from . import codec, crypto, signatures

DESCRIPTOR_SCHEMA: Final = "glaux.recovery-descriptor.v1"
# Protocol version written into a descriptor that is built without an explicit one.
DEFAULT_PROTOCOL_VERSION: Final = "0.6.0"
# Schema of the deployment manifest a release publishes: the CREATE2 addresses and runtime code hashes of its
# components.
RELEASE_MANIFEST_SCHEMA: Final = "create2-dag-manifest/1"
_LOWER_HEX_RE: Final = re.compile(r"0x[0-9a-f]*")
_ANY_HEX_RE: Final = re.compile(r"0x[0-9a-fA-F]*")
# Role of a manifest node -> field of `DeploymentRef`. `GlauxEntry` is named `E` in the node list and `Entry` in the
# address table of the manifests published so far: both names are read in both places.
_RELEASE_ROLE_FIELDS: Final[dict[str, str]] = {
    "F": "p256_soft",
    "V": "slh_verifier",
    "C": "checks",
    "R": "cold",
    "I": "implementation",
    "E": "entry",
    "Entry": "entry",
}
_RELEASE_COMPONENT_FIELDS: Final = ("implementation", "entry", "p256_soft", "slh_verifier", "checks", "cold")

_TOP_KEYS: Final = frozenset(
    {"schema", "protocol_version", "account", "deployment", "birth", "updates", "pq_changes", "snapshots", "migra"}
)
# A descriptor without certificates omits `pq_changes`: v1 documents written before the field existed stay valid.
_OPTIONAL_TOP_KEYS: Final = frozenset({"pq_changes", "migra"})
_PQ_CHANGE_KEYS: Final = frozenset({"after_update_nonce", "pq_epoch", "key_ids", "certificate"})
# A change written before certificates were recorded omits `certificate`: it replays without signature checks only.
_OPTIONAL_PQ_CHANGE_KEYS: Final = frozenset({"certificate"})
_DEPLOYMENT_KEYS: Final = frozenset(
    {"deployer", "implementation", "entry", "p256_soft", "slh_verifier", "checks", "cold", "init_hash"}
)
_ANCHOR_KEYS: Final = frozenset({"chain_id", "block_number", "tx_hash"})
_BIRTH_KEYS: Final = frozenset({"commitment", "segment_bytes", "anchor"})
_UPDATE_KEYS: Final = frozenset({"update_nonce", "op", "block_bytes", "published_on"})
_SNAPSHOT_KEYS: Final = frozenset(
    {
        "chain_id",
        "block_number",
        "block_hash",
        "update_nonce",
        "pq_epoch",
        "commitment",
        "pq_root",
        "mode_pq",
        "upgrade",
        "migra",
    }
)


class DescriptorError(ValueError):
    """Raised when a Recovery Descriptor fails schema or cryptographic validation."""


class EquivocationError(DescriptorError):
    """Raised when two conflicting updates share the same `update_nonce`."""


@dataclass(frozen=True, slots=True)
class DeploymentRef:
    """Canonical contract addresses and clone `initHash` for the descriptor."""

    deployer: bytes
    implementation: bytes
    entry: bytes
    p256_soft: bytes
    slh_verifier: bytes
    checks: bytes
    cold: bytes
    init_hash: bytes


@dataclass(frozen=True, slots=True)
class ReleaseManifest:
    """Deployment pinned by a release manifest: its addresses, its runtime code hashes and its canonical flag.

    `runtime_codehashes` pairs each component field of `DeploymentRef` with `keccak256` of the runtime code the
    manifest publishes for it. `canonical` is False for a candidate deployment that no release has made canonical.
    """

    deployment: DeploymentRef
    canonical: bool
    runtime_codehashes: tuple[tuple[str, bytes], ...]


@dataclass(frozen=True, slots=True)
class TxAnchor:
    """On-chain transaction location reference (non-secret)."""

    chain_id: int
    block_number: int
    tx_hash: bytes


@dataclass(frozen=True, slots=True)
class BirthRecord:
    """Immutable account birth record."""

    commitment: bytes
    segment_bytes: bytes
    anchor: TxAnchor | None = None


@dataclass(frozen=True, slots=True)
class UpdateRecord:
    """Signed configuration transition record ordered by `update_nonce`."""

    update_nonce: int
    op: str
    block_bytes: bytes
    published_on: tuple[TxAnchor, ...] = ()


@dataclass(frozen=True, slots=True)
class PqChangeRecord:
    """Reserve change of one certificate (`PqChanged`), placed between the signed updates of the history.

    A certificate moves `pqEpoch`, the reserve fingerprints and `pqRoot` without incrementing `updateNonce`, and with
    `MODE_PQ` clear it re-commits the current slots and salt under the new root (Specification §7.7). The update that
    follows opens that root, so the replay must apply the certificate first. `after_update_nonce` is the
    `update_nonce` of the last update applied before the certificate, 0 when it follows the birth directly.

    `certificate` is the signed certificate behind the change: an encoded `PqCertificate` under the `PqOpening` of
    the reserve it is applied to (`codec.certificate_pq_form`), the chain-neutral form, since the opening is transport.
    Its pair signs `GlauxPqCert(oldPqRoot, newPqRoot)` and every key it adds signs `GlauxPqCertKey`, so the record is
    verified offline like an update. A record without one (`b""`) replays only with `verify_signatures=False`.
    """

    after_update_nonce: int
    pq_epoch: int
    key_ids: tuple[bytes, ...]
    certificate: bytes = b""


@dataclass(frozen=True, slots=True)
class UpgradeSnapshot:
    """Core and preserved scheme records at one block."""

    epoch: int
    target: bytes
    code_hash: bytes
    scheme: bytes
    scheme_epoch: int
    scheme_code_hash: bytes
    publication_key: bytes


class _Missing(Enum):
    UPGRADE = "upgrade omitted"


@dataclass(frozen=True, slots=True)
class NetworkSnapshot:
    """Pinned per-network account state snapshot."""

    chain_id: int
    block_number: int
    block_hash: bytes
    update_nonce: int
    pq_epoch: int
    commitment: bytes
    pq_root: bytes
    mode_pq: bool
    # Historical snapshots did not report upgrade state. Explicit null pins a base copy.
    upgrade: UpgradeSnapshot | None | _Missing = _Missing.UPGRADE
    migra: bytes | None = None


@dataclass(frozen=True, slots=True)
class RecoveryDescriptor:
    """Complete versioned v1 Recovery Descriptor.

    `pq_changes` lists the certificates of the history in order. It is empty for an account that never ran one.
    """

    schema: str
    protocol_version: str
    account: bytes
    deployment: DeploymentRef
    birth: BirthRecord
    updates: tuple[UpdateRecord, ...]
    snapshots: tuple[NetworkSnapshot, ...]
    pq_changes: tuple[PqChangeRecord, ...] = ()
    migra: bytes | None = None


@dataclass(frozen=True, slots=True)
class DerivedAccountState:
    """Expected deterministic state obtained by replaying birth + updates."""

    account: bytes
    n: int
    slot_hashes: tuple[bytes, ...]
    pq_epoch: int
    key_ids: tuple[bytes, ...]
    pq_root: bytes
    salt: bytes
    commitment: bytes
    update_nonce: int
    module_config: crypto.ModuleConfig = crypto.ModuleConfig()
    module_epoch: int = 0


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise DescriptorError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def _as_dict(
    value: object,
    expected_keys: frozenset[str],
    label: str,
    *,
    optional_keys: frozenset[str] = frozenset(),
) -> dict[str, object]:
    if type(value) is not dict:
        raise DescriptorError(f"{label} must be an object")
    unknown = set(value) - expected_keys
    if unknown:
        raise DescriptorError(f"{label} contains unknown fields: {sorted(unknown)}")
    missing = expected_keys - optional_keys - set(value)
    if missing:
        raise DescriptorError(f"{label} missing required fields: {sorted(missing)}")
    return value


def _as_str(value: object, label: str) -> str:
    if type(value) is not str or not value:
        raise DescriptorError(f"{label} must be a non-empty string")
    return value


def _as_int(value: object, label: str, *, minimum: int = 0, bits: int = 256) -> int:
    if type(value) is not int:
        raise DescriptorError(f"{label} must be an integer, not {type(value).__name__}")
    if value < minimum or value >= (1 << bits):
        raise DescriptorError(f"{label} out of range: {value}")
    return value


def _as_bool(value: object, label: str) -> bool:
    if type(value) is not bool:
        raise DescriptorError(f"{label} must be a boolean")
    return value


def _as_hex(value: object, label: str, *, exact_len: int | None = None, min_len: int = 0) -> bytes:
    text = _as_str(value, label)
    if _LOWER_HEX_RE.fullmatch(text) is None or len(text) % 2 != 0:
        raise DescriptorError(f"{label} must be lowercase even-length 0x-prefixed hex")
    raw = bytes.fromhex(text[2:])
    if exact_len is not None and len(raw) != exact_len:
        raise DescriptorError(f"{label} must be {exact_len} bytes, got {len(raw)}")
    if len(raw) < min_len:
        raise DescriptorError(f"{label} must be at least {min_len} bytes")
    return raw


def _parse_anchor(obj: object, label: str) -> TxAnchor:
    mapping = _as_dict(obj, _ANCHOR_KEYS, label)
    return TxAnchor(
        chain_id=_as_int(mapping["chain_id"], f"{label}.chain_id", minimum=1, bits=256),
        block_number=_as_int(mapping["block_number"], f"{label}.block_number", minimum=0, bits=64),
        tx_hash=_as_hex(mapping["tx_hash"], f"{label}.tx_hash", exact_len=crypto.WORD_LEN),
    )


def _format_anchor(anchor: TxAnchor) -> dict[str, object]:
    return {
        "chain_id": anchor.chain_id,
        "block_number": anchor.block_number,
        "tx_hash": "0x" + anchor.tx_hash.hex(),
    }


def _hex(raw: bytes) -> str:
    return "0x" + raw.hex()


def _parse_upgrade(value: object, label: str) -> UpgradeSnapshot | None | _Missing:
    if value is None or value is _Missing.UPGRADE:
        return value
    fields = _as_dict(
        value,
        frozenset(
            {
                "epoch",
                "target",
                "code_hash",
                "scheme",
                "scheme_epoch",
                "scheme_code_hash",
                "publication_key",
            }
        ),
        label,
    )
    record = UpgradeSnapshot(
        epoch=_as_int(fields["epoch"], f"{label}.epoch", minimum=1, bits=32),
        target=_as_hex(fields["target"], f"{label}.target", exact_len=crypto.ADDRESS_LEN),
        code_hash=_as_hex(fields["code_hash"], f"{label}.code_hash", exact_len=crypto.WORD_LEN),
        scheme=_as_hex(fields["scheme"], f"{label}.scheme", exact_len=crypto.ADDRESS_LEN),
        scheme_epoch=_as_int(fields["scheme_epoch"], f"{label}.scheme_epoch", bits=32),
        scheme_code_hash=_as_hex(fields["scheme_code_hash"], f"{label}.scheme_code_hash", exact_len=crypto.WORD_LEN),
        publication_key=_as_hex(fields["publication_key"], f"{label}.publication_key", exact_len=crypto.WORD_LEN),
    )
    if record.target == crypto.ZERO_ADDRESS or not crypto.valid_module_pair(record.target, record.code_hash):
        raise DescriptorError(f"{label} has an invalid core target or code hash")
    if not crypto.valid_module_pair(record.scheme, record.scheme_code_hash):
        raise DescriptorError(f"{label} has an invalid scheme or scheme code hash")
    return record


def _optional_migra(obj: dict[str, object], label: str) -> bytes | None:
    return _as_hex(obj["migra"], f"{label}.migra", min_len=1) if "migra" in obj else None


def load_descriptor_json(raw_json: str) -> RecoveryDescriptor:
    """Parse JSON text strictly into a `RecoveryDescriptor` without evaluating chain state."""
    if type(raw_json) is not str:
        raise DescriptorError("descriptor input must be a JSON string")
    try:
        loaded = json.loads(raw_json, object_pairs_hook=_reject_duplicate_keys)
    except DescriptorError:
        raise
    except json.JSONDecodeError as exc:
        raise DescriptorError(f"invalid JSON: {exc.msg}") from exc
    except (ValueError, RecursionError) as exc:
        raise DescriptorError(f"invalid JSON: {type(exc).__name__}") from exc

    top = _as_dict(loaded, _TOP_KEYS, "descriptor", optional_keys=_OPTIONAL_TOP_KEYS)
    schema = _as_str(top["schema"], "schema")
    if schema != DESCRIPTOR_SCHEMA:
        raise DescriptorError(f"unsupported schema {schema!r}")
    protocol_version = _as_str(top["protocol_version"], "protocol_version")
    account = _as_hex(top["account"], "account", exact_len=crypto.ADDRESS_LEN)

    dep_map = _as_dict(top["deployment"], _DEPLOYMENT_KEYS, "deployment")
    deployment = DeploymentRef(
        deployer=_as_hex(dep_map["deployer"], "deployment.deployer", exact_len=crypto.ADDRESS_LEN),
        implementation=_as_hex(dep_map["implementation"], "deployment.implementation", exact_len=crypto.ADDRESS_LEN),
        entry=_as_hex(dep_map["entry"], "deployment.entry", exact_len=crypto.ADDRESS_LEN),
        p256_soft=_as_hex(dep_map["p256_soft"], "deployment.p256_soft", exact_len=crypto.ADDRESS_LEN),
        slh_verifier=_as_hex(dep_map["slh_verifier"], "deployment.slh_verifier", exact_len=crypto.ADDRESS_LEN),
        checks=_as_hex(dep_map["checks"], "deployment.checks", exact_len=crypto.ADDRESS_LEN),
        cold=_as_hex(dep_map["cold"], "deployment.cold", exact_len=crypto.ADDRESS_LEN),
        init_hash=_as_hex(dep_map["init_hash"], "deployment.init_hash", exact_len=crypto.WORD_LEN),
    )

    birth_map = _as_dict(top["birth"], _BIRTH_KEYS, "birth")
    anchor_val = birth_map["anchor"]
    birth_anchor = None if anchor_val is None else _parse_anchor(anchor_val, "birth.anchor")
    birth = BirthRecord(
        commitment=_as_hex(birth_map["commitment"], "birth.commitment", exact_len=crypto.WORD_LEN),
        segment_bytes=_as_hex(birth_map["segment_bytes"], "birth.segment_bytes", min_len=1),
        anchor=birth_anchor,
    )

    raw_updates = top["updates"]
    if type(raw_updates) is not list:
        raise DescriptorError("updates must be a list")
    updates: list[UpdateRecord] = []
    for idx, item in enumerate(raw_updates):
        u_map = _as_dict(item, _UPDATE_KEYS, f"updates[{idx}]")
        op_name = _as_str(u_map["op"], f"updates[{idx}].op")
        if op_name not in crypto.NAME_TO_OP:
            raise DescriptorError(f"updates[{idx}].op unsupported: {op_name!r}")
        raw_pub = u_map["published_on"]
        if type(raw_pub) is not list:
            raise DescriptorError(f"updates[{idx}].published_on must be a list")
        published = tuple(_parse_anchor(entry, f"updates[{idx}].published_on[{j}]") for j, entry in enumerate(raw_pub))
        updates.append(
            UpdateRecord(
                update_nonce=_as_int(u_map["update_nonce"], f"updates[{idx}].update_nonce", minimum=1, bits=16),
                op=op_name,
                block_bytes=_as_hex(u_map["block_bytes"], f"updates[{idx}].block_bytes", min_len=1),
                published_on=published,
            )
        )

    pq_changes: list[PqChangeRecord] = []
    raw_changes = top.get("pq_changes", [])
    if type(raw_changes) is not list:
        raise DescriptorError("pq_changes must be a list")
    for idx, item in enumerate(raw_changes):
        c_map = _as_dict(item, _PQ_CHANGE_KEYS, f"pq_changes[{idx}]", optional_keys=_OPTIONAL_PQ_CHANGE_KEYS)
        raw_ids = c_map["key_ids"]
        if type(raw_ids) is not list or len(raw_ids) != crypto.PQ_SLOTS:
            raise DescriptorError(f"pq_changes[{idx}].key_ids must be a list of {crypto.PQ_SLOTS} words")
        certificate = b""
        if "certificate" in c_map:
            certificate = _as_hex(c_map["certificate"], f"pq_changes[{idx}].certificate", min_len=1)
        pq_changes.append(
            PqChangeRecord(
                after_update_nonce=_as_int(
                    c_map["after_update_nonce"], f"pq_changes[{idx}].after_update_nonce", minimum=0, bits=16
                ),
                pq_epoch=_as_int(c_map["pq_epoch"], f"pq_changes[{idx}].pq_epoch", minimum=1, bits=32),
                key_ids=tuple(
                    _as_hex(word, f"pq_changes[{idx}].key_ids[{pos}]", exact_len=crypto.WORD_LEN)
                    for pos, word in enumerate(raw_ids)
                ),
                certificate=certificate,
            )
        )

    raw_snaps = top["snapshots"]
    if type(raw_snaps) is not list:
        raise DescriptorError("snapshots must be a list")
    snapshots: list[NetworkSnapshot] = []
    for idx, item in enumerate(raw_snaps):
        s_map = _as_dict(item, _SNAPSHOT_KEYS, f"snapshots[{idx}]", optional_keys=frozenset({"upgrade", "migra"}))
        snapshots.append(
            NetworkSnapshot(
                chain_id=_as_int(s_map["chain_id"], f"snapshots[{idx}].chain_id", minimum=1, bits=256),
                block_number=_as_int(s_map["block_number"], f"snapshots[{idx}].block_number", minimum=0, bits=64),
                block_hash=_as_hex(s_map["block_hash"], f"snapshots[{idx}].block_hash", exact_len=crypto.WORD_LEN),
                update_nonce=_as_int(s_map["update_nonce"], f"snapshots[{idx}].update_nonce", minimum=0, bits=16),
                pq_epoch=_as_int(s_map["pq_epoch"], f"snapshots[{idx}].pq_epoch", minimum=0, bits=32),
                commitment=_as_hex(s_map["commitment"], f"snapshots[{idx}].commitment", exact_len=crypto.WORD_LEN),
                pq_root=_as_hex(s_map["pq_root"], f"snapshots[{idx}].pq_root", exact_len=crypto.WORD_LEN),
                mode_pq=_as_bool(s_map["mode_pq"], f"snapshots[{idx}].mode_pq"),
                upgrade=_parse_upgrade(s_map.get("upgrade", _Missing.UPGRADE), f"snapshots[{idx}].upgrade"),
                migra=_optional_migra(s_map, f"snapshots[{idx}]"),
            )
        )

    return RecoveryDescriptor(
        schema=schema,
        protocol_version=protocol_version,
        account=account,
        deployment=deployment,
        birth=birth,
        updates=tuple(updates),
        snapshots=tuple(snapshots),
        migra=_optional_migra(top, "descriptor"),
        pq_changes=tuple(pq_changes),
    )


def _format_pq_change(change: PqChangeRecord) -> dict[str, object]:
    """Serialize one change; `certificate` is written only when the record carries one."""
    out: dict[str, object] = {
        "after_update_nonce": change.after_update_nonce,
        "pq_epoch": change.pq_epoch,
        "key_ids": [_hex(word) for word in change.key_ids],
    }
    if change.certificate:
        out["certificate"] = _hex(change.certificate)
    return out


def _upgrade_fields(upgrade: UpgradeSnapshot | None | _Missing) -> dict[str, object]:
    if upgrade is _Missing.UPGRADE:
        return {}
    if upgrade is None:
        return {"upgrade": None}
    return {
        "upgrade": {
            "epoch": upgrade.epoch,
            "target": _hex(upgrade.target),
            "code_hash": _hex(upgrade.code_hash),
            "scheme": _hex(upgrade.scheme),
            "scheme_epoch": upgrade.scheme_epoch,
            "scheme_code_hash": _hex(upgrade.scheme_code_hash),
            "publication_key": _hex(upgrade.publication_key),
        }
    }


def dump_descriptor_json(descriptor: RecoveryDescriptor) -> str:
    """Serialize `descriptor` to deterministic formatted JSON.

    `pq_changes` is written only when the descriptor holds at least one certificate, so a descriptor without any
    serializes exactly as it did before the field existed.
    """
    if type(descriptor) is not RecoveryDescriptor:
        raise TypeError(f"expected RecoveryDescriptor, got {type(descriptor).__name__}")
    payload: dict[str, object] = {
        "schema": descriptor.schema,
        "protocol_version": descriptor.protocol_version,
        "account": _hex(descriptor.account),
        "deployment": {
            "deployer": _hex(descriptor.deployment.deployer),
            "implementation": _hex(descriptor.deployment.implementation),
            "entry": _hex(descriptor.deployment.entry),
            "p256_soft": _hex(descriptor.deployment.p256_soft),
            "slh_verifier": _hex(descriptor.deployment.slh_verifier),
            "checks": _hex(descriptor.deployment.checks),
            "cold": _hex(descriptor.deployment.cold),
            "init_hash": _hex(descriptor.deployment.init_hash),
        },
        "birth": {
            "commitment": _hex(descriptor.birth.commitment),
            "segment_bytes": _hex(descriptor.birth.segment_bytes),
            "anchor": None if descriptor.birth.anchor is None else _format_anchor(descriptor.birth.anchor),
        },
        "updates": [
            {
                "update_nonce": item.update_nonce,
                "op": item.op,
                "block_bytes": _hex(item.block_bytes),
                "published_on": [_format_anchor(anchor) for anchor in item.published_on],
            }
            for item in descriptor.updates
        ],
    }
    if descriptor.pq_changes:
        payload["pq_changes"] = [_format_pq_change(change) for change in descriptor.pq_changes]
    payload["snapshots"] = [
        {
            "chain_id": snap.chain_id,
            "block_number": snap.block_number,
            "block_hash": _hex(snap.block_hash),
            "update_nonce": snap.update_nonce,
            "pq_epoch": snap.pq_epoch,
            "commitment": _hex(snap.commitment),
            "pq_root": _hex(snap.pq_root),
            "mode_pq": snap.mode_pq,
            **_upgrade_fields(snap.upgrade),
            **({"migra": _hex(snap.migra)} if snap.migra is not None else {}),
        }
        for snap in descriptor.snapshots
    ]
    if descriptor.migra is not None:
        payload["migra"] = _hex(descriptor.migra)
    return json.dumps(payload, indent=2) + "\n"


def update_identity(block_bytes: bytes) -> tuple[int | bytes | tuple[bytes, ...], ...]:
    """Return the signed identity of an update block: the fields its voters sign, never its transport bytes.

    Every block yields `(op, index, subject, new_salt)`, the members of `GlauxConfig` next to the update nonce.
    `INIT_RESERVE` adds `(old_pq_root, new_pq_epoch, new_key_ids)`, the members of `GlauxReserveConfigVote`. The
    opening a block travels with (commitment, revealed voters, `pqRoot`, old salt) and the encoding of its
    signatures are transport: one signed update can be delivered under several of them, and a randomized signature
    scheme never signs the same bytes twice. Bytes that are not exactly one update block raise `DescriptorError`.
    """
    try:
        block, consumed = codec.parse_update_block(block_bytes, 0)
    except (codec.CodecError, ValueError, TypeError) as exc:
        raise DescriptorError(f"invalid UpdateBlock: {exc}") from exc
    if consumed != len(block_bytes):
        raise DescriptorError("UpdateBlock has trailing bytes")
    if block.op == crypto.OP_SET_MODULE:
        return block.op, block.index, crypto.keccak(block.module_config.packed), block.new_salt
    if block.op == crypto.OP_REMOVE:
        return block.op, block.index, crypto.ZERO_WORD, block.new_salt
    if block.op in (crypto.OP_REPLACE, crypto.OP_ADD):
        return block.op, block.index, crypto.slot_hash(block.new_kind, block.new_key), block.new_salt
    if block.old_pq_opening is None:
        raise DescriptorError("INIT_RESERVE missing old_pq_opening")
    if block.old_pq_opening.pq_epoch >= crypto.MAX_PQ_EPOCH:
        raise DescriptorError("pq_epoch overflow")
    new_pq_epoch = block.old_pq_opening.pq_epoch + 1
    return (
        block.op,
        block.index,
        crypto.pq_root(new_pq_epoch, block.new_key_ids),
        block.new_salt,
        block.old_pq_opening.pq_root,
        new_pq_epoch,
        block.new_key_ids,
    )


def check_no_equivocation(existing: Sequence[UpdateRecord], candidate: UpdateRecord) -> None:
    """Reject a conflicting update sharing `candidate.update_nonce`.

    Two records conflict when their op labels differ or their signed identities differ (`update_identity`). Records
    of one signed update that differ only in transport bytes, an opening rebuilt for another copy or another encoding
    of the same votes, are the same update and do not conflict. The same bytes under two op labels do conflict: one
    of the two records misnames the block.
    """
    for item in existing:
        if item.update_nonce != candidate.update_nonce:
            continue
        if item.op == candidate.op and item.block_bytes == candidate.block_bytes:
            continue
        if item.op != candidate.op or update_identity(item.block_bytes) != update_identity(candidate.block_bytes):
            raise EquivocationError(
                f"conflicting update at update_nonce={candidate.update_nonce}: "
                f"existing op={item.op}, candidate op={candidate.op}"
            )


def check_snapshot_monotonic(older: NetworkSnapshot, newer: NetworkSnapshot) -> None:
    """Reject two states of one network copy when the later one, `newer`, is behind `older`.

    Neither counter ever decreases on a copy and MODE_PQ never clears (Specification §5.4). The caller orders the
    two by block number.
    """
    if (
        newer.update_nonce < older.update_nonce
        or newer.pq_epoch < older.pq_epoch
        or (older.mode_pq and not newer.mode_pq)
    ):
        raise DescriptorError(
            f"snapshot regression at chain_id={newer.chain_id}: block {newer.block_number} is behind "
            f"block {older.block_number}"
        )


def _merge_same_block(left: NetworkSnapshot, right: NetworkSnapshot) -> NetworkSnapshot:
    # Absent fields carry no evidence and can be filled from the other observation.
    if replace(left, upgrade=right.upgrade, migra=right.migra) != right:
        raise DescriptorError(f"conflicting snapshots at chain_id={left.chain_id} block={left.block_number}")
    if left.upgrade is not _Missing.UPGRADE and right.upgrade is not _Missing.UPGRADE and left.upgrade != right.upgrade:
        raise DescriptorError("conflicting upgrade records for the same block")
    if left.migra is not None and right.migra is not None and left.migra != right.migra:
        raise DescriptorError("conflicting MIGRA payloads for the same block")
    return replace(
        left,
        upgrade=right.upgrade if left.upgrade is _Missing.UPGRADE else left.upgrade,
        migra=left.migra or right.migra,
    )


def merge_snapshots(snapshots: Sequence[NetworkSnapshot]) -> tuple[NetworkSnapshot, ...]:
    """Collect all distinct pinned blocks and verify continuity, even across legacy snapshots without upgrade data."""
    blocks: dict[tuple[int, int], NetworkSnapshot] = {}
    for snap in snapshots:
        key = (snap.chain_id, snap.block_number)
        previous = blocks.get(key)
        blocks[key] = snap if previous is None else _merge_same_block(previous, snap)
    ordered = tuple(blocks[key] for key in sorted(blocks))
    previous = None
    last_upgrade: UpgradeSnapshot | None = None
    schemes: dict[int, tuple[bytes, bytes]] = {}
    for snap in ordered:
        if previous is None or snap.chain_id != previous.chain_id:
            last_upgrade = None
            schemes.clear()
        else:
            check_snapshot_monotonic(previous, snap)
        upgrade = snap.upgrade
        if upgrade is None and last_upgrade is not None:
            raise DescriptorError("snapshot upgrade regression to a base copy")
        if isinstance(upgrade, UpgradeSnapshot):
            if last_upgrade is not None:
                if upgrade.epoch < last_upgrade.epoch:
                    raise DescriptorError("snapshot upgrade epoch regression")
                if upgrade.epoch == last_upgrade.epoch and (
                    upgrade.target != last_upgrade.target or upgrade.code_hash != last_upgrade.code_hash
                ):
                    raise DescriptorError("conflicting target or code hash for one upgrade epoch")
            scheme = (upgrade.scheme, upgrade.scheme_code_hash)
            if schemes.setdefault(upgrade.scheme_epoch, scheme) != scheme:
                raise DescriptorError("conflicting scheme or code hash for one scheme epoch")
            last_upgrade = upgrade
        previous = snap
    return ordered


def _manifest_hex(value: object, label: str, length: int) -> bytes:
    if type(value) is not str or _ANY_HEX_RE.fullmatch(value) is None or len(value) != 2 + 2 * length:
        raise DescriptorError(f"release manifest {label} must be 0x-prefixed hex of {length} bytes")
    return bytes.fromhex(value[2:])


def _manifest_address(value: object, label: str) -> bytes:
    """Read an address of the manifest; one written in mixed case must carry its EIP-55 checksum."""
    raw = _manifest_hex(value, label, crypto.ADDRESS_LEN)
    text = str(value)[2:]
    if text not in (text.lower(), text.upper()) and to_checksum_address(raw) != value:
        raise DescriptorError(f"release manifest {label} fails its EIP-55 checksum")
    return raw


def load_release_manifest(manifest: object) -> ReleaseManifest:
    """Read the deployment a release manifest pins: addresses, runtime code hashes and the canonical flag.

    `manifest` is the parsed JSON document. Each node of `nick_dag.nodes` gives the address and the runtime code
    hash of one component. The `addresses` table, the top-level `deployer` and the `init_hash` and `nick` of every
    entry of `chains` must agree with the nodes when they are present. `GlauxEntry` is read under the role `E` or
    `Entry` in both places. `canonical` defaults to False: a manifest that does not say it is canonical is not.
    Every violation raises `DescriptorError`.
    """
    if type(manifest) is not dict:
        raise DescriptorError("release manifest must be an object")
    schema = manifest.get("schema")
    if schema != RELEASE_MANIFEST_SCHEMA:
        raise DescriptorError(f"unsupported release manifest schema {schema!r}")
    canonical = manifest.get("canonical", False)
    if type(canonical) is not bool:
        raise DescriptorError("release manifest canonical must be a boolean")
    dag = manifest.get("nick_dag")
    if type(dag) is not dict:
        raise DescriptorError("release manifest nick_dag must be an object")
    deployer = _manifest_address(dag.get("deployer"), "nick_dag.deployer")
    if "deployer" in manifest and _manifest_address(manifest["deployer"], "deployer") != deployer:
        raise DescriptorError("release manifest deployer disagrees with nick_dag.deployer")
    nodes = dag.get("nodes")
    if type(nodes) is not list or not nodes:
        raise DescriptorError("release manifest nick_dag.nodes must be a non-empty list")

    by_field: dict[str, bytes] = {}
    codehashes: dict[str, bytes] = {}
    for idx, node in enumerate(nodes):
        label = f"nick_dag.nodes[{idx}]"
        if type(node) is not dict:
            raise DescriptorError(f"release manifest {label} must be an object")
        role = node.get("role")
        if type(role) is not str or role not in _RELEASE_ROLE_FIELDS:
            raise DescriptorError(f"release manifest {label}.role is not a known component role: {role!r}")
        field = _RELEASE_ROLE_FIELDS[role]
        if field in by_field:
            raise DescriptorError(f"release manifest lists the component {field} twice in nick_dag.nodes")
        by_field[field] = _manifest_address(node.get("address"), f"{label}.address")
        codehashes[field] = _manifest_hex(node.get("runtime_codehash"), f"{label}.runtime_codehash", crypto.WORD_LEN)
    missing = [field for field in _RELEASE_COMPONENT_FIELDS if field not in by_field]
    if missing:
        raise DescriptorError(f"release manifest nick_dag.nodes lacks components: {missing}")

    if "addresses" in manifest:
        table = manifest["addresses"]
        if type(table) is not dict:
            raise DescriptorError("release manifest addresses must be an object")
        listed: set[str] = set()
        for role, value in table.items():
            if role not in _RELEASE_ROLE_FIELDS:
                raise DescriptorError(f"release manifest addresses names an unknown component role: {role!r}")
            field = _RELEASE_ROLE_FIELDS[role]
            if field in listed:
                raise DescriptorError(f"release manifest lists the component {field} twice in addresses")
            listed.add(field)
            if _manifest_address(value, f"addresses.{role}") != by_field[field]:
                raise DescriptorError(f"release manifest addresses.{role} disagrees with its nick_dag node")
        unlisted = [field for field in _RELEASE_COMPONENT_FIELDS if field not in listed]
        if unlisted:
            raise DescriptorError(f"release manifest addresses lacks components: {unlisted}")

    init_hash = crypto.init_hash(by_field["implementation"])
    chains = manifest.get("chains", {})
    if type(chains) is not dict:
        raise DescriptorError("release manifest chains must be an object")
    for name, entry in chains.items():
        if type(entry) is not dict:
            raise DescriptorError(f"release manifest chains.{name} must be an object")
        if "init_hash" in entry and (
            _manifest_hex(entry["init_hash"], f"chains.{name}.init_hash", crypto.WORD_LEN) != init_hash
        ):
            raise DescriptorError(f"release manifest chains.{name}.init_hash disagrees with the implementation")
        if "nick" in entry and _manifest_address(entry["nick"], f"chains.{name}.nick") != deployer:
            raise DescriptorError(f"release manifest chains.{name}.nick disagrees with nick_dag.deployer")

    deployment = DeploymentRef(
        deployer=deployer,
        implementation=by_field["implementation"],
        entry=by_field["entry"],
        p256_soft=by_field["p256_soft"],
        slh_verifier=by_field["slh_verifier"],
        checks=by_field["checks"],
        cold=by_field["cold"],
        init_hash=init_hash,
    )
    validate_deployment(deployment)
    return ReleaseManifest(
        deployment=deployment,
        canonical=canonical,
        runtime_codehashes=tuple((field, codehashes[field]) for field in _RELEASE_COMPONENT_FIELDS),
    )


def deployment_from_manifest(manifest: object) -> DeploymentRef:
    """Return the `DeploymentRef` a release manifest pins (see `load_release_manifest`)."""
    return load_release_manifest(manifest).deployment


def _validate_deployment(deployment: DeploymentRef) -> None:
    # The account address is CREATE2 from the fixed deployment factory only (Specification §5.1).
    if deployment.deployer != crypto.NICK:
        raise DescriptorError("deployment.deployer must be the deterministic deployment factory NICK")
    components = (
        ("implementation", deployment.implementation),
        ("entry", deployment.entry),
        ("p256_soft", deployment.p256_soft),
        ("slh_verifier", deployment.slh_verifier),
        ("checks", deployment.checks),
        ("cold", deployment.cold),
    )
    for name, address in components:
        if address in (crypto.ZERO_ADDRESS, crypto.NICK):
            raise DescriptorError(f"deployment.{name} must be a non-zero component address")
    if len({address for _, address in components}) != len(components):
        raise DescriptorError("deployment component addresses must be pairwise distinct")


def validate_deployment(deployment: DeploymentRef, *, release: DeploymentRef | None = None) -> None:
    """Validate the deployment factory, the component addresses, and the clone `initHash` (Specification §5.1).

    With `release`, the deployment a release manifest pins, every field of `deployment` must also equal the
    pinned one: any difference raises `DescriptorError`. Without it the deployment is only self-consistent, and
    nothing ties its addresses to a published release.
    """
    if type(deployment) is not DeploymentRef:
        raise TypeError(f"expected DeploymentRef, got {type(deployment).__name__}")
    if release is not None and type(release) is not DeploymentRef:
        raise TypeError(f"release must be a DeploymentRef, got {type(release).__name__}")
    _validate_deployment(deployment)
    if crypto.init_hash(deployment.implementation) != deployment.init_hash:
        raise DescriptorError("deployment.init_hash disagrees with deployment.implementation")
    if release is not None:
        for name in ("deployer", *_RELEASE_COMPONENT_FIELDS, "init_hash"):
            if getattr(deployment, name) != getattr(release, name):
                raise DescriptorError(f"deployment.{name} disagrees with the release manifest")


def _require_curve_sig(
    account: bytes,
    kind: int,
    key: bytes,
    wrapped_digest: bytes,
    struct_hash: bytes,
    sig: codec.CurveSig,
    label: str,
) -> None:
    """Reject `sig` unless `key` signed the EIP-712 struct (kind 4) or the EIP-191 wrapped digest (kinds 1–3)."""
    signed = struct_hash if kind == crypto.KIND_SECP256K1_EIP712 else wrapped_digest
    if not signatures.verify_curve_sig(account, kind, key, signed, sig):
        raise DescriptorError(f"{label} is not a valid kind {kind} signature")


def _require_slh_sig(public_key: bytes, digest: bytes, sig: bytes, label: str) -> None:
    if not signatures.verify_slh_sig(public_key, digest, sig):
        raise DescriptorError(f"{label} is not a valid SLH-DSA signature")


def _verify_birth_signatures(account: bytes, segment: codec.BirthSegment) -> None:
    """Check the `GlauxBirth` proof of every seat and the `GlauxBirthPq` proof of every reserve key (§5.8)."""
    opening = segment.opening
    for idx, proof in enumerate(segment.curve_proofs):
        struct_hash, digest = crypto.birth_digest(account, opening.c, idx, opening.slot_hashes[idx])
        _require_curve_sig(
            account, proof.kind, proof.key, digest, struct_hash, proof.sig, f"birth proof of classical slot {idx}"
        )
    for pq_proof in segment.pq_proofs:
        pq_digest = crypto.birth_pq_digest(account, opening.c, pq_proof.index, opening.key_ids[pq_proof.index])
        _require_slh_sig(pq_proof.pk, pq_digest, pq_proof.sig, f"birth proof of PQ key {pq_proof.index}")


def _verify_update_signatures(
    state: DerivedAccountState,
    block: codec.UpdateBlock,
    update_nonce: int,
    new_pq_epoch: int,
    new_pq_root: bytes,
) -> None:
    """Check both votes of an update block, then its candidate possession proof or its reserve proofs (§6.3).

    `state` is the configuration the block opens. A voter of kinds 1–3 signs the `GlauxVote` of the `GlauxConfig`
    digest; a kind 4 voter signs the readable `GlauxConfigVote`, or `GlauxReserveConfigVote` for `INIT_RESERVE`.
    """
    account = state.account
    opening = block.opening
    label = f"update_nonce={update_nonce}"
    is_reserve = block.op == crypto.OP_INIT_RESERVE
    if block.op == crypto.OP_SET_MODULE:
        subject = crypto.keccak(block.module_config.packed)
    elif is_reserve:
        subject = new_pq_root
    elif block.op == crypto.OP_REMOVE:
        subject = crypto.ZERO_WORD
    else:
        subject = crypto.slot_hash(block.new_kind, block.new_key)
    op_digest = crypto.config_digest(account, update_nonce, block.op, block.index, subject, block.new_salt)

    voters = (
        (opening.i0, opening.kind0, opening.key0, block.sig0),
        (opening.i1, opening.kind1, opening.key1, block.sig1),
    )
    for voter_index, kind, key, sig in voters:
        voter_slot_hash = opening.slot_hashes[voter_index]
        if block.op == crypto.OP_SET_MODULE:
            vote_struct = crypto.module_config_vote_struct_hash(
                update_nonce, block.module_config, block.new_salt, voter_index, voter_slot_hash
            )
        elif is_reserve:
            vote_struct = crypto.reserve_config_vote_struct_hash(
                update_nonce,
                state.pq_root,
                new_pq_epoch,
                block.new_key_ids,
                block.new_salt,
                voter_index,
                voter_slot_hash,
            )
        else:
            vote_struct = crypto.config_vote_struct_hash(
                update_nonce, block.op, block.index, subject, block.new_salt, voter_index, voter_slot_hash
            )
        vote = crypto.vote_digest(account, op_digest, voter_index, voter_slot_hash)
        _require_curve_sig(account, kind, key, vote, vote_struct, sig, f"{label} vote of slot {voter_index}")

    if block.op in (crypto.OP_REPLACE, crypto.OP_ADD):
        if block.possession_sig is None:
            raise DescriptorError(f"{label} lacks the possession proof of the incoming key")
        # The candidate signs the change itself: the operation digest, or `GlauxConfig` as typed data for kind 4.
        change_struct = crypto.config_struct_hash(update_nonce, block.op, block.index, subject, block.new_salt)
        _require_curve_sig(
            account,
            block.new_kind,
            block.new_key,
            op_digest,
            change_struct,
            block.possession_sig,
            f"{label} possession proof of the incoming key",
        )
    if is_reserve:
        for proof in block.reserve_proofs:
            reserve_digest = crypto.pq_reserve_key_digest(
                account, op_digest, state.pq_root, new_pq_root, proof.index, block.new_key_ids[proof.index]
            )
            proof_label = f"{label} possession proof of PQ key {proof.index}"
            _require_slh_sig(proof.pk, reserve_digest, proof.sig, proof_label)


def _validate_birth(descriptor: RecoveryDescriptor, *, verify_signatures: bool) -> DerivedAccountState:
    validate_deployment(descriptor.deployment)
    expected_account = crypto.create2_address(
        descriptor.birth.commitment,
        descriptor.deployment.init_hash,
        descriptor.deployment.deployer,
    )
    if expected_account != descriptor.account:
        raise DescriptorError("account address disagrees with CREATE2(birth.commitment, init_hash, deployer)")

    try:
        birth_seg, consumed = codec.parse_birth_segment(descriptor.birth.segment_bytes, 0)
    except codec.CodecError as exc:
        raise DescriptorError(f"invalid BirthSegment: {exc}") from exc
    if consumed != len(descriptor.birth.segment_bytes):
        raise DescriptorError("BirthSegment contains trailing bytes")

    opening = birth_seg.opening
    if opening.c != descriptor.birth.commitment:
        raise DescriptorError("birth.commitment disagrees with parsed BirthSegment.opening.c")
    if opening.salt != crypto.ZERO_WORD:
        raise DescriptorError("birth salt must be zero")
    nonzero_ids = [word for word in opening.key_ids if word != crypto.ZERO_WORD]
    if opening.pq_epoch != (1 if nonzero_ids else 0):
        raise DescriptorError("birth pq_epoch must be 1 when fingerprints exist and 0 otherwise")
    if len(set(nonzero_ids)) != len(nonzero_ids):
        raise DescriptorError("birth PQ fingerprints must be distinct")
    for proof in birth_seg.pq_proofs:
        if crypto.key_id(proof.pk) != opening.key_ids[proof.index]:
            raise DescriptorError(f"birth PQ proof {proof.index} key_id mismatch")

    for idx, proof in enumerate(birth_seg.curve_proofs):
        if proof.kind in (crypto.KIND_SECP256K1_RAW, crypto.KIND_SECP256K1_EIP712) and proof.key == crypto.ZERO_ADDRESS:
            raise DescriptorError(f"birth classical slot {idx} has zero address")
        if proof.slot_hash != opening.slot_hashes[idx]:
            raise DescriptorError(f"birth classical slot {idx} hash mismatch")
    for first in range(len(birth_seg.curve_proofs)):
        for second in range(first + 1, len(birth_seg.curve_proofs)):
            p_a = birth_seg.curve_proofs[first]
            p_b = birth_seg.curve_proofs[second]
            if crypto.same_key_material(p_a.kind, p_a.key, p_b.kind, p_b.key):
                raise DescriptorError(f"duplicate classical key material in birth slots {first} and {second}")
    if verify_signatures:
        _verify_birth_signatures(descriptor.account, birth_seg)

    return DerivedAccountState(
        account=descriptor.account,
        n=opening.n,
        slot_hashes=opening.slot_hashes,
        pq_epoch=opening.pq_epoch,
        key_ids=opening.key_ids,
        pq_root=opening.pq_root,
        salt=opening.salt,
        commitment=opening.c,
        update_nonce=0,
        module_config=birth_seg.module_config,
        module_epoch=int(birth_seg.module_config.module != crypto.ZERO_ADDRESS),
    )


def _apply_update_record(
    state: DerivedAccountState, record: UpdateRecord, *, verify_signatures: bool
) -> DerivedAccountState:
    try:
        block, consumed = codec.parse_update_block(record.block_bytes, 0)
    except codec.CodecError as exc:
        raise DescriptorError(f"invalid UpdateBlock at update_nonce={record.update_nonce}: {exc}") from exc
    if consumed != len(record.block_bytes):
        raise DescriptorError(f"UpdateBlock at update_nonce={record.update_nonce} has trailing bytes")
    if crypto.OP_NAMES.get(block.op) != record.op:
        raise DescriptorError(f"update_nonce={record.update_nonce} op label disagrees with block_bytes")
    if block.opening.c != state.commitment:
        raise DescriptorError(f"update_nonce={record.update_nonce} CurveOpening commitment mismatch")
    if block.opening.n != state.n or block.opening.slot_hashes != state.slot_hashes:
        raise DescriptorError(f"update_nonce={record.update_nonce} CurveOpening slots mismatch")
    if block.pq_root != state.pq_root or block.old_salt != state.salt:
        raise DescriptorError(f"update_nonce={record.update_nonce} pq_root or old_salt mismatch")
    if crypto.same_key_material(block.opening.kind0, block.opening.key0, block.opening.kind1, block.opening.key1):
        raise DescriptorError(f"update_nonce={record.update_nonce} revealed voters have identical key material")

    new_n = state.n
    new_hashes = list(state.slot_hashes)
    new_pq_epoch = state.pq_epoch
    new_key_ids = state.key_ids
    new_pq_root = state.pq_root

    if block.op == crypto.OP_REPLACE:
        if block.index >= state.n:
            raise DescriptorError(f"REPLACE index {block.index} out of range for n={state.n}")
        _validate_candidate_slot(block, new_hashes, new_n, block.index, record.update_nonce)
        new_hashes[block.index] = crypto.slot_hash(block.new_kind, block.new_key)
    elif block.op == crypto.OP_ADD:
        if state.n != 3 or block.index != 3:
            raise DescriptorError(f"ADD requires n=3 and index=3 at update_nonce={record.update_nonce}")
        new_n = 4
        _validate_candidate_slot(block, new_hashes, state.n, 3, record.update_nonce)
        new_hashes.append(crypto.slot_hash(block.new_kind, block.new_key))
    elif block.op == crypto.OP_REMOVE:
        if state.n != 4 or block.index != 3:
            raise DescriptorError(f"REMOVE requires n=4 and index=3 at update_nonce={record.update_nonce}")
        new_n = 3
        new_hashes = new_hashes[:3]
    elif block.op == crypto.OP_INIT_RESERVE:
        if block.old_pq_opening is None:
            raise DescriptorError("INIT_RESERVE missing old_pq_opening")
        if (block.old_pq_opening.pq_epoch, block.old_pq_opening.key_ids, block.old_pq_opening.pq_root) != (
            state.pq_epoch,
            state.key_ids,
            state.pq_root,
        ):
            raise DescriptorError(f"update_nonce={record.update_nonce} old_pq_opening disagrees with state")
        old_nonzero = [word for word in state.key_ids if word != crypto.ZERO_WORD]
        if len(old_nonzero) >= 2:
            raise DescriptorError(f"update_nonce={record.update_nonce} INIT_RESERVE forbidden when m >= 2")
        for pos, (old_id, new_id) in enumerate(zip(state.key_ids, block.new_key_ids, strict=True)):
            if old_id != crypto.ZERO_WORD and new_id != old_id:
                raise DescriptorError(f"update_nonce={record.update_nonce} INIT_RESERVE altered existing slot {pos}")
        new_nonzero = [word for word in block.new_key_ids if word != crypto.ZERO_WORD]
        if len(set(new_nonzero)) != len(new_nonzero):
            raise DescriptorError(f"update_nonce={record.update_nonce} INIT_RESERVE duplicate fingerprints")
        additions = [
            pos
            for pos, (old_id, new_id) in enumerate(zip(state.key_ids, block.new_key_ids, strict=True))
            if old_id == crypto.ZERO_WORD and new_id != crypto.ZERO_WORD
        ]
        if not additions:
            raise DescriptorError(f"update_nonce={record.update_nonce} INIT_RESERVE adds zero fingerprints")
        if len(block.reserve_proofs) != len(additions):
            raise DescriptorError(f"update_nonce={record.update_nonce} INIT_RESERVE proof count mismatch")
        for proof in block.reserve_proofs:
            if crypto.key_id(proof.pk) != block.new_key_ids[proof.index]:
                raise DescriptorError(f"update_nonce={record.update_nonce} reserve proof key_id mismatch")
        if state.pq_epoch >= crypto.MAX_PQ_EPOCH:
            raise DescriptorError("pq_epoch overflow")
        new_pq_epoch = state.pq_epoch + 1
        new_key_ids = block.new_key_ids
        new_pq_root = crypto.pq_root(new_pq_epoch, new_key_ids)

    if verify_signatures:
        _verify_update_signatures(state, block, record.update_nonce, new_pq_epoch, new_pq_root)

    new_x = crypto.x_hash(new_pq_root, block.new_salt)
    new_c = crypto.config_commitment(new_n, new_hashes, new_x)
    return replace(
        state,
        module_config=block.module_config if block.op == crypto.OP_SET_MODULE else state.module_config,
        module_epoch=state.module_epoch + int(block.op == crypto.OP_SET_MODULE),
        n=new_n,
        slot_hashes=tuple(new_hashes),
        pq_epoch=new_pq_epoch,
        key_ids=new_key_ids,
        pq_root=new_pq_root,
        salt=block.new_salt,
        commitment=new_c,
        update_nonce=record.update_nonce,
    )


def parse_change_certificate(change: PqChangeRecord) -> codec.PqCertificate:
    """Parse the signed certificate `change` carries: one `PqCertificate` under a `PqOpening`, to exact length.

    A record without certificate bytes, or with bytes that are not exactly one certificate, raises `DescriptorError`.
    """
    if type(change) is not PqChangeRecord:
        raise TypeError(f"expected PqChangeRecord, got {type(change).__name__}")
    label = f"pq_change at pq_epoch={change.pq_epoch}"
    raw = change.certificate
    if type(raw) is not bytes or not raw:
        raise DescriptorError(f"{label} carries no signed certificate")
    try:
        cert, consumed = codec.parse_pq_certificate(raw, 0, hash_opening=False)
    except (codec.CodecError, ValueError, TypeError) as exc:
        raise DescriptorError(f"{label} carries an invalid certificate: {exc}") from exc
    if consumed != len(raw):
        raise DescriptorError(f"{label} certificate has trailing bytes")
    return cert


def _check_certificate_binding(
    state: DerivedAccountState, cert: codec.PqCertificate, key_ids: tuple[bytes, ...], label: str
) -> None:
    """Check that `cert` moves the reserve of `state` to `key_ids` and names keys that can sign it (§7.7).

    The opening must open the current reserve and the certificate must install exactly `key_ids`. The pair lists two
    distinct keys of the current reserve in increasing position, and every key the certificate adds proves
    possession with the public key its fingerprint names.
    """
    opening = cert.opening
    if (opening.pq_epoch, opening.key_ids, opening.pq_root) != (state.pq_epoch, state.key_ids, state.pq_root):
        raise DescriptorError(f"{label} certificate opens another reserve than the state it is applied to")
    if cert.new_key_ids != key_ids:
        raise DescriptorError(f"{label} certificate installs other key_ids than the record")
    pair = cert.pair
    if pair.a.index >= pair.b.index:
        raise DescriptorError(f"{label} certificate pair must name two reserve keys in increasing position")
    for leg in (pair.a, pair.b):
        held = state.key_ids[leg.index]
        if held == crypto.ZERO_WORD or crypto.key_id(leg.pk) != held:
            raise DescriptorError(f"{label} certificate pair key {leg.index} is not a key of the current reserve")
    for proof in cert.proofs:
        if crypto.key_id(proof.pk) != key_ids[proof.index]:
            raise DescriptorError(f"{label} certificate possession proof {proof.index} key_id mismatch")


def _verify_certificate_signatures(
    account: bytes, old_pq_root: bytes, new_pq_root: bytes, cert: codec.PqCertificate, label: str
) -> None:
    """Check every possession proof (`GlauxPqCertKey`), then both legs of the pair (`GlauxPqCert`), with SLH-DSA."""
    for proof in cert.proofs:
        key_digest = crypto.pq_cert_key_digest(
            account, old_pq_root, new_pq_root, proof.index, cert.new_key_ids[proof.index]
        )
        _require_slh_sig(proof.pk, key_digest, proof.sig, f"{label} possession proof of PQ key {proof.index}")
    pair_digest = crypto.pq_cert_digest(account, old_pq_root, new_pq_root)
    for leg in (cert.pair.a, cert.pair.b):
        _require_slh_sig(leg.pk, pair_digest, leg.sig, f"{label} certificate signature of PQ key {leg.index}")


def _apply_pq_change(
    state: DerivedAccountState, change: PqChangeRecord, *, verify_signatures: bool
) -> DerivedAccountState:
    """Apply one certificate to `state`: the next epoch, the new fingerprints, the new root and the re-commitment.

    The rules are those of the account (Specification §7.7): two keys of the current reserve sign a certificate, so
    that reserve holds at least two fingerprints; the epoch moves by exactly one; the new reserve holds at least two
    fingerprints, pairwise distinct. Slots, salt and `update_nonce` are untouched. No step is replayed outside that
    rule: an empty reserve (epoch 0) or a reserve of one key gains keys through `INIT_RESERVE` only.

    With `verify_signatures` the record must carry its signed certificate, and both legs of its pair and every
    possession proof of a key it adds are verified with SLH-DSA against the old and the new root. Without it a
    certificate that is present is still bound to the state and to the record, its signatures left unchecked.
    """
    if type(verify_signatures) is not bool:
        raise TypeError(f"verify_signatures must be bool, not {type(verify_signatures).__name__}")
    label = f"pq_change after update_nonce={state.update_nonce}"
    epoch = change.pq_epoch
    if type(epoch) is not int or not 1 <= epoch <= crypto.MAX_PQ_EPOCH:
        raise DescriptorError(f"{label} pq_epoch must be an integer in [1, {crypto.MAX_PQ_EPOCH}], got {epoch!r}")
    if epoch != state.pq_epoch + 1:
        raise DescriptorError(f"{label} non-contiguous pq_epoch: expected {state.pq_epoch + 1}, got {epoch}")
    if sum(1 for word in state.key_ids if word != crypto.ZERO_WORD) < 2:
        raise DescriptorError(f"{label} needs a reserve of at least two keys to sign the certificate")
    key_ids = change.key_ids
    if type(key_ids) is not tuple or len(key_ids) != crypto.PQ_SLOTS:
        raise DescriptorError(f"{label} key_ids must be a tuple of {crypto.PQ_SLOTS} words")
    for pos, word in enumerate(key_ids):
        if type(word) is not bytes or len(word) != crypto.WORD_LEN:
            raise DescriptorError(f"{label} key_ids[{pos}] must be {crypto.WORD_LEN} bytes")
    nonzero_ids = [word for word in key_ids if word != crypto.ZERO_WORD]
    if len(set(nonzero_ids)) != len(nonzero_ids):
        raise DescriptorError(f"{label} PQ fingerprints must be distinct")
    if len(nonzero_ids) < 2:
        raise DescriptorError(f"{label} must leave at least two PQ fingerprints")

    new_pq_root = crypto.pq_root(epoch, key_ids)
    if verify_signatures or change.certificate:
        cert = parse_change_certificate(change)
        _check_certificate_binding(state, cert, key_ids, label)
        if verify_signatures:
            _verify_certificate_signatures(state.account, state.pq_root, new_pq_root, cert, label)
    commitment = state.commitment
    if state.n:
        commitment = crypto.config_commitment(state.n, state.slot_hashes, crypto.x_hash(new_pq_root, state.salt))
    return replace(state, pq_epoch=epoch, key_ids=key_ids, pq_root=new_pq_root, commitment=commitment)


def _validate_pq_change_positions(pq_changes: object, updates_count: int) -> tuple[PqChangeRecord, ...]:
    """Check that every certificate names an update of the history and that the list follows the history order."""
    if type(pq_changes) is not tuple:
        raise DescriptorError("pq_changes must be a tuple of PqChangeRecord")
    previous = 0
    for idx, change in enumerate(pq_changes):
        if type(change) is not PqChangeRecord:
            raise DescriptorError(f"pq_changes[{idx}] must be a PqChangeRecord")
        position = change.after_update_nonce
        if type(position) is not int or not 0 <= position <= updates_count:
            raise DescriptorError(
                f"pq_changes[{idx}].after_update_nonce must be an integer in [0, {updates_count}], got {position!r}"
            )
        if position < previous:
            raise DescriptorError(f"pq_changes[{idx}].after_update_nonce={position} is out of order")
        previous = position
    return pq_changes


def _validate_candidate_slot(
    block: codec.UpdateBlock,
    existing_hashes: Sequence[bytes],
    existing_n: int,
    target_index: int,
    update_nonce: int,
) -> None:
    if block.new_kind in (crypto.KIND_SECP256K1_RAW, crypto.KIND_SECP256K1_EIP712) and (
        block.new_key == crypto.ZERO_ADDRESS
    ):
        raise DescriptorError(f"update_nonce={update_nonce} candidate secp256k1 address cannot be zero")
    cand_hash = crypto.slot_hash(block.new_kind, block.new_key)
    twin_hash = crypto.slot_hash(crypto.sibling_kind(block.new_kind), block.new_key)
    for pos in range(existing_n):
        if pos == target_index:
            continue
        if existing_hashes[pos] in (cand_hash, twin_hash):
            raise DescriptorError(f"update_nonce={update_nonce} duplicate key material against slot {pos}")


def _replay(
    descriptor: RecoveryDescriptor, *, verify_signatures: bool
) -> tuple[DerivedAccountState, dict[int, dict[int, DerivedAccountState]]]:
    """Replay the birth, the updates and the certificates of `descriptor`; its snapshots are not read.

    Returns the final state and `history_by_nonce`: every state the account went through at one `update_nonce`,
    keyed by `pq_epoch`. A certificate moves the epoch alone, so one `update_nonce` can hold several states.
    """
    if type(descriptor) is not RecoveryDescriptor:
        raise TypeError(f"expected RecoveryDescriptor, got {type(descriptor).__name__}")
    if type(verify_signatures) is not bool:
        raise TypeError(f"verify_signatures must be bool, not {type(verify_signatures).__name__}")
    if descriptor.schema != DESCRIPTOR_SCHEMA:
        raise DescriptorError(f"unsupported schema {descriptor.schema!r}")
    pq_changes = _validate_pq_change_positions(descriptor.pq_changes, len(descriptor.updates))
    next_change = 0

    state = _validate_birth(descriptor, verify_signatures=verify_signatures)
    history_by_nonce: dict[int, dict[int, DerivedAccountState]] = {0: {state.pq_epoch: state}}
    while next_change < len(pq_changes) and pq_changes[next_change].after_update_nonce == 0:
        state = _apply_pq_change(state, pq_changes[next_change], verify_signatures=verify_signatures)
        history_by_nonce[0][state.pq_epoch] = state
        next_change += 1
    seen_updates: list[UpdateRecord] = []

    for expected_nonce, record in enumerate(descriptor.updates, start=1):
        check_no_equivocation(seen_updates, record)
        if record.update_nonce != expected_nonce:
            raise DescriptorError(f"non-contiguous update_nonce: expected {expected_nonce}, got {record.update_nonce}")
        published_chains = [anchor.chain_id for anchor in record.published_on]
        if len(set(published_chains)) != len(published_chains):
            raise DescriptorError(f"update_nonce={record.update_nonce} lists the same chain_id twice in published_on")
        seen_updates.append(record)
        state = _apply_update_record(state, record, verify_signatures=verify_signatures)
        history_by_nonce[expected_nonce] = {state.pq_epoch: state}
        while next_change < len(pq_changes) and pq_changes[next_change].after_update_nonce == expected_nonce:
            state = _apply_pq_change(state, pq_changes[next_change], verify_signatures=verify_signatures)
            history_by_nonce[expected_nonce][state.pq_epoch] = state
            next_change += 1
    return state, history_by_nonce


def birth_state(descriptor: RecoveryDescriptor, *, verify_signatures: bool = True) -> DerivedAccountState:
    """Validate the deployment and the birth of `descriptor` and return the state the account is born in.

    Its updates, certificates and snapshots are not read.
    """
    if type(descriptor) is not RecoveryDescriptor:
        raise TypeError(f"expected RecoveryDescriptor, got {type(descriptor).__name__}")
    if type(verify_signatures) is not bool:
        raise TypeError(f"verify_signatures must be bool, not {type(verify_signatures).__name__}")
    return _validate_birth(descriptor, verify_signatures=verify_signatures)


def apply_update(
    state: DerivedAccountState, record: UpdateRecord, *, verify_signatures: bool = True
) -> DerivedAccountState:
    """Apply the update `record` to `state` under the rules of the replay and return the state it leaves.

    `record.update_nonce` must be the next one of `state`. Its block must open `state` exactly.
    """
    if type(state) is not DerivedAccountState:
        raise TypeError(f"expected DerivedAccountState, got {type(state).__name__}")
    if type(record) is not UpdateRecord:
        raise TypeError(f"expected UpdateRecord, got {type(record).__name__}")
    if type(verify_signatures) is not bool:
        raise TypeError(f"verify_signatures must be bool, not {type(verify_signatures).__name__}")
    if record.update_nonce != state.update_nonce + 1:
        raise DescriptorError(
            f"non-contiguous update_nonce: expected {state.update_nonce + 1}, got {record.update_nonce}"
        )
    return _apply_update_record(state, record, verify_signatures=verify_signatures)


def apply_pq_change(
    state: DerivedAccountState, change: PqChangeRecord, *, verify_signatures: bool = True
) -> DerivedAccountState:
    """Apply the certificate `change` to `state` under the rules of the replay (`_apply_pq_change`)."""
    if type(state) is not DerivedAccountState:
        raise TypeError(f"expected DerivedAccountState, got {type(state).__name__}")
    if type(change) is not PqChangeRecord:
        raise TypeError(f"expected PqChangeRecord, got {type(change).__name__}")
    return _apply_pq_change(state, change, verify_signatures=verify_signatures)


def replay_history(
    descriptor: RecoveryDescriptor, *, verify_signatures: bool = True
) -> tuple[DerivedAccountState, dict[int, dict[int, DerivedAccountState]]]:
    """Replay the history of `descriptor` and return its final state with every state it went through.

    The second value maps each `update_nonce` to the states the account held there, keyed by `pq_epoch`: the
    state right after the update (the birth for `update_nonce` 0), then one per certificate applied before the
    next update. The checks and the meaning of `verify_signatures` are those of `validate_descriptor`, except
    that the snapshots are not read.
    """
    return _replay(descriptor, verify_signatures=verify_signatures)


def _check_migrations(
    descriptor: RecoveryDescriptor, history: dict[int, dict[int, DerivedAccountState]], verify_signatures: bool
) -> None:
    payloads = {s.migra for s in descriptor.snapshots if s.migra is not None}
    if descriptor.migra is not None:
        payloads.add(descriptor.migra)
    if not payloads:
        return
    reserves = {epoch: state for states in history.values() for epoch, state in states.items()}
    for payload in payloads:
        try:
            if history[0][min(history[0])].n == 0:
                raise DescriptorError("PQ-only accounts cannot migrate")
            legacy = re.fullmatch(r"0\.[0-5]\.\d+", descriptor.protocol_version) is not None
            migration = codec.parse_migra_calldata(payload, legacy=legacy)
        except ValueError as exc:
            raise DescriptorError(f"invalid MIGRA calldata: {exc}") from exc
        epoch = migration.opening.pq_epoch - len(migration.certificates)
        for cert in migration.certificates:
            old, new = reserves.get(epoch), reserves.get(epoch + 1)
            if old is None or new is None:
                raise DescriptorError("MIGRA certificate is outside descriptor history")
            _check_certificate_binding(old, cert, new.key_ids, "MIGRA")
            if verify_signatures:
                _verify_certificate_signatures(descriptor.account, old.pq_root, new.pq_root, cert, "MIGRA")
            epoch += 1
        state = reserves.get(epoch)
        if state is None or migration.opening.key_ids != state.key_ids:
            raise DescriptorError("MIGRA opens an unknown reserve")
        if not crypto.valid_module_pair(migration.module, migration.module_code_hash):
            raise DescriptorError("MIGRA module and code hash disagree")
        if migration.pair.a.index >= migration.pair.b.index:
            raise DescriptorError("MIGRA requires two ordered reserve keys")
        digest = crypto.migra_digest(
            descriptor.account, state.pq_root, migration.module, migration.module_code_hash, migration.init_policy_hash
        )
        for leg in (migration.pair.a, migration.pair.b):
            if crypto.key_id(leg.pk) != state.key_ids[leg.index]:
                raise DescriptorError("MIGRA key is outside the reserve")
            if verify_signatures:
                _require_slh_sig(leg.pk, digest, leg.sig, "MIGRA signature")


def validate_descriptor(descriptor: RecoveryDescriptor, *, verify_signatures: bool = True) -> DerivedAccountState:
    """Validate deployment, birth, update chain, equivocation freedom, and snapshots by recomputing commitments.

    With `verify_signatures` (the default) every signature the descriptor carries is also verified offline under
    the rules of the account: the birth proof of each classical seat and of each reserve key, both votes of each
    update block, the possession proof of each incoming classical key, the possession proof of each reserve
    key an `INIT_RESERVE` adds, and for every certificate of `pq_changes` both legs of its pair and the possession
    proof of each key it adds. A missing certificate or an invalid signature raises `DescriptorError`.

    `verify_signatures=False` checks structure and commitments only. A descriptor that passes it may still carry
    signatures that the account rejects on delivery: it is meant for records whose signatures were verified
    already, and for commitment-only test material.

    The certificates of `pq_changes` are replayed at their place in the history: those with `after_update_nonce` 0
    right after the birth, the others right after the update they name (`_apply_pq_change`).
    """
    state, history_by_nonce = _replay(descriptor, verify_signatures=verify_signatures)

    _check_migrations(descriptor, history_by_nonce, verify_signatures)
    merge_snapshots(descriptor.snapshots)
    for snap in descriptor.snapshots:
        if snap.update_nonce not in history_by_nonce:
            # The copy is ahead of the signed history held here: the derived state is not current.
            raise DescriptorError(
                f"snapshot chain_id={snap.chain_id} update_nonce={snap.update_nonce} is ahead of "
                f"descriptor history ending at update_nonce={state.update_nonce}"
            )
        states_by_epoch = history_by_nonce[snap.update_nonce]
        earliest_epoch = min(states_by_epoch)
        if snap.pq_epoch < earliest_epoch:
            raise DescriptorError(
                f"snapshot chain_id={snap.chain_id} pq_epoch={snap.pq_epoch} < derived {earliest_epoch}"
            )
        # A copy may have been pinned before a certificate recorded here: it is compared with the state of its epoch.
        ref = states_by_epoch.get(snap.pq_epoch)
        if ref is None:
            # The epochs of one update_nonce are contiguous, so the copy ran a certificate this history lacks:
            # like a copy ahead in update_nonce, the derived state is not current and nothing binds the snapshot.
            raise DescriptorError(
                f"snapshot pq_epoch ahead of descriptor history: chain_id={snap.chain_id} pq_epoch={snap.pq_epoch} "
                f"> {max(states_by_epoch)} at update_nonce={snap.update_nonce}"
            )
        # Same epoch at the same update_nonce means no certificate since: the root is fixed.
        if snap.pq_root != ref.pq_root:
            raise DescriptorError(f"snapshot chain_id={snap.chain_id} pq_root disagrees with derived state")
        # The curve commitment is not maintained under MODE_PQ (Specification §5.4).
        if ref.n == 0 and not snap.mode_pq:
            raise DescriptorError("a PQ-only birth requires MODE_PQ on every initialized copy")
        if not snap.mode_pq and snap.commitment != ref.commitment:
            raise DescriptorError(f"snapshot chain_id={snap.chain_id} disagrees with derived state")

    return state
